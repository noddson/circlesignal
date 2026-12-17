import test from "node:test";
import assert from "node:assert/strict";

import { encodeBase64Url } from "./otp.js";
import { AUDIT_ACTIONS, appendAuditLog } from "./audit-log.js";
import { createVaultBackupEnvelope, parseVaultBackupEnvelope } from "./google-drive.js";
import { generateVaultRecoveryCode } from "./vault-password.js";
import {
  createVault,
  decryptVaultEntries,
  decryptVaultPayload,
  deriveVaultKey,
  encryptVaultEntries,
  getVaultDevice,
  getVaultRecord,
  purgeVault,
  replaceVaultRecord,
  saveVault,
  unlockVault,
  unlockVaultWithDevice,
  updateVaultCredentials,
  validateVaultBackupRecord,
  vaultPassphraseProblem,
  vaultExists,
} from "./vault.js";

const salt = new Uint8Array(16).fill(7);
const iv = new Uint8Array(12).fill(9);

test("the vault encrypts and authenticates serialized entries", async () => {
  const entries = [{ id: "one", scheme: "mutual", secret: "not-plaintext-storage", photo: "data:image/jpeg;base64,private-photo", persisted: true }];
  const key = await deriveVaultKey("a long test passphrase", salt, 1_000);
  const record = await encryptVaultEntries(entries, key, iv);
  assert.equal(record.ciphertext.includes("not-plaintext-storage"), false);
  assert.equal(record.ciphertext.includes("private-photo"), false);
  assert.deepEqual(await decryptVaultEntries(record, key), entries);
});

test("the audit log is stored inside authenticated ciphertext beside entries", async () => {
  const entries = [{ id: "one", secret: "encrypted-entry" }];
  const auditLog = appendAuditLog([], AUDIT_ACTIONS.AUTOMATIC_LOCK_DISABLED, new Date("2026-08-21T15:04:05.000Z"));
  const key = await deriveVaultKey("a long test passphrase", salt, 1_000);
  const record = await encryptVaultEntries(entries, key, iv, undefined, auditLog);
  assert.equal(JSON.stringify(record).includes("automatic_lock_disabled"), false);
  assert.deepEqual(await decryptVaultPayload(record, key), { entries, auditLog });
});

test("legacy encrypted bare-entry arrays open with an empty audit log", async () => {
  const entries = [{ id: "legacy-array", secret: "still-readable" }];
  const key = await deriveVaultKey("a long test passphrase", salt, 1_000);
  const plaintext = new TextEncoder().encode(JSON.stringify(entries));
  const additionalData = new TextEncoder().encode("CircleSignalVault/v1");
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext);
  const record = { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(ciphertext)) };
  assert.deepEqual(await decryptVaultPayload(record, key), { entries, auditLog: [] });
});

test("the vault refuses to serialize a plaintext context", async () => {
  const entries = [{ id: "one", context: "never-store-this", contextRequired: true, scheme: "mutual" }];
  const key = await deriveVaultKey("a long test passphrase", salt, 1_000);
  const record = await encryptVaultEntries(entries, key, iv);
  const [restored] = await decryptVaultEntries(record, key);
  assert.equal(restored.context, undefined);
  assert.equal(restored.contextRequired, undefined);
  assert.equal(restored.scheme, "mutual");
});

test("a wrong vault key cannot decrypt or forge the record", async () => {
  const key = await deriveVaultKey("correct long passphrase", salt, 1_000);
  const wrongKey = await deriveVaultKey("incorrect long phrase", salt, 1_000);
  const record = await encryptVaultEntries([{ id: "one" }], key, iv);
  await assert.rejects(decryptVaultEntries(record, wrongKey), /incorrect|damaged/i);
});

test("authenticated vault ciphertext rejects modification", async () => {
  const key = await deriveVaultKey("correct long passphrase", salt, 1_000);
  const record = await encryptVaultEntries([{ id: "one" }], key, iv);
  const last = record.ciphertext.at(-1);
  record.ciphertext = `${record.ciphertext.slice(0, -1)}${last === "A" ? "B" : "A"}`;
  await assert.rejects(decryptVaultEntries(record, key), /incorrect|damaged/i);
});

function memoryIndexedDb(initialRecord) {
  let initialized = false;
  let stored = initialRecord ? structuredClone(initialRecord) : undefined;
  const request = (action, complete) => {
    const result = {};
    queueMicrotask(() => {
      try {
        result.result = action();
        result.onsuccess?.();
        queueMicrotask(complete);
      } catch (error) {
        result.error = error;
        result.onerror?.();
      }
    });
    return result;
  };
  const database = {
    createObjectStore() {},
    transaction() {
      const transaction = { error: null };
      const complete = () => transaction.oncomplete?.();
      const objectStore = {
        get: () => request(() => stored, complete),
        put: (value) => request(() => { stored = structuredClone(value); return value.id; }, complete),
        delete: () => request(() => { stored = undefined; }, complete),
      };
      transaction.objectStore = () => objectStore;
      return transaction;
    },
    close() {},
  };
  return {
    open() {
      const result = { result: database };
      queueMicrotask(() => {
        if (!initialized) {
          initialized = true;
          result.onupgradeneeded?.();
        }
        result.onsuccess?.();
      });
      return result;
    },
  };
}

test("passphrase and WebAuthn PRF access wrap the same encrypted vault key", async () => {
  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb();
  const deviceAccess = {
    type: "webauthn-prf",
    credentialId: "credential-one",
    prfInput: "prf-input-one",
    secret: new Uint8Array(32).fill(21),
  };
  const entries = [{ id: "saved", secret: "encrypted-entry", photo: "private-photo" }];
  const initialAuditLog = appendAuditLog([], AUDIT_ACTIONS.WEAK_RECOVERY_PASSWORD_ACCEPTED, new Date("2026-08-21T15:04:05.000Z"));
  try {
    const key = await createVault("Old Recovery 7!Pass", entries, deviceAccess, initialAuditLog);
    const record = await getVaultRecord();
    assert.equal(record.version, 3);
    assert.equal(record.password.kdf, "Argon2id");
    assert.equal(JSON.stringify(record).includes("encrypted-entry"), false);
    assert.equal(JSON.stringify(record).includes("private-photo"), false);
    assert.equal(JSON.stringify(record).includes(JSON.stringify([...deviceAccess.secret])), false);
    assert.deepEqual(await getVaultDevice(), {
      type: "webauthn-prf",
      credentialId: deviceAccess.credentialId,
      prfInput: deviceAccess.prfInput,
    });

    assert.deepEqual((await unlockVault("Old Recovery 7!Pass")).entries, entries);
    assert.deepEqual((await unlockVault("Old Recovery 7!Pass")).auditLog, initialAuditLog);
    assert.deepEqual((await unlockVaultWithDevice(deviceAccess)).entries, entries);
    await assert.rejects(
      unlockVaultWithDevice({ ...deviceAccess, secret: new Uint8Array(32).fill(22) }),
      /recovery password or code/i,
    );

    const nextKey = await updateVaultCredentials(key, "New Recovery 8!Pass", entries, null);
    assert.equal(await getVaultDevice(), null);
    await assert.rejects(unlockVault("Old Recovery 7!Pass"), /incorrect|damaged/i);
    assert.deepEqual((await unlockVault("New Recovery 8!Pass")).entries, entries);
    assert.deepEqual((await unlockVault("New Recovery 8!Pass")).auditLog, initialAuditLog);

    const updatedEntries = [...entries, { id: "second", secret: "another" }];
    await saveVault(nextKey, updatedEntries);
    assert.deepEqual((await unlockVault("New Recovery 8!Pass")).entries, updatedEntries);
    assert.deepEqual((await unlockVault("New Recovery 8!Pass")).auditLog, initialAuditLog);
    assert.equal(await vaultExists(), true);
    await purgeVault();
    assert.equal(await vaultExists(), false);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});

test("a v1 vault upgrades on recovery unlock and remains usable after credentials change", async () => {
  const legacySalt = new Uint8Array(16).fill(31);
  const legacyEntries = [{ id: "legacy", secret: "still-readable" }];
  const legacyKey = await deriveVaultKey("legacy vault password", legacySalt);
  const encrypted = await encryptVaultEntries(legacyEntries, legacyKey);
  const legacyRecord = {
    id: "primary",
    version: 1,
    kdf: "PBKDF2-HMAC-SHA256",
    iterations: 600_000,
    salt: encodeBase64Url(legacySalt),
    ...encrypted,
  };
  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb(legacyRecord);
  try {
    const random = crypto.getRandomValues;
    try {
      crypto.getRandomValues = () => { throw new Error("Simulated browser migration failure"); };
      const legacy = await unlockVault("legacy vault password");
      assert.equal(legacy.migrationDeferred, true);
      assert.deepEqual(legacy.entries, legacyEntries);
      assert.deepEqual(await getVaultRecord(), legacyRecord);
    } finally { crypto.getRandomValues = random; }

    const unlocked = await unlockVault("legacy vault password");
    assert.equal(unlocked.migrated, true);
    assert.deepEqual(unlocked.entries, legacyEntries);
    const migrated = await getVaultRecord();
    assert.equal(migrated.version, 3);
    assert.equal(migrated.password.kdf, "Argon2id");
    const migratedKey = await updateVaultCredentials(unlocked.key, "New Migrated 6!Pass", legacyEntries);
    assert.equal((await getVaultRecord()).version, 3);
    await saveVault(migratedKey, legacyEntries);
    assert.deepEqual((await unlockVault("New Migrated 6!Pass")).entries, legacyEntries);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});

test("a v2 Drive backup migrates in a fresh browser and preserves passkey unlock", async () => {
  const encoder = new TextEncoder();
  const recovery = "CSVR-000G-40R4-0M30-E209-185G-R38E-1W81-24GK";
  const deviceAccess = { credentialId: "legacy-credential", prfInput: "legacy-input", secret: new Uint8Array(32).fill(21) };
  const data = new Uint8Array(32).fill(42);
  const dataKey = await crypto.subtle.importKey("raw", data, "AES-GCM", false, ["encrypt", "decrypt"]);
  const passwordKey = await deriveVaultKey(recovery, salt);
  const prf = await crypto.subtle.importKey("raw", deviceAccess.secret, "HKDF", false, ["deriveKey"]);
  const deviceKey = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("CircleSignalVault/WebAuthn-PRF/v1") }, prf, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  async function wrap(key, label) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(label) }, key, data);
    return { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(ciphertext)) };
  }
  const entries = [{ id: "proof", photo: "private-photo", remaining: 63 }, { id: "mutual", counter: 14 }];
  const auditLog = appendAuditLog([], AUDIT_ACTIONS.AUTOMATIC_LOCK_DISABLED, new Date("2026-08-21T15:04:05.000Z"));
  const legacy = {
    id: "primary", version: 2, cipher: "AES-256-GCM",
    password: { kdf: "PBKDF2-HMAC-SHA256", iterations: 600_000, salt: encodeBase64Url(salt), wrappedKey: await wrap(passwordKey, "CircleSignalVault/password-wrap/v1") },
    device: { type: "webauthn-prf", credentialId: deviceAccess.credentialId, prfInput: deviceAccess.prfInput, hkdfSalt: encodeBase64Url(salt), wrappedKey: await wrap(deviceKey, "CircleSignalVault/device-wrap/v1") },
    ...await encryptVaultEntries(entries, dataKey, undefined, encoder.encode("CircleSignalVault/v2"), auditLog),
  };
  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb();
  try {
    const originalBackup = createVaultBackupEnvelope(legacy);
    await replaceVaultRecord(parseVaultBackupEnvelope(originalBackup, validateVaultBackupRecord).vault);
    assert.deepEqual((await unlockVaultWithDevice(deviceAccess)).entries, entries);
    await assert.rejects(unlockVault("incorrect password"), /incorrect|damaged/i);
    assert.deepEqual(await getVaultRecord(), legacy);
    const unlocked = await unlockVault(recovery);
    assert.equal(unlocked.migrated, true);
    assert.deepEqual(unlocked.auditLog, auditLog);
    const current = await getVaultRecord();
    assert.equal(current.version, 3);
    assert.equal(current.password.kdf, "Argon2id");
    assert.notEqual(current.ciphertext, legacy.ciphertext);
    assert.deepEqual(await unlockVaultWithDevice(deviceAccess).then((value) => value.entries), entries);

    const backup = createVaultBackupEnvelope(current);
    globalThis.indexedDB = memoryIndexedDb();
    await replaceVaultRecord(parseVaultBackupEnvelope(backup, validateVaultBackupRecord).vault);
    assert.deepEqual((await unlockVault(recovery)).entries, entries);
    assert.throws(() => validateVaultBackupRecord({ ...current, password: { ...current.password, memoryKiB: 2 ** 30 } }), /unsupported/);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});

test("generated recovery creates a v3 vault independently of device unlock", async () => {
  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb();
  try {
    const recovery = generateVaultRecoveryCode();
    await createVault(recovery, [{ id: "new" }], null, [], { generatedRecovery: true });
    const record = await getVaultRecord();
    assert.equal(record.password.kdf, "HKDF-SHA256");
    assert.deepEqual(validateVaultBackupRecord(record), record);
    assert.equal(await getVaultDevice(), null);
    assert.deepEqual((await unlockVault(` ${recovery.toLowerCase()} `)).entries, [{ id: "new" }]);
    await assert.rejects(unlockVault(generateVaultRecoveryCode()), /incorrect|damaged/i);
    await assert.rejects(createVault(generateVaultRecoveryCode(), [], null, [], { generatedRecovery: true }), /vault changed/i);
    assert.deepEqual(await getVaultRecord(), record);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});

test("cloud restore validation accepts only supported encrypted vault fields", async () => {
  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb();
  try {
    await createVault("Backup Validation 9!Pass", [{ id: "encrypted" }]);
    const record = await getVaultRecord();
    const validated = validateVaultBackupRecord({ ...record, ignoredCloudField: "not persisted" });
    assert.equal(validated.ignoredCloudField, undefined);
    assert.deepEqual(validated, record);

    const damaged = structuredClone(record);
    damaged.iv = "too-short";
    assert.throws(() => validateVaultBackupRecord(damaged), /invalid vault IV/i);

    await replaceVaultRecord({ ...record, ignoredCloudField: "not persisted" });
    assert.equal((await getVaultRecord()).ignoredCloudField, undefined);
    assert.deepEqual((await unlockVault("Backup Validation 9!Pass")).entries, [{ id: "encrypted" }]);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});

test("new vault recovery passwords enforce length while weak values remain a user choice", async () => {
  assert.match(vaultPassphraseProblem("Short1!"), /8/);
  assert.match(vaultPassphraseProblem(`Uppercase7!${"a".repeat(128)}`), /128/);
  assert.equal(vaultPassphraseProblem("password"), "");
  assert.equal(vaultPassphraseProblem("orchid lantern meadow riverstone"), "");

  const previousIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = memoryIndexedDb();
  try {
    await assert.rejects(createVault("seven7"), /not strong enough/i);
    await createVault("password");
    assert.equal(await vaultExists(), true);
    assert.deepEqual((await unlockVault("password")).entries, []);
  } finally {
    if (previousIndexedDb === undefined) delete globalThis.indexedDB;
    else globalThis.indexedDB = previousIndexedDb;
  }
});
