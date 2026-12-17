import { decodeBase64Url, encodeBase64Url } from "./otp.js";
import { assessVaultPassword, normalizeCurrentRecoveryCode, VAULT_PASSWORD_MAX_LENGTH, VAULT_PASSWORD_MIN_LENGTH } from "./vault-password.js";
import { validateAuditLog } from "./audit-log.js";
import { argon2idAsync } from "./vendor/browser-crypto.mjs";

export { VAULT_PASSWORD_MAX_LENGTH, VAULT_PASSWORD_MIN_LENGTH } from "./vault-password.js";

const DB_NAME = "circle-signal-vault";
const STORE_NAME = "vault";
const RECORD_ID = "primary";
export const VAULT_ITERATIONS = 600_000;
const AAD_V1 = new TextEncoder().encode("CircleSignalVault/v1");
const AAD_V2 = new TextEncoder().encode("CircleSignalVault/v2");
const AAD_V3 = new TextEncoder().encode("CircleSignalVault/v3");
const PASSWORD_WRAP_AAD = new TextEncoder().encode("CircleSignalVault/password-wrap/v1");
const DEVICE_WRAP_AAD = new TextEncoder().encode("CircleSignalVault/device-wrap/v1");
const DEVICE_KDF_INFO = new TextEncoder().encode("CircleSignalVault/WebAuthn-PRF/v1");
const MAX_VAULT_CIPHERTEXT_CHARACTERS = 24 * 1024 * 1024;
const PASSWORD_KDF = Object.freeze({ kdf: "Argon2id", memoryKiB: 65_536, passes: 3, lanes: 1 });
const RECOVERY_CODE_KDF = "HKDF-SHA256";
const RECOVERY_CODE_INFO = new TextEncoder().encode("CircleSignalVault/recovery-code/v3");

export function vaultPassphraseProblem(passphrase) {
  return assessVaultPassword(passphrase).problem;
}

function requireStrongVaultPassphrase(passphrase) {
  const problem = vaultPassphraseProblem(passphrase);
  if (problem) throw new Error(`The vault recovery secret is not strong enough. ${problem}`);
}

function checkedBase64Url(value, label, expectedBytes = null, maximumCharacters = 4096) {
  if (typeof value !== "string" || !value || value.length > maximumCharacters || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(`The backup has an invalid ${label}.`);
  }
  let bytes;
  try { bytes = decodeBase64Url(value); }
  catch { throw new Error(`The backup has an invalid ${label}.`); }
  if (expectedBytes !== null && bytes.byteLength !== expectedBytes) throw new Error(`The backup has an invalid ${label}.`);
  return value;
}

function checkedWrappedKey(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`The backup has an invalid ${label}.`);
  return {
    iv: checkedBase64Url(value.iv, `${label} IV`, 12),
    ciphertext: checkedBase64Url(value.ciphertext, `${label} ciphertext`, 48),
  };
}

/** Validate and copy only the encrypted fields CircleSignal understands. */
export function validateVaultBackupRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record) || record.id !== RECORD_ID) {
    throw new Error("The backup does not contain a CircleSignal encrypted vault.");
  }
  const encrypted = {
    iv: checkedBase64Url(record.iv, "vault IV", 12),
    ciphertext: checkedBase64Url(record.ciphertext, "vault ciphertext", null, MAX_VAULT_CIPHERTEXT_CHARACTERS),
  };
  if (record.version === 1) {
    if (!supportedV1(record) || record.cipher !== undefined) throw new Error("The backup uses an unsupported vault format.");
    return {
      id: RECORD_ID,
      version: 1,
      kdf: "PBKDF2-HMAC-SHA256",
      iterations: VAULT_ITERATIONS,
      salt: checkedBase64Url(record.salt, "passphrase salt", 16),
      ...encrypted,
    };
  }
  if ((!supportedV2(record) && !supportedV3(record)) || record.cipher !== "AES-256-GCM") throw new Error("The backup uses an unsupported vault format.");
  const kdf = record.version === 2 ? { kdf: "PBKDF2-HMAC-SHA256", iterations: VAULT_ITERATIONS }
    : record.password.kdf === RECOVERY_CODE_KDF ? { kdf: RECOVERY_CODE_KDF } : PASSWORD_KDF;
  const password = {
    ...kdf,
    salt: checkedBase64Url(record.password.salt, "passphrase salt", 16),
    wrappedKey: checkedWrappedKey(record.password.wrappedKey, "passphrase-wrapped key"),
  };
  let device;
  if (record.device !== undefined) {
    if (!record.device || record.device.type !== "webauthn-prf"
      || typeof record.device.credentialId !== "string" || !record.device.credentialId || record.device.credentialId.length > 4096
      || typeof record.device.prfInput !== "string" || !record.device.prfInput || record.device.prfInput.length > 4096) {
      throw new Error("The backup has invalid device-unlock metadata.");
    }
    device = {
      type: "webauthn-prf",
      credentialId: record.device.credentialId,
      prfInput: record.device.prfInput,
      hkdfSalt: checkedBase64Url(record.device.hkdfSalt, "device-unlock salt", 16),
      wrappedKey: checkedWrappedKey(record.device.wrappedKey, "device-wrapped key"),
    };
  }
  return { id: RECORD_ID, version: record.version, cipher: "AES-256-GCM", password, ...(device ? { device } : {}), ...encrypted };
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function withStore(mode, action, onResult) {
  const database = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, mode);
      const store = transaction.objectStore(STORE_NAME);
      const request = action(store);
      let result;
      request.onsuccess = () => {
        result = request.result;
        onResult?.(result, store);
      };
      request.onerror = () => reject(request.error);
      transaction.oncomplete = () => resolve(result);
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error || new Error("The vault storage transaction was aborted."));
    });
  } finally {
    database.close();
  }
}

async function writeVaultRecord(next, expected) {
  let written = false;
  await withStore("readwrite", (store) => store.get(RECORD_ID), (current, store) => {
    if (current?.iv !== expected?.iv || current?.version !== expected?.version || current?.ciphertext !== expected?.ciphertext) return;
    store.put(next);
    written = true;
  });
  if (!written) throw new Error("The vault changed while saving. Unlock the latest vault and try again.");
}

export async function getVaultRecord() {
  return withStore("readonly", (store) => store.get(RECORD_ID));
}

export async function vaultExists() {
  return Boolean(await getVaultRecord());
}

export async function purgeVault() {
  await withStore("readwrite", (store) => store.delete(RECORD_ID));
}

export async function replaceVaultRecord(record) {
  const validated = validateVaultBackupRecord(record);
  await withStore("readwrite", (store) => store.put(validated));
  return validated;
}

export async function getVaultDevice() {
  const device = (await getVaultRecord())?.device;
  if (!device) return null;
  const { wrappedKey, hkdfSalt, ...publicDevice } = device;
  return publicDevice;
}

export async function deriveVaultKey(passphrase, salt, iterations = VAULT_ITERATIONS) {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function deriveDeviceKey(secret, salt) {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: DEVICE_KDF_INFO },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptBytes(bytes, key, additionalData) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, bytes);
  return { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(ciphertext)) };
}

async function decryptBytes(record, key, additionalData) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: decodeBase64Url(record.iv), additionalData },
    key,
    decodeBase64Url(record.ciphertext),
  ));
}

async function importDataKey(rawKey) {
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptVaultEntries(entries, key, iv = crypto.getRandomValues(new Uint8Array(12)), additionalData = AAD_V1, auditLog = []) {
  const safeEntries = entries.map((entry) => {
    const { context, contextRequired, ...safe } = entry;
    return safe;
  });
  const payload = { payloadVersion: 1, entries: safeEntries, auditLog: validateAuditLog(auditLog) };
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext);
  return { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(ciphertext)) };
}

export async function decryptVaultPayload(record, key, additionalData = AAD_V1) {
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: decodeBase64Url(record.iv), additionalData },
      key,
      decodeBase64Url(record.ciphertext),
    );
    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    if (Array.isArray(payload)) return { entries: payload, auditLog: [] };
    if (!payload || payload.payloadVersion !== 1 || !Array.isArray(payload.entries)) throw new Error();
    return { entries: payload.entries, auditLog: validateAuditLog(payload.auditLog) };
  } catch {
    throw new Error("The vault recovery secret or device unlock is incorrect, or the vault data is damaged.");
  }
}

export async function decryptVaultEntries(record, key, additionalData = AAD_V1) {
  return (await decryptVaultPayload(record, key, additionalData)).entries;
}

function supportedV1(record) {
  return record?.version === 1 && record.kdf === "PBKDF2-HMAC-SHA256" && record.iterations === VAULT_ITERATIONS;
}

function supportedV2(record) {
  return record?.version === 2
    && record.password?.kdf === "PBKDF2-HMAC-SHA256"
    && record.password?.iterations === VAULT_ITERATIONS
    && record.password?.wrappedKey;
}

function supportedV3(record) {
  if (record?.version !== 3 || record.cipher !== "AES-256-GCM" || !record.password?.wrappedKey) return false;
  const password = record.password;
  return password.kdf === RECOVERY_CODE_KDF || Object.entries(PASSWORD_KDF).every(([key, value]) => password[key] === value);
}

function payloadAad(record) {
  if (supportedV1(record)) return AAD_V1;
  if (supportedV2(record)) return AAD_V2;
  if (supportedV3(record)) return AAD_V3;
  throw new Error("No supported encrypted vault was found.");
}

async function decryptPayloadForRecord(record, key) {
  return decryptVaultPayload(record, key, payloadAad(record));
}

async function deriveRecoveryKey(passphrase, password) {
  const salt = decodeBase64Url(password.salt);
  if (password.kdf === "PBKDF2-HMAC-SHA256") return deriveVaultKey(passphrase, salt, password.iterations);
  const input = new TextEncoder().encode(password.kdf === RECOVERY_CODE_KDF
    ? normalizeCurrentRecoveryCode(passphrase) : passphrase.normalize("NFC"));
  try {
    if (password.kdf === RECOVERY_CODE_KDF) {
      const material = await crypto.subtle.importKey("raw", input, "HKDF", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt, info: RECOVERY_CODE_INFO },
        material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
      );
    }
    const raw = await argon2idAsync(input, salt, { m: password.memoryKiB, t: password.passes, p: password.lanes, dkLen: 32 });
    try { return await importDataKey(raw); }
    finally { raw.fill(0); }
  } finally { input.fill(0); }
}

function recoveryWrapAad(password) {
  return new TextEncoder().encode(`CircleSignalVault/recovery-wrap/v3\0${password.kdf}`);
}

async function wrapRecoveryKey(passphrase, rawDataKey, generatedRecovery) {
  const passwordSalt = crypto.getRandomValues(new Uint8Array(16));
  const password = {
    ...(generatedRecovery ? { kdf: RECOVERY_CODE_KDF } : PASSWORD_KDF),
    salt: encodeBase64Url(passwordSalt),
  };
  const passwordKey = await deriveRecoveryKey(passphrase, password);
  return { ...password, wrappedKey: await encryptBytes(rawDataKey, passwordKey, recoveryWrapAad(password)) };
}

async function wrapDeviceKey(deviceAccess, rawDataKey) {
  if (!deviceAccess) return null;
  if (deviceAccess.type !== "webauthn-prf" || !deviceAccess.credentialId || !deviceAccess.prfInput || deviceAccess.secret?.byteLength !== 32) {
    throw new Error("The device-unlock credential is incomplete.");
  }
  const hkdfSalt = crypto.getRandomValues(new Uint8Array(16));
  const deviceKey = await deriveDeviceKey(deviceAccess.secret, hkdfSalt);
  return {
    type: deviceAccess.type,
    credentialId: deviceAccess.credentialId,
    prfInput: deviceAccess.prfInput,
    hkdfSalt: encodeBase64Url(hkdfSalt),
    wrappedKey: await encryptBytes(rawDataKey, deviceKey, DEVICE_WRAP_AAD),
  };
}

async function makeV3Record(passphrase, { entries, auditLog }, { deviceAccess, generatedRecovery, retained } = {}) {
  const rawDataKey = retained?.rawDataKey ?? crypto.getRandomValues(new Uint8Array(32));
  try {
    const key = await importDataKey(rawDataKey);
    const password = await wrapRecoveryKey(passphrase, rawDataKey, generatedRecovery);
    const device = retained?.device ?? await wrapDeviceKey(deviceAccess, rawDataKey);
    const encrypted = await encryptVaultEntries(entries, key, undefined, AAD_V3, auditLog);
    return { key, record: { id: RECORD_ID, version: 3, cipher: "AES-256-GCM", password, ...(device ? { device } : {}), ...encrypted } };
  } finally { rawDataKey.fill(0); }
}

export async function createVault(passphrase, entries = [], deviceAccess = null, auditLog = [], { generatedRecovery = false } = {}) {
  requireStrongVaultPassphrase(passphrase);
  const next = await makeV3Record(passphrase, { entries, auditLog }, { deviceAccess, generatedRecovery });
  await writeVaultRecord(next.record, undefined);
  return next.key;
}

async function decryptWithRecovery(record, passphrase, retainDataKey) {
  if (!supportedV1(record) && !supportedV2(record) && !supportedV3(record)) throw new Error("No supported encrypted vault was found.");
  let rawDataKey;
  try {
    if (record.version === 1) {
      const key = await deriveVaultKey(passphrase, decodeBase64Url(record.salt), record.iterations);
      return { key, ...await decryptVaultPayload(record, key) };
    }
    const passwordKey = await deriveRecoveryKey(passphrase, record.password);
    const aad = record.version === 2 ? PASSWORD_WRAP_AAD : recoveryWrapAad(record.password);
    rawDataKey = await decryptBytes(record.password.wrappedKey, passwordKey, aad);
    const key = await importDataKey(rawDataKey);
    const unlocked = { key, ...await decryptPayloadForRecord(record, key) };
    if (retainDataKey) {
      unlocked.retained = { rawDataKey, device: record.device };
      rawDataKey = undefined;
    }
    return unlocked;
  } catch (error) {
    if (error.name !== "OperationError" && !/incorrect|damaged|full 256-bit/.test(error.message)) throw error;
    throw new Error("The vault recovery secret is incorrect or the vault data is damaged.", { cause: error });
  } finally { rawDataKey?.fill(0); }
}

export async function unlockVault(passphrase, { migrate = true } = {}) {
  const record = await getVaultRecord();
  const legacy = migrate && [1, 2].includes(record?.version);
  const { retained, ...unlocked } = await decryptWithRecovery(record, passphrase, legacy && record.version === 2 && Boolean(record.device));
  if (!legacy) return unlocked;
  // Reuse the data key only when an existing PRF wrapper must remain usable.
  // All existing passwords go through Argon2id, including legacy code-shaped passwords.
  let next;
  try { next = await makeV3Record(passphrase, unlocked, { retained }); }
  catch {
    // A browser that cannot complete Argon2id can still open a verified legacy vault.
    return { ...unlocked, migrationDeferred: true };
  }
  await writeVaultRecord(next.record, record);
  return { ...unlocked, key: next.key, migrated: true };
}

export async function unlockVaultWithDevice(deviceAccess) {
  const record = await getVaultRecord();
  if ((!supportedV2(record) && !supportedV3(record)) || !record.device) throw new Error("This vault does not have device unlock configured.");
  if (deviceAccess?.credentialId !== record.device.credentialId || deviceAccess?.secret?.byteLength !== 32) {
    throw new Error("The device-unlock credential does not match this vault.");
  }
  try {
    const deviceKey = await deriveDeviceKey(deviceAccess.secret, decodeBase64Url(record.device.hkdfSalt));
    const rawDataKey = await decryptBytes(record.device.wrappedKey, deviceKey, DEVICE_WRAP_AAD);
    try {
      const key = await importDataKey(rawDataKey);
      return { key, ...await decryptPayloadForRecord(record, key) };
    } finally { rawDataKey.fill(0); }
  } catch {
    throw new Error("Device unlock could not decrypt this vault. Use the recovery password or code instead.");
  }
}

export async function updateVaultCredentials(currentKey, newPassphrase, entries, deviceAccess = null, auditLog = null, { generatedRecovery = false } = {}) {
  requireStrongVaultPassphrase(newPassphrase);
  const record = await getVaultRecord();
  const currentPayload = await decryptPayloadForRecord(record, currentKey);
  const next = await makeV3Record(newPassphrase, { entries, auditLog: auditLog ?? currentPayload.auditLog }, { deviceAccess, generatedRecovery });
  await writeVaultRecord(next.record, record);
  return next.key;
}

export async function changeVaultPassphrase(currentPassphrase, newPassphrase, entries, deviceAccess = null, auditLog = null) {
  const current = await unlockVault(currentPassphrase, { migrate: false });
  return updateVaultCredentials(current.key, newPassphrase, entries, deviceAccess, auditLog);
}

export async function saveVault(key, entries, auditLog = null) {
  const record = await getVaultRecord();
  if (!record) throw new Error("The encrypted vault no longer exists.");
  const currentPayload = await decryptPayloadForRecord(record, key);
  const encrypted = await encryptVaultEntries(entries, key, undefined, payloadAad(record), auditLog ?? currentPayload.auditLog);
  await writeVaultRecord({ ...record, ...encrypted }, record);
}
