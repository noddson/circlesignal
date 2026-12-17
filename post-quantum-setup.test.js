import assert from "node:assert/strict";
import test from "node:test";
import { createChannelPair, decodeBase32, decodeBase64Url, encodeBase64Url, generateMutualCode, generateProofPhrase, verifyProofPhrase } from "./otp.js";
import { createQrMatrix, renderQrPixels } from "./qr.js";
import { normalizeScannedSetupCode } from "./qr-scanner.js";
import jsQR from "jsqr";
import { XWing } from "./vendor/browser-crypto.mjs";
import {
  createPairingRequest, decryptPostQuantumSetup, encryptPostQuantumSetup, pairingRequestFingerprint,
  postQuantumSetupFingerprint, validatePostQuantumSetupCode,
} from "./post-quantum-setup.js";

test("the bundled X-Wing implementation matches the draft's first known-answer vector", async () => {
  // https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#appendix-C
  const kem = new XWing();
  const seed = Uint8Array.from(Buffer.from("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", "hex"));
  const ekm = Uint8Array.from(Buffer.from("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2", "hex"));
  const { publicKey, privateKey } = await kem.generateKeyPairDerand(seed);
  const { enc, sharedSecret } = await kem.encap({ recipientPublicKey: publicKey, ekm });
  const expected = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384";
  assert.equal(Buffer.from(sharedSecret).toString("hex"), expected);
  assert.equal(Buffer.from(await kem.decap({ recipientKey: privateKey, enc })).toString("hex"), expected);
});

test("the default setup pairs new mutual channels and the largest payload fits a setup QR", async () => {
  const pairing = await createPairingRequest();
  assert.match(pairing.request, /^CSR3-/);
  assert.match(pairing.fingerprint, /^[0-9A-F]{4}(?:-[0-9A-F]{4}){5}$/);
  assert.equal(pairing.fingerprint, await pairingRequestFingerprint(pairing.request));

  const { local, peer } = await createChannelPair({
    name: "\u001f".repeat(48), scheme: "mutual", method: "totp", format: "words", length: 4, context: "private context",
  });
  const setupCode = await encryptPostQuantumSetup(peer, pairing.request);
  assert.match(setupCode, /^CS3-/);
  assert.equal(validatePostQuantumSetupCode(setupCode), true);
  const image = renderQrPixels(createQrMatrix(setupCode), 720);
  assert.equal(normalizeScannedSetupCode(jsQR(image.data, image.width, image.height)?.data), setupCode);

  const received = await decryptPostQuantumSetup(setupCode, pairing);
  assert.equal(received.codeHash, "SHA-256");
  assert.equal(decodeBase32(received.secret).length, 32);
  assert.equal(received.context, undefined);
  assert.equal(received.name, peer.name);
  assert.equal(await generateMutualCode(received, 0, 10, "private context"), await generateMutualCode(local, 0, 10, "private context"));
});

test("the pairing request, recipient private key and authenticated ciphertext must match", async () => {
  const pairing = await createPairingRequest();
  const other = await createPairingRequest();
  await assert.rejects(pairingRequestFingerprint(`${pairing.request}=`), /valid CircleSignal pairing request/);
  assert.notEqual(pairing.fingerprint, other.fingerprint);

  const { local, peer } = await createChannelPair({ scheme: "proof", role: "prove", length: 10, total: 2 });
  const setupCode = await encryptPostQuantumSetup(peer, pairing.request);
  const received = await decryptPostQuantumSetup(setupCode, pairing);
  assert.equal(received.seed, undefined);
  assert.equal((await verifyProofPhrase(await generateProofPhrase(local), received)).valid, true);
  await assert.rejects(decryptPostQuantumSetup(setupCode, other), /does not match/);
  await assert.rejects(decryptPostQuantumSetup(setupCode, { ...pairing, request: other.request }), /does not match/);
  await assert.rejects(decryptPostQuantumSetup(setupCode), /same tab/);

  const bytes = decodeBase64Url(setupCode.slice(4));
  bytes[bytes.length - 1] ^= 1;
  const changed = `CS3-${encodeBase64Url(bytes)}`;
  await assert.rejects(decryptPostQuantumSetup(changed, pairing), /damaged/);
  assert.notEqual(await postQuantumSetupFingerprint(pairing.request, setupCode), await postQuantumSetupFingerprint(pairing.request, changed));
  assert.notEqual(await postQuantumSetupFingerprint(pairing.request, setupCode), await postQuantumSetupFingerprint(other.request, setupCode));
  assert.equal(validatePostQuantumSetupCode(`CS3-${"x".repeat(20_000)}`), false);
});
