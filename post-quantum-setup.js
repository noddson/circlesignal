import { Aes256Gcm, CipherSuite, HkdfSha256, XWing } from "./vendor/browser-crypto.mjs";
import { decodeBase64Url, deserializeChannelSetup, encodeBase64Url, serializeChannelSetup } from "./otp.js";

const REQUEST_PREFIX = "CSR3-";
const SETUP_PREFIX = "CS3-";
const MAX_PAYLOAD_BYTES = 512;
const encoder = new TextEncoder();
const kem = new XWing();
const hpke = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() });

function decodePackage(input, prefix, minBytes, maxBytes, message) {
  const value = String(input || "").trim();
  if (!value.startsWith(prefix) || value.length > prefix.length + Math.ceil(maxBytes * 4 / 3)) {
    throw new Error(message);
  }
  const body = value.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) throw new Error(message);
  const decoded = decodeBase64Url(body);
  if (decoded.length < minBytes || decoded.length > maxBytes || encodeBase64Url(decoded) !== body) {
    throw new Error(message);
  }
  return decoded;
}

function requestPublicKey(request) {
  return decodePackage(request, REQUEST_PREFIX, kem.publicKeySize, kem.publicKeySize,
    "Enter a valid CircleSignal pairing request beginning with CSR3-.");
}

function readSetupPackage(code) {
  const bytes = decodePackage(code, SETUP_PREFIX, kem.encSize + 17, kem.encSize + 16 + MAX_PAYLOAD_BYTES,
    "Enter a valid post-quantum CircleSignal setup code beginning with CS3-.");
  return { enc: bytes.subarray(0, kem.encSize), ciphertext: bytes.subarray(kem.encSize) };
}

function setupInfo(request) {
  return encoder.encode(`CircleSignal/Setup/v3\0${request.trim()}`);
}

async function fingerprint(label, value) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(`${label}\0${value.trim()}`)));
  const hex = Array.from(digest.subarray(0, 12), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.toUpperCase().match(/.{4}/g).join("-");
}

export async function pairingRequestFingerprint(request) {
  requestPublicKey(request);
  return fingerprint("CircleSignal/PairingRequest/v3", request);
}

export async function postQuantumSetupFingerprint(request, code) {
  requestPublicKey(request);
  readSetupPackage(code);
  return fingerprint("CircleSignal/PairingResponse/v3", `${request.trim()}\0${code.trim()}`);
}

export async function createPairingRequest() {
  const { publicKey, privateKey } = await kem.generateKeyPair();
  const request = `${REQUEST_PREFIX}${encodeBase64Url(new Uint8Array(await kem.serializePublicKey(publicKey)))}`;
  return { request, privateKey, fingerprint: await pairingRequestFingerprint(request) };
}

export function validatePostQuantumSetupCode(code) {
  try {
    readSetupPackage(code);
    return true;
  } catch {
    return false;
  }
}

// The sender must authenticate the request fingerprint before calling this function.
export async function encryptPostQuantumSetup(entry, request) {
  const recipientPublicKey = await kem.deserializePublicKey(requestPublicKey(request));
  const plaintext = serializeChannelSetup(entry);
  try {
    if (plaintext.length > MAX_PAYLOAD_BYTES) throw new Error("This channel is too large for a setup code.");
    const { enc, ct } = await hpke.seal({ recipientPublicKey, info: setupInfo(request) }, plaintext);
    const bytes = new Uint8Array(enc.byteLength + ct.byteLength);
    bytes.set(new Uint8Array(enc));
    bytes.set(new Uint8Array(ct), enc.byteLength);
    return `${SETUP_PREFIX}${encodeBase64Url(bytes)}`;
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptPostQuantumSetup(code, pairing) {
  if (!pairing?.privateKey) throw new Error("Use the same tab that created the pairing request, or create a new request.");
  try {
    const { enc, ciphertext } = readSetupPackage(code);
    const plaintext = new Uint8Array(await hpke.open({ recipientKey: pairing.privateKey, enc, info: setupInfo(pairing.request) }, ciphertext));
    try {
      return deserializeChannelSetup(plaintext);
    } finally {
      plaintext.fill(0);
    }
  } catch {
    throw new Error("This setup code does not match the current pairing request, or the code is damaged.");
  }
}
