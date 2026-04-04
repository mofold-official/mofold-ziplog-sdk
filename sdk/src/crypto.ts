// sdk/src/crypto.ts — BDP v2 double-layer crypto engine
//
// Rust equivalent: crates/mofold-core/src/crypto.rs
//
// CRITICAL DETAILS (read crypto.rs carefully):
//
// PBKDF2 input construction:
//   Layer 1:  password = key_material || ""         (i.e. just key_material)
//   Layer 2:  password = key_material || "_layer2"
//   salt = salt1 (16 bytes) for layer 1, salt2 (16 bytes) for layer 2
//   iterations = 600,000
//   hash = SHA-256, output = 32 bytes
//
// Layer 1 (GCM):
//   key = PBKDF2(password=key_material, salt=salt1, iter=600000)
//   ciphertext = AES-256-GCM(key, iv1, plaintext, aad=empty)
//   GCM tag (16 bytes) is appended to ciphertext by SubtleCrypto automatically
//
// Layer 2 (CBC):
//   key = PBKDF2(password=key_material||"_layer2", salt=salt2, iter=600000)
//   ciphertext = AES-256-CBC(key, iv2, PKCS7_PAD(gcm_output))
//   SubtleCrypto AES-CBC handles PKCS7 padding automatically
//
// Payload wire format: salt2[16] + iv2[16] + cbc_ciphertext
// Envelope header carries: salt1[16] (bytes 34-49) + iv1[12] (bytes 50-61)
//
// SHA-256 for admin hash: SHA-256(wk_raw_bytes) stored in envelope bytes 2-33

import { ZiplogError } from "./error.js";
import { hexToBytes, bytesToHex } from "./keys.js";

/** Convert Uint8Array to a concrete ArrayBuffer for SubtleCrypto (TS 5.6+ compat). */
function toAB(u8: Uint8Array): ArrayBuffer {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
}

import { BlobType, packEnvelope, unpackEnvelope, ENVELOPE_SIZE } from "./envelope.js";

const PBKDF2_ITERS   = 600_000;
const KEY_LEN        = 32;
const LAYER2_SUFFIX  = new TextEncoder().encode("_layer2");

// ── Utility ───────────────────────────────────────────────────────────────────

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) { out.set(p, offset); offset += p.length; }
  return out;
}

function randomBytes(n: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toAB(data));
  return new Uint8Array(digest);
}

/** XOR-accumulator constant-time equality (mirrors Rust ct_eq_32). */
export function ctEq32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ── PBKDF2 ───────────────────────────────────────────────────────────────────
// Matches Rust's derive_key(key_material, salt, suffix):
//   input = key_material || suffix
//   pbkdf2::derive(HMAC_SHA256, 600000, salt, input, out)

async function deriveKey(
  keyMaterial: Uint8Array,
  salt: Uint8Array,
  suffix: Uint8Array,
): Promise<Uint8Array> {
  const password = concat(keyMaterial, suffix);

  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw", toAB(password), "PBKDF2", false, ["deriveKey"],
  );

  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: toAB(salt), iterations: PBKDF2_ITERS },
    baseKey,
    { name: "AES-GCM", length: KEY_LEN * 8 },
    true,  // extractable so we can export for AES-CBC use too
    ["encrypt", "decrypt"],
  );

  const raw = await globalThis.crypto.subtle.exportKey("raw", aesKey);
  return new Uint8Array(raw);
}

// ── AES-256-GCM ───────────────────────────────────────────────────────────────
// SubtleCrypto AES-GCM appends the 128-bit (16-byte) tag to the ciphertext,
// exactly as ring does with seal_in_place_append_tag.

async function aesGcmEncrypt(keyBytes: Uint8Array, iv: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", toAB(keyBytes), { name: "AES-GCM" }, false, ["encrypt"],
  );
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toAB(iv), tagLength: 128 },
    key, toAB(plaintext),
  );
  return new Uint8Array(ct);
}

async function aesGcmDecrypt(keyBytes: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", toAB(keyBytes), { name: "AES-GCM" }, false, ["decrypt"],
  );
  try {
    const pt = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toAB(iv), tagLength: 128 },
      key, toAB(ciphertext),
    );
    return new Uint8Array(pt);
  } catch {
    throw new ZiplogError("DECRYPTION_FAILED", "AES-GCM authentication failed — tag mismatch");
  }
}

// ── AES-256-CBC ───────────────────────────────────────────────────────────────
// SubtleCrypto AES-CBC uses PKCS7 padding automatically, matching the Rust
// aes_cbc_encrypt/decrypt which uses block_padding::Pkcs7.

async function aesCbcEncrypt(keyBytes: Uint8Array, iv: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", toAB(keyBytes), { name: "AES-CBC" }, false, ["encrypt"],
  );
  const ct = await globalThis.crypto.subtle.encrypt({ name: "AES-CBC", iv: toAB(iv) }, key, toAB(data));
  return new Uint8Array(ct);
}

async function aesCbcDecrypt(keyBytes: Uint8Array, iv: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", toAB(keyBytes), { name: "AES-CBC" }, false, ["decrypt"],
  );
  try {
    const pt = await globalThis.crypto.subtle.decrypt({ name: "AES-CBC", iv: toAB(iv) }, key, toAB(data));
    return new Uint8Array(pt);
  } catch {
    throw new ZiplogError("PADDING_ERROR", "AES-CBC decryption failed — bad padding or wrong key");
  }
}

// ── Internal double-layer ciphertext type ────────────────────────────────────

interface DoubleLayerCiphertext {
  salt1:      Uint8Array;  // 16 bytes — GCM KDF salt (stored in envelope header)
  iv1:        Uint8Array;  // 12 bytes — GCM IV (stored in envelope header)
  salt2:      Uint8Array;  // 16 bytes — CBC KDF salt (first 16 bytes of payload)
  iv2:        Uint8Array;  // 16 bytes — CBC IV (bytes 16-31 of payload)
  ciphertext: Uint8Array;  // AES-CBC(AES-GCM(plaintext)) (payload bytes 32+)
}

/** Pack payload bytes: salt2[16] + iv2[16] + cbc_ciphertext */
function packPayload(ct: DoubleLayerCiphertext): Uint8Array {
  return concat(ct.salt2, ct.iv2, ct.ciphertext);
}

/** Parse payload bytes from envelope (caller injects salt1/iv1 from header). */
function parsePayload(payload: Uint8Array): Omit<DoubleLayerCiphertext, "salt1" | "iv1"> {
  if (payload.length < 32) {
    throw new ZiplogError("DECRYPTION_FAILED", `Payload too short: ${payload.length} bytes (need ≥ 32)`);
  }
  return {
    salt2:      payload.slice(0, 16),
    iv2:        payload.slice(16, 32),
    ciphertext: payload.slice(32),
  };
}

// ── Core double-layer encrypt / decrypt ──────────────────────────────────────

async function doubleEncrypt(plaintext: Uint8Array, keyMaterial: Uint8Array): Promise<DoubleLayerCiphertext> {
  const salt1 = randomBytes(16);
  const iv1   = randomBytes(12);
  const salt2 = randomBytes(16);
  const iv2   = randomBytes(16);

  const key1   = await deriveKey(keyMaterial, salt1, new Uint8Array(0));
  const gcmCt  = await aesGcmEncrypt(key1, iv1, plaintext);

  const key2   = await deriveKey(keyMaterial, salt2, LAYER2_SUFFIX);
  const cbcCt  = await aesCbcEncrypt(key2, iv2, gcmCt);

  return { salt1, iv1, salt2, iv2, ciphertext: cbcCt };
}

async function doubleDecrypt(ct: DoubleLayerCiphertext, keyMaterial: Uint8Array): Promise<Uint8Array> {
  const key2   = await deriveKey(keyMaterial, ct.salt2, LAYER2_SUFFIX);
  const gcmCt  = await aesCbcDecrypt(key2, ct.iv2, ct.ciphertext);

  const key1   = await deriveKey(keyMaterial, ct.salt1, new Uint8Array(0));
  return aesGcmDecrypt(key1, ct.iv1, gcmCt);
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Encrypt plaintext into a full BDP v2 LOG blob (header + payload).
 * writeKeyHex is the 64-char hex WriteKey (not the PMK).
 * Returns raw bytes ready for base64-encoding and Gateway upload.
 */
export async function encrypt(
  plaintext:   Uint8Array,
  writeKeyHex: string,
): Promise<Uint8Array> {
  const wkBytes = hexToBytes(writeKeyHex);
  if (wkBytes.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");

  const ct = await doubleEncrypt(plaintext, wkBytes);

  // Admin hash = SHA-256(WK_raw_bytes) — matches Rust's sha256(wk.as_bytes())
  const adminHash = await sha256(wkBytes);

  const payload = packPayload(ct);
  return packEnvelope({
    blobType:  BlobType.LOG,
    adminHash,
    salt1:     ct.salt1,
    iv1:       ct.iv1,
    payload,
  });
}

/**
 * Decrypt a raw BDP v2 blob (header + payload) using the WriteKey.
 * Returns the original plaintext bytes.
 */
export async function decrypt(blob: Uint8Array, writeKeyHex: string): Promise<Uint8Array> {
  const wkBytes = hexToBytes(writeKeyHex);
  if (wkBytes.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");

  const envelope = unpackEnvelope(blob);
  const partial  = parsePayload(envelope.payload);

  const ct: DoubleLayerCiphertext = {
    salt1:      envelope.salt1,
    iv1:        envelope.iv1,
    ...partial,
  };

  return doubleDecrypt(ct, wkBytes);
}

// Export internal helpers for unit tests
export { doubleEncrypt, doubleDecrypt, packPayload, parsePayload, deriveKey };
export type { DoubleLayerCiphertext };
