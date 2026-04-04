// sdk/src/keys.ts — BDP v2 hierarchical key derivation
//
// Rust equivalent: crates/mofold-core/src/keys.rs
//
// RK = HMAC-SHA256(PMK_bytes, "BDP-READ-KEY-v2")
// WK = HMAC-SHA256(PMK_bytes, "BDP-WRITE-KEY-v2")
//
// Uses globalThis.crypto.subtle — works in Node 18+, browsers, Workers.

import { ZiplogError } from "./error.js";

/** Convert Uint8Array to a concrete ArrayBuffer for SubtleCrypto (TS 5.6+ compat). */
function toAB(u8: Uint8Array): ArrayBuffer {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
}

const DOMAIN_READ  = "BDP-READ-KEY-v2";
const DOMAIN_WRITE = "BDP-WRITE-KEY-v2";

// ── Helpers ──────────────────────────────────────────────────────────────────

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new ZiplogError("INVALID_HEX", `Hex string must have even length, got ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (isNaN(byte)) {
      throw new ZiplogError("INVALID_HEX", `Invalid hex character at position ${i * 2}`);
    }
    out[i] = byte;
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toAB(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, toAB(data));
  return new Uint8Array(sig);
}

// ── Public API ────────────────────────────────────────────────────────────────

/** Derive the ReadKey from a 32-byte hex PMK. Returns 64-char hex. */
export async function deriveReadKey(pmkHex: string): Promise<string> {
  const pmkBytes = hexToBytes(pmkHex);
  if (pmkBytes.length !== 32) {
    throw new ZiplogError("INVALID_KEY_LENGTH", `PMK must be 32 bytes, got ${pmkBytes.length}`);
  }
  const tag = await hmacSha256(pmkBytes, new TextEncoder().encode(DOMAIN_READ));
  return bytesToHex(tag);
}

/** Derive the WriteKey from a 32-byte hex PMK. Returns 64-char hex. */
export async function deriveWriteKey(pmkHex: string): Promise<string> {
  const pmkBytes = hexToBytes(pmkHex);
  if (pmkBytes.length !== 32) {
    throw new ZiplogError("INVALID_KEY_LENGTH", `PMK must be 32 bytes, got ${pmkBytes.length}`);
  }
  const tag = await hmacSha256(pmkBytes, new TextEncoder().encode(DOMAIN_WRITE));
  return bytesToHex(tag);
}

/** Derive both RK and WK at once. */
export async function deriveKeyHierarchy(
  pmkHex: string,
): Promise<{ readKey: string; writeKey: string }> {
  const [readKey, writeKey] = await Promise.all([
    deriveReadKey(pmkHex),
    deriveWriteKey(pmkHex),
  ]);
  return { readKey, writeKey };
}

// Re-export helpers for use by other modules
export { hexToBytes, bytesToHex, hmacSha256 };
