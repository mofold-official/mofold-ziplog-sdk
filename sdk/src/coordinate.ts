// sdk/src/coordinate.ts — BDP v2 coordinate derivation
//
// Rust equivalent: crates/mofold-core/src/coordinate.rs
//
// Critical: The Rust implementation uses hmac::Context (multi-part HMAC) and
// feeds each part individually: ctx.update(part) for each &[u8] in the parts
// array. This is equivalent to HMAC(key, concat(parts)) — SubtleCrypto HMAC
// signs the full concatenated data in one call, which is identical because
// HMAC(k, A||B) = HMAC(k, A, B) when parts are simply concatenated.
//
// Domain labels (exact bytes from coordinate.rs):
//   VAULT:    "BDP:VAULT-COORD-v2"
//   FOLD:     "BDP:FOLD-COORD-v2"
//   LOG:      "BDP:LOG-COORD-v2"
//   MANIFEST: "BDP:MANIFEST-COORD-v2"
//   INVITE:   "BDP:INVITE-COORD-v2"
//
// Separator: ":" (0x3A) between each part — fed as raw bytes.
//
// Log entry input:  "BDP:LOG-COORD-v2" + ":" + projectId_utf8 + ":" + seq_u64_be8
// Vault input:      "BDP:VAULT-COORD-v2" + ":" + projectId_utf8
//
// Validation: projectId must be non-empty. Colons are allowed (domain labels
// prevent cross-function collisions), but empty projectId silently produces a
// shared coordinate namespace and is rejected as a developer error.

import { hexToBytes, bytesToHex, hmacSha256 } from "./keys.js";
import { ZiplogError } from "./error.js";

const ENC = new TextEncoder();
const COLON = new Uint8Array([0x3a]); // ":"

const DOMAIN_VAULT    = ENC.encode("BDP:VAULT-COORD-v2");
const DOMAIN_FOLD     = ENC.encode("BDP:FOLD-COORD-v2");
const DOMAIN_LOG      = ENC.encode("BDP:LOG-COORD-v2");
const DOMAIN_MANIFEST = ENC.encode("BDP:MANIFEST-COORD-v2");
const DOMAIN_INVITE   = ENC.encode("BDP:INVITE-COORD-v2");

/** Concatenate multiple Uint8Array parts into one. */
function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** Encode u64 as 8-byte big-endian (matching Rust's sequence.to_be_bytes()). */
function u64ToBe8(n: number | bigint): Uint8Array {
  // Encode as 8-byte big-endian, matching Rust's u64::to_be_bytes().
  const buf = new Uint8Array(8);
  let val = BigInt(n);
  for (let i = 7; i >= 0; i--) {
    buf[i] = Number(val & 0xffn);
    val >>= 8n;
  }
  return buf;
}

async function hmacCoord(wkBytes: Uint8Array, ...parts: Uint8Array[]): Promise<string> {
  const data = concat(...parts);
  const tag = await hmacSha256(wkBytes, data);
  return bytesToHex(tag);
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Derive a log-entry coordinate.
 * HMAC-SHA256(WK, "BDP:LOG-COORD-v2" || ":" || projectId || ":" || seq_be8)
 */
export async function deriveLogCoord(
  writeKeyHex: string,
  projectId: string,
  sequence: number | bigint,
): Promise<string> {
  if (projectId.length === 0) throw new ZiplogError("INVALID_INPUT", "projectId must not be empty");
  const wk = hexToBytes(writeKeyHex);
  if (wk.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");
  return hmacCoord(
    wk,
    DOMAIN_LOG, COLON, ENC.encode(projectId), COLON, u64ToBe8(sequence),
  );
}

/**
 * Derive a vault coordinate.
 * HMAC-SHA256(WK, "BDP:VAULT-COORD-v2" || ":" || projectId)
 */
export async function deriveVaultCoord(
  writeKeyHex: string,
  projectId: string,
): Promise<string> {
  if (projectId.length === 0) throw new ZiplogError("INVALID_INPUT", "projectId must not be empty");
  const wk = hexToBytes(writeKeyHex);
  if (wk.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");
  return hmacCoord(wk, DOMAIN_VAULT, COLON, ENC.encode(projectId));
}

/**
 * Derive a fold coordinate.
 * HMAC-SHA256(WK, "BDP:FOLD-COORD-v2" || ":" || foldKey || ":" || vaultCoordBytes)
 */
export async function deriveFoldCoord(
  writeKeyHex: string,
  foldKey: string,
  vaultCoordHex: string,
): Promise<string> {
  const wk = hexToBytes(writeKeyHex);
  if (wk.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");
  if (foldKey.length === 0) throw new ZiplogError("INVALID_INPUT", "foldKey must not be empty");
  const vaultBytes = hexToBytes(vaultCoordHex);
  return hmacCoord(
    wk,
    DOMAIN_FOLD, COLON, ENC.encode(foldKey), COLON, vaultBytes,
  );
}

/**
 * Derive a manifest coordinate.
 * HMAC-SHA256(WK, "BDP:MANIFEST-COORD-v2" || ":" || channelKey)
 */
export async function deriveManifestCoord(
  writeKeyHex: string,
  channelKey: string,
): Promise<string> {
  const wk = hexToBytes(writeKeyHex);
  if (wk.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");
  if (channelKey.length === 0) throw new ZiplogError("INVALID_INPUT", "channelKey must not be empty");
  return hmacCoord(wk, DOMAIN_MANIFEST, COLON, ENC.encode(channelKey));
}

/**
 * Derive an invite coordinate.
 * HMAC-SHA256(WK, "BDP:INVITE-COORD-v2" || ":" || inviteKey || ":" || chanKey || ":" || namespace)
 */
export async function deriveInviteCoord(
  writeKeyHex: string,
  inviteKey: string,
  channelKey: string,
  namespace: string,
): Promise<string> {
  const wk = hexToBytes(writeKeyHex);
  if (wk.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "WriteKey must be 32 bytes");
  if (inviteKey.length === 0)  throw new ZiplogError("INVALID_INPUT", "inviteKey must not be empty");
  if (channelKey.length === 0) throw new ZiplogError("INVALID_INPUT", "channelKey must not be empty");
  if (namespace.length === 0)  throw new ZiplogError("INVALID_INPUT", "namespace must not be empty");
  return hmacCoord(
    wk,
    DOMAIN_INVITE, COLON, ENC.encode(inviteKey),
    COLON, ENC.encode(channelKey),
    COLON, ENC.encode(namespace),
  );
}

// Export u64ToBe8 for use in compat tests
export { u64ToBe8, hexToBytes as _hexToBytes };
