// sdk/src/envelope.ts — BDP v2 64-byte envelope header
//
// Rust equivalent: crates/mofold-core/src/envelope.rs
//
// Wire layout:
//   Byte  0      : version (0x02)
//   Byte  1      : blob_type
//   Bytes 2-33   : admin_hash  [32 bytes] SHA-256(adminToken) or all zeros
//   Bytes 34-49  : salt1       [16 bytes] GCM KDF salt
//   Bytes 50-61  : iv1         [12 bytes] GCM IV
//   Bytes 62-63  : payload_len u16 big-endian (0 = read to end)
//   Bytes 64+    : salt2[16] + iv2[16] + AES-CBC(AES-GCM(plaintext))

import { ZiplogError } from "./error.js";

export const ENVELOPE_SIZE   = 64;
export const PROTOCOL_VERSION = 0x02;

export const BlobType = {
  VAULT:  0x01,
  FOLD:   0x02,
  ROOM:   0x03,
  INVITE: 0x04,
  LOG:    0x05,
} as const;
export type BlobTypeValue = (typeof BlobType)[keyof typeof BlobType];

export interface EnvelopeOpts {
  blobType:  BlobTypeValue;
  adminHash: Uint8Array;   // 32 bytes; all zeros = open-write
  salt1:     Uint8Array;   // 16 bytes
  iv1:       Uint8Array;   // 12 bytes
  payload:   Uint8Array;   // salt2[16] + iv2[16] + cbc_ciphertext
}

export interface EnvelopeParsed {
  version:    number;
  blobType:   number;
  adminHash:  Uint8Array;  // 32 bytes
  salt1:      Uint8Array;  // 16 bytes
  iv1:        Uint8Array;  // 12 bytes
  payloadLen: number;      // raw field value (0 = sentinel for >65535)
  payload:    Uint8Array;  // the actual payload bytes
  isOpenWrite: boolean;    // true when adminHash is all zeros
}

/** Pack a full BDP v2 blob: 64-byte header + encrypted payload. */
export function packEnvelope(opts: EnvelopeOpts): Uint8Array {
  if (opts.adminHash.length !== 32) throw new ZiplogError("INVALID_KEY_LENGTH", "adminHash must be 32 bytes");
  if (opts.salt1.length !== 16)     throw new ZiplogError("INVALID_KEY_LENGTH", "salt1 must be 16 bytes");
  if (opts.iv1.length !== 12)       throw new ZiplogError("INVALID_KEY_LENGTH", "iv1 must be 12 bytes");

  // Use 0 sentinel for payloads > 65535 (mirrors Rust envelope.rs)
  const payloadLen = opts.payload.length > 0xffff ? 0 : opts.payload.length;

  const blob = new Uint8Array(ENVELOPE_SIZE + opts.payload.length);
  blob[0] = PROTOCOL_VERSION;
  blob[1] = opts.blobType;
  blob.set(opts.adminHash, 2);   // bytes 2-33
  blob.set(opts.salt1, 34);      // bytes 34-49
  blob.set(opts.iv1, 50);        // bytes 50-61
  blob[62] = (payloadLen >> 8) & 0xff;
  blob[63] = payloadLen & 0xff;
  blob.set(opts.payload, 64);    // bytes 64+

  return blob;
}

/** Unpack a raw BDP v2 blob into header fields + payload slice. */
export function unpackEnvelope(blob: Uint8Array): EnvelopeParsed {
  if (blob.length < ENVELOPE_SIZE) {
    throw new ZiplogError(
      "ENVELOPE_TOO_SMALL",
      `Blob is ${blob.length} bytes; minimum is ${ENVELOPE_SIZE}`,
    );
  }

  const version   = blob[0];
  const blobType  = blob[1];
  const adminHash = blob.slice(2, 34);
  const salt1     = blob.slice(34, 50);
  const iv1       = blob.slice(50, 62);
  const payloadLen = (blob[62] << 8) | blob[63];

  let payload: Uint8Array;
  if (payloadLen === 0) {
    // Sentinel: read to end of blob
    payload = blob.slice(ENVELOPE_SIZE);
  } else {
    const end = ENVELOPE_SIZE + payloadLen;
    if (end > blob.length) {
      throw new ZiplogError(
        "ENVELOPE_TOO_SMALL",
        `payload_len=${payloadLen} but blob only has ${blob.length - ENVELOPE_SIZE} bytes after header`,
      );
    }
    payload = blob.slice(ENVELOPE_SIZE, end);
  }

  const isOpenWrite = adminHash.every((b) => b === 0);

  return { version, blobType, adminHash, salt1, iv1, payloadLen, payload, isOpenWrite };
}
