// sdk/src/index.ts — @mofold/ziplog-sdk public API

// Error
export { ZiplogError } from "./error.js";
export type { ZiplogErrorCode } from "./error.js";

// Key hierarchy
export { deriveReadKey, deriveWriteKey, deriveKeyHierarchy } from "./keys.js";

// Coordinate derivation
export {
  deriveLogCoord,
  deriveVaultCoord,
  deriveFoldCoord,
  deriveManifestCoord,
  deriveInviteCoord,
} from "./coordinate.js";

// Envelope
export {
  packEnvelope,
  unpackEnvelope,
  BlobType,
  ENVELOPE_SIZE,
  PROTOCOL_VERSION,
} from "./envelope.js";
export type { EnvelopeOpts, EnvelopeParsed, BlobTypeValue } from "./envelope.js";

// Crypto
export { encrypt, decrypt, sha256, ctEq32 } from "./crypto.js";

// Voucher
export { issueVoucher, verifyVoucher } from "./voucher.js";
export type { VoucherClaims, VoucherTier } from "./voucher.js";

// Gateway client
export { GatewayClient } from "./client.js";
export type { GatewayClientOptions } from "./client.js";
