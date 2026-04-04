// sdk/src/error.ts — typed error for all SDK operations

export type ZiplogErrorCode =
  | "ENVELOPE_TOO_SMALL"
  | "INVALID_BLOB_TYPE"
  | "INVALID_KEY_LENGTH"
  | "INVALID_HEX"
  | "INVALID_BASE64"
  | "INVALID_INPUT"
  | "DECRYPTION_FAILED"
  | "HMAC_MISMATCH"
  | "VOUCHER_EXPIRED"
  | "VOUCHER_INVALID"
  | "PADDING_ERROR"
  | "GATEWAY_ERROR"
  | "NETWORK_ERROR";

export class ZiplogError extends Error {
  public readonly code: ZiplogErrorCode;

  constructor(code: ZiplogErrorCode, message: string, cause?: unknown) {
    super(message);
    this.name = "ZiplogError";
    this.code = code;
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}
