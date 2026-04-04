// sdk/src/voucher.ts — BDP v2 stateless HMAC-SHA256 voucher system
//
// Rust equivalent: crates/mofold-core/src/voucher.rs
//
// Token format: <TIER>-<URL_SAFE_NO_PAD_BASE64(JSON_CLAIMS)>.<HMAC_SHA256_HEX>
//
// HMAC input: the signing_input = "<TIER>-<CLAIMS_B64>" (before the dot)
// Claims JSON keys (exact, matching Rust serde field names):
//   voucher_id, tier ("FREE"|"PAID"), issued_at, expires_at, quota_bytes, rate_limit_rps
//
// Constant-time HMAC comparison: XOR accumulator on decoded hex bytes (mirrors ct_eq_32)

import { ZiplogError } from "./error.js";
import { ctEq32 } from "./crypto.js";

// Tier limits (must match Rust constants)
const FREE_MAX_RPS   = 5;
const FREE_MAX_BYTES = 50 * 1024 * 1024;
const PAID_MAX_RPS   = 500;
const FREE_MAX_LIFETIME_S = 30 * 24 * 3600;
const PAID_MAX_LIFETIME_S = 365 * 24 * 3600;

export type VoucherTier = "FREE" | "PAID";

export interface VoucherClaims {
  voucher_id:     string;
  tier:           VoucherTier;
  issued_at:      number;
  expires_at:     number;
  quota_bytes:    number;
  rate_limit_rps: number;
}

// ── URL-safe no-pad base64 ───────────────────────────────────────────────────

function toBase64UrlNoPad(data: Uint8Array): string {
  // Standard base64, then convert to URL-safe and strip padding
  let b64 = btoa(String.fromCharCode(...data));
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function fromBase64UrlNoPad(s: string): Uint8Array {
  // Restore padding
  const padded = s.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (padded.length % 4)) % 4;
  const b64 = padded + "=".repeat(pad);
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    throw new ZiplogError("INVALID_BASE64", "Invalid base64url in voucher token");
  }
}

// ── HMAC-SHA256 ──────────────────────────────────────────────────────────────

async function hmacSha256Hex(secret: string, data: string): Promise<string> {
  const enc     = new TextEncoder();
  const key     = await globalThis.crypto.subtle.importKey(
    "raw", enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const tag = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(data));
  return Array.from(new Uint8Array(tag)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes32(hex: string): Uint8Array | null {
  if (hex.length !== 64) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    const v = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (isNaN(v)) return null;
    out[i] = v;
  }
  return out;
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Issue a signed voucher token.
 * Mirrors Rust Voucher::issue().
 */
export async function issueVoucher(
  claims: VoucherClaims,
  serverSecret: string,
): Promise<string> {
  // Validate tier limits at issue time so callers get immediate feedback
  // rather than a VOUCHER_INVALID error later when the token is presented.
  const maxRps     = claims.tier === "FREE" ? FREE_MAX_RPS : PAID_MAX_RPS;
  const maxQuota   = claims.tier === "FREE" ? FREE_MAX_BYTES : Infinity;
  const maxLifetime = claims.tier === "FREE" ? FREE_MAX_LIFETIME_S : PAID_MAX_LIFETIME_S;

  if (claims.rate_limit_rps > maxRps) {
    throw new ZiplogError(
      "VOUCHER_INVALID",
      `rate_limit_rps ${claims.rate_limit_rps} exceeds ${claims.tier} tier max ${maxRps}`,
    );
  }
  if (claims.tier === "FREE" && claims.quota_bytes > maxQuota) {
    throw new ZiplogError(
      "VOUCHER_INVALID",
      `quota_bytes ${claims.quota_bytes} exceeds FREE tier max ${maxQuota}`,
    );
  }
  const lifetime = claims.expires_at - claims.issued_at;
  if (lifetime > maxLifetime) {
    throw new ZiplogError(
      "VOUCHER_INVALID",
      `lifetime ${lifetime}s exceeds ${claims.tier} tier max ${maxLifetime}s`,
    );
  }

  const claimsJson = JSON.stringify(claims);
  const claimsB64  = toBase64UrlNoPad(new TextEncoder().encode(claimsJson));
  const signingIn  = `${claims.tier}-${claimsB64}`;
  const hmacHex    = await hmacSha256Hex(serverSecret, signingIn);
  return `${signingIn}.${hmacHex}`;
}

/**
 * Verify a voucher token.
 * Mirrors Rust Voucher::verify().
 * Throws ZiplogError on any failure.
 */
export async function verifyVoucher(
  token: string,
  serverSecret: string,
  nowUnix: number,
): Promise<VoucherClaims> {
  const dotIdx = token.lastIndexOf(".");
  if (dotIdx === -1) throw new ZiplogError("VOUCHER_INVALID", "Missing '.' in voucher token");

  const signingIn  = token.slice(0, dotIdx);
  const provided   = token.slice(dotIdx + 1);
  const expected   = await hmacSha256Hex(serverSecret, signingIn);

  // Constant-time compare (mirrors Rust ct_eq_32 on decoded hex)
  const expBytes = hexToBytes32(expected);
  const proBytes = hexToBytes32(provided);
  if (!expBytes || !proBytes || !ctEq32(expBytes, proBytes)) {
    throw new ZiplogError("HMAC_MISMATCH", "Voucher HMAC verification failed");
  }

  // Decode claims
  const dashIdx = signingIn.indexOf("-");
  if (dashIdx === -1) throw new ZiplogError("VOUCHER_INVALID", "Missing tier prefix in token");
  const claimsB64  = signingIn.slice(dashIdx + 1);
  const claimsJson = fromBase64UrlNoPad(claimsB64);
  let claims: VoucherClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(claimsJson)) as VoucherClaims;
  } catch {
    throw new ZiplogError("VOUCHER_INVALID", "Could not parse voucher claims JSON");
  }

  // Expiry check
  if (nowUnix > claims.expires_at) {
    throw new ZiplogError("VOUCHER_EXPIRED", `Voucher expired at ${claims.expires_at}`);
  }

  // Tier limit re-validation (defence-in-depth — mirrors Gateway)
  const maxRps = claims.tier === "FREE" ? FREE_MAX_RPS : PAID_MAX_RPS;
  if (claims.rate_limit_rps > maxRps) {
    throw new ZiplogError(
      "VOUCHER_INVALID",
      `rate_limit_rps ${claims.rate_limit_rps} exceeds tier max ${maxRps}`,
    );
  }

  return claims;
}
