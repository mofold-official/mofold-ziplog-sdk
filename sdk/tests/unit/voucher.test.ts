import { describe, it, expect } from "vitest";
import { issueVoucher, verifyVoucher } from "../../src/voucher.js";
import { ZiplogError } from "../../src/error.js";

const SECRET = "unit-test-secret";
const NOW    = 1_700_000_000;

const FREE_CLAIMS = {
  voucher_id:     "v1",
  tier:           "FREE" as const,
  issued_at:      NOW,
  expires_at:     NOW + 7 * 24 * 3600,
  quota_bytes:    10 * 1024 * 1024,
  rate_limit_rps: 5,
};

const PAID_CLAIMS = {
  voucher_id:     "paid-001",
  tier:           "PAID" as const,
  issued_at:      NOW,
  expires_at:     NOW + 365 * 24 * 3600,
  quota_bytes:    0,
  rate_limit_rps: 500,
};

describe("Voucher issue + verify", () => {
  it("issue and verify FREE voucher", async () => {
    const token  = await issueVoucher(FREE_CLAIMS, SECRET);
    expect(token).toMatch(/^FREE-/);
    const claims = await verifyVoucher(token, SECRET, NOW + 100);
    expect(claims.voucher_id).toBe("v1");
    expect(claims.tier).toBe("FREE");
    expect(claims.rate_limit_rps).toBe(5);
  });

  it("issue and verify PAID voucher", async () => {
    const token  = await issueVoucher(PAID_CLAIMS, SECRET);
    expect(token).toMatch(/^PAID-/);
    const claims = await verifyVoucher(token, SECRET, NOW + 100);
    expect(claims.tier).toBe("PAID");
    expect(claims.rate_limit_rps).toBe(500);
  });

  it("rejects expired voucher with VOUCHER_EXPIRED", async () => {
    const token = await issueVoucher(FREE_CLAIMS, SECRET);
    await expect(verifyVoucher(token, SECRET, NOW + 999_999_999))
      .rejects.toMatchObject({ code: "VOUCHER_EXPIRED" });
  });

  it("rejects tampered HMAC with HMAC_MISMATCH", async () => {
    const token    = await issueVoucher(FREE_CLAIMS, SECRET);
    const dot      = token.lastIndexOf(".");
    const badToken = token.slice(0, dot + 1) + "0".repeat(64);
    await expect(verifyVoucher(badToken, SECRET, NOW + 100))
      .rejects.toMatchObject({ code: "HMAC_MISMATCH" });
  });

  it("rejects wrong secret with HMAC_MISMATCH", async () => {
    const token = await issueVoucher(FREE_CLAIMS, SECRET);
    await expect(verifyVoucher(token, "wrong-secret", NOW + 100))
      .rejects.toMatchObject({ code: "HMAC_MISMATCH" });
  });

  it("rejects FREE RPS exceeding tier max at issue time", async () => {
    // SDK validates rate_limit_rps at issueVoucher() for immediate developer feedback.
    // Tokens with out-of-spec RPS are rejected before they can be distributed.
    await expect(issueVoucher({ ...FREE_CLAIMS, rate_limit_rps: 1000 }, SECRET))
      .rejects.toMatchObject({ code: "VOUCHER_INVALID" });
  });

  it("rejects FREE quota exceeding 50 MB", async () => {
    await expect(issueVoucher({ ...FREE_CLAIMS, quota_bytes: 100 * 1024 * 1024 }, SECRET))
      .rejects.toThrow(ZiplogError);
  });

  it("token is deterministic given same claims + secret", async () => {
    const t1 = await issueVoucher(FREE_CLAIMS, SECRET);
    const t2 = await issueVoucher(FREE_CLAIMS, SECRET);
    expect(t1).toBe(t2);
  });
});
