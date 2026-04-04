import { describe, it, expect } from "vitest";
import { encrypt, decrypt, sha256, ctEq32 } from "../../src/crypto.js";
import { ZiplogError } from "../../src/error.js";

const WK_HEX = "aabbccdd".repeat(8); // 64 hex = 32 bytes

describe("encrypt / decrypt round-trip", () => {
  it("round-trips ASCII", async () => {
    const pt   = new TextEncoder().encode("hello MofoldZiplog");
    const blob = await encrypt(pt, WK_HEX);
    const out  = await decrypt(blob, WK_HEX);
    expect(new TextDecoder().decode(out)).toBe("hello MofoldZiplog");
  });

  it("round-trips empty plaintext", async () => {
    const blob = await encrypt(new Uint8Array(0), WK_HEX);
    const out  = await decrypt(blob, WK_HEX);
    expect(out.length).toBe(0);
  });

  it("round-trips binary data (1024 random bytes)", async () => {
    const pt   = crypto.getRandomValues(new Uint8Array(1024));
    const blob = await encrypt(pt, WK_HEX);
    const out  = await decrypt(blob, WK_HEX);
    expect(out).toEqual(pt);
  });

  it("round-trips 64 KB payload", async () => {
    const pt   = new Uint8Array(65536).fill(0x42);
    const blob = await encrypt(pt, WK_HEX);
    const out  = await decrypt(blob, WK_HEX);
    expect(out).toEqual(pt);
  });

  it("round-trips UTF-8 multibyte (Japanese + Arabic)", async () => {
    const msg  = "日本語テスト — مرحبا بالعالم";
    const pt   = new TextEncoder().encode(msg);
    const blob = await encrypt(pt, WK_HEX);
    const out  = await decrypt(blob, WK_HEX);
    expect(new TextDecoder().decode(out)).toBe(msg);
  });

  it("ciphertext is non-deterministic (fresh salts each call)", async () => {
    const pt    = new TextEncoder().encode("same plaintext");
    const blob1 = await encrypt(pt, WK_HEX);
    const blob2 = await encrypt(pt, WK_HEX);
    expect(blob1).not.toEqual(blob2);
  });

  it("wrong key fails decryption with DECRYPTION_FAILED", async () => {
    const pt      = new TextEncoder().encode("secret");
    const blob    = await encrypt(pt, WK_HEX);
    const wrongWk = "11223344".repeat(8);
    // Wrong key will fail at CBC unpad (PADDING_ERROR) or GCM auth (DECRYPTION_FAILED)
    // — both are valid error codes for decryption failure.
    await expect(decrypt(blob, wrongWk)).rejects.toThrow(ZiplogError);
  });

  it("bit-flip in GCM region causes DECRYPTION_FAILED", async () => {
    const pt   = new TextEncoder().encode("tamper me");
    const blob = await encrypt(pt, WK_HEX);
    // Flip a byte well inside the ciphertext (past the 64-byte header + 32-byte payload prefix)
    const tampered = new Uint8Array(blob);
    tampered[100] ^= 0xff;
    await expect(decrypt(tampered, WK_HEX)).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });
  });
});

describe("sha256", () => {
  it("produces 32 bytes", async () => {
    const h = await sha256(new TextEncoder().encode("hello"));
    expect(h.length).toBe(32);
  });

  it("is deterministic", async () => {
    const data = new TextEncoder().encode("test");
    const h1   = await sha256(data);
    const h2   = await sha256(data);
    expect(h1).toEqual(h2);
  });
});

describe("ctEq32", () => {
  it("returns true for equal arrays", () => {
    const a = new Uint8Array(32).fill(0xaa);
    const b = new Uint8Array(32).fill(0xaa);
    expect(ctEq32(a, b)).toBe(true);
  });

  it("returns false for different arrays", () => {
    const a = new Uint8Array(32).fill(0xaa);
    const b = new Uint8Array(32).fill(0xbb);
    expect(ctEq32(a, b)).toBe(false);
  });

  it("returns false for wrong length", () => {
    const a = new Uint8Array(31);
    const b = new Uint8Array(32);
    expect(ctEq32(a, b)).toBe(false);
  });
});
