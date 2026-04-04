import { describe, it, expect } from "vitest";
import { deriveReadKey, deriveWriteKey, deriveKeyHierarchy } from "../../src/keys.js";

// Fixed PMK for deterministic tests (matches Rust [0x42; 32])
const PMK_42 = "42".repeat(32);

describe("Key hierarchy", () => {
  it("deriveReadKey is deterministic", async () => {
    const rk1 = await deriveReadKey(PMK_42);
    const rk2 = await deriveReadKey(PMK_42);
    expect(rk1).toBe(rk2);
    expect(rk1).toHaveLength(64);
  });

  it("deriveWriteKey is deterministic", async () => {
    const wk1 = await deriveWriteKey(PMK_42);
    const wk2 = await deriveWriteKey(PMK_42);
    expect(wk1).toBe(wk2);
    expect(wk1).toHaveLength(64);
  });

  it("RK and WK are distinct", async () => {
    const rk = await deriveReadKey(PMK_42);
    const wk = await deriveWriteKey(PMK_42);
    expect(rk).not.toBe(wk);
  });

  it("different PMKs produce different keys", async () => {
    const pmk1 = "01".repeat(32);
    const pmk2 = "02".repeat(32);
    const wk1  = await deriveWriteKey(pmk1);
    const wk2  = await deriveWriteKey(pmk2);
    expect(wk1).not.toBe(wk2);
  });

  it("deriveKeyHierarchy returns both keys", async () => {
    const h = await deriveKeyHierarchy(PMK_42);
    expect(h.readKey).toHaveLength(64);
    expect(h.writeKey).toHaveLength(64);
    expect(h.readKey).not.toBe(h.writeKey);
  });

  it("rejects PMK shorter than 32 bytes", async () => {
    await expect(deriveReadKey("aabb")).rejects.toThrow();
  });

  it("rejects invalid hex", async () => {
    await expect(deriveReadKey("zz".repeat(32))).rejects.toThrow();
  });
});
