import { describe, it, expect } from "vitest";
import { deriveLogCoord, deriveVaultCoord, deriveFoldCoord } from "../../src/coordinate.js";

// WK derived from PMK [0x42;32] — pre-computed from Rust test_wk()
// We test internal consistency here; cross-runtime vs Rust is in compat tests
const WK_42 = "42".repeat(32); // placeholder — real WK computed in compat tests

describe("Coordinate derivation", () => {
  it("log coords are deterministic", async () => {
    const c1 = await deriveLogCoord(WK_42, "proj", 0);
    const c2 = await deriveLogCoord(WK_42, "proj", 0);
    expect(c1).toBe(c2);
    expect(c1).toHaveLength(64);
  });

  it("different sequences produce different coords", async () => {
    const c0 = await deriveLogCoord(WK_42, "proj", 0);
    const c1 = await deriveLogCoord(WK_42, "proj", 1);
    expect(c0).not.toBe(c1);
  });

  it("different projects produce different coords", async () => {
    const ca = await deriveLogCoord(WK_42, "alpha", 0);
    const cb = await deriveLogCoord(WK_42, "beta",  0);
    expect(ca).not.toBe(cb);
  });

  it("different WKs produce different coords", async () => {
    const wk1 = "01".repeat(32);
    const wk2 = "02".repeat(32);
    const c1  = await deriveLogCoord(wk1, "proj", 0);
    const c2  = await deriveLogCoord(wk2, "proj", 0);
    expect(c1).not.toBe(c2);
  });

  it("vault coord is deterministic", async () => {
    const v1 = await deriveVaultCoord(WK_42, "proj");
    const v2 = await deriveVaultCoord(WK_42, "proj");
    expect(v1).toBe(v2);
  });

  it("vault and log coords differ (domain separation)", async () => {
    const vault = await deriveVaultCoord(WK_42, "proj");
    const log   = await deriveLogCoord(WK_42, "proj", 0);
    expect(vault).not.toBe(log);
  });

  it("fold coord depends on vault coord", async () => {
    const vault1 = await deriveVaultCoord(WK_42, "proj-a");
    const vault2 = await deriveVaultCoord(WK_42, "proj-b");
    const fold1  = await deriveFoldCoord(WK_42, "same-key", vault1);
    const fold2  = await deriveFoldCoord(WK_42, "same-key", vault2);
    expect(fold1).not.toBe(fold2);
  });

  it("sequence 0 and MAX_SAFE_INTEGER produce different coords", async () => {
    const c0   = await deriveLogCoord(WK_42, "proj", 0);
    const cMax = await deriveLogCoord(WK_42, "proj", Number.MAX_SAFE_INTEGER);
    expect(c0).not.toBe(cMax);
  });

  it("throws on WK shorter than 32 bytes", async () => {
    await expect(deriveLogCoord("aabb", "proj", 0)).rejects.toThrow();
  });

  it("throws INVALID_INPUT on empty projectId", async () => {
    await expect(deriveLogCoord(WK_42, "", 0))
      .rejects.toMatchObject({ code: "INVALID_INPUT" });
  });

  it("throws INVALID_INPUT on empty projectId for vault coord", async () => {
    await expect(deriveVaultCoord(WK_42, ""))
      .rejects.toMatchObject({ code: "INVALID_INPUT" });
  });

  it("allows projectId with colons (domain labels prevent ambiguity)", async () => {
    // A colon in projectId is permitted — the distinct domain prefix
    // ("BDP:LOG-COORD-v2:" vs "BDP:VAULT-COORD-v2:") prevents cross-function
    // collisions. Different coord functions always produce different outputs
    // even for the same string arguments.
    await expect(deriveLogCoord(WK_42, "a:b", 0)).resolves.toHaveLength(64);
    const withColon    = await deriveLogCoord(WK_42, "a:b", 0);
    const withoutColon = await deriveLogCoord(WK_42, "ab",  0);
    expect(withColon).not.toBe(withoutColon);
  });
});
