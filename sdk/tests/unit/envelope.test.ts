import { describe, it, expect } from "vitest";
import {
  packEnvelope,
  unpackEnvelope,
  BlobType,
  ENVELOPE_SIZE,
  PROTOCOL_VERSION,
} from "../../src/envelope.js";
import { ZiplogError } from "../../src/error.js";

const ADMIN_HASH = new Uint8Array(32).fill(0xaa);
const SALT1      = new Uint8Array(16).fill(0xbb);
const IV1        = new Uint8Array(12).fill(0xcc);
const PAYLOAD    = new Uint8Array(64).fill(0xdd);

describe("packEnvelope", () => {
  it("produces correct total length", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob.length).toBe(ENVELOPE_SIZE + PAYLOAD.length);
  });

  it("byte 0 is protocol version 0x02", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob[0]).toBe(PROTOCOL_VERSION);
  });

  it("byte 1 is blob type LOG=0x05", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob[1]).toBe(0x05);
  });

  it("bytes 2-33 are admin_hash", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob.slice(2, 34)).toEqual(ADMIN_HASH);
  });

  it("bytes 34-49 are salt1", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob.slice(34, 50)).toEqual(SALT1);
  });

  it("bytes 50-61 are iv1", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob.slice(50, 62)).toEqual(IV1);
  });

  it("bytes 62-63 are payload length big-endian", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    const len  = (blob[62] << 8) | blob[63];
    expect(len).toBe(PAYLOAD.length);
  });

  it("bytes 64+ are payload", () => {
    const blob = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    expect(blob.slice(64)).toEqual(PAYLOAD);
  });

  it("all blob types encode correctly", () => {
    for (const [name, val] of Object.entries(BlobType)) {
      const blob = packEnvelope({ blobType: val as number, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
      expect(blob[1]).toBe(val);
    }
  });
});

describe("unpackEnvelope", () => {
  it("round-trips correctly", () => {
    const blob    = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    const parsed  = unpackEnvelope(blob);
    expect(parsed.version).toBe(PROTOCOL_VERSION);
    expect(parsed.blobType).toBe(BlobType.LOG);
    expect(parsed.adminHash).toEqual(ADMIN_HASH);
    expect(parsed.salt1).toEqual(SALT1);
    expect(parsed.iv1).toEqual(IV1);
    expect(parsed.payload).toEqual(PAYLOAD);
    expect(parsed.isOpenWrite).toBe(false);
  });

  it("detects open-write (zero admin hash)", () => {
    const openHash = new Uint8Array(32);
    const blob     = packEnvelope({ blobType: BlobType.LOG, adminHash: openHash, salt1: SALT1, iv1: IV1, payload: PAYLOAD });
    const parsed   = unpackEnvelope(blob);
    expect(parsed.isOpenWrite).toBe(true);
  });

  it("throws on blob smaller than ENVELOPE_SIZE", () => {
    const err = (() => { try { unpackEnvelope(new Uint8Array(10)); } catch(e) { return e; } })();
    expect(err).toBeInstanceOf(ZiplogError);
    expect((err as ZiplogError).code).toBe("ENVELOPE_TOO_SMALL");
  });

  it("uses sentinel 0 for payloads > 65535", () => {
    const bigPayload = new Uint8Array(70000).fill(0xee);
    const blob  = packEnvelope({ blobType: BlobType.LOG, adminHash: ADMIN_HASH, salt1: SALT1, iv1: IV1, payload: bigPayload });
    expect(blob[62]).toBe(0);
    expect(blob[63]).toBe(0);
    const parsed = unpackEnvelope(blob);
    expect(parsed.payload.length).toBe(bigPayload.length);
  });
});
