// sdk/src/client.ts — MofoldZiplog Gateway HTTP client
//
// Authorization header format (from agent.rs):
//   Ziplog WK.<64-hex-chars>   (for writes)
//   Ziplog RK.<64-hex-chars>   (for reads)
//
// All requests: POST /ingest, Content-Type: application/json
// Body: { action, coordinate, data?, voucher, admin_token?, coordinates?, entries? }

import { ZiplogError } from "./error.js";
import { encrypt, decrypt, sha256 } from "./crypto.js";
import { deriveLogCoord } from "./coordinate.js";
import { hexToBytes, bytesToHex } from "./keys.js";

function base64Encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function base64Decode(b64: string): Uint8Array {
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    throw new ZiplogError("INVALID_BASE64", "Could not decode base64 response data");
  }
}

export interface GatewayClientOptions {
  gatewayUrl: string;
  writeKey?:  string;  // 64-char hex WK
  readKey?:   string;  // 64-char hex RK
  voucher:    string;  // signed voucher token
}

interface GatewayResponse {
  success: boolean;
  data?:   string;
  error?:  string;
  results?: Record<string, string>;
  written?: number;
}

export class GatewayClient {
  private readonly gatewayUrl: string;
  private readonly writeKey?: string;
  private readonly readKey?: string;
  private readonly voucher: string;

  constructor(opts: GatewayClientOptions) {
    this.gatewayUrl = opts.gatewayUrl.replace(/\/$/, "");
    this.writeKey   = opts.writeKey;
    this.readKey    = opts.readKey;
    this.voucher    = opts.voucher;
  }

  private async post(auth: string, body: Record<string, unknown>): Promise<GatewayResponse> {
    let resp: Response;
    try {
      resp = await fetch(`${this.gatewayUrl}/ingest`, {
        method:  "POST",
        headers: {
          "Content-Type":  "application/json",
          "Authorization": auth,
        },
        body: JSON.stringify(body),
      });
    } catch (e) {
      throw new ZiplogError("NETWORK_ERROR", `Gateway request failed: ${String(e)}`, e);
    }
    const json = await resp.json() as GatewayResponse;
    return json;
  }

  private wkAuth(): string {
    if (!this.writeKey) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for this operation");
    return `Ziplog WK.${this.writeKey}`;
  }

  private rkAuth(): string {
    if (!this.readKey) throw new ZiplogError("GATEWAY_ERROR", "ReadKey required for this operation");
    return `Ziplog RK.${this.readKey}`;
  }

  /**
   * Encrypt plaintext and PUT it to the Gateway at the given coordinate.
   */
  async put(
    projectId:  string,
    sequence:   number | bigint,
    plaintext:  Uint8Array,
  ): Promise<void> {
    if (!this.writeKey) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for put");

    const blob       = await encrypt(plaintext, this.writeKey);
    const coordHex   = await deriveLogCoord(this.writeKey, projectId, sequence);
    const blobB64    = base64Encode(blob);

    // admin_token = hex(WK_bytes) — Gateway checks SHA-256(token) against admin_hash
    const adminToken = this.writeKey;

    const result = await this.post(this.wkAuth(), {
      action:      "put",
      coordinate:  coordHex,
      data:        blobB64,
      admin_token: adminToken,
      voucher:     this.voucher,
    });
    if (!result.success) {
      throw new ZiplogError("GATEWAY_ERROR", result.error ?? "Gateway PUT failed");
    }
  }

  /**
   * GET a stored blob and decrypt it. Returns decrypted bytes.
   * Requires readKey for auth and writeKey for decryption.
   */
  async get(
    projectId: string,
    sequence:  number | bigint,
    writeKey?: string,
  ): Promise<Uint8Array> {
    const wk         = writeKey ?? this.writeKey;
    if (!wk) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for decryption");
    const coordHex   = await deriveLogCoord(wk, projectId, sequence);

    const result = await this.post(this.rkAuth(), {
      action:     "get",
      coordinate: coordHex,
      voucher:    this.voucher,
    });
    if (!result.success || !result.data) {
      throw new ZiplogError("GATEWAY_ERROR", result.error ?? "Entry not found");
    }
    return decrypt(base64Decode(result.data), wk);
  }

  /**
   * Retrieve + delete (burn-on-read) and decrypt.
   */
  async getBurn(
    projectId: string,
    sequence:  number | bigint,
    writeKey?: string,
  ): Promise<Uint8Array> {
    const wk       = writeKey ?? this.writeKey;
    if (!wk) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for decryption");
    const coordHex = await deriveLogCoord(wk, projectId, sequence);

    const result = await this.post(this.rkAuth(), {
      action:     "get-burn",
      coordinate: coordHex,
      voucher:    this.voucher,
    });
    if (!result.success || !result.data) {
      throw new ZiplogError("GATEWAY_ERROR", result.error ?? "Entry not found");
    }
    return decrypt(base64Decode(result.data), wk);
  }

  /**
   * Batch GET entries for a sequence range [from, to] inclusive.
   * Returns a Map from sequence number to decrypted plaintext.
   * Missing entries are absent from the Map.
   */
  async batchGet(
    projectId: string,
    from:      number | bigint,
    to:        number | bigint,
    writeKey?: string,
  ): Promise<Map<number, Uint8Array>> {
    const wk = writeKey ?? this.writeKey;
    if (!wk) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for decryption");

    const fromN = Number(from);
    const toN   = Number(to);
    const BATCH = 50;
    const output = new Map<number, Uint8Array>();

    for (let start = fromN; start <= toN; start += BATCH) {
      const end   = Math.min(start + BATCH - 1, toN);
      const seqs  = Array.from({ length: end - start + 1 }, (_, i) => start + i);
      const coords = await Promise.all(seqs.map((seq) => deriveLogCoord(wk, projectId, seq)));

      const result = await this.post(this.rkAuth(), {
        action:      "batch-get",
        coordinates: coords,
        voucher:     this.voucher,
      });
      if (!result.success) {
        throw new ZiplogError("GATEWAY_ERROR", result.error ?? "Batch GET failed");
      }
      const results = result.results ?? {};
      await Promise.all(
        seqs.map(async (seq, i) => {
          const b64 = results[coords[i]];
          if (b64 !== undefined) {
            const plaintext = await decrypt(base64Decode(b64), wk);
            output.set(seq, plaintext);
          }
        }),
      );
    }
    return output;
  }

  /**
   * Delete a stored entry (requires WriteKey, which serves as admin token).
   */
  async delete(
    projectId: string,
    sequence:  number | bigint,
    writeKey?: string,
  ): Promise<void> {
    const wk       = writeKey ?? this.writeKey;
    if (!wk) throw new ZiplogError("GATEWAY_ERROR", "WriteKey required for delete");
    const coordHex = await deriveLogCoord(wk, projectId, sequence);

    const result = await this.post(this.wkAuth(), {
      action:      "delete",
      coordinate:  coordHex,
      admin_token: wk,
      voucher:     this.voucher,
    });
    if (!result.success) {
      throw new ZiplogError("GATEWAY_ERROR", result.error ?? "Gateway DELETE failed");
    }
  }
}
