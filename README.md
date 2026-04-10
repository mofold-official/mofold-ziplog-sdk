# @mofold/ziplog-sdk

**TypeScript SDK for MofoldZiplog — Binary Desert Protocol v2**

The official TypeScript/JavaScript client for the MofoldZiplog gateway.
Encrypt, store, and retrieve data with zero-knowledge guarantees — your
data is encrypted client-side before it ever leaves your application.

[![npm version](https://img.shields.io/npm/v/@mofold/ziplog-sdk)](https://www.npmjs.com/package/@mofold/ziplog-sdk)

---

## How It Works

```
Your app                  SDK                      Gateway              R2
   │                       │                          │                  │
   │  client.put(data)     │                          │                  │
   │──────────────────────>│                          │                  │
   │                       │ encrypt(data, WK)        │                  │
   │                       │ derive coordinate        │                  │
   │                       │──── POST /ingest ───────>│                  │
   │                       │     encrypted blob       │ store blob       │
   │                       │                          │─────────────────>│
   │                       │     { success: true }    │                  │
   │<──────────────────────│                          │                  │
```

The gateway only ever stores encrypted blobs — it cannot read your data,
and it cannot link stored blobs to your identity.

---

## Prerequisites

- Node.js ≥ 18
- A **voucher token** from [mofold.com](https://mofold.com)
- A **WriteKey (WK)** and **ReadKey (RK)** generated with the `ziplog` CLI

### Getting your keys

Install the `ziplog` CLI from [github.com/mofold-official/mofold-ziplog](https://github.com/mofold-official/mofold-ziplog) and run:

```bash
ziplog init \
  --project-id "my-project" \
  --passphrase "your-strong-passphrase"

# Outputs:
#   READ KEY  (RK): 99da...   ← set as MOFOLD_READ_KEY
#   WRITE KEY (WK): 59b1...   ← set as MOFOLD_WRITE_KEY
#   .ziplog-pmk               ← keep this file offline
```

---

## Installation

```bash
npm install @mofold/ziplog-sdk
```

---

## Quick Start

```typescript
import { GatewayClient } from "@mofold/ziplog-sdk";

const client = new GatewayClient({
  gatewayUrl: "https://mofold-ziplog-gateway.mofold-official.workers.dev",
  writeKey:   process.env.MOFOLD_WRITE_KEY,   // 64-char hex WK
  readKey:    process.env.MOFOLD_READ_KEY,    // 64-char hex RK
  voucher:    process.env.MOFOLD_VOUCHER,     // FREE-eyJ... or PAID-eyJ...
});

// Write encrypted data
const payload = new TextEncoder().encode("hello world");
await client.put("my-project", 1, payload);

// Read and decrypt
const result = await client.get("my-project", 1);
console.log(new TextDecoder().decode(result)); // "hello world"
```

### Environment variables (.env)

```bash
MOFOLD_GATEWAY=https://mofold-ziplog-gateway.mofold-official.workers.dev
MOFOLD_WRITE_KEY=59b1...    # from ziplog init
MOFOLD_READ_KEY=99da...     # from ziplog init
MOFOLD_VOUCHER=<token>      # from your mofold.com dashboard
```

For information on available plans and how to obtain a voucher token,
visit **https://mofold.com**.

---

## API Reference

### `GatewayClient`

```typescript
const client = new GatewayClient({
  gatewayUrl: string;   // Gateway URL
  writeKey?:  string;   // 64-char hex WriteKey (required for put/delete)
  readKey?:   string;   // 64-char hex ReadKey  (required for get/batch-get)
  voucher:    string;   // Signed voucher token from mofold.com
});
```

---

#### `client.put(projectId, sequence, plaintext)`

Encrypt and store a blob at the given project + sequence coordinate.

```typescript
await client.put(
  "my-project",           // string  — your project ID
  1,                      // number  — sequence number (0, 1, 2, ...)
  new TextEncoder().encode("my data")  // Uint8Array — plaintext
);
```

Requires `writeKey`.

---

#### `client.get(projectId, sequence, writeKey?)`

Retrieve and decrypt a blob.

```typescript
const data = await client.get("my-project", 1);
console.log(new TextDecoder().decode(data));
```

Requires `readKey` for auth. Uses `writeKey` for decryption (passed in
constructor or as third argument).

---

#### `client.getBurn(projectId, sequence, writeKey?)`

Retrieve + delete atomically (burn-on-read). The blob is deleted from
storage in the same operation — it cannot be read again.

```typescript
const secret = await client.getBurn("my-project", 42);
// blob is now permanently deleted
```

Useful for one-time secrets, invite tokens, or temporary credentials.

---

#### `client.batchGet(projectId, from, to, writeKey?)`

Retrieve and decrypt a range of entries in a single gateway round trip.
Returns a `Map<number, Uint8Array>` of sequence → plaintext.
Missing entries are absent from the map.

```typescript
const entries = await client.batchGet("my-project", 100, 149);

for (const [seq, data] of entries) {
  console.log(seq, new TextDecoder().decode(data));
}
```

Batches internally in groups of 50. Requires `readKey`.

---

#### `client.delete(projectId, sequence, writeKey?)`

Delete a stored entry. Requires `writeKey` (serves as admin token).

```typescript
await client.delete("my-project", 1);
```

---

## Low-Level Crypto API

These functions are exported for advanced use cases — building your own
client, verifying compatibility, or implementing BDP in another language.

```typescript
import {
  deriveReadKey,
  deriveWriteKey,
  deriveKeyHierarchy,
  deriveLogCoord,
  deriveVaultCoord,
  deriveFoldCoord,
  deriveManifestCoord,
  deriveInviteCoord,
  packEnvelope,
  unpackEnvelope,
  encrypt,
  decrypt,
  sha256,
  ctEq32,
  issueVoucher,
  verifyVoucher,
  BlobType,
  ENVELOPE_SIZE,
  PROTOCOL_VERSION,
  ZiplogError,
} from "@mofold/ziplog-sdk";
```

### Key derivation

```typescript
import { deriveKeyHierarchy } from "@mofold/ziplog-sdk";

// Derive RK and WK from a Project Master Key hex string
const { readKey, writeKey } = await deriveKeyHierarchy(pmkHex);
```

### Coordinate derivation

```typescript
import { deriveLogCoord } from "@mofold/ziplog-sdk";

// Derive the storage coordinate for a log entry
const coord = await deriveLogCoord(writeKeyHex, "my-project", 42);
// Returns 64-char hex string
```

### Envelope format

```typescript
import { packEnvelope, unpackEnvelope, BlobType } from "@mofold/ziplog-sdk";

// Pack a 64-byte BDP envelope header + payload
const blob = packEnvelope({
  type:      BlobType.LOG,
  adminHash: new Uint8Array(32),
  salt:      crypto.getRandomValues(new Uint8Array(16)),
  iv:        crypto.getRandomValues(new Uint8Array(12)),
}, payload);

// Unpack
const { header, payload } = unpackEnvelope(blob);
```

### Voucher operations

```typescript
import { issueVoucher, verifyVoucher } from "@mofold/ziplog-sdk";

// Issue a signed voucher token
const { token } = await issueVoucher({
  voucher_id:     "abc123",
  tier:           "FREE",
  issued_at:      Math.floor(Date.now() / 1000),
  expires_at:     Math.floor(Date.now() / 1000) + 720 * 3600,
  quota_bytes:    50 * 1024 * 1024,
  rate_limit_rps: 5,
}, voucherSecret);

// Verify a voucher token
const claims = await verifyVoucher(token, voucherSecret, Date.now() / 1000);
```

---

## Error Handling

All methods throw `ZiplogError` on failure:

```typescript
import { ZiplogError } from "@mofold/ziplog-sdk";

try {
  await client.put("my-project", 1, data);
} catch (err) {
  if (err instanceof ZiplogError) {
    console.error(err.code);    // e.g. "GATEWAY_ERROR", "NETWORK_ERROR"
    console.error(err.message);
  }
}
```

### Error codes

| Code | Description |
|---|---|
| `GATEWAY_ERROR` | Gateway returned a non-success response |
| `NETWORK_ERROR` | Request failed (network unreachable, timeout) |
| `INVALID_BASE64` | Could not decode a base64 response |
| `DECRYPTION_FAILED` | Blob could not be decrypted (wrong key or tampered) |

---

## Compatibility

The SDK is wire-compatible with the Rust `mofold-core` reference implementation.
The full cross-language compatibility test suite is in `tests/compat/`.

| Environment | Support |
|---|---|
| Node.js ≥ 18 | ✅ |
| Modern browsers (Web Crypto API) | ✅ |
| Cloudflare Workers | ✅ |
| Deno | ✅ |
| Bun | ✅ |

---

## Related

- **Core engine + CLI (Rust):** [github.com/mofold-official/mofold-ziplog](https://github.com/mofold-official/mofold-ziplog)
- **Managed gateway + dashboard:** [mofold.com](https://mofold.com)
- **Protocol specification:** [BDP v2 spec](https://github.com/mofold-official/mofold-ziplog/blob/main/docs/PROTOCOL.md)

---

## License

MIT
