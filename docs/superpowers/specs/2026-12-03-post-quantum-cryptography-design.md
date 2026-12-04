# Post-quantum cryptography in `@adonis-agora/crypto` — Design

**Date:** 2026-12-03
**Repo:** `adonis-crypto` (packages `core`, `adonis`, `dashboard`, `react`, `integrations`)
**Status:** design approved in conversation; awaiting written-spec review before implementation planning.

## Decisions taken with the user

1. **Scope:** both KEM and post-quantum signatures — new `encapsulate`/`decapsulate` operations and
   PQ support on the existing `sign`/`verify` verbs.
2. **Algorithms:** everything NIST-standardized — ML-KEM (512/768/1024), ML-DSA (44/65/87) and all
   12 SLH-DSA parameter sets (sha2/shake × 128/192/256 × f/s). 18 new key types.
3. **KEM API:** explicit `encapsulate`/`decapsulate` operations returning the raw shared secret
   (FIPS 203 semantics). No hidden AEAD envelope behind `encrypt`.
4. **Browser:** `@adonis-agora/crypto-react` gets PQ keys too, with native↔noble interoperability
   tests.
5. **Migration:** the app owns the cutover (new key + re-encryption), but the library makes it easy:
   `rewrap` gains an optional destination key (`toKey`), including PQ destinations.

## Goals

- A caller can create a named, versioned, audited, capability-gated PQ key and use it through the
  same service/facade/HTTP/transport/CLI/console surfaces as today's keys.
- No breaking change: the four existing key types, `agora:v1`/`ct1`/`pk1`/`sig1` envelopes, JWKS and
  wire contracts keep working byte-for-byte.
- Key material (seeds, private keys) is never exposed and remains sealed at rest under the existing
  root keyring and AAD scheme.

## Non-goals

- Hybrid classical+PQ constructions (X-Wing, KitchenSink, etc.).
- Falcon / FN-DSA (not final; FIPS 206).
- Changing the `type` of an existing key in place. Rotation adds a version of the **same** type;
  algorithm migration is a new key + `rewrap`.
- PQ keys in JWKS (`kty: AKP` is a draft and Node does not export JWK for PQ keys).
- Editing the frozen, hash-pinned `crypto-kit` copy. PQ primitives live in a new module.

## Architecture

### Primitives backend

- **Server (`packages/adonis`):** `node:crypto` native PQC. Node 24.22 (the repo's pinned version)
  supports `generateKeyPair('ml-kem-768'|...)`, `encapsulate`, `decapsulate`, `sign`, `verify` and
  `export({ format: 'raw-seed' | 'raw-public' })` for ML-KEM/ML-DSA and
  `export({ format: 'raw-private' })` for SLH-DSA (OpenSSL, constant-time). Node 24.22 rejects
  `raw-seed` for SLH-DSA, so the stored private material is its expanded `raw-private` key.
  `crypto.subtle` is not used on the server.
- **Browser (`packages/react`):** `@noble/post-quantum` (pure TS, all 18 variants). Noble's README
  states it does not claim constant-time execution, which is why the server uses the native backend.
- **Interop:** NIST KAT vectors plus a native↔noble cross-test per algorithm in `packages/react/test`
  and `packages/adonis/test`. This is the main new test burden.

New file `packages/adonis/src/crypto/pqc.ts` wraps the native calls in a small interface:

```ts
generatePq(type): { seed: Uint8Array; publicKey: Uint8Array }
encapsulatePq(type, publicKey): { ciphertext: Uint8Array; sharedSecret: Uint8Array }
decapsulatePq(type, ciphertext, seed): Uint8Array
signPq(type, data, seed): Uint8Array
verifyPq(type, data, signature, publicKey): boolean
kemAeadKey(sharedSecret, { key, version, type }): Uint8Array  // HKDF-SHA256, domain-separated
```

Node exposes experimental-warning PQC APIs; tests must not treat `ExperimentalWarning` as failure.

### Key types and material

`CRYPTO_KEY_TYPES` grows from 4 to 22 entries. New type families in `packages/core/src/index.ts`:

- `KEM_KEY_TYPES` — the 3 `ml-kem-*`.
- `PQ_SIGNING_KEY_TYPES` — 3 `ml-dsa-*` + 12 `slh-dsa-*`.
- `SIGNING_KEY_TYPES` = `['ed25519', ...PQ_SIGNING_KEY_TYPES]`.
- `ENCRYPTION_KEY_TYPES` stays `['aes256-gcm', 'x25519']`.
- `ASYMMETRIC_KEY_TYPES` grows with all 18 PQ types.

`createKey` stops hardcoding its four-type allow-list (`service.ts:436-443`) and uses
`isCryptoKeyType(input.type)`. `rotateKey` keeps using `record.type` (same type, new version).

`KeyMaterial` (`packages/adonis/src/crypto/material.ts`) gains a PQ variant:

```ts
{ kind: 'ml-kem-768' | ...; seed: string; publicKey: string }  // base64url raw bytes
// seed = raw-seed (ML-KEM/ML-DSA) or raw-private (SLH-DSA)
```

`generateMaterial`, `sealMaterial`, `openMaterial` and `exportableMaterial` gain PQ branches.
`publicJwkOf` is only for OKP keys: PQ public halves come directly from `material.publicKey` (raw
base64url bytes) and never pass through the JWK helper. Sealing stays the JSON-in-keyring flow with
AAD `crypto.key:<partition>/<name>:<version>`;
the store sees opaque text. `type varchar(24)` fits the longest name (`slh-dsa-shake-256f`, 18 chars)
and `publicKey text` fits the largest public key (~3.5 KB base64url for ML-DSA-87) — **no migration**.

`kid` for PQ keys is `pq1:` + SHA-256 of the raw public key, so it cannot collide with the existing
OKP thumbprints.

### Wire formats

| Format | Produced by | Layout |
| --- | --- | --- |
| `agora:kct1:<key>:<version>:<b64url>` | `encapsulate` (pure KEM ciphertext) | parsed by `decapsulate` |
| `agora:kw1:<key>:<version>:<kemCt>:<aeadPayload>` | `rewrap` to a PQ key (KEM + AEAD) | parsed by `rewrap`/`#open` |
| `agora:sig2:<key>:<version>:<b64url>` | `sign` with PQ key | parsed by `verify` |
| `agora:pk2:...` | browser `sealTo` with PQ key | parsed by browser `openWith` |

The version embedded in `kct1`/`kw1`/`sig2` selects the right key version immediately. This matters
for SLH-DSA: the current `verify` tries every version and signatures reach ~50 KB, so a versioned
envelope avoids multiplying an already expensive verification.

`PublicKeyResult` becomes a union: the existing OKP/JWK shape for `x25519`/`ed25519`, and
`{ type: PqKeyType, publicKey: base64url }` for PQ. `jwks` keeps returning only classical keys.

### Operations and authorization

`CRYPTO_OPERATIONS` gains `encapsulate` and `decapsulate`; the audit operation list, typed client,
`TRANSPORT_OPERATIONS`, `TRANSPORT_HTTP_PATHS`, HTTP `OPERATIONS`/`BATCHES` + CORS paths, RPC set and
dispatch, `operations.ts` facades, `services/main.ts`, CLI, console legend and audit filter all gain
the two verbs. Batches are supported like the existing ones.

```ts
EncapsulateInput  = { key: string; context?: string }
EncapsulateResult = { key: string; version: number; ciphertext: string; sharedSecret: string }
DecapsulateInput  = { key: string; ciphertext: string; context?: string }
DecapsulateResult = { key: string; version: number; sharedSecret: string }
```

`encapsulate` always uses the key's latest version; `decapsulate` reads the version from `agora:kct1:`
and rejects versions below `minDecryptionVersion`, exactly like `decrypt`. `verify` reads the version
from `agora:sig2:` for PQ signatures; classical `agora:sig1:` signatures keep trying all versions.

Scopes: `crypto:encapsulate:<key>` and `crypto:decapsulate:<key>`, plus the matching wildcards.
`sign`/`verify` keep their existing scopes; PQ is a key type, not a new permission.

`sharedSecret` is returned raw. Callers deriving an AEAD key MUST run HKDF-SHA256 with domain
separation; `info` binds `key`, `version` and algorithm. Docs carry the recipe and the warning not
to use a raw KEM secret as an AES key.

### `rewrap` with a destination key

```ts
RewrapInput  = { key: string; toKey?: string; ciphertext: string; aad?: string; context?: string }
RewrapResult = { key: string; version: number; ciphertext: string }
```

- Without `toKey`: today's behaviour — same key, latest version, no key-type change.
- With `toKey`: open with the source key (including `kct1`/`kw1` PQ ciphertexts), re-seal with the
  destination key (classical `aes256-gcm`/`x25519` paths, or PQ via `encapsulate` + HKDF + AES-GCM
  producing `agora:kw1:`). Signing keys are rejected on either side.
- Capabilities required: `crypto:rewrap:<key>`, `crypto:rewrap:<toKey>`,
  `crypto:encrypt:<toKey>`, `crypto:decrypt:<key>`.
- Audit record gains additive optional `metadata.toKey`/`metadata.toVersion` on a cross-key rewrap.
  The row's `key` stays the source and its `version` is left unset, because the source has no such
  version; the destination's version lives in metadata. The plaintext is never returned and
  exists only for the duration of the call (as today).
- Migration runbook in docs: create the new key → dual-write/dual-read in the app → `rewrap`
  ciphertexts or wrapped data keys → cut over with `minDecryptionVersion` → delete the old key.

### Browser (`@adonis-agora/crypto-react`)

New PQ key pairs via noble (a local TS type with `alg` + raw public/private bytes — not a wire
JWK; the kid is always SHA-256 of the public half, so it cannot disagree with the server's),
`sealPqTo`/`openPqWith` with `agora:pk2:`, and `signPq`/`verifyPq` functions (no React hooks in
this release). X25519 identities and `agora:pk1:` stay unchanged and byte-compatible. Native↔noble
interop is covered in the new `packages/react/test/pqc.spec.ts`, across all 18 variants and both
directions; `browser.spec.ts` is untouched.

## Files to change

- `packages/core/src/index.ts` — types, families, operations, audit ops, request/response unions,
  `PublicKeyResult`, wildcards.
- `packages/core/src/client.ts`, `transport.ts` — new methods, operation lists, HTTP paths.
- `packages/adonis/src/crypto/{material,pqc,ciphertext,service}.ts` — generation, sealing, native
  primitives, formats, operations and `rewrap.toKey`.
- `packages/adonis/src/http/api.ts`, `transports/rpc.ts`, `operations.ts`, `services/main.ts`,
  `src/index.ts`, `commands/{keys,ops}.ts`, `src/dashboard/console.ts` — wiring.
- `packages/adonis/src/store/*` — no schema change; only type-aware views/tests.
- `packages/react/src/{browser,identity,index,react}.ts(x)` + `package.json` (noble dependency).
- `packages/dashboard/src/{client/crypto-client,app/KeysPage,app/KeyPage,app/OverviewPage,app/AuditPage}`.
- `packages/integrations/src/{kms,config,keys}.ts` — docs/checks only if needed.
- `.changeset/` — one changeset: minor for `core`, `adonis`, `react`; patch/patch for `dashboard`
  and `integrations` if touched.

## Testing

- KAT vectors from FIPS 203/204/205 (via noble's vectors) for all 18 variants: keygen, KEM round-trip,
  sign/verify, negative verification.
- Native↔noble interop per algorithm, including `agora:pk2:` envelopes.
- Per-family `describe` blocks in `packages/adonis/test/unit/operations.spec.ts`, mirroring the
  existing `aes256-gcm`/`x25519`/`ed25519`/`hmac-sha256` blocks: capabilities, audit, rotation,
  versioned `decapsulate`/`verify`, `rewrap.toKey` for classical↔PQ and PQ↔PQ, rejection of signing
  keys as wrap destinations.
- HTTP (`http.spec.ts`), transport, RPC, client and CLI tests for the two new verbs.
- `pnpm check:crypto-kit` must stay green (frozen kit untouched).

## Risks / notes

- Node's PQ crypto is experimental and emits `ExperimentalWarning` — acceptable because the repo
  already pins Node 24.22 and tests on 24/26; verify both in CI.
- SLH-DSA is slow and large (signature 7.8–50 KB, signing up to ~1 s for shake-`s` in JS). Document
  in `docs/performance.mdx`; no new hard limits beyond the existing 64 KiB plaintext cap.
- Noble's lack of constant-time is why it is browser-only here.
- All new formats are versioned prefixes, so future algorithm changes can add `kct2`/`sig3` without
  breaking readers.

## Docs

Update `docs/keys.mdx`, `operations.mdx`, `authentication.mdx`, `performance.mdx`, `sharing.mdx`,
`react.mdx`, `index.mdx`, `getting-started.mdx`, `commands.mdx`, `README.md` and the package
READMEs; add `docs/post-quantum.mdx` and register it in `docs/meta.json`.
