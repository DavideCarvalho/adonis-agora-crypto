# Post-Quantum Cryptography Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add 18 NIST post-quantum key types plus `encapsulate`/`decapsulate`, PQ `sign`/`verify`, a destination-aware `rewrap` for algorithm migration, and browser PQ support to `@adonis-agora/crypto`.

**Architecture:** The server calls native `node:crypto` PQC (OpenSSL, constant-time) through a small `pqc.ts` adapter; the browser calls `@noble/post-quantum`. All material stays in the existing sealed-JSON keyring with unchanged AAD. New self-describing, version-embedded wire prefixes (`agora:kct1:`, `agora:kw1:`, `agora:sig2:`, `agora:pk2:`) let old readers keep working. The frozen, hash-pinned crypto-kit is never edited; its `gcmEncryption` is only imported.

**Tech Stack:** Node >= 24.22, TypeScript, pnpm/turbo, Vitest, `node:crypto` PQC, `@noble/post-quantum`, `@noble/{ciphers,curves,hashes}`.

**Spec:** `docs/superpowers/specs/2026-12-03-post-quantum-cryptography-design.md`

---

## File structure

| File | Responsibility |
| --- | --- |
| `packages/core/src/index.ts` | The single source of truth for PQ type lists, request/response contracts, scopes. |
| `packages/core/src/client.ts`, `transport.ts` | Typed client methods and the two new transport operations. |
| `packages/adonis/src/crypto/pqc.ts` (new) | Native keygen/KEM/sign/HKDF adapter. No I/O, no store. |
| `packages/adonis/src/crypto/pq_wire.ts` (new) | Build/parse `agora:kct1:`, `agora:kw1:`, `agora:sig2:` + KEM-AEAD wrapping. |
| `packages/adonis/src/crypto/material.ts`, `store/store.ts`, `store/lucid_store.ts` | PQ material generation/sealing and the widened stored public-key shape. |
| `packages/adonis/src/crypto/service.ts` | All verbs, capability checks, audit, version selection, `rewrap.toKey`. |
| `packages/adonis/src/http/api.ts`, `transports/rpc.ts`, `operations.ts`, `services/main.ts`, `src/index.ts`, `commands/keys.ts`, `src/dashboard/console.ts` | Wiring the two new verbs through every entry point. |
| `packages/react/src/pqc.ts` (new), `src/index.ts`, `package.json` | Browser PQ primitives and `agora:pk2:` envelope. |
| `packages/dashboard/src/**` | Console type picker, public-half panel, audit filter. |
| `docs/*`, `.changeset/*` | User-facing docs and release notes. |

Conventions to preserve: vitest with `describe`/`it`, explicit imports from `vitest`; tests under `packages/<pkg>/test/**/*.spec.ts`; `memoryCrypto({ now })` from `src/testing/index.ts`; `pnpm --filter <pkg> test` from the repo root.

**Cross-task risks to carry forward (from Task 2 review):**
- The native adapter is synchronous. Measured on Node 24.22: **sign** is the expensive op (SLH-DSA `256s` ≈ 2.0 s, `192s` ≈ 1.6 s, `128s` ≈ 2.1 s); **keygen** is much cheaper (≤ ~150 ms p95 for `shake-192s`, worst outlier 534 ms), and ML-KEM/ML-DSA keygen is sub-millisecond. Tasks 5–7 must offload *signing* above all (async/threadpool or worker threads plus size/rate limits); PQ `createKey`/`rotateKey` at ~150 ms is a smaller but real stall, so decide explicitly rather than by omission.
- The adapter throws `TypeError` for wrong types, bad keys and non-canonical base64url; the service must map those to `CryptoError` codes (`invalid`/`unreadable`). `verifyPq() === false` means only "signature rejected".
- All wire producers/consumers (Tasks 3, 8) must emit and accept canonical base64url only; `pqc.ts` rejects non-canonical input.
- Validate 32-byte shared secrets and positive-integer versions at the service boundary before deriving AEAD keys.

**Carried forward from Task 4 spec review:**
- The PQ public half is derivable from the seed in Node 24.22 (`createPrivateKey({format: raw-seed|raw-private})` → `createPublicKey()` → `export({format: raw-public})`, verified for ML-KEM, ML-DSA and SLH-DSA; ≤0.7 ms). The plan stores the public half unsealed and outside the AAD, so `openMaterial` must cross-check the derived public key against the stored one and treat a mismatch as `unreadable`. Task 5 inherits the same rule for `#material`.
- `createKey` still allows only the 4 classical types until Task 5; PQ material is not reachable in production before then.

---

### Task 1: Core vocabulary and wire contracts

**Files:**
- Modify: `packages/core/src/index.ts:10-23,26-48,66,120-132,134-148,189-233,291-297`
- Test: `packages/core/test/pqc_vocabulary.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/core/test/pqc_vocabulary.spec.ts
import { describe, expect, it } from 'vitest';
import {
  CRYPTO_AUDIT_OPERATIONS,
  CRYPTO_KEY_TYPES,
  CRYPTO_OPERATIONS,
  CRYPTO_WILDCARDS,
  ENCRYPTION_KEY_TYPES,
  KEM_KEY_TYPES,
  PQ_SIGNING_KEY_TYPES,
  SIGNING_KEY_TYPES,
  cryptoScope,
  isCryptoKeyType,
  isKemKeyType,
  isPqSigningKeyType,
} from '../src/index.js';

describe('post-quantum vocabulary', () => {
  it('exposes all 18 NIST PQ types and keeps the four classical ones', () => {
    expect(CRYPTO_KEY_TYPES).toHaveLength(22);
    expect(KEM_KEY_TYPES).toEqual(['ml-kem-512', 'ml-kem-768', 'ml-kem-1024']);
    expect(PQ_SIGNING_KEY_TYPES).toHaveLength(15);
    expect(CRYPTO_KEY_TYPES).toContain('slh-dsa-shake-256s');
    expect(isCryptoKeyType('ml-kem-768')).toBe(true);
    expect(isCryptoKeyType('rsa')).toBe(false);
    expect(isKemKeyType('ml-dsa-65')).toBe(false);
    expect(isPqSigningKeyType('ml-dsa-65')).toBe(true);
  });

  it('keeps encryption classical, extends signing and asymmetry', () => {
    expect(ENCRYPTION_KEY_TYPES).toEqual(['aes256-gcm', 'x25519']);
    expect(SIGNING_KEY_TYPES).toContain('ed25519');
    expect(SIGNING_KEY_TYPES).toContain('slh-dsa-sha2-128f');
    expect(SIGNING_KEY_TYPES).not.toContain('ml-kem-768');
  });

  it('gates both new verbs with the existing capability grammar', () => {
    expect(CRYPTO_OPERATIONS).toContain('encapsulate');
    expect(CRYPTO_OPERATIONS).toContain('decapsulate');
    expect(CRYPTO_AUDIT_OPERATIONS).toContain('encapsulate');
    expect(CRYPTO_WILDCARDS).toContain('crypto:encapsulate:*');
    expect(cryptoScope('decapsulate', 'orders')).toBe('crypto:decapsulate:orders');
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cd /home/dudousxd/personal/oss/adonis/adonis-crypto && pnpm --filter @adonis-agora/crypto-core test -- pqc_vocabulary`
Expected: FAIL — `KEM_KEY_TYPES` is not exported.

- [ ] **Step 3: Implement the vocabulary**

Replace `packages/core/src/index.ts:10-23` with:

```ts
/** The key types a server can hold: 4 classical + 18 NIST post-quantum. */
export const CRYPTO_KEY_TYPES = [
  'aes256-gcm',
  'x25519',
  'ed25519',
  'hmac-sha256',
  'ml-kem-512',
  'ml-kem-768',
  'ml-kem-1024',
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
  'slh-dsa-sha2-128f',
  'slh-dsa-sha2-128s',
  'slh-dsa-sha2-192f',
  'slh-dsa-sha2-192s',
  'slh-dsa-sha2-256f',
  'slh-dsa-sha2-256s',
  'slh-dsa-shake-128f',
  'slh-dsa-shake-128s',
  'slh-dsa-shake-192f',
  'slh-dsa-shake-192s',
  'slh-dsa-shake-256f',
  'slh-dsa-shake-256s',
] as const;
export type CryptoKeyType = (typeof CRYPTO_KEY_TYPES)[number];

/** FIPS 203 KEMs (parameter set in the name). */
export const KEM_KEY_TYPES = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'] as const;
/** FIPS 204 signatures. */
export const ML_DSA_KEY_TYPES = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const;
/** FIPS 205 signatures: sha2/shake × 128/192/256 × f/s. */
export const SLH_DSA_KEY_TYPES = [
  'slh-dsa-sha2-128f', 'slh-dsa-sha2-128s',
  'slh-dsa-sha2-192f', 'slh-dsa-sha2-192s',
  'slh-dsa-sha2-256f', 'slh-dsa-sha2-256s',
  'slh-dsa-shake-128f', 'slh-dsa-shake-128s',
  'slh-dsa-shake-192f', 'slh-dsa-shake-192s',
  'slh-dsa-shake-256f', 'slh-dsa-shake-256s',
] as const;
export const PQ_SIGNING_KEY_TYPES = [...ML_DSA_KEY_TYPES, ...SLH_DSA_KEY_TYPES] as const;
export const PQ_KEY_TYPES = [...KEM_KEY_TYPES, ...PQ_SIGNING_KEY_TYPES] as const;
export type KemKeyType = (typeof KEM_KEY_TYPES)[number];
export type PqSigningKeyType = (typeof PQ_SIGNING_KEY_TYPES)[number];
export type PqKeyType = (typeof PQ_KEY_TYPES)[number];

const includesType = (list: readonly string[], value: unknown): boolean =>
  typeof value === 'string' && list.includes(value);
export function isCryptoKeyType(value: unknown): value is CryptoKeyType {
  return includesType(CRYPTO_KEY_TYPES, value);
}
export function isKemKeyType(value: unknown): value is KemKeyType {
  return includesType(KEM_KEY_TYPES, value);
}
export function isPqSigningKeyType(value: unknown): value is PqSigningKeyType {
  return includesType(PQ_SIGNING_KEY_TYPES, value);
}

/** Types that encrypt and decrypt (`x25519` seals to a public key; the others are symmetric). */
export const ENCRYPTION_KEY_TYPES: readonly CryptoKeyType[] = ['aes256-gcm', 'x25519'];
/** Types that produce a detached signature. */
export const SIGNING_KEY_TYPES: readonly CryptoKeyType[] = ['ed25519', ...PQ_SIGNING_KEY_TYPES];
/** Types with a public half. PQ public halves are raw bytes, not JWKs. */
export const ASYMMETRIC_KEY_TYPES: readonly CryptoKeyType[] = [
  'x25519', 'ed25519', ...PQ_KEY_TYPES,
];
```

Add `'encapsulate', 'decapsulate'` to `CRYPTO_OPERATIONS` (after `'decrypt'`) and to `CRYPTO_WILDCARDS`:

```ts
export const CRYPTO_WILDCARDS = [
  'crypto:*', 'crypto:encrypt:*', 'crypto:decrypt:*',
  'crypto:encapsulate:*', 'crypto:decapsulate:*',
] as const;
```

After `PublicJwk`/`Jwks`, add the PQ public-half shape and widen the views:

```ts
/** A PQ public half: `x` is base64url raw-public bytes; no JWK exists for these algorithms. */
export interface PqPublicKey {
  kty: 'AKP';
  alg: PqKeyType;
  x: string;
  kid: string;
}
export type StoredPublicKey = PublicJwk | PqPublicKey;
export interface Jwks { keys: PublicJwk[] }
```

Change `CryptoKeyVersionView.publicKey?: PublicJwk` to `publicKey?: StoredPublicKey` (line 142).

Add the contracts before `RewrapInput`:

```ts
export interface EncapsulateInput {
  key: string;
  /** Audit context only; never a secret. */
  context?: string;
}
export interface EncapsulateResult {
  key: string;
  version: number;
  /** `agora:kct1:<key>:<version>:<base64url>` — what `decapsulate` consumes. */
  ciphertext: string;
  /** base64url raw KEM shared secret. Run HKDF-SHA256 before using it as an AEAD key. */
  sharedSecret: string;
}
export interface DecapsulateInput {
  key: string;
  ciphertext: string;
  context?: string;
}
export interface DecapsulateResult {
  key: string;
  version: number;
  sharedSecret: string;
}
```

Add `toKey?: string` to `RewrapInput` (after `ciphertext`).

Replace `PublicKeyResult` with:

```ts
export interface ClassicalPublicKeyResult {
  key: string;
  type: 'x25519' | 'ed25519';
  kid: string;
  jwk: PublicJwk;
  jwks: Jwks;
}
export interface PqPublicKeyResult {
  key: string;
  type: PqKeyType;
  kid: string;
  /** base64url raw-public bytes. */
  publicKey: string;
}
export type PublicKeyResult = ClassicalPublicKeyResult | PqPublicKeyResult;
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `pnpm --filter @adonis-agora/crypto-core test`
Expected: PASS, including the pre-existing capability/client/envelope tests.

- [ ] **Step 5: Commit**

```bash
git add packages/core/src/index.ts packages/core/test/pqc_vocabulary.spec.ts
git commit -m "feat(core): add post-quantum key types, KEM contracts and scopes"
```

---

### Task 2: Native PQ primitives (`node:crypto`)

**Files:**
- Create: `packages/adonis/src/crypto/pqc.ts`
- Test: `packages/adonis/test/unit/pqc.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/adonis/test/unit/pqc.spec.ts
import { describe, expect, it } from 'vitest';
import { KEM_KEY_TYPES, PQ_SIGNING_KEY_TYPES } from '@adonis-agora/crypto-core';
import {
  decapsulatePq,
  encapsulatePq,
  generatePqKeyPair,
  kemAeadKey,
  signPq,
  verifyPq,
} from '../../src/crypto/pqc.js';

const fromB64 = (s: string) => Buffer.from(s, 'base64url');

describe('native post-quantum primitives', () => {
  for (const type of KEM_KEY_TYPES) {
    it(`${type}: round-trips a KEM with the expected sizes`, { timeout: 30_000 }, () => {
      const pair = generatePqKeyPair(type);
      expect(fromB64(pair.seed).length).toBeGreaterThan(0);
      const { ciphertext, sharedSecret } = encapsulatePq(type, pair.publicKey);
      expect(decapsulatePq(type, ciphertext, pair.seed)).toBe(sharedSecret);
      expect(fromB64(sharedSecret).length).toBe(32);
      const expectedCt = type === 'ml-kem-512' ? 768 : type === 'ml-kem-768' ? 1088 : 1568;
      expect(fromB64(ciphertext).length).toBe(expectedCt);
    });
  }

  for (const type of PQ_SIGNING_KEY_TYPES) {
    it(`${type}: signs, verifies and refuses a changed message`, { timeout: 30_000 }, () => {
      const pair = generatePqKeyPair(type);
      const message = new TextEncoder().encode('laudo');
      const signature = signPq(type, pair.seed, message);
      expect(verifyPq(type, pair.publicKey, message, signature)).toBe(true);
      expect(verifyPq(type, pair.publicKey, new TextEncoder().encode('outro'), signature)).toBe(false);
    });
  }

  it('derives a stable, domain-separated AEAD key from a shared secret', () => {
    const a = kemAeadKey('c2VjcmV0', { key: 'orders', version: 1, type: 'ml-kem-768' });
    const b = kemAeadKey('c2VjcmV0', { key: 'orders', version: 1, type: 'ml-kem-768' });
    const c = kemAeadKey('c2VjcmV0', { key: 'orders', version: 2, type: 'ml-kem-768' });
    expect(a).toEqual(b);
    expect(a).not.toEqual(c);
    expect(a.length).toBe(32);
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pqc`
Expected: FAIL — cannot resolve `../../src/crypto/pqc.js`.

- [ ] **Step 3: Implement the adapter**

```ts
// packages/adonis/src/crypto/pqc.ts
import {
  createPrivateKey,
  createPublicKey,
  decapsulate as nodeDecapsulate,
  encapsulate as nodeEncapsulate,
  generateKeyPairSync,
  hkdfSync,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import type { KemKeyType, PqSigningKeyType } from '@adonis-agora/crypto-core';

/**
 * Native post-quantum primitives. Only bytes cross this boundary: all values are base64url
 * except the message/signature buffers. Node's PQ typings lag the runtime names, hence the casts.
 */
export interface PqKeyPair {
  /**
   * base64url private key material: `raw-seed` for ML-KEM/ML-DSA, `raw-private` (expanded
   * private key, 64/96/128 bytes) for SLH-DSA — Node 24.22 has no `raw-seed` for SLH-DSA.
   */
  seed: string;
  /** base64url of the `raw-public` export. */
  publicKey: string;
}

type NodeGenerateType = Parameters<typeof generateKeyPairSync>[0];
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');
const raw = (value: string): Buffer => Buffer.from(value, 'base64url');
const asNodeType = (type: string): NodeGenerateType => type as NodeGenerateType;
const isSlhDsa = (type: string): boolean => type.startsWith('slh-dsa-');
const privateFormat = (type: string): 'raw-seed' | 'raw-private' =>
  isSlhDsa(type) ? 'raw-private' : 'raw-seed';

export function generatePqKeyPair(type: KemKeyType | PqSigningKeyType): PqKeyPair {
  const pair = generateKeyPairSync(asNodeType(type));
  return {
    seed: b64(pair.privateKey.export({ format: privateFormat(type) })),
    publicKey: b64(pair.publicKey.export({ format: 'raw-public' })),
  };
}

const privateOf = (type: string, seed: string) =>
  createPrivateKey({ key: raw(seed), format: privateFormat(type), asymmetricKeyType: asNodeType(type) });
const publicOf = (type: string, publicKey: string) =>
  createPublicKey({ key: raw(publicKey), format: 'raw-public', asymmetricKeyType: asNodeType(type) });

export function encapsulatePq(type: KemKeyType, publicKey: string) {
  const { ciphertext, sharedKey } = nodeEncapsulate(publicOf(type, publicKey));
  return { ciphertext: b64(ciphertext), sharedSecret: b64(sharedKey) };
}

export function decapsulatePq(type: KemKeyType, ciphertext: string, seed: string): string {
  return b64(nodeDecapsulate(privateOf(type, seed), raw(ciphertext)));
}

export function signPq(type: PqSigningKeyType, seed: string, message: Uint8Array): string {
  return b64(nodeSign(null, message, privateOf(type, seed)));
}

export function verifyPq(
  type: PqSigningKeyType,
  publicKey: string,
  message: Uint8Array,
  signature: string,
): boolean {
  try {
    return nodeVerify(null, message, publicOf(type, publicKey), raw(signature));
  } catch {
    return false;
  }
}

/** HKDF-SHA256: a raw KEM secret is never used directly as an AES key. */
export function kemAeadKey(
  sharedSecret: string,
  context: { key: string; version: number; type: string },
): Buffer {
  const info = JSON.stringify(['agora:kem-aead', context.key, context.version, context.type]);
  return Buffer.from(
    hkdfSync('sha256', raw(sharedSecret), Buffer.alloc(0), Buffer.from(info, 'utf8'), 32),
  );
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pqc`
Expected: PASS for all 3 KEM + 15 signature types. If a raw-seed export is unavailable on the running Node, that algorithm's test will fail loudly — do not skip it; upgrade to Node 24.22+ as pinned in `.nvmrc`.

- [ ] **Step 5: Commit**

```bash
git add packages/adonis/src/crypto/pqc.ts packages/adonis/test/unit/pqc.spec.ts
git commit -m "feat(crypto): native ML-KEM/ML-DSA/SLH-DSA primitives"
```

---

### Task 3: PQ wire formats (`agora:kct1:`, `agora:kw1:`, `agora:sig2:`)

**Files:**
- Create: `packages/adonis/src/crypto/pq_wire.ts`
- Test: `packages/adonis/test/unit/pq_wire.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/adonis/test/unit/pq_wire.spec.ts
import { describe, expect, it } from 'vitest';
import { CryptoError } from '@adonis-agora/crypto-core';
import {
  buildKct,
  buildKw,
  buildSig2,
  readKct,
  readKw,
  readSig2,
  unwrapKem,
  wrapKem,
} from '../../src/crypto/pq_wire.js';

describe('post-quantum wire formats', () => {
  it('embeds the key name and version in a KEM ciphertext', () => {
    const value = buildKct('orders', 3, 'Y3Q');
    expect(value).toBe('agora:kct1:orders:3:Y3Q');
    expect(readKct(value)).toEqual({ key: 'orders', version: 3, ciphertext: 'Y3Q' });
    expect(readKct('agora:ct1:orders:3:Y3Q')).toBeUndefined();
  });

  it('builds and reads a KEM-wrapped AEAD payload', () => {
    const value = buildKw('orders', 2, 'a2Vt', 'cGF5bG9hZA');
    expect(readKw(value)).toEqual({ key: 'orders', version: 2, kem: 'a2Vt', payload: 'cGF5bG9hZA' });
    expect(() => readKw('agora:kw1:orders:2:a2Vt')).toThrow(CryptoError);
  });

  it('embeds the version in a PQ signature', () => {
    expect(readSig2(buildSig2('orders', 4, 'c2ln'))).toEqual({
      key: 'orders', version: 4, signature: 'c2ln',
    });
  });

  it('binds the wrapped payload to key, version and aad', () => {
    const key = Buffer.alloc(32, 7);
    const context = { key: 'orders', version: 1, aad: 'row-1' };
    const payload = wrapKem(key, 'card 4242', context);
    expect(payload).not.toContain('card 4242');
    expect(unwrapKem(key, payload, context)).toBe('card 4242');
    expect(() => unwrapKem(key, payload, { ...context, aad: undefined })).toThrow();
    expect(() => unwrapKem(Buffer.alloc(32, 8), payload, context)).toThrow();
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pq_wire`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement the formats**

```ts
// packages/adonis/src/crypto/pq_wire.ts
import { CryptoError } from '@adonis-agora/crypto-core';
import { gcmEncryption } from '../crypto-kit/index.js';

export const KCT_PREFIX = 'agora:kct1:';
export const KW_PREFIX = 'agora:kw1:';
export const SIG2_PREFIX = 'agora:sig2:';

const B64 = /^[A-Za-z0-9_-]+$/;
const VERSION = /^[1-9][0-9]{0,9}$/;
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const decode = (part: string): Buffer | undefined => {
  if (!B64.test(part)) return undefined;
  const bytes = Buffer.from(part, 'base64url');
  return b64(bytes) === part ? bytes : undefined;
};

export function buildKct(key: string, version: number, ciphertext: string): string {
  return `${KCT_PREFIX}${key}:${version}:${ciphertext}`;
}

export interface ParsedKct { key: string; version: number; ciphertext: string }

export function readKct(value: unknown): ParsedKct | undefined {
  if (typeof value !== 'string' || !value.startsWith(KCT_PREFIX)) return undefined;
  const [key, version, ciphertext] = value.slice(KCT_PREFIX.length).split(':');
  if (!key || !version || !VERSION.test(version) || !ciphertext || !decode(ciphertext)) {
    return undefined;
  }
  return { key, version: Number(version), ciphertext };
}

export function buildKw(key: string, version: number, kem: string, payload: string): string {
  return `${KW_PREFIX}${key}:${version}:${kem}:${payload}`;
}

export interface ParsedKw { key: string; version: number; kem: string; payload: string }

export function readKw(value: unknown): ParsedKw {
  if (typeof value !== 'string' || !value.startsWith(KW_PREFIX)) {
    throw new CryptoError('invalid', 'crypto: not an agora:kw1 ciphertext');
  }
  const parts = value.slice(KW_PREFIX.length).split(':');
  if (parts.length !== 4 || !parts[0] || !VERSION.test(parts[1] ?? '') ||
      !decode(parts[2] ?? '') || !decode(parts[3] ?? '')) {
    throw new CryptoError('invalid', 'crypto: malformed agora:kw1 ciphertext');
  }
  const [key, version, kem, payload] = parts as [string, string, string, string];
  return { key, version: Number(version), kem, payload };
}

export function buildSig2(key: string, version: number, signature: string): string {
  return `${SIG2_PREFIX}${key}:${version}:${signature}`;
}

export interface ParsedSig2 { key: string; version: number; signature: string }

export function readSig2(value: unknown): ParsedSig2 {
  if (typeof value !== 'string' || !value.startsWith(SIG2_PREFIX)) {
    throw new CryptoError('invalid', 'crypto: not an agora:sig2 signature');
  }
  const parts = value.slice(SIG2_PREFIX.length).split(':');
  if (parts.length !== 3 || !parts[0] || !VERSION.test(parts[1] ?? '') || !decode(parts[2] ?? '')) {
    throw new CryptoError('invalid', 'crypto: malformed agora:sig2 signature');
  }
  const [key, version, signature] = parts as [string, string, string];
  return { key, version: Number(version), signature };
}

export interface KemAeadContext { key: string; version: number; aad?: string | undefined }

const purpose = (context: KemAeadContext) =>
  JSON.stringify(['agora:kw1', context.key, context.version, context.aad ?? null]);

/** AES-256-GCM over a KEM-derived key; the body is base64url of the Adonis ciphertext. */
export function wrapKem(key: Uint8Array, plaintext: string, context: KemAeadContext): string {
  const body = gcmEncryption([b64(key)]).encrypt(
    { v: plaintext },
    { purpose: purpose(context) },
  );
  return b64(Buffer.from(body, 'utf8'));
}

export function unwrapKem(key: Uint8Array, payload: string, context: KemAeadContext): string {
  const body = decode(payload);
  if (!body) throw new CryptoError('invalid', 'crypto: malformed agora:kw1 payload');
  const value = gcmEncryption([b64(key)]).decrypt<{ v?: unknown }>(
    body.toString('utf8'), purpose(context),
  ).v;
  if (typeof value !== 'string') {
    throw new CryptoError('invalid', 'crypto: the agora:kw1 payload did not open (tampered or wrong aad)');
  }
  return value;
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pq_wire`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add packages/adonis/src/crypto/pq_wire.ts packages/adonis/test/unit/pq_wire.spec.ts
git commit -m "feat(crypto): versioned post-quantum ciphertext and signature formats"
```

---

### Task 4: PQ key material, sealing and stores

**Files:**
- Modify: `packages/adonis/src/crypto/material.ts:1-113`, `src/store/store.ts:1-37`, `src/store/lucid_store.ts:95,283,322`
- Test: `packages/adonis/test/unit/pq_material.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/adonis/test/unit/pq_material.spec.ts
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import {
  exportableMaterial,
  generateMaterial,
  openMaterial,
  sealMaterial,
} from '../../src/crypto/material.js';
import { testKeyring } from '../../src/testing/index.js';

const keyring = testKeyring();

describe('post-quantum key material', () => {
  it('generates a seed and public half for each PQ type', () => {
    const material = generateMaterial('ml-kem-768');
    expect(material.kind).toBe('ml-kem-768');
    if (material.kind !== 'ml-kem-768') throw new Error('unreachable');
    expect(Buffer.from(material.seed, 'base64url').length).toBe(64);
    expect(Buffer.from(material.publicKey, 'base64url').length).toBe(1184);
  });

  it('seals and opens bound to partition, name and version', async () => {
    const material = generateMaterial('ml-dsa-65');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 2, material);
    expect(sealed.kid?.startsWith('pq1:')).toBe(true);
    expect(sealed.publicKey).toMatchObject({ kty: 'AKP', alg: 'ml-dsa-65' });
    const opened = await openMaterial(
      keyring, 'shop', 'orders', 2, 'ml-dsa-65', sealed.sealed, sealed.publicKey,
    );
    expect(opened).toEqual(material);
    await expect(
      openMaterial(keyring, 'other', 'orders', 2, 'ml-dsa-65', sealed.sealed, sealed.publicKey),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('derives the kid from the raw public key, never from the seed', () => {
    const material = generateMaterial('slh-dsa-sha2-128f');
    expect(material.kind).toBe('slh-dsa-sha2-128f');
    if (material.kind !== 'slh-dsa-sha2-128f') throw new Error('unreachable');
    const expected = createHash('sha256').update(Buffer.from(material.publicKey, 'base64url'))
      .digest('base64url');
    expect(exportableMaterial(material).kid).toBe(`pq1:${expected}`);
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pq_material`
Expected: FAIL — `generateMaterial('ml-kem-768')` throws in `generateKeyPair`.

- [ ] **Step 3: Implement material support**

In `packages/core/src/index.ts`, add `PqPublicKey` to the `StoredPublicKey` union (already added in Task 1) and change `CryptoKeyVersionView.publicKey` to `StoredPublicKey` (already done in Task 1).

In `packages/adonis/src/store/store.ts`, replace the `PublicJwk` import with `PublicJwk, StoredPublicKey` and change `CryptoKeyVersionRecord.publicKey?: PublicJwk` to `publicKey?: StoredPublicKey`.

In `packages/adonis/src/store/lucid_store.ts`, change `parseJson<PublicJwk>(row.public_key)` to `parseJson<StoredPublicKey>(row.public_key)` and add `StoredPublicKey` to its type import (keep the existing `PublicJwk` import if used elsewhere).

Replace `packages/adonis/src/crypto/material.ts` with the following (preserving the existing symmetric/OKP branches):

```ts
import { createHash, randomBytes } from 'node:crypto';
import {
  CryptoError,
  type CryptoKeyType,
  isPqSigningKeyType,
  isKemKeyType,
  type PqKeyType,
  type PublicJwk,
  type StoredPublicKey,
} from '@adonis-agora/crypto-core';
import { generateKeyPair, type Keyring, type OkpJwk, open, seal } from '../crypto-kit/index.js';
import { generatePqKeyPair } from './pqc.js';
import { keyMaterialAad } from './keyring.js';

/** One version's key material, in memory only. */
export type KeyMaterial =
  | { kind: 'aes256-gcm'; key: string }
  | { kind: 'hmac-sha256'; key: string }
  | { kind: 'x25519'; privateKey: OkpJwk; publicKey: OkpJwk }
  | { kind: 'ed25519'; privateKey: OkpJwk; publicKey: OkpJwk }
  | { kind: PqKeyType; seed: string; publicKey: string };

export interface SealedMaterial {
  sealed: string;
  kid?: string;
  publicKey?: StoredPublicKey;
}

export function generateMaterial(type: CryptoKeyType): KeyMaterial {
  if (type === 'aes256-gcm' || type === 'hmac-sha256') {
    return { kind: type, key: randomBytes(32).toString('base64url') };
  }
  if (isKemKeyType(type) || isPqSigningKeyType(type)) {
    const pair = generatePqKeyPair(type);
    return { kind: type, ...pair };
  }
  const pair = generateKeyPair(type);
  return { kind: type, privateKey: pair.privateKey, publicKey: pair.publicKey };
}

const pqKid = (publicKey: string): string =>
  `pq1:${createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('base64url')}`;

export function sealMaterial(
  keyring: Keyring, partition: string, name: string, version: number, material: KeyMaterial,
): Promise<SealedMaterial> {
  const aad = keyMaterialAad(partition, name, version);
  if (material.kind === 'aes256-gcm' || material.kind === 'hmac-sha256') {
    return seal(keyring, JSON.stringify({ key: material.key }), { aad }).then((sealed) => ({ sealed }));
  }
  if (isKemKeyType(material.kind) || isPqSigningKeyType(material.kind)) {
    return seal(keyring, JSON.stringify({ seed: material.seed }), { aad }).then((sealed) => ({
      sealed,
      kid: pqKid(material.publicKey),
      publicKey: {
        kty: 'AKP' as const,
        alg: material.kind,
        x: material.publicKey,
        kid: pqKid(material.publicKey),
      },
    }));
  }
  return seal(keyring, JSON.stringify(material.privateKey), { aad }).then((sealed) => ({
    sealed,
    kid: material.publicKey.kid,
    publicKey: publicJwkOf(material.publicKey),
  }));
}

export async function openMaterial(
  keyring: Keyring, partition: string, name: string, version: number,
  type: CryptoKeyType, sealed: string, publicKey?: StoredPublicKey,
): Promise<KeyMaterial> {
  let text: string;
  try {
    text = await open(keyring, sealed, { aad: keyMaterialAad(partition, name, version) });
  } catch (error) {
    throw new CryptoError(
      'unreadable',
      `crypto: key material for "${name}" v${version} could not be opened (${(error as Error).message})`,
    );
  }
  try {
    if (type === 'aes256-gcm' || type === 'hmac-sha256') {
      const parsed = JSON.parse(text) as { key?: unknown };
      if (typeof parsed.key !== 'string' || parsed.key === '') throw new Error('no key');
      return { kind: type, key: parsed.key };
    }
    if (isKemKeyType(type) || isPqSigningKeyType(type)) {
      const parsed = JSON.parse(text) as { seed?: unknown };
      if (typeof parsed.seed !== 'string' || parsed.seed === '') throw new Error('no seed');
      if (!publicKey || publicKey.kty !== 'AKP' || publicKey.alg !== type) {
        throw new Error('no pq public key on record');
      }
      return { kind: type, seed: parsed.seed, publicKey: publicKey.x };
    }
    const privateKey = JSON.parse(text) as OkpJwk;
    if (privateKey?.kty !== 'OKP' || typeof privateKey.d !== 'string') throw new Error('no d');
    return { kind: type, privateKey, publicKey: publicJwkOf(privateKey) };
  } catch {
    throw new CryptoError(
      'unreadable',
      `crypto: key material for "${name}" v${version} is not a ${type} key`,
    );
  }
}

export function publicJwkOf(jwk: OkpJwk): PublicJwk {
  const { d: _d, ...rest } = jwk;
  return rest;
}

export function exportableMaterial(material: KeyMaterial): {
  material: string | Record<string, unknown>;
  kid?: string;
} {
  if (material.kind === 'aes256-gcm' || material.kind === 'hmac-sha256') {
    return { material: material.key };
  }
  if (isKemKeyType(material.kind) || isPqSigningKeyType(material.kind)) {
    return { material: material.seed, kid: pqKid(material.publicKey) };
  }
  return { material: { ...material.privateKey }, kid: material.privateKey.kid };
}

export function symmetricKeyOf(material: KeyMaterial): Buffer {
  if (material.kind !== 'aes256-gcm' && material.kind !== 'hmac-sha256') {
    throw new CryptoError('unsupported', 'crypto: this operation needs a symmetric key');
  }
  return Buffer.from(material.key, 'base64url');
}
```

The PQ branch of `openMaterial` takes the public half from the version row as an **optional cross-check**, not as the source of truth: Task 5 updates `service.ts#material` to pass `version.publicKey` as the seventh argument, and `openMaterial` re-derives the half from the seed and compares. A nulled column is fine; a mismatched one is `unreadable`. Fix the Task 3 test accordingly: pass `sealed.publicKey` to both `openMaterial` calls.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pq_material`
Expected: PASS. Then run `pnpm --filter @adonis-agora/crypto-adonis test` and fix any old tests broken by the widened `StoredPublicKey` type.

- [ ] **Step 5: Commit**

```bash
git add packages/core/src/index.ts packages/adonis/src/crypto/material.ts packages/adonis/src/store/store.ts packages/adonis/src/store/lucid_store.ts packages/adonis/test/unit/pq_material.spec.ts
git commit -m "feat(crypto): seal post-quantum seeds in the existing keyring"
```

---

### Task 5: Service verbs — `encapsulate`, `decapsulate`, PQ sign/verify, public keys

**Files:**
- Modify: `packages/adonis/src/crypto/service.ts:1-64,425-481,824-935,941-995`
- Test: `packages/adonis/test/unit/pq_operations.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/adonis/test/unit/pq_operations.spec.ts
import { CRYPTO_SCOPES, CryptoError } from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
import { memoryCrypto } from '../../src/testing/index.js';

describe('post-quantum service operations', () => {
  it('creates a PQ key, encapsulates to the latest version and decapsulates', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders', context: 'boot' });
    expect(first.ciphertext.startsWith('agora:kct1:orders:1:')).toBe(true);
    expect(Buffer.from(first.sharedSecret, 'base64url').length).toBe(32);
    expect(await service.decapsulate(principal, {
      key: 'orders', ciphertext: first.ciphertext,
    })).toEqual({ key: 'orders', version: 1, sharedSecret: first.sharedSecret });

    await service.rotateKey(principal, 'orders');
    const second = await service.encapsulate(principal, { key: 'orders' });
    expect(second.version).toBe(2);
    expect(await service.decapsulate(principal, {
      key: 'orders', ciphertext: second.ciphertext,
    })).toMatchObject({ version: 2 });
  });

  it('refuses retired versions and the wrong key name', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders' });
    await service.rotateKey(principal, 'orders');
    await service.updateKeyPolicy(principal, 'orders', { minDecryptionVersion: 2 });
    await expect(service.decapsulate(principal, {
      key: 'orders', ciphertext: first.ciphertext,
    })).rejects.toMatchObject({ code: 'invalid' });

    const other = await service.createKey(principal, { name: 'invoices', type: 'ml-kem-768' });
    expect(other.name).toBe('invoices');
    // ML-KEM rejects implicitly: a foreign ciphertext does NOT throw, it opens to an unrelated
    // secret. Assert that instead of expecting `invalid` (the original plan was wrong here).
    const renamed = await service.decapsulate(principal, {
      key: 'invoices', ciphertext: first.ciphertext.replace('orders:', 'invoices:'),
    });
    expect(renamed.sharedSecret).not.toBe(first.sharedSecret);
    expect(Buffer.from(renamed.sharedSecret, 'base64url').length).toBe(32);
  });

  it('gates the new verbs and audits them', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const denied = { ...principal, capabilities: [CRYPTO_SCOPES.keysRead] };
    await expect(service.encapsulate(denied, { key: 'orders' })).rejects.toMatchObject({
      code: 'forbidden',
    });
    const page = await service.audit(principal, { page: 1, size: 50 });
    expect(page.data.some((row) => row.operation === 'encapsulate' && row.result === 'denied'))
      .toBe(true);
  });

  it('signs and verifies with ML-DSA and SLH-DSA, selecting the version from sig2', async () => {
    for (const type of ['ml-dsa-65', 'slh-dsa-sha2-128f'] as const) {
      const { service, principal } = memoryCrypto();
      await service.createKey(principal, { name: 'webhook', type });
      const signed = await service.sign(principal, { key: 'webhook', message: 'body' });
      expect(signed.signature.startsWith('agora:sig2:webhook:1:')).toBe(true);
      expect(await service.verify(principal, {
        key: 'webhook', message: 'body', signature: signed.signature,
      })).toEqual({ key: 'webhook', valid: true });
      expect((await service.verify(principal, {
        key: 'webhook', message: 'other', signature: signed.signature,
      })).valid).toBe(false);
    }
  });

  it('exposes a PQ public half without putting it in JWKS', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const view = await service.publicKey(principal, 'orders');
    expect(view).toMatchObject({ key: 'orders', type: 'ml-kem-768' });
    if (!('publicKey' in view)) throw new Error('expected a PQ public key');
    expect(view.publicKey).toBeTypeOf('string');
    expect((await service.jwks(principal, 'orders')).keys).toEqual([]);
  });

  it('refuses PQ types on encrypt and classical types on encapsulate', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'kem', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'aes', type: 'aes256-gcm' });
    await expect(service.encrypt(principal, { key: 'kem', plaintext: 'x' }))
      .rejects.toMatchObject({ code: 'unsupported' });
    await expect(service.encapsulate(principal, { key: 'aes' }))
      .rejects.toMatchObject({ code: 'unsupported' });
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- pq_operations`
Expected: FAIL — `service.encapsulate` is not a function.

- [ ] **Step 3: Implement service operations**

Add to the `service.ts` imports from `@adonis-agora/crypto-core`: `type DecapsulateInput`, `type DecapsulateResult`, `type EncapsulateInput`, `type EncapsulateResult`, `isKemKeyType`, `isPqSigningKeyType`, `KEM_KEY_TYPES`, `PQ_SIGNING_KEY_TYPES`. Add imports:

```ts
import { decapsulatePq, encapsulatePq, signPq, verifyPq } from './pqc.js';
import { buildKct, buildSig2, readKct, readSig2 } from './pq_wire.js';
import type { PqPublicKey, StoredPublicKey } from '@adonis-agora/crypto-core';
```

Change `createKey`'s hardcoded allow-list (`service.ts:436-443`) to:

```ts
if (!isCryptoKeyType(input.type)) {
  throw new CryptoError('invalid', `crypto: unknown key type "${input.type}"`);
}
```
(add `isCryptoKeyType` to the core import).

Change `#material` to pass the public metadata:

```ts
async #material(record: CryptoKeyRecord, version: CryptoKeyVersionRecord): Promise<KeyMaterial> {
  return openMaterial(
    this.keyring, record.partition, record.name, version.version,
    record.type, version.sealed, version.publicKey,
  );
}
```

Insert after `decrypt`:

```ts
async encapsulate(principal: CryptoPrincipal, input: EncapsulateInput): Promise<EncapsulateResult> {
  this.#assertPartition(principal);
  const name = assertString(input?.key, 'key');
  const context = assertContext(input.context);
  return this.#perform(
    principal, 'encapsulate', name, cryptoScope('encapsulate', name), async () => {
      const record = await this.#keyRecord(principal, name);
      this.#assertType(record, KEM_KEY_TYPES, 'encapsulate');
      const chosen = await this.#versionFor(record, undefined);
      const material = await this.#material(record, chosen);
      if (material.kind !== record.type) {
        throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
      }
      const { ciphertext, sharedSecret } = encapsulatePq(material.kind, material.publicKey);
      return {
        result: {
          key: name,
          version: chosen.version,
          ciphertext: buildKct(name, chosen.version, ciphertext),
          sharedSecret,
        },
        version: chosen.version,
      };
    },
    context !== undefined ? { context } : undefined,
  );
}

async decapsulate(principal: CryptoPrincipal, input: DecapsulateInput): Promise<DecapsulateResult> {
  this.#assertPartition(principal);
  const name = assertString(input?.key, 'key');
  const context = assertContext(input.context);
  return this.#perform(
    principal, 'decapsulate', name, cryptoScope('decapsulate', name), async () => {
      const record = await this.#keyRecord(principal, name);
      this.#assertType(record, KEM_KEY_TYPES, 'decapsulate');
      const parsed = readKct(input.ciphertext);
      if (!parsed || parsed.key !== name) {
        throw new CryptoError('invalid', 'crypto: not an agora:kct1 ciphertext for this key');
      }
      const version = await this.#versionFor(record, parsed.version);
      const material = await this.#material(record, version);
      if (material.kind !== record.type) {
        throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
      }
      return {
        result: {
          key: name,
          version: version.version,
          sharedSecret: decapsulatePq(material.kind, parsed.ciphertext, material.seed),
        },
        version: version.version,
      };
    },
    context !== undefined ? { context } : undefined,
  );
}
```

In `sign`, replace the material branch with:

```ts
if (isPqSigningKeyType(record.type)) {
  if (!chosen.kid) throw new CryptoError('unreadable', `crypto: "${name}" has no kid on v${chosen.version}`);
  const signature = signPq(record.type, material.seed, bytes);
  return {
    result: { key: name, kid: chosen.kid, signature: buildSig2(name, chosen.version, signature) },
    version: chosen.version,
  };
}
if (material.kind !== 'ed25519') { /* existing error */ }
```
Add `kid` to `CryptoKeyVersionRecord` set by `sealMaterial` (already populated); `chosen.kid` is always present for PQ keys.

In `verify`, insert before the classical `kitVerify` path. **As built** (the snippet the plan
originally carried read `publicKey.x` straight from the stored column, which the Task 4 review
established is not a trust anchor):

```ts
if (isPqSigningKeyType(record.type)) {
  const parsed = readSig2(signature);
  if (parsed.key !== name) return { result: { key: name, valid: false } };
  const version = await this.#versionFor(record, parsed.version, { ignorePolicy: true });
  // Re-derived from the sealed seed, never the unsealed public_key column.
  const material = await this.#material(record, version);
  if (!('seed' in material) || !isPqSigningKeyType(material.kind))
    throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
  const valid = await verifyPqAsync(record.type, material.publicKey, bytes, parsed.signature);
  return { result: { key: name, valid } };
}
```

Both PQ verbs go through a `pqCall(...)` wrapper that maps adapter `TypeError`s and Node errors to
`CryptoError('invalid', …)`; a raw primitive failure must never surface as an untyped 500.

Classical `verify` must also stop reading the OKP column: derive each version's half from its sealed
private material, skipping versions that will not open (availability, not integrity — a keyring
problem must not turn a good signature into a rejection).

In `#publicView`, return the right union member. **The public half is always derived; never read
`version.publicKey` as the value to publish** — that column sits outside the keyring AAD:

```ts
async #publicView(record, version): Promise<PublicKeyResult> {
  if (!version.kid) throw new CryptoError('unreadable', ...);
  const material = await this.#material(record, version);
  if (record.type === 'x25519' || record.type === 'ed25519') {
    const jwk = publicJwkOf(material.privateKey);
    return { key: record.name, type: record.type, kid: version.kid, jwk, jwks: { keys: [jwk] } };
  }
  return { key: record.name, type: material.kind, kid: version.kid, publicKey: material.publicKey };
}
```

In `jwks`, filter to OKP only and derive each half from sealed material:

```ts
async jwks(principal, name): Promise<{ keys: PublicJwk[] }> {
  // ... same service call ...
  const keys: PublicJwk[] = [];
  for (const version of versions) {
    if (version.publicKey?.kty !== 'OKP') continue; // decides *whether* to derive, nothing more
    const material = await this.#material(record, version).catch(() => undefined);
    if (material?.kind === 'x25519' || material?.kind === 'ed25519') {
      keys.push(publicJwkOf(material.privateKey));
    }
  }
  return { result: { keys: keys.reverse() } };
}
```

The same rule applies to `#versionView`: the console renders `versions[].publicKey` under "what a
caller verifies a signature with", so copying the column there publishes an attacker's half under
the genuine kid. Derive it (the method becomes async).
(import `PublicJwk` from core).

Add batches after `verifyBatch`:

```ts
async encapsulateBatch(principal, items): Promise<BatchResult<EncapsulateResult>> {
  return this.#runBatch(this.#batch<EncapsulateInput>(items), (item) => this.encapsulate(principal, item));
}
async decapsulateBatch(principal, items): Promise<BatchResult<DecapsulateResult>> {
  return this.#runBatch(this.#batch<DecapsulateInput>(items), (item) => this.decapsulate(principal, item));
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pnpm --filter @adonis-agora/crypto-adonis test`
Expected: PASS, including all pre-existing key/operation tests. `pnpm --filter @adonis-agora/crypto-core typecheck` also passes (widened `PublicKeyResult` may require the `jwks` return type fix above).

- [ ] **Step 5: Commit**

```bash
git add packages/adonis/src/crypto/service.ts packages/adonis/test/unit/pq_operations.spec.ts
git commit -m "feat(crypto): encapsulate/decapsulate and PQ signatures in the service"
```

---

### Task 6: `rewrap` with a destination key (algorithm migration)

**Files:**
- Modify: `packages/adonis/src/crypto/service.ts:652-781`
- Modify: `packages/core/src/index.ts` (`RewrapInput.toKey` — done in Task 1)
- Test: `packages/adonis/test/unit/rewrap_pq.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/adonis/test/unit/rewrap_pq.spec.ts
import { describe, expect, it } from 'vitest';
import { memoryCrypto } from '../../src/testing/index.js';

describe('rewrap across keys and algorithms', () => {
  it('keeps same-key rewrap byte-for-byte compatible with today', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const old = await service.encrypt(principal, { key: 'orders', plaintext: 'card 4242' });
    await service.rotateKey(principal, 'orders');
    const rewrapped = await service.rewrap(principal, { key: 'orders', ciphertext: old.ciphertext });
    expect(rewrapped).toMatchObject({ key: 'orders', version: 2 });
    expect(rewrapped.ciphertext.startsWith('agora:ct1:orders:2:')).toBe(true);
    expect((await service.decrypt(principal, {
      key: 'orders', ciphertext: rewrapped.ciphertext,
    })).plaintext).toBe('card 4242');
  });

  it('moves a classical ciphertext to an ML-KEM key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'orders-pq', type: 'ml-kem-768' });
    const old = await service.encrypt(principal, { key: 'legacy', plaintext: 'card 4242', aad: 'row-1' });
    const moved = await service.rewrap(principal, {
      key: 'legacy', toKey: 'orders-pq', ciphertext: old.ciphertext, aad: 'row-1',
    });
    expect(moved.ciphertext.startsWith('agora:kw1:orders-pq:1:')).toBe(true);
    expect((await service.decrypt(principal, {
      key: 'orders-pq', ciphertext: moved.ciphertext, aad: 'row-1',
    })).plaintext).toBe('card 4242');
  });

  it('moves a KEM-wrapped payload between PQ keys', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'a', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'b', type: 'ml-kem-1024' });
    // First migration produces an agora:kw1 payload under 'a'; the second moves it to 'b'.
    const underA = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'a',
      ciphertext: (await service.encrypt(principal, { key: 'legacy', plaintext: 'card 4242' })).ciphertext,
    });
    expect(underA.ciphertext.startsWith('agora:kw1:a:1:')).toBe(true);
    const underB = await service.rewrap(principal, {
      key: 'a', toKey: 'b', ciphertext: underA.ciphertext,
    });
    expect(underB.ciphertext.startsWith('agora:kw1:b:1:')).toBe(true);
    expect((await service.decrypt(principal, { key: 'b', ciphertext: underB.ciphertext })).plaintext)
      .toBe('card 4242');
  });

  it('requires capabilities on both keys and records them in the audit trail', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'b', type: 'aes256-gcm' });
    const old = await service.encrypt(principal, { key: 'a', plaintext: 'x' });
    const lackingB = {
      ...principal,
      capabilities: ['crypto:rewrap:a', 'crypto:encrypt:a', 'crypto:decrypt:a'],
    };
    await expect(service.rewrap(lackingB, {
      key: 'a', toKey: 'b', ciphertext: old.ciphertext,
    })).rejects.toMatchObject({ code: 'forbidden' });

    const both = {
      ...principal,
      capabilities: [
        'crypto:rewrap:a', 'crypto:encrypt:a', 'crypto:decrypt:a',
        'crypto:rewrap:b', 'crypto:encrypt:b',
      ],
    };
    const moved = await service.rewrap(both, { key: 'a', toKey: 'b', ciphertext: old.ciphertext });
    expect(moved.key).toBe('b');
    const page = await service.audit(principal, { page: 1, size: 50 });
    expect(page.data.some((row) => row.operation === 'rewrap' &&
      row.metadata?.toKey === 'b')).toBe(true);
  });

  it('refuses a signing key as destination', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'sig', type: 'ml-dsa-65' });
    const old = await service.encrypt(principal, { key: 'a', plaintext: 'x' });
    await expect(service.rewrap(principal, {
      key: 'a', toKey: 'sig', ciphertext: old.ciphertext,
    })).rejects.toMatchObject({ code: 'unsupported' });
  });
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-adonis test -- rewrap_pq`
Expected: FAIL — `toKey` is ignored / `agora:kw1` is not opened.

- [ ] **Step 3: Implement cross-key rewrap**

Add to `service.ts` imports: `isKemKeyType` (already), `buildKw`, `readKw`, `wrapKem`, `unwrapKem` from `./pq_wire.js`; `kemAeadKey` from `./pqc.js`.

Extend `#open` to accept KEM keys and `agora:kw1:`:

- Change `this.#assertType(record, ENCRYPTION_KEY_TYPES, 'decrypt')` to
  `this.#assertType(record, [...ENCRYPTION_KEY_TYPES, ...KEM_KEY_TYPES], 'decrypt')`.
- In the version-discovery branch:

```ts
if (record.type === 'x25519') {
  // existing sealedToKid lookup
} else if (isKemKeyType(record.type)) {
  const parsed = readKw(ciphertext);
  if (parsed.key !== record.name) {
    throw new CryptoError('invalid', `crypto: the ciphertext belongs to key "${parsed.key}"`);
  }
  versionNumber = parsed.version;
} else {
  // existing readCiphertext branch
}
```
- In the material branch, before the `x25519` check:

```ts
if (isKemKeyType(record.type)) {
  if (material.kind !== record.type) throw new CryptoError('unreadable', ...);
  const parsed = readKw(ciphertext);
  const shared = decapsulatePq(material.kind, parsed.kem, material.seed);
  const key = kemAeadKey(shared, { key: record.name, version: versionNumber, type: record.type });
  return { record, version, plaintext: unwrapKem(key, parsed.payload, {
    key: record.name, version: versionNumber, aad,
  }) };
}
```

Add a private seal helper before `rewrap`:

```ts
async #seal(
  name: string, record: CryptoKeyRecord, version: CryptoKeyVersionRecord,
  material: KeyMaterial, plaintext: string, aad: string | undefined,
): Promise<string> {
  if (material.kind === 'x25519') {
    return sealTo(material.publicKey, plaintext, { ...(aad !== undefined ? { aad } : {}) });
  }
  if (material.kind === 'aes256-gcm') {
    return sealAead(material.key, plaintext, {
      key: name, version: version.version, ...(aad !== undefined ? { aad } : {}),
    });
  }
  if (isKemKeyType(material.kind)) {
    const { ciphertext, sharedSecret } = encapsulatePq(material.kind, material.publicKey);
    const key = kemAeadKey(sharedSecret, { key: name, version: version.version, type: material.kind });
    const payload = wrapKem(key, plaintext, {
      key: name, version: version.version, aad,
    });
    return buildKw(name, version.version, ciphertext, payload);
  }
  throw new CryptoError('unsupported', `crypto: ${record.type} cannot wrap data`);
}
```

Replace the body of `rewrap` with:

```ts
async rewrap(principal: CryptoPrincipal, input: RewrapInput): Promise<RewrapResult> {
  this.#assertPartition(principal);
  const name = assertString(input?.key, 'key');
  const to = input?.toKey === undefined ? undefined : assertString(input.toKey, 'toKey');
  const context = assertContext(input.context);
  const destination = to ?? name;
  const required = Array.from(new Set([
    cryptoScope('rewrap', name),
    cryptoScope('decrypt', name),
    cryptoScope('rewrap', destination),
    cryptoScope('encrypt', destination),
  ]));
  return this.#perform(
    principal, 'rewrap', name, required, async () => {
      const opened = await this.#open(principal, { ...input, key: name });
      const target = await this.#keyRecord(principal, destination);
      const latest = await this.#versionFor(target, undefined);
      const material = await this.#material(target, latest);
      const ciphertext = await this.#seal(
        destination, target, latest, material, opened.plaintext, assertAad(input.aad),
      );
      return { result: { key: destination, version: latest.version, ciphertext },
        version: latest.version };
    },
    {
      ...(context !== undefined ? { context } : {}),
      ...(to !== undefined ? { toKey: to } : {}),
    },
  );
}
```

Refactor `encrypt` to call `#seal` too, so classical behaviour stays identical:

```ts
// replace branches at service.ts:619-648
const ciphertext = await this.#seal(name, record, chosen, material, plaintext, aad);
return { result: { key: name, version: chosen.version, ciphertext }, version: chosen.version };
```
Note: `encrypt` keeps `#assertType(record, ENCRYPTION_KEY_TYPES, 'encrypt')`, so ML-KEM keys are still rejected there.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pnpm --filter @adonis-agora/crypto-adonis test`
Expected: PASS. The old `rewrap` tests still pass because `toKey` is undefined and the destination is the source key.

- [ ] **Step 5: Commit**

```bash
git add packages/adonis/src/crypto/service.ts packages/adonis/test/unit/rewrap_pq.spec.ts
git commit -m "feat(crypto): rewrap to a destination key for algorithm migration"
```

---

### Task 7: Wire the two new verbs through client, transport, HTTP, RPC and facades

**Files:**
- Modify: `packages/core/src/client.ts:1-27,191-233`, `transport.ts:15-35,156-175`
- Modify: `packages/adonis/src/http/api.ts:32-33,102-122,231-269`, `transports/rpc.ts:34-53,103-153`, `operations.ts:1-73,89-118,122-190,210-242`, `services/main.ts:1-25,60-88`, `src/index.ts:1-63`, `commands/keys.ts:55`, `src/dashboard/console.ts:291-303`
- Modify: `packages/dashboard/src/client/crypto-client.ts:9-18`, `src/app/AuditPage.tsx:12-27`
- Test: `packages/core/test/client_pqc.spec.ts` (new), `packages/adonis/test/unit/http_pqc.spec.ts` (new)

- [ ] **Step 1: Write the failing test**

```ts
// packages/core/test/client_pqc.spec.ts
import { createServer } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { createCryptoClient } from '../src/client.js';

const servers: ReturnType<typeof createServer>[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await new Promise<void>((r) => server.close(() => r()));
});

function fake() {
  const seen: Array<{ path: string; body: unknown }> = [];
  const server = createServer((req, res) => {
    let text = '';
    req.on('data', (chunk) => { text += String(chunk); });
    req.on('end', () => {
      seen.push({ path: req.url ?? '', body: text ? JSON.parse(text) : undefined });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ key: 'orders', version: 1,
        ciphertext: 'agora:kct1:orders:1:Y3Q', sharedSecret: 'c2VjcmV0', results: [] }));
    });
  });
  servers.push(server);
  return { seen, listen: () => new Promise<number>((resolve) =>
    server.listen(0, '127.0.0.1', () => resolve((server.address() as { port: number }).port))) };
}

describe('typed client: KEM verbs', () => {
  it('posts encapsulate, decapsulate and their batches', async () => {
    const fakeServer = fake();
    const port = await fakeServer.listen();
    const client = createCryptoClient({
      url: `http://127.0.0.1:${port}/_crypto`, partition: 'shop', token: 't', fetch,
    });
    await client.encapsulate({ key: 'orders' });
    await client.decapsulate({ key: 'orders', ciphertext: 'agora:kct1:orders:1:Y3Q' });
    await client.encapsulateBatch([{ key: 'orders' }]);
    expect(fakeServer.seen.map((entry) => entry.path)).toEqual([
      '/v1/encapsulate', '/v1/decapsulate', '/v1/encapsulate/batch',
    ]);
  });
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pnpm --filter @adonis-agora/crypto-core test -- client_pqc`
Expected: FAIL — `client.encapsulate` is not a function.

- [ ] **Step 3: Wire client and transport**

In `packages/core/src/client.ts`, add `type DecapsulateInput`, `type DecapsulateResult`, `type EncapsulateInput`, `type EncapsulateResult` to the import from `./index.js`, then add after `decrypt`:

```ts
encapsulate(input: EncapsulateInput): Promise<EncapsulateResult> {
  return this.#request('POST', '/v1/encapsulate', input);
}
decapsulate(input: DecapsulateInput): Promise<DecapsulateResult> {
  return this.#request('POST', '/v1/decapsulate', input);
}
```
and after `decryptBatch`:

```ts
encapsulateBatch(inputs: readonly EncapsulateInput[]): Promise<BatchResult<EncapsulateResult>> {
  return this.#request('POST', '/v1/encapsulate/batch', { items: inputs });
}
decapsulateBatch(inputs: readonly DecapsulateInput[]): Promise<BatchResult<DecapsulateResult>> {
  return this.#request('POST', '/v1/decapsulate/batch', { items: inputs });
}
```

In `packages/core/src/transport.ts`, add `'encapsulate', 'decapsulate'` to `TRANSPORT_OPERATIONS` (after `decrypt`) and to `TRANSPORT_HTTP_PATHS`:

```ts
encapsulate: '/v1/encapsulate',
decapsulate: '/v1/decapsulate',
```

- [ ] **Step 4: Wire HTTP and RPC**

In `packages/adonis/src/http/api.ts`:

```ts
const OPERATIONS = [
  'encrypt', 'decrypt', 'encapsulate', 'decapsulate', 'rewrap', 'datakeys', 'sign', 'verify', 'hmac',
] as const;
const BATCHES = ['encrypt', 'decrypt', 'encapsulate', 'decapsulate', 'sign', 'verify'] as const;
```
In the `operation` switch add:

```ts
case 'encapsulate': return ctx.response.json(await service.encapsulate(principal, body as never));
case 'decapsulate': return ctx.response.json(await service.decapsulate(principal, body as never));
```
In the `batch` switch add the two cases calling `service.encapsulateBatch` / `decapsulateBatch`. The CORS path list already spreads `OPERATIONS`/`BATCHES`, so it updates automatically.

In `packages/adonis/src/transports/rpc.ts`, add `'encapsulate', 'decapsulate'` to the `OPERATIONS` set and the `run` switch:

```ts
case 'encapsulate': return service.encapsulate(principal, input as never);
case 'decapsulate': return service.decapsulate(principal, input as never);
```

- [ ] **Step 5: Wire facades, CLI and console**

In `packages/adonis/src/operations.ts`: add the four new types to the core import; add to `CryptoOperations`:

```ts
encapsulate(input: EncapsulateInput): Promise<EncapsulateResult>;
decapsulate(input: DecapsulateInput): Promise<DecapsulateResult>;
encapsulateBatch(inputs: readonly EncapsulateInput[]): Promise<BatchResult<EncapsulateResult>>;
decapsulateBatch(inputs: readonly DecapsulateInput[]): Promise<BatchResult<DecapsulateResult>>;
```
In `localOperations`' returned object, add:

```ts
encapsulate: (input) => service.encapsulate(principal, input),
decapsulate: (input) => service.decapsulate(principal, input),
encapsulateBatch: (items) => service.encapsulateBatch(principal, items),
decapsulateBatch: (items) => service.decapsulateBatch(principal, items),
```

In `remoteOperations`, add the four fields to the `client: { ... }` parameter shape (typed as
`CryptoOperations['encapsulate']` etc.), then add to its returned object:

```ts
encapsulate: (input) => client.encapsulate(input),
decapsulate: (input) => client.decapsulate(input),
encapsulateBatch: (inputs) => client.encapsulateBatch(inputs),
decapsulateBatch: (inputs) => client.decapsulateBatch(inputs),
```

In `transportOperations`' returned object, add:

```ts
encapsulate: (input) => call('encapsulate', input),
decapsulate: (input) => call('decapsulate', input),
encapsulateBatch: (items) => call('encapsulate', { items, batch: true }),
decapsulateBatch: (items) => call('decapsulate', { items, batch: true }),
```

In `packages/adonis/services/main.ts`, add the types to the import and the methods:

```ts
encapsulate(input: EncapsulateInput): Promise<EncapsulateResult> {
  return getRuntime().operations.encapsulate(input);
},
decapsulate(input: DecapsulateInput): Promise<DecapsulateResult> {
  return getRuntime().operations.decapsulate(input);
},
```

In `packages/adonis/src/index.ts`, re-export `KEM_KEY_TYPES`, `ML_DSA_KEY_TYPES`, `SLH_DSA_KEY_TYPES`, `PQ_SIGNING_KEY_TYPES`, `PQ_KEY_TYPES`, `isKemKeyType`, `isPqSigningKeyType`, `EncapsulateInput`, `EncapsulateResult`, `DecapsulateInput`, `DecapsulateResult`, `PqPublicKey`, `StoredPublicKey` from core, plus `buildKct`, `readKct`, `buildKw`, `readKw`, `buildSig2`, `readSig2` from `./crypto/pq_wire.js`.

In `packages/adonis/commands/keys.ts:55`, change the flag description to:

```ts
@flags.string({ description: 'Key type: aes256-gcm | x25519 | ed25519 | hmac-sha256 | ml-kem-512 | ml-kem-768 | ml-kem-1024 | ml-dsa-44 | ml-dsa-65 | ml-dsa-87 | slh-dsa-*' })
```

In `packages/adonis/src/dashboard/console.ts`, replace the hardcoded `keyTypes` with `CRYPTO_KEY_TYPES` (add it to the core import at the top) and add the two scopes to `capabilityLegend`:

```ts
keyTypes: CRYPTO_KEY_TYPES,
capabilityLegend: [..., 'crypto:encapsulate:<key>', 'crypto:decapsulate:<key>', ...],
```

In `packages/dashboard/src/client/crypto-client.ts`, extend `KeyType` to include all 18 PQ names and widen `KeyVersion.publicKey` to `{ crv?: string; kty?: string; alg?: string; x: string; kid: string }`. Update the type pickers in `packages/dashboard/src/app/KeysPage.tsx:21,33` and the public-half panel in `KeyPage.tsx:261` to use the same union; add `'encapsulate'`/`'decapsulate'` to the audit filter list in `AuditPage.tsx:12-27`.

- [ ] **Step 6: Run all tests and commit**

Run: `pnpm test`
Expected: all package tests pass (core client fake-server, adonis HTTP harness, dashboard).

```bash
git add packages/core/src/client.ts packages/core/src/transport.ts packages/core/test/client_pqc.spec.ts packages/adonis/src/http/api.ts packages/adonis/src/transports/rpc.ts packages/adonis/src/operations.ts packages/adonis/services/main.ts packages/adonis/src/index.ts packages/adonis/commands/keys.ts packages/adonis/src/dashboard/console.ts packages/dashboard/src
git commit -m "feat: expose KEM operations across HTTP, transport, CLI and console"
```

---

### Task 8: Browser PQ support (`@noble/post-quantum` + `agora:pk2:`)

**Files:**
- Create: `packages/react/src/pqc.ts`
- Modify: `packages/react/src/index.ts`, `packages/react/package.json`
- Test: `packages/react/test/pqc.spec.ts` (new)

- [ ] **Step 1: Add the dependency**

Run from the repo root:

```bash
pnpm add @noble/post-quantum@0.7.1 --filter @adonis-agora/crypto-react
```
Expected: `packages/react/package.json` lists `@noble/post-quantum` under `dependencies` and `pnpm-lock.yaml` is updated.

- [ ] **Step 2: Write the failing interop test**

```ts
// packages/react/test/pqc.spec.ts
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';
import {
  decapsulatePq,
  encapsulatePq,
  generatePqKeyPair,
  verifyPq,
} from '../../adonis/src/crypto/pqc.js';
import {
  decapsulate,
  encapsulate,
  generatePqKeyPair as browserKeygen,
  openPqWith,
  sealPqTo,
  sign,
  verify,
} from '../src/pqc.js';

const fromB64 = (s: string) => Uint8Array.from(Buffer.from(s, 'base64url'));
const toB64 = (b: Uint8Array) => Buffer.from(b).toString('base64url');

describe('browser ↔ native post-quantum interop', () => {
  it('ML-KEM-768: the native seed expands identically in noble, and both directions interop', () => {
    const native = generatePqKeyPair('ml-kem-768');
    const keys = ml_kem768.keygen(fromB64(native.seed));
    expect(toB64(keys.publicKey)).toBe(native.publicKey);

    const nativeWrapped = encapsulatePq('ml-kem-768', native.publicKey);
    expect(toB64(decapsulate('ml-kem-768', nativeWrapped.ciphertext, toB64(keys.secretKey))))
      .toBe(nativeWrapped.sharedSecret);

    const browserWrapped = encapsulate('ml-kem-768', native.publicKey);
    expect(toB64(browserWrapped.ciphertext)).toBe(nativeWrapped.ciphertext);
    expect(decapsulatePq('ml-kem-768', browserWrapped.ciphertext, native.seed))
      .toBe(browserWrapped.sharedSecret);
  });

  it('ML-DSA-65: browser signs, native verifies and vice versa', () => {
    const native = generatePqKeyPair('ml-dsa-65');
    const message = new TextEncoder().encode('laudo');
    const keys = ml_dsa65.keygen(fromB64(native.seed));
    expect(toB64(keys.publicKey)).toBe(native.publicKey);
    const sig = sign('ml-dsa-65', toB64(keys.secretKey), message);
    expect(verifyPq('ml-dsa-65', native.publicKey, message, sig)).toBe(true);
    expect(verify('ml-dsa-65', native.publicKey, message, sig)).toBe(true);
  });

  it('seals and opens an agora:pk2 envelope', () => {
    const pair = browserKeygen('ml-kem-768');
    const sealed = sealPqTo(pair, 'laudo do paciente', { aad: 'grant:7' });
    expect(sealed.startsWith('agora:pk2:')).toBe(true);
    expect(sealed).not.toContain('paciente');
    expect(openPqWith(pair, sealed, { aad: 'grant:7' })).toBe('laudo do paciente');
    expect(() => openPqWith(pair, sealed, { aad: 'wrong' })).toThrow();
  });
});
```

- [ ] **Step 3: Run it to verify it fails**

Run: `pnpm --filter @adonis-agora/crypto-react test -- pqc`
Expected: FAIL — module `../src/pqc.js` not found.

- [ ] **Step 4: Implement browser PQ primitives**

```ts
// packages/react/src/pqc.ts
import type { PqKeyType } from '@adonis-agora/crypto-core';
import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s,
  slh_dsa_sha2_256f, slh_dsa_sha2_256s, slh_dsa_shake_128f, slh_dsa_shake_128s,
  slh_dsa_shake_192f, slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
} from '@noble/post-quantum/slh-dsa.js';
import { fromBase64Url, toBase64Url } from './browser.js';

interface PqAlgorithm {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

const ALGORITHMS = {
  'ml-kem-512': ml_kem512, 'ml-kem-768': ml_kem768, 'ml-kem-1024': ml_kem1024,
  'ml-dsa-44': ml_dsa44, 'ml-dsa-65': ml_dsa65, 'ml-dsa-87': ml_dsa87,
  'slh-dsa-sha2-128f': slh_dsa_sha2_128f, 'slh-dsa-sha2-128s': slh_dsa_sha2_128s,
  'slh-dsa-sha2-192f': slh_dsa_sha2_192f, 'slh-dsa-sha2-192s': slh_dsa_sha2_192s,
  'slh-dsa-sha2-256f': slh_dsa_sha2_256f, 'slh-dsa-sha2-256s': slh_dsa_sha2_256s,
  'slh-dsa-shake-128f': slh_dsa_shake_128f, 'slh-dsa-shake-128s': slh_dsa_shake_128s,
  'slh-dsa-shake-192f': slh_dsa_shake_192f, 'slh-dsa-shake-192s': slh_dsa_shake_192s,
  'slh-dsa-shake-256f': slh_dsa_shake_256f, 'slh-dsa-shake-256s': slh_dsa_shake_256s,
} as Record<PqKeyType, PqAlgorithm>;

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const SEALED_PREFIX = 'agora:pk2:';
const KID = /^[A-Za-z0-9._-]{1,128}$/;

function random(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export interface BrowserPqKeyPair {
  alg: PqKeyType;
  kid: string;
  /** base64url raw-public bytes. */
  publicKey: string;
  /** base64url of noble's expanded secret key (not a seed: seed sizes vary per algorithm). */
  secretKey: string;
}

export function generatePqKeyPair(
  alg: PqKeyType, options: { kid?: string } = {},
): BrowserPqKeyPair {
  const keys = ALGORITHMS[alg].keygen();
  const kid = options.kid ?? toBase64Url(sha256(keys.publicKey));
  if (!KID.test(kid)) throw new Error('crypto: kid must match [A-Za-z0-9._-]{1,128}');
  return {
    alg, kid,
    publicKey: toBase64Url(keys.publicKey),
    secretKey: toBase64Url(keys.secretKey),
  };
}

export function encapsulate(alg: PqKeyType, publicKey: string) {
  const result = ALGORITHMS[alg].encapsulate(fromBase64Url(publicKey));
  return {
    ciphertext: toBase64Url(result.ciphertext),
    sharedSecret: toBase64Url(result.sharedSecret),
  };
}

export function decapsulate(alg: PqKeyType, ciphertext: string, secretKey: string): Uint8Array {
  return ALGORITHMS[alg].decapsulate(fromBase64Url(ciphertext), fromBase64Url(secretKey));
}

export function sign(alg: PqKeyType, secretKey: string, message: Uint8Array): string {
  return toBase64Url(ALGORITHMS[alg].sign(message, fromBase64Url(secretKey)));
}

export function verify(alg: PqKeyType, publicKey: string, message: Uint8Array, signature: string) {
  return ALGORITHMS[alg].verify(fromBase64Url(signature), message, fromBase64Url(publicKey));
}

const contentKey = (shared: Uint8Array, kid: string, kemCt: string) =>
  hkdf(sha256, shared, new Uint8Array(0), encoder.encode(
    JSON.stringify(['agora:pk2', kid, kemCt]),
  ), 32);
const aadOf = (kid: string, aad: string | undefined) =>
  encoder.encode(JSON.stringify(['agora:pk2', kid, aad ?? null]));

export interface PqSealOptions { aad?: string }

/** `agora:pk2:<kid>:<kem ciphertext>:<iv>:<tag>:<body>` — ML-KEM + HKDF-SHA256 + AES-256-GCM. */
export function sealPqTo(recipient: BrowserPqKeyPair, value: string, options: PqSealOptions = {}): string {
  const { ciphertext, sharedSecret } = encapsulate(recipient.alg, recipient.publicKey);
  const key = contentKey(fromBase64Url(sharedSecret), recipient.kid, ciphertext);
  const iv = random(12);
  const sealed = gcm(key, iv, aadOf(recipient.kid, options.aad)).encrypt(encoder.encode(value));
  const tag = sealed.slice(sealed.length - 16);
  const body = sealed.slice(0, sealed.length - 16);
  return `${SEALED_PREFIX}${[
    recipient.kid, ciphertext, toBase64Url(iv), toBase64Url(tag), toBase64Url(body),
  ].join(':')}`;
}

export function openPqWith(
  privateKey: BrowserPqKeyPair, sealed: string, options: PqSealOptions = {},
): string {
  if (typeof sealed !== 'string' || !sealed.startsWith(SEALED_PREFIX)) {
    throw new Error('crypto: not an agora:pk2 value');
  }
  const [kid, kemCt, ivPart, tagPart, bodyPart, ...extra] =
    sealed.slice(SEALED_PREFIX.length).split(':');
  if (!kid || !KID.test(kid) || extra.length > 0) throw new Error('crypto: malformed agora:pk2 value');
  if (kid !== privateKey.kid || privateKey.alg !== 'ml-kem-768') {
    throw new Error('crypto: no ML-KEM private key with that kid');
  }
  const shared = decapsulate(privateKey.alg, kemCt ?? '', privateKey.secretKey);
  const key = contentKey(shared, kid, kemCt ?? '');
  const iv = fromBase64Url(ivPart ?? '');
  const tag = fromBase64Url(tagPart ?? '');
  const body = bodyPart ? fromBase64Url(bodyPart) : new Uint8Array(0);
  const combined = new Uint8Array(body.length + tag.length);
  combined.set(body);
  combined.set(tag, body.length);
  try {
    return decoder.decode(gcm(key, iv, aadOf(kid, options.aad)).decrypt(combined));
  } catch {
    throw new Error('crypto: agora:pk2 value did not open (tampered or wrong aad)');
  }
}

export function sealedPqKid(sealed: string): string | undefined {
  if (typeof sealed !== 'string' || !sealed.startsWith(SEALED_PREFIX)) return undefined;
  const kid = sealed.slice(SEALED_PREFIX.length).split(':')[0];
  return kid && KID.test(kid) ? kid : undefined;
}
```

Export everything from `packages/react/src/index.ts` by appending:

```ts
export {
  decapsulate as decapsulatePq,
  encapsulate as encapsulatePq,
  generatePqKeyPair as generatePqKeyPairPq,
  openPqWith,
  sign as signPq,
  sealedPqKid,
  sealPqTo,
  verify as verifyPq,
  type BrowserPqKeyPair,
  type PqSealOptions,
} from './pqc.js';
```

- [ ] **Step 5: Run tests and commit**

Run: `pnpm --filter @adonis-agora/crypto-react test`
Expected: PASS — the existing X25519 `agora:pk1` tests and the new interop tests both pass. If `toB64(keys.publicKey) !== native.publicKey` for a variant, check that both sides use the same `raw-seed` expansion (do not paper over it by weakening the assertion).

```bash
git add packages/react/src/pqc.ts packages/react/src/index.ts packages/react/package.json packages/react/test/pqc.spec.ts pnpm-lock.yaml
git commit -m "feat(react): browser post-quantum keys and agora:pk2 envelope"
```

---

### Task 9: Docs, changeset and final verification

**Files:**
- Modify: `README.md:9-14,51-59`, `docs/keys.mdx`, `docs/operations.mdx`, `docs/authentication.mdx`, `docs/performance.mdx`, `docs/index.mdx`, `docs/meta.json`, `docs/react.mdx`, `docs/sharing.mdx`
- Create: `docs/post-quantum.mdx`, `.changeset/post-quantum-crypto.md`

- [ ] **Step 1: Add the user-facing docs page**

```mdx
---
title: Post-quantum cryptography
---

# Post-quantum cryptography

`@adonis-agora/crypto` supports 18 NIST-standardized post-quantum key types:

| Family | Types | Use |
| --- | --- | --- |
| ML-KEM (FIPS 203) | `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` | `encapsulate` / `decapsulate` |
| ML-DSA (FIPS 204) | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `sign` / `verify` |
| SLH-DSA (FIPS 205) | `slh-dsa-sha2-*`, `slh-dsa-shake-*` (128/192/256 × f/s) | `sign` / `verify` |

```ts
await crypto.keys.create({ name: 'orders-pq', type: 'ml-kem-768' })
const { ciphertext, sharedSecret } = await crypto.encapsulate({ key: 'orders-pq' })
const opened = await crypto.decapsulate({ key: 'orders-pq', ciphertext })
// sharedSecret === opened.sharedSecret
```

A raw KEM secret is **not** an AES key. Derive one with HKDF-SHA256 and domain-separate it with the
key name, version and algorithm. `rewrap` does this for you when it wraps a payload:

```ts
const { ciphertext } = await crypto.rewrap({
  key: 'orders',       // the old, classical key
  toKey: 'orders-pq',  // the PQ destination key
  ciphertext: oldCiphertext,
})
```

Migration runbook: create the new key, dual-write/dual-read in the app, `rewrap` existing ciphertexts
or wrapped data keys, then cut over with `minDecryptionVersion` before deleting the old key.

PQ public halves are raw base64url bytes, not JWKs; `jwks` stays classical-only. In the browser,
`@adonis-agora/crypto-react` exposes `agora:pk2:` envelopes alongside the existing `agora:pk1:`.
```

Register the page in `docs/meta.json` (`"post-quantum": "Post-quantum cryptography"`), add the
types to the table in `docs/keys.mdx`, the new verbs and `agora:kct1`/`agora:kw1`/`agora:sig2`
formats to `docs/operations.mdx`, the two scopes to `docs/authentication.mdx`, and the SLH-DSA
cost warning to `docs/performance.mdx`. Update `README.md`'s key-type list and `docs/react.mdx` /
`docs/sharing.mdx` for `agora:pk2:`.

- [ ] **Step 2: Write the changeset**

```md
---
'@adonis-agora/crypto-core': minor
'@adonis-agora/crypto': minor
'@adonis-agora/crypto-react': minor
'@adonis-agora/crypto-dashboard': patch
'@adonis-agora/crypto-integrations': patch
---

**Post-quantum cryptography.** Adds 18 NIST-standardized key types (ML-KEM, ML-DSA, SLH-DSA),
`encapsulate`/`decapsulate` operations with versioned `agora:kct1:` ciphertexts, PQ `sign`/`verify`
with `agora:sig2:`, and `rewrap({ toKey })` for migrating ciphertexts between algorithms. The React
package gains browser PQ keys and `agora:pk2:` envelopes. Existing key types, envelopes and JWKS are
unchanged.
```

- [ ] **Step 3: Run the full verification**

```bash
cd /home/dudousxd/personal/oss/adonis/adonis-crypto
pnpm check:crypto-kit
pnpm typecheck
pnpm test
```
Expected: all green. `check:crypto-kit` must pass untouched — if it fails, the frozen kit was edited by mistake.

- [ ] **Step 4: Commit and hand off**

```bash
git add README.md docs .changeset/post-quantum-crypto.md
git commit -m "docs: document post-quantum crypto and migration"
git status --short --branch
```
Expected: clean tree on the current branch. Report the branch and the diff summary; do not merge.

---

## As-built notes (append as work lands; do not re-derive)

**Task 1** — 18 types + KEM contracts in core.
**Task 2** — `pqc.ts`: sync primitives, strict canonical base64url at the byte boundary.
**Task 3** — `pq_wire.ts`: `agora:kct1:`/`kw1:`/`sig2:`, exact arity, canonical base64url both ways.
**Task 4** — `material.ts`: PQ seeds sealed under the existing AAD. The public half is NOT trusted;
`openMaterial` re-derives it from the seed and compares (timing-safe). `publicKey()` serves the
derived half. Doctor separates `unsupported` (bad `type` row) from `unreadable` (keyring).
**Task 5** — service verbs. `signPqAsync`/`verifyPqAsync` run sign/verify on the libuv threadpool;
signing is the expensive op (SLH-DSA `s` ≈1.6–2.6 s). `pqCall` normalizes adapter errors.
Classical `verify` derives OKP halves from sealed material instead of the column.

**Task 6** — `rewrap({ toKey })` really migrates. `aad` is the *source* binding; `toAad` rebinds
the destination, with `null` (not `''`) as the "no aad" signal, because `aeadPurpose` distinguishes
`null` from `""`. The audit row keeps `key` as the source and moves the destination's version to
`metadata.toVersion`, since the source has no such version.
**Task 7** — the KEM verbs reach every entry point. The transport's batch dispatch was broken
before this (`{ items, batch: true }` was passed to the single operation), so encrypt/decrypt/
sign/verify batches never worked over a transport; the RPC now dispatches them.
**Task 8** — the browser surface. The plan's snippets were wrong in six places, corrected in code
(the sixth is its interop test asserting that two ML-KEM encapsulations produce the same ciphertext;
encapsulation is randomized, so the correct assertion is that each side decapsulates the other's):
`decapsulate` returns base64url like `encapsulate`; `sign`/`verify` take `PqSigningKeyType` and
`encapsulate`/`decapsulate` take `KemKeyType`; algorithm dispatch is a `Map` behind the core
guards (an object lookup answers `Object` for `'constructor'`); `publicPqKey` returns core's
`PqPublicKey` (`kty: 'AKP'`) so the server's `openMaterial` accepts it; and the kid is always
derived from the public half, with no override, because `sealPqTo` cross-checks it.
The browser validates canonical base64url itself (the shared `fromBase64Url` in `browser.ts` is
lenient for the frozen `pk1` path). A same-length seed from another family cannot be detected:
ML-KEM seeds and SLH-128 expanded keys are both 64 bytes — keep material labelled by algorithm.

### Corrections to earlier text in this plan
- The Task 5 test expecting `invalid` when a `kct1` envelope is renamed to another key was wrong:
  ML-KEM implicit rejection yields a *different secret*, not an error. Assert inequality.
- "1.5–2 s per sign/keygen" → sign is 1.6–2.6 s for SLH-DSA `s`; keygen is ≤150 ms p95.
- `kct1` is NOT authenticated: the ciphertext bytes carry no key/version binding. Use `kw1`
  (AAD-bound) whenever the caller needs to know which key produced a secret.
