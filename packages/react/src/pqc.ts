/**
 * The post-quantum half of the Agora crypto kit, in the browser: ML-KEM and ML-DSA/SLH-DSA key
 * pairs via `@noble/post-quantum`, the `agora:pk2` sealed envelope, and detached signatures that a
 * Node server verifies with `node:crypto`.
 *
 * The wire formats are the server's: a PQ public half is raw base64url bytes (never a JWK), the
 * `kid` is SHA-256 of those bytes, and `agora:pk2` is ML-KEM + HKDF-SHA256 + AES-256-GCM. X25519
 * and `agora:pk1` live in `./browser.ts` and are untouched.
 */

import {
  isKemKeyType,
  isPqSigningKeyType,
  type KemKeyType,
  type PqKeyType,
  type PqPublicKey,
  type PqSigningKeyType,
} from '@adonis-agora/crypto-core';
import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { type DSA, ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { type MLKEM, ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  type SphincsSigner,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from '@noble/post-quantum/slh-dsa.js';
import { fromBase64Url, toBase64Url } from './browser.js';

const SEALED_PREFIX = 'agora:pk2:';

const KID = /^[A-Za-z0-9._-]{1,128}$/;
const SERVER_KID_PREFIX = 'pq1:';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Algorithm tables are `Map`s, not plain objects: an object lookup answers `Object` for
 * `'constructor'`/`'toString'`, which would let an unknown algorithm sail past a truthiness check
 * and fail later (or, for `verify`, silently return `false`).
 */
const KEM_ALGORITHMS = new Map<KemKeyType, MLKEM>([
  ['ml-kem-512', ml_kem512],
  ['ml-kem-768', ml_kem768],
  ['ml-kem-1024', ml_kem1024],
]);

const SIGNING_ALGORITHMS = new Map<PqSigningKeyType, DSA | SphincsSigner>([
  ['ml-dsa-44', ml_dsa44],
  ['ml-dsa-65', ml_dsa65],
  ['ml-dsa-87', ml_dsa87],
  ['slh-dsa-sha2-128f', slh_dsa_sha2_128f],
  ['slh-dsa-sha2-128s', slh_dsa_sha2_128s],
  ['slh-dsa-sha2-192f', slh_dsa_sha2_192f],
  ['slh-dsa-sha2-192s', slh_dsa_sha2_192s],
  ['slh-dsa-sha2-256f', slh_dsa_sha2_256f],
  ['slh-dsa-sha2-256s', slh_dsa_sha2_256s],
  ['slh-dsa-shake-128f', slh_dsa_shake_128f],
  ['slh-dsa-shake-128s', slh_dsa_shake_128s],
  ['slh-dsa-shake-192f', slh_dsa_shake_192f],
  ['slh-dsa-shake-192s', slh_dsa_shake_192s],
  ['slh-dsa-shake-256f', slh_dsa_shake_256f],
  ['slh-dsa-shake-256s', slh_dsa_shake_256s],
]);

function kemEntry(alg: unknown): { alg: KemKeyType; kem: MLKEM } {
  // The core guard is the only authority on what a KEM type is; never index the map first.
  if (!isKemKeyType(alg)) throw new Error(`crypto: ${String(alg)} is not a KEM algorithm`);
  const kem = KEM_ALGORITHMS.get(alg);
  if (!kem) throw new Error(`crypto: ${String(alg)} is not a KEM algorithm`);
  return { alg, kem };
}

function signerEntry(alg: unknown): { alg: PqSigningKeyType; signer: DSA | SphincsSigner } {
  if (!isPqSigningKeyType(alg)) {
    throw new Error(`crypto: ${String(alg)} is not a signature algorithm`);
  }
  const signer = SIGNING_ALGORITHMS.get(alg);
  if (!signer) throw new Error(`crypto: ${String(alg)} is not a signature algorithm`);
  return { alg, signer };
}

/** The private-material length each algorithm expects, in bytes. */
function privateLength(alg: PqKeyType, algorithm: DSA | SphincsSigner | MLKEM): number {
  // ML-KEM and ML-DSA take a `raw-seed` (the server's format); SLH-DSA has no seed expansion on
  // either side, so its private blob *is* the expanded key.
  return alg.startsWith('slh-dsa-')
    ? (algorithm.lengths.secretKey ?? 0)
    : (algorithm.lengths.seed ?? 0);
}

function random(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * A PQ key pair as this package keeps it locally: the algorithm, the `kid` and two base64url
 * blobs. It is deliberately **not** a JWK — a PQ public key has no `crv` and no JWKS form.
 */
export interface BrowserPqKeyPair {
  alg: PqKeyType;
  /** Base64url SHA-256 of the raw public key, without the server's `pq1:` prefix. */
  kid: string;
  /** Base64url of the raw public key. */
  publicKey: string;
  /**
   * Base64url private material: noble's expanded secret key. Node's `raw-seed` export does not
   * exist for SLH-DSA and is a different length for the others, so a seed is not a portable
   * interchange format. Use {@link pqKeyPairFromSeed} to import server material.
   */
  secretKey: string;
}

/** The `kid` the crypto server publishes for a PQ public key: `pq1:` + SHA-256 of the raw bytes. */
export function serverKidOf(publicKey: string): string {
  return `${SERVER_KID_PREFIX}${toBase64Url(sha256(strictBase64Url(publicKey)))}`;
}

/** Strips the server's `pq1:` prefix, so either form of a kid is accepted as input. */
function localKid(kid: string): string {
  return kid.startsWith(SERVER_KID_PREFIX) ? kid.slice(SERVER_KID_PREFIX.length) : kid;
}

/** The kid a raw public key hashes to, unprefixed: the form the `agora:pk2` header carries. */
function kidOfRaw(publicKey: string): string {
  return toBase64Url(sha256(strictBase64Url(publicKey)));
}

/**
 * Strict base64url, matching the server's `raw()`: only the url-safe alphabet, and only a canonical
 * encoding. `fromBase64Url` in `./browser.ts` is deliberately lenient (it serves the older `pk1`
 * path, whose behaviour is frozen), so a PQ value is validated here instead: a key or signature the
 * server would refuse must not be quietly accepted in the browser.
 */
function strictBase64Url(value: unknown): Uint8Array {
  if (typeof value !== 'string') throw new Error('crypto: expected a base64url string');
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('crypto: base64url: invalid character');
  // A length of 1 (mod 4) is not a base64 value at all; `atob` raises a DOMException for it, so it
  // is refused here rather than leaking an error type that is not this package's.
  if (value.length % 4 === 1) throw new Error('crypto: base64url: invalid length');
  const bytes = fromBase64Url(value);
  if (toBase64Url(bytes) !== value) throw new Error('crypto: base64url: non-canonical encoding');
  return bytes;
}

/** `kid` arrives from apps and storage, so it is validated before `.startsWith` is called on it. */
function kidOf(kid: unknown): string {
  if (typeof kid !== 'string') throw new Error('crypto: the kid must be a string');
  const local = localKid(kid);
  if (!KID.test(local)) throw new Error('crypto: kid must match [A-Za-z0-9._-]{1,128}');
  return local;
}

/**
 * Generates a PQ key pair in the browser.
 *
 * For ML-KEM and ML-DSA the optional `seed` is noble's keygen seed, which expands to exactly the
 * same keys as the server's `raw-seed`. SLH-DSA has no seed expansion on either side, so a server
 * blob must be imported with {@link pqKeyPairFromSeed} rather than regenerated.
 */
export function generatePqKeyPair(alg: PqKeyType): BrowserPqKeyPair {
  const keys = isKemKeyType(alg) ? kemEntry(alg).kem.keygen() : signerEntry(alg).signer.keygen();
  const publicKey = toBase64Url(keys.publicKey);
  // The kid is always the hash of the public half: a custom one would disagree with `publicPqKey`
  // and with the server's published kid, and sealing cross-checks the two.
  return { alg, kid: kidOfRaw(publicKey), publicKey, secretKey: toBase64Url(keys.secretKey) };
}

/**
 * Rebuilds a browser pair from material the server exported: `seed` is the server's private blob
 * (`raw-seed` for ML-KEM/ML-DSA, expanded `raw-private` for SLH-DSA).
 *
 * The public half is always derived from the private material, never supplied by the caller, and
 * the length is checked first, so a truncated blob is refused instead of producing a pair that
 * signs but can never verify.
 *
 * Length is the only structural check available, and it cannot catch every mix-up, so the failure
 * depends on direction. Keep key material labelled by algorithm; never infer the algorithm from the
 * bytes.
 *
 * - **Material of a length the target rejects** (e.g. a 32-byte ML-DSA seed as an ML-KEM seed): the
 *   length check refuses it.
 * - **Another family's material of the same length** (an SLH-128 expanded key is 64 bytes, like an
 *   ML-KEM seed): accepted, and it produces a *different, working* key — not the one the caller had.
 * - **Arbitrary bytes as an SLH-DSA key**: an SLH-DSA secret key embeds its public half in its
 *   trailing bytes, so unrelated bytes give a pair that **signs but can never verify**. This is the
 *   one silent dead end; store the algorithm beside the material.
 */
export function pqKeyPairFromSeed(alg: PqKeyType, seed: string): BrowserPqKeyPair {
  const privateBytes = strictBase64Url(seed);
  const algorithm = isKemKeyType(alg) ? kemEntry(alg).kem : signerEntry(alg).signer;

  const expected = privateLength(alg, algorithm);
  if (privateBytes.length !== expected) {
    throw new Error(
      `crypto: ${alg} needs a ${expected}-byte private value, got ${privateBytes.length}`,
    );
  }

  // `raw-seed` expands; SLH-DSA's expanded private key is used as-is.
  const secretKey =
    isKemKeyType(alg) || alg.startsWith('ml-dsa-')
      ? algorithm.keygen(privateBytes).secretKey
      : privateBytes;

  const publicKey = toBase64Url(algorithm.getPublicKey(secretKey));
  return { alg, kid: kidOfRaw(publicKey), publicKey, secretKey: toBase64Url(secretKey) };
}

/**
 * The half to publish: exactly the server's `PqPublicKey` wire shape, so it can be stored as a
 * `StoredPublicKey` and handed back to {@link sealPqTo}.
 */
export function publicPqKey(pair: BrowserPqKeyPair): PqPublicKey {
  return { kty: 'AKP', alg: pair.alg, x: pair.publicKey, kid: serverKidOf(pair.publicKey) };
}

/** One ML-KEM encapsulation to a raw public key. The shared secret is raw bytes. */
export function encapsulate(
  alg: KemKeyType,
  publicKey: string,
): { ciphertext: string; sharedSecret: string } {
  const { kem } = kemEntry(alg);
  const { cipherText, sharedSecret } = kem.encapsulate(strictBase64Url(publicKey));
  return { ciphertext: toBase64Url(cipherText), sharedSecret: toBase64Url(sharedSecret) };
}

/**
 * Recovers a shared secret as base64url, like {@link encapsulate}. ML-KEM has implicit rejection:
 * a ciphertext that was not produced for this key yields a *different* secret without an error, so
 * a successful decapsulation is never proof that the ciphertext was authentic.
 */
export function decapsulate(alg: KemKeyType, ciphertext: string, secretKey: string): string {
  const { kem } = kemEntry(alg);
  return toBase64Url(kem.decapsulate(strictBase64Url(ciphertext), strictBase64Url(secretKey)));
}

/**
 * Signs `message` and returns base64url. ML-DSA and SLH-DSA are hedged, so signing the same
 * message twice yields different bytes; both verify against the same public key.
 */
export function sign(alg: PqSigningKeyType, secretKey: string, message: Uint8Array): string {
  return toBase64Url(signerEntry(alg).signer.sign(message, strictBase64Url(secretKey)));
}

/**
 * Verifies a detached signature. `false` means only "this signature does not verify"; a malformed
 * value — a bad base64url blob, an unknown algorithm, a public key of the wrong length — throws, so
 * a broken key can never masquerade as a rejected signature.
 */
export function verify(
  alg: PqSigningKeyType,
  publicKey: string,
  message: Uint8Array,
  signature: string,
): boolean {
  const { signer } = signerEntry(alg);
  const publicBytes = strictBase64Url(publicKey);
  const expected = signer.lengths.publicKey ?? 0;
  if (publicBytes.length !== expected) {
    throw new Error(`crypto: ${alg} public key must be ${expected} bytes`);
  }
  const signatureBytes = strictBase64Url(signature);
  // Only the signature check itself may answer `false`; noble throws on malformed encodings.
  try {
    return signer.verify(signatureBytes, message, publicBytes);
  } catch {
    return false;
  }
}

const contentKey = (shared: Uint8Array, kid: string, kemCt: string) =>
  hkdf(
    sha256,
    shared,
    new Uint8Array(0),
    encoder.encode(JSON.stringify(['agora:pk2', kid, kemCt])),
    32,
  );

const aadOf = (kid: string, aad: string | undefined) =>
  encoder.encode(JSON.stringify(['agora:pk2', kid, aad ?? null]));

export interface PqSealOptions {
  /** Additional authenticated data: the same string must reach {@link openPqWith}. */
  aad?: string;
}

export interface PqSealRecipient {
  alg: PqKeyType;
  /** The published form (core's `PqPublicKey`) names the raw bytes `x`. */
  x?: string;
  /** The local form (`BrowserPqKeyPair`) names them `publicKey`. */
  publicKey?: string;
  kid: string;
}

/** The raw public bytes of a recipient, from either the published or the local shape. */
function rawHalfOf(recipient: PqSealRecipient): string {
  // Both forms are accepted, but carrying both is ambiguous: silently preferring one would seal to
  // a key the caller may not have meant.
  if (recipient.publicKey !== undefined && recipient.x !== undefined) {
    throw new Error('crypto: pass the recipient half as `publicKey` or `x`, not both');
  }
  const raw = recipient.publicKey ?? recipient.x;
  if (typeof raw !== 'string' || raw === '') {
    throw new Error('crypto: sealPqTo() needs the raw public key of the recipient');
  }
  return raw;
}

/**
 * Encrypts `value` to a PQ recipient: `agora:pk2:<kid>:<kem ct>:<iv>:<tag>:<body>`, i.e. ML-KEM
 * encapsulation, HKDF-SHA256 key derivation and AES-256-GCM. The `kid` is bound into both the key
 * derivation and the AAD, so a ciphertext cannot be re-labelled to another key.
 *
 * `recipient` accepts either shape: a {@link BrowserPqKeyPair} (raw bytes as `publicKey`) or the
 * published `PqPublicKey` from {@link publicPqKey} (raw bytes as `x`, `pq1:` kid). The kid is
 * cross-checked against the public bytes: a record whose kid and half disagree would otherwise
 * produce a ciphertext nobody can open.
 */
export function sealPqTo(
  recipient: PqSealRecipient,
  value: string,
  options: PqSealOptions = {},
): string {
  const { alg, kem } = kemEntry(recipient.alg);
  const rawPublicKey = rawHalfOf(recipient);
  const kid = kidOf(recipient.kid);
  const expected = kidOfRaw(rawPublicKey);
  if (kid !== expected) {
    throw new Error(`crypto: the kid does not match the public key (expected "${expected}")`);
  }

  const { ciphertext, sharedSecret } = encapsulate(alg, rawPublicKey);
  if (strictBase64Url(ciphertext).length !== (kem.lengths.cipherText ?? 0)) {
    throw new Error('crypto: the encapsulation produced an unexpected ciphertext length');
  }
  const key = contentKey(strictBase64Url(sharedSecret), kid, ciphertext);
  const iv = random(12);
  const sealed = gcm(key, iv, aadOf(kid, options.aad)).encrypt(encoder.encode(value));
  const tag = sealed.slice(sealed.length - 16);
  const body = sealed.slice(0, sealed.length - 16);
  return `${SEALED_PREFIX}${[
    kid,
    ciphertext,
    toBase64Url(iv),
    toBase64Url(tag),
    toBase64Url(body),
  ].join(':')}`;
}

/** The `kid` an `agora:pk2` value names, without opening it. */
export function sealedPqKid(sealed: string): string | undefined {
  if (typeof sealed !== 'string' || !sealed.startsWith(SEALED_PREFIX)) return undefined;
  const kid = sealed.slice(SEALED_PREFIX.length).split(':')[0];
  return kid && KID.test(kid) ? kid : undefined;
}

/** Opens an {@link sealPqTo} value with the matching private pair. */
export function openPqWith(
  privateKey: Pick<BrowserPqKeyPair, 'alg' | 'kid' | 'secretKey'>,
  sealed: string,
  options: PqSealOptions = {},
): string {
  if (typeof sealed !== 'string' || !sealed.startsWith(SEALED_PREFIX)) {
    throw new Error('crypto: not an agora:pk2 value');
  }
  // Structure first: a malformed value must say so, not claim an unknown kid.
  const parts = sealed.slice(SEALED_PREFIX.length).split(':');
  const [headerKid = '', kemCt = '', ivPart = '', tagPart = '', bodyPart = '', ...extra] = parts;
  if (extra.length > 0 || !KID.test(headerKid) || !kemCt || !ivPart || !tagPart) {
    throw new Error('crypto: malformed agora:pk2 value');
  }
  const { alg, kem } = kemEntry(privateKey.alg);
  if (strictBase64Url(kemCt).length !== (kem.lengths.cipherText ?? 0)) {
    throw new Error('crypto: malformed agora:pk2 value (wrong KEM ciphertext length)');
  }
  if (headerKid !== kidOf(privateKey.kid)) {
    throw new Error('crypto: no PQ private key with that kid');
  }

  const shared = strictBase64Url(decapsulate(alg, kemCt, privateKey.secretKey));
  const key = contentKey(shared, headerKid, kemCt);
  const tag = strictBase64Url(tagPart);
  const body = bodyPart ? strictBase64Url(bodyPart) : new Uint8Array(0);
  const combined = new Uint8Array(body.length + tag.length);
  combined.set(body);
  combined.set(tag, body.length);
  try {
    return decoder.decode(
      gcm(key, strictBase64Url(ivPart), aadOf(headerKid, options.aad)).decrypt(combined),
    );
  } catch {
    throw new Error('crypto: agora:pk2 value did not open (tampered, or the wrong aad)');
  }
}
