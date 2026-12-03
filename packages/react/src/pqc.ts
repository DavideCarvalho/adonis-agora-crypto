/**
 * The post-quantum half of the Agora crypto kit, in the browser: ML-KEM and ML-DSA/SLH-DSA key
 * pairs via `@noble/post-quantum`, the `agora:pk2` sealed envelope, and detached signatures that a
 * Node server verifies with `node:crypto`.
 *
 * The wire formats are the server's: a PQ public half is raw base64url bytes (never a JWK), the
 * `kid` is the SHA-256 of those bytes, and `agora:pk2` is ML-KEM + HKDF-SHA256 + AES-256-GCM.
 * X25519 and `agora:pk1` live in `./browser.ts` and are untouched.
 */

import type { PqKeyType, PqSigningKeyType } from '@adonis-agora/crypto-core';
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

/**
 * The `kid` grammar. A PQ `kid` is base64url (the SHA-256 of the public bytes), so it never
 * contains the `:` that separates `agora:pk2` fields. The server publishes the same digest with a
 * `pq1:` prefix; {@link serverKidOf} adds it.
 */
const KID = /^[A-Za-z0-9._-]{1,128}$/;
const SERVER_KID_PREFIX = 'pq1:';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const KEM_ALGORITHMS: Record<string, MLKEM> = {
  'ml-kem-512': ml_kem512,
  'ml-kem-768': ml_kem768,
  'ml-kem-1024': ml_kem1024,
};

const SIGNING_ALGORITHMS: Record<string, DSA | SphincsSigner> = {
  'ml-dsa-44': ml_dsa44,
  'ml-dsa-65': ml_dsa65,
  'ml-dsa-87': ml_dsa87,
  'slh-dsa-sha2-128f': slh_dsa_sha2_128f,
  'slh-dsa-sha2-128s': slh_dsa_sha2_128s,
  'slh-dsa-sha2-192f': slh_dsa_sha2_192f,
  'slh-dsa-sha2-192s': slh_dsa_sha2_192s,
  'slh-dsa-sha2-256f': slh_dsa_sha2_256f,
  'slh-dsa-sha2-256s': slh_dsa_sha2_256s,
  'slh-dsa-shake-128f': slh_dsa_shake_128f,
  'slh-dsa-shake-128s': slh_dsa_shake_128s,
  'slh-dsa-shake-192f': slh_dsa_shake_192f,
  'slh-dsa-shake-192s': slh_dsa_shake_192s,
  'slh-dsa-shake-256f': slh_dsa_shake_256f,
  'slh-dsa-shake-256s': slh_dsa_shake_256s,
};

const kemOf = (alg: PqKeyType): MLKEM => {
  const entry = KEM_ALGORITHMS[alg];
  if (!entry) throw new Error(`crypto: ${alg} is not a KEM algorithm`);
  return entry;
};

const signerOf = (alg: PqKeyType) => {
  const entry = SIGNING_ALGORITHMS[alg];
  if (!entry) throw new Error(`crypto: ${alg} is not a signature algorithm`);
  return entry;
};

const isKem = (alg: PqKeyType): boolean => KEM_ALGORITHMS[alg] !== undefined;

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
   * Base64url private material. This is noble's expanded secret key for every algorithm: Node's
   * `raw-seed` export does not exist for SLH-DSA and is a different byte length, so the seed is
   * not a portable interchange format. Use {@link pqKeyPairFromSeed} to import a server seed.
   */
  secretKey: string;
}

/** The `kid` the crypto server publishes for a PQ public key: `pq1:` + SHA-256 of the raw bytes. */
export function serverKidOf(publicKey: string): string {
  return `${SERVER_KID_PREFIX}${toBase64Url(sha256(fromBase64Url(publicKey)))}`;
}

/** Strips the server's `pq1:` prefix, so either form of a `<kid>` is accepted as input. */
function localKid(kid: string): string {
  return kid.startsWith(SERVER_KID_PREFIX) ? kid.slice(SERVER_KID_PREFIX.length) : kid;
}

/**
 * Generates a PQ key pair in the browser.
 *
 * For ML-KEM and ML-DSA the optional `seed` is noble's keygen seed, which expands to exactly the
 * same keys as the server's `raw-seed`. SLH-DSA has no seed expansion on either side: its private
 * key is used directly, so a server seed (an expanded `raw-private`) must be imported with
 * {@link pqKeyPairFromSeed} rather than regenerated.
 */
export function generatePqKeyPair(
  alg: PqKeyType,
  options: { kid?: string } = {},
): BrowserPqKeyPair {
  const keys = isKem(alg) ? kemOf(alg).keygen() : signerOf(alg).keygen();
  const publicKey = toBase64Url(keys.publicKey);
  const kid = localKid(options.kid ?? toBase64Url(sha256(keys.publicKey)));
  if (!KID.test(kid)) throw new Error('crypto: kid must match [A-Za-z0-9._-]{1,128}');
  return {
    alg,
    kid,
    publicKey,
    secretKey: toBase64Url(keys.secretKey),
  };
}

/**
 * Rebuilds a browser pair from material the server exported: `seed` is the server's private blob
 * (`raw-seed` for ML-KEM/ML-DSA, expanded `raw-private` for SLH-DSA) and `publicKey` the raw half.
 *
 * The two are cross-checked, so a mismatched pair is refused instead of producing a key that signs
 * but cannot be verified. Deriving the public key from the private material is the only supported
 * direction: an attacker-supplied `publicKey` is never trusted.
 */
export function pqKeyPairFromSeed(
  alg: PqKeyType,
  seed: string,
  options: { kid?: string } = {},
): BrowserPqKeyPair {
  const privateBytes = fromBase64Url(seed);
  const algorithm = isKem(alg) ? kemOf(alg) : signerOf(alg);

  let secretKey: Uint8Array;
  if (isKem(alg) || alg.startsWith('ml-dsa-')) {
    // `raw-seed`: expand exactly like the server does.
    secretKey = algorithm.keygen(privateBytes).secretKey;
  } else {
    // SLH-DSA `raw-private` is already the expanded private key.
    secretKey = privateBytes;
  }

  const derived = toBase64Url(algorithm.getPublicKey(secretKey));
  const kid = localKid(options.kid ?? toBase64Url(sha256(fromBase64Url(derived))));
  if (!KID.test(kid)) throw new Error('crypto: kid must match [A-Za-z0-9._-]{1,128}');
  return { alg, kid, publicKey: derived, secretKey: toBase64Url(secretKey) };
}

/** The public half of a pair, safe to publish: the raw bytes plus the `kid` they hash to. */
export function publicPqKey(pair: BrowserPqKeyPair): { alg: PqKeyType; x: string; kid: string } {
  return { alg: pair.alg, x: pair.publicKey, kid: serverKidOf(pair.publicKey) };
}

/** One ML-KEM encapsulation to a raw public key. The shared secret is raw bytes. */
export function encapsulate(
  alg: PqKeyType,
  publicKey: string,
): { ciphertext: string; sharedSecret: string } {
  const { cipherText, sharedSecret } = kemOf(alg).encapsulate(fromBase64Url(publicKey));
  return { ciphertext: toBase64Url(cipherText), sharedSecret: toBase64Url(sharedSecret) };
}

/**
 * Recovers a shared secret. ML-KEM has implicit rejection: a ciphertext that was not produced for
 * this key yields a *different* secret without an error, so never treat a successful decapsulation
 * as proof that the ciphertext was authentic.
 */
export function decapsulate(alg: PqKeyType, ciphertext: string, secretKey: string): Uint8Array {
  return kemOf(alg).decapsulate(fromBase64Url(ciphertext), fromBase64Url(secretKey));
}

/**
 * Signs `message` and returns base64url. ML-DSA and SLH-DSA are hedged, so signing the same
 * message twice yields different bytes; both verify against the same public key.
 */
export function sign(alg: PqKeyType, secretKey: string, message: Uint8Array): string {
  return toBase64Url(signerOf(alg).sign(message, fromBase64Url(secretKey)));
}

/**
 * Verifies a detached signature. `false` means only "this signature does not verify"; malformed
 * input (a bad base64url blob, an unknown algorithm) throws instead, so a broken value can never be
 * mistaken for a rejected signature.
 */
export function verify(
  alg: PqKeyType,
  publicKey: string,
  message: Uint8Array,
  signature: string,
): boolean {
  const signer = signerOf(alg);
  const signatureBytes = fromBase64Url(signature);
  const publicBytes = fromBase64Url(publicKey);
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

/**
 * Encrypts `value` to a PQ recipient: `agora:pk2:<kid>:<kem ct>:<iv>:<tag>:<body>`, i.e. ML-KEM
 * encapsulation, HKDF-SHA256 key derivation and AES-256-GCM. The `kid` is bound into both the key
 * derivation and the AAD, so a ciphertext cannot be re-labelled to another key.
 */
export function sealPqTo(
  recipient: Pick<BrowserPqKeyPair, 'alg' | 'publicKey' | 'kid'>,
  value: string,
  options: PqSealOptions = {},
): string {
  if (!KEM_ALGORITHMS[recipient.alg]) {
    throw new Error(`crypto: sealPqTo() needs an ML-KEM key, not ${recipient.alg}`);
  }
  if (!KID.test(recipient.kid) || !KID.test(localKid(recipient.kid))) {
    throw new Error('crypto: sealPqTo() needs a kid of [A-Za-z0-9._-]{1,128}');
  }
  const kid = localKid(recipient.kid);
  const { ciphertext, sharedSecret } = encapsulate(recipient.alg, recipient.publicKey);
  const key = contentKey(fromBase64Url(sharedSecret), kid, ciphertext);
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
  if (headerKid !== localKid(privateKey.kid)) {
    throw new Error('crypto: no PQ private key with that kid');
  }
  if (!KEM_ALGORITHMS[privateKey.alg]) {
    throw new Error(`crypto: agora:pk2 needs an ML-KEM key, not ${privateKey.alg}`);
  }

  const shared = decapsulate(privateKey.alg, kemCt, privateKey.secretKey);
  const key = contentKey(shared, headerKid, kemCt);
  const tag = fromBase64Url(tagPart);
  const body = bodyPart ? fromBase64Url(bodyPart) : new Uint8Array(0);
  const combined = new Uint8Array(body.length + tag.length);
  combined.set(body);
  combined.set(tag, body.length);
  try {
    return decoder.decode(
      gcm(key, fromBase64Url(ivPart), aadOf(headerKid, options.aad)).decrypt(combined),
    );
  } catch {
    throw new Error('crypto: agora:pk2 value did not open (tampered, or the wrong aad)');
  }
}

/** Narrows a key pair to the signing algorithms, for callers that keep one type per key. */
export function assertSigningAlg(alg: PqKeyType): asserts alg is PqSigningKeyType {
  if (!SIGNING_ALGORITHMS[alg]) {
    throw new Error(`crypto: ${alg} is not a signature algorithm`);
  }
}
