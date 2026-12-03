import {
  type AsymmetricKeyType,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  decapsulate as nodeDecapsulate,
  encapsulate as nodeEncapsulate,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import {
  isKemKeyType,
  KEM_KEY_TYPES,
  type KemKeyType,
  ML_DSA_KEY_TYPES,
  PQ_SIGNING_KEY_TYPES,
  type PqKeyType,
  type PqSigningKeyType,
  SLH_DSA_KEY_TYPES,
} from '@adonis-agora/crypto-core';

/**
 * Native post-quantum primitives. All encoded values are canonical base64url; only messages
 * are raw bytes. Node's experimental PQ key types are used nowhere else in this package.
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

type MlDsaType = (typeof ML_DSA_KEY_TYPES)[number];
type SlhDsaType = (typeof SLH_DSA_KEY_TYPES)[number];

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

/**
 * Strict base64url decode: the single byte-boundary enforcement point of this adapter.
 * Rejects invalid alphabets and non-canonical encodings (e.g. stray trailing bits).
 */
function raw(value: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new TypeError('base64url: invalid character');
  const bytes = Buffer.from(value, 'base64url');
  if (b64(bytes) !== value) throw new TypeError('base64url: non-canonical encoding');
  return bytes;
}

const PQ_KEY_TYPES: ReadonlySet<string> = new Set([...KEM_KEY_TYPES, ...PQ_SIGNING_KEY_TYPES]);

/** The core unions are part of Node's `AsymmetricKeyType`; validate at runtime before use. */
function nodeType(type: PqKeyType): AsymmetricKeyType {
  if (!PQ_KEY_TYPES.has(type))
    throw new TypeError(`unsupported post-quantum key type: ${String(type)}`);
  return type;
}

const isMlDsa = (type: PqKeyType): type is MlDsaType =>
  (ML_DSA_KEY_TYPES as readonly string[]).includes(type);
const isSlhDsa = (type: PqKeyType): type is SlhDsaType =>
  (SLH_DSA_KEY_TYPES as readonly string[]).includes(type);

const privateFormat = (type: PqKeyType): 'raw-seed' | 'raw-private' =>
  isSlhDsa(type) ? 'raw-private' : 'raw-seed';

/** Dispatch per algorithm family: Node's overloads accept one family at a time. */
function generate(type: PqKeyType) {
  if (isKemKeyType(type)) return generateKeyPairSync(type);
  if (isMlDsa(type)) return generateKeyPairSync(type);
  if (isSlhDsa(type)) return generateKeyPairSync(type);
  throw new TypeError(`unsupported post-quantum key type: ${String(type)}`);
}

export function generatePqKeyPair(type: PqKeyType): PqKeyPair {
  const pair = generate(type);
  return {
    seed: b64(pair.privateKey.export({ format: privateFormat(type) })),
    publicKey: b64(pair.publicKey.export({ format: 'raw-public' })),
  };
}

const privateOf = (type: PqKeyType, seed: string) =>
  createPrivateKey({
    key: raw(seed),
    format: privateFormat(type),
    asymmetricKeyType: nodeType(type),
  });
const publicOf = (type: PqKeyType, publicKey: string) =>
  createPublicKey({
    key: raw(publicKey),
    format: 'raw-public',
    asymmetricKeyType: nodeType(type),
  });

/**
 * The raw public half implied by a private material. Every one of the 18 PQ types allows this
 * derivation, which is what lets the keyring cross-check a stored public key against its seed
 * instead of trusting a database column.
 */
export function derivePqPublicKey(type: PqKeyType, seed: string): string {
  return b64(createPublicKey(privateOf(type, seed)).export({ format: 'raw-public' }));
}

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

/**
 * The same signature as {@link signPq}, computed on the libuv threadpool. SLH-DSA `s` parameter
 * sets take 1.6–2.6 s per signature, which would freeze the event loop for every other request;
 * the service must use this variant. ML-DSA and SLH-DSA are hedged, so two signatures over the
 * same message differ byte for byte — both verify against the same public key.
 */
export function signPqAsync(
  type: PqSigningKeyType,
  seed: string,
  message: Uint8Array,
): Promise<string> {
  // Key construction stays outside the callback: a bad key is a caller error and must reject.
  const key = privateOf(type, seed);
  return new Promise((resolve, reject) => {
    nodeSign(null, message, key, (error, signature) => {
      if (error) reject(error);
      else resolve(b64(signature));
    });
  });
}

export function verifyPq(
  type: PqSigningKeyType,
  publicKey: string,
  message: Uint8Array,
  signature: string,
): boolean {
  // Key/config errors are caller errors and must throw; only a rejected signature is `false`.
  const key = publicOf(type, publicKey);
  const sig = raw(signature);
  try {
    return nodeVerify(null, message, key, sig);
  } catch {
    return false;
  }
}

/**
 * The threadpool variant of {@link verifyPq}: same contract, so only a rejected signature is
 * `false`. An error raised inside the operation rejects, and the caller maps it — collapsing it
 * into `false` would make a broken key indistinguishable from a bad signature.
 */
export function verifyPqAsync(
  type: PqSigningKeyType,
  publicKey: string,
  message: Uint8Array,
  signature: string,
): Promise<boolean> {
  const key = publicOf(type, publicKey);
  const sig = raw(signature);
  return new Promise((resolve, reject) => {
    nodeVerify(null, message, key, sig, (error, valid) => {
      if (error) reject(error);
      else resolve(valid);
    });
  });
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
