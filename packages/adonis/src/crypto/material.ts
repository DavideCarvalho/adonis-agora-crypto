import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  CryptoError,
  type CryptoKeyType,
  isCryptoKeyType,
  isKemKeyType,
  isPqSigningKeyType,
  type PqKeyType,
  type PublicJwk,
  type StoredPublicKey,
} from '@adonis-agora/crypto-core';
import { generateKeyPair, type Keyring, type OkpJwk, open, seal } from '../crypto-kit/index.js';
import { keyMaterialAad } from './keyring.js';
import { derivePqPublicKey, generatePqKeyPair } from './pqc.js';

/**
 * One version's key material, in memory only. `aes256-gcm` and `hmac-sha256` are 32 random bytes
 * (base64url); `x25519` and `ed25519` are the kit's OKP JWKs (the pair lives together, and only
 * the private one is sealed). Post-quantum types keep the private material in `seed` and the public
 * half as raw base64url bytes. `seed` is a real seed for ML-KEM (64 bytes) and ML-DSA (32 bytes),
 * and the expanded `raw-private` key for SLH-DSA (64/96/128 bytes by parameter set), because Node
 * 24 has no seed format for SLH-DSA.
 */
export type KeyMaterial =
  | { kind: 'aes256-gcm'; key: string }
  | { kind: 'hmac-sha256'; key: string }
  | { kind: 'x25519'; privateKey: OkpJwk; publicKey: OkpJwk }
  | { kind: 'ed25519'; privateKey: OkpJwk; publicKey: OkpJwk }
  | { kind: PqKeyType; seed: string; publicKey: string };

/** What the store keeps sealed: the material plus the public metadata. */
export interface SealedMaterial {
  /** `agora:v1:…`: the kit's sealed value. */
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

/** A PQ key id is the digest of the raw public key, so it never depends on the seed. */
const pqKid = (publicKey: string): string =>
  `pq1:${createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('base64url')}`;

/** Narrowing helper: a PQ material carries the seed plus the raw public half. */
type PqMaterial = { kind: PqKeyType; seed: string; publicKey: string };
const isPqMaterial = (material: KeyMaterial): material is PqMaterial =>
  isKemKeyType(material.kind) || isPqSigningKeyType(material.kind);

/** Seals the material with the server's keyring, bound to its app, key name and version. */
export async function sealMaterial(
  keyring: Keyring,
  partition: string,
  name: string,
  version: number,
  material: KeyMaterial,
): Promise<SealedMaterial> {
  const aad = keyMaterialAad(partition, name, version);
  if (material.kind === 'aes256-gcm' || material.kind === 'hmac-sha256') {
    return { sealed: await seal(keyring, JSON.stringify({ key: material.key }), { aad }) };
  }
  if (isPqMaterial(material)) {
    const kid = pqKid(material.publicKey);
    return {
      sealed: await seal(keyring, JSON.stringify({ seed: material.seed }), { aad }),
      kid,
      publicKey: { kty: 'AKP', alg: material.kind, x: material.publicKey, kid },
    };
  }
  return {
    sealed: await seal(keyring, JSON.stringify(material.privateKey), { aad }),
    kid: material.publicKey.kid,
    publicKey: publicJwkOf(material.publicKey),
  };
}

/**
 * Opens one version's material. A wrong key, a moved row or tampering is `unreadable`. PQ material
 * carries the public half in `public_key`, which sits outside the sealed payload and outside the
 * AAD; it is therefore never trusted. The half is re-derived from the seed and compared, so a
 * swapped column is `unreadable` instead of silently encapsulating to somebody else's key.
 */
export async function openMaterial(
  keyring: Keyring,
  partition: string,
  name: string,
  version: number,
  type: CryptoKeyType,
  sealed: string,
  publicKey?: StoredPublicKey,
): Promise<KeyMaterial> {
  if (!isCryptoKeyType(type)) {
    throw new CryptoError('unsupported', `crypto: ${String(type)} is not a known key type`);
  }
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
      // Re-deriving also validates the seed's length and format for this parameter set.
      const derived = derivePqPublicKey(type, parsed.seed);
      // The stored half is an optional cross-check, not a gate: nulling the column must not make a
      // usable key unreadable, and a swapped one must never be accepted.
      if (publicKey !== undefined) {
        if (publicKey.kty !== 'AKP' || publicKey.alg !== type) {
          throw new Error('public half belongs to another algorithm');
        }
        if (typeof publicKey.x !== 'string' || publicKey.x === '') {
          throw new Error('public half is not a string');
        }
        const stored = Buffer.from(publicKey.x, 'base64url');
        if (
          stored.length !== Buffer.byteLength(derived, 'base64url') ||
          !timingSafeEqual(stored, Buffer.from(derived, 'base64url'))
        ) {
          throw new Error('public half does not match the seed');
        }
        if (publicKey.kid !== pqKid(derived)) {
          throw new Error('public half kid does not match the seed');
        }
      }
      return { kind: type, seed: parsed.seed, publicKey: derived };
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

/** The public half as the wire type (drops `d` and the kit's extra fields stay). */
export function publicJwkOf(jwk: OkpJwk): PublicJwk {
  const { d: _d, ...rest } = jwk;
  return rest;
}

/** The exportable form of a material: a base64url key, or the private JWK. */
export function exportableMaterial(material: KeyMaterial): {
  material: string | Record<string, unknown>;
  kid?: string;
} {
  if (material.kind === 'aes256-gcm' || material.kind === 'hmac-sha256') {
    return { material: material.key };
  }
  if (isPqMaterial(material)) {
    return { material: material.seed, kid: pqKid(material.publicKey) };
  }
  return {
    material: { ...material.privateKey },
    kid: material.privateKey.kid,
  };
}

/** The raw key bytes a symmetric material holds. */
export function symmetricKeyOf(material: KeyMaterial): Buffer {
  if (material.kind !== 'aes256-gcm' && material.kind !== 'hmac-sha256') {
    throw new CryptoError('unsupported', 'crypto: this operation needs a symmetric key');
  }
  return Buffer.from(material.key, 'base64url');
}
