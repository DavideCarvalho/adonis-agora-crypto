import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  decapsulate as nodeDecapsulate,
  encapsulate as nodeEncapsulate,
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
  createPrivateKey({
    key: raw(seed),
    format: privateFormat(type),
    asymmetricKeyType: asNodeType(type),
  });
const publicOf = (type: string, publicKey: string) =>
  createPublicKey({
    key: raw(publicKey),
    format: 'raw-public',
    asymmetricKeyType: asNodeType(type),
  });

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
