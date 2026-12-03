import { KEM_KEY_TYPES, PQ_SIGNING_KEY_TYPES } from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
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
      expect(verifyPq(type, pair.publicKey, new TextEncoder().encode('outro'), signature)).toBe(
        false,
      );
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
