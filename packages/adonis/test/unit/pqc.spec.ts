import {
  KEM_KEY_TYPES,
  PQ_SIGNING_KEY_TYPES,
  type PqSigningKeyType,
} from '@adonis-agora/crypto-core';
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
const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

/** Node 24.22: ML-DSA raw-seed is 32 bytes; SLH-DSA uses expanded raw-private key material. */
const PRIVATE_BYTES: Record<PqSigningKeyType, number> = {
  'ml-dsa-44': 32,
  'ml-dsa-65': 32,
  'ml-dsa-87': 32,
  'slh-dsa-sha2-128f': 64,
  'slh-dsa-sha2-128s': 64,
  'slh-dsa-sha2-192f': 96,
  'slh-dsa-sha2-192s': 96,
  'slh-dsa-sha2-256f': 128,
  'slh-dsa-sha2-256s': 128,
  'slh-dsa-shake-128f': 64,
  'slh-dsa-shake-128s': 64,
  'slh-dsa-shake-192f': 96,
  'slh-dsa-shake-192s': 96,
  'slh-dsa-shake-256f': 128,
  'slh-dsa-shake-256s': 128,
};

describe('native post-quantum primitives', () => {
  for (const type of KEM_KEY_TYPES) {
    it(`${type}: round-trips a KEM with the expected sizes`, { timeout: 30_000 }, () => {
      const pair = generatePqKeyPair(type);
      expect(fromB64(pair.seed).length).toBe(64); // ML-KEM raw-seed, every parameter set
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
      expect(fromB64(pair.seed).length).toBe(PRIVATE_BYTES[type]);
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

  it('ML-KEM implicit rejection: a wrong private key yields a different 32-byte secret', () => {
    const owner = generatePqKeyPair('ml-kem-768');
    const other = generatePqKeyPair('ml-kem-768');
    const { ciphertext, sharedSecret } = encapsulatePq('ml-kem-768', owner.publicKey);
    const wrong = decapsulatePq('ml-kem-768', ciphertext, other.seed);
    // ML-KEM never reveals the rejected secret: it returns pseudorandom bytes instead.
    expect(fromB64(wrong).length).toBe(32);
    expect(wrong).not.toBe(sharedSecret);
  });

  it('a tampered KEM ciphertext opens to a different secret, never the original', () => {
    const pair = generatePqKeyPair('ml-kem-512');
    const { ciphertext, sharedSecret } = encapsulatePq('ml-kem-512', pair.publicKey);
    const bytes = fromB64(ciphertext);
    bytes[0] ^= 0x01;
    const opened = decapsulatePq('ml-kem-512', toB64(bytes), pair.seed);
    expect(fromB64(opened).length).toBe(32);
    expect(opened).not.toBe(sharedSecret);
  });

  it('rejects a wrong public key and a tampered signature', () => {
    const pair = generatePqKeyPair('ml-dsa-44');
    const other = generatePqKeyPair('ml-dsa-44');
    const message = new TextEncoder().encode('laudo');
    const signature = signPq('ml-dsa-44', pair.seed, message);
    expect(verifyPq('ml-dsa-44', other.publicKey, message, signature)).toBe(false);
    const bytes = fromB64(signature);
    bytes[0] ^= 0x01;
    expect(verifyPq('ml-dsa-44', pair.publicKey, message, toB64(bytes))).toBe(false);
  });

  it('signs and verifies an empty message, rejecting it for a non-empty signature', () => {
    const pair = generatePqKeyPair('ml-dsa-44');
    const empty = new Uint8Array(0);
    const signature = signPq('ml-dsa-44', pair.seed, empty);
    expect(verifyPq('ml-dsa-44', pair.publicKey, empty, signature)).toBe(true);
    const message = new TextEncoder().encode('laudo');
    expect(verifyPq('ml-dsa-44', pair.publicKey, message, signature)).toBe(false);
  });

  it('verifyPq throws on a wrong algorithm label instead of returning false', () => {
    const kem = generatePqKeyPair('ml-kem-768');
    expect(() =>
      verifyPq('ml-dsa-44', kem.publicKey, new TextEncoder().encode('laudo'), 'c2Vjcg'),
    ).toThrow();
  });

  it('rejects invalid and non-canonical base64url at the byte boundary', () => {
    const context = { key: 'orders', version: 1, type: 'ml-kem-768' };
    expect(() => kemAeadKey('c2VjcmV+', context)).toThrow(/base64url/);
    expect(() => kemAeadKey('c2Vjch', context)).toThrow(/canonical/); // decodes to "secr"
  });

  it('kemAeadKey separates on key, type and shared secret', () => {
    const context = { key: 'orders', version: 1, type: 'ml-kem-768' };
    const base = kemAeadKey('c2Vjcg', context);
    expect(base.length).toBe(32);
    expect(kemAeadKey('c2Vjcg', { ...context, key: 'invoices' })).not.toEqual(base);
    expect(kemAeadKey('c2Vjcg', { ...context, type: 'ml-kem-512' })).not.toEqual(base);
    expect(kemAeadKey('b3RoZXI', context)).not.toEqual(base);
  });
});

describe('verifyPqAsync', () => {
  it('resolves true/false for good and bad signatures, exactly like verifyPq', async () => {
    const { verifyPqAsync } = await import('../../src/crypto/pqc.js');
    const pair = generatePqKeyPair('ml-dsa-44');
    const message = Buffer.from('body');
    const signature = signPq('ml-dsa-44', pair.seed, message);
    expect(await verifyPqAsync('ml-dsa-44', pair.publicKey, message, signature)).toBe(true);
    expect(await verifyPqAsync('ml-dsa-44', pair.publicKey, Buffer.from('other'), signature)).toBe(
      false,
    );
  });

  it('rejects on a key error instead of reporting a rejected signature', async () => {
    const { verifyPqAsync } = await import('../../src/crypto/pqc.js');
    const kem = generatePqKeyPair('ml-kem-768');
    // A KEM public key is not a signing key: the operation itself errors, and collapsing that into
    // `false` would make a broken key indistinguishable from a bad signature.
    await expect(
      verifyPqAsync('ml-kem-768' as never, kem.publicKey, Buffer.from('body'), 'c2ln'),
    ).rejects.toThrow();
  });
});
