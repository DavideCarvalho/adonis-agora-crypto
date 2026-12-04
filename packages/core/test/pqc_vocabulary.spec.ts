import { describe, expect, it } from 'vitest';
import {
  CRYPTO_AUDIT_OPERATIONS,
  CRYPTO_KEY_TYPES,
  CRYPTO_OPERATIONS,
  CRYPTO_WILDCARDS,
  cryptoScope,
  ENCRYPTION_KEY_TYPES,
  isCryptoKeyType,
  isKemKeyType,
  isPqSigningKeyType,
  KEM_KEY_TYPES,
  PQ_SIGNING_KEY_TYPES,
  SIGNING_KEY_TYPES,
} from '../src/index.js';

describe('post-quantum vocabulary', () => {
  it('exposes all 18 NIST PQ types and keeps the four classical ones', () => {
    expect(CRYPTO_KEY_TYPES).toHaveLength(22);
    expect(KEM_KEY_TYPES).toEqual(['ml-kem-512', 'ml-kem-768', 'ml-kem-1024']);
    expect(PQ_SIGNING_KEY_TYPES).toHaveLength(15);
    expect(CRYPTO_KEY_TYPES).toContain('slh-dsa-shake-256s');
    expect(CRYPTO_KEY_TYPES).toEqual(
      expect.arrayContaining([...KEM_KEY_TYPES, ...PQ_SIGNING_KEY_TYPES]),
    );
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
    expect(CRYPTO_AUDIT_OPERATIONS).toContain('decapsulate');
    expect(CRYPTO_WILDCARDS).toContain('crypto:encapsulate:*');
    expect(CRYPTO_WILDCARDS).toContain('crypto:decapsulate:*');
    expect(cryptoScope('decapsulate', 'orders')).toBe('crypto:decapsulate:orders');
  });
});
