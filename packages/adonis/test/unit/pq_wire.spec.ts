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
