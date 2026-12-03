import { CryptoError } from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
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

const expectInvalid = (run: () => unknown): void => {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(CryptoError);
    expect((error as CryptoError).code).toBe('invalid');
    return;
  }
  throw new Error('expected a CryptoError');
};

describe('post-quantum wire formats', () => {
  it('embeds the key name and version in a KEM ciphertext', () => {
    const value = buildKct('orders', 3, 'Y3Q');
    expect(value).toBe('agora:kct1:orders:3:Y3Q');
    expect(readKct(value)).toEqual({ key: 'orders', version: 3, ciphertext: 'Y3Q' });
    expect(readKct('agora:ct1:orders:3:Y3Q')).toBeUndefined();
  });

  it('builds and reads a KEM-wrapped AEAD payload', () => {
    const value = buildKw('orders', 2, 'a2Vt', 'cGF5bG9hZA');
    expect(readKw(value)).toEqual({
      key: 'orders',
      version: 2,
      kem: 'a2Vt',
      payload: 'cGF5bG9hZA',
    });
    expect(() => readKw('agora:kw1:orders:2:a2Vt')).toThrow(CryptoError);
  });

  it('embeds the version in a PQ signature', () => {
    expect(readSig2(buildSig2('orders', 4, 'c2ln'))).toEqual({
      key: 'orders',
      version: 4,
      signature: 'c2ln',
    });
  });

  it('binds the wrapped payload to key, version and aad', () => {
    const key = Buffer.alloc(32, 7);
    const context = { key: 'orders', version: 1, aad: 'row-1' };
    const payload = wrapKem(key, 'card 4242', context);
    expect(payload).not.toContain('card 4242');
    expect(unwrapKem(key, payload, context)).toBe('card 4242');
    expect(() => unwrapKem(key, payload, { ...context, aad: undefined })).toThrow(CryptoError);
    expect(() => unwrapKem(Buffer.alloc(32, 8), payload, context)).toThrow(CryptoError);
  });

  it('reads only a KEM ciphertext with exactly three segments', () => {
    expect(readKct('agora:kct1:orders:3:Y3Q:junk')).toBeUndefined();
    expect(readKct('agora:kct1:orders:3:')).toBeUndefined();
    expect(readKct('agora:kct1:orders:0:Y3Q')).toBeUndefined();
    expect(readKct(123)).toBeUndefined();
  });

  it('rejects non-canonical base64url in every reader', () => {
    for (const segment of ['Y3Q=', 'Y+Q', 'Y/Q', '']) {
      expect(readKct(`agora:kct1:orders:3:${segment}`)).toBeUndefined();
      expect(() => readKw(`agora:kw1:orders:2:${segment}:cGF5bG9hZA`)).toThrow(CryptoError);
      expect(() => readKw(`agora:kw1:orders:2:a2Vt:${segment}`)).toThrow(CryptoError);
      expect(() => readSig2(`agora:sig2:orders:4:${segment}`)).toThrow(CryptoError);
    }
  });

  it('never emits a value its readers would reject', () => {
    expectInvalid(() => buildKct('orders:1', 3, 'Y3Q'));
    expectInvalid(() => buildKw('orders:2', 2, 'a2Vt', 'cGF5bG9hZA'));
    expectInvalid(() => buildSig2('orders:4', 4, 'c2ln'));
    expectInvalid(() => buildKct('', 3, 'Y3Q'));
    for (const version of [0, -1, 1.5, Number.NaN, 10_000_000_000]) {
      expectInvalid(() => buildKct('orders', version, 'Y3Q'));
      expectInvalid(() => buildKw('orders', version, 'a2Vt', 'cGF5bG9hZA'));
      expectInvalid(() => buildSig2('orders', version, 'c2ln'));
    }
    for (const segment of ['Y3Q=', 'Y+Q', 'Y/Q', '']) {
      expectInvalid(() => buildKct('orders', 3, segment));
      expectInvalid(() => buildKw('orders', 2, segment, 'cGF5bG9hZA'));
      expectInvalid(() => buildKw('orders', 2, 'a2Vt', segment));
      expectInvalid(() => buildSig2('orders', 4, segment));
    }
  });

  it('requires a different context key and version to fail opening', () => {
    const key = Buffer.alloc(32, 7);
    const context = { key: 'orders', version: 1, aad: 'row-1' };
    const payload = wrapKem(key, 'card 4242', context);
    expect(() => unwrapKem(key, payload, { ...context, key: 'invoices' })).toThrow(CryptoError);
    expect(() => unwrapKem(key, payload, { ...context, version: 2 })).toThrow(CryptoError);
  });

  it('reports a tampered payload as an invalid CryptoError', () => {
    const key = Buffer.alloc(32, 7);
    const context = { key: 'orders', version: 1, aad: 'row-1' };
    const payload = wrapKem(key, 'card 4242', context);
    const tampered = `${payload.slice(0, 10)}${payload[10] === 'A' ? 'B' : 'A'}${payload.slice(11)}`;
    expectInvalid(() => unwrapKem(key, tampered, context));
  });

  it('requires a 32-byte KEM-AEAD key at both ends', () => {
    const context = { key: 'orders', version: 1, aad: 'row-1' };
    const short = Buffer.alloc(31, 7);
    const payload = wrapKem(Buffer.alloc(32, 7), 'card 4242', context);
    expect(() => wrapKem(short, 'card 4242', context)).toThrow(CryptoError);
    expect(() => unwrapKem(short, payload, context)).toThrow(CryptoError);
    expect(() => wrapKem(short, 'card 4242', context)).toThrow(/32 bytes/);
  });
});
