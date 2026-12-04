import { createHash } from 'node:crypto';
import {
  KEM_KEY_TYPES,
  type KemKeyType,
  PQ_SIGNING_KEY_TYPES,
  type PqSigningKeyType,
} from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
import {
  decapsulatePq as nativeDecapsulate,
  derivePqPublicKey as nativeDerive,
  encapsulatePq as nativeEncapsulate,
  generatePqKeyPair as nativeKeygen,
  signPq as nativeSign,
  verifyPq as nativeVerify,
} from '../../adonis/src/crypto/pqc.js';
import {
  decapsulatePq as browserDecapsulate,
  encapsulatePq as browserEncapsulate,
  signPq as browserSign,
  verifyPq as browserVerify,
  generatePqKeyPairPq,
  openPqWith,
  pqKeyPairFromSeed,
  publicPqKey,
  sealedPqKid,
  sealPqTo,
  serverKidOf,
} from '../src/index.js';

const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const message = new TextEncoder().encode('laudo do paciente');
const tampered = new TextEncoder().encode('laudo do paciente!');

/** The kid the server publishes, computed the way `material.ts` does it. */
const serverKid = (rawPublicKey: string) =>
  `pq1:${createHash('sha256').update(Buffer.from(rawPublicKey, 'base64url')).digest('base64url')}`;

describe('ML-KEM: the native seed expands identically in the browser', () => {
  it.each(KEM_KEY_TYPES)(
    '%s: same public half from the same seed, and both directions decapsulate',
    { timeout: 30_000 },
    (alg: KemKeyType) => {
      const native = nativeKeygen(alg);
      // The seed the server stores is noble's keygen seed: importing it must reproduce the key.
      const browser = pqKeyPairFromSeed(alg, native.seed);
      expect(browser.publicKey).toBe(native.publicKey);
      expect(serverKidOf(browser.publicKey)).toBe(serverKid(native.publicKey));

      // Native encapsulates, the browser decapsulates.
      const wrapped = nativeEncapsulate(alg, native.publicKey);
      expect(browserDecapsulate(alg, wrapped.ciphertext, browser.secretKey)).toBe(
        wrapped.sharedSecret,
      );

      // The browser encapsulates, the native side decapsulates.
      const reversed = browserEncapsulate(alg, native.publicKey);
      expect(nativeDecapsulate(alg, reversed.ciphertext, native.seed)).toBe(reversed.sharedSecret);
    },
  );
});

describe('ML-DSA and SLH-DSA: signatures cross the boundary for every variant', () => {
  it.each(PQ_SIGNING_KEY_TYPES)(
    '%s: a browser signature verifies natively and a native one verifies here',
    { timeout: 60_000 },
    (alg: PqSigningKeyType) => {
      const native = nativeKeygen(alg);
      const browser = pqKeyPairFromSeed(alg, native.seed);
      expect(browser.publicKey).toBe(native.publicKey);
      expect(serverKidOf(browser.publicKey)).toBe(serverKid(native.publicKey));
      // The server can derive the half from its own blob, so the cross-check agrees.
      expect(nativeDerive(alg, native.seed)).toBe(browser.publicKey);

      const browserSignature = browserSign(alg, browser.secretKey, message);
      expect(nativeVerify(alg, native.publicKey, message, browserSignature)).toBe(true);

      const nativeSignature = nativeSign(alg, native.seed, message);
      expect(browserVerify(alg, native.publicKey, message, nativeSignature)).toBe(true);

      // A changed message is rejected on both sides.
      expect(nativeVerify(alg, native.publicKey, tampered, browserSignature)).toBe(false);
      expect(browserVerify(alg, native.publicKey, tampered, browserSignature)).toBe(false);
    },
  );

  it('generates a usable pair in the browser with no server help', { timeout: 60_000 }, () => {
    for (const alg of ['ml-dsa-44', 'slh-dsa-shake-128s'] as const) {
      const pair = generatePqKeyPairPq(alg);
      const signature = browserSign(alg, pair.secretKey, message);
      // The server verifies a signature over a key it has never seen.
      expect(nativeVerify(alg, pair.publicKey, message, signature)).toBe(true);
      expect(browserVerify(alg, pair.publicKey, message, signature)).toBe(true);
    }
  });
});

describe('verify: the server contract, so a broken key never reads as a bad signature', () => {
  it('throws for a public key of the wrong length instead of answering false', () => {
    // A 32-byte blob is a plausible truncated key; the server's verifyPq throws on it.
    const short = toB64(new Uint8Array(32));
    expect(() => nativeVerify('ml-dsa-65', short, message, toB64(new Uint8Array(3309)))).toThrow();
    expect(() => browserVerify('ml-dsa-65', short, message, toB64(new Uint8Array(3309)))).toThrow(
      /public key must be 1952 bytes/,
    );
  });

  it('throws for an algorithm that is not a signature algorithm', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    // At runtime this is reachable from untyped input; it must not answer `false` forever.
    expect(() =>
      browserVerify('ml-kem-768' as PqSigningKeyType, pair.publicKey, message, 'AAAA'),
    ).toThrow(/not a signature algorithm/);
    // A prototype key is the classic way an object lookup lies; a Map plus the core guard does not.
    expect(() =>
      browserVerify('constructor' as PqSigningKeyType, pair.publicKey, message, 'AAAA'),
    ).toThrow(/not a signature algorithm/);
  });

  it('still answers false, not a throw, for a well-formed signature that does not match', () => {
    const pair = generatePqKeyPairPq('ml-dsa-44');
    const other = generatePqKeyPairPq('ml-dsa-44');
    const signature = browserSign('ml-dsa-44', pair.secretKey, message);
    // Same length, same algorithm, wrong key: this is a rejected signature, not a broken value.
    expect(browserVerify('ml-dsa-44', other.publicKey, message, signature)).toBe(false);
    expect(browserVerify('ml-dsa-44', pair.publicKey, tampered, signature)).toBe(false);
  });
});

describe('the agora:pk2 envelope', () => {
  it('seals with the browser and opens with it, binding the kid and the aad', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'laudo do paciente', { aad: 'grant:7' });
    expect(sealed.startsWith('agora:pk2:')).toBe(true);
    expect(sealed).not.toContain('paciente');
    expect(sealedPqKid(sealed)).toBe(pair.kid);
    expect(openPqWith(pair, sealed, { aad: 'grant:7' })).toBe('laudo do paciente');
    expect(() => openPqWith(pair, sealed, { aad: 'grant:8' })).toThrow(/did not open/);
    expect(() => openPqWith(pair, sealed)).toThrow(/did not open/);
  });

  it('publishes the server wire shape, and that shape can seal to', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const published = publicPqKey(pair);
    // Exactly core's PqPublicKey, so it can be stored as a StoredPublicKey.
    expect(published).toEqual({
      kty: 'AKP',
      alg: 'ml-kem-768',
      x: pair.publicKey,
      kid: serverKid(pair.publicKey),
    });

    // The published form (prefixed kid) seals, and the local form opens it. This is the
    // publish -> seal -> open path an app actually runs.
    const sealed = sealPqTo(published, 'laudo do paciente');
    expect(openPqWith(pair, sealed)).toBe('laudo do paciente');
    // The local (unprefixed) form seals to the same key.
    expect(openPqWith(pair, sealPqTo(pair, 'again'))).toBe('again');
  });

  it('refuses a record whose kid and public key disagree', () => {
    const victim = generatePqKeyPairPq('ml-kem-768');
    const other = generatePqKeyPairPq('ml-kem-768');
    // A plausible storage bug: the kid from one row, the half from another. Sealing would
    // produce a ciphertext nobody can open, so it is refused instead.
    expect(() => sealPqTo({ ...other, kid: victim.kid }, 'secret')).toThrow(
      /kid does not match the public key/,
    );
  });

  it('refuses a non-KEM algorithm and a malformed value', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const signer = generatePqKeyPairPq('ml-dsa-65');
    expect(() => sealPqTo(signer, 'secret')).toThrow(/not a KEM algorithm/);

    const sealed = sealPqTo(pair, 'secret');
    expect(() => openPqWith(pair, 'agora:pk1:abc')).toThrow(/not an agora:pk2 value/);
    expect(() => openPqWith(pair, 'agora:pk2:only-a-kid')).toThrow(/malformed/);
    // A truncated KEM ciphertext is caught as malformed, not as a raw noble TypeError.
    const truncated = sealed.split(':');
    truncated[3] = 'AAAA';
    expect(() => openPqWith(pair, truncated.join(':'))).toThrow(/malformed/);
    expect(() => openPqWith(pair, [...sealed.split(':'), 'extra'].join(':'))).toThrow(/malformed/);
  });

  it('refuses an envelope whose header kid is not this key', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'secret');
    expect(openPqWith(pair, sealed)).toBe('secret');
    const parts = sealed.split(':');
    parts[2] = 'attacker';
    expect(() => openPqWith(pair, parts.join(':'))).toThrow(/no PQ private key with that kid/);
  });

  it('does not open an envelope re-labelled to this key by someone else', () => {
    const victim = generatePqKeyPairPq('ml-kem-768');
    const attacker = generatePqKeyPairPq('ml-kem-768');
    // The attacker seals to themselves, then rewrites the header kid to the victim's.
    const forged = sealPqTo(attacker, 'planted').split(':');
    forged[2] = victim.kid;
    const reLabelled = forged.join(':');
    // The header now matches, so that check passes; ML-KEM's implicit rejection yields a different
    // secret for a ciphertext not made for this key, and the AEAD refuses it.
    expect(sealedPqKid(reLabelled)).toBe(victim.kid);
    expect(() => openPqWith(victim, reLabelled)).toThrow(/did not open/);
  });
});

describe('importing server material', () => {
  it('refuses a private blob of the wrong length instead of building a dead key', () => {
    const native = nativeKeygen('ml-dsa-65');
    // A truncated seed: noble would throw a TypeError; we say what was expected.
    expect(() => pqKeyPairFromSeed('ml-dsa-65', native.seed.slice(0, 8) as string)).toThrow(
      /needs a 32-byte private value/,
    );
    // Cross-family: an ml-dsa-44 seed (32 bytes) is not a 64-byte ML-KEM seed.
    const dsa = nativeKeygen('ml-dsa-44');
    expect(() => pqKeyPairFromSeed('ml-kem-768', dsa.seed)).toThrow(
      /needs a 64-byte private value, got 32/,
    );
    // An SLH-DSA expanded private blob of the wrong length is refused too.
    const slh = nativeKeygen('slh-dsa-sha2-128f');
    expect(() => pqKeyPairFromSeed('slh-dsa-sha2-128f', slh.seed.slice(0, 20) as string)).toThrow(
      /needs a 64-byte private value, got \d+/,
    );
  });

  it('cannot detect a same-length seed from another family, and does not pretend to', () => {
    // ML-KEM takes a 64-byte *seed*, i.e. arbitrary bytes, and SLH-128's expanded private key is
    // also 64 bytes. Length is the only structural check available, so a caller that passes one
    // family's material as another's gets a valid, unrelated key rather than an error. This is a
    // recorded limitation, not a behaviour to rely on: keep key material labelled by algorithm.
    const slh = nativeKeygen('slh-dsa-sha2-128f');
    const mixed = pqKeyPairFromSeed('ml-kem-512', slh.seed);
    // It is a working ML-KEM pair; it is simply not the SLH-DSA key.
    expect(mixed.alg).toBe('ml-kem-512');
    expect(mixed.publicKey).not.toBe(slh.publicKey);
    expect(mixed.publicKey).toBe(nativeDerive('ml-kem-512', slh.seed));
  });

  it('derives the public half from the private material, never from a caller', () => {
    const native = nativeKeygen('ml-kem-768');
    const browser = pqKeyPairFromSeed('ml-kem-768', native.seed);
    expect(browser.publicKey).toBe(nativeDerive('ml-kem-768', native.seed));
    // A different seed is a different pair and a different kid.
    const other = nativeKeygen('ml-kem-768').seed;
    expect(pqKeyPairFromSeed('ml-kem-768', other).publicKey).not.toBe(browser.publicKey);
    expect(pqKeyPairFromSeed('ml-kem-768', other).kid).not.toBe(browser.kid);
  });

  it('always derives the kid from the public half, with no override', () => {
    const native = nativeKeygen('ml-kem-768');
    const fromSeed = pqKeyPairFromSeed('ml-kem-768', native.seed);
    // SHA-256 of the raw bytes, unprefixed: the form the agora:pk2 header needs.
    expect(fromSeed.kid).toBe(serverKid(native.publicKey).slice('pq1:'.length));
    expect(fromSeed.kid).not.toContain(':');
    // The published form agrees with the local one, which is what makes publish -> seal work.
    expect(publicPqKey(fromSeed).kid).toBe(serverKidOf(fromSeed.publicKey));
    expect(openPqWith(fromSeed, sealPqTo(fromSeed, 'round trip'))).toBe('round trip');
  });
});

describe('the browser refuses what the server refuses', () => {
  it('rejects a non-canonical or padded encoding, like the server does', () => {
    const pair = generatePqKeyPairPq('ml-dsa-44');
    const signature = browserSign('ml-dsa-44', pair.secretKey, message);
    const bytes = Buffer.from(signature, 'base64url');

    // Same decoded bytes, different string: trailing bits that the canonical encoding zeroes.
    const lastCanonical = signature.at(-1) ?? '';
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const nonCanonical = `${signature.slice(0, -1)}${
      alphabet[(alphabet.indexOf(lastCanonical) | 1) % 64]
    }`;
    // Only meaningful if the tampered form still decodes to the same bytes.
    const variants = [nonCanonical, `${signature}==`, bytes.toString('base64')].filter(
      (value) => value !== signature && Buffer.from(value, 'base64url').equals(bytes),
    );
    expect(variants.length).toBeGreaterThan(0);

    for (const bad of variants) {
      expect(() => nativeVerify('ml-dsa-44', pair.publicKey, message, bad)).toThrow();
      expect(() => browserVerify('ml-dsa-44', pair.publicKey, message, bad)).toThrow(
        /non-canonical|invalid character/,
      );
    }
    // The canonical value still works, so the check is not rejecting everything.
    expect(browserVerify('ml-dsa-44', pair.publicKey, message, signature)).toBe(true);
  });

  it('applies the strict encoding at every entry point, not just one', () => {
    // The suite must not pass with most decoders relaxed: each row feeds a non-canonical value to
    // one entry point and expects a package error, not a silent accept.
    const pair = generatePqKeyPairPq('ml-kem-768');
    const signer = generatePqKeyPairPq('ml-dsa-44');
    const sealed = sealPqTo(pair, 'secret');
    const parts = sealed.split(':');
    // Padding is never part of a canonical base64url value, so it is rejected by every entry point
    // regardless of the trailing bits. (The finer non-canonical-bits case has its own test below.)
    const flip = (value: string) => `${value}=`;

    // Each row names the message it must produce: most entry points decode before doing anything,
    // so they report the encoding; the iv/tag inside the AEAD are decoded in the decrypt block and
    // surface as the envelope's "did not open", which is equally a refusal.
    const attempts: Array<[string, () => unknown, RegExp]> = [
      [
        'verify publicKey',
        () => browserVerify('ml-dsa-44', flip(signer.publicKey), message, 'AAAA'),
        /base64url/,
      ],
      [
        'verify signature',
        () => browserVerify('ml-dsa-44', signer.publicKey, message, flip('AAAA')),
        /base64url/,
      ],
      [
        'encapsulate publicKey',
        () => browserEncapsulate('ml-kem-768', flip(pair.publicKey)),
        /base64url/,
      ],
      [
        'decapsulate ciphertext',
        () => browserDecapsulate('ml-kem-768', flip('AAAA'), pair.secretKey),
        /base64url/,
      ],
      [
        'decapsulate secretKey',
        () => browserDecapsulate('ml-kem-768', 'AAAA', flip(pair.secretKey)),
        /base64url/,
      ],
      [
        'sign secretKey',
        () => browserSign('ml-dsa-44', flip(signer.secretKey), message),
        /base64url/,
      ],
      ['serverKidOf', () => serverKidOf(flip(pair.publicKey)), /base64url/],
      [
        'pqKeyPairFromSeed',
        () => pqKeyPairFromSeed('ml-kem-768', flip(pair.secretKey)),
        /base64url/,
      ],
      [
        'openPqWith iv',
        () =>
          openPqWith(
            pair,
            [...parts.slice(0, 4), flip(parts[4] ?? 'AA'), ...parts.slice(5)].join(':'),
          ),
        /did not open/,
      ],
      [
        'openPqWith tag',
        () =>
          openPqWith(
            pair,
            [...parts.slice(0, 5), flip(parts[5] ?? 'AA'), ...parts.slice(6)].join(':'),
          ),
        /base64url/,
      ],
    ];

    for (const [label, attempt, expected] of attempts) {
      expect(attempt, `${label} must refuse a non-canonical encoding`).toThrow(expected);
    }
    // A canonical value the library accepts still works, so the check is not rejecting everything.
    const native = nativeKeygen('ml-kem-768');
    expect(() => pqKeyPairFromSeed('ml-kem-768', native.seed)).not.toThrow();
    expect(
      browserVerify(
        'ml-dsa-44',
        signer.publicKey,
        message,
        browserSign('ml-dsa-44', signer.secretKey, message),
      ),
    ).toBe(true);
  });

  it('rejects an untyped kid instead of throwing a raw TypeError', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'secret');
    // Reachable from a JSON round-trip that drops or coerces a field.
    for (const kid of [undefined, null, 42, {}]) {
      expect(() => sealPqTo({ ...pair, kid: kid as unknown as string }, 'x')).toThrow(
        /kid must be a string/,
      );
      expect(() => openPqWith({ ...pair, kid: kid as unknown as string }, sealed)).toThrow(
        /kid must be a string/,
      );
    }
  });

  it('refuses both recipient shapes at once rather than preferring one', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    expect(() =>
      sealPqTo({ alg: pair.alg, kid: pair.kid, publicKey: pair.publicKey, x: pair.publicKey }, 'x'),
    ).toThrow(/not both/);
  });

  it('throws a package error for every hostile algorithm name', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const hostile = [
      'constructor',
      'toString',
      '__proto__',
      'hasOwnProperty',
      'valueOf',
      'prototype',
      '',
      'ML-KEM-768',
      'ml-kem-768 ',
    ];
    for (const alg of hostile) {
      const name = alg as unknown as PqSigningKeyType;
      expect(() => browserSign(name, pair.secretKey, message)).toThrow(/not a signature algorithm/);
      expect(() => browserVerify(name, pair.publicKey, message, 'AAAA')).toThrow(
        /not a signature algorithm/,
      );
      expect(() => browserEncapsulate(name as unknown as KemKeyType, pair.publicKey)).toThrow(
        /not a KEM algorithm/,
      );
      expect(() =>
        browserDecapsulate(name as unknown as KemKeyType, 'AAAA', pair.secretKey),
      ).toThrow(/not a KEM algorithm/);
      expect(() => generatePqKeyPairPq(name as unknown as PqKeyType)).toThrow(/not a/);
    }
  });
});
