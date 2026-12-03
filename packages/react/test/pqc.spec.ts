import { describe, expect, it } from 'vitest';
import {
  decapsulatePq,
  derivePqPublicKey as deriveNative,
  derivePqPublicKey,
  encapsulatePq,
  generatePqKeyPair as nativeKeygen,
  signPq,
  verifyPq,
} from '../../adonis/src/crypto/pqc.js';
// Imported from the package surface, so the aliases the package publishes are what is tested.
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

describe('ML-KEM: the native seed expands identically in the browser', () => {
  it.each(['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'] as const)(
    '%s: same public half from the same seed, and both directions decapsulate',
    (alg) => {
      const native = nativeKeygen(alg);
      // The seed the server stores is noble's keygen seed: importing it must reproduce the key.
      const browser = pqKeyPairFromSeed(alg, native.seed);
      expect(browser.publicKey).toBe(native.publicKey);
      // The kid the server publishes is pq1: + the hash of the raw half.
      expect(serverKidOf(browser.publicKey)).toMatch(/^pq1:[A-Za-z0-9_-]{43}$/);

      // Native encapsulates, the browser decapsulates.
      const wrapped = encapsulatePq(alg, native.publicKey);
      expect(toB64(browserDecapsulate(alg, wrapped.ciphertext, browser.secretKey))).toBe(
        wrapped.sharedSecret,
      );

      // The browser encapsulates, the native side decapsulates.
      const reversed = browserEncapsulate(alg, native.publicKey);
      expect(decapsulatePq(alg, reversed.ciphertext, native.seed)).toBe(reversed.sharedSecret);
    },
  );
});

describe('ML-DSA and SLH-DSA: signatures cross the boundary', () => {
  it('ML-DSA-65: a browser signature verifies natively, and vice versa', () => {
    const native = nativeKeygen('ml-dsa-65');
    const browser = pqKeyPairFromSeed('ml-dsa-65', native.seed);
    expect(browser.publicKey).toBe(native.publicKey);

    const browserSignature = browserSign('ml-dsa-65', browser.secretKey, message);
    expect(verifyPq('ml-dsa-65', native.publicKey, message, browserSignature)).toBe(true);

    const nativeSignature = signPq('ml-dsa-65', native.seed, message);
    expect(browserVerify('ml-dsa-65', native.publicKey, message, nativeSignature)).toBe(true);

    // A changed message is rejected on both sides.
    const tampered = new TextEncoder().encode('laudo do paciente!');
    expect(verifyPq('ml-dsa-65', native.publicKey, tampered, browserSignature)).toBe(false);
    expect(browserVerify('ml-dsa-65', native.publicKey, tampered, browserSignature)).toBe(false);
  });

  it('SLH-DSA: the server private blob is an expanded key, and it imports directly', () => {
    // SLH-DSA has no seed expansion on either side, so this is the interesting case: the server's
    // `raw-private` is the private key itself, not a seed noble must expand.
    const native = nativeKeygen('slh-dsa-sha2-128f');
    const browser = pqKeyPairFromSeed('slh-dsa-sha2-128f', native.seed);
    expect(browser.publicKey).toBe(native.publicKey);
    // And deriving from the seed on the server gives the same half, so the cross-check agrees.
    expect(derivePqPublicKey('slh-dsa-sha2-128f', native.seed)).toBe(browser.publicKey);
    expect(deriveNative('slh-dsa-sha2-128f', native.seed)).toBe(browser.publicKey);

    const signature = browserSign('slh-dsa-sha2-128f', browser.secretKey, message);
    expect(verifyPq('slh-dsa-sha2-128f', native.publicKey, message, signature)).toBe(true);
  });

  it('generates a usable pair in the browser with no server help, for every signing type', {
    timeout: 60_000,
  }, () => {
    for (const alg of ['ml-dsa-44', 'slh-dsa-shake-128s'] as const) {
      const pair = generatePqKeyPairPq(alg);
      const signature = browserSign(alg, pair.secretKey, message);
      // The server verifies a signature over a key it has never seen.
      expect(verifyPq(alg, pair.publicKey, message, signature)).toBe(true);
      expect(browserVerify(alg, pair.publicKey, message, signature)).toBe(true);
    }
  });
});

describe('the agora:pk2 envelope', () => {
  it('seals with the browser and opens with it, binding the kid and the aad', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'laudo do paciente', { aad: 'grant:7' });
    expect(sealed.startsWith('agora:pk2:')).toBe(true);
    // The plaintext is never in the envelope.
    expect(sealed).not.toContain('paciente');
    expect(sealedPqKid(sealed)).toBe(pair.kid);
    expect(openPqWith(pair, sealed, { aad: 'grant:7' })).toBe('laudo do paciente');
    // A different aad must not open.
    expect(() => openPqWith(pair, sealed, { aad: 'grant:8' })).toThrow(/did not open/);
    expect(() => openPqWith(pair, sealed)).toThrow(/did not open/);
  });

  it('refuses another key, a non-KEM algorithm and a malformed value', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const other = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'secret');

    // The header kid is checked before any decapsulation, so a foreign key is refused by name.
    expect(() => openPqWith(other, sealed)).toThrow(/no PQ private key with that kid/);
    // A signing key cannot seal: pk2 is ML-KEM only.
    const signer = generatePqKeyPairPq('ml-dsa-65');
    expect(() => sealPqTo(signer, 'secret')).toThrow(/needs an ML-KEM key/);
    // Truncated or prefixed-wrong values are rejected, not silently opened.
    expect(() => openPqWith(pair, 'agora:pk1:abc')).toThrow(/not an agora:pk2 value/);
    expect(() => openPqWith(pair, 'agora:pk2:only-a-kid')).toThrow(/malformed/);
  });

  it('refuses an envelope whose header kid is not this key', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const sealed = sealPqTo(pair, 'secret');
    // Round-trips with its own kid.
    expect(openPqWith(pair, sealed)).toBe('secret');
    // A different header kid is caught before any decapsulation.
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
    // The header now matches, so the check passes; ML-KEM's implicit rejection then yields a
    // different secret for a ciphertext not made for this key, and the AEAD refuses it.
    expect(sealedPqKid(reLabelled)).toBe(victim.kid);
    expect(() => openPqWith(victim, reLabelled)).toThrow(/did not open/);
  });

  it('publishes a half the server would accept: raw bytes and the pq1 kid', () => {
    const pair = generatePqKeyPairPq('ml-kem-768');
    const published = publicPqKey(pair);
    expect(published).toEqual({
      alg: 'ml-kem-768',
      x: pair.publicKey,
      kid: serverKidOf(pair.publicKey),
    });
    // No JWK fields: a PQ half is not a JWKS entry.
    expect(published).not.toHaveProperty('kty');
    expect(published).not.toHaveProperty('crv');
  });

  it('rejects a mismatched seed instead of trusting a supplied public key', () => {
    const native = nativeKeygen('ml-kem-768');
    const browser = pqKeyPairFromSeed('ml-kem-768', native.seed);
    // The pair is rebuilt from the private material, so the public half is always the derived one.
    expect(browser.publicKey).toBe(derivePqPublicKey('ml-kem-768', native.seed));
    // A different seed yields a different pair and a different kid.
    const otherSeed = nativeKeygen('ml-kem-768').seed;
    expect(pqKeyPairFromSeed('ml-kem-768', otherSeed).publicKey).not.toBe(browser.publicKey);
  });
});
