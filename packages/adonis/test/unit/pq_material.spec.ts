import { createHash } from 'node:crypto';
import { CRYPTO_KEY_TYPES, PQ_KEY_TYPES } from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
import {
  exportableMaterial,
  generateMaterial,
  openMaterial,
  sealMaterial,
} from '../../src/crypto/material.js';
import { derivePqPublicKey } from '../../src/crypto/pqc.js';
import { testKeyring } from '../../src/testing/index.js';

const keyring = testKeyring();

describe('post-quantum key material', () => {
  it('generates a seed and public half for each PQ type', () => {
    const material = generateMaterial('ml-kem-768');
    expect(material.kind).toBe('ml-kem-768');
    if (material.kind !== 'ml-kem-768') throw new Error('unreachable');
    expect(Buffer.from(material.seed, 'base64url').length).toBe(64);
    expect(Buffer.from(material.publicKey, 'base64url').length).toBe(1184);
  });

  it('seals and opens bound to partition, name and version', async () => {
    const material = generateMaterial('ml-dsa-65');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 2, material);
    expect(sealed.kid?.startsWith('pq1:')).toBe(true);
    expect(sealed.publicKey).toMatchObject({ kty: 'AKP', alg: 'ml-dsa-65' });
    const opened = await openMaterial(
      keyring,
      'shop',
      'orders',
      2,
      'ml-dsa-65',
      sealed.sealed,
      sealed.publicKey,
    );
    expect(opened).toEqual(material);
    await expect(
      openMaterial(keyring, 'other', 'orders', 2, 'ml-dsa-65', sealed.sealed, sealed.publicKey),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('derives the kid from the raw public key, never from the seed', () => {
    const material = generateMaterial('slh-dsa-sha2-128f');
    expect(material.kind).toBe('slh-dsa-sha2-128f');
    if (material.kind !== 'slh-dsa-sha2-128f') throw new Error('unreachable');
    const expected = createHash('sha256')
      .update(Buffer.from(material.publicKey, 'base64url'))
      .digest('base64url');
    expect(exportableMaterial(material).kid).toBe(`pq1:${expected}`);
  });

  // Synchronous keygen for all 18 types, several SLH-DSA `s` among them: give it room under the
  // 24-worker parallel suite, otherwise CPU contention pushes it past the default 5 s timeout.
  it('derives the public half from the seed for every PQ type', { timeout: 60_000 }, () => {
    for (const type of PQ_KEY_TYPES) {
      const material = generateMaterial(type);
      if (material.kind !== type) throw new Error('unreachable');
      expect(derivePqPublicKey(type, material.seed)).toBe(material.publicKey);
    }
  });

  it('refuses a public half that does not match the sealed seed', async () => {
    const material = generateMaterial('ml-kem-768');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 3, material);
    const attacker = generateMaterial('ml-kem-768');
    if (attacker.kind !== 'ml-kem-768') throw new Error('unreachable');
    // The AAD still matches, the sealed seed still opens: only the public column was swapped.
    await expect(
      openMaterial(keyring, 'shop', 'orders', 3, 'ml-kem-768', sealed.sealed, {
        kty: 'AKP',
        alg: 'ml-kem-768',
        x: attacker.publicKey,
        kid: `pq1:${attacker.publicKey}`,
      }),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('refuses a public half whose kid does not match the seed', async () => {
    const material = generateMaterial('ml-dsa-65');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 4, material);
    if (sealed.publicKey?.kty !== 'AKP') throw new Error('unreachable');
    await expect(
      openMaterial(keyring, 'shop', 'orders', 4, 'ml-dsa-65', sealed.sealed, {
        ...sealed.publicKey,
        kid: 'pq1:not-the-real-kid',
      }),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('refuses a stale public half from another version', async () => {
    const material = generateMaterial('ml-kem-768');
    const v1 = await sealMaterial(keyring, 'shop', 'orders', 5, material);
    const v2 = await sealMaterial(keyring, 'shop', 'orders', 6, material);
    // Same key (so the halves agree), different AAD: v2's sealed blob under v1's public half.
    await expect(
      openMaterial(keyring, 'shop', 'orders', 6, 'ml-kem-768', v1.sealed, v2.publicKey),
    ).rejects.toMatchObject({ code: 'unreadable' });
    expect(
      await openMaterial(keyring, 'shop', 'orders', 6, 'ml-kem-768', v2.sealed, v2.publicKey),
    ).toEqual(material);
  });

  it('opens without a public half on record and refuses a foreign one', async () => {
    const material = generateMaterial('ml-kem-768');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 7, material);
    // The column is a cross-check, not a gate: a nulled column must not make a usable key unreadable.
    expect(await openMaterial(keyring, 'shop', 'orders', 7, 'ml-kem-768', sealed.sealed)).toEqual(
      material,
    );
    // A row carrying somebody else's half is still refused.
    await expect(
      openMaterial(keyring, 'shop', 'orders', 7, 'ml-kem-768', sealed.sealed, {
        kty: 'OKP',
        crv: 'Ed25519',
        x: 'abc',
        kid: 'classical',
      }),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('refuses a public half whose alg does not match the key type', async () => {
    const material = generateMaterial('ml-kem-512');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 8, material);
    if (sealed.publicKey?.kty !== 'AKP') throw new Error('unreachable');
    await expect(
      openMaterial(keyring, 'shop', 'orders', 8, 'ml-kem-512', sealed.sealed, {
        ...sealed.publicKey,
        alg: 'ml-kem-1024',
      }),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('refuses a non-string or truncated public half without leaking a TypeError', async () => {
    const material = generateMaterial('ml-kem-768');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 9, material);
    const base = { kty: 'AKP', alg: 'ml-kem-768', kid: 'pq1:x' } as const;
    for (const x of [12345, null, undefined, '', {}, material.publicKey.slice(0, 32)]) {
      await expect(
        openMaterial(keyring, 'shop', 'orders', 9, 'ml-kem-768', sealed.sealed, { ...base, x }),
      ).rejects.toMatchObject({ code: 'unreadable' });
    }
  });

  it('refuses a tampered sealed blob', async () => {
    const material = generateMaterial('ml-kem-768');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 10, material);
    const bytes = Buffer.from(sealed.sealed, 'utf8');
    bytes[bytes.length - 2] = bytes[bytes.length - 2] === 65 ? 66 : 65;
    await expect(
      openMaterial(
        keyring,
        'shop',
        'orders',
        10,
        'ml-kem-768',
        bytes.toString('utf8'),
        sealed.publicKey,
      ),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('reports an unknown key type as unsupported, not unreadable', async () => {
    const material = generateMaterial('ml-kem-768');
    const sealed = await sealMaterial(keyring, 'shop', 'orders', 11, material);
    await expect(
      openMaterial(
        keyring,
        'shop',
        'orders',
        11,
        'rsa-4096' as keyof typeof CRYPTO_KEY_TYPES,
        sealed.sealed,
        sealed.publicKey,
      ),
    ).rejects.toMatchObject({ code: 'unsupported' });
  });

  it('exports the seed as material without leaking the public half', async () => {
    for (const type of ['ml-kem-768', 'ml-dsa-65', 'slh-dsa-sha2-128f'] as const) {
      const material = generateMaterial(type);
      if (material.kind !== type) throw new Error('unreachable');
      const exported = exportableMaterial(material);
      expect(exported.material).toBe(material.seed);
      expect(exported.material).not.toContain(material.publicKey);
    }
  });

  it('keeps the classical materials byte-for-byte compatible', async () => {
    const symmetric = generateMaterial('aes256-gcm');
    const sealedSymmetric = await sealMaterial(keyring, 'shop', 'symmetric', 1, symmetric);
    expect(
      await openMaterial(keyring, 'shop', 'symmetric', 1, 'aes256-gcm', sealedSymmetric.sealed),
    ).toEqual(symmetric);

    const asymmetric = generateMaterial('ed25519');
    const sealedAsymmetric = await sealMaterial(keyring, 'shop', 'signer', 1, asymmetric);
    expect(sealedAsymmetric.publicKey).toMatchObject({ kty: 'OKP', crv: 'Ed25519' });
    expect(
      await openMaterial(
        keyring,
        'shop',
        'signer',
        1,
        'ed25519',
        sealedAsymmetric.sealed,
        sealedAsymmetric.publicKey,
      ),
    ).toEqual(asymmetric);
  });
});
