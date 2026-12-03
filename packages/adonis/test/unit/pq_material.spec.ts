import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  exportableMaterial,
  generateMaterial,
  openMaterial,
  sealMaterial,
} from '../../src/crypto/material.js';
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
});
