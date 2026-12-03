import { describe, expect, it } from 'vitest';
import { generateMaterial, sealMaterial } from '../../src/crypto/material.js';
import { memoryCrypto, testKeyring } from '../../src/testing/index.js';

const at = '2026-02-02T02:02:02.000Z';

/** Inserts a PQ key row directly: `createKey` still refuses PQ types until the verbs land. */
async function seedPqKey(crypto: ReturnType<typeof memoryCrypto>, type: 'ml-kem-768') {
  const material = generateMaterial(type);
  if (material.kind !== type) throw new Error('unreachable');
  const partition = crypto.principal.partition;
  const sealed = await sealMaterial(testKeyring(), partition, 'pqpub', 1, material);
  const version = {
    partition,
    name: 'pqpub',
    version: 1,
    sealed: sealed.sealed,
    ...(sealed.kid !== undefined ? { kid: sealed.kid } : {}),
    ...(sealed.publicKey !== undefined ? { publicKey: sealed.publicKey } : {}),
    createdAt: at,
    createdBy: 'test',
  };
  await crypto.store.createKey(
    {
      partition,
      name: 'pqpub',
      type,
      latestVersion: 1,
      minDecryptionVersion: 1,
      deletionAllowed: false,
      exportable: false,
      createdAt: at,
      createdBy: 'test',
    },
    version,
  );
  return { material, sealed, version };
}

describe('post-quantum public keys', () => {
  it('serves the half derived from the seed, not the stored column', async () => {
    const crypto = memoryCrypto({ now: () => at });
    const { material, sealed } = await seedPqKey(crypto, 'ml-kem-768');

    expect(await crypto.service.publicKey(crypto.principal, 'pqpub')).toMatchObject({
      key: 'pqpub',
      type: 'ml-kem-768',
      kid: sealed.kid,
      publicKey: material.publicKey,
    });
  });

  it('refuses a public key row whose column was swapped for another key', async () => {
    const crypto = memoryCrypto({ now: () => at });
    const { sealed, version } = await seedPqKey(crypto, 'ml-kem-768');

    // Only the public column changes; the genuine kid stays, so nothing else would notice.
    const attacker = generateMaterial('ml-kem-768');
    if (attacker.kind !== 'ml-kem-768') throw new Error('unreachable');
    const tampered = {
      ...version,
      publicKey: {
        kty: 'AKP' as const,
        alg: 'ml-kem-768' as const,
        x: attacker.publicKey,
        kid: version.kid ?? '',
      },
    };
    crypto.store.version = async () => tampered as never;

    await expect(crypto.service.publicKey(crypto.principal, 'pqpub')).rejects.toMatchObject({
      code: 'unreadable',
    });
    expect(sealed.publicKey).not.toEqual(tampered.publicKey);
  });
});
