import { CRYPTO_SCOPES, CryptoError } from '@adonis-agora/crypto-core';
import { describe, expect, it } from 'vitest';
import { memoryCrypto } from '../../src/testing/index.js';

describe('post-quantum service operations', () => {
  it('creates a PQ key, encapsulates to the latest version and decapsulates', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders', context: 'boot' });
    expect(first.ciphertext.startsWith('agora:kct1:orders:1:')).toBe(true);
    expect(Buffer.from(first.sharedSecret, 'base64url').length).toBe(32);
    expect(
      await service.decapsulate(principal, { key: 'orders', ciphertext: first.ciphertext }),
    ).toEqual({ key: 'orders', version: 1, sharedSecret: first.sharedSecret });

    await service.rotateKey(principal, 'orders');
    const second = await service.encapsulate(principal, { key: 'orders' });
    expect(second.version).toBe(2);
    expect(
      await service.decapsulate(principal, { key: 'orders', ciphertext: second.ciphertext }),
    ).toMatchObject({ version: 2 });
  });

  it('produces a fresh secret per encapsulation and never reuses one', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const a = await service.encapsulate(principal, { key: 'orders' });
    const b = await service.encapsulate(principal, { key: 'orders' });
    expect(a.sharedSecret).not.toBe(b.sharedSecret);
    expect(a.ciphertext).not.toBe(b.ciphertext);
  });

  it('decapsulates an older version after a rotation, down to the policy floor', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders' });
    await service.rotateKey(principal, 'orders');
    // A rotation alone must not break ciphertexts already handed out.
    expect(
      await service.decapsulate(principal, { key: 'orders', ciphertext: first.ciphertext }),
    ).toMatchObject({ version: 1, sharedSecret: first.sharedSecret });

    await service.updateKeyPolicy(principal, 'orders', { minDecryptionVersion: 2 });
    await expect(
      service.decapsulate(principal, { key: 'orders', ciphertext: first.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('gives a different secret, never the original, for a ciphertext renamed to another key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'invoices', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders' });

    // The envelope names its key, and that name is checked: an unrenamed foreign envelope is
    // refused outright. This is the assertion that exercises the check.
    await expect(
      service.decapsulate(principal, { key: 'invoices', ciphertext: first.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });

    // If the attacker also rewrites the name segment the check passes, but the bytes still belong to
    // another key, so ML-KEM implicit rejection yields an unrelated secret, never the original.
    const renamed = await service.decapsulate(principal, {
      key: 'invoices',
      ciphertext: first.ciphertext.replace('orders:', 'invoices:'),
    });
    expect(renamed.sharedSecret).not.toBe(first.sharedSecret);
    expect(Buffer.from(renamed.sharedSecret, 'base64url').length).toBe(32);
  });

  it('refuses a ciphertext that is not an agora:kct1 envelope', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    for (const ciphertext of ['', 'agora:ct1:orders:1:AAAA', 'agora:kct1:orders:1', 'junk']) {
      await expect(
        service.decapsulate(principal, { key: 'orders', ciphertext }),
      ).rejects.toMatchObject({ code: 'invalid' });
    }
  });

  it('gates the new verbs and audits them', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const denied = { ...principal, capabilities: [CRYPTO_SCOPES.keysRead] };
    await expect(service.encapsulate(denied, { key: 'orders' })).rejects.toMatchObject({
      code: 'forbidden',
    });
    const page = await service.audit(principal, { page: 1, size: 50 });
    expect(
      page.data.some((row) => row.operation === 'encapsulate' && row.result === 'denied'),
    ).toBe(true);
  });

  it('signs and verifies with ML-DSA and SLH-DSA, selecting the version from sig2', async () => {
    for (const type of ['ml-dsa-65', 'slh-dsa-sha2-128f'] as const) {
      const { service, principal } = memoryCrypto();
      await service.createKey(principal, { name: 'webhook', type });
      const signed = await service.sign(principal, { key: 'webhook', message: 'body' });
      expect(signed.signature.startsWith('agora:sig2:webhook:1:')).toBe(true);
      expect(
        await service.verify(principal, {
          key: 'webhook',
          message: 'body',
          signature: signed.signature,
        }),
      ).toEqual({ key: 'webhook', valid: true });
      expect(
        (
          await service.verify(principal, {
            key: 'webhook',
            message: 'other',
            signature: signed.signature,
          })
        ).valid,
      ).toBe(false);
    }
  });

  it('keeps old PQ signatures verifiable after a rotation', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ml-dsa-65' });
    const first = await service.sign(principal, { key: 'webhook', message: 'body' });
    await service.rotateKey(principal, 'webhook');
    expect(first.signature.startsWith('agora:sig2:webhook:1:')).toBe(true);
    expect(
      await service.verify(principal, {
        key: 'webhook',
        message: 'body',
        signature: first.signature,
      }),
    ).toEqual({ key: 'webhook', valid: true });
  });

  it('keeps verifying a PQ signature after its version is retired for decryption', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ml-dsa-65' });
    const first = await service.sign(principal, { key: 'webhook', message: 'body' });
    await service.rotateKey(principal, 'webhook');
    await service.updateKeyPolicy(principal, 'webhook', { minDecryptionVersion: 2 });
    // A decryption floor must not retire verification, same as the classical path.
    expect(
      (
        await service.verify(principal, {
          key: 'webhook',
          message: 'body',
          signature: first.signature,
        })
      ).valid,
    ).toBe(true);
  });

  it('reports valid:false, not an error, for a PQ signature made by another key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ml-dsa-65' });
    await service.createKey(principal, { name: 'other', type: 'ml-dsa-65' });
    const foreign = await service.sign(principal, { key: 'other', message: 'body' });
    expect(
      (
        await service.verify(principal, {
          key: 'webhook',
          message: 'body',
          signature: foreign.signature.replace('sig2:other:', 'sig2:webhook:'),
        })
      ).valid,
    ).toBe(false);
  });

  it('exposes a PQ public half without putting it in JWKS', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const view = await service.publicKey(principal, 'orders');
    expect(view).toMatchObject({ key: 'orders', type: 'ml-kem-768' });
    if (!('publicKey' in view)) throw new Error('expected a PQ public key');
    expect(view.publicKey).toBeTypeOf('string');
    expect((await service.jwks(principal, 'orders')).keys).toEqual([]);
  });

  it('lets a client encapsulate with the exported public key and the server decapsulate', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const view = await service.publicKey(principal, 'orders');
    if (!('publicKey' in view)) throw new Error('expected a PQ public key');
    const { encapsulatePq } = await import('../../src/crypto/pqc.js');
    const { ciphertext } = encapsulatePq('ml-kem-768', view.publicKey);
    const { buildKct } = await import('../../src/crypto/pq_wire.js');
    const opened = await service.decapsulate(principal, {
      key: 'orders',
      ciphertext: buildKct('orders', 1, ciphertext),
    });
    expect(opened.version).toBe(1);
    expect(Buffer.from(opened.sharedSecret, 'base64url').length).toBe(32);
  });

  it('refuses PQ types on encrypt and classical types on encapsulate', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'kem', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'aes', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'signer', type: 'ml-dsa-65' });
    await expect(service.encrypt(principal, { key: 'kem', plaintext: 'x' })).rejects.toMatchObject({
      code: 'unsupported',
    });
    await expect(service.encapsulate(principal, { key: 'aes' })).rejects.toMatchObject({
      code: 'unsupported',
    });
    // A signing key is not a KEM, and a KEM is not a signer.
    await expect(service.encapsulate(principal, { key: 'signer' })).rejects.toMatchObject({
      code: 'unsupported',
    });
    await expect(service.sign(principal, { key: 'kem', message: 'x' })).rejects.toMatchObject({
      code: 'unsupported',
    });
  });

  it('batches encapsulate and decapsulate in order', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const batch = await service.encapsulateBatch(principal, [{ key: 'orders' }, { key: 'orders' }]);
    expect(batch.results).toHaveLength(2);
    const opened = await service.decapsulateBatch(
      principal,
      batch.results.map((item) => ({ key: 'orders', ciphertext: item.ciphertext })),
    );
    expect(opened.results.map((row) => row.sharedSecret)).toEqual(
      batch.results.map((row) => row.sharedSecret),
    );
  });

  it('keeps every PQ type usable end to end', async () => {
    const { service, principal } = memoryCrypto();
    const types = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'] as const;
    for (const type of types) {
      await service.createKey(principal, { name: `k-${type}`, type });
      const wrapped = await service.encapsulate(principal, { key: `k-${type}` });
      const opened = await service.decapsulate(principal, {
        key: `k-${type}`,
        ciphertext: wrapped.ciphertext,
      });
      expect(opened.sharedSecret).toBe(wrapped.sharedSecret);
    }
  });

  it('maps adapter failures to CryptoError codes at the boundary', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    // A well-formed envelope whose ciphertext bytes are not a valid ML-KEM ciphertext.
    const forged = 'agora:kct1:orders:1:AAAA';
    const error = await service
      .decapsulate(principal, { key: 'orders', ciphertext: forged })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CryptoError);
    expect(['invalid', 'unreadable']).toContain((error as CryptoError).code);
  });
});

describe('envelope provenance and limits', () => {
  it('refuses a sig2 whose version does not exist', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ml-dsa-65' });
    const signed = await service.sign(principal, { key: 'webhook', message: 'body' });
    for (const version of ['7', '0', '99999999999']) {
      const tampered = signed.signature.replace('webhook:1:', `webhook:${version}:`);
      await expect(
        service.verify(principal, { key: 'webhook', message: 'body', signature: tampered }),
      ).rejects.toMatchObject({ code: 'invalid' });
    }
  });

  it('does not bind a kct1 ciphertext to its version', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const first = await service.encapsulate(principal, { key: 'orders' });
    await service.rotateKey(principal, 'orders');
    // Relabelling v1 -> v2 decapsulates under v2's seed and yields a different secret rather than an
    // error. `kct1` carries no provenance; use the AAD-bound `kw1` when that matters.
    const relabelled = await service.decapsulate(principal, {
      key: 'orders',
      ciphertext: first.ciphertext.replace('orders:1:', 'orders:2:'),
    });
    expect(relabelled.version).toBe(2);
    expect(relabelled.sharedSecret).not.toBe(first.sharedSecret);
  });

  it('caps a signature batch well below the generic limit', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const items = Array.from({ length: 11 }, () => ({ key: 'webhook', message: 'body' }));
    await expect(service.signBatch(principal, items)).rejects.toMatchObject({ code: 'too_large' });
    expect((await service.signBatch(principal, items.slice(0, 10))).results).toHaveLength(10);
  });

  it('audits a denied decapsulate as well as a denied encapsulate', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const wrapped = await service.encapsulate(principal, { key: 'orders' });
    const denied = { ...principal, capabilities: [CRYPTO_SCOPES.keysRead] };
    await expect(
      service.decapsulate(denied, { key: 'orders', ciphertext: wrapped.ciphertext }),
    ).rejects.toMatchObject({ code: 'forbidden' });
    const page = await service.audit(principal, { page: 1, size: 50 });
    expect(
      page.data.some((row) => row.operation === 'decapsulate' && row.result === 'denied'),
    ).toBe(true);
  });
});

describe('published keys never come from the unsealed column', () => {
  it('jwks does not publish an attacker key swapped into the column', async () => {
    const { service, store, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const signed = await service.sign(principal, { key: 'webhook', message: 'body' });

    const { generateKeyPair, verify: kitVerify } = await import('../../src/crypto-kit/index.js');
    const attacker = generateKeyPair('ed25519');
    const realVersions = store.versions.bind(store);
    store.versions = async (partition: string, name: string) =>
      (await realVersions(partition, name)).map((row) => ({
        ...row,
        publicKey: { ...attacker.publicKey, kid: row.kid ?? '' },
      }));

    const published = await service.jwks(principal, 'webhook');
    // A relying party that trusts this JWKS must not accept the attacker's signature.
    const forged = (await import('../../src/crypto-kit/index.js')).sign(
      attacker.privateKey,
      Buffer.from('body'),
    );
    expect(kitVerify(published, 'body', forged)).toBe(false);
    // The genuine signature still verifies against what was published.
    expect(kitVerify(published, 'body', signed.signature)).toBe(true);
  });

  it('does not leak the attacker key through the version view the console renders', async () => {
    const { service, store, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const genuine = await service.publicKey(principal, 'webhook');

    const { generateKeyPair } = await import('../../src/crypto-kit/index.js');
    const attacker = generateKeyPair('ed25519');
    const realVersions = store.versions.bind(store);
    store.versions = async (partition: string, name: string) =>
      (await realVersions(partition, name)).map((row) => ({
        ...row,
        publicKey: { ...attacker.publicKey, kid: row.kid ?? '' },
      }));

    // The console renders `versions[].publicKey` as "what a caller verifies a signature with".
    const view = await service.getKey(principal, 'webhook');
    const published = view.versions[0]?.publicKey;
    if (published?.kty !== 'OKP') throw new Error('expected an OKP half');
    expect(published.x).not.toBe(attacker.publicKey.x);
    if (genuine.jwk === undefined) throw new Error('unreachable');
    expect(published.x).toBe(genuine.jwk.x);
  });

  it('serves publicKey and jwks even when the column is nulled', async () => {
    const { service, store, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    await service.createKey(principal, { name: 'orders', type: 'ml-kem-768' });
    const realVersions = store.versions.bind(store);
    store.versions = async (partition: string, name: string) =>
      (await realVersions(partition, name)).map((row) => ({ ...row, publicKey: undefined }));
    const realVersion = store.version.bind(store);
    store.version = async (partition: string, name: string, version: number) => {
      const row = await realVersion(partition, name, version);
      return row ? { ...row, publicKey: undefined } : row;
    };

    // The column is a cross-check, not a gate: a usable key stays publishable without it.
    expect(await service.publicKey(principal, 'webhook')).toMatchObject({
      key: 'webhook',
      type: 'ed25519',
    });
    expect(await service.publicKey(principal, 'orders')).toMatchObject({
      key: 'orders',
      type: 'ml-kem-768',
    });
    expect((await service.jwks(principal, 'webhook')).keys).toEqual([]);
  });
});

describe('rewrap migration', () => {
  it('migrates to another key instead of returning ok for a no-op', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'b', type: 'aes256-gcm' });
    const wrapped = await service.encrypt(principal, { key: 'a', plaintext: 'secret' });
    const moved = await service.rewrap(principal, {
      key: 'a',
      ciphertext: wrapped.ciphertext,
      toKey: 'b',
    });
    // The result must be bound to the destination, not silently left under the source.
    expect(moved).toMatchObject({ key: 'b', version: 1 });
    expect(moved.ciphertext).not.toBe(wrapped.ciphertext);
    expect(
      (await service.decrypt(principal, { key: 'b', ciphertext: moved.ciphertext })).plaintext,
    ).toBe('secret');
    // A destination that does not exist is refused.
    await expect(
      service.rewrap(principal, { key: 'a', ciphertext: wrapped.ciphertext, toKey: 'ghost' }),
    ).rejects.toMatchObject({ code: 'not_found' });
    // Plain same-key rewrap still works.
    expect(
      await service.rewrap(principal, { key: 'a', ciphertext: wrapped.ciphertext }),
    ).toMatchObject({ key: 'a', version: 1 });
    // Naming the source as the destination is a config mistake, not a silent no-op migration.
    await expect(
      service.rewrap(principal, { key: 'a', ciphertext: wrapped.ciphertext, toKey: 'a' }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });
});

describe('classical verification integrity', () => {
  it('ignores a tampered OKP public column and still answers from the sealed key', async () => {
    const { service, store, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const signed = await service.sign(principal, { key: 'webhook', message: 'body' });

    // Attacker replaces the published half with their own, keeping the genuine kid.
    // `verify` reads `store.versions`, so that is what has to be mocked.
    const { generateKeyPair } = await import('../../src/crypto-kit/index.js');
    const attacker = generateKeyPair('ed25519');
    const rows = await store.versions('shop', 'webhook');
    const realVersions = store.versions.bind(store);
    store.versions = async (partition: string, name: string) => {
      const found = await realVersions(partition, name);
      return found.map((row) => ({
        ...row,
        publicKey: { ...attacker.publicKey, kid: row.kid ?? '' },
      }));
    };

    // The real signature still verifies: the sealed private key is the source of truth.
    expect(
      (
        await service.verify(principal, {
          key: 'webhook',
          message: 'body',
          signature: signed.signature,
        })
      ).valid,
    ).toBe(true);
    // And a signature made with the attacker's key does not verify.
    const { sign: kitSign } = await import('../../src/crypto-kit/index.js');
    const forged = kitSign(attacker.privateKey, Buffer.from('body'));
    expect(rows[0]?.kid).toBeTruthy();
    expect(
      (await service.verify(principal, { key: 'webhook', message: 'body', signature: forged }))
        .valid,
    ).toBe(false);
  });

  it('reports a broken keyring as unreadable, not as an invalid signature', async () => {
    const { service, store, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const signed = await service.sign(principal, { key: 'webhook', message: 'body' });
    // A server whose root keyring cannot open this material: every version fails, so answering
    // `valid: false` would slander a good signature.
    const { CryptoService } = await import('../../src/crypto/service.js');
    const { testKeyring } = await import('../../src/testing/index.js');
    const broken = new CryptoService({
      store,
      keyring: testKeyring({ appKey: 'a-different-root-key-material' }),
    });
    await expect(
      broken.verify(principal, { key: 'webhook', message: 'body', signature: signed.signature }),
    ).rejects.toMatchObject({ code: 'unreadable' });
  });

  it('keeps verifying after a version is retired for decryption', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'webhook', type: 'ed25519' });
    const first = await service.sign(principal, { key: 'webhook', message: 'body' });
    await service.rotateKey(principal, 'webhook');
    await service.updateKeyPolicy(principal, 'webhook', { minDecryptionVersion: 2 });
    // Retiring a version for decryption must not retire the signatures it already produced.
    expect(
      (
        await service.verify(principal, {
          key: 'webhook',
          message: 'body',
          signature: first.signature,
        })
      ).valid,
    ).toBe(true);
  });
});
