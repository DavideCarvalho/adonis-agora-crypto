import { describe, expect, it } from 'vitest';
import { memoryCrypto } from '../../src/testing/index.js';

describe('rewrap across keys and algorithms', () => {
  it('keeps same-key rewrap compatible with today', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const old = await service.encrypt(principal, { key: 'orders', plaintext: 'card 4242' });
    await service.rotateKey(principal, 'orders');
    const rewrapped = await service.rewrap(principal, {
      key: 'orders',
      ciphertext: old.ciphertext,
    });
    expect(rewrapped).toMatchObject({ key: 'orders', version: 2 });
    expect(rewrapped.ciphertext.startsWith('agora:ct1:orders:2:')).toBe(true);
    expect(
      (await service.decrypt(principal, { key: 'orders', ciphertext: rewrapped.ciphertext }))
        .plaintext,
    ).toBe('card 4242');
  });

  it('moves a classical ciphertext to an ML-KEM key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'orders-pq', type: 'ml-kem-768' });
    const old = await service.encrypt(principal, {
      key: 'legacy',
      plaintext: 'card 4242',
      aad: 'row-1',
    });
    const moved = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'orders-pq',
      ciphertext: old.ciphertext,
      aad: 'row-1',
    });
    expect(moved.ciphertext.startsWith('agora:kw1:orders-pq:1:')).toBe(true);
    // The plaintext is never in the envelope.
    expect(moved.ciphertext).not.toContain('card 4242');
    expect(
      (
        await service.decrypt(principal, {
          key: 'orders-pq',
          ciphertext: moved.ciphertext,
          aad: 'row-1',
        })
      ).plaintext,
    ).toBe('card 4242');
  });

  it('binds a migrated payload to its aad', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'pq', type: 'ml-kem-768' });
    const old = await service.encrypt(principal, {
      key: 'legacy',
      plaintext: 'card 4242',
      aad: 'row-1',
    });
    const moved = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'pq',
      ciphertext: old.ciphertext,
      aad: 'row-1',
    });
    // The positive case first: the value the caller supplied is the one that opens.
    expect(
      (await service.decrypt(principal, { key: 'pq', ciphertext: moved.ciphertext, aad: 'row-1' }))
        .plaintext,
    ).toBe('card 4242');
    await expect(
      service.decrypt(principal, { key: 'pq', ciphertext: moved.ciphertext, aad: 'row-2' }),
    ).rejects.toMatchObject({ code: 'invalid' });
    // The source aad is required: migrating an aad-bound payload without naming it fails.
    await expect(
      service.rewrap(principal, { key: 'legacy', toKey: 'pq', ciphertext: old.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('rebinds the destination aad, including dropping and adding the binding', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'pq', type: 'ml-kem-768' });
    const bound = await service.encrypt(principal, {
      key: 'legacy',
      plaintext: 'card 4242',
      aad: 'row-1',
    });
    // Rebind row-1 -> row-2: only the new value opens.
    const rebound = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'pq',
      ciphertext: bound.ciphertext,
      aad: 'row-1',
      toAad: 'row-2',
    });
    expect(
      (
        await service.decrypt(principal, {
          key: 'pq',
          ciphertext: rebound.ciphertext,
          aad: 'row-2',
        })
      ).plaintext,
    ).toBe('card 4242');
    await expect(
      service.decrypt(principal, { key: 'pq', ciphertext: rebound.ciphertext, aad: 'row-1' }),
    ).rejects.toMatchObject({ code: 'invalid' });

    // Drop the binding entirely with null: opens with no aad, refuses any aad.
    const unbound = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'pq',
      ciphertext: bound.ciphertext,
      aad: 'row-1',
      toAad: null,
    });
    expect(
      (await service.decrypt(principal, { key: 'pq', ciphertext: unbound.ciphertext })).plaintext,
    ).toBe('card 4242');
    await expect(
      service.decrypt(principal, { key: 'pq', ciphertext: unbound.ciphertext, aad: 'row-1' }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('treats an empty-string aad as a real binding, not as "no aad"', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    // '' is a legitimate aad value and must stay distinguishable from an absent one.
    const sealed = await service.encrypt(principal, { key: 'orders', plaintext: 'x', aad: '' });
    await service.rotateKey(principal, 'orders');
    const rewrapped = await service.rewrap(principal, {
      key: 'orders',
      ciphertext: sealed.ciphertext,
      aad: '',
    });
    expect(
      (
        await service.decrypt(principal, {
          key: 'orders',
          ciphertext: rewrapped.ciphertext,
          aad: '',
        })
      ).plaintext,
    ).toBe('x');
    // The binding was preserved, so opening with no aad must fail.
    await expect(
      service.decrypt(principal, { key: 'orders', ciphertext: rewrapped.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('binds the result to the destination, not the source', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'b', type: 'aes256-gcm' });
    const old = await service.encrypt(principal, { key: 'a', plaintext: 'card 4242' });
    const moved = await service.rewrap(principal, {
      key: 'a',
      toKey: 'b',
      ciphertext: old.ciphertext,
    });
    const { readCiphertext } = await import('../../src/crypto/ciphertext.js');
    // The envelope names the destination key and version, not the source.
    expect(readCiphertext(moved.ciphertext)).toMatchObject({ key: 'b', version: 1 });
    // And it is not readable under the source.
    await expect(
      service.decrypt(principal, { key: 'a', ciphertext: moved.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('moves a KEM-wrapped payload between PQ keys', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'legacy', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'a', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'b', type: 'ml-kem-1024' });
    const seed = await service.encrypt(principal, { key: 'legacy', plaintext: 'card 4242' });
    // First migration produces an agora:kw1 payload under 'a'; the second moves it to 'b'.
    const underA = await service.rewrap(principal, {
      key: 'legacy',
      toKey: 'a',
      ciphertext: seed.ciphertext,
    });
    expect(underA.ciphertext.startsWith('agora:kw1:a:1:')).toBe(true);
    const underB = await service.rewrap(principal, {
      key: 'a',
      toKey: 'b',
      ciphertext: underA.ciphertext,
    });
    expect(underB.ciphertext.startsWith('agora:kw1:b:1:')).toBe(true);
    expect(
      (await service.decrypt(principal, { key: 'b', ciphertext: underB.ciphertext })).plaintext,
    ).toBe('card 4242');
  });

  it('requires capabilities on both keys and records the destination in the audit trail', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'b', type: 'aes256-gcm' });
    const old = await service.encrypt(principal, { key: 'a', plaintext: 'x' });
    const lackingB = {
      ...principal,
      capabilities: ['crypto:rewrap:a', 'crypto:encrypt:a', 'crypto:decrypt:a'],
    };
    await expect(
      service.rewrap(lackingB, { key: 'a', toKey: 'b', ciphertext: old.ciphertext }),
    ).rejects.toMatchObject({ code: 'forbidden' });

    const both = {
      ...principal,
      capabilities: [
        'crypto:rewrap:a',
        'crypto:encrypt:a',
        'crypto:decrypt:a',
        'crypto:rewrap:b',
        'crypto:encrypt:b',
      ],
    };
    const moved = await service.rewrap(both, { key: 'a', toKey: 'b', ciphertext: old.ciphertext });
    expect(moved.key).toBe('b');
    const page = await service.audit(principal, { page: 1, size: 50 });
    const okRow = page.data.find(
      (row) => row.operation === 'rewrap' && row.metadata?.toKey === 'b' && row.result === 'ok',
    );
    expect(okRow).toBeDefined();
    // The row's `key` is the source, so it must not claim the destination's version as its own.
    expect(okRow?.version).toBeUndefined();
    expect(okRow?.metadata).toMatchObject({ toKey: 'b', toVersion: 1 });
    // A denied call is audited too, with the destination, so a blocked migration leaves a trace.
    expect(
      page.data.some(
        (row) =>
          row.operation === 'rewrap' && row.result === 'denied' && row.metadata?.toKey === 'b',
      ),
    ).toBe(true);
  });

  it('migrates to the destination latest version when it has several', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'src', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'dst', type: 'aes256-gcm' });
    await service.rotateKey(principal, 'dst');
    await service.rotateKey(principal, 'dst');
    const old = await service.encrypt(principal, { key: 'src', plaintext: 'card 4242' });
    const moved = await service.rewrap(principal, {
      key: 'src',
      toKey: 'dst',
      ciphertext: old.ciphertext,
    });
    expect(moved.version).toBe(3);
    const { readCiphertext } = await import('../../src/crypto/ciphertext.js');
    expect(readCiphertext(moved.ciphertext)).toMatchObject({ key: 'dst', version: 3 });
  });

  it('migrates a kw1 payload back to a classical key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'pq', type: 'ml-kem-768' });
    await service.createKey(principal, { name: 'plain', type: 'aes256-gcm' });
    const seed = await service.encrypt(principal, { key: 'plain', plaintext: 'card 4242' });
    const underPq = await service.rewrap(principal, {
      key: 'plain',
      toKey: 'pq',
      ciphertext: seed.ciphertext,
    });
    const back = await service.rewrap(principal, {
      key: 'pq',
      toKey: 'plain',
      ciphertext: underPq.ciphertext,
    });
    expect(back.ciphertext.startsWith('agora:ct1:plain:1:')).toBe(true);
    expect(
      (await service.decrypt(principal, { key: 'plain', ciphertext: back.ciphertext })).plaintext,
    ).toBe('card 4242');
  });

  it('refuses a signing key as destination', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'a', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'sig', type: 'ml-dsa-65' });
    const old = await service.encrypt(principal, { key: 'a', plaintext: 'x' });
    await expect(
      service.rewrap(principal, { key: 'a', toKey: 'sig', ciphertext: old.ciphertext }),
    ).rejects.toMatchObject({ code: 'unsupported' });
  });

  it('migrates into a KEM key and opens the kw1 envelope with that same key', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'src', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'kem', type: 'ml-kem-512' });
    const old = await service.encrypt(principal, { key: 'src', plaintext: 'x' });
    const moved = await service.rewrap(principal, {
      key: 'src',
      toKey: 'kem',
      ciphertext: old.ciphertext,
    });
    expect(moved.ciphertext.startsWith('agora:kw1:kem:1:')).toBe(true);
    expect(
      (await service.decrypt(principal, { key: 'kem', ciphertext: moved.ciphertext })).plaintext,
    ).toBe('x');
  });
});
