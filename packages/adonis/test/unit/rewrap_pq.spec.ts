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
    // A different or missing aad must not open, exactly like the source envelope.
    await expect(
      service.decrypt(principal, { key: 'pq', ciphertext: moved.ciphertext, aad: 'row-2' }),
    ).rejects.toMatchObject({ code: 'invalid' });
    await expect(
      service.decrypt(principal, { key: 'pq', ciphertext: moved.ciphertext }),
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
    expect(page.data.some((row) => row.operation === 'rewrap' && row.metadata?.toKey === 'b')).toBe(
      true,
    );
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
