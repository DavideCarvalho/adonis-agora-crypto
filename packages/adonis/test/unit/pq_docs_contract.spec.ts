import { describe, expect, it } from 'vitest';
import { memoryCrypto } from '../../src/testing/index.js';

/**
 * The claims `docs/post-quantum.mdx` and `docs/operations.mdx` make about behaviour that is easy to
 * get wrong. Each test names the sentence it defends, so a doc edit that stops being true fails here.
 *
 * These are not a re-test of the feature (that is `pq_operations.spec.ts`); they exist because two
 * documentation reviews found statements that were confidently wrong: an interop claim across
 * envelopes that share no reader, and a migration runbook whose final step left no key that could
 * accept a write. Both are now asserted against the code.
 */
describe('documented post-quantum contracts', () => {
  it('a KEM key cannot take a plaintext: encrypt and generateDataKey are unsupported', async () => {
    // docs/post-quantum.mdx: "You cannot encrypt payloads under a KEM key"
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'k', type: 'ml-kem-768' });

    const codeOf = async (run: () => Promise<unknown>) => {
      try {
        await run();
        return 'no-throw';
      } catch (error) {
        return (error as { code?: string }).code;
      }
    };
    expect(await codeOf(() => service.encrypt(principal, { key: 'k', plaintext: 'x' }))).toBe(
      'unsupported',
    );
    expect(await codeOf(() => service.generateDataKey(principal, { key: 'k' }))).toBe(
      'unsupported',
    );
  });

  it('a KEM key does take a rewrapped value, and decrypt opens it', async () => {
    // docs/post-quantum.mdx: "It is encrypt that a KEM key refuses, not decrypt."
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 's', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'd', type: 'ml-kem-768' });
    const sealed = await service.encrypt(principal, { key: 's', plaintext: 'payload' });
    const moved = await service.rewrap(principal, {
      key: 's',
      toKey: 'd',
      ciphertext: sealed.ciphertext,
    });
    expect(moved.ciphertext.startsWith('agora:kw1:d:')).toBe(true);
    expect(
      (await service.decrypt(principal, { key: 'd', ciphertext: moved.ciphertext })).plaintext,
    ).toBe('payload');
  });

  it('the envelope-encryption runbook works: migrate the wrapped data key, not the payload', async () => {
    // docs/post-quantum.mdx "Migrating envelope-encrypted payloads"
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'orders-pk', type: 'ml-kem-768' });

    const dataKey = await service.generateDataKey(principal, { key: 'orders' });
    const moved = await service.rewrap(principal, {
      key: 'orders',
      toKey: 'orders-pk',
      ciphertext: dataKey.wrapped,
    });
    const recovered = await service.decrypt(principal, {
      key: 'orders-pk',
      ciphertext: moved.ciphertext,
    });
    // The payload's data key survives the algorithm change, so the payload itself never moves.
    expect(recovered.plaintext).toBe(dataKey.plaintext);
  });

  it('the browser envelope and the server envelope are not interchangeable', async () => {
    // docs/post-quantum.mdx: primitives match, envelopes do not. The server has no pk2 reader.
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'd', type: 'ml-kem-768' });
    const foreign =
      'agora:pk2:abc:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAA';
    await expect(
      service.decrypt(principal, { key: 'd', ciphertext: foreign }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('ed25519 answers { valid: false } for a malformed envelope; a PQ key throws', async () => {
    // docs/operations.mdx: the two families answer malformed input differently.
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'ed', type: 'ed25519' });
    await service.createKey(principal, { name: 'pq', type: 'ml-dsa-44' });

    for (const signature of ['garbage', 'agora:sig1:k:!!!', '', 'agora:sig2:pq:1:AAAA']) {
      expect(await service.verify(principal, { key: 'ed', message: 'm', signature })).toMatchObject(
        { valid: false },
      );
    }

    for (const signature of ['garbage', '', 'agora:sig1:x:AAAA']) {
      await expect(
        service.verify(principal, { key: 'pq', message: 'm', signature }),
      ).rejects.toMatchObject({ code: 'invalid' });
    }

    // A well-formed sig2 envelope that names another key is a rejected signature, not an error.
    expect(
      await service.verify(principal, {
        key: 'pq',
        message: 'm',
        signature: 'agora:sig2:someone-else:1:AAAA',
      }),
    ).toMatchObject({ valid: false });
  });

  it('encapsulate ignores any version: it always uses the latest', async () => {
    // docs/post-quantum.mdx: "encapsulate has no version input."
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'k', type: 'ml-kem-768' });
    await service.rotateKey(principal, 'k');
    const result = await service.encapsulate(principal, { key: 'k' });
    expect(result.version).toBe(2);
  });

  it('the migration runbook works: a mixed table reads per row, not per key name', async () => {
    // docs/post-quantum.mdx step 4: "Reads switch per row, not per table." A decrypt names one key
    // and has no fallback, so pointing the whole read path at the destination breaks the rows that
    // were written after the cutover. This pins the rule the page teaches instead.
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    await service.createKey(principal, { name: 'orders-pk', type: 'ml-kem-768' });

    const before = await service.encrypt(principal, { key: 'orders', plaintext: 'before' });
    const moved = await service.rewrap(principal, {
      key: 'orders',
      toKey: 'orders-pk',
      ciphertext: before.ciphertext,
    });
    const after = await service.encrypt(principal, { key: 'orders', plaintext: 'after' });

    // The naive reading of step 4 loses the fresh rows; assert that, so the doc cannot drift back.
    await expect(
      service.decrypt(principal, { key: 'orders-pk', ciphertext: after.ciphertext }),
    ).rejects.toMatchObject({ code: 'invalid' });

    const read = async (ciphertext: string) => {
      const target = ciphertext.startsWith('agora:kw1:') ? 'orders-pk' : 'orders';
      return (await service.decrypt(principal, { key: target, ciphertext })).plaintext;
    };
    expect(await read(before.ciphertext)).toBe('before');
    expect(await read(moved.ciphertext)).toBe('before');
    expect(await read(after.ciphertext)).toBe('after');
  });

  it('minDecryptionVersion cannot retire the only version, which the runbook says', async () => {
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'single', type: 'aes256-gcm' });
    await expect(
      service.updateKeyPolicy(principal, 'single', { minDecryptionVersion: 2 }),
    ).rejects.toMatchObject({ code: 'invalid' });
  });

  it('nothing enforces the runbook: a live write key can be deleted, and then rows fail', async () => {
    // docs/post-quantum.mdx: "Nothing in the library enforces this - deleteKey will delete that key
    // if you allow it, and every row still written under it then fails with `deleted`."
    const { service, principal } = memoryCrypto();
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const row = await service.encrypt(principal, { key: 'orders', plaintext: 'x' });
    await service.updateKeyPolicy(principal, 'orders', { deletionAllowed: true });
    expect((await service.deleteKey(principal, 'orders')).deleted).toBe(true);
    await expect(
      service.decrypt(principal, { key: 'orders', ciphertext: row.ciphertext }),
    ).rejects.toMatchObject({ code: 'deleted' });
  });
});
