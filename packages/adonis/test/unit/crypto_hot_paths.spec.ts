import { describe, expect, it } from 'vitest';
import { CryptoService } from '../../src/crypto/service.js';
import { MemoryStore } from '../../src/store/memory_store.js';
import { type CryptoStore } from '../../src/store/store.js';
import { testKeyring } from '../../src/testing/index.js';

const principal = { partition: 'shop', capabilities: ['crypto:*'], actor: 'test' };

/** Counts the store calls a service operation makes. */
function counting(store: CryptoStore) {
  const calls = {
    getKey: 0,
    version: 0,
    versions: 0,
    keyWithVersion: 0,
  };
  const proxy = new Proxy(store, {
    get(target, property) {
      const value = Reflect.get(target, property, target);
      if (typeof value !== 'function') return value;
      const method = property as string;
      return (...args: unknown[]) => {
        if (method in calls) calls[method as keyof typeof calls] += 1;
        return value.apply(target, args);
      };
    },
  }) as CryptoStore;
  return { store: proxy, calls };
}

async function seeded(store: CryptoStore) {
  const service = new CryptoService({ store, keyring: testKeyring() });
  await store.setup?.();
  await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
  await service.createKey(principal, { name: 'inbox', type: 'x25519' });
  await service.createKey(principal, { name: 'digest', type: 'hmac-sha256' });
  await service.createKey(principal, { name: 'secret', type: 'aes256-gcm', exportable: true });
  const cipher = await service.encrypt(principal, { key: 'orders', plaintext: 'hello' });
  const box = await service.encrypt(principal, { key: 'inbox', plaintext: 'hello' });
  return { service, cipher: cipher.ciphertext, box: box.ciphertext };
}

describe('service key + version hot path', () => {
  it('reads key and version in one call and skips version/versions', async () => {
    const inner = new MemoryStore();
    const counted = counting(inner);
    const { service, cipher, box } = await seeded(counted.store);

    counted.calls.getKey = 0;
    counted.calls.version = 0;
    counted.calls.versions = 0;
    counted.calls.keyWithVersion = 0;

    await service.encrypt(principal, { key: 'orders', plaintext: 'x' });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });

    counted.calls.keyWithVersion = 0;
    await service.decrypt(principal, { key: 'orders', ciphertext: cipher });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });

    counted.calls.keyWithVersion = 0;
    await service.generateDataKey(principal, { key: 'orders' });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });

    counted.calls.keyWithVersion = 0;
    await service.decrypt(principal, { key: 'inbox', ciphertext: box });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });

    counted.calls.keyWithVersion = 0;
    await expect(service.sign(principal, { key: 'digest', message: 'm' })).rejects.toMatchObject({
      code: 'unsupported',
    });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });

    counted.calls.keyWithVersion = 0;
    await service.hmac(principal, { key: 'digest', message: 'm' });
    expect(counted.calls).toMatchObject({ keyWithVersion: 1, getKey: 0, version: 0, versions: 0 });
  });

  it('builds the createKey view from the version it just wrote without reading it back', async () => {
    const counted = counting(new MemoryStore());
    const service = new CryptoService({ store: counted.store, keyring: testKeyring() });
    const created = await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    expect(counted.calls.versions).toBe(0);
    expect(created).toMatchObject({ name: 'orders', latestVersion: 1 });
    expect(created.versions).toEqual([expect.objectContaining({ version: 1, status: 'latest' })]);
  });

  it('keeps key and version error ordering and messages', async () => {
    const { service, cipher } = await seeded(new MemoryStore());
    const capture = async (run: () => Promise<unknown>) => {
      try {
        await run();
        return 'ok';
      } catch (error) {
        const failure = error as { code?: string; message?: string };
        return `${failure.code}:${failure.message}`;
      }
    };

    await service.rotateKey(principal, 'orders');
    await service.updateKeyPolicy(principal, 'orders', { minDecryptionVersion: 2 });
    await service.updateKeyPolicy(principal, 'orders', { deletionAllowed: true });
    await service.createKey(principal, { name: 'gone', type: 'aes256-gcm', deletionAllowed: true });
    await service.deleteKey(principal, 'gone');

    expect(await capture(() => service.encrypt(principal, { key: 'nope', plaintext: 'x' }))).toBe(
      'not_found:crypto: no key named "nope"',
    );
    expect(await capture(() => service.encrypt(principal, { key: 'gone', plaintext: 'x' }))).toBe(
      'deleted:crypto: key "gone" was deleted',
    );
    expect(
      await capture(() => service.encrypt(principal, { key: 'orders', plaintext: 7, version: 99 })),
    ).toBe('invalid:crypto: plaintext must be a string');
    expect(
      await capture(() =>
        service.encrypt(principal, { key: 'orders', plaintext: 'x', version: 99 }),
      ),
    ).toBe('invalid:crypto: "orders" has no version 99');
    expect(
      await capture(() =>
        service.encrypt(principal, { key: 'orders', plaintext: 'x', version: 1 }),
      ),
    ).toBe('invalid:crypto: version 1 of "orders" is retired (minDecryptionVersion is 2)');
    expect(
      await capture(() => service.decrypt(principal, { key: 'orders', ciphertext: cipher })),
    ).toBe('invalid:crypto: version 1 of "orders" is retired (minDecryptionVersion is 2)');
  });

  it('reports a missing version row from a store that answers key + null version', async () => {
    const store = new MemoryStore();
    const service = new CryptoService({ store, keyring: testKeyring() });
    await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const found = await store.keyWithVersion('shop', 'orders');
    const broken: CryptoStore = {
      ...store,
      getKey: (partition, name) => store.getKey(partition, name),
      listKeys: (partition) => store.listKeys(partition),
      partitions: () => store.partitions(),
      version: (partition, name, version) => store.version(partition, name, version),
      keyWithVersion: async () => (found ? { key: found.key, version: null } : null),
      versions: (partition, name) => store.versions(partition, name),
      createKey: (key, version) => store.createKey(key, version),
      addVersion: (version, next) => store.addVersion(version, next),
      updateKey: (partition, name, patch) => store.updateKey(partition, name, patch),
      replaceMaterial: (partition, name, version, sealed, kid) =>
        store.replaceMaterial(partition, name, version, sealed, kid),
      deleteKey: (partition, name, at, by) => store.deleteKey(partition, name, at, by),
      appendAudit: (record) => store.appendAudit(record),
      listAudit: (partition, query) => store.listAudit(partition, query),
      auditCounts: (partition, since) => store.auditCounts(partition, since),
    };
    const brokenService = new CryptoService({ store: broken, keyring: testKeyring() });
    await expect(
      brokenService.encrypt(principal, { key: 'orders', plaintext: 'x' }),
    ).rejects.toMatchObject({
      code: 'not_found',
      message: 'crypto: "orders" has no version 1',
    });
  });
});
