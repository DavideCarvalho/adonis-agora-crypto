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
      if (property === 'keyWithVersion' && typeof target.keyWithVersion !== 'function') {
        return undefined;
      }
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

/** A store with no combined read, exercising the service's 1.x fallback path. */
function withoutCombined(store: CryptoStore): CryptoStore {
  return new Proxy(store, {
    get(target, property) {
      if (property === 'keyWithVersion') return undefined;
      const value = Reflect.get(target, property, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  }) as CryptoStore;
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

  it('keeps the old getKey + version calls for a custom store without keyWithVersion', async () => {
    const inner = new MemoryStore();
    const counted = counting(withoutCombined(inner));
    const { service, cipher, box } = await seeded(counted.store);

    counted.calls.getKey = 0;
    counted.calls.version = 0;
    counted.calls.versions = 0;
    counted.calls.keyWithVersion = 0;

    await service.encrypt(principal, { key: 'orders', plaintext: 'x' });
    expect(counted.calls).toMatchObject({ getKey: 1, version: 1, keyWithVersion: 0 });

    counted.calls.getKey = 0;
    counted.calls.version = 0;
    await service.decrypt(principal, { key: 'orders', ciphertext: cipher });
    expect(counted.calls).toMatchObject({ getKey: 1, version: 1, keyWithVersion: 0 });

    counted.calls.getKey = 0;
    counted.calls.versions = 0;
    counted.calls.version = 0;
    await service.decrypt(principal, { key: 'inbox', ciphertext: box });
    expect(counted.calls).toMatchObject({ getKey: 1, versions: 1, version: 1, keyWithVersion: 0 });
  });

  it('keeps the same error code and message for every failure on both paths', async () => {
    const combinedStore = new MemoryStore();
    const fallbackStore = new MemoryStore();
    const combined = await seeded(combinedStore);
    await seeded(fallbackStore);
    const fallbackService = new CryptoService({
      store: withoutCombined(fallbackStore),
      keyring: testKeyring(),
    });

    // Retire v1 on a rotated key for both services, and a deleted key.
    for (const service of [combined.service, fallbackService]) {
      await service.rotateKey(principal, 'orders');
      await service.updateKeyPolicy(principal, 'orders', { minDecryptionVersion: 2 });
      await service.updateKeyPolicy(principal, 'orders', { exportable: false });
    }

    const otherCipher = (
      await combined.service.encrypt(principal, { key: 'secret', plaintext: 'other' })
    ).ciphertext;
    const calls: Array<[string, (service: CryptoService) => Promise<unknown>]> = [
      [
        'missing key with bad version',
        (s) => s.encrypt(principal, { key: 'nope', plaintext: 'x', version: 0 } as never),
      ],
      [
        'wrong type with bad version',
        (s) => s.encrypt(principal, { key: 'digest', plaintext: 'x', version: 0 } as never),
      ],
      [
        'invalid version zero',
        (s) => s.encrypt(principal, { key: 'orders', plaintext: 'x', version: 0 } as never),
      ],
      [
        'invalid version float',
        (s) => s.encrypt(principal, { key: 'orders', plaintext: 'x', version: 1.5 } as never),
      ],
      [
        'version beyond latest',
        (s) => s.encrypt(principal, { key: 'orders', plaintext: 'x', version: 99 } as never),
      ],
      [
        'retired version',
        (s) => s.encrypt(principal, { key: 'orders', plaintext: 'x', version: 1 } as never),
      ],
      [
        'bad plaintext before version',
        (s) => s.encrypt(principal, { key: 'orders', plaintext: 7, version: 99 } as never),
      ],
      [
        'bad aad before version',
        (s) =>
          s.encrypt(principal, { key: 'orders', plaintext: 'x', aad: 7, version: 99 } as never),
      ],
      ['not exportable before version', (s) => s.exportKey(principal, 'orders', 0)],
      [
        'decrypt wrong prefix',
        (s) => s.decrypt(principal, { key: 'orders', ciphertext: 'not-a-ciphertext' }),
      ],
      [
        'decrypt belongs to another key',
        (s) => s.decrypt(principal, { key: 'orders', ciphertext: otherCipher }),
      ],
      [
        'decrypt retired version',
        (s) => s.decrypt(principal, { key: 'orders', ciphertext: combined.cipher }),
      ],
      [
        'decrypt x25519 wrong prefix',
        (s) => s.decrypt(principal, { key: 'inbox', ciphertext: combined.cipher }),
      ],
      [
        'decrypt x25519 unknown kid',
        (s) =>
          s.decrypt(principal, {
            key: 'inbox',
            ciphertext: 'agora:pk1:unknown-kid:AAAA:AAAA:AAAA',
          }),
      ],
      ['publicKey on symmetric key', (s) => s.publicKey(principal, 'orders')],
      ['hmac wrong key type', (s) => s.hmac(principal, { key: 'orders', message: 'm' })],
      ['sign wrong key type', (s) => s.sign(principal, { key: 'orders', message: 'm' })],
      ['datakey wrong key type', (s) => s.generateDataKey(principal, { key: 'inbox' })],
    ];

    for (const [label, run] of calls) {
      const capture = async (service: CryptoService) => {
        try {
          await run(service);
          return 'ok';
        } catch (error) {
          const failure = error as { code?: string; message?: string };
          return `${failure.code}:${failure.message}`;
        }
      };
      const combinedResult = await capture(combined.service);
      const fallbackResult = await capture(fallbackService);
      expect(combinedResult, label).toBe(fallbackResult);
    }
  });
});
