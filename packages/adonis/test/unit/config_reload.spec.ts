import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { CryptoTransport } from '@adonis-agora/crypto-core';
import { configProvider } from '@adonisjs/core';
import { IgnitorFactory } from '@adonisjs/core/factories';
import type { ApplicationService } from '@adonisjs/core/types';
import { afterEach, describe, expect, it } from 'vitest';
import mainCrypto from '../../services/main.js';
import { createCryptoKeyring } from '../../src/crypto/keyring.js';
import { openMaterial } from '../../src/crypto/material.js';
import { defineConfig, stores } from '../../src/define_config.js';
import type { CryptoRuntime } from '../../src/runtime.js';
import { MemoryStore } from '../../src/store/memory_store.js';
import type { BrokerDriver } from '../../src/transports/broker.js';

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function boot(rawConfig: unknown) {
  const root = await mkdtemp(join(tmpdir(), 'crypto-config-reload-'));
  const ignitor = new IgnitorFactory()
    .withCoreProviders()
    .withCoreConfig()
    .merge({
      config: { crypto: rawConfig },
      rcFileContents: { providers: [() => import('../../providers/crypto_provider.js')] },
    })
    .create(pathToFileURL(`${root}/`));
  const app = ignitor.createApp('console') as ApplicationService;
  await app.init();
  await app.boot();
  cleanups.push(async () => {
    await app.terminate().catch(() => {});
    await rm(root, { recursive: true, force: true });
  });
  const runtime = (await app.container.make('agora.crypto')) as CryptoRuntime;
  return { app, runtime };
}

const principal = { partition: 'shop', capabilities: ['crypto:*'], actor: 'test' };
const rootA = 'root-a-key-0123456789-abcdefghijkl';
const rootB = 'root-b-key-0123456789-abcdefghijkl';

describe('live config reload', () => {
  it('boots with a configProvider and reload re-resolves it, keeping the store and rotating the root', async () => {
    let resolverCalls = 0;
    const roots = { active: rootA, previous: undefined as string | undefined };
    let nextStore: MemoryStore | undefined;
    const provider = configProvider.create(async () => {
      resolverCalls += 1;
      return defineConfig({
        topology: 'standalone',
        app: 'shop',
        // Recreated on every resolution: the reload must reuse the existing store when the
        // descriptor did not change instead of losing the in-memory keys.
        store: nextStore ? () => nextStore! : stores.memory(),
        console: false,
        crypto: {
          keys: [
            { id: 'active', secret: roots.active },
            ...(roots.previous ? [{ id: 'previous', secret: roots.previous }] : []),
          ],
          active: 'active',
        },
      });
    });
    const { app, runtime } = await boot(provider);
    expect(resolverCalls).toBe(1);

    await runtime.service!.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const { ciphertext } = await mainCrypto.encrypt({ key: 'orders', plaintext: 'before reload' });
    const serviceBefore = runtime.service;
    const storeBefore = runtime.store;

    roots.previous = rootA;
    roots.active = rootB;
    const reloaded = await mainCrypto.reload();
    expect(resolverCalls).toBe(2);
    expect(reloaded.topology).toBe('standalone');
    // Same singleton runtime/service accessor objects, new config-dependent service, reused store.
    expect(await app.container.make('agora.crypto')).toBe(runtime);
    expect(mainCrypto.ready).toBe(true);
    expect(runtime.service).not.toBe(serviceBefore);
    expect(runtime.store).toBe(storeBefore);
    expect((await mainCrypto.decrypt({ key: 'orders', ciphertext })).plaintext).toBe(
      'before reload',
    );

    // New key material is sealed under the new active root, while the old root still opens it.
    await runtime.service!.createKey(principal, { name: 'rotated', type: 'aes256-gcm' });
    const version = await runtime.store!.version('shop', 'rotated', 1);
    expect(version).not.toBeNull();
    await expect(
      openMaterial(
        createCryptoKeyring({ keys: [rootA] }),
        'shop',
        'rotated',
        1,
        'aes256-gcm',
        version!.sealed,
      ),
    ).rejects.toMatchObject({ code: 'unreadable' });
    expect(
      await openMaterial(
        createCryptoKeyring({ keys: [rootB] }),
        'shop',
        'rotated',
        1,
        'aes256-gcm',
        version!.sealed,
      ),
    ).toMatchObject({ kind: 'aes256-gcm' });

    // Passing a changed store factory swaps it; the runtime and accessor stay the same object.
    const replacement = new MemoryStore();
    nextStore = replacement;
    await runtime.reload();
    expect(runtime.store).toBe(replacement);
    expect(await app.container.make('agora.crypto')).toBe(runtime);
  });

  it('throws on an invalid next config and keeps the previous service, store and keys working', async () => {
    let invalid = false;
    const provider = configProvider.create(async () =>
      defineConfig({
        topology: 'standalone',
        app: 'shop',
        store: stores.memory(),
        console: false,
        crypto: invalid
          ? { keys: [{ id: 'active', secret: rootB }], active: 'missing' }
          : { keys: [{ id: 'active', secret: rootA }], active: 'active' },
      }),
    );
    const { runtime } = await boot(provider);
    await runtime.service!.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const { ciphertext } = await mainCrypto.encrypt({ key: 'orders', plaintext: 'still here' });
    const serviceBefore = runtime.service;
    const storeBefore = runtime.store;

    invalid = true;
    await expect(mainCrypto.reload()).rejects.toThrow(/active key "missing" is not in crypto.keys/);
    expect(runtime.service).toBe(serviceBefore);
    expect(runtime.store).toBe(storeBefore);
    expect((await mainCrypto.decrypt({ key: 'orders', ciphertext })).plaintext).toBe('still here');

    // defineConfig validation failures happen before anything is touched too.
    await expect(
      runtime.reload({
        topology: 'tenant',
        tenant: { url: 'not-a-url', partition: 'shop', token: 'secret' },
      }),
    ).rejects.toThrow(/absolute http\(s\) URL/);
    expect(runtime.service).toBe(serviceBefore);
    expect(runtime.store).toBe(storeBefore);
    expect((await mainCrypto.decrypt({ key: 'orders', ciphertext })).plaintext).toBe('still here');
  });

  it('rejects changes to boot-wired console and envelope config, preserving the old runtime', async () => {
    let changeConsole = false;
    const provider = configProvider.create(async () =>
      defineConfig({
        topology: 'standalone',
        app: 'shop',
        store: stores.memory(),
        crypto: { keys: [rootA] },
        console: changeConsole ? { path: '/other', authorize: () => true } : false,
      }),
    );
    const { runtime } = await boot(provider);
    const serviceBefore = runtime.service;
    changeConsole = true;
    await expect(runtime.reload()).rejects.toThrow(
      /changing `console` on reload requires a restart/,
    );
    expect(runtime.service).toBe(serviceBefore);
  });

  it('re-resolves a tenant configProvider and swaps the control-plane client and transport', async () => {
    const calls: Array<{ token: string; operation: string }> = [];
    const transport = (name: string, partition: string): CryptoTransport => ({
      name,
      async call<T>(call: { token: string; operation: string }): Promise<T> {
        calls.push({ token: call.token, operation: call.operation });
        if (call.operation === 'whoami') {
          return { partition, capabilities: ['crypto:*'] } as T;
        }
        throw new Error(`unexpected operation ${call.operation}`);
      },
    });
    const state = {
      url: 'https://one.test/_crypto',
      partition: 'one',
      token: 'token-one',
      transport: transport('one', 'one'),
    };
    const provider = configProvider.create(async () =>
      defineConfig({
        topology: 'tenant',
        tenant: {
          url: state.url,
          partition: state.partition,
          token: state.token,
          transport: state.transport,
          checkOnBoot: false,
        },
      }),
    );
    const { runtime } = await boot(provider);
    const clientBefore = runtime.client;
    expect(runtime.partition).toBe('one');
    expect(runtime.tenant?.url).toBe('https://one.test/_crypto');

    state.url = 'https://two.test/_crypto';
    state.partition = 'two';
    state.token = 'token-two';
    state.transport = transport('two', 'two');
    const reloaded = await mainCrypto.reload();
    expect(reloaded.topology).toBe('tenant');
    expect(runtime.client).not.toBe(clientBefore);
    expect(runtime.partition).toBe('two');
    expect(runtime.tenant?.partition).toBe('two');
    expect(runtime.tenant?.url).toBe('https://two.test/_crypto');
    expect(await mainCrypto.whoami()).toMatchObject({ partition: 'two' });
    expect(calls.at(-1)).toEqual({ token: 'token-two', operation: 'whoami' });

    // A failed tenant reload keeps the reloaded transport and partition.
    state.url = 'relative/url';
    await expect(mainCrypto.reload()).rejects.toThrow(/absolute http\(s\) URL/);
    expect(runtime.partition).toBe('two');
    expect(await mainCrypto.whoami()).toMatchObject({ partition: 'two' });
    expect(calls.at(-1)).toEqual({ token: 'token-two', operation: 'whoami' });
  });

  it('control plane: keeps the API and broker consumer, pointing both at the reloaded service', async () => {
    const storeA = new MemoryStore();
    const storeB = new MemoryStore();
    let storeFactory: () => MemoryStore = () => storeA;
    let prefix = '/_crypto';
    let serveCalls = 0;
    let stopCalls = 0;
    let served:
      | ((message: unknown) => Promise<{ id: string; [key: string]: unknown } | null>)
      | undefined;
    const driver: BrokerDriver = {
      name: 'fake',
      async request() {
        throw new Error('the control plane only serves this fake broker');
      },
      async serve(handler) {
        serveCalls += 1;
        served = handler as typeof served;
        return async () => {
          stopCalls += 1;
        };
      },
    };
    const provider = configProvider.create(async () =>
      defineConfig({
        topology: 'control-plane',
        verifyTenant: ({ token }: { token?: string | undefined }) =>
          token === 'shop-secret' ? { partition: 'shop', capabilities: ['crypto:*'] } : null,
        prefix,
        store: storeFactory,
        console: false,
        crypto: { keys: [rootA] },
        transport: driver,
      }),
    );
    const { runtime } = await boot(provider);
    const apiBefore = runtime.api;
    expect(runtime.api).toBeDefined();
    expect(serveCalls).toBe(1);
    await runtime.service!.createKey(principal, { name: 'orders', type: 'aes256-gcm' });

    storeFactory = () => storeB;
    await runtime.reload();
    expect(runtime.api).toBe(apiBefore);
    expect(runtime.api!.service).toBe(runtime.service);
    expect(runtime.store).toBe(storeB);
    // The consumer was already running for the same driver: it is reused, not restarted.
    expect(serveCalls).toBe(1);
    expect(stopCalls).toBe(0);

    const ask = (id: string) =>
      served!({
        v: 1,
        id,
        operation: 'keys.get',
        input: { name: 'orders' },
        token: 'shop-secret',
        issuedAt: Date.now(),
      });
    // The running consumer's RPC now talks to the new service/store (the key was in storeA only).
    expect(await ask('call-1')).toMatchObject({ ok: false });
    await runtime.service!.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    expect(await ask('call-2')).toMatchObject({ ok: true, result: { name: 'orders' } });

    prefix = '/other';
    await expect(runtime.reload()).rejects.toThrow(
      /changing `prefix` on reload requires a restart/,
    );
    expect(runtime.api).toBe(apiBefore);
    expect(runtime.store).toBe(storeB);
  });

  it('keeps a plain config object working and accepts a config directly in reload(nextConfig)', async () => {
    const { runtime } = await boot(
      defineConfig({
        topology: 'standalone',
        app: 'shop',
        store: stores.memory(),
        console: false,
        crypto: { keys: [{ id: 'active', secret: rootA }], active: 'active' },
      }),
    );
    const storeBefore = runtime.store;
    await runtime.service!.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
    const serviceBefore = runtime.service;

    await mainCrypto.reload(
      defineConfig({
        topology: 'standalone',
        app: 'shop',
        store: stores.memory(),
        console: false,
        crypto: {
          keys: [
            { id: 'active', secret: rootB },
            { id: 'previous', secret: rootA },
          ],
          active: 'active',
        },
      }),
    );
    expect(runtime.service).not.toBe(serviceBefore);
    expect(runtime.store).toBe(storeBefore);
    const ciphertext = (await mainCrypto.encrypt({ key: 'orders', plaintext: 'plain config' }))
      .ciphertext;
    expect((await mainCrypto.decrypt({ key: 'orders', ciphertext })).plaintext).toBe(
      'plain config',
    );
  });
});
