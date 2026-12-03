import type { Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { CryptoApi } from '../../src/http/api.js';
import { transportOperations } from '../../src/operations.js';
import { memoryCrypto } from '../../src/testing/index.js';
import { brokerTransport, serveBroker } from '../../src/transports/broker.js';
import { redisTransport } from '../../src/transports/redis.js';
import { createCryptoRpc } from '../../src/transports/rpc.js';
import { addressOf, type Handler, serve } from '../http_harness.js';

interface Route {
  method: string;
  pattern: string;
  handler: Handler;
}

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers
      .splice(0)
      .map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
  );
});

function router(routes: Route[]) {
  const register = (method: string) => (pattern: string, handler: Handler) => {
    routes.push({ method, pattern, handler });
    return { as: () => {} };
  };
  return {
    get: register('GET'),
    post: register('POST'),
    patch: register('PATCH'),
    delete: register('DELETE'),
  };
}

/** The slice of ioredis a call channel uses, with blocking `brpop` like the real thing. */
function memoryRedis() {
  const lists = new Map<string, string[]>();
  const waiters: Array<() => void> = [];
  const wake = () => {
    for (const waiter of waiters.splice(0)) waiter();
  };
  return {
    async lpush(key: string, value: string) {
      const list = lists.get(key) ?? [];
      list.unshift(value);
      lists.set(key, list);
      wake();
      return list.length;
    },
    async brpop(keys: string[], timeoutSeconds: number) {
      const deadline = Date.now() + timeoutSeconds * 1000;
      for (;;) {
        for (const key of keys) {
          const list = lists.get(key);
          if (list && list.length > 0) {
            const value = list.pop()!;
            if (list.length === 0) lists.delete(key);
            return [key, value];
          }
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) return null;
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, Math.min(remaining, 20));
          waiters.push(() => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    },
    async del(key: string) {
      lists.delete(key);
      return 1;
    },
  };
}

const verifyTenant = async (request: { token?: string }) =>
  request.token === 'alpha-token' ? { partition: 'alpha', capabilities: ['crypto:*'] } : null;

describe('call channel: batch verbs', () => {
  it('runs a batch on the transport instead of treating { items } as one input', async () => {
    const crypto = memoryCrypto({ partition: 'alpha' });
    await crypto.service.createKey(crypto.principal, { name: 'media', type: 'aes256-gcm' });
    await crypto.service.createKey(crypto.principal, { name: 'pq', type: 'ml-kem-768' });
    const redis = memoryRedis();
    const stop = await serveBroker(
      redisTransport({ connection: redis, timeoutMs: 2000 }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const transport = brokerTransport(redisTransport({ connection: redis, timeoutMs: 2000 }), 2000);

    // A batch travels as `{ items, batch: true }` on the plain operation name.
    const encrypted = await transport.call<{ results: Array<{ ciphertext: string }> }>({
      operation: 'encrypt',
      input: {
        items: [
          { key: 'media', plaintext: 'one' },
          { key: 'media', plaintext: 'two' },
        ],
        batch: true,
      },
      token: 'alpha-token',
    });
    expect(encrypted.results).toHaveLength(2);

    const decrypted = await transport.call<{ results: Array<{ plaintext: string }> }>({
      operation: 'decrypt',
      input: {
        items: encrypted.results.map((item) => ({ key: 'media', ciphertext: item.ciphertext })),
        batch: true,
      },
      token: 'alpha-token',
    });
    expect(decrypted.results.map((item) => item.plaintext)).toEqual(['one', 'two']);

    // Same for the KEM pair, whose batch used to be missing entirely.
    const encapsulated = await transport.call<{
      results: Array<{ ciphertext: string; sharedSecret: string }>;
    }>({
      operation: 'encapsulate',
      input: { items: [{ key: 'pq' }, { key: 'pq' }], batch: true },
      token: 'alpha-token',
    });
    expect(encapsulated.results).toHaveLength(2);
    const decapsulated = await transport.call<{ results: Array<{ sharedSecret: string }> }>({
      operation: 'decapsulate',
      input: {
        items: encapsulated.results.map((item) => ({ key: 'pq', ciphertext: item.ciphertext })),
        batch: true,
      },
      token: 'alpha-token',
    });
    expect(decapsulated.results.map((item) => item.sharedSecret)).toEqual(
      encapsulated.results.map((item) => item.sharedSecret),
    );

    // A single call still works: `batch` is not inferred from an `items` field alone.
    const single = await transport.call<{ ciphertext: string }>({
      operation: 'encrypt',
      input: { key: 'media', plaintext: 'solo' },
      token: 'alpha-token',
    });
    expect(single.ciphertext.startsWith('agora:ct1:media:')).toBe(true);

    await stop();
  });

  it('serves the same batch shapes over HTTP, so both drivers agree', async () => {
    const crypto = memoryCrypto({ partition: 'alpha' });
    await crypto.service.createKey(crypto.principal, { name: 'pq', type: 'ml-kem-768' });
    const api = new CryptoApi({ service: crypto.service, verifyTenant });
    const routes: Route[] = [];
    api.register(router(routes));
    const server = await serve(routes);
    servers.push(server);
    const base = `${addressOf(server)}/_crypto`;

    const response = await fetch(`${base}/v1/encapsulate/batch`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer alpha-token',
        'x-crypto-app': 'alpha',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ items: [{ key: 'pq' }] }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      results: [{ key: 'pq', sharedSecret: expect.any(String) }],
    });
  });

  it('drives the batches through the facade, so the facade↔RPC envelope string is asserted', async () => {
    // The RPC test above hand-writes `{ items, batch: true }`; this one proves the *facade* sends
    // exactly that shape. A rename on either side would break tenants with no other test failing.
    const crypto = memoryCrypto({ partition: 'alpha' });
    await crypto.service.createKey(crypto.principal, { name: 'pq', type: 'ml-kem-768' });
    const redis = memoryRedis();
    const stop = await serveBroker(
      redisTransport({ connection: redis, timeoutMs: 2000 }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const operations = transportOperations(
      brokerTransport(redisTransport({ connection: redis, timeoutMs: 2000 }), 2000),
      { get: async () => 'alpha-token' },
    );

    const encapsulated = await operations.encapsulateBatch([{ key: 'pq' }, { key: 'pq' }]);
    expect(encapsulated.results).toHaveLength(2);
    const decapsulated = await operations.decapsulateBatch([
      { key: 'pq', ciphertext: encapsulated.results[0]!.ciphertext },
    ]);
    expect(decapsulated.results[0]?.sharedSecret).toBe(encapsulated.results[0]?.sharedSecret);

    await stop();
  });

  it('keeps both batch ceilings across the transport', async () => {
    const crypto = memoryCrypto({ partition: 'alpha' });
    await crypto.service.createKey(crypto.principal, { name: 'pq', type: 'ml-kem-768' });
    await crypto.service.createKey(crypto.principal, { name: 'signer', type: 'ml-dsa-44' });
    const redis = memoryRedis();
    const stop = await serveBroker(
      redisTransport({ connection: redis, timeoutMs: 2000 }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const transport = brokerTransport(redisTransport({ connection: redis, timeoutMs: 2000 }), 2000);

    // A batch ceiling is enforced by the operation itself, not re-implemented here: 11 signatures
    // and 101 encapsulations must fail exactly as they do over HTTP.
    const tooManySignatures = Array.from({ length: 11 }, () => ({
      key: 'signer',
      message: 'm',
    }));
    await expect(
      transport.call({
        operation: 'sign',
        input: { items: tooManySignatures, batch: true },
        token: 'alpha-token',
      }),
    ).rejects.toThrow(/at most 10/);

    const tooManyEncapsulations = Array.from({ length: 101 }, () => ({ key: 'pq' }));
    await expect(
      transport.call({
        operation: 'encapsulate',
        input: { items: tooManyEncapsulations, batch: true },
        token: 'alpha-token',
      }),
    ).rejects.toThrow(/at most 100/);

    await stop();
  });
});
