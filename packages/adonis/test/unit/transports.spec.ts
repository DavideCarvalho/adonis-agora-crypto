import type { Server } from 'node:http';
import {
  assertTransportSize,
  createDedupe,
  TRANSPORT_MESSAGE_VERSION,
  type TransportCallMessage,
  TransportError,
} from '@adonis-agora/crypto-core';
import { afterEach, describe, expect, it } from 'vitest';
import { CryptoApi } from '../../src/http/api.js';
import { memoryCrypto } from '../../src/testing/index.js';
import { brokerTransport, serveBroker } from '../../src/transports/broker.js';
import { httpTransport } from '../../src/transports/http.js';
import { type RedisLike, redisTransport } from '../../src/transports/redis.js';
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
function memoryRedis(): RedisLike & { lists: Map<string, string[]>; waiters: Array<() => void> } {
  const lists = new Map<string, string[]>();
  const waiters: Array<() => void> = [];
  const wake = () => {
    for (const waiter of waiters.splice(0)) waiter();
  };
  return {
    lists,
    waiters,
    async lpush(key, value) {
      const list = lists.get(key) ?? [];
      list.unshift(value);
      lists.set(key, list);
      wake();
      return list.length;
    },
    async brpop(keys, timeoutSeconds) {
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
    async del(key) {
      lists.delete(key);
      return 1;
    },
  };
}

const tokens: Record<string, { partition: string; capabilities: string[] }> = {
  'alpha-token': { partition: 'alpha', capabilities: ['crypto:*'] },
  'beta-token': { partition: 'beta', capabilities: ['crypto:*'] },
};
const verifyTenant = async (request: { token?: string }) => tokens[request.token ?? ''] ?? null;

async function controlPlane() {
  const crypto = memoryCrypto({ partition: 'alpha' });
  await crypto.service.createKey(crypto.principal, { name: 'media', type: 'aes256-gcm' });
  await crypto.service.createKey(
    { ...crypto.principal, partition: 'beta' },
    { name: 'notes', type: 'aes256-gcm' },
  );
  const api = new CryptoApi({ service: crypto.service, verifyTenant });
  const routes: Route[] = [];
  api.register(router(routes));
  const server = await serve(routes);
  servers.push(server);
  return { crypto, url: `${addressOf(server)}/_crypto` };
}

describe('tenant transports', () => {
  it('serves a mixed fleet: one tenant on http, another on a broker, same control plane', async () => {
    const { crypto, url } = await controlPlane();
    const redis = memoryRedis();
    const stop = await serveBroker(
      redisTransport({ connection: redis, timeoutMs: 2000 }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );

    // The browser-facing HTTP API is mounted whatever the tenant transport is.
    const alpha = httpTransport({ url });
    const beta = brokerTransport(redisTransport({ connection: redis, timeoutMs: 2000 }), 2000);

    const alphaCipher = await alpha.call<{ ciphertext: string }>({
      operation: 'encrypt',
      input: { key: 'media', plaintext: 'from http' },
      token: 'alpha-token',
    });
    const betaCipher = await beta.call<{ ciphertext: string }>({
      operation: 'encrypt',
      input: { key: 'notes', plaintext: 'from broker' },
      token: 'beta-token',
    });

    expect(
      await alpha.call({
        operation: 'decrypt',
        input: { key: 'media', ciphertext: alphaCipher.ciphertext },
        token: 'alpha-token',
      }),
    ).toMatchObject({ plaintext: 'from http' });
    expect(
      await beta.call({
        operation: 'decrypt',
        input: { key: 'notes', ciphertext: betaCipher.ciphertext },
        token: 'beta-token',
      }),
    ).toMatchObject({ plaintext: 'from broker' });

    // Partition comes from the token on both drivers: beta cannot touch alpha's key.
    await expect(
      beta.call({
        operation: 'decrypt',
        input: { key: 'media', ciphertext: alphaCipher.ciphertext },
        token: 'beta-token',
      }),
    ).rejects.toBeInstanceOf(TransportError);
    await expect(
      alpha.call({ operation: 'keys.get', input: { name: 'notes' }, token: 'alpha-token' }),
    ).rejects.toBeInstanceOf(TransportError);

    await stop();
  });

  it('verifies the token on every message, dedupes the id and refuses stale/oversized ones', async () => {
    const { crypto } = await controlPlane();
    const redis = memoryRedis();
    const rpc = createCryptoRpc({ service: crypto.service, verifyTenant, dedupe: createDedupe() });
    const stop = await serveBroker(redisTransport({ connection: redis, timeoutMs: 2000 }), rpc);
    const beta = brokerTransport(redisTransport({ connection: redis, timeoutMs: 2000 }), 2000);

    await expect(
      beta.call({ operation: 'whoami', input: {}, token: 'not-a-token' }),
    ).rejects.toThrow(/unauthorized/);

    const message: TransportCallMessage = {
      v: TRANSPORT_MESSAGE_VERSION,
      id: 'dedupe-1',
      operation: 'whoami',
      input: {},
      token: 'beta-token',
      issuedAt: Date.now(),
    };
    const first = await rpc.handle(message);
    expect(first.ok).toBe(true);
    const second = await rpc.handle(message);
    expect(second).toMatchObject({ ok: false, error: { code: 'conflict' } });

    const stale = await rpc.handle({
      ...message,
      id: 'stale-1',
      issuedAt: Date.now() - 60 * 60 * 1000,
    });
    expect(stale).toMatchObject({ ok: false, error: { code: 'invalid' } });

    const huge = { ...message, id: 'huge-1', input: { blob: 'x'.repeat(600 * 1024) } };
    expect(rpc.isPoison(huge)).toBe(true);
    expect(() => assertTransportSize(huge)).toThrow(TransportError);

    await stop();
  });

  it('serves on a Redis 5 connection that rejects a fractional block', async () => {
    // Redis 5 parses a BRPOP timeout as an integer and rejects a fraction with
    // "timeout is not an integer or out of range". The fast shutdown block must not turn that into a
    // boot failure: 1.1.x ran on Redis 5, so needing 6.0 would be a breaking change in a minor.
    const { crypto } = await controlPlane();
    const redis = memoryRedis();
    const integerOnly = {
      ...redis,
      async brpop(keys: string[], timeoutSeconds: number) {
        if (!Number.isInteger(timeoutSeconds)) {
          throw new Error('ERR timeout is not an integer or out of range');
        }
        return redis.brpop(keys, timeoutSeconds);
      },
    };

    const rpc = createCryptoRpc({ service: crypto.service, verifyTenant, dedupe: createDedupe() });
    const stop = await serveBroker(
      redisTransport({ connection: integerOnly, timeoutMs: 2000 }),
      rpc,
    );
    const beta = brokerTransport(
      redisTransport({ connection: integerOnly, timeoutMs: 2000 }),
      2000,
    );

    // A real round trip proves the loop survived the rejected fractional call and is serving.
    await expect(
      beta.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).resolves.toMatchObject({ partition: 'beta' });

    await stop();
  });

  it('shuts down without sitting out the blocking pop', async () => {
    // The serve loop parks in a blocking `brpop`, which cannot be cancelled: the only thing that
    // ends the wait is the timeout. A one-second block therefore made every shutdown cost a
    // second, and a deploy's SIGTERM paid it per transport. Assert the wait is well under that,
    // so a future edit cannot quietly put a 1s (or default-30s) block back.
    const redis = memoryRedis();
    const stop = await redisTransport({ connection: redis, timeoutMs: 2000 }).serve(
      async () => null,
    );

    // Let the loop reach its first park, so the measurement covers a blocked wait.
    await new Promise((resolve) => setTimeout(resolve, 60));

    const at = performance.now();
    await stop();
    expect(performance.now() - at).toBeLessThan(500);
  });
});

/** A Redis-shaped pair of connections: shared lists, a duplicated reader, TTL + disconnect records. */
function recordingRedis(options: { dedicated?: boolean } = {}) {
  const lists = new Map<string, string[]>();
  const waiters = new Set<() => void>();
  const stats = {
    blockSeconds: [] as number[],
    expire: [] as Array<{ key: string; seconds: number }>,
    del: [] as string[],
    disconnectCalls: 0,
  };
  let closed = false;
  const wake = () => {
    for (const waiter of [...waiters]) waiter();
  };
  const make = (isReader: boolean): RedisLike => {
    const connection: RedisLike = {
      async lpush(key, value) {
        const list = lists.get(key) ?? [];
        list.unshift(value);
        lists.set(key, list);
        wake();
        return list.length;
      },
      async brpop(keys, timeoutSeconds) {
        stats.blockSeconds.push(timeoutSeconds);
        const deadline = Date.now() + timeoutSeconds * 1000;
        for (;;) {
          if (closed) return null;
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
            const timer = setTimeout(resolve, Math.min(remaining, 25));
            const waiter = () => {
              clearTimeout(timer);
              waiters.delete(waiter);
              resolve();
            };
            waiters.add(waiter);
          });
        }
      },
      async expire(key, seconds) {
        stats.expire.push({ key, seconds });
        return 1;
      },
      async del(key) {
        stats.del.push(key);
        lists.delete(key);
        return 1;
      },
    };
    if (!isReader && options.dedicated) {
      connection.duplicate = () => make(true);
    }
    if (isReader) {
      connection.disconnect = () => {
        stats.disconnectCalls += 1;
        closed = true;
        wake();
      };
    }
    return connection;
  };
  return { connection: make(false), stats };
}

describe('Redis transport idle + shutdown + reply TTL', () => {
  it('parks the serve loop on a duplicated connection for 30s and stops by disconnecting', async () => {
    const fake = recordingRedis({ dedicated: true });
    const driver = redisTransport({ connection: fake.connection, timeoutMs: 5000 });
    const stop = await driver.serve(async () => null);

    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(fake.stats.blockSeconds).toContain(30);
    expect(fake.stats.blockSeconds).not.toContain(0.1);

    const started = performance.now();
    await stop();
    expect(performance.now() - started).toBeLessThan(200);
    expect(fake.stats.disconnectCalls).toBe(1);
  });

  it('sets a TTL on the reply key and does not DEL after a successful pop', async () => {
    const fake = recordingRedis({ dedicated: true });
    const driver = redisTransport({ connection: fake.connection, timeoutMs: 5000 });
    const stop = await driver.serve(async (message) => ({
      v: 1,
      id: message.id,
      ok: true,
      result: { ok: true },
    }));

    const reply = await driver.request(
      {
        v: 1,
        id: 'ttl-ok',
        operation: 'whoami',
        input: {},
        token: 'bench',
        issuedAt: Date.now(),
      },
      2000,
    );
    expect(reply).toMatchObject({ ok: true, id: 'ttl-ok' });
    expect(fake.stats.expire).toEqual([{ key: 'crypto:reply:ttl-ok', seconds: 60 }]);
    expect(fake.stats.del).toEqual([]);
    await stop();
  });

  it('keeps the shared fallback when duplicate() is missing', async () => {
    const fake = recordingRedis();
    const driver = redisTransport({ connection: fake.connection, timeoutMs: 5000 });
    const stop = await driver.serve(async () => null);
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(fake.stats.blockSeconds).toContain(0.1);
    expect(fake.stats.blockSeconds).not.toContain(30);
    await stop();
  });
});
