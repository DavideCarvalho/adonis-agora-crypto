import {
  type TransportCallMessage,
  TransportError,
  type TransportReplyMessage,
} from '@adonis-agora/crypto-core';
import { describeStackUse, redisConnectionName, redisUse } from '../stack.js';
import type { BrokerDriver } from './broker.js';

/** The slice of `@adonisjs/redis` (ioredis) a call channel needs. */
export interface RedisLike {
  lpush(key: string, value: string): Promise<unknown>;
  brpop(keys: string[], timeoutSeconds: number): Promise<[string, string] | null>;
  del?(key: string): Promise<unknown>;
  expire?(key: string, seconds: number): Promise<unknown>;
  /** A second connection with the same settings (ioredis `duplicate()`), for the blocking loop. */
  duplicate?(): RedisLike;
  /** Closes the connection immediately (ioredis `disconnect()`), aborting a blocked `brpop`. */
  disconnect?(): void;
}

export interface RedisTransportOptions {
  /** The `@adonisjs/redis` connection (or any ioredis-shaped one). */
  connection: RedisLike;
  /** Key prefix. Default `crypto`. */
  prefix?: string;
  /** How long `call` waits for the reply. Default 10s. */
  timeoutMs?: number;
}

/**
 * How long the serve loop parks in `brpop` on a shared connection.
 *
 * `brpop` cannot be cancelled, so this block is what `stop()` must wait out: at one second, every
 * shutdown of a Redis-backed transport spent a second doing nothing, and a deploy's SIGTERM paid it
 * per transport. 100ms takes the measured shutdown from ~1070ms to ~190ms against a real Redis 7.4.
 *
 * A fraction needs Redis 6.0+ (5.0 parsed the timeout as an integer and rejects it), and requiring
 * 6.0 would break a deployment 1.1.x served: an upgrade inside a minor must not move the platform
 * floor. So the driver asks the server once, on its first park, and falls back to a whole second on a
 * server that refuses the fraction — the old cost, on the old server, and nothing worse. The probe is
 * a real `brpop`, not `INFO`, so a proxy or a fork that accepts the syntax is believed over a version
 * string, and a refused call leaves the connection usable (measured: it does).
 *
 * Two other fixes were tried and rejected: signalling from `stop()` by pushing to a wake list does
 * not work, because the push goes out on the very connection parked in the blocking read and never
 * reaches the server; and racing the parked call against a promise settled by `stop()` loses any
 * message that arrives while the race is abandoned, because the abandoned call still consumes it.
 * Both look correct until measured.
 */
const SERVE_BLOCK_SECONDS = 0.1;

/**
 * How long the serve loop parks in `brpop` when it has its own duplicated connection. The loop can
 * then be woken by closing that socket in `stop()`, so a long block costs no shutdown latency and
 * turns the idle traffic from ten `BRPOP`s a second into one every 30 seconds. The timeout is a
 * whole second, so Redis 5 accepts it without the fractional-timeout probe.
 */
const DEDICATED_SERVE_BLOCK_SECONDS = 30;

/** The probe pops from a list nothing writes to, so it can never swallow a real request. */
const probeKeyFor = (requests: string) => `${requests}:probe`;

/** Redis 5's wording for a timeout it will not parse. A different failure is not a version answer. */
const isFractionRejected = (error: unknown) =>
  /not an integer or out of range/i.test((error as Error)?.message ?? '');

/**
 * The block the serve loop actually parks in on a shared connection: the fractional one when the
 * server takes it, a whole second otherwise. Cached per connection, because the answer cannot change
 * under a running server and the probe costs one rejected round trip on Redis 5.
 *
 * The probe is a real `brpop` (not `INFO`), so a proxy or a fork that accepts the syntax is believed
 * over a version string. A refused call leaves the connection usable — measured against Redis 5.0.14,
 * which answers the error in 1ms and then serves `SET`/`BRPOP` normally.
 */
async function serveBlockFor(connection: RedisLike, requests: string): Promise<number> {
  const remembered = probeCache.get(connection);
  if (remembered !== undefined) return remembered;

  let block: number = 1;
  try {
    await connection.brpop([probeKeyFor(requests)], SERVE_BLOCK_SECONDS);
    block = SERVE_BLOCK_SECONDS;
  } catch (error) {
    // A network blip is not a version verdict: only Redis 5's refusal downgrades the block.
    if (!isFractionRejected(error)) throw error;
    block = 1;
  }
  probeCache.set(connection, block);
  return block;
}

const probeCache = new WeakMap<RedisLike, number>();

/**
 * A second connection for the serve loop, when the driver can make one that `stop()` can close.
 * Without `duplicate()` (a plain mock, or an `@adonisjs/redis` wrapper that does not expose it) the
 * loop stays on the shared connection with the short block and the Redis 5 probe.
 */
function readerConnectionFor(connection: RedisLike): RedisLike | undefined {
  const source =
    typeof connection.duplicate === 'function'
      ? connection
      : (connection as { ioConnection?: RedisLike }).ioConnection;
  if (typeof source?.duplicate !== 'function') return undefined;
  try {
    const reader = source.duplicate();
    if (reader === connection) return undefined;
    if (typeof reader.disconnect !== 'function') {
      // Not a connection we could interrupt: close it again and keep the shared path.
      try {
        void (reader as { quit?: () => Promise<unknown> }).quit?.().catch?.(() => {});
      } catch {
        // nothing to clean up
      }
      return undefined;
    }
    return reader;
  } catch {
    return undefined;
  }
}

const keys = (prefix: string) => ({
  requests: `${prefix}:requests`,
  reply: (id: string) => `${prefix}:reply:${id}`,
  dead: `${prefix}:dead`,
});

/** A reply key outlives the caller's wait, then expires instead of leaking forever. */
function replyTtlSeconds(timeoutMs: number): number {
  return Math.max(60, Math.ceil(timeoutMs / 1000) * 2);
}

async function setReplyTtl(connection: RedisLike, key: string, seconds: number): Promise<void> {
  if (typeof connection.expire !== 'function') return;
  try {
    await connection.expire(key, seconds);
  } catch {
    // The reply was delivered; a TTL failure must not fail the call.
  }
}

async function clearReplyKey(connection: RedisLike, key: string): Promise<void> {
  if (typeof connection.del !== 'function') return;
  try {
    await connection.del(key);
  } catch {
    // Best effort: a late reply is covered by its TTL.
  }
}

/**
 * `transports.redis({ connection })` — the call channel over Redis lists.
 *
 * The tenant `LPUSH`es the message on `<prefix>:requests` and `BRPOP`s `<prefix>:reply:<id>`; the
 * control plane consumes the same list and pushes the reply on that key. No pub/sub: a reply must
 * reach exactly the caller that asked. A shared broker is not a trust boundary, so the token still
 * travels on every message and `verifyTenant` runs on each.
 */
export function redisTransport(options: RedisTransportOptions): BrokerDriver {
  // An `@adonisjs/redis` connection names itself; a bare client says nothing truthful.
  return describeStackUse(buildRedisTransport(options), () => {
    const name = redisConnectionName(options.connection);
    return name ? redisUse(name, 'tenant link') : undefined;
  });
}

function buildRedisTransport(options: RedisTransportOptions): BrokerDriver {
  const prefix = options.prefix ?? 'crypto';
  const k = keys(prefix);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const ttlSeconds = replyTtlSeconds(timeoutMs);

  return {
    name: 'redis',
    async request(message: TransportCallMessage, timeout: number): Promise<TransportReplyMessage> {
      const budget = timeout > 0 ? timeout : timeoutMs;
      const replyKey = k.reply(message.id);
      await options.connection.lpush(k.requests, JSON.stringify(message));
      const cutoff = Date.now() + budget;
      while (Date.now() < cutoff) {
        const seconds = Math.max(1, Math.ceil((cutoff - Date.now()) / 1000));
        const popped = await options.connection.brpop([replyKey], seconds);
        if (popped === null) continue;
        // `brpop` already removed the only element, so Redis dropped the key: no `del` needed.
        try {
          return JSON.parse(popped[1]) as TransportReplyMessage;
        } catch {
          throw new TransportError('malformed', 'the reply is not JSON');
        }
      }
      await clearReplyKey(options.connection, replyKey);
      throw new TransportError('timeout', `no reply within ${budget}ms`);
    },

    async serve(handler, serve = {}) {
      const dedicated = readerConnectionFor(options.connection);
      const reader = dedicated ?? options.connection;
      let running = true;
      let waiting = false;
      let disconnected = false;
      const disconnectReader = () => {
        if (reader === options.connection || disconnected) return;
        disconnected = true;
        try {
          reader.disconnect?.();
        } catch {
          // already closed
        }
      };
      const loop = (async () => {
        try {
          const block =
            dedicated !== undefined
              ? DEDICATED_SERVE_BLOCK_SECONDS
              : await serveBlockFor(options.connection, k.requests);
          while (running) {
            waiting = true;
            let popped: [string, string] | null;
            try {
              popped = await reader.brpop([k.requests], block);
            } catch (error) {
              if (!running && dedicated !== undefined) break;
              throw error;
            } finally {
              waiting = false;
            }
            if (popped === null) continue;
            let message: unknown;
            try {
              message = JSON.parse(popped[1]);
            } catch {
              await serve.deadLetter?.(popped[1], 'not-json');
              continue;
            }
            try {
              const reply = await handler(message);
              if (reply !== null) {
                const replyKey = k.reply(reply.id);
                await reader.lpush(replyKey, JSON.stringify(reply));
                await setReplyTtl(reader, replyKey, ttlSeconds);
              } else {
                await serve.deadLetter?.(message, 'poison');
              }
            } catch (error) {
              await serve.deadLetter?.(message, (error as Error).message);
            }
          }
        } finally {
          disconnectReader();
        }
      })();
      return async () => {
        running = false;
        if (dedicated !== undefined && waiting) disconnectReader();
        await loop;
      };
    },
  };
}

/** Convenience for the app: a dead-letter list capped by trimming is left to the deployment. */
export const redisDeadLetter =
  (connection: RedisLike, prefix = 'crypto') =>
  async (message: unknown, reason: string) => {
    await connection.lpush(keys(prefix).dead, JSON.stringify({ reason, at: Date.now(), message }));
  };
