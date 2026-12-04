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
 * How long the serve loop parks in `brpop`.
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

/** The probe pops from a list nothing writes to, so it can never swallow a real request. */
const probeKeyFor = (requests: string) => `${requests}:probe`;

/** Redis 5's wording for a timeout it will not parse. A different failure is not a version answer. */
const isFractionRejected = (error: unknown) =>
  /not an integer or out of range/i.test((error as Error)?.message ?? '');

/**
 * The block the serve loop actually parks in: the fractional one when the server takes it, a whole
 * second otherwise. Cached per connection, because the answer cannot change under a running server
 * and the probe costs one rejected round trip on Redis 5.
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

const keys = (prefix: string) => ({
  requests: `${prefix}:requests`,
  reply: (id: string) => `${prefix}:reply:${id}`,
  dead: `${prefix}:dead`,
});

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
        await options.connection.del?.(replyKey);
        try {
          return JSON.parse(popped[1]) as TransportReplyMessage;
        } catch {
          throw new TransportError('malformed', 'the reply is not JSON');
        }
      }
      throw new TransportError('timeout', `no reply within ${budget}ms`);
    },

    async serve(handler, serve = {}) {
      let running = true;
      const loop = (async () => {
        const block = await serveBlockFor(options.connection, k.requests);
        while (running) {
          const popped = await options.connection.brpop([k.requests], block);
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
              await options.connection.lpush(k.reply(reply.id), JSON.stringify(reply));
            } else {
              await serve.deadLetter?.(message, 'poison');
            }
          } catch (error) {
            await serve.deadLetter?.(message, (error as Error).message);
          }
        }
      })();
      return async () => {
        running = false;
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
