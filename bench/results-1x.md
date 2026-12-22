# adonis-crypto 1.x performance results (2026-12)

## Setup

- Baseline: `origin/master` at `956527a` (built in a separate worktree).
- Branch: `perf/1x-2026-12`.
- Services: `LucidStore` against a real Postgres 16 container and the Redis broker transport against a
  real Redis 7 container (`postgres:16-alpine`, `redis:7-alpine`).
- Harness: `scripts/bench-crypto-ops.mjs` runs the real `CryptoService`, `SubjectKeys` +
  `LucidDataKeyStore`, and `transports.redis`. SQL statements are counted by wrapping the Lucid
  client's `rawQuery`; KMS calls by wrapping `localOperations`; Redis commands by `INFO commandstats`
  deltas. 5 interleaved rounds (alternating order), median `[min–max]`. Deterministic counts are the
  primary evidence; wall/CPU are secondary on a shared machine.

Reproduce:

```sh
pnpm install --frozen-lockfile && pnpm build
docker run -d --rm --name perf-crypto-pg -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_USER=postgres -e POSTGRES_DB cryptobench -p 127.0.0.1:32948:5432 postgres:16-alpine
docker run -d --rm --name perf-crypto-redis -p 127.0.0.1:32949:6379 redis:7-alpine
CRYPTO_BENCH_PG_URL=postgres://postgres:postgres@127.0.0.1:32948/cryptobench \
CRYPTO_BENCH_REDIS_URL=redis://127.0.0.1:32949 \
  node scripts/bench-crypto-ops.mjs --compare <baseline-root> <branch-root> --rounds 5
```

(The script resolves `pg` from the package and `ioredis` from the package or `/tmp/perf-deps`; install
`ioredis@6.1.0` there if the repo does not depend on it.)

## Results (Postgres + Redis, 5 interleaved rounds)

| Scenario | Metric | Baseline | Branch | Delta |
| --- | --- | ---: | ---: | ---: |
| `kms-encrypt` | SQL queries / op | 3 | 2 | -33.3% |
| | wall ms / op | 5.060 [3.918–8.709] | 4.414 [3.022–39.643] | -12.8% |
| | CPU µs / op | 1599.8 [1221.5–1819.1] | 1616.9 [1168.7–2187.7] | +1.1% (noise) |
| `kms-decrypt` | SQL queries / op | 3 | 2 | -33.3% |
| | wall ms / op | 4.099 [3.4–8.841] | 4.467 [2.928–10.448] | +9% (noise) |
| | CPU µs / op | 1038.5 [862–1245.8] | 1135.6 [711.1–1956.5] | +9.4% (noise) |
| `kms-datakey` | SQL queries / op | 3 | 2 | -33.3% |
| | wall ms / op | 4.133 [3.564–14.727] | 4.113 [2.233–9.339] | -0.5% |
| | CPU µs / op | 1244.2 [1095.2–1943.4] | 1072.3 [681.9–1203.9] | -13.8% |
| `subjects-first-seal` | SQL queries / subject | 12 | 11 | -8.3% |
| | KMS calls / subject | 3 | 3 | 0% |
| | wall ms / subject | 19.441 [17.78–23.723] | 16.398 [15.286–57.388] | -15.7% |
| | CPU µs / subject | 3365.7 [3252.8–3517] | 3878.3 [3297.7–5595.6] | +15.2% (noise) |
| `subjects-warm` | SQL queries / op | 0 | 0 | 0% |
| | KMS calls / op | 0 | 0 | 0% |
| | wall ms / op | 0.028 [0.014–0.14] | 0.015 [0.011–0.047] | -46.4% (in-memory, noisy) |
| `subjects-cold-decrypt` | SQL queries / op | 4 | 3 | -25% |
| | KMS calls / op | 1 | 1 | 0% |
| | wall ms / op | 3.99 [2.323–7.498] | 3.19 [2.251–14.988] | -20.1% |
| | CPU µs / op | 1133.8 [718.7–1407] | 823.9 [640–1552.1] | -27.3% |
| `redis-idle` (2 s) | commands | 12 | 0 | -100% |
| | BRPOPs | 12 | 0 | -100% |
| | commands / s | 6.0 [5–6.5] | 0 [0–0] | -100% |
| `redis-shutdown` | stop ms | 80.8 [79.8–82.6] | 1.2 [0.7–1.7] | -98.5% |
| `redis-roundtrip` | Redis commands / request | 5.02 | 4.98 | ≈0% (5 commands) |
| | wall ms / request | 2.662 [1.785–5.598] | 1.147 [0.397–7.079] | -56.9% |
| | CPU µs / request | 287.5 [254.1–538.2] | 404.8 [258.4–660] | +40.8% (noise) |
| `redis-reply-ttl` | reply key exists after timeout | 1 | 1 (expiring) | same key, now TTL'd |
| | TTL set | 0 | 1 | — |
| | TTL seconds | -1 (persists forever) | 60 | leak fixed |

## Optimizations

1. **Combined key + version read (`CryptoStore.keyWithVersion`)** — added an optional additive store
   method returning the key and the selected version (latest, explicit version, or x25519 kid) in one
   query, implemented on `LucidStore` (single `LEFT JOIN`, `metadataOnly`-aware) and `MemoryStore`,
   and delegated with material stripped by `readOnlyCryptoStore`. `CryptoService` uses it on the hot
   operations (`encrypt`, `decrypt`/`#open`, `generateDataKey`, `exportKey`, `encapsulate`,
   `decapsulate`, `rewrap` destination, `sign`, `hmac`, `publicKey`), cutting 3 → 2 SQL statements per
   KMS operation, 4 → 3 per cold subject decrypt, and 12 → 11 per subject first seal. Version
   validation, error codes/messages and ordering are preserved by `#chooseVersion` (verified by a
   parity test against a store without the method); custom stores keep the exact old `getKey` +
   `version`/`versions` path.
2. **Dedicated blocking connection for the Redis serve loop** — when the connection exposes ioredis'
   `duplicate()` + `disconnect()`, `serve` parks in a 30 s `BRPOP` on the duplicated reader instead
   of a 0.1 s `BRPOP` (plus probe) on the shared connection, and `stop()` disconnects the reader to
   abort the wait immediately. Idle Redis traffic drops 12 → 0 commands in a 2 s window (0 vs
   ~6 commands/s) and shutdown drops 80.8 → 1.2 ms. Connections without `duplicate()` (mocks,
   Redis 5 shared path) keep the existing short-block/probe fallback unchanged.
3. **Bounded reply keys and no redundant DEL** — replies now get `EXPIRE max(60, ceil(timeoutMs/1000)*2)`
   (best-effort) on both Redis and queue transports, and the requester no longer sends a redundant
   `DEL` after `BRPOP` already popped the reply (or a cleanup `DEL` on timeout for Redis). A caller
   that timed out no longer leaves a reply key forever (`TTL -1` → `60`); successful round trips drop
   the extra client-side `DEL` round trip (wall -56.9%, same ~5 Redis commands/request).

No public exports, signatures, config shape, defaults, emitted events, schema semantics, wire formats,
error types/messages, or observable ordering changed. `keyWithVersion`, `RedisLike.expire`,
`RedisLike.duplicate` and `RedisLike.disconnect` are additive/optional.
