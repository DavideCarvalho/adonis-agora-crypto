# adonis-crypto 2.x performance design and results (2026-12)

Base: `perf/1x-2026-12` (includes the 1.x combined read and Redis transport changes). Branch:
`perf/next-major`.

## Breaking changes

1. **`CryptoStore.keyWithVersion` is now required.** `CryptoService` always reads a key and its
   selected version through it; the 1.x fallback to `getKey` + `version`/`versions` is gone.
   Third-party stores must implement `keyWithVersion(partition, name, lookup?)` (see `LucidStore` /
   `MemoryStore` for the reference queries). `readOnlyCryptoStore` always delegates it and still
   strips the sealed material.
2. **`LucidStore` caches key records and version rows in memory.** Default `cacheTtlMs: 5000`
   (`0` disables; bounded to 1024 keys per store instance, oldest evicted first). Writes through the
   store (`createKey`, `addVersion`, `updateKey`, `replaceMaterial`, `deleteKey`) invalidate that
   key immediately; `createKey` seeds the cache with the new key + version 1. Writes made by another
   process (or another `LucidStore` instance on the same database) are observed after the TTL.
   - Returned records/versions are still fresh shallow copies, so callers cannot mutate the cache.
   - `updateKey` reads the current row fresh before applying a patch, so an omitted field never
     overwrites another writer's change with a stale cached value.
   - `metadataOnly` stores cache metadata-only rows (never the `material` column).
   - Exposed as `stores.lucid({ cacheTtlMs })`; `new LucidStore(db, { cacheTtlMs })` works directly.
3. **`createKey` builds its view from the version it just inserted** instead of reading the key's
   versions back from the store. The returned view is unchanged; it saves one query per key
   creation (part of the first-seal win).

## Migration notes

- Custom `CryptoStore` implementations: make `keyWithVersion` non-optional. Implement it with one
  joined read where possible; the service relies on it for the hot path.
- Multi-process deployments that rotate, retire or delete keys should pick a `cacheTtlMs` matching
  how quickly they need other processes to observe key policy changes (default 5 s). Local writes
  are always visible immediately. `cacheTtlMs: 0` restores a query per read.
- No API shape, wire format, event, schema, error code/message or audit semantics changed.

## Results vs 1.x (Postgres 16 + Redis 7, 5 interleaved rounds, median [min–max])

| Scenario | Metric | 1.x branch | 2.x branch | Delta |
| --- | --- | ---: | ---: | ---: |
| `kms-encrypt` | SQL queries / op | 2 | 1 | -50% |
| | wall ms / op | 3.722 [2.837–12.684] | 3.290 [2.173–5.664] | -11.6% |
| | CPU µs / op | 1298.8 [1114.3–1883.2] | 739.5 [610.2–866.9] | -43.1% |
| `kms-decrypt` | SQL queries / op | 2 | 1 | -50% |
| | wall ms / op | 3.424 [2.77–12.003] | 3.360 [1.714–3.867] | -1.9% |
| | CPU µs / op | 854.7 [790.3–1271.6] | 718.2 [607.4–819.1] | -16% |
| `kms-datakey` | SQL queries / op | 2 | 1 | -50% |
| | wall ms / op | 3.344 [2.852–11.001] | 2.958 [1.914–4.853] | -11.5% |
| | CPU µs / op | 857.3 [715.5–1308.3] | 691.9 [425.8–754.9] | -19.3% |
| `subjects-first-seal` | SQL queries / subject | 11 | 9 | -18.2% |
| | KMS calls / subject | 3 | 3 | 0% |
| | wall ms / subject | 19.234 [15.461–57.429] | 18.465 [14.231–25.177] | -4% |
| | CPU µs / subject | 3651.2 [3409.5–5163.3] | 3916.3 [3773.7–4650.4] | +7.3% (noise) |
| `subjects-warm` | SQL queries / op | 0 | 0 | 0% |
| | wall ms / op | 0.026 [0.014–0.045] | 0.029 [0.011–0.037] | +11.5% (noise) |
| `subjects-cold-decrypt` | SQL queries / op | 3 | 2 | -33.3% |
| | KMS calls / op | 1 | 1 | 0% |
| | wall ms / op | 4.100 [3.741–20.013] | 3.558 [2.297–5.011] | -13.2% |
| | CPU µs / op | 864.2 [823.9–1525.4] | 702.2 [620.5–918.2] | -18.7% |
| `redis-idle` (2 s) | commands | 0 | 0 | 0% |
| `redis-shutdown` | stop ms | 2.3 [0.7–24.7] | 0.9 [0.5–3] | noise on unchanged path |
| `redis-roundtrip` | Redis commands / request | 4.98 | 4.98 | 0% |
| | wall ms / request | 0.710 [0.465–10.338] | 1.008 [0.518–13.289] | +42% (noise) |
| `redis-reply-ttl` | TTL seconds | 60 | 60 | 0% |

Steady-state KMS operations now do one SQL statement (the audit append) instead of two; a key
created by `createKey` is already cached for its first use. Against `master` the cumulative effect
is 3 → 1 SQL per KMS operation (-66.7%), 12 → 9 per first seal (-25%), and 4 → 2 per cold subject
decrypt (-50%). Redis transport counts are identical to 1.x (unchanged by 2.x; wall deltas are
shared-machine noise).

## Reproduce

Same script as 1.x (`scripts/bench-crypto-ops.mjs`), comparing the 1.x and 2.x worktrees against
the real Postgres 16 + Redis 7 containers (see `bench/results-1x.md` for setup):

```sh
CRYPTO_BENCH_PG_URL=postgres://postgres:postgres@127.0.0.1:32948/cryptobench \
CRYPTO_BENCH_REDIS_URL=redis://127.0.0.1:32949 \
  node scripts/bench-crypto-ops.mjs --compare <1x-root> <2x-root> --rounds 5
```

## Other candidates considered (not implemented)

- **Batching or async audit appends.** The audit row is the only remaining SQL statement on a warm
  KMS operation. Deferring or batching it would break the "every operation is audited before it
  returns" guarantee and lose rows on crash; kept synchronous.
- **Negative caching of missing keys.** Would save the failed `generateDataKey` read on a subject's
  first seal, but a stale "missing" entry could turn another process's concurrent `createKey` into
  a raw unique-constraint error instead of the documented `conflict` error; not worth the risk.
- **Caching unwrapped key material in the service.** Sealed material is cached in `LucidStore`
  instead, so services sharing a store also share invalidation, and plaintext material never sits
  in a process-wide cache. `SubjectKeys` already caches unwrapped data keys with its own LRU/TTL.
- **Removing the `#generate` not-found round trip in `SubjectKeys`.** Calling `createKey` first
  would add a failed (audited) create for every existing subject's first data-key seal; net worse.
