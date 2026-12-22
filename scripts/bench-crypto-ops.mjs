#!/usr/bin/env node
/**
 * Crypto operations bench: KMS operations and subject keys against a real Postgres, and the Redis
 * broker transport against a real Redis.
 *
 *   CRYPTO_BENCH_PG_URL=postgres://... CRYPTO_BENCH_REDIS_URL=redis://... \
 *     node scripts/bench-crypto-ops.mjs --one-round
 *   CRYPTO_BENCH_PG_URL=... CRYPTO_BENCH_REDIS_URL=... \
 *     node scripts/bench-crypto-ops.mjs --compare <baseRoot> <branchRoot> --rounds 5
 *
 * Scenarios:
 *   kms-encrypt / kms-decrypt / kms-datakey — CryptoService operations (SQL statements, wall/CPU)
 *   subjects-first-seal   — SubjectKeys first seal of 50 new subjects
 *   subjects-warm         — 400 warm encrypt/decrypt operations (200 each)
 *   subjects-cold-decrypt — 50 cold decrypts after clearing the data-key cache
 *   redis-idle            — steady-state commands and BRPOPs of the serve loop over a window
 *   redis-shutdown        — time for stop() while the serve loop is parked in BRPOP
 *   redis-roundtrip       — Redis commands per request/response round trip
 *   redis-reply-ttl       — TTL of a reply key whose caller already timed out
 *
 * Deterministic counts (SQL statements, KMS calls, Redis commands via INFO commandstats) are the
 * primary evidence; wall clock / CPU is the median of interleaved rounds.
 */
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';

const scriptPath = fileURLToPath(import.meta.url);
const repoRoot = resolve(scriptPath, '..', '..');
const args = process.argv.slice(2);
const jsonOut = args.includes('--json');

function argValue(name, fallback) {
  const index = args.indexOf(name);
  return index === -1 ? fallback : args[index + 1];
}

function parseCounts(value, fallback = 1) {
  const parsed = Number.parseInt(value ?? '', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

const ROUNDS = parseCounts(argValue('--rounds', '5'), 5);
const KMS_OPS = parseCounts(argValue('--kms-ops', '60'), 60);
const SUBJECTS = parseCounts(argValue('--subjects', '50'), 50);
const WARM_OPS = parseCounts(argValue('--warm-ops', '200'), 200);
const REDIS_IDLE_MS = parseCounts(argValue('--redis-idle-ms', '2000'), 2000);
const REDIS_ROUNDTRIPS = parseCounts(argValue('--redis-roundtrips', '50'), 50);

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};
const round = (value, digits = 3) => Number(value.toFixed(digits));

async function importFrom(root, relativePath) {
  return import(pathToFileURL(join(root, relativePath)).href);
}

async function loadIoredis(root) {
  const candidates = [
    () => createRequire(join(root, 'packages/adonis/package.json')).resolve('ioredis'),
    () => createRequire('/tmp/perf-deps/package.json').resolve('ioredis'),
  ];
  for (const candidate of candidates) {
    try {
      const loaded = await import(pathToFileURL(candidate()).href);
      return loaded.default ?? loaded;
    } catch {
      // try the next location
    }
  }
  throw new Error('ioredis not found (install it in /tmp/perf-deps or the package)');
}

function makePg(root, url, counters) {
  const require = createRequire(join(root, 'packages/adonis/package.json'));
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString: url });
  const placeholders = (sql) => {
    let index = 0;
    return sql.replace(/\?/g, () => `$${++index}`);
  };
  const raw = async (sql, bindings) => {
    counters.queries += 1;
    if (sql.includes('crypto_data_keys')) counters.dataKeyQueries += 1;
    if (sql.includes('crypto_audit')) counters.auditQueries += 1;
    return pool.query(placeholders(sql), bindings ? [...bindings] : []);
  };
  const client = {
    dialect: { name: 'postgres' },
    rawQuery: raw,
    transaction: async (callback) => {
      const connection = await pool.connect();
      try {
        await connection.query('BEGIN');
        const trx = {
          dialect: { name: 'postgres' },
          rawQuery: async (sql, bindings) => {
            counters.queries += 1;
            if (sql.includes('crypto_data_keys')) counters.dataKeyQueries += 1;
            if (sql.includes('crypto_audit')) counters.auditQueries += 1;
            return connection.query(placeholders(sql), bindings ? [...bindings] : []);
          },
        };
        const result = await callback(trx);
        await connection.query('COMMIT');
        return result;
      } catch (error) {
        await connection.query('ROLLBACK');
        throw error;
      } finally {
        connection.release();
      }
    },
  };
  return { client, pool };
}

function parseCommandStats(text) {
  const stats = {};
  for (const line of String(text).split('\n')) {
    const match = /^cmdstat_([^:]+):calls=(\d+)/.exec(line.trim());
    if (match) stats[match[1]] = Number(match[2]);
  }
  return stats;
}

const FREE_COMMANDS = new Set([
  'ping',
  'info',
  'config',
  'quit',
  'auth',
  'hello',
  'select',
  'command',
  'client',
]);

function commandDelta(before, after) {
  let total = 0;
  let brpop = 0;
  for (const [command, calls] of Object.entries(after)) {
    const delta = calls - (before[command] ?? 0);
    if (delta <= 0) continue;
    if (!FREE_COMMANDS.has(command)) total += delta;
    if (command === 'brpop') brpop += delta;
  }
  return { commands: total, brpop };
}

async function commandStats(admin) {
  return parseCommandStats(await admin.info('commandstats'));
}

async function withCounters(counters, run) {
  const before = { ...counters };
  const started = performance.now();
  const cpuStart = process.cpuUsage();
  await run();
  const wallMs = performance.now() - started;
  const cpu = process.cpuUsage(cpuStart);
  return {
    wallMs,
    cpuUs: cpu.user + cpu.system,
    queries: counters.queries - before.queries,
    dataKeyQueries: counters.dataKeyQueries - before.dataKeyQueries,
    auditQueries: counters.auditQueries - before.auditQueries,
  };
}

function countedOperations(operations, calls) {
  const wrapped = {};
  for (const name of Object.keys(operations)) {
    wrapped[name] = (...callArgs) => {
      calls[name] = (calls[name] ?? 0) + 1;
      return operations[name](...callArgs);
    };
  }
  return wrapped;
}

const sumValues = (record) => Object.values(record).reduce((total, value) => total + value, 0);

async function runRound(root) {
  const pgUrl = process.env.CRYPTO_BENCH_PG_URL;
  const redisUrl = process.env.CRYPTO_BENCH_REDIS_URL;
  if (!pgUrl) throw new Error('CRYPTO_BENCH_PG_URL is required');
  if (!redisUrl) throw new Error('CRYPTO_BENCH_REDIS_URL is required');

  const index = await importFrom(root, 'packages/adonis/dist/src/index.js');
  const testing = await importFrom(root, 'packages/adonis/dist/src/testing/index.js');
  const subjectStoreModule = await importFrom(root, 'packages/adonis/dist/src/subjects/store.js');
  const subjectKeysModule = await importFrom(
    root,
    'packages/adonis/dist/src/subjects/subject_keys.js',
  );
  const Redis = await loadIoredis(root);
  const { CryptoService, LucidStore, localOperations } = index;
  const { LucidDataKeyStore } = subjectStoreModule;
  const { SubjectKeys } = subjectKeysModule;
  const { testKeyring } = testing;

  const principal = { partition: 'shop', capabilities: ['crypto:*'], actor: 'bench' };
  const counters = { queries: 0, dataKeyQueries: 0, auditQueries: 0 };
  const pg = makePg(root, pgUrl, counters);
  const admin = new Redis(redisUrl);
  const scenarios = {};

  const truncate = async () => {
    await pg.pool.query(
      'TRUNCATE crypto_keys, crypto_key_versions, crypto_audit, crypto_data_keys',
    );
  };

  const makeService = async () => {
    const store = new LucidStore(pg.client);
    await store.setup();
    return new CryptoService({ store, keyring: testKeyring() });
  };

  const makeSubjects = async () => {
    const service = await makeService();
    const store = new LucidDataKeyStore(pg.client);
    await store.setup();
    const kms = {};
    const operations = countedOperations(localOperations(service, principal), kms);
    const subjects = new SubjectKeys({
      operations,
      store,
      requireType: false,
    });
    return { service, subjects, kms };
  };

  try {
    await new LucidStore(pg.client).setup();
    await new LucidDataKeyStore(pg.client).setup();

    // 1. KMS operations on Postgres (SQL statements per operation).
    for (const [name, runOp] of [
      [
        'kms-encrypt',
        async (service) => {
          const result = await service.encrypt(principal, {
            key: 'orders',
            plaintext: 'bench-payload',
          });
          return result.ciphertext;
        },
      ],
      [
        'kms-decrypt',
        async (service, ciphertext) => {
          await service.decrypt(principal, { key: 'orders', ciphertext });
          return ciphertext;
        },
      ],
      [
        'kms-datakey',
        async (service) => {
          await service.generateDataKey(principal, { key: 'orders' });
        },
      ],
    ]) {
      await truncate();
      const service = await makeService();
      await service.createKey(principal, { name: 'orders', type: 'aes256-gcm' });
      let ciphertext = (
        await service.encrypt(principal, { key: 'orders', plaintext: 'bench-payload' })
      ).ciphertext;
      if (name === 'kms-encrypt') {
        ciphertext = (await service.encrypt(principal, { key: 'orders', plaintext: 'warm' }))
          .ciphertext;
      } else {
        await service.decrypt(principal, { key: 'orders', ciphertext });
      }
      const measured = await withCounters(counters, async () => {
        for (let op = 0; op < KMS_OPS; op += 1) {
          ciphertext = await runOp(service, ciphertext);
        }
      });
      scenarios[name] = {
        queries: round(measured.queries / KMS_OPS),
        msPerOp: round(measured.wallMs / KMS_OPS),
        cpuUsPerOp: round(measured.cpuUs / KMS_OPS, 1),
      };
    }

    // 2. Subject keys: first seal of fresh subjects.
    await truncate();
    {
      const { subjects, kms } = await makeSubjects();
      const measured = await withCounters(counters, async () => {
        for (let subject = 1; subject <= SUBJECTS; subject += 1) {
          await subjects.encrypt(subject, 'bench-payload');
        }
      });
      scenarios['subjects-first-seal'] = {
        queries: round(measured.queries / SUBJECTS),
        kmsCalls: round(sumValues(kms) / SUBJECTS),
        msPerOp: round(measured.wallMs / SUBJECTS),
        cpuUsPerOp: round(measured.cpuUs / SUBJECTS, 1),
      };
    }

    // 3. Subject keys: warm operations (cache hit, no I/O): WARM_OPS encrypts + WARM_OPS decrypts.
    await truncate();
    {
      const { subjects, kms } = await makeSubjects();
      const sealed = new Map();
      for (let subject = 1; subject <= 20; subject += 1) {
        sealed.set(subject, await subjects.encrypt(subject, 'warm'));
      }
      const kmsBefore = sumValues(kms);
      const beforeCounters = { ...counters };
      const measured = await withCounters(counters, async () => {
        for (let op = 0; op < WARM_OPS; op += 1) {
          const subject = (op % 20) + 1;
          sealed.set(subject, await subjects.encrypt(subject, 'warm'));
          await subjects.decrypt(sealed.get(subject), { anySubject: true });
        }
      });
      const totalOps = WARM_OPS * 2;
      scenarios['subjects-warm'] = {
        queries: round((counters.queries - beforeCounters.queries) / totalOps),
        kmsCalls: round((sumValues(kms) - kmsBefore) / totalOps),
        msPerOp: round(measured.wallMs / totalOps),
        cpuUsPerOp: round(measured.cpuUs / totalOps, 1),
      };
    }

    // 4. Subject keys: cold decrypts after clearing the cache.
    await truncate();
    {
      const { subjects, kms } = await makeSubjects();
      const sealed = [];
      for (let subject = 1; subject <= SUBJECTS; subject += 1) {
        sealed.push(await subjects.encrypt(subject, 'cold'));
      }
      subjects.clear();
      const kmsBefore = sumValues(kms);
      const measured = await withCounters(counters, async () => {
        for (const value of sealed) {
          await subjects.decrypt(value, { anySubject: true });
        }
      });
      scenarios['subjects-cold-decrypt'] = {
        queries: round(measured.queries / SUBJECTS),
        kmsCalls: round((sumValues(kms) - kmsBefore) / SUBJECTS),
        msPerOp: round(measured.wallMs / SUBJECTS),
        cpuUsPerOp: round(measured.cpuUs / SUBJECTS, 1),
      };
    }

    // 5. Redis transport: idle commands, shutdown latency, round trip commands, reply key TTL.
    const redis = () => new Redis(redisUrl);
    {
      const server = redis();
      const transport = index.transports.redis({ connection: server, timeoutMs: 5000 });
      const stop = await transport.serve(async () => null);
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 150));
      const before = await commandStats(admin);
      const started = performance.now();
      await new Promise((resolveDelay) => setTimeout(resolveDelay, REDIS_IDLE_MS));
      const elapsed = performance.now() - started;
      const after = await commandStats(admin);
      const delta = commandDelta(before, after);
      await stop();
      server.disconnect();
      scenarios['redis-idle'] = {
        idleCommands: round(delta.commands),
        idleBrpop: round(delta.brpop),
        idleCommandsPerSec: round(delta.commands / (elapsed / 1000), 2),
      };
    }
    {
      const server = redis();
      const transport = index.transports.redis({ connection: server, timeoutMs: 5000 });
      const stop = await transport.serve(async () => null);
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 120));
      const started = performance.now();
      await stop();
      const stopMs = performance.now() - started;
      server.disconnect();
      scenarios['redis-shutdown'] = { stopMs: round(stopMs, 1) };
    }
    {
      await admin.flushall();
      const server = redis();
      const tenant = redis();
      const serverTransport = index.transports.redis({ connection: server, timeoutMs: 5000 });
      const tenantTransport = index.transports.redis({ connection: tenant, timeoutMs: 5000 });
      const stop = await serverTransport.serve(async (message) => ({
        v: 1,
        id: message.id,
        ok: true,
        result: { ok: true },
      }));
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 80));
      const before = await commandStats(admin);
      const started = performance.now();
      const cpuStart = process.cpuUsage();
      for (let op = 0; op < REDIS_ROUNDTRIPS; op += 1) {
        await tenantTransport.request(
          {
            v: 1,
            id: `rt-${op}-${Math.random().toString(36).slice(2)}`,
            operation: 'whoami',
            input: {},
            token: 'bench',
            issuedAt: Date.now(),
          },
          5000,
        );
      }
      const wallMs = performance.now() - started;
      const cpu = process.cpuUsage(cpuStart);
      const after = await commandStats(admin);
      const delta = commandDelta(before, after);
      await stop();
      server.disconnect();
      tenant.disconnect();
      scenarios['redis-roundtrip'] = {
        commands: round(delta.commands / REDIS_ROUNDTRIPS, 2),
        msPerOp: round(wallMs / REDIS_ROUNDTRIPS),
        cpuUsPerOp: round((cpu.user + cpu.system) / REDIS_ROUNDTRIPS, 1),
      };
    }
    {
      await admin.flushall();
      const server = redis();
      const tenant = redis();
      const serverTransport = index.transports.redis({ connection: server, timeoutMs: 5000 });
      const tenantTransport = index.transports.redis({ connection: tenant, timeoutMs: 5000 });
      const stop = await serverTransport.serve(async (message) => {
        await new Promise((resolveDelay) => setTimeout(resolveDelay, 1200));
        return { v: 1, id: message.id, ok: true, result: { ok: true } };
      });
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 80));
      const id = `ttl-${Math.random().toString(36).slice(2)}`;
      try {
        await tenantTransport.request(
          {
            v: 1,
            id,
            operation: 'whoami',
            input: {},
            token: 'bench',
            issuedAt: Date.now(),
          },
          100,
        );
      } catch {
        // expected timeout
      }
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 500));
      const key = `crypto:reply:${id}`;
      const exists = await admin.exists(key);
      const ttl = await admin.ttl(key);
      await admin.del(key);
      await stop();
      server.disconnect();
      tenant.disconnect();
      scenarios['redis-reply-ttl'] = {
        leftover: round(exists),
        ttlSet: ttl > 0 ? 1 : 0,
        ttlSeconds: round(ttl, 0),
      };
    }

    return {
      driver: 'postgres+redis',
      scenarios,
    };
  } finally {
    admin.disconnect();
    await pg.pool.end();
  }
}

async function compare(baseRoot, branchRoot) {
  const base = resolve(baseRoot);
  const branch = resolve(branchRoot);
  const rounds = { base: [], branch: [] };
  for (let roundIndex = 0; roundIndex < ROUNDS; roundIndex += 1) {
    const order =
      roundIndex % 2 === 0
        ? [
            ['base', base],
            ['branch', branch],
          ]
        : [
            ['branch', branch],
            ['base', base],
          ];
    for (const [label, root] of order) {
      const raw = execFileSync(
        process.execPath,
        [scriptPath, '--one-round', '--json', '--root', root],
        {
          encoding: 'utf8',
          env: process.env,
          stdio: ['ignore', 'pipe', 'inherit'],
        },
      );
      rounds[label].push(JSON.parse(raw));
    }
  }
  const summarize = (label, name, field) => {
    const values = rounds[label].map((roundData) => roundData.scenarios[name][field]);
    return {
      median: median(values),
      min: Math.min(...values),
      max: Math.max(...values),
      values,
    };
  };
  const scenarioNames = Object.keys(rounds.base[0].scenarios);
  const summary = {
    driver: rounds.base[0].driver,
    rounds: ROUNDS,
    scenarios: {},
  };
  for (const name of scenarioNames) {
    summary.scenarios[name] = {};
    const fields = Object.keys(rounds.base[0].scenarios[name]);
    for (const field of fields) {
      const baseStats = summarize('base', name, field);
      const branchStats = summarize('branch', name, field);
      const deltaPct =
        baseStats.median === 0
          ? 0
          : ((branchStats.median - baseStats.median) / baseStats.median) * 100;
      summary.scenarios[name][field] = {
        base: baseStats,
        branch: branchStats,
        deltaPct: round(deltaPct, 1),
      };
    }
  }
  if (jsonOut) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }
  console.log(`driver=${summary.driver} rounds=${summary.rounds} (median [min–max], interleaved)`);
  for (const name of scenarioNames) {
    console.log(`\n${name}`);
    for (const field of Object.keys(summary.scenarios[name])) {
      const item = summary.scenarios[name][field];
      console.log(
        `  ${field.padEnd(18)} base ${String(round(item.base.median)).padStart(8)} [${round(item.base.min)}–${round(item.base.max)}]  branch ${String(round(item.branch.median)).padStart(8)} [${round(item.branch.min)}–${round(item.branch.max)}]  ${item.deltaPct >= 0 ? '+' : ''}${item.deltaPct}%`,
      );
    }
  }
}

const compareIndex = args.indexOf('--compare');
if (compareIndex !== -1) {
  await compare(args[compareIndex + 1], args[compareIndex + 2]);
} else {
  const root = resolve(argValue('--root', repoRoot));
  const result = await runRound(root);
  if (jsonOut) process.stdout.write(`${JSON.stringify(result)}\n`);
  else console.log(JSON.stringify(result, null, 2));
}
