import type { Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { CryptoApi } from '../../src/http/api.js';
import { memoryCrypto } from '../../src/testing/index.js';
import { sharedSecretVerifier } from '../../src/topology/verify.js';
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
  return {
    get(pattern: string, handler: Handler) {
      routes.push({ method: 'GET', pattern, handler });
      return { as: () => {} };
    },
    post(pattern: string, handler: Handler) {
      routes.push({ method: 'POST', pattern, handler });
      return {};
    },
    patch(pattern: string, handler: Handler) {
      routes.push({ method: 'PATCH', pattern, handler });
      return {};
    },
    delete(pattern: string, handler: Handler) {
      routes.push({ method: 'DELETE', pattern, handler });
      return {};
    },
  };
}

async function start() {
  const crypto = memoryCrypto();
  const api = new CryptoApi({
    service: crypto.service,
    verifyTenant: sharedSecretVerifier({ partitions: { shop: 'shop-secret' } }),
  });
  const routes: Route[] = [];
  api.register(router(routes));
  const server = await serve(routes);
  servers.push(server);
  return { base: addressOf(server), crypto };
}

const auth = {
  authorization: 'Bearer shop-secret',
  'x-crypto-app': 'shop',
  'content-type': 'application/json',
};

async function post(base: string, path: string, body: unknown) {
  const response = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

describe('HTTP API: KEM verbs', () => {
  it('serves encapsulate and decapsulate over their own routes and both batches', async () => {
    const { base } = await start();
    await post(base, '/_crypto/v1/keys', { name: 'orders', type: 'ml-kem-768' });

    const encapsulated = await post(base, '/_crypto/v1/encapsulate', { key: 'orders' });
    expect(encapsulated.status).toBe(200);
    const { ciphertext, sharedSecret } = encapsulated.body as {
      ciphertext: string;
      sharedSecret: string;
    };
    expect(ciphertext.startsWith('agora:kct1:orders:1:')).toBe(true);
    // encapsulate is stateless: the secret comes back and is never stored.
    expect(typeof sharedSecret).toBe('string');
    expect(sharedSecret.length).toBeGreaterThan(0);

    const decapsulated = await post(base, '/_crypto/v1/decapsulate', {
      key: 'orders',
      ciphertext,
    });
    expect(decapsulated.status).toBe(200);
    // Decapsulating the same ciphertext recovers the very secret encapsulate returned.
    expect(decapsulated.body).toEqual({ key: 'orders', version: 1, sharedSecret });

    const batched = await post(base, '/_crypto/v1/encapsulate/batch', {
      items: [{ key: 'orders' }, { key: 'orders' }],
    });
    expect(batched.status).toBe(200);
    const { results } = batched.body as {
      results: Array<{ key: string; sharedSecret: string }>;
    };
    expect(results).toHaveLength(2);
    // Each item is an independent encapsulation, never the same shared secret twice.
    expect(results[0]?.sharedSecret).not.toBe(results[1]?.sharedSecret);
  });

  it('routes a kw1 rewrap through toAad and keeps the destination binding', async () => {
    const { base } = await start();
    await post(base, '/_crypto/v1/keys', { name: 'legacy', type: 'aes256-gcm' });
    await post(base, '/_crypto/v1/keys', { name: 'pq', type: 'ml-kem-768' });

    const sealed = await post(base, '/_crypto/v1/encrypt', {
      key: 'legacy',
      plaintext: 'card 4242',
      aad: 'row-1',
    });
    const moved = await post(base, '/_crypto/v1/rewrap', {
      key: 'legacy',
      toKey: 'pq',
      ciphertext: (sealed.body as { ciphertext: string }).ciphertext,
      aad: 'row-1',
      toAad: 'row-2',
    });
    expect(moved.status).toBe(200);
    const movedBody = moved.body as { key: string; version: number; ciphertext: string };
    expect(movedBody.key).toBe('pq');
    expect(movedBody.ciphertext.startsWith('agora:kw1:pq:')).toBe(true);

    // `toAad` reached the service: only the rebind opens over the wire.
    const rebound = await post(base, '/_crypto/v1/decrypt', {
      key: 'pq',
      ciphertext: movedBody.ciphertext,
      aad: 'row-2',
    });
    expect(rebound.status).toBe(200);
    expect(rebound.body).toMatchObject({ plaintext: 'card 4242' });
    const stale = await post(base, '/_crypto/v1/decrypt', {
      key: 'pq',
      ciphertext: movedBody.ciphertext,
      aad: 'row-1',
    });
    expect(stale.status).toBeGreaterThanOrEqual(400);
  });

  it('refuses encapsulate on a non-KEM key instead of answering a fake secret', async () => {
    const { base } = await start();
    await post(base, '/_crypto/v1/keys', { name: 'plain', type: 'aes256-gcm' });
    const answer = await post(base, '/_crypto/v1/encapsulate', { key: 'plain' });
    expect(answer.status).toBeGreaterThanOrEqual(400);
    expect(answer.body).toMatchObject({ code: expect.any(String) });
  });
});
