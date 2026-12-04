import { createServer } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { createCryptoClient } from '../src/client.js';

const servers: ReturnType<typeof createServer>[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) await new Promise<void>((r) => server.close(() => r()));
});

/** Records what the client posted and answers with a plausible envelope for any verb. */
function fakeServer() {
  const seen: Array<{ path: string; body: unknown }> = [];
  const server = createServer((request, response) => {
    let text = '';
    request.on('data', (chunk) => {
      text += String(chunk);
    });
    request.on('end', () => {
      seen.push({ path: request.url ?? '', body: text ? JSON.parse(text) : undefined });
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(
        JSON.stringify({
          key: 'orders',
          version: 1,
          ciphertext: 'agora:kct1:orders:1:Y3Q',
          sharedSecret: 'c2VjcmV0',
          results: [],
        }),
      );
    });
  });
  servers.push(server);
  return {
    seen,
    listen: () =>
      new Promise<number>((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve((server.address() as { port: number }).port));
      }),
  };
}

describe('typed client: KEM verbs', () => {
  it('posts encapsulate, decapsulate and both batches to their own paths', async () => {
    const fake = fakeServer();
    const port = await fake.listen();
    const client = createCryptoClient({
      url: `http://127.0.0.1:${port}/_crypto`,
      partition: 'shop',
      token: 't',
      fetch,
      retries: 0,
    });

    expect(await client.encapsulate({ key: 'orders' })).toMatchObject({ key: 'orders' });
    expect(
      await client.decapsulate({ key: 'orders', ciphertext: 'agora:kct1:orders:1:Y3Q' }),
    ).toMatchObject({ sharedSecret: 'c2VjcmV0' });
    await client.encapsulateBatch([{ key: 'orders' }]);
    await client.decapsulateBatch([{ key: 'orders', ciphertext: 'agora:kct1:orders:1:Y3Q' }]);

    expect(fake.seen.map((entry) => entry.path)).toEqual([
      '/_crypto/v1/encapsulate',
      '/_crypto/v1/decapsulate',
      '/_crypto/v1/encapsulate/batch',
      '/_crypto/v1/decapsulate/batch',
    ]);
    // A batch wraps its inputs in `items`, exactly like the other batch verbs.
    expect(fake.seen[2]?.body).toEqual({ items: [{ key: 'orders' }] });
    // The single verbs post the input object unchanged: aad/ciphertext must not be reshaped.
    expect(fake.seen[1]?.body).toEqual({
      key: 'orders',
      ciphertext: 'agora:kct1:orders:1:Y3Q',
    });
  });
});
