import type { Server } from 'node:http';
import {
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
import { createCryptoRpc } from '../../src/transports/rpc.js';
import {
  type BaseChannelModule,
  bindTenantEndpoint,
  type ChannelRouterLike,
  type SocketChannelAck,
  type SocketClientChannelLike,
  type SocketClientLike,
  type SocketClientOptions,
  socketTransport,
} from '../../src/transports/socket.js';
import { addressOf, type Handler, serve } from '../http_harness.js';

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers
      .splice(0)
      .map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
  );
});

// The peer is a devDependency: use the real BaseChannel + onMessage decorator in the fake router.
const fakeBaseChannel = async (): Promise<BaseChannelModule> =>
  (await import('@adonisjs/socket')) as unknown as BaseChannelModule;

const matches = (pattern: string, name: string): boolean => {
  const left = pattern.split('/');
  const right = name.split('/');
  return (
    left.length === right.length &&
    left.every((part, index) => part.startsWith(':') || part === right[index])
  );
};

interface FakeChannelConstructor {
  new (): {
    $handleMessage(socket: unknown, event: string, data: unknown): Promise<unknown>;
  };
  pattern?: string;
  middlewares?: unknown;
  name: string;
}

interface FakeChannelState {
  pattern: string;
  class: FakeChannelConstructor;
  middlewares?: unknown;
}

interface FakeClientState {
  options: SocketClientOptions;
  connected: boolean;
  state: string;
  disconnects: number;
  subscribed: Set<string>;
  stateHandlers: Array<(state: string) => void>;
  client: SocketClientLike;
}

/** An in-memory `@adonisjs/socket` server + client pair: subscription, ack and state changes. */
function socketLab() {
  const channels = new Map<string, FakeChannelState>();
  const calls: Array<{ channel: string; event: string; data: unknown }> = [];
  const clients: FakeClientState[] = [];
  let failConnect: Error | null = null;
  let hangConnect = false;
  let hangSend = false;

  const findChannel = (name: string) =>
    [...channels.values()].find((channel) => matches(channel.pattern, name));

  const router: ChannelRouterLike = {
    register(channel) {
      const cls = channel as FakeChannelConstructor;
      if (!cls.pattern) throw new Error('Channel must define a static pattern');
      if (channels.has(cls.pattern)) {
        throw new Error(`Channel pattern "${cls.pattern}" is already registered`);
      }
      channels.set(cls.pattern, {
        pattern: cls.pattern,
        class: cls,
        ...(cls.middlewares !== undefined ? { middlewares: cls.middlewares } : {}),
      });
    },
    list: () =>
      [...channels.values()].map(({ pattern, class: cls }) => ({ pattern, name: cls.name })),
  };

  const invoke = async (
    channelName: string,
    event: string,
    data: unknown,
  ): Promise<SocketChannelAck> => {
    calls.push({ channel: channelName, event, data });
    const registered = findChannel(channelName);
    if (!registered) return { ok: false, error: 'Channel not found' };
    const instance = new registered.class();
    try {
      const result = await instance.$handleMessage({ id: 'fake-socket' }, event, data);
      return { ok: true, data: result };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }
  };

  const createClient = (options: SocketClientOptions): SocketClientLike => {
    const state: FakeClientState = {
      options,
      connected: false,
      state: 'disconnected',
      disconnects: 0,
      subscribed: new Set(),
      stateHandlers: [],
      client: undefined as unknown as SocketClientLike,
    };
    const setState = (next: string) => {
      state.state = next;
      state.connected = next === 'connected';
      for (const handler of [...state.stateHandlers]) handler(next);
    };
    const client: SocketClientLike = {
      get connected() {
        return state.connected;
      },
      get state() {
        return state.state;
      },
      async connect() {
        if (failConnect) throw failConnect;
        if (hangConnect) return new Promise<void>(() => {});
        setState('connected');
      },
      channel(name): SocketClientChannelLike {
        return {
          async subscribe() {
            if (!findChannel(name)) throw new Error('Channel not found');
            state.subscribed.add(name);
            return undefined;
          },
          async unsubscribe() {
            state.subscribed.delete(name);
          },
        };
      },
      disconnect() {
        state.disconnects += 1;
        setState('disconnected');
      },
      sendRequest: async (message, _timeout) => {
        if (hangSend) return new Promise<SocketChannelAck>(() => {});
        if (!state.connected) throw new Error('Socket is not connected');
        const payload = message as { channel: string; event: string; data: unknown };
        if (!state.subscribed.has(payload.channel)) {
          return { ok: false, error: 'Not subscribed' };
        }
        return invoke(payload.channel, payload.event, payload.data);
      },
      onStateChange(handler) {
        state.stateHandlers.push(handler);
        return () => {
          const at = state.stateHandlers.indexOf(handler);
          if (at >= 0) state.stateHandlers.splice(at, 1);
        };
      },
    };
    state.client = client;
    clients.push(state);
    return client;
  };

  return {
    router,
    channels,
    calls,
    clients,
    invoke,
    createClient,
    disconnectClient(state: FakeClientState) {
      state.connected = false;
      state.state = 'disconnected';
      for (const handler of [...state.stateHandlers]) handler('disconnected');
    },
    failConnectWith(error: Error | null) {
      failConnect = error;
    },
    hangConnect(value: boolean) {
      hangConnect = value;
    },
    hangSend(value: boolean) {
      hangSend = value;
    },
  };
}

const tokens: Record<string, { partition: string; capabilities: string[] }> = {
  'alpha-token': { partition: 'alpha', capabilities: ['crypto:*'] },
  'beta-token': { partition: 'beta', capabilities: ['crypto:*'] },
};
const verifyTenant = async (request: { token?: string }) => tokens[request.token ?? ''] ?? null;

function router(routes: Array<{ method: string; pattern: string; handler: Handler }>) {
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

async function controlPlane() {
  const crypto = memoryCrypto({ partition: 'alpha' });
  await crypto.service.createKey(crypto.principal, { name: 'media', type: 'aes256-gcm' });
  await crypto.service.createKey(
    { ...crypto.principal, partition: 'beta' },
    { name: 'notes', type: 'aes256-gcm' },
  );
  const api = new CryptoApi({ service: crypto.service, verifyTenant });
  const routes: Array<{ method: string; pattern: string; handler: Handler }> = [];
  api.register(router(routes));
  const server = await serve(routes);
  servers.push(server);
  return { crypto, url: `${addressOf(server)}/_crypto` };
}

const call = (id: string, overrides: Partial<TransportCallMessage> = {}): TransportCallMessage => ({
  v: TRANSPORT_MESSAGE_VERSION,
  id,
  operation: 'whoami',
  input: {},
  token: 'beta-token',
  issuedAt: Date.now(),
  ...overrides,
});

describe('socket driver', () => {
  it('serves a mixed fleet (http + socket) on one control plane and keeps partitions by token', async () => {
    const { crypto, url } = await controlPlane();
    const lab = socketLab();
    const container = {
      hasBinding: (name: string) => name === 'socket.router',
      make: async (name: string) => {
        if (name !== 'socket.router') throw new Error(`unexpected binding ${name}`);
        return lab.router;
      },
    };
    const middleware = [async (_ctx: unknown, next: () => Promise<void>) => next()];
    const stop = await serveBroker(
      socketTransport({ middleware }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
      { container },
    );
    expect(lab.channels.has('crypto/transport')).toBe(true);
    expect(lab.channels.get('crypto/transport')?.middlewares).toBe(middleware);

    // The HTTP API is still mounted next to the socket channel.
    const alpha = httpTransport({ url });
    const alphaCipher = await alpha.call<{ ciphertext: string }>({
      operation: 'encrypt',
      input: { key: 'media', plaintext: 'from http' },
      token: 'alpha-token',
    });
    expect(
      await alpha.call({
        operation: 'decrypt',
        input: { key: 'media', ciphertext: alphaCipher.ciphertext },
        token: 'alpha-token',
      }),
    ).toMatchObject({ plaintext: 'from http' });

    const betaDriver = socketTransport({ url, createClient: lab.createClient });
    bindTenantEndpoint(betaDriver, { url: 'https://ignored.example' });
    const beta = brokerTransport(betaDriver, 2000);
    const betaCipher = await beta.call<{ ciphertext: string }>({
      operation: 'encrypt',
      input: { key: 'notes', plaintext: 'from socket' },
      token: 'beta-token',
    });
    expect(
      await beta.call({
        operation: 'decrypt',
        input: { key: 'notes', ciphertext: betaCipher.ciphertext },
        token: 'beta-token',
      }),
    ).toMatchObject({ plaintext: 'from socket' });

    // Partition comes from the verified token: beta cannot touch alpha's key.
    await expect(
      beta.call({
        operation: 'decrypt',
        input: { key: 'media', ciphertext: alphaCipher.ciphertext },
        token: 'beta-token',
      }),
    ).rejects.toBeInstanceOf(TransportError);

    expect(lab.clients).toHaveLength(1);
    const options = lab.clients[0]!.options;
    expect(options.path).toBe('/socket');
    expect(options.autoReconnect).toBe(false);
    expect(new URL(options.url).searchParams.get('token')).toBe('beta-token');
    expect(lab.clients[0]!.subscribed.has('crypto/transport')).toBe(true);

    await stop();
  });

  it('binds the tenant url lazily and reuses one socket across calls', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const stop = await serveBroker(
      socketTransport({ router: lab.router, importChannel: fakeBaseChannel }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const driver = socketTransport({ createClient: lab.createClient, timeoutMs: 2000 });
    bindTenantEndpoint(driver, { url: 'https://hub.test/_crypto' });
    const beta = brokerTransport(driver, 2000);

    const first = await beta.call<{ partition: string }>({
      operation: 'whoami',
      input: {},
      token: 'beta-token',
    });
    const second = await beta.call<{ partition: string }>({
      operation: 'whoami',
      input: {},
      token: 'beta-token',
    });
    expect(first.partition).toBe('beta');
    expect(second.partition).toBe('beta');
    expect(lab.clients).toHaveLength(1);
    expect(new URL(lab.clients[0]!.options.url).origin).toBe('https://hub.test');
    driver.close();
    expect(lab.clients[0]!.disconnects).toBe(1);
    expect(lab.clients[0]!.subscribed.size).toBe(0);
    await stop();
  });

  it('verifies the token on every message, dedupes ids and dead-letters poison', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const deadLetters: Array<{ message: unknown; reason: string }> = [];
    const stop = await serveBroker(
      socketTransport({ router: lab.router, importChannel: fakeBaseChannel }),
      createCryptoRpc({ service: crypto.service, verifyTenant, dedupe: createDedupe() }),
      {
        deadLetter: async (message, reason) => {
          deadLetters.push({ message, reason });
        },
      },
    );
    const driver = socketTransport({
      url: 'https://hub.test/_crypto',
      createClient: lab.createClient,
    });
    const tenant = brokerTransport(driver, 2000);

    await expect(
      tenant.call({ operation: 'whoami', input: {}, token: 'not-a-token' }),
    ).rejects.toBeInstanceOf(TransportError);

    const first = await driver.request(call('dedupe-1'), 2000);
    expect(first).toMatchObject({ ok: true, id: 'dedupe-1' });
    const second = await driver.request(call('dedupe-1'), 2000);
    expect(second).toMatchObject({ ok: false, error: { code: 'conflict' } });

    const stale = await createCryptoRpc({ service: crypto.service, verifyTenant }).handle({
      ...call('stale-1'),
      issuedAt: Date.now() - 60 * 60 * 1000,
    });
    expect(stale).toMatchObject({ ok: false, error: { code: 'invalid' } });

    const poison = await lab.invoke('crypto/transport', 'crypto:call', { hello: 'world' });
    expect(poison).toEqual({ ok: true, data: null });
    expect(deadLetters).toHaveLength(1);
    expect(deadLetters[0]).toMatchObject({ reason: 'poison', message: { hello: 'world' } });

    const unknown = await lab.invoke('crypto/transport', 'other:event', {});
    expect(unknown).toMatchObject({ ok: false, error: /Unknown channel event/ });

    await stop();
  });

  it('reconnects with a fresh handshake token after a disconnect', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const stop = await serveBroker(
      socketTransport({ router: lab.router, importChannel: fakeBaseChannel }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const driver = socketTransport({
      url: 'https://hub.test/_crypto',
      createClient: lab.createClient,
    });
    const tenant = brokerTransport(driver, 2000);

    await tenant.call({ operation: 'whoami', input: {}, token: 'beta-token' });
    await tenant.call({ operation: 'whoami', input: {}, token: 'beta-token' });
    expect(lab.clients).toHaveLength(1);

    const first = lab.clients[0]!;
    lab.disconnectClient(first);
    await tenant.call({ operation: 'whoami', input: {}, token: 'alpha-token' });
    expect(lab.clients).toHaveLength(2);
    expect(new URL(first.options.url).searchParams.get('token')).toBe('beta-token');
    expect(new URL(lab.clients[1]!.options.url).searchParams.get('token')).toBe('alpha-token');
    expect(first.disconnects).toBeGreaterThanOrEqual(1);
    await stop();
  });

  it('supports sendWithAck when the injected client has no sendRequest', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const stop = await serveBroker(
      socketTransport({ router: lab.router, importChannel: fakeBaseChannel }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    const createClient = (options: SocketClientOptions): SocketClientLike => {
      const full = lab.createClient(options);
      return {
        connect: () => full.connect(),
        disconnect: () => full.disconnect(),
        onStateChange: full.onStateChange ? (handler) => full.onStateChange!(handler) : undefined,
        get connected() {
          return full.connected;
        },
        channel(name) {
          const channel = full.channel(name);
          return {
            subscribe: (opts) => channel.subscribe(opts),
            unsubscribe: channel.unsubscribe ? (opts) => channel.unsubscribe!(opts) : undefined,
            sendWithAck: async (event, data) => {
              const ack = await full.sendRequest!(
                { type: 'message', channel: name, event, data },
                2000,
              );
              if (!ack.ok) throw new Error(ack.error ?? 'failed');
              return ack.data;
            },
          };
        },
      };
    };
    const tenant = brokerTransport(
      socketTransport({ url: 'https://hub.test/_crypto', createClient }),
      2000,
    );
    await expect(
      tenant.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).resolves.toMatchObject({ partition: 'beta' });
    await stop();
  });

  it('honours channel, event, path, middleware and token options', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const middleware = [async (_ctx: unknown, next: () => Promise<void>) => next()];
    const stop = await serveBroker(
      socketTransport({
        router: lab.router,
        importChannel: fakeBaseChannel,
        channel: 'custom/crypto',
        event: 'custom:call',
        middleware,
      }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    expect(lab.channels.has('custom/crypto')).toBe(true);
    expect(lab.channels.get('custom/crypto')?.middlewares).toBe(middleware);

    const tenant = brokerTransport(
      socketTransport({
        url: 'https://hub.test/_crypto',
        path: '/ws',
        channel: 'custom/crypto',
        event: 'custom:call',
        token: 'fixed-handshake-token',
        createClient: lab.createClient,
      }),
      2000,
    );
    await expect(
      tenant.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).resolves.toMatchObject({ partition: 'beta' });
    const options = lab.clients[0]!.options;
    expect(options.path).toBe('/ws');
    expect(new URL(options.url).searchParams.get('token')).toBe('fixed-handshake-token');
    expect(lab.calls.at(-1)).toMatchObject({ channel: 'custom/crypto', event: 'custom:call' });
    await stop();

    // A second server on the same router cannot register the same pattern again.
    await expect(
      socketTransport({
        router: lab.router,
        importChannel: fakeBaseChannel,
        channel: 'custom/crypto',
      }).serve(async () => null),
    ).rejects.toThrow(/already registered/);
  });

  it('fails clearly on connect timeouts, missing peers and missing bindings', async () => {
    const lab = socketLab();
    lab.hangConnect(true);
    const hanging = brokerTransport(
      socketTransport({
        url: 'https://hub.test/_crypto',
        createClient: lab.createClient,
        connectTimeoutMs: 20,
      }),
      1000,
    );
    await expect(
      hanging.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).rejects.toMatchObject({ name: 'TransportError', code: 'timeout' });

    const missingClient = brokerTransport(
      socketTransport({
        url: 'https://hub.test/_crypto',
        importClient: async () => {
          throw new Error('Cannot find package @adonisjs/socket');
        },
      }),
      1000,
    );
    await expect(
      missingClient.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).rejects.toMatchObject({
      name: 'TransportError',
      code: 'unavailable',
      message: expect.stringMatching(/@adonisjs\/socket\/client|optional peer/),
    });

    const noUrl = brokerTransport(socketTransport({ createClient: lab.createClient }), 1000);
    await expect(
      noUrl.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).rejects.toMatchObject({
      name: 'TransportError',
      code: 'unavailable',
      message: expect.stringMatching(/needs a URL/),
    });

    const crypto = memoryCrypto();
    const rpc = createCryptoRpc({ service: crypto.service, verifyTenant });
    await expect(
      serveBroker(socketTransport({ importChannel: fakeBaseChannel }), rpc, {
        container: { hasBinding: () => false, make: async () => ({}) },
      }),
    ).rejects.toThrow(/@adonisjs\/socket\/provider|socket\.router/);

    const emptyRouter = {
      register() {},
      list: () => [],
    };
    await expect(
      serveBroker(
        socketTransport({
          importChannel: async () => {
            throw new Error('Cannot find package @adonisjs/socket');
          },
          router: emptyRouter,
        }),
        rpc,
      ),
    ).rejects.toThrow(/@adonisjs\/socket|optional peer/);

    await expect(
      serveBroker(
        socketTransport({
          importChannel: fakeBaseChannel,
          importDecorators: async () => {
            throw new Error('Cannot find package @adonisjs/socket/decorators');
          },
          router: emptyRouter,
        }),
        rpc,
      ),
    ).rejects.toThrow(/@adonisjs\/socket\/decorators|optional peer/);

    await expect(
      serveBroker(
        socketTransport({
          importChannel: async () => ({ BaseChannel: class {} as never }),
          importDecorators: async () => ({}) as never,
          router: emptyRouter,
        }),
        rpc,
      ),
    ).rejects.toThrow(/without an onMessage export/);
  });

  it('times out a call that never receives a reply', async () => {
    const { crypto } = await controlPlane();
    const lab = socketLab();
    const stop = await serveBroker(
      socketTransport({ router: lab.router, importChannel: fakeBaseChannel }),
      createCryptoRpc({ service: crypto.service, verifyTenant }),
    );
    lab.hangSend(true);
    const tenant = brokerTransport(
      socketTransport({
        url: 'https://hub.test/_crypto',
        createClient: lab.createClient,
        timeoutMs: 25,
      }),
      0,
    );
    const started = Date.now();
    await expect(
      tenant.call({ operation: 'whoami', input: {}, token: 'beta-token' }),
    ).rejects.toMatchObject({
      name: 'TransportError',
      code: 'timeout',
      message: expect.stringMatching(/no reply within/),
    });
    expect(Date.now() - started).toBeLessThan(1000);
    await stop();
  });

  it('rejects empty channel or event names', () => {
    expect(() => socketTransport({ channel: '  ' })).toThrow(TypeError);
    expect(() => socketTransport({ event: '' })).toThrow(TypeError);
  });
});
