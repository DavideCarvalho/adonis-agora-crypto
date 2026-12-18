import {
  resolveTenantToken,
  ServerUrl,
  type ServerUrlSource,
  type TenantTokenSource,
  type TransportCallMessage,
  TransportError,
  type TransportReplyMessage,
} from '@adonis-agora/crypto-core';
import type { BrokerDriver, BrokerServeOptions } from './broker.js';

/** The slice of `@adonisjs/socket`'s `ChannelRouter` needed to register a channel. */
export interface ChannelRouterLike {
  register(channel: unknown): void;
  list(): Array<{ pattern: string; name?: string; options?: unknown }>;
}

/** The slice of `@adonisjs/socket`'s `BaseChannel` used to build the call channel class. */
export interface BaseChannelModule {
  BaseChannel: new (...args: never[]) => object;
  SocketResponseError?: new (message: string) => Error;
}

/** The slice of `@adonisjs/socket/decorators` needed to bind the call event. */
export interface SocketDecoratorsModule {
  onMessage(
    event: string,
  ): (target: object, propertyKey: string, descriptor: PropertyDescriptor) => void;
}

/** The channel returned by the socket client's `channel(name)`. */
export interface SocketClientChannelLike {
  subscribe(options?: { timeout?: number }): Promise<unknown>;
  unsubscribe?(options?: { timeout?: number }): Promise<unknown>;
  sendWithAck?(event: string, data?: unknown): Promise<unknown>;
}

/** The client-to-server ack shape (`@adonisjs/socket`'s `ChannelAck`). */
export interface SocketChannelAck {
  ok: boolean;
  data?: unknown;
  error?: string;
}

export interface SocketClientLike {
  connect(): Promise<void>;
  channel(name: string): SocketClientChannelLike;
  disconnect(): void;
  /** Raw request/reply, with a timeout (`Socket.sendRequest`). Preferred over `sendWithAck`. */
  sendRequest?(message: unknown, timeout?: number): Promise<SocketChannelAck>;
  onStateChange?(handler: (state: string) => void): (() => void) | undefined;
  readonly connected?: boolean;
  readonly state?: string;
}

export interface SocketClientOptions {
  url: string;
  path: string;
  autoReconnect: boolean;
  reconnectDelay: number;
  reconnectMaxDelay: number;
}

export interface SocketClientModule {
  Socket: new (options: SocketClientOptions) => SocketClientLike;
}

/** Where the tenant resolves the control-plane URL and token from (provided by the provider). */
export interface TenantSocketEndpoint {
  url: ServerUrlSource;
  token?: TenantTokenSource;
}

export interface SocketBrokerDriver extends BrokerDriver {
  /** The provider hands over the tenant's resolved URL/token when the config left them out. */
  bindTenant(endpoint: TenantSocketEndpoint): void;
  /** Disconnects the tenant's socket (the provider calls it on shutdown). */
  close(): void;
}

export interface SocketTransportOptions {
  /**
   * The control plane's base URL (`https://crypto.example.com/_crypto`), or a lazy source. The
   * socket origin is derived from it and `path` replaces its pathname. Default: the tenant's
   * resolved `tenant.url`.
   */
  url?: ServerUrlSource;
  /** WebSocket path on the control plane. Default `/socket` (the `@adonisjs/socket` default). */
  path?: string;
  /** Channel name. Default `crypto/transport`. */
  channel?: string;
  /** Event the call travels on. Default `crypto:call`. */
  event?: string;
  /** Channel middlewares (`static middlewares` on the registered control-plane channel class). */
  middleware?: unknown[];
  /** Bearer token for the WebSocket handshake (`?token=…`); default: each call's envelope token. */
  token?: TenantTokenSource;
  /** How long a call waits for its reply. Default 10s. */
  timeoutMs?: number;
  /** How long the connect + channel subscribe may take. Default 5s. */
  connectTimeoutMs?: number;
  /** Server injection (tests/custom): the `'socket.router'` binding. */
  router?: ChannelRouterLike;
  /** Server injection: overrides the lazy `@adonisjs/socket` (BaseChannel) import. */
  importChannel?: () => Promise<BaseChannelModule>;
  /** Server injection: overrides the lazy `@adonisjs/socket/decorators` (onMessage) import. */
  importDecorators?: () => Promise<SocketDecoratorsModule>;
  /** Tenant injection (tests/custom): builds the socket client. */
  createClient?: (options: SocketClientOptions) => SocketClientLike | Promise<SocketClientLike>;
  /** Tenant injection: overrides the lazy `@adonisjs/socket/client` import. */
  importClient?: () => Promise<SocketClientModule>;
}

// Non-literal specifiers on purpose: `@adonisjs/socket` is an optional peer, loaded only when this
// driver is selected. A literal import would fail this package's `tsc` without the peer.
const SOCKET_PACKAGE = '@adonisjs/socket';
const SOCKET_DECORATORS = '@adonisjs/socket/decorators';
const SOCKET_CLIENT = '@adonisjs/socket/client';

const defaultImportChannel = (): Promise<BaseChannelModule> =>
  import(SOCKET_PACKAGE) as Promise<BaseChannelModule>;
const defaultImportDecorators = (): Promise<SocketDecoratorsModule> =>
  import(SOCKET_DECORATORS) as Promise<SocketDecoratorsModule>;
const defaultImportClient = (): Promise<SocketClientModule> =>
  import(SOCKET_CLIENT) as Promise<SocketClientModule>;

const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : String(error ?? 'unknown error');

const bindingMissing = (name: string) =>
  new Error(
    `[@adonis-agora/crypto] transports.socket needs the '${name}' binding: register and start @adonisjs/socket/provider (config/socket.ts) on this control plane`,
  );

const normalizePath = (path: string) => (path.startsWith('/') ? path : `/${path}`);

const withTimeout = <T>(promise: Promise<T>, ms: number, onTimeout: () => Error): Promise<T> => {
  if (!(ms > 0)) return Promise.reject(onTimeout());
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(onTimeout()), ms);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
};

/**
 * Binds the tenant's resolved URL and token source to a driver that needs them (the socket
 * transport, whose config is written before authkit-client's discovery exists). Other drivers
 * ignore it.
 */
export function bindTenantEndpoint(value: unknown, endpoint: TenantSocketEndpoint): void {
  const bind = (value as { bindTenant?: (endpoint: TenantSocketEndpoint) => void }).bindTenant;
  if (typeof bind === 'function') bind.call(value, endpoint);
}

/**
 * `transports.socket()` — the call channel over an `@adonisjs/socket` v1 channel.
 *
 * The tenant opens a socket client, subscribes to the channel and sends each call envelope with
 * `sendRequest` (the server handler's return value is `{ ok: true, data }`/`{ ok: false, error }`);
 * the control plane registers a channel class whose `@onMessage` handler runs the same verify →
 * dedupe → run path as HTTP and every other broker. The envelope still carries the token and
 * `verifyTenant` reads it on every message — the WebSocket handshake's `?token=` is only for
 * `@adonisjs/socket`'s own `websocket.authenticate` hook when configured.
 *
 * Optional peer on both sides: `@adonisjs/socket` (loaded lazily when this driver is selected; the
 * control plane must register `@adonisjs/socket/provider`).
 */
export function socketTransport(options: SocketTransportOptions = {}): SocketBrokerDriver {
  const channelName = options.channel ?? 'crypto/transport';
  const callEvent = options.event ?? 'crypto:call';
  const timeoutMs = options.timeoutMs ?? 10_000;
  const connectTimeoutMs = options.connectTimeoutMs ?? 5_000;
  const path = normalizePath(options.path ?? '/socket');
  if (channelName.trim() === '') throw new TypeError('crypto: transports.socket needs a channel');
  if (callEvent.trim() === '') throw new TypeError('crypto: transports.socket needs an event');

  let endpoint: TenantSocketEndpoint | undefined;
  let url: ServerUrl | undefined =
    options.url !== undefined ? new ServerUrl(options.url) : undefined;
  let serverModule: BaseChannelModule | undefined;
  let decoratorsModule: SocketDecoratorsModule | undefined;

  interface Connection {
    client: SocketClientLike;
    channel: SocketClientChannelLike;
    offState?: (() => void) | undefined;
    state: string;
  }

  let current: Connection | undefined;
  let connecting: Promise<Connection> | undefined;

  const disposeConnection = (connection: Connection) => {
    if (current === connection) current = undefined;
    try {
      connection.offState?.();
    } catch {
      // best effort
    }
    try {
      void Promise.resolve(connection.channel.unsubscribe?.({ timeout: 100 })).catch(() => {});
    } catch {
      // best effort
    }
    try {
      connection.client.disconnect();
    } catch {
      // best effort
    }
  };

  const resolveUrl = (): ServerUrl => {
    if (!url) {
      if (!endpoint) {
        throw new TransportError(
          'unavailable',
          '[@adonis-agora/crypto] transports.socket needs a URL (set transports.socket({ url }) or tenant.url)',
        );
      }
      url = new ServerUrl(endpoint.url);
    }
    return url;
  };

  const createSocketClient = async (socketUrl: string): Promise<SocketClientLike> => {
    if (options.createClient) {
      try {
        return await options.createClient({
          url: socketUrl,
          path,
          autoReconnect: false,
          reconnectDelay: 250,
          reconnectMaxDelay: 5_000,
        });
      } catch (error) {
        if (error instanceof TransportError) throw error;
        throw new TransportError(
          'unavailable',
          `[@adonis-agora/crypto] transports.socket could not create the socket client: ${errorMessage(error)}`,
        );
      }
    }
    let loaded: SocketClientModule;
    try {
      loaded = await (options.importClient ?? defaultImportClient)();
    } catch (error) {
      throw new TransportError(
        'unavailable',
        `[@adonis-agora/crypto] transports.socket could not load @adonisjs/socket/client (is the optional peer installed?): ${errorMessage(error)}`,
      );
    }
    if (typeof loaded?.Socket !== 'function') {
      throw new TransportError(
        'unavailable',
        '[@adonis-agora/crypto] transports.socket loaded @adonisjs/socket/client without a Socket export',
      );
    }
    return new loaded.Socket({
      url: socketUrl,
      path,
      autoReconnect: false,
      reconnectDelay: 250,
      reconnectMaxDelay: 5_000,
    });
  };

  const connectOnce = async (token: string, deadline: number): Promise<Connection> => {
    const remaining = () => Math.max(1, deadline - Date.now());
    const resolved = await resolveUrl()
      .resolve()
      .catch((error: unknown) => {
        throw new TransportError(
          'unavailable',
          `[@adonis-agora/crypto] transports.socket could not resolve the control plane url: ${errorMessage(error)}`,
        );
      });
    const tokenSource = options.token ?? endpoint?.token;
    let handshakeToken = token;
    if (tokenSource !== undefined) {
      try {
        handshakeToken = await resolveTenantToken(tokenSource).get();
      } catch (error) {
        throw new TransportError(
          'unavailable',
          `[@adonis-agora/crypto] transports.socket could not resolve the tenant token: ${errorMessage(error)}`,
        );
      }
    }
    let socketUrl: string;
    try {
      const parsed = new URL(resolved);
      if (handshakeToken !== '') parsed.searchParams.set('token', handshakeToken);
      socketUrl = parsed.toString();
    } catch (error) {
      throw new TransportError(
        'unavailable',
        `[@adonis-agora/crypto] transports.socket has an invalid URL "${resolved}" (${errorMessage(error)})`,
      );
    }

    let client: SocketClientLike | undefined;
    let channel: SocketClientChannelLike | undefined;
    const cleanup = () => {
      try {
        void Promise.resolve(channel?.unsubscribe?.({ timeout: 100 })).catch(() => {});
      } catch {
        // best effort
      }
      try {
        client?.disconnect();
      } catch {
        // best effort
      }
    };

    try {
      const createBudget = Math.min(connectTimeoutMs, remaining());
      client = await withTimeout(
        createSocketClient(socketUrl),
        createBudget,
        () =>
          new TransportError(
            'timeout',
            `[@adonis-agora/crypto] socket client creation timed out after ${createBudget}ms`,
          ),
      );
      const connectBudget = Math.min(connectTimeoutMs, remaining());
      await withTimeout(
        Promise.resolve(client.connect()),
        connectBudget,
        () =>
          new TransportError(
            'timeout',
            `[@adonis-agora/crypto] socket connect timed out after ${connectBudget}ms`,
          ),
      );
      channel = client.channel(channelName);
      const subscribeBudget = Math.min(connectTimeoutMs, remaining());
      await withTimeout(
        Promise.resolve(channel.subscribe({ timeout: subscribeBudget })),
        subscribeBudget,
        () =>
          new TransportError(
            'timeout',
            `[@adonis-agora/crypto] socket subscribe timed out after ${subscribeBudget}ms`,
          ),
      );
      const connection: Connection = { client, channel, state: 'connected' };
      const offState = client.onStateChange?.((state) => {
        connection.state = state;
      });
      if (typeof offState === 'function') connection.offState = offState;
      current = connection;
      return connection;
    } catch (error) {
      cleanup();
      if (error instanceof TransportError) throw error;
      throw new TransportError(
        'unavailable',
        `[@adonis-agora/crypto] socket could not connect to ${resolved}: ${errorMessage(error)}`,
      );
    }
  };

  const ensureConnection = async (token: string, deadline: number): Promise<Connection> => {
    const existing = current;
    if (existing && existing.state !== 'disconnected' && existing.client.connected !== false) {
      return existing;
    }
    if (existing) disposeConnection(existing);
    if (connecting) return connecting;
    const pending = connectOnce(token, deadline);
    connecting = pending;
    try {
      return await pending;
    } finally {
      if (connecting === pending) connecting = undefined;
    }
  };

  const mapSendError = (error: unknown, budget: number, connection: Connection): TransportError => {
    if (error instanceof TransportError) return error;
    const message = errorMessage(error);
    if (/timed? ?out/i.test(message)) {
      return new TransportError('timeout', `no reply within ${budget}ms`);
    }
    if (/not connected|disconnected|connection (failed|closed)|socket closed/i.test(message)) {
      connection.state = 'disconnected';
    }
    return new TransportError('unavailable', message);
  };

  const loadServerModules = async (): Promise<{
    BaseChannel: BaseChannelModule['BaseChannel'];
    onMessage: SocketDecoratorsModule['onMessage'];
  }> => {
    if (!serverModule) {
      let loaded: BaseChannelModule;
      try {
        loaded = await (options.importChannel ?? defaultImportChannel)();
      } catch (error) {
        throw new Error(
          `[@adonis-agora/crypto] transports.socket could not load @adonisjs/socket (is the optional peer installed?): ${errorMessage(error)}`,
          { cause: error },
        );
      }
      if (typeof loaded?.BaseChannel !== 'function') {
        throw new Error(
          '[@adonis-agora/crypto] transports.socket loaded @adonisjs/socket without a BaseChannel export',
        );
      }
      serverModule = loaded;
    }
    if (!decoratorsModule) {
      let loaded: SocketDecoratorsModule;
      try {
        loaded = await (options.importDecorators ?? defaultImportDecorators)();
      } catch (error) {
        throw new Error(
          `[@adonis-agora/crypto] transports.socket could not load @adonisjs/socket/decorators (is the optional peer installed?): ${errorMessage(error)}`,
          { cause: error },
        );
      }
      if (typeof loaded?.onMessage !== 'function') {
        throw new Error(
          '[@adonis-agora/crypto] transports.socket loaded @adonisjs/socket/decorators without an onMessage export',
        );
      }
      decoratorsModule = loaded;
    }
    return { BaseChannel: serverModule.BaseChannel, onMessage: decoratorsModule.onMessage };
  };

  const resolveRouter = async (serve: BrokerServeOptions): Promise<ChannelRouterLike> => {
    if (options.router) return options.router;
    const container = serve.container;
    if (!container) throw bindingMissing('socket.router');
    if (typeof container.hasBinding === 'function' && !container.hasBinding('socket.router')) {
      throw bindingMissing('socket.router');
    }
    try {
      return (await container.make('socket.router')) as ChannelRouterLike;
    } catch (error) {
      throw new Error(
        `[@adonis-agora/crypto] transports.socket could not resolve 'socket.router' (${errorMessage(error)}): register and start @adonisjs/socket/provider (config/socket.ts)`,
        { cause: error },
      );
    }
  };

  return {
    name: 'socket',

    bindTenant(next: TenantSocketEndpoint): void {
      endpoint = next;
      if (options.url === undefined) url = undefined;
    },

    close(): void {
      const existing = current;
      if (existing) disposeConnection(existing);
    },

    async request(message: TransportCallMessage, timeout: number): Promise<TransportReplyMessage> {
      const budget = timeout > 0 ? timeout : timeoutMs;
      const deadline = Date.now() + budget;
      const remaining = () => Math.max(1, deadline - Date.now());
      let connection: Connection;
      try {
        connection = await ensureConnection(message.token, deadline);
      } catch (error) {
        if (error instanceof TransportError) throw error;
        throw new TransportError('unavailable', errorMessage(error));
      }

      const payload = {
        type: 'message',
        channel: channelName,
        event: callEvent,
        data: message,
      };
      const send = async (): Promise<TransportReplyMessage> => {
        let ack: SocketChannelAck;
        try {
          if (typeof connection.client.sendRequest === 'function') {
            ack = await connection.client.sendRequest(payload, remaining());
          } else if (typeof connection.channel.sendWithAck === 'function') {
            ack = { ok: true, data: await connection.channel.sendWithAck(callEvent, message) };
          } else {
            throw new TransportError(
              'unavailable',
              '[@adonis-agora/crypto] the socket client cannot send a call (no sendRequest or sendWithAck)',
            );
          }
        } catch (error) {
          throw mapSendError(error, budget, connection);
        }
        if (!ack || typeof ack !== 'object' || ack.ok !== true) {
          throw new TransportError(
            'unavailable',
            typeof ack?.error === 'string' && ack.error !== ''
              ? ack.error
              : '[@adonis-agora/crypto] the socket server refused the call',
          );
        }
        const reply = ack.data;
        if (typeof reply !== 'object' || reply === null) {
          throw new TransportError('malformed', 'the socket returned no reply');
        }
        return reply as TransportReplyMessage;
      };

      return withTimeout(
        send(),
        remaining(),
        () => new TransportError('timeout', `no reply within ${budget}ms`),
      );
    },

    async serve(handler, serve = {}) {
      const router = await resolveRouter(serve);
      const existing = typeof router.list === 'function' ? router.list() : [];
      if (existing.some((channel) => channel.pattern === channelName)) {
        throw new Error(
          `[@adonis-agora/crypto] transports.socket channel "${channelName}" is already registered on the socket router`,
        );
      }
      const { BaseChannel, onMessage } = await loadServerModules();
      let running = true;

      class CryptoTransportChannel extends BaseChannel {
        static pattern = channelName;
        static middlewares = options.middleware;
        async handleCall(_socket: unknown, data: unknown): Promise<unknown> {
          if (!running) return null;
          return handler(data);
        }
      }
      if (!options.middleware?.length) {
        delete (CryptoTransportChannel as { middlewares?: unknown }).middlewares;
      }
      const descriptor = Object.getOwnPropertyDescriptor(
        CryptoTransportChannel.prototype,
        'handleCall',
      );
      if (!descriptor) throw new Error('crypto: could not bind the socket channel handler');
      onMessage(callEvent)(CryptoTransportChannel.prototype, 'handleCall', descriptor);
      try {
        router.register(CryptoTransportChannel);
      } catch (error) {
        if (!errorMessage(error).includes('already registered')) throw error;
        throw new Error(
          `[@adonis-agora/crypto] transports.socket channel "${channelName}" is already registered on the socket router`,
          { cause: error },
        );
      }
      return async () => {
        running = false;
      };
    },
  };
}
