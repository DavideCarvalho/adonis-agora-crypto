/**
 * The console's wire client. Same-origin only, JSON, CSRF echoed from the XSRF-TOKEN cookie, and
 * the list envelopes follow `_1x/LIST-API-SPEC.md` (`{ data, meta }`).
 *
 * The console never asks for key material or plaintext: every call here returns metadata, and
 * there is no export call at all.
 */

export type KeyType =
  | 'aes256-gcm'
  | 'x25519'
  | 'ed25519'
  | 'hmac-sha256'
  | 'ml-kem-512'
  | 'ml-kem-768'
  | 'ml-kem-1024'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87'
  | 'slh-dsa-sha2-128f'
  | 'slh-dsa-sha2-128s'
  | 'slh-dsa-sha2-192f'
  | 'slh-dsa-sha2-192s'
  | 'slh-dsa-sha2-256f'
  | 'slh-dsa-sha2-256s'
  | 'slh-dsa-shake-128f'
  | 'slh-dsa-shake-128s'
  | 'slh-dsa-shake-192f'
  | 'slh-dsa-shake-192s'
  | 'slh-dsa-shake-256f'
  | 'slh-dsa-shake-256s';

/** Types whose versions publish a public half: the classical asymmetric pair and every PQ type. */
const PUBLIC_HALF_TYPES: readonly KeyType[] = [
  'x25519',
  'ed25519',
  'ml-kem-512',
  'ml-kem-768',
  'ml-kem-1024',
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
  'slh-dsa-sha2-128f',
  'slh-dsa-sha2-128s',
  'slh-dsa-sha2-192f',
  'slh-dsa-sha2-192s',
  'slh-dsa-sha2-256f',
  'slh-dsa-sha2-256s',
  'slh-dsa-shake-128f',
  'slh-dsa-shake-128s',
  'slh-dsa-shake-192f',
  'slh-dsa-shake-192s',
  'slh-dsa-shake-256f',
  'slh-dsa-shake-256s',
];

export function hasPublicHalf(type: KeyType): boolean {
  return PUBLIC_HALF_TYPES.includes(type);
}

/** A PQ half is a raw `AKP` key; a classical one is a JWK-shaped EC entry. */
export function isPqHalf(half: PublicHalf): boolean {
  return half.kty === 'AKP';
}

/**
 * A published half. Classical keys are JWKs (`crv`); a PQ key is a raw base64url `x` with its
 * `alg` and `kty: 'AKP'`, never a JWKS entry.
 */
export interface PublicHalf {
  crv?: string;
  kty?: string;
  alg?: string;
  x: string;
  kid: string;
}

export interface KeyVersion {
  version: number;
  createdAt: string;
  createdBy: string;
  kid?: string;
  publicKey?: PublicHalf;
  status: 'latest' | 'decryptable' | 'retired';
}

export interface Key {
  partition: string;
  name: string;
  type: KeyType;
  description?: string;
  latestVersion: number;
  minDecryptionVersion: number;
  deletionAllowed: boolean;
  exportable: boolean;
  createdAt: string;
  createdBy: string;
  updatedAt?: string;
  updatedBy?: string;
  deletedAt?: string;
  versions: KeyVersion[];
}

export interface OffsetMeta {
  total: number;
  perPage: number;
  currentPage: number;
  lastPage: number;
  firstPage: number;
}

export interface Page<T> {
  data: T[];
  meta: OffsetMeta;
}

/** The cursor envelope's `meta`: no total, opaque cursors. */
export interface CursorMeta {
  nextCursor: string | null;
  prevCursor: string | null;
  hasNext: boolean;
  hasPrev: boolean;
}

export interface CursorPage<T> {
  data: T[];
  meta: CursorMeta;
}

export interface AuditRow {
  id: string;
  at: string;
  partition: string;
  key?: string;
  version?: number;
  operation: string;
  actor: string;
  clientId?: string;
  result: 'ok' | 'denied' | 'error';
  error?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface Overview {
  partition: string;
  keys: number;
  versions: number;
  operations24h: number;
  denied24h: number;
  errors24h: number;
  lastOperationAt?: string;
}

/** Another app the federated console shows (`console.federatedApps`). */
export interface FederatedAppInfo {
  id: string;
  label: string;
  mode?: 'federated' | 'control-plane';
  /** Who runs key operations on it: the app itself (`app`), or nobody from here (`none`). */
  actions?: 'app' | 'none' | 'here';
}

/** A key test: which operations ran and whether they round-tripped (no plaintext or ciphertext). */
export interface KeyTestResult {
  key: string;
  type: KeyType;
  version: number;
  ok: boolean;
  operations: string[];
}

export interface Meta {
  apps: string[];
  /** The apps of `apps` that are other apps (federated), with how they are reached. */
  federated?: FederatedAppInfo[];
  defaultPartition: string;
  topology: 'standalone' | 'control-plane';
  actor: string;
  keyTypes: KeyType[];
  capabilityLegend: string[];
  /**
   * What this viewer may do here (its `authorize` grant, `['crypto:*']` when it does not narrow).
   * Older servers omit it: then everything is offered and the server still refuses.
   */
  capabilities?: string[];
}

export interface KeyInput {
  name?: string;
  type?: KeyType;
  description?: string | null;
  deletionAllowed?: boolean;
  exportable?: boolean;
  minDecryptionVersion?: number;
  partition?: string;
}

export interface ConsoleBootstrap {
  base: string;
  api: string;
  app?: string;
  viewer?: { label: string; email?: string; role?: string };
  signOut?: { action: string; csrfToken?: string } | { href: string };
  switcher?: { endpoint: string; others: number };
  search?: { endpoint: string };
}

/** A response the console can show: the HTTP status and the API's own message. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function csrfToken(): string | undefined {
  if (typeof document === 'undefined') return undefined;
  const match = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie);
  return match?.[1] ? decodeURIComponent(match[1]) : undefined;
}

export class CryptoApi {
  readonly base: string;
  private readonly fetcher: typeof fetch;

  constructor(base: string, fetcher: typeof fetch = globalThis.fetch) {
    this.base = base;
    // `this.fetcher(...)` would call it with the instance as `this`; Chrome's `fetch` only accepts
    // the global object and throws "Illegal invocation" otherwise (Node does not care). Bind once.
    this.fetcher = fetcher.bind(globalThis);
  }

  async #request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const token = csrfToken();
    if (token !== undefined && method !== 'GET') headers['x-xsrf-token'] = token;
    const response = await this.fetcher(`${this.base}${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    if (response.status === 204) return undefined as T;
    const payload = (await response.json().catch(() => ({}))) as { error?: string };
    if (!response.ok) {
      throw new ApiError(response.status, payload.error ?? response.statusText);
    }
    return payload as T;
  }

  #query(partition: string, extra: Record<string, string | number | undefined> = {}): string {
    const query = new URLSearchParams({ partition });
    for (const [name, value] of Object.entries(extra)) {
      if (value === undefined) continue;
      query.set(name, String(value));
    }
    return query.toString();
  }

  meta(): Promise<Meta> {
    return this.#request('GET', '/meta');
  }

  overview(partition: string): Promise<Overview> {
    return this.#request('GET', `/overview?${this.#query(partition)}`);
  }

  keys(
    partition: string,
    options: { search?: string; page?: number; size?: number; sort?: string } = {},
  ): Promise<Page<Key>> {
    return this.#request(
      'GET',
      `/keys?${this.#query(partition, {
        page: options.page ?? 1,
        size: options.size ?? 50,
        sort: options.sort ?? 'name',
        search: options.search,
      })}`,
    );
  }

  key(partition: string, name: string): Promise<Key> {
    return this.#request('GET', `/keys/${encodeURIComponent(name)}?${this.#query(partition)}`);
  }

  createKey(partition: string, input: KeyInput): Promise<Key> {
    return this.#request('POST', `/keys?${this.#query(partition)}`, input);
  }

  rotateKey(partition: string, name: string): Promise<Key> {
    return this.#request(
      'POST',
      `/keys/${encodeURIComponent(name)}/rotate?${this.#query(partition)}`,
      {},
    );
  }

  updateKey(partition: string, name: string, input: KeyInput): Promise<Key> {
    return this.#request(
      'PATCH',
      `/keys/${encodeURIComponent(name)}?${this.#query(partition)}`,
      input,
    );
  }

  /** Run a key once with a random probe (encrypt + decrypt, sign + verify, or HMAC). */
  testKey(partition: string, name: string): Promise<KeyTestResult> {
    return this.#request(
      'POST',
      `/keys/${encodeURIComponent(name)}/test?${this.#query(partition)}`,
      {},
    );
  }

  deleteKey(partition: string, name: string): Promise<{ key: string; deleted: boolean }> {
    return this.#request('DELETE', `/keys/${encodeURIComponent(name)}?${this.#query(partition)}`);
  }

  /** The audit trail by cursor: hand `meta.nextCursor` back as `after`. No total. */
  audit(
    partition: string,
    options: {
      after?: string;
      size?: number;
      key?: string;
      operation?: string;
      result?: string;
    } = {},
  ): Promise<CursorPage<AuditRow>> {
    return this.#request(
      'GET',
      `/audit?${this.#query(partition, {
        first: options.size ?? 50,
        after: options.after,
        sort: '-at',
        'filter[key]': options.key,
        'filter[operation]': options.operation,
        'filter[result]': options.result,
      })}`,
    );
  }
}

/** The JSON data block the crypto server injects into `index.html`. */
export function readBootstrap(elementId = 'crypto-dashboard-config'): ConsoleBootstrap | null {
  if (typeof document === 'undefined') return null;
  const element = document.getElementById(elementId);
  if (element === null) return null;
  try {
    const parsed = JSON.parse(element.textContent ?? '') as Partial<ConsoleBootstrap>;
    if (typeof parsed.base !== 'string' || typeof parsed.api !== 'string') return null;
    return parsed as ConsoleBootstrap;
  } catch {
    return null;
  }
}
