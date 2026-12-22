import { createHmac, randomUUID } from 'node:crypto';
import {
  ASYMMETRIC_KEY_TYPES,
  type BatchResult,
  CRYPTO_AUDIT_OPERATIONS,
  type CreateKeyInput,
  type CryptoAuditOperation,
  type CryptoAuditRecord,
  CryptoError,
  type CryptoKeyType,
  type CryptoKeyVersionView,
  type CryptoKeyView,
  type CryptoOverview,
  type CursorPage,
  capabilityAllows,
  cryptoScope,
  type DataKeyInput,
  type DataKeyResult,
  type DecapsulateInput,
  type DecapsulateResult,
  type DecryptInput,
  type DecryptResult,
  ENCRYPTION_KEY_TYPES,
  type EncapsulateInput,
  type EncapsulateResult,
  type EncryptInput,
  type EncryptResult,
  type ExportKeyResult,
  type HasKeyResult,
  type HmacInput,
  type HmacResult,
  isCryptoKeyType,
  isKemKeyType,
  isPqSigningKeyType,
  isValidKeyName,
  KEM_KEY_TYPES,
  type KeyPolicyInput,
  type OffsetPage,
  type PublicJwk,
  type PublicKeyResult,
  type RewrapInput,
  type RewrapResult,
  SIGNING_KEY_TYPES,
  type SignInput,
  type SignResult,
  type StoredPublicKey,
  sealScope,
  type VerifyInput,
  type VerifyResult,
  type Whoami,
} from '@adonis-agora/crypto-core';
import { decodeCursor, encodeCursor } from '@adonis-agora/filter';
import {
  type JwkSource,
  type Keyring,
  sign as kitSign,
  verify as kitVerify,
  openWith,
  sealedToKid,
  sealTo,
} from '../crypto-kit/index.js';
import { cryptoEventFor, emitCrypto, errorCodeOf } from '../diagnostics.js';
import type {
  AuditFilters,
  AuditPageQuery,
  AuditPosition,
  CryptoKeyRecord,
  CryptoKeyVersionRecord,
  CryptoStore,
  KeyVersionLookup,
} from '../store/store.js';
import { openAead, readCiphertext, sealAead } from './ciphertext.js';
import {
  exportableMaterial,
  generateMaterial,
  type KeyMaterial,
  openMaterial,
  publicJwkOf,
  sealMaterial,
  symmetricKeyOf,
} from './material.js';
import {
  buildKct,
  buildKw,
  buildSig2,
  readKct,
  readKw,
  readSig2,
  unwrapKem,
  wrapKem,
} from './pq_wire.js';
import { decapsulatePq, encapsulatePq, kemAeadKey, signPqAsync, verifyPqAsync } from './pqc.js';

/** Who is asking: derived from a verified token, never from the request body. */
export interface CryptoPrincipal {
  /** The app (partition). The ONLY source of the app a call may touch. */
  partition: string;
  /** `crypto:encrypt:<key>`, `crypto:keys:read`, `crypto:*`, … */
  capabilities: string[];
  /** `actor ?? sub`: a person, a service client, `cli:<user>`, `mcp:<id>`. */
  actor: string;
  clientId?: string;
}

export interface CryptoServiceOptions {
  store: CryptoStore;
  /** The root keyring: what seals key material at rest. */
  keyring: Keyring;
  /** Clock, so tests can pin timestamps. */
  now?: () => string;
  /** Audit id, so tests can pin them. */
  id?: () => string;
  /** Batch ceiling. Default `100`. */
  maxBatchSize?: number;
  /**
   * Sealing for another partition creates a missing `console-*` key there (`aes256-gcm`) instead
   * of answering 404, so separate apps coordinate their console keys by themselves. Default `true`.
   */
  sealProvisioning?: boolean;
}

/** The keys a seal may create in the target partition (the Agora console keys, `console-<lib>`). */
const SEAL_PROVISIONED_PREFIX = 'console-';

/** Largest value a Postgres `integer` version column accepts; beyond it the validation error wins. */
const MAX_INT4 = 2_147_483_647;

/** Lookup for a version the service will validate itself; a value that cannot be a column value is omitted. */
function versionLookup(version: unknown): KeyVersionLookup | undefined {
  return typeof version === 'number' &&
    Number.isInteger(version) &&
    version >= 1 &&
    version <= MAX_INT4
    ? { version }
    : undefined;
}

/** The version or kid a ciphertext names, parsed tentatively so the key + version read is one query. */
function ciphertextLookup(ciphertext: unknown): KeyVersionLookup | undefined {
  const kid = typeof ciphertext === 'string' ? sealedToKid(ciphertext) : undefined;
  if (kid !== undefined) return { kid };
  const parsed = readCiphertext(ciphertext);
  if (parsed) return { version: parsed.version };
  try {
    return { version: readKw(ciphertext).version };
  } catch {
    return undefined;
  }
}

interface KeyVersionRead {
  record: CryptoKeyRecord;
  /** The version the combined read selected, or null when no row matched. Undefined on fallback. */
  version: CryptoKeyVersionRecord | null;
  /** True when the store answered key + version in one read (`keyWithVersion`). */
  combined: boolean;
}

export interface ListKeysQuery {
  page: number;
  size: number;
  search?: string;
  sort?: { field: 'name' | 'createdAt' | 'updatedAt'; direction: 'asc' | 'desc' };
}

export interface AuditListQuery {
  page: number;
  size: number;
  sort?: 'asc' | 'desc';
  filters?: AuditFilters;
}

/** {@link CryptoService.auditCursor}: keyset paging, no total. */
export interface AuditCursorQuery {
  size: number;
  /** Opaque cursor from `meta.nextCursor`: the page after it. Wins over `before`. */
  after?: string;
  /** Opaque cursor from `meta.prevCursor`: the page before it. */
  before?: string;
  sort?: 'asc' | 'desc';
  filters?: AuditFilters;
}

function positionOf(cursor: string): AuditPosition {
  const values = decodeCursor(cursor);
  if (
    values === null ||
    values.length !== 2 ||
    typeof values[0] !== 'string' ||
    typeof values[1] !== 'string'
  ) {
    throw new CryptoError('invalid', 'crypto: invalid cursor');
  }
  return { at: values[0], id: values[1] };
}

const cursorOf = (row: CryptoAuditRecord) => encodeCursor([row.at, row.id]);

const MAX_AAD = 512;
const MAX_CONTEXT = 200;
const MAX_PLAINTEXT = 64 * 1024;
/** Signature batches are sequential and PQ signatures are seconds each, so cap them tighter. */
const MAX_SIGN_BATCH = 10;

function assertString(value: unknown, name: string): string {
  if (typeof value !== 'string')
    throw new CryptoError('invalid', `crypto: ${name} must be a string`);
  return value;
}

function assertAad(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new CryptoError('invalid', 'crypto: aad must be a string');
  if (value.length > MAX_AAD) {
    throw new CryptoError('invalid', `crypto: aad is longer than ${MAX_AAD} characters`);
  }
  return value;
}

/**
 * The `context` an operation carries into the audit trail (`user:42`, `grant:7`, `boot`). It is not
 * encrypted: it must never be the plaintext or a secret.
 */
function assertContext(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string')
    throw new CryptoError('invalid', 'crypto: context must be a string');
  if (value.length > MAX_CONTEXT) {
    throw new CryptoError('invalid', `crypto: context is longer than ${MAX_CONTEXT} characters`);
  }
  if (/\p{Cc}/u.test(value)) {
    throw new CryptoError('invalid', 'crypto: context must not contain control characters');
  }
  return value;
}

function assertPlaintext(value: unknown): string {
  const text = assertString(value, 'plaintext');
  if (text.length > MAX_PLAINTEXT) {
    throw new CryptoError('too_large', `crypto: plaintext is longer than ${MAX_PLAINTEXT} bytes`);
  }
  return text;
}

function bytesOf(message: unknown, encoding: unknown): Buffer {
  const text = assertString(message, 'message');
  if (encoding === undefined || encoding === 'utf8') return Buffer.from(text, 'utf8');
  if (encoding !== 'base64url') {
    throw new CryptoError('invalid', "crypto: encoding must be 'utf8' or 'base64url'");
  }
  if (!/^[A-Za-z0-9_-]*$/.test(text)) {
    throw new CryptoError('invalid', 'crypto: message is not base64url');
  }
  const bytes = Buffer.from(text, 'base64url');
  if (bytes.toString('base64url') !== text) {
    throw new CryptoError('invalid', 'crypto: message is not canonical base64url');
  }
  return bytes;
}

function newAuditId(): string {
  return randomUUID();
}

/**
 * Runs one native PQ primitive and normalizes its failures. The adapter throws `TypeError` for
 * unreadable keys/bytes and Node throws for a bad ciphertext; neither may escape the service as an
 * untyped 500, and a `CryptoError` raised inside keeps its code.
 */
async function pqCall<T>(operation: string, run: () => T | Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof CryptoError) throw error;
    const message = error instanceof Error ? error.message : String(error);
    throw new CryptoError('invalid', `crypto: ${operation} failed (${message})`);
  }
}

/**
 * Every key and every operation of one crypto server. One implementation, three entry points —
 * HTTP, the console and the CLI — so validation, capability checks, audit and versioning are the
 * same everywhere. It never trusts its caller: every method takes the {@link CryptoPrincipal} and
 * checks the capability itself.
 */
export class CryptoService {
  readonly store: CryptoStore;
  readonly keyring: Keyring;
  readonly #now: () => string;
  readonly #id: () => string;
  readonly #maxBatch: number;

  constructor(options: CryptoServiceOptions) {
    this.store = options.store;
    this.keyring = options.keyring;
    this.#now = options.now ?? (() => new Date().toISOString());
    this.#id = options.id ?? newAuditId;
    this.#maxBatch = options.maxBatchSize ?? 100;
    this.#sealProvisioning = options.sealProvisioning !== false;
  }

  readonly #sealProvisioning: boolean;
  /** One creation per missing key at a time in this process (two seals at once: one key). */
  readonly #provisioning = new Map<string, Promise<unknown>>();

  /* ------------------------------------------------------------------------------------------ */
  /* Audit                                                                                       */
  /* ------------------------------------------------------------------------------------------ */

  async #audit(
    principal: CryptoPrincipal,
    entry: {
      operation: CryptoAuditOperation;
      key?: string | undefined;
      version?: number | undefined;
      result: CryptoAuditRecord['result'];
      error?: string | undefined;
      metadata?: Record<string, string | number | boolean> | undefined;
    },
  ): Promise<void> {
    await this.store.appendAudit({
      id: this.#id(),
      at: this.#now(),
      partition: principal.partition,
      operation: entry.operation,
      actor: principal.actor,
      result: entry.result,
      ...(entry.key !== undefined ? { key: entry.key } : {}),
      ...(entry.version !== undefined ? { version: entry.version } : {}),
      ...(principal.clientId !== undefined ? { clientId: principal.clientId } : {}),
      ...(entry.error !== undefined ? { error: entry.error } : {}),
      ...(entry.metadata !== undefined ? { metadata: entry.metadata } : {}),
    });
  }

  /**
   * Runs one operation: refuses without the capability (and records the refusal), audits the
   * outcome, and only then returns. Key material and plaintext never reach the audit row.
   */
  async #perform<T>(
    principal: CryptoPrincipal,
    operation: CryptoAuditOperation | null,
    key: string | undefined,
    required: string | readonly string[],
    run: () => Promise<{
      result: T;
      version?: number;
      bytes?: number;
      metadata?: Record<string, string | number | boolean> | undefined;
    }>,
    metadata?: Record<string, string | number | boolean>,
  ): Promise<T> {
    const event = operation === null ? undefined : cryptoEventFor(operation);
    // Only a well-formed key name reaches a diagnostics payload: the field is caller input.
    const keyName = key === undefined ? undefined : isValidKeyName(key) ? key : '<invalid>';
    const capabilities = typeof required === 'string' ? [required] : required;
    const missing = capabilities.find(
      (capability) => !capabilityAllows(principal.capabilities, capability),
    );
    if (missing !== undefined) {
      if (operation !== null) {
        await this.#audit(principal, {
          operation,
          key,
          result: 'denied',
          error: `missing capability ${missing}`,
          ...(metadata !== undefined ? { metadata } : {}),
        });
      }
      if (event !== undefined) {
        emitCrypto(
          'denied',
          () => ({
            app: principal.partition,
            op: event,
            ...(keyName !== undefined ? { key: keyName } : {}),
            capability: isValidKeyName(key) || key === undefined ? missing : '<invalid>',
            errorCode: 'forbidden',
            actor: principal.actor,
            ...(principal.clientId !== undefined ? { clientId: principal.clientId } : {}),
          }),
          { app: principal.partition },
        );
      }
      throw new CryptoError('forbidden', `crypto: the token lacks ${missing}`);
    }
    const started = performance.now();
    // The service is the process that runs the operation, so it is the one that reports it.
    const report = (outcome: { version?: number; bytes?: number; error?: unknown }) => {
      if (event === undefined || keyName === undefined) return;
      const durationMs = performance.now() - started;
      emitCrypto(
        event,
        () => ({
          app: principal.partition,
          key: keyName,
          ...(outcome.version !== undefined ? { version: outcome.version } : {}),
          outcome: 'error' in outcome ? 'error' : 'ok',
          ...('error' in outcome ? { errorCode: errorCodeOf(outcome.error) } : {}),
          actor: principal.actor,
          ...(principal.clientId !== undefined ? { clientId: principal.clientId } : {}),
          durationMs,
          ...(outcome.bytes !== undefined ? { bytes: outcome.bytes } : {}),
        }),
        { app: principal.partition, durationMs },
      );
    };
    try {
      const { result, version, bytes, metadata: runMetadata } = await run();
      // The operation may learn facts worth auditing only after it runs (e.g. the destination
      // version of a cross-key rewrap), so it can extend the caller's metadata.
      const merged = runMetadata === undefined ? metadata : { ...(metadata ?? {}), ...runMetadata };
      if (operation !== null) {
        await this.#audit(principal, {
          operation,
          key,
          version,
          result: 'ok',
          ...(merged !== undefined ? { metadata: merged } : {}),
        });
      }
      report({
        ...(version !== undefined ? { version } : {}),
        ...(bytes !== undefined ? { bytes } : {}),
      });
      return result;
    } catch (error) {
      if (operation !== null) {
        await this.#audit(principal, {
          operation,
          key,
          result: 'error',
          error: error instanceof Error ? error.message : String(error),
          ...(metadata !== undefined ? { metadata } : {}),
        });
      }
      report({ error });
      throw error;
    }
  }

  /**
   * `crypto:keys:<scope>`, or its key-scoped form `crypto:keys:<scope>:<name>` when that is what the
   * token holds (`crypto:keys:manage:subject_*` manages subject keys and nothing else).
   */
  #keysScope(principal: CryptoPrincipal, scope: 'read' | 'manage', name: unknown): string {
    const scoped = `crypto:keys:${scope}:${String(name)}`;
    return isValidKeyName(name) && capabilityAllows(principal.capabilities, scoped)
      ? scoped
      : `crypto:keys:${scope}`;
  }

  #assertPartition(principal: CryptoPrincipal): void {
    if (typeof principal.partition !== 'string' || principal.partition === '') {
      throw new CryptoError('unauthenticated', 'crypto: the token names no partition');
    }
  }

  /* ------------------------------------------------------------------------------------------ */
  /* Keys                                                                                        */
  /* ------------------------------------------------------------------------------------------ */

  /**
   * One version as the console and the client see it. The public half is derived from sealed
   * material, never copied from the `public_key` column: the dashboard renders this as "what a
   * caller ... verifies a signature with", so a swapped column would hand out an attacker's key as
   * a trust anchor under the genuine kid. A version that will not open simply omits the half.
   */
  async #versionView(
    record: CryptoKeyRecord,
    version: CryptoKeyVersionRecord,
  ): Promise<CryptoKeyVersionView> {
    const status =
      version.version === record.latestVersion
        ? 'latest'
        : version.version >= record.minDecryptionVersion
          ? 'decryptable'
          : 'retired';
    const publicKey = await this.#derivedPublicKey(record, version);
    return {
      version: version.version,
      createdAt: version.createdAt,
      createdBy: version.createdBy,
      status,
      ...(version.kid !== undefined ? { kid: version.kid } : {}),
      ...(publicKey !== undefined ? { publicKey } : {}),
    };
  }

  /**
   * The published half of one version. Normally derived from the sealed material, so a swapped
   * `public_key` column is never served as a trust anchor.
   *
   * The one exception is a store that deliberately withholds material: the federated console reads
   * another app's tables read-only and blanks `sealed` on the way in. There is nothing to derive
   * from, and refusing to show a half would leave that console unable to display any key at all —
   * so when (and only when) the version arrived without sealed material, the stored column is
   * reported as-is. That reader is the console's own display path; an operation always re-opens the
   * real material and re-derives, so this fallback cannot become a trust decision.
   */
  async #derivedPublicKey(
    record: CryptoKeyRecord,
    version: CryptoKeyVersionRecord,
  ): Promise<StoredPublicKey | undefined> {
    if (version.sealed === '') return version.publicKey;
    const material = await this.#material(record, version).catch(() => undefined);
    if (material === undefined) return undefined;
    if (material.kind === 'x25519' || material.kind === 'ed25519') {
      return publicJwkOf(material.privateKey);
    }
    if ('seed' in material) {
      // Never emit a PQ half with an empty kid: it looks valid and would be served as a trust anchor.
      if (!version.kid) return undefined;
      return {
        kty: 'AKP',
        alg: material.kind,
        x: material.publicKey,
        kid: version.kid,
      };
    }
    return undefined;
  }

  async #view(record: CryptoKeyRecord): Promise<CryptoKeyView> {
    const versions = await this.store.versions(record.partition, record.name);
    return {
      ...record,
      versions: await Promise.all(versions.map((version) => this.#versionView(record, version))),
    };
  }

  async #keyRecord(principal: CryptoPrincipal, name: string): Promise<CryptoKeyRecord> {
    if (!isValidKeyName(name))
      throw new CryptoError('invalid', `crypto: invalid key name "${name}"`);
    const record = await this.store.getKey(principal.partition, name);
    if (!record) throw new CryptoError('not_found', `crypto: no key named "${name}"`);
    if (record.deletedAt !== undefined) {
      throw new CryptoError('deleted', `crypto: key "${name}" was deleted`);
    }
    return record;
  }

  /**
   * Reads a key and, when the store supports it, one of its versions in a single query. Key errors
   * keep the exact order and wording of `#keyRecord`; version validation stays in `#chooseVersion`
   * so callers can keep their argument checks between the two.
   */
  async #keyAndVersion(
    principal: CryptoPrincipal,
    name: string,
    lookup?: KeyVersionLookup,
  ): Promise<KeyVersionRead> {
    if (!isValidKeyName(name))
      throw new CryptoError('invalid', `crypto: invalid key name "${name}"`);
    const combined = this.store.keyWithVersion;
    if (combined !== undefined) {
      const found = await combined.call(this.store, principal.partition, name, lookup);
      if (!found) throw new CryptoError('not_found', `crypto: no key named "${name}"`);
      if (found.key.deletedAt !== undefined) {
        throw new CryptoError('deleted', `crypto: key "${name}" was deleted`);
      }
      return { record: found.key, version: found.version, combined: true };
    }
    const record = await this.store.getKey(principal.partition, name);
    if (!record) throw new CryptoError('not_found', `crypto: no key named "${name}"`);
    if (record.deletedAt !== undefined) {
      throw new CryptoError('deleted', `crypto: key "${name}" was deleted`);
    }
    return { record, version: null, combined: false };
  }

  /** Validates the requested version with the same checks and messages as `#versionFor`, then uses
   * the version already read with the key (or asks the store on the fallback path). */
  async #chooseVersion(
    record: CryptoKeyRecord,
    read: KeyVersionRead,
    requested: number | undefined,
    options: { ignorePolicy?: boolean } = {},
  ): Promise<CryptoKeyVersionRecord> {
    const version = requested ?? record.latestVersion;
    if (!Number.isInteger(version) || version < 1) {
      throw new CryptoError('invalid', 'crypto: version must be a positive integer');
    }
    if (version > record.latestVersion) {
      throw new CryptoError('invalid', `crypto: "${record.name}" has no version ${version}`);
    }
    if (!options.ignorePolicy && version < record.minDecryptionVersion) {
      throw new CryptoError(
        'invalid',
        `crypto: version ${version} of "${record.name}" is retired (minDecryptionVersion is ${record.minDecryptionVersion})`,
      );
    }
    if (read.combined) {
      if (!read.version || read.version.version !== version) {
        throw new CryptoError('not_found', `crypto: "${record.name}" has no version ${version}`);
      }
      return read.version;
    }
    const found = await this.store.version(record.partition, record.name, version);
    if (!found)
      throw new CryptoError('not_found', `crypto: "${record.name}" has no version ${version}`);
    return found;
  }

  /**
   * The version to use: the one asked for, or the latest. Retired versions are refused for
   * operations that consume a key's secrecy. `ignorePolicy` is for verification only: a signature
   * made by a version stays checkable after that version is retired for decryption.
   */
  async #versionFor(
    record: CryptoKeyRecord,
    requested: number | undefined,
    options: { ignorePolicy?: boolean } = {},
  ): Promise<CryptoKeyVersionRecord> {
    const version = requested ?? record.latestVersion;
    if (!Number.isInteger(version) || version < 1) {
      throw new CryptoError('invalid', 'crypto: version must be a positive integer');
    }
    if (version > record.latestVersion) {
      throw new CryptoError('invalid', `crypto: "${record.name}" has no version ${version}`);
    }
    if (!options.ignorePolicy && version < record.minDecryptionVersion) {
      throw new CryptoError(
        'invalid',
        `crypto: version ${version} of "${record.name}" is retired (minDecryptionVersion is ${record.minDecryptionVersion})`,
      );
    }
    const found = await this.store.version(record.partition, record.name, version);
    if (!found)
      throw new CryptoError('not_found', `crypto: "${record.name}" has no version ${version}`);
    return found;
  }

  async #material(record: CryptoKeyRecord, version: CryptoKeyVersionRecord): Promise<KeyMaterial> {
    return openMaterial(
      this.keyring,
      record.partition,
      record.name,
      version.version,
      record.type,
      version.sealed,
      version.publicKey,
    );
  }

  #assertType(record: CryptoKeyRecord, allowed: readonly CryptoKeyType[], what: string): void {
    if (!allowed.includes(record.type)) {
      throw new CryptoError(
        'unsupported',
        `crypto: ${what} needs a ${allowed.join(' or ')} key ("${record.name}" is ${record.type})`,
      );
    }
  }

  async listKeys(
    principal: CryptoPrincipal,
    query: ListKeysQuery,
  ): Promise<OffsetPage<CryptoKeyView>> {
    this.#assertPartition(principal);
    return this.#perform(principal, null, undefined, 'crypto:keys:read', async () => {
      const records = await this.store.listKeys(principal.partition);
      const needle = query.search?.trim().toLowerCase();
      const matching = records.filter(
        (record) =>
          needle === undefined ||
          needle === '' ||
          record.name.toLowerCase().includes(needle) ||
          (record.description ?? '').toLowerCase().includes(needle),
      );
      const sort = query.sort ?? { field: 'name' as const, direction: 'asc' as const };
      const compare = (a: CryptoKeyRecord, b: CryptoKeyRecord) => {
        const left =
          sort.field === 'name'
            ? a.name
            : sort.field === 'createdAt'
              ? a.createdAt
              : (a.updatedAt ?? a.createdAt);
        const right =
          sort.field === 'name'
            ? b.name
            : sort.field === 'createdAt'
              ? b.createdAt
              : (b.updatedAt ?? b.createdAt);
        return sort.direction === 'asc' ? left.localeCompare(right) : right.localeCompare(left);
      };
      const sorted = [...matching].sort(compare);
      const start = (query.page - 1) * query.size;
      const data = await Promise.all(
        sorted.slice(start, start + query.size).map((r) => this.#view(r)),
      );
      const lastPage = Math.max(1, Math.ceil(sorted.length / query.size));
      return {
        result: {
          data,
          meta: {
            total: sorted.length,
            perPage: query.size,
            currentPage: query.page,
            lastPage,
            firstPage: 1,
          },
        },
      };
    });
  }

  async getKey(principal: CryptoPrincipal, name: string): Promise<CryptoKeyView> {
    this.#assertPartition(principal);
    return this.#perform(
      principal,
      'read',
      name,
      this.#keysScope(principal, 'read', name),
      async () => {
        if (!isValidKeyName(name)) {
          throw new CryptoError('invalid', `crypto: invalid key name "${name}"`);
        }
        const record = await this.store.getKey(principal.partition, name);
        if (!record) throw new CryptoError('not_found', `crypto: no key named "${name}"`);
        return { result: await this.#view(record) };
      },
    );
  }

  async createKey(principal: CryptoPrincipal, input: CreateKeyInput): Promise<CryptoKeyView> {
    return this.#createKey(principal, input);
  }

  async #createKey(
    principal: CryptoPrincipal,
    input: CreateKeyInput,
    metadata?: Record<string, string>,
  ): Promise<CryptoKeyView> {
    this.#assertPartition(principal);
    const name = input?.name;
    if (!isValidKeyName(name)) {
      throw new CryptoError(
        'invalid',
        `crypto: invalid key name ${JSON.stringify(name)} (lowercase letters, digits, "_" and "-", starting with a letter, at most 63 characters)`,
      );
    }
    return this.#perform(
      principal,
      'create',
      name,
      this.#keysScope(principal, 'manage', name),
      async () => {
        // The core guard, so every PQ type is accepted without listing them here (the type set is
        // the single source of truth, and a new one must not be rejected by an out-of-date branch).
        if (!isCryptoKeyType(input.type)) {
          throw new CryptoError('invalid', `crypto: unknown key type "${input.type}"`);
        }
        const existing = await this.store.getKey(principal.partition, name);
        if (existing) {
          throw new CryptoError(
            'conflict',
            existing.deletedAt
              ? `crypto: the name "${name}" belonged to a deleted key; choose another name`
              : `crypto: key "${name}" already exists`,
          );
        }
        const now = this.#now();
        const material = generateMaterial(input.type);
        const sealed = await sealMaterial(this.keyring, principal.partition, name, 1, material);
        const record: CryptoKeyRecord = {
          partition: principal.partition,
          name,
          type: input.type,
          ...(input.description !== undefined ? { description: input.description } : {}),
          latestVersion: 1,
          minDecryptionVersion: 1,
          deletionAllowed: input.deletionAllowed ?? false,
          exportable: input.exportable ?? false,
          createdAt: now,
          createdBy: principal.actor,
          updatedAt: now,
          updatedBy: principal.actor,
        };
        await this.store.createKey(record, {
          partition: principal.partition,
          name,
          version: 1,
          sealed: sealed.sealed,
          ...(sealed.kid !== undefined ? { kid: sealed.kid } : {}),
          ...(sealed.publicKey !== undefined ? { publicKey: sealed.publicKey } : {}),
          createdAt: now,
          createdBy: principal.actor,
        });
        return { result: await this.#view(record), version: 1 };
      },
      metadata,
    );
  }

  async rotateKey(principal: CryptoPrincipal, name: string): Promise<CryptoKeyView> {
    this.#assertPartition(principal);
    return this.#perform(principal, 'rotate', name, 'crypto:keys:manage', async () => {
      const record = await this.#keyRecord(principal, name);
      const nextVersion = record.latestVersion + 1;
      const material = generateMaterial(record.type);
      const sealed = await sealMaterial(
        this.keyring,
        principal.partition,
        name,
        nextVersion,
        material,
      );
      const now = this.#now();
      await this.store.addVersion(
        {
          partition: principal.partition,
          name,
          version: nextVersion,
          sealed: sealed.sealed,
          ...(sealed.kid !== undefined ? { kid: sealed.kid } : {}),
          ...(sealed.publicKey !== undefined ? { publicKey: sealed.publicKey } : {}),
          createdAt: now,
          createdBy: principal.actor,
        },
        { latestVersion: nextVersion, updatedAt: now, updatedBy: principal.actor },
      );
      const updated = await this.store.getKey(principal.partition, name);
      return {
        result: await this.#view(updated ?? { ...record, latestVersion: nextVersion }),
        version: nextVersion,
      };
    });
  }

  async updateKeyPolicy(
    principal: CryptoPrincipal,
    name: string,
    input: KeyPolicyInput,
  ): Promise<CryptoKeyView> {
    this.#assertPartition(principal);
    return this.#perform(principal, 'policy', name, 'crypto:keys:manage', async () => {
      const record = await this.#keyRecord(principal, name);
      const min = input.minDecryptionVersion;
      if (min !== undefined && (!Number.isInteger(min) || min < 1 || min > record.latestVersion)) {
        throw new CryptoError(
          'invalid',
          `crypto: minDecryptionVersion must be between 1 and ${record.latestVersion}`,
        );
      }
      if (input.description !== undefined && input.description !== null) {
        if (typeof input.description !== 'string') {
          throw new CryptoError('invalid', 'crypto: description must be a string or null');
        }
      }
      await this.store.updateKey(principal.partition, name, {
        ...(input.description !== undefined ? { description: input.description } : {}),
        ...(min !== undefined ? { minDecryptionVersion: min } : {}),
        ...(input.deletionAllowed !== undefined ? { deletionAllowed: input.deletionAllowed } : {}),
        ...(input.exportable !== undefined ? { exportable: input.exportable } : {}),
        updatedAt: this.#now(),
        updatedBy: principal.actor,
      });
      const updated = await this.store.getKey(principal.partition, name);
      return { result: await this.#view(updated ?? record) };
    });
  }

  async deleteKey(
    principal: CryptoPrincipal,
    name: string,
  ): Promise<{ key: string; deleted: boolean }> {
    this.#assertPartition(principal);
    return this.#perform(
      principal,
      'delete',
      name,
      this.#keysScope(principal, 'manage', name),
      async () => {
        const record = await this.#keyRecord(principal, name);
        if (!record.deletionAllowed) {
          throw new CryptoError(
            'forbidden',
            `crypto: "${name}" does not allow deletion (set deletionAllowed first)`,
          );
        }
        await this.store.deleteKey(principal.partition, name, this.#now(), principal.actor);
        return { result: { key: name, deleted: true }, version: record.latestVersion };
      },
    );
  }

  async exportKey(
    principal: CryptoPrincipal,
    name: string,
    version?: number,
  ): Promise<ExportKeyResult> {
    this.#assertPartition(principal);
    return this.#perform(
      principal,
      'export',
      name,
      ['crypto:keys:export', cryptoScope('decrypt', name)],
      async () => {
        const read = await this.#keyAndVersion(principal, name, versionLookup(version));
        const record = read.record;
        if (!record.exportable) {
          throw new CryptoError(
            'not_exportable',
            `crypto: "${name}" is not exportable (set exportable first)`,
          );
        }
        const chosen = await this.#chooseVersion(record, read, version);
        const material = await this.#material(record, chosen);
        const exported = exportableMaterial(material);
        return {
          result: {
            key: name,
            type: record.type,
            version: chosen.version,
            material: exported.material,
            ...(exported.kid !== undefined ? { kid: exported.kid } : {}),
          },
          version: chosen.version,
        };
      },
    );
  }

  /* ------------------------------------------------------------------------------------------ */
  /* Operations                                                                                  */
  /* ------------------------------------------------------------------------------------------ */

  async encrypt(principal: CryptoPrincipal, input: EncryptInput): Promise<EncryptResult> {
    this.#assertPartition(principal);
    const target = input?.partition;
    if (target !== undefined) {
      if (typeof target !== 'string' || target === '') {
        throw new CryptoError('invalid', 'crypto: `partition` must be a non-empty string');
      }
      const { partition: _partition, ...rest } = input;
      const result =
        target === principal.partition
          ? await this.#encrypt(principal, rest)
          : await this.#sealFor(principal, target, rest);
      return { ...result, partition: target };
    }
    return this.#encrypt(principal, input);
  }

  /**
   * Seal for another partition: encrypt only, with `crypto:seal:<key>` on the caller's token (its
   * own partition's grant; `crypto:encrypt:<key>` is not enough). The operation is audited in the
   * target partition, where the key lives, with the caller's actor and its partition as the client.
   */
  async #sealFor(
    principal: CryptoPrincipal,
    target: string,
    input: EncryptInput,
  ): Promise<EncryptResult> {
    const name = assertString(input?.key, 'key');
    const scope = sealScope(name);
    if (!isValidKeyName(name))
      throw new CryptoError('invalid', `crypto: invalid key name "${name}"`);
    // Only an explicit `crypto:seal:…` grant counts: a tenant's `crypto:*` over its own partition
    // must not let it forge ciphertext another app trusts (a console command, say).
    const sealGrants = principal.capabilities.filter(
      (capability) => typeof capability === 'string' && capability.startsWith('crypto:seal:'),
    );
    if (!capabilityAllows(sealGrants, scope)) {
      // Refused and audited in the caller's own partition: the target is not touched.
      await this.#audit(principal, {
        operation: 'encrypt',
        key: name,
        result: 'denied',
        error: `missing capability ${scope}`,
        metadata: { sealFor: target },
      });
      throw new CryptoError(
        'forbidden',
        `crypto: the token lacks ${scope} (sealing for partition "${target}" needs that explicit grant; crypto:encrypt:${name} and crypto:* are not enough)`,
      );
    }
    let record = await this.store.getKey(target, name);
    if (!record && this.#sealProvisioning && name.startsWith(SEAL_PROVISIONED_PREFIX)) {
      record = await this.#provision(principal, target, name);
    }
    if (!record || record.deletedAt !== undefined) {
      throw new CryptoError(
        'not_found',
        `crypto: partition "${target}" has no key "${name}" to seal with (create it there: node ace crypto:keys:create ${name} --type aes256-gcm --application ${target})`,
      );
    }
    return this.#encrypt(
      {
        partition: target,
        capabilities: [cryptoScope('encrypt', name)],
        actor: principal.actor,
        clientId: principal.clientId ?? `partition:${principal.partition}`,
      },
      input,
      { sealedFrom: principal.partition },
    );
  }

  /**
   * Seal path only: creates the missing `console-*` key (`aes256-gcm`) in `target`, audited there
   * as a creation by the sealing caller (`metadata.provisionedBy: 'seal'`). Idempotent and safe
   * under concurrency: one creation per key in this process, and a creation lost to another
   * instance finds the key on the second look.
   */
  async #provision(
    principal: CryptoPrincipal,
    target: string,
    name: string,
  ): Promise<CryptoKeyRecord | null> {
    const slot = `${target}\u0000${name}`;
    let pending = this.#provisioning.get(slot);
    if (!pending) {
      pending = this.#createKey(
        {
          partition: target,
          capabilities: [`crypto:keys:manage:${name}`],
          actor: principal.actor,
          clientId: principal.clientId ?? `partition:${principal.partition}`,
        },
        {
          name,
          type: 'aes256-gcm',
          description: 'Seals federated console commands (created by the first seal)',
        },
        { provisionedBy: 'seal', sealedFrom: principal.partition },
      )
        .catch(() => undefined)
        .finally(() => this.#provisioning.delete(slot));
      this.#provisioning.set(slot, pending);
    }
    await pending;
    const record = await this.store.getKey(target, name);
    return record && record.type === 'aes256-gcm' ? record : null;
  }

  /**
   * Refuses a partition other than the token's on an operation that never crosses partitions
   * (only `encrypt` may seal for another app).
   */
  #ownPartitionOnly(principal: CryptoPrincipal, input: unknown, operation: string): void {
    const named = (input as { partition?: unknown } | null | undefined)?.partition;
    if (named === undefined || named === principal.partition) return;
    throw new CryptoError(
      'forbidden',
      `crypto: ${operation} never crosses partitions (only encrypt may seal for another one, with crypto:seal:<key>)`,
    );
  }

  async #encrypt(
    principal: CryptoPrincipal,
    input: EncryptInput,
    metadata?: Record<string, string>,
  ): Promise<EncryptResult> {
    const name = assertString(input?.key, 'key');
    return this.#perform(
      principal,
      'encrypt',
      name,
      cryptoScope('encrypt', name),
      async () => {
        const read = await this.#keyAndVersion(principal, name, versionLookup(input.version));
        const record = read.record;
        // `ENCRYPTION_KEY_TYPES` is what makes a KEM key refuse a plaintext: `#seal` can wrap under
        // one, but only `rewrap` may ask it to.
        this.#assertType(record, ENCRYPTION_KEY_TYPES, 'encrypt');
        const plaintext = assertPlaintext(input.plaintext);
        const aad = assertAad(input.aad);
        const chosen = await this.#chooseVersion(record, read, input.version);
        const material = await this.#material(record, chosen);
        // Every ciphertext write goes through `#seal`, so `encrypt` and `rewrap` cannot drift.
        const ciphertext = await this.#seal(name, record, chosen, material, plaintext, aad);
        return {
          result: { key: name, version: chosen.version, ciphertext },
          version: chosen.version,
          bytes: Buffer.byteLength(plaintext),
        };
      },
      metadata,
    );
  }

  /**
   * Seals a plaintext under one version's material. The single place that knows the payload
   * envelopes: `agora:pk1` for X25519, `agora:ct1` for AES-256-GCM, `agora:kw1` for a KEM key.
   * `encrypt` and `rewrap` both go through here so they cannot drift; `generateDataKey` deliberately
   * does not, because it wraps a raw data key under one AES key with no key-type switch.
   */
  async #seal(
    name: string,
    record: CryptoKeyRecord,
    version: CryptoKeyVersionRecord,
    material: KeyMaterial,
    plaintext: string,
    aad: string | undefined,
  ): Promise<string> {
    if (material.kind === 'x25519') {
      if (record.type !== 'x25519') {
        throw new CryptoError('unreadable', `crypto: "${name}" is not an X25519 key`);
      }
      return sealTo(material.publicKey, plaintext, { ...(aad !== undefined ? { aad } : {}) });
    }
    if (material.kind === 'aes256-gcm') {
      if (record.type !== 'aes256-gcm') {
        throw new CryptoError('unreadable', `crypto: "${name}" is not an AES-256-GCM key`);
      }
      return sealAead(material.key, plaintext, {
        key: name,
        version: version.version,
        ...(aad !== undefined ? { aad } : {}),
      });
    }
    if ('seed' in material && isKemKeyType(material.kind)) {
      const kind = material.kind;
      const publicKey = material.publicKey;
      const { ciphertext, sharedSecret } = await pqCall('encapsulation', () =>
        encapsulatePq(kind, publicKey),
      );
      const key = kemAeadKey(sharedSecret, { key: name, version: version.version, type: kind });
      const payload = wrapKem(key, plaintext, { key: name, version: version.version, aad });
      return buildKw(name, version.version, ciphertext, payload);
    }
    throw new CryptoError('unsupported', `crypto: ${record.type} cannot wrap data`);
  }

  async #open(
    principal: CryptoPrincipal,
    input: { key: string; ciphertext: string; aad?: string | undefined },
  ): Promise<{ record: CryptoKeyRecord; version: CryptoKeyVersionRecord; plaintext: string }> {
    const lookup = ciphertextLookup(input.ciphertext);
    const read = await this.#keyAndVersion(principal, input.key, lookup);
    const record = read.record;
    // KEM keys open `agora:kw1:` payloads; they are not usable by `encrypt`.
    this.#assertType(record, [...ENCRYPTION_KEY_TYPES, ...KEM_KEY_TYPES], 'decrypt');
    const ciphertext = assertString(input.ciphertext, 'ciphertext');
    const aad = assertAad(input.aad);
    let versionNumber: number;
    let version: CryptoKeyVersionRecord | null = null;
    if (record.type === 'x25519') {
      const kid = sealedToKid(ciphertext);
      if (kid === undefined) {
        throw new CryptoError('invalid', 'crypto: not an agora:pk1 ciphertext');
      }
      if (read.combined) {
        if (!read.version || read.version.kid !== kid) {
          throw new CryptoError(
            'not_found',
            `crypto: "${record.name}" has no version with kid "${kid}"`,
          );
        }
        version = read.version;
        versionNumber = version.version;
      } else {
        const versions = await this.store.versions(record.partition, record.name);
        const found = versions.find((entry) => entry.kid === kid);
        if (!found) {
          throw new CryptoError(
            'not_found',
            `crypto: "${record.name}" has no version with kid "${kid}"`,
          );
        }
        versionNumber = found.version;
      }
    } else if (isKemKeyType(record.type)) {
      const parsed = readKw(ciphertext);
      if (parsed.key !== record.name) {
        throw new CryptoError('invalid', `crypto: the ciphertext belongs to key "${parsed.key}"`);
      }
      versionNumber = parsed.version;
    } else {
      const parsed = readCiphertext(ciphertext);
      if (!parsed) throw new CryptoError('invalid', 'crypto: not an agora:ct1 ciphertext');
      if (parsed.key !== record.name) {
        throw new CryptoError('invalid', `crypto: the ciphertext belongs to key "${parsed.key}"`);
      }
      versionNumber = parsed.version;
    }
    if (versionNumber < record.minDecryptionVersion) {
      throw new CryptoError(
        'invalid',
        `crypto: version ${versionNumber} of "${record.name}" is retired (minDecryptionVersion is ${record.minDecryptionVersion})`,
      );
    }
    if (version === null) {
      if (read.combined) {
        if (read.version && read.version.version === versionNumber) version = read.version;
        if (!version) {
          throw new CryptoError(
            'not_found',
            `crypto: "${record.name}" has no version ${versionNumber}`,
          );
        }
      } else {
        version = await this.store.version(record.partition, record.name, versionNumber);
        if (!version) {
          throw new CryptoError(
            'not_found',
            `crypto: "${record.name}" has no version ${versionNumber}`,
          );
        }
      }
    }
    const material = await this.#material(record, version);
    if (material.kind === 'x25519') {
      try {
        const plaintext = openWith(material.privateKey as JwkSource, ciphertext, {
          ...(aad !== undefined ? { aad } : {}),
        });
        return { record, version, plaintext };
      } catch {
        throw new CryptoError(
          'invalid',
          'crypto: the ciphertext did not open (tampered, or the wrong aad)',
        );
      }
    }
    if (material.kind !== 'aes256-gcm') {
      if (!('seed' in material) || !isKemKeyType(material.kind)) {
        throw new CryptoError('unreadable', `crypto: "${record.name}" cannot open ciphertext`);
      }
      const parsed = readKw(ciphertext);
      const kind = material.kind;
      const seed = material.seed;
      const shared = await pqCall('decapsulation', () => decapsulatePq(kind, parsed.kem, seed));
      const key = kemAeadKey(shared, {
        key: record.name,
        version: versionNumber,
        type: kind,
      });
      return {
        record,
        version,
        plaintext: unwrapKem(key, parsed.payload, {
          key: record.name,
          version: versionNumber,
          aad,
        }),
      };
    }
    return {
      record,
      version,
      plaintext: openAead(material.key, ciphertext, {
        key: record.name,
        version: versionNumber,
        ...(aad !== undefined ? { aad } : {}),
      }),
    };
  }

  /**
   * Whether `input.key` exists (and is not deleted) in the caller's own partition. The same
   * authorization as {@link decrypt} on it — an app's own `console-*` keys need no grant — and a
   * refusal is the same `forbidden`; a missing key is `false`. Nothing is audited: it reads no
   * material, and a boot-time check must not fill the trail with errors.
   */
  async hasKey(principal: CryptoPrincipal, input: { key: string }): Promise<HasKeyResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'hasKey');
    const name = assertString(input?.key, 'key');
    if (!isValidKeyName(name)) return { key: name, exists: false };
    const opener = name.startsWith(SEAL_PROVISIONED_PREFIX)
      ? { ...principal, capabilities: [...principal.capabilities, cryptoScope('decrypt', name)] }
      : principal;
    return this.#perform(opener, null, name, cryptoScope('decrypt', name), async () => {
      const record = await this.store.getKey(principal.partition, name);
      return { result: { key: name, exists: !!record && record.deletedAt === undefined } };
    });
  }

  async decrypt(principal: CryptoPrincipal, input: DecryptInput): Promise<DecryptResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'decrypt');
    const name = assertString(input?.key, 'key');
    const context = assertContext(input.context);
    // An app always opens its own console keys: `crypto:decrypt:console-*` in its own partition is
    // implicit (decrypt only, this call only; the partition is the token's, never another one).
    const opener = name.startsWith(SEAL_PROVISIONED_PREFIX)
      ? { ...principal, capabilities: [...principal.capabilities, cryptoScope('decrypt', name)] }
      : principal;
    return this.#perform(
      opener,
      'decrypt',
      name,
      cryptoScope('decrypt', name),
      async () => {
        const opened = await this.#open(opener, { ...input, key: name });
        return {
          result: { key: name, version: opened.version.version, plaintext: opened.plaintext },
          version: opened.version.version,
          bytes: Buffer.byteLength(opened.plaintext),
        };
      },
      context !== undefined ? { context } : undefined,
    );
  }

  /**
   * Encapsulates to the latest version: a fresh KEM ciphertext plus the raw shared secret. The
   * secret is never stored; the caller derives an AEAD key with HKDF.
   */
  async encapsulate(
    principal: CryptoPrincipal,
    input: EncapsulateInput,
  ): Promise<EncapsulateResult> {
    this.#assertPartition(principal);
    const name = assertString(input?.key, 'key');
    const context = assertContext(input.context);
    return this.#perform(
      principal,
      'encapsulate',
      name,
      cryptoScope('encapsulate', name),
      async () => {
        const read = await this.#keyAndVersion(principal, name);
        const record = read.record;
        this.#assertType(record, KEM_KEY_TYPES, 'encapsulate');
        const chosen = await this.#chooseVersion(record, read, undefined);
        const material = await this.#material(record, chosen);
        if (!('seed' in material) || !isKemKeyType(material.kind)) {
          throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
        }
        const kind = material.kind;
        const publicKey = material.publicKey;
        const { ciphertext, sharedSecret } = await pqCall('encapsulation', () =>
          encapsulatePq(kind, publicKey),
        );
        return {
          result: {
            key: name,
            version: chosen.version,
            ciphertext: buildKct(name, chosen.version, ciphertext),
            sharedSecret,
          },
          version: chosen.version,
        };
      },
      context !== undefined ? { context } : undefined,
    );
  }

  /** Opens a `agora:kct1:` ciphertext with the version it names; retired versions are refused. */
  async decapsulate(
    principal: CryptoPrincipal,
    input: DecapsulateInput,
  ): Promise<DecapsulateResult> {
    this.#assertPartition(principal);
    const name = assertString(input?.key, 'key');
    const context = assertContext(input.context);
    return this.#perform(
      principal,
      'decapsulate',
      name,
      cryptoScope('decapsulate', name),
      async () => {
        const tentative = readKct(input.ciphertext);
        const read = await this.#keyAndVersion(
          principal,
          name,
          tentative ? versionLookup(tentative.version) : undefined,
        );
        const record = read.record;
        this.#assertType(record, KEM_KEY_TYPES, 'decapsulate');
        const parsed = readKct(input.ciphertext);
        // The envelope names its key: serving another key's ciphertext here would be an oracle.
        if (!parsed || parsed.key !== name) {
          throw new CryptoError('invalid', 'crypto: not an agora:kct1 ciphertext for this key');
        }
        const version = await this.#chooseVersion(record, read, parsed.version);
        const material = await this.#material(record, version);
        if (!('seed' in material) || !isKemKeyType(material.kind)) {
          throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
        }
        const kind = material.kind;
        const seed = material.seed;
        const sharedSecret = await pqCall('decapsulation', () =>
          decapsulatePq(kind, parsed.ciphertext, seed),
        );
        return {
          result: {
            key: name,
            version: version.version,
            sharedSecret,
          },
          version: version.version,
        };
      },
      context !== undefined ? { context } : undefined,
    );
  }

  async rewrap(principal: CryptoPrincipal, input: RewrapInput): Promise<RewrapResult> {
    this.#assertPartition(principal);
    const name = assertString(input?.key, 'key');
    const to = input?.toKey === undefined ? undefined : assertString(input.toKey, 'toKey');
    const fromAad = assertAad(input.aad);
    // The destination aad defaults to the source one, so a plain migration keeps the binding. `toAad`
    // exists because rebinding (or dropping the binding) is a legitimate migration need; `null` is
    // the "no aad" signal, since '' is a real aad that must stay distinguishable from absent.
    const toAad = input.toAad === undefined ? fromAad : assertAad(input.toAad);
    const context = assertContext(input.context);
    const destination = to ?? name;
    if (to === name) {
      // A "migration" whose destination is the source is almost always a config mistake.
      throw new CryptoError('invalid', `crypto: toKey is the same as key ("${name}")`);
    }
    // Migration needs to read the source and write the destination, so both sides are required.
    const required = Array.from(
      new Set([
        cryptoScope('rewrap', name),
        cryptoScope('decrypt', name),
        cryptoScope('rewrap', destination),
        cryptoScope('encrypt', destination),
      ]),
    );
    return this.#perform(
      principal,
      'rewrap',
      name,
      required,
      async () => {
        const opened = await this.#open(principal, { ...input, key: name });
        const targetRead = await this.#keyAndVersion(principal, destination);
        const target = targetRead.record;
        const latest = await this.#chooseVersion(target, targetRead, undefined);
        const material = await this.#material(target, latest);
        const ciphertext = await this.#seal(
          destination,
          target,
          latest,
          material,
          opened.plaintext,
          toAad,
        );
        // The plaintext existed in memory for the length of this call and is never returned.
        // The audit row's `key` is the source, so a cross-key row must not claim the destination's
        // version belongs to it: that version goes into metadata instead.
        const sameKey = destination === name;
        return {
          result: { key: destination, version: latest.version, ciphertext },
          ...(sameKey ? { version: latest.version } : {}),
          ...(sameKey ? {} : { metadata: { toVersion: latest.version } }),
        };
      },
      {
        ...(context !== undefined ? { context } : {}),
        ...(to !== undefined ? { toKey: to } : {}),
      },
    );
  }

  async generateDataKey(principal: CryptoPrincipal, input: DataKeyInput): Promise<DataKeyResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'datakeys');
    const name = assertString(input?.key, 'key');
    const context = assertContext(input.context);
    return this.#perform(
      principal,
      'datakey',
      name,
      [cryptoScope('datakey', name), cryptoScope('encrypt', name), cryptoScope('decrypt', name)],
      async () => {
        const read = await this.#keyAndVersion(principal, name);
        const record = read.record;
        this.#assertType(record, ['aes256-gcm'], 'a data key');
        const chosen = await this.#chooseVersion(record, read, undefined);
        const material = await this.#material(record, chosen);
        const dataKey = generateMaterial('aes256-gcm');
        if (dataKey.kind !== 'aes256-gcm') {
          throw new CryptoError('unreadable', 'crypto: could not generate a data key');
        }
        if (material.kind !== 'aes256-gcm') {
          throw new CryptoError('unreadable', `crypto: "${name}" is not an AES-256-GCM key`);
        }
        const aad = assertAad(input.aad);
        const wrapped = sealAead(material.key, dataKey.key, {
          key: name,
          version: chosen.version,
          ...(aad !== undefined ? { aad } : {}),
        });
        return {
          result: {
            key: name,
            version: chosen.version,
            ...(input.plaintext === false ? {} : { plaintext: dataKey.key }),
            wrapped,
          },
          version: chosen.version,
        };
      },
      context !== undefined ? { context } : undefined,
    );
  }

  async sign(principal: CryptoPrincipal, input: SignInput): Promise<SignResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'sign');
    const name = assertString(input?.key, 'key');
    return this.#perform(principal, 'sign', name, cryptoScope('sign', name), async () => {
      const read = await this.#keyAndVersion(principal, name);
      const record = read.record;
      this.#assertType(record, SIGNING_KEY_TYPES, 'sign');
      const bytes = bytesOf(input.message, input.encoding);
      const chosen = await this.#chooseVersion(record, read, undefined);
      const material = await this.#material(record, chosen);
      if (isPqSigningKeyType(record.type)) {
        if (!chosen.kid) {
          throw new CryptoError('unreadable', `crypto: "${name}" has no kid on v${chosen.version}`);
        }
        if (!('seed' in material) || !isPqSigningKeyType(material.kind)) {
          throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
        }
        const kind = material.kind;
        const seed = material.seed;
        // Threadpool: an SLH-DSA `s` signature takes seconds and must not freeze the event loop.
        const signature = await pqCall('signature', () => signPqAsync(kind, seed, bytes));
        return {
          result: {
            key: name,
            kid: chosen.kid,
            signature: buildSig2(name, chosen.version, signature),
          },
          version: chosen.version,
        };
      }
      if (material.kind !== 'ed25519') {
        throw new CryptoError('unreadable', `crypto: "${name}" is not an Ed25519 key`);
      }
      return {
        result: {
          key: name,
          kid: material.privateKey.kid,
          signature: kitSign(material.privateKey, bytes),
        },
        version: chosen.version,
        bytes: bytes.length,
      };
    });
  }

  async verify(principal: CryptoPrincipal, input: VerifyInput): Promise<VerifyResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'verify');
    const name = assertString(input?.key, 'key');
    return this.#perform(principal, 'verify', name, cryptoScope('verify', name), async () => {
      const record = await this.#keyRecord(principal, name);
      this.#assertType(record, SIGNING_KEY_TYPES, 'verify');
      const bytes = bytesOf(input.message, input.encoding);
      if (isPqSigningKeyType(record.type)) {
        const signature = assertString(input.signature, 'signature');
        const parsed = readSig2(signature);
        // A signature envelope names its key and version: serve exactly that record, never the
        // latest, so rotating a key cannot make an older signature unverifiable.
        if (parsed.key !== name) return { result: { key: name, valid: false } };
        // Verification is not decryption: `minDecryptionVersion` retires a version for opening data,
        // it must not retire signatures that version already produced.
        const version = await this.#versionFor(record, parsed.version, { ignorePolicy: true });
        // The public half is re-derived from the sealed seed; the column is not a trust anchor.
        const material = await this.#material(record, version);
        if (!('seed' in material) || !isPqSigningKeyType(material.kind)) {
          throw new CryptoError('unreadable', `crypto: "${name}" is not a ${record.type} key`);
        }
        const publicKey = material.publicKey;
        const type = material.kind;
        // Key construction happens before the threadpool call, so a corrupt public half rejects and
        // never surfaces as `valid: false`, which must mean only "signature rejected".
        const valid = await pqCall('verification', () =>
          verifyPqAsync(type, publicKey, bytes, parsed.signature),
        );
        return { result: { key: name, valid } };
      }
      const signature = assertString(input.signature, 'signature');
      const versions = await this.store.versions(record.partition, record.name);
      // Verification accepts every version's public key: rotation must not invalidate signatures
      // made before it. Each half is re-derived from that version's sealed private key rather than
      // read from the unsealed OKP column, so a tampered row cannot make an attacker's signature
      // verify. A version that will not open is skipped, but if none open the keyring is broken and
      // that must be an error, never "this signature is bad".
      const keys: PublicJwk[] = [];
      let opened = 0;
      for (const version of versions) {
        const material = await this.#material(record, version).catch(() => undefined);
        if (material === undefined) continue;
        opened += 1;
        if (material.kind === 'x25519' || material.kind === 'ed25519') {
          keys.push(publicJwkOf(material.privateKey));
        }
      }
      if (versions.length > 0 && opened === 0) {
        throw new CryptoError(
          'unreadable',
          `crypto: no version of "${name}" could be opened to verify the signature`,
        );
      }
      return {
        result: { key: name, valid: kitVerify(keys, bytes, signature) },
        bytes: bytes.length,
      };
    });
  }

  async hmac(principal: CryptoPrincipal, input: HmacInput): Promise<HmacResult> {
    this.#assertPartition(principal);
    this.#ownPartitionOnly(principal, input, 'hmac');
    const name = assertString(input?.key, 'key');
    return this.#perform(principal, 'hmac', name, cryptoScope('hmac', name), async () => {
      const read = await this.#keyAndVersion(principal, name);
      const record = read.record;
      this.#assertType(record, ['hmac-sha256'], 'hmac');
      const chosen = await this.#chooseVersion(record, read, undefined);
      const material = await this.#material(record, chosen);
      const message = bytesOf(input.message, input.encoding);
      const digest = createHmac('sha256', symmetricKeyOf(material))
        .update(message)
        .digest('base64url');
      return {
        result: { key: name, hmac: digest },
        version: chosen.version,
        bytes: message.length,
      };
    });
  }

  async publicKey(principal: CryptoPrincipal, name: string): Promise<PublicKeyResult> {
    this.#assertPartition(principal);
    return this.#perform(principal, 'public-key', name, 'crypto:keys:read', async () => {
      const read = await this.#keyAndVersion(principal, name);
      const record = read.record;
      if (!ASYMMETRIC_KEY_TYPES.includes(record.type)) {
        throw new CryptoError(
          'unsupported',
          `crypto: "${name}" is ${record.type} and has no public key`,
        );
      }
      const chosen = await this.#chooseVersion(record, read, undefined);
      // The column is not a gate: `#publicView` derives the half from sealed material, so a key with
      // a nulled column is still publishable and a nulled column alone is never an error.
      return { result: await this.#publicView(record, chosen) };
    });
  }

  async jwks(principal: CryptoPrincipal, name: string): Promise<{ keys: PublicJwk[] }> {
    this.#assertPartition(principal);
    return this.#perform(principal, 'public-key', name, 'crypto:keys:read', async () => {
      const record = await this.#keyRecord(principal, name);
      if (!ASYMMETRIC_KEY_TYPES.includes(record.type)) {
        throw new CryptoError(
          'unsupported',
          `crypto: "${name}" is ${record.type} and has no public keys`,
        );
      }
      const versions = await this.store.versions(record.partition, record.name);
      // A JWKS is what relying parties verify against, so it is the last place that may trust the
      // unsealed column: a swapped one would publish the attacker's key under the genuine kid.
      // Derive each half from that version's sealed material instead; PQ keys have no JWK and are
      // deliberately absent, exactly as before.
      const keys: PublicJwk[] = [];
      for (const version of versions) {
        if (version.publicKey?.kty !== 'OKP') continue;
        const material = await this.#material(record, version).catch(() => undefined);
        if (material?.kind === 'x25519' || material?.kind === 'ed25519') {
          keys.push(publicJwkOf(material.privateKey));
        }
      }
      return { result: { keys: keys.reverse() } };
    });
  }

  /**
   * The public half as served to clients. The stored `public_key` column sits outside the keyring
   * AAD, so it is not a trust anchor: on PQ keys the half is re-derived from the sealed seed, and on
   * classical keys from the sealed private JWK. A tampered column can neither make a client
   * encapsulate to somebody else's key nor publish a key the server does not hold.
   */
  async #publicView(
    record: CryptoKeyRecord,
    version: CryptoKeyVersionRecord,
  ): Promise<PublicKeyResult> {
    if (!version.kid) {
      throw new CryptoError('unreadable', `crypto: "${record.name}" has no key id on record`);
    }
    if (record.type === 'x25519' || record.type === 'ed25519') {
      const material = await this.#material(record, version);
      if (material.kind !== record.type) {
        throw new CryptoError('unreadable', `crypto: "${record.name}" is not a ${record.type} key`);
      }
      const jwk = publicJwkOf(material.privateKey);
      return {
        key: record.name,
        type: record.type,
        kid: version.kid,
        jwk,
        jwks: { keys: [jwk] },
      };
    }
    const material = await this.#material(record, version);
    if (!('seed' in material)) {
      throw new CryptoError('unreadable', `crypto: "${record.name}" is not a ${record.type} key`);
    }
    return {
      key: record.name,
      type: material.kind,
      kid: version.kid,
      publicKey: material.publicKey,
    };
  }

  /* ------------------------------------------------------------------------------------------ */
  /* Batches                                                                                     */
  /* ------------------------------------------------------------------------------------------ */

  #batch<T>(items: unknown): readonly T[] {
    if (!Array.isArray(items)) throw new CryptoError('invalid', 'crypto: items must be an array');
    if (items.length > this.#maxBatch) {
      throw new CryptoError('too_large', `crypto: a batch holds at most ${this.#maxBatch} items`);
    }
    return items as readonly T[];
  }

  async #runBatch<I, O>(
    items: readonly I[],
    run: (item: I, index: number) => Promise<O>,
  ): Promise<BatchResult<O>> {
    const results: O[] = [];
    for (let index = 0; index < items.length; index += 1) {
      try {
        results.push(await run(items[index] as I, index));
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new CryptoError(
          error instanceof CryptoError ? error.code : 'invalid',
          `crypto: batch item ${index} failed: ${message}`,
        );
      }
    }
    return { results };
  }

  async encryptBatch(
    principal: CryptoPrincipal,
    items: unknown,
  ): Promise<BatchResult<EncryptResult>> {
    this.#assertPartition(principal);
    return this.#runBatch(this.#batch<EncryptInput>(items), (item) =>
      this.encrypt(principal, item),
    );
  }

  async decryptBatch(
    principal: CryptoPrincipal,
    items: unknown,
  ): Promise<BatchResult<DecryptResult>> {
    this.#assertPartition(principal);
    return this.#runBatch(this.#batch<DecryptInput>(items), (item) =>
      this.decrypt(principal, item),
    );
  }

  async signBatch(principal: CryptoPrincipal, items: unknown): Promise<BatchResult<SignResult>> {
    this.#assertPartition(principal);
    const batch = this.#batch<SignInput>(items);
    // `#runBatch` is sequential, and one SLH-DSA `s` signature takes 1.6-2.6 s. The generic cap of
    // 100 would hold a request for minutes, so signature batches get a much tighter ceiling.
    if (batch.length > MAX_SIGN_BATCH) {
      throw new CryptoError(
        'too_large',
        `crypto: a signature batch holds at most ${MAX_SIGN_BATCH} items`,
      );
    }
    return this.#runBatch(batch, (item) => this.sign(principal, item));
  }

  async verifyBatch(
    principal: CryptoPrincipal,
    items: unknown,
  ): Promise<BatchResult<VerifyResult>> {
    this.#assertPartition(principal);
    return this.#runBatch(this.#batch<VerifyInput>(items), (item) => this.verify(principal, item));
  }

  async encapsulateBatch(
    principal: CryptoPrincipal,
    items: unknown,
  ): Promise<BatchResult<EncapsulateResult>> {
    this.#assertPartition(principal);
    return this.#runBatch(this.#batch<EncapsulateInput>(items), (item) =>
      this.encapsulate(principal, item),
    );
  }

  async decapsulateBatch(
    principal: CryptoPrincipal,
    items: unknown,
  ): Promise<BatchResult<DecapsulateResult>> {
    this.#assertPartition(principal);
    return this.#runBatch(this.#batch<DecapsulateInput>(items), (item) =>
      this.decapsulate(principal, item),
    );
  }

  /* ------------------------------------------------------------------------------------------ */
  /* Audit, overview, identity                                                                   */
  /* ------------------------------------------------------------------------------------------ */

  async audit(
    principal: CryptoPrincipal,
    query: AuditListQuery,
  ): Promise<OffsetPage<CryptoAuditRecord>> {
    this.#assertPartition(principal);
    return this.#perform(principal, null, undefined, 'crypto:keys:read', async () => ({
      result: await this.store.listAudit(principal.partition, {
        page: query.page,
        size: query.size,
        ...(query.sort !== undefined ? { sort: query.sort } : {}),
        ...(query.filters !== undefined ? { filters: query.filters } : {}),
      } satisfies AuditPageQuery),
    }));
  }

  /**
   * The audit trail by keyset: `(at, id)` seek, one row more than the page to know whether another
   * follows, no count. What the console pages with.
   */
  async auditCursor(
    principal: CryptoPrincipal,
    query: AuditCursorQuery,
  ): Promise<CursorPage<CryptoAuditRecord>> {
    this.#assertPartition(principal);
    const sort = query.sort ?? 'desc';
    const backward = query.after === undefined && query.before !== undefined;
    const cursor = query.after ?? query.before;
    return this.#perform(principal, null, undefined, 'crypto:keys:read', async () => {
      const seek = this.store.seekAudit?.bind(this.store);
      if (seek === undefined) {
        throw new CryptoError('unsupported', 'crypto: this store cannot page the audit by cursor');
      }
      const from = cursor !== undefined ? positionOf(cursor) : undefined;
      const flipped = sort === 'asc' ? 'desc' : 'asc';
      const rows = await seek(principal.partition, {
        limit: query.size + 1,
        order: backward ? flipped : sort,
        ...(from !== undefined ? { from } : {}),
        ...(query.filters !== undefined ? { filters: query.filters } : {}),
      });
      const more = rows.length > query.size;
      const data = rows.slice(0, query.size);
      if (backward) data.reverse();
      // Going forward, a cursor means there is a page behind; going backward, the cursor's own
      // row is ahead. The extra row answers the direction we walked.
      const hasNext = backward ? true : more;
      const hasPrev = backward ? more : from !== undefined;
      const first = data[0];
      const last = data.at(-1);
      return {
        result: {
          data,
          meta: {
            nextCursor: hasNext && last !== undefined ? cursorOf(last) : null,
            prevCursor: hasPrev && first !== undefined ? cursorOf(first) : null,
            hasNext: hasNext && last !== undefined,
            hasPrev: hasPrev && first !== undefined,
          },
        },
      };
    });
  }

  async overview(principal: CryptoPrincipal): Promise<CryptoOverview> {
    this.#assertPartition(principal);
    return this.#perform(principal, null, undefined, 'crypto:keys:read', async () => {
      const keys = await this.store.listKeys(principal.partition);
      const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
      const counts = await this.store.auditCounts(principal.partition, since);
      let versions = 0;
      for (const key of keys) {
        versions += (await this.store.versions(key.partition, key.name)).length;
      }
      return {
        result: {
          partition: principal.partition,
          keys: keys.filter((key) => key.deletedAt === undefined).length,
          versions,
          operations24h: counts.operations,
          denied24h: counts.denied,
          errors24h: counts.errors,
          ...(counts.lastAt !== undefined ? { lastOperationAt: counts.lastAt } : {}),
        },
      };
    });
  }

  whoami(principal: CryptoPrincipal): Whoami {
    this.#assertPartition(principal);
    return {
      resource: 'urn:agora:crypto',
      partition: principal.partition,
      capabilities: [...principal.capabilities],
      ...(principal.clientId !== undefined ? { clientId: principal.clientId } : {}),
    };
  }
}

/** The audit operations the service knows, exported for the console's filters. */
export const KNOWN_AUDIT_OPERATIONS: readonly CryptoAuditOperation[] = CRYPTO_AUDIT_OPERATIONS;
