/**
 * `@adonis-agora/crypto-core` — the wire contract of the Agora crypto server: what a key is, which
 * capability gates which operation, and the shape of every request and answer. No I/O, no crypto,
 * no AdonisJS: the server, the client and every lib that talks to them share exactly these types.
 */

/** The resource (RFC 8707) every crypto server answers for: the `aud` of tenant tokens. */
export const CRYPTO_RESOURCE = 'urn:agora:crypto';

/** The key types a server can hold: 4 classical + 18 NIST post-quantum. */
export const CRYPTO_KEY_TYPES = [
  'aes256-gcm',
  'x25519',
  'ed25519',
  'hmac-sha256',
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
] as const;
export type CryptoKeyType = (typeof CRYPTO_KEY_TYPES)[number];

/** FIPS 203 KEMs (parameter set in the name). */
export const KEM_KEY_TYPES = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'] as const;
/** FIPS 204 signatures. */
export const ML_DSA_KEY_TYPES = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const;
/** FIPS 205 signatures: sha2/shake × 128/192/256 × f/s. */
export const SLH_DSA_KEY_TYPES = [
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
] as const;
export const PQ_SIGNING_KEY_TYPES = [...ML_DSA_KEY_TYPES, ...SLH_DSA_KEY_TYPES] as const;
export const PQ_KEY_TYPES = [...KEM_KEY_TYPES, ...PQ_SIGNING_KEY_TYPES] as const;
export type KemKeyType = (typeof KEM_KEY_TYPES)[number];
export type PqSigningKeyType = (typeof PQ_SIGNING_KEY_TYPES)[number];
export type PqKeyType = (typeof PQ_KEY_TYPES)[number];

const includesType = (list: readonly string[], value: unknown): boolean =>
  typeof value === 'string' && list.includes(value);
export function isCryptoKeyType(value: unknown): value is CryptoKeyType {
  return includesType(CRYPTO_KEY_TYPES, value);
}
export function isKemKeyType(value: unknown): value is KemKeyType {
  return includesType(KEM_KEY_TYPES, value);
}
export function isPqSigningKeyType(value: unknown): value is PqSigningKeyType {
  return includesType(PQ_SIGNING_KEY_TYPES, value);
}
export function isPqKeyType(value: unknown): value is PqKeyType {
  return includesType(PQ_KEY_TYPES, value);
}

/** Types that encrypt and decrypt (`x25519` seals to a public key; the others are symmetric). */
export const ENCRYPTION_KEY_TYPES: readonly CryptoKeyType[] = ['aes256-gcm', 'x25519'];
/** Types that produce a detached signature. */
export const SIGNING_KEY_TYPES: readonly CryptoKeyType[] = ['ed25519', ...PQ_SIGNING_KEY_TYPES];
/** Types with a public half. PQ public halves are raw bytes, not JWKs. */
export const ASYMMETRIC_KEY_TYPES: readonly CryptoKeyType[] = [
  'x25519',
  'ed25519',
  ...PQ_KEY_TYPES,
];

/** Every operation the server performs on a key. */
export const CRYPTO_OPERATIONS = [
  'encrypt',
  'decrypt',
  'encapsulate',
  'decapsulate',
  'rewrap',
  'datakey',
  'sign',
  'verify',
  'hmac',
] as const;
export type CryptoOperation = (typeof CRYPTO_OPERATIONS)[number];

/** Operations that are recorded in the audit trail, per key. */
export const CRYPTO_AUDIT_OPERATIONS = [
  ...CRYPTO_OPERATIONS,
  'public-key',
  'read',
  'create',
  'rotate',
  'policy',
  'delete',
  'export',
] as const;
export type CryptoAuditOperation = (typeof CRYPTO_AUDIT_OPERATIONS)[number];

/** What an operation needs on a specific key, e.g. `crypto:encrypt:orders`. */
export function cryptoScope(operation: CryptoOperation, key: string): string {
  return `crypto:${operation}:${key}`;
}

/** The capabilities that are not tied to one key. */
export const CRYPTO_SCOPES = {
  /** List keys, read a key's metadata and versions, read the audit trail. */
  keysRead: 'crypto:keys:read',
  /** Create, rotate, change policy and delete keys. */
  keysManage: 'crypto:keys:manage',
  /** Export an exportable key's material. */
  keysExport: 'crypto:keys:export',
} as const;

/** Every capability that gives full access to an operation on a key. `*` matches any segment(s). */
export const CRYPTO_WILDCARDS = [
  'crypto:*',
  'crypto:encrypt:*',
  'crypto:decrypt:*',
  'crypto:encapsulate:*',
  'crypto:decapsulate:*',
] as const;

/**
 * Where the key name sits in a required capability: `crypto:<operation>:<key>` (index 2) or
 * `crypto:keys:<scope>:<key>` (index 3). `-1` when it names no key: prefix matching applies there
 * and nowhere else, so `crypto:d*:orders` or `crypto:keys:m*` never widen a grant.
 */
function keyNameIndex(want: readonly string[]): number {
  if (want[0] !== 'crypto') return -1;
  if (want[1] === 'keys') return want.length === 4 ? 3 : -1;
  return want.length === 3 ? 2 : -1;
}

/**
 * Whether a token holding `granted` may do `required`. Segments are compared one by one; a `*`
 * matches one segment, and a trailing `*` matches every remaining segment. So `crypto:*` matches
 * everything, `crypto:encrypt:*` matches every key of `encrypt`, and `crypto:*:orders` matches
 * every operation on `orders` — but nothing is implied: a token with `crypto:encrypt:orders` cannot
 * decrypt, and a metadata capability never grants an operation.
 *
 * In the key-name segment only, a segment that ends in `*` after a prefix (`subject_*`) matches a
 * key name starting with that prefix: `crypto:decrypt:subject_*` opens `subject_42`, not `orders`.
 */
export function capabilityAllows(granted: readonly string[], required: string): boolean {
  const want = required.split(':');
  for (const capability of granted) {
    if (typeof capability !== 'string' || capability === '') continue;
    const have = capability.split(':');
    let matched = true;
    for (let index = 0; index < have.length; index += 1) {
      const segment = have[index];
      if (segment === '*') {
        // A `*` before the last one stands for exactly one segment, so it needs one to consume;
        // only the last `*` may match nothing (`a:*` covers `a`, `a:*:*` does not).
        if (index >= want.length && index !== have.length - 1) {
          matched = false;
          break;
        }
        continue;
      }
      if (
        segment !== undefined &&
        segment.length > 1 &&
        segment.endsWith('*') &&
        index === keyNameIndex(want) &&
        (want[index] ?? '').length >= segment.length &&
        (want[index] ?? '').startsWith(segment.slice(0, -1)) &&
        !(want[index] ?? '').includes('*')
      ) {
        continue;
      }
      if (index >= want.length || segment !== want[index]) {
        matched = false;
        break;
      }
    }
    if (!matched) continue;
    // A trailing `*` covers the rest; otherwise the shapes must have the same length.
    if (have.length === want.length || have[have.length - 1] === '*') return true;
  }
  return false;
}

/** The first of `required` the token does not hold, or `undefined` when it holds all of them. */
export function missingCapability(
  granted: readonly string[],
  required: readonly string[],
): string | undefined {
  return required.find((capability) => !capabilityAllows(granted, capability));
}

/** A key name: lowercase, one flat path segment, no `:` (it would break a capability). */
export const KEY_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,62}$/;

export function isValidKeyName(value: unknown): value is string {
  return typeof value === 'string' && KEY_NAME_PATTERN.test(value);
}

export function assertKeyName(value: unknown): string {
  if (!isValidKeyName(value)) {
    throw new Error(
      `crypto: invalid key name ${JSON.stringify(value)} (lowercase letters, digits, "_" and "-", starting with a letter, at most 63 characters)`,
    );
  }
  return value;
}

/** An OKP public JWK (RFC 8037): the only shape a server ever publishes. */
export interface PublicJwk {
  kty: 'OKP';
  crv: 'X25519' | 'Ed25519';
  x: string;
  kid: string;
  use?: 'enc' | 'sig';
  alg?: 'EdDSA' | 'ECDH-ES';
}

/** A PQ public half: `x` is base64url raw-public bytes; no JWK exists for these algorithms. */
export interface PqPublicKey {
  kty: 'AKP';
  alg: PqKeyType;
  x: string;
  kid: string;
}
export type StoredPublicKey = PublicJwk | PqPublicKey;
export interface Jwks {
  keys: PublicJwk[];
}

/** One version of a key, as metadata. Never contains key material. */
export interface CryptoKeyVersionView {
  version: number;
  createdAt: string;
  createdBy: string;
  /** The kit key id: present on `x25519` and `ed25519`. */
  kid?: string;
  /** The public half: an OKP JWK on `x25519`/`ed25519`, raw bytes on PQ keys. */
  publicKey?: StoredPublicKey;
  /**
   * `latest` is what new writes use; `decryptable` is an older version still accepted down to
   * `minDecryptionVersion`; `retired` is below it and can no longer be used to decrypt.
   */
  status: 'latest' | 'decryptable' | 'retired';
}

/** A named key and its versions, as the console, the CLI and the dev tools list it. */
export interface CryptoKeyView {
  partition: string;
  name: string;
  type: CryptoKeyType;
  description?: string;
  latestVersion: number;
  minDecryptionVersion: number;
  deletionAllowed: boolean;
  exportable: boolean;
  /** ISO 8601: when the key was created. */
  createdAt: string;
  createdBy: string;
  /**
   * ISO 8601: the last change (rotation, policy, delete). Equal to `createdAt` on a new key; absent
   * on a key created before 1.0 and never changed since.
   */
  updatedAt?: string;
  updatedBy?: string;
  /** Set once the key was deleted; a deleted key no longer serves operations. */
  deletedAt?: string;
  versions: CryptoKeyVersionView[];
}

/** One row of the audit trail. Never contains plaintext or key material. */
export interface CryptoAuditRecord {
  id: string;
  at: string;
  partition: string;
  key?: string;
  version?: number;
  operation: CryptoAuditOperation;
  /** `actor ?? sub`: a person (via `act`), a service client, `cli:<user>`, `mcp:<id>`. */
  actor: string;
  clientId?: string;
  result: 'ok' | 'denied' | 'error';
  error?: string;
  metadata?: Record<string, string | number | boolean>;
}

/* -------------------------------------------------------------------------------------------- */
/* Requests and answers                                                                          */
/* -------------------------------------------------------------------------------------------- */

export interface EncryptInput {
  key: string;
  plaintext: string;
  /** Additional authenticated data: the same string must reach `decrypt`. */
  aad?: string;
  /** Encrypt with a specific version instead of the latest. Default: latest. */
  version?: number;
  /**
   * Seal for another app: encrypt with `key` of this partition instead of the token's. Encrypt
   * only (nothing ever decrypts across partitions), and only with an explicit `crypto:seal:<key>`
   * grant (prefix wildcards work: `crypto:seal:console-*`; `crypto:*` does not count); audited in
   * that partition. Omitted: the token's own.
   */
  partition?: string;
}

/** {@link CryptoClient.hasKey}: whether a key exists in the caller's own partition. */
export interface HasKeyInput {
  key: string;
}

/** The wire answer of `has-key` (the client returns `exists`). */
export interface HasKeyResult {
  key: string;
  exists: boolean;
}

export interface EncryptResult {
  key: string;
  version: number;
  ciphertext: string;
  /** The partition that sealed it, echoed when the input named one. */
  partition?: string;
}

/** What sealing for another partition needs on a key (see {@link EncryptInput.partition}). */
export function sealScope(key: string): string {
  return `crypto:seal:${key}`;
}

/**
 * Client side of {@link EncryptInput.partition}: a server that predates it ignores the field and
 * encrypts in the caller's own partition, which nobody could open where it is going. A result
 * that does not echo the partition is turned into this clear error instead.
 */
export function assertSealedFor<T extends { partition?: string | undefined }>(
  input: { partition?: string | undefined },
  result: T,
): T {
  if (input.partition === undefined || result?.partition === input.partition) return result;
  throw new CryptoError(
    'unsupported',
    `crypto: the crypto server ignored \`partition: "${input.partition}"\` (it predates sealing for another partition): upgrade @adonis-agora/crypto on the crypto server, or configure \`crypto\` explicitly`,
  );
}

export interface DecryptInput {
  key: string;
  ciphertext: string;
  aad?: string;
  /**
   * Who/why this open is for, recorded in the audit trail (`metadata.context`). NEVER put the
   * plaintext or a secret here: it is stored as-is, e.g. `user:42`, `grant:7`, `boot`.
   */
  context?: string;
}

export interface DecryptResult {
  key: string;
  version: number;
  plaintext: string;
}

export interface EncapsulateInput {
  key: string;
  /** Audit context only; never a secret. */
  context?: string;
}
export interface EncapsulateResult {
  key: string;
  version: number;
  /** `agora:kct1:<key>:<version>:<base64url>` — what `decapsulate` consumes. */
  ciphertext: string;
  /** base64url raw KEM shared secret. Run HKDF-SHA256 before using it as an AEAD key. */
  sharedSecret: string;
}
export interface DecapsulateInput {
  key: string;
  ciphertext: string;
  context?: string;
}
export interface DecapsulateResult {
  key: string;
  version: number;
  sharedSecret: string;
}

export interface RewrapInput {
  key: string;
  ciphertext: string;
  /** Re-encrypt to a different (possibly PQ) key instead of the same key's latest version. */
  toKey?: string;
  /**
   * The aad the *source* ciphertext was sealed with; a mismatch fails the call. When `toKey` is
   * set, the destination is bound to the same value unless `toAad` overrides it.
   */
  aad?: string;
  /**
   * Bind the migrated ciphertext to this aad instead of {@link aad}. Pass `null` to drop the
   * binding entirely; `''` is a real (empty) aad, not a way to remove one. Works without `toKey`
   * too, to rebind the latest version of the same key.
   */
  toAad?: string | null;
  /** Same as {@link DecryptInput.context}: recorded in the audit trail, never a secret. */
  context?: string;
}

export interface RewrapResult {
  key: string;
  version: number;
  ciphertext: string;
}

export interface DataKeyInput {
  /** The key that wraps the data key (an `aes256-gcm` key). */
  key: string;
  aad?: string;
  /** Same as {@link DecryptInput.context}: recorded in the audit trail, never a secret. */
  context?: string;
  /** Return the plaintext data key too. Default `true`; `false` is the "wrapped only" mode. */
  plaintext?: boolean;
}

export interface DataKeyResult {
  key: string;
  version: number;
  /** The data key, base64url. Absent when `plaintext: false`. */
  plaintext?: string;
  /** The data key encrypted under the named key, base64url of the ciphertext. */
  wrapped: string;
}

export interface SignInput {
  key: string;
  /** The bytes to sign: utf8 text or base64url bytes. */
  message: string;
  encoding?: 'utf8' | 'base64url';
}

export interface SignResult {
  key: string;
  kid: string;
  signature: string;
}

export interface VerifyInput {
  key: string;
  message: string;
  signature: string;
  encoding?: 'utf8' | 'base64url';
}

export interface VerifyResult {
  key: string;
  valid: boolean;
}

export interface HmacInput {
  key: string;
  message: string;
  encoding?: 'utf8' | 'base64url';
}

export interface HmacResult {
  key: string;
  /** base64url HMAC-SHA256 of the message under the key's latest version. */
  hmac: string;
}

export interface ClassicalPublicKeyResult {
  key: string;
  type: 'x25519' | 'ed25519';
  kid: string;
  jwk: PublicJwk;
  jwks: Jwks;
}
export interface PqPublicKeyResult {
  key: string;
  type: PqKeyType;
  kid: string;
  /** base64url raw-public bytes. */
  publicKey: string;
}
export type PublicKeyResult = ClassicalPublicKeyResult | PqPublicKeyResult;

/** A batch call: answers in the same order as the inputs. */
export interface BatchResult<T> {
  results: T[];
}

export interface CreateKeyInput {
  name: string;
  type: CryptoKeyType;
  description?: string;
  /** Allow `delete` later. Default `false`: a key that could be deleted by accident is a bug. */
  deletionAllowed?: boolean;
  /** Allow `export` of the private material. Default `false`. */
  exportable?: boolean;
}

export interface KeyPolicyInput {
  description?: string | null;
  minDecryptionVersion?: number;
  deletionAllowed?: boolean;
  exportable?: boolean;
}

export interface ExportKeyResult {
  key: string;
  type: CryptoKeyType;
  version: number;
  /**
   * The private key: base64url bytes for symmetric types, a private JWK for `x25519`/`ed25519`,
   * and base64url private material for post-quantum types (a seed for ML-KEM/ML-DSA; the expanded
   * `raw-private` key for SLH-DSA).
   */
  material: string | Record<string, unknown>;
  kid?: string;
}

export interface Whoami {
  resource: string;
  partition: string;
  capabilities: string[];
  clientId?: string;
  expiresAt?: string;
}

/* -------------------------------------------------------------------------------------------- */
/* Errors and pages                                                                              */
/* -------------------------------------------------------------------------------------------- */

export type CryptoErrorCode =
  | 'unauthenticated'
  | 'forbidden'
  | 'invalid'
  | 'not_found'
  | 'conflict'
  | 'unsupported'
  | 'unreadable'
  | 'deleted'
  | 'not_exportable'
  | 'too_large';

/** The body every crypto endpoint answers with on failure. */
export interface CryptoErrorBody {
  error: string;
  code: CryptoErrorCode;
}

const ERROR_STATUS: Record<CryptoErrorCode, number> = {
  unauthenticated: 401,
  forbidden: 403,
  invalid: 400,
  not_found: 404,
  conflict: 409,
  unsupported: 400,
  unreadable: 500,
  deleted: 410,
  not_exportable: 403,
  too_large: 413,
};

export function statusForErrorCode(code: CryptoErrorCode): number {
  return ERROR_STATUS[code] ?? 500;
}

/** An error the server, the client and the CLI all understand. */
export class CryptoError extends Error {
  readonly code: CryptoErrorCode;
  readonly status: number;
  constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
    this.status = statusForErrorCode(code);
  }
}

export interface OffsetMeta {
  total: number;
  perPage: number;
  currentPage: number;
  lastPage: number;
  firstPage: number;
}

/** A page in the Agora list wire format (`_1x/LIST-API-SPEC.md`). */
export interface OffsetPage<T> {
  data: T[];
  meta: OffsetMeta;
}

/** The `meta` of a cursor page. A cursor is `null` when there is no page in that direction. */
export interface CursorMeta {
  nextCursor: string | null;
  prevCursor: string | null;
  hasNext: boolean;
  hasPrev: boolean;
}

/**
 * A page in the Agora cursor list wire format: no total, opaque cursors. Hand `nextCursor` back as
 * `after` (or `prevCursor` as `before`).
 */
export interface CursorPage<T> {
  data: T[];
  meta: CursorMeta;
}

/** The console's overview counters. */
export interface CryptoOverview {
  partition: string;
  keys: number;
  versions: number;
  operations24h: number;
  denied24h: number;
  errors24h: number;
  lastOperationAt?: string;
}

/* ------------------------------------------------------------------------------------------------ */
/* The typed client and its building blocks                                                        */
/*                                                                                                  */
/* They live here (and not in a `crypto-client` package) because they are the only part of this     */
/* ecosystem a non-Adonis runtime needs: the tenant side of a crypto server, a worker, a script.     */
/* They depend on `fetch`/`Buffer` only, never on `@adonisjs/core`.                                 */
/* ------------------------------------------------------------------------------------------------ */
export {
  type AuditCursorListQuery,
  type AuditListQuery,
  CryptoClient,
  CryptoClientError,
  type CryptoClientOptions,
  createCryptoClient,
  type KeyListQuery,
} from './client.js';
export {
  CryptoEnvelopeError,
  type CryptoEnvelopeErrorCode,
  type CryptoEnvelopeOptions,
  cryptoEnvelope,
  cryptoFetch,
  ENVELOPE_FIELD,
  ENVELOPE_HEADER,
  ENVELOPE_VERSION,
  type EnvelopeCipher,
} from './envelope.js';
export {
  type CryptoServerKmsOptions,
  cryptoServerKms,
  type KmsAdapterLike,
  type KmsContextLike,
} from './kms.js';
export {
  type CryptoServerSignerOptions,
  cryptoServerSigner,
  type RemoteSigner,
} from './signer.js';
export { resolveTenantToken, type TenantToken, type TenantTokenSource } from './token.js';
/* The tenant ↔ control-plane transport contract (the call channel). */
export {
  assertTransportSize,
  type CryptoTransport,
  createDedupe,
  type DedupeStore,
  MAX_TRANSPORT_MESSAGE_BYTES,
  newTransportMessageId,
  replyError,
  TRANSPORT_HTTP_PATHS,
  TRANSPORT_MESSAGE_VERSION,
  TRANSPORT_OPERATIONS,
  type TransportCall,
  type TransportCallMessage,
  TransportError,
  type TransportErrorCode,
  type TransportOperation,
  type TransportReplyMessage,
  transportDedupeKey,
} from './transport.js';
export { isHttpUrl, isServerUrlSource, ServerUrl, type ServerUrlSource } from './url.js';
