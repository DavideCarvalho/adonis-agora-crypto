import { CryptoError } from '@adonis-agora/crypto-core';
import { gcmEncryption } from '../crypto-kit/index.js';

/**
 * Self-describing wire formats for post-quantum values:
 *
 * ```
 * agora:kct1:<key>:<version>:<base64url of the KEM ciphertext>
 * agora:kw1:<key>:<version>:<base64url of the KEM ciphertext>:<base64url of the AEAD payload>
 * agora:sig2:<key>:<version>:<base64url of the PQ signature>
 * ```
 *
 * The key name cannot contain `:`, and every binary segment is canonical base64url, so the
 * segments are unambiguous. `readKct` returns `undefined` for a foreign prefix (like
 * `readCiphertext`); `readKw`/`readSig2` throw `CryptoError` (like `openAead`).
 */
export const KCT_PREFIX = 'agora:kct1:';
export const KW_PREFIX = 'agora:kw1:';
export const SIG2_PREFIX = 'agora:sig2:';

// Every binary field (KEM ciphertext, AEAD payload, PQ signature) is provably non-empty:
// builders and the native adapter never emit an empty value. The `+` quantifier is intentional —
// an empty segment is malformed, not a value to tolerate.
const B64 = /^[A-Za-z0-9_-]+$/;
const VERSION = /^[1-9][0-9]{0,9}$/;
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const decode = (part: string): Buffer | undefined => {
  if (typeof part !== 'string' || !B64.test(part)) return undefined;
  const bytes = Buffer.from(part, 'base64url');
  return b64(bytes) === part ? bytes : undefined;
};

const validKey = (key: string): boolean =>
  typeof key === 'string' && key.length > 0 && !key.includes(':');
const validVersion = (version: number): boolean => VERSION.test(String(version));
const assertEnvelope = (key: string, version: number): void => {
  if (!validKey(key)) throw new CryptoError('invalid', 'crypto: invalid key name');
  if (!validVersion(version)) throw new CryptoError('invalid', 'crypto: invalid key version');
};
const assertBase64url = (part: string, field: string): void => {
  if (!decode(part)) {
    throw new CryptoError('invalid', `crypto: ${field} must be canonical base64url`);
  }
};

export function buildKct(key: string, version: number, ciphertext: string): string {
  assertEnvelope(key, version);
  assertBase64url(ciphertext, 'ciphertext');
  return `${KCT_PREFIX}${key}:${version}:${ciphertext}`;
}

export interface ParsedKct {
  key: string;
  version: number;
  ciphertext: string;
}

export function readKct(value: unknown): ParsedKct | undefined {
  if (typeof value !== 'string' || !value.startsWith(KCT_PREFIX)) return undefined;
  const parts = value.slice(KCT_PREFIX.length).split(':');
  if (parts.length !== 3) return undefined;
  const [key, version, ciphertext] = parts as [string, string, string];
  if (!key || !VERSION.test(version) || !decode(ciphertext)) return undefined;
  return { key, version: Number(version), ciphertext };
}

export function buildKw(key: string, version: number, kem: string, payload: string): string {
  assertEnvelope(key, version);
  assertBase64url(kem, 'kem');
  assertBase64url(payload, 'payload');
  return `${KW_PREFIX}${key}:${version}:${kem}:${payload}`;
}

export interface ParsedKw {
  key: string;
  version: number;
  kem: string;
  payload: string;
}

export function readKw(value: unknown): ParsedKw {
  if (typeof value !== 'string' || !value.startsWith(KW_PREFIX)) {
    throw new CryptoError('invalid', 'crypto: not an agora:kw1 ciphertext');
  }
  const parts = value.slice(KW_PREFIX.length).split(':');
  if (
    parts.length !== 4 ||
    !parts[0] ||
    !VERSION.test(parts[1] ?? '') ||
    !decode(parts[2] ?? '') ||
    !decode(parts[3] ?? '')
  ) {
    throw new CryptoError('invalid', 'crypto: malformed agora:kw1 ciphertext');
  }
  const [key, version, kem, payload] = parts as [string, string, string, string];
  return { key, version: Number(version), kem, payload };
}

export function buildSig2(key: string, version: number, signature: string): string {
  assertEnvelope(key, version);
  assertBase64url(signature, 'signature');
  return `${SIG2_PREFIX}${key}:${version}:${signature}`;
}

export interface ParsedSig2 {
  key: string;
  version: number;
  signature: string;
}

export function readSig2(value: unknown): ParsedSig2 {
  if (typeof value !== 'string' || !value.startsWith(SIG2_PREFIX)) {
    throw new CryptoError('invalid', 'crypto: not an agora:sig2 signature');
  }
  const parts = value.slice(SIG2_PREFIX.length).split(':');
  if (parts.length !== 3 || !parts[0] || !VERSION.test(parts[1] ?? '') || !decode(parts[2] ?? '')) {
    throw new CryptoError('invalid', 'crypto: malformed agora:sig2 signature');
  }
  const [key, version, signature] = parts as [string, string, string];
  return { key, version: Number(version), signature };
}

export interface KemAeadContext {
  key: string;
  version: number;
  aad?: string | undefined;
}

const purpose = (context: KemAeadContext) =>
  JSON.stringify(['agora:kw1', context.key, context.version, context.aad ?? null]);

const assertKemKey = (key: Uint8Array): void => {
  if (key.length !== 32) {
    throw new CryptoError('invalid', 'crypto: a KEM-AEAD key must be 32 bytes');
  }
};

const unreadable = () =>
  new CryptoError('invalid', 'crypto: the agora:kw1 payload did not open (tampered or wrong aad)');

/** AES-256-GCM over a KEM-derived key; the body is base64url of the Adonis ciphertext. */
export function wrapKem(key: Uint8Array, plaintext: string, context: KemAeadContext): string {
  assertKemKey(key);
  const body = gcmEncryption([b64(key)]).encrypt({ v: plaintext }, { purpose: purpose(context) });
  return b64(Buffer.from(body, 'utf8'));
}

export function unwrapKem(key: Uint8Array, payload: string, context: KemAeadContext): string {
  assertKemKey(key);
  const body = decode(payload);
  if (!body) throw new CryptoError('invalid', 'crypto: malformed agora:kw1 payload');
  try {
    const opened = gcmEncryption([b64(key)]).decrypt<{ v?: unknown }>(
      body.toString('utf8'),
      purpose(context),
    );
    const value = opened?.v;
    if (typeof value !== 'string') throw unreadable();
    return value;
  } catch (error) {
    if (error instanceof CryptoError) throw error;
    // Adonis reports a bad tag or malformed body as its own error; callers get one stable code.
    throw unreadable();
  }
}
