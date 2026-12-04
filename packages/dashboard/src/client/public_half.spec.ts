import { describe, expect, it } from 'vitest';
import { hasPublicHalf, isPqHalf, type KeyType, type Meta, type PublicHalf } from './crypto-client';

describe('published halves', () => {
  it('labels an AKP half as PQ and a JWK-shaped one as classical', () => {
    // A PQ half is raw base64url with an `alg` and `kty: 'AKP'`.
    const pq: PublicHalf = { kty: 'AKP', alg: 'ml-kem-768', x: 'AAAA', kid: 'pq1:abc' };
    expect(isPqHalf(pq)).toBe(true);

    // A classical half is a JWK: `crv`, no `kty`.
    const classical: PublicHalf = { crv: 'X25519', x: 'BBBB', kid: 'k-1' };
    expect(isPqHalf(classical)).toBe(false);

    // A version from a server older than the PQ release has no `kty` at all; it is not PQ.
    const legacy = { crv: 'Ed25519', x: 'CCCC', kid: 'k-2' } as PublicHalf;
    expect(isPqHalf(legacy)).toBe(false);
  });

  it('lists a public half for every asymmetric type and only those', () => {
    // This mirrors ASYMMETRIC_KEY_TYPES in core, which the dashboard cannot import: a type added
    // there must be added here or the panel silently hides its public half.
    const withHalf: KeyType[] = [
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
    for (const type of withHalf) expect(hasPublicHalf(type)).toBe(true);
    // Symmetric types publish nothing.
    for (const type of ['aes256-gcm', 'hmac-sha256'] as KeyType[]) {
      expect(hasPublicHalf(type)).toBe(false);
    }
  });

  it('agrees with the type list the server advertises', () => {
    // `meta.keyTypes` is what the console receives from the server; the picker must not be a
    // narrower hand-written copy that quietly omits a type the server would accept.
    const meta: Meta = {
      apps: ['shop'],
      defaultPartition: 'shop',
      topology: 'standalone',
      actor: 'cli:davi',
      keyTypes: [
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
      ],
      capabilityLegend: [],
    };
    expect(meta.keyTypes).toHaveLength(22);
    // Every advertised asymmetric type must render a public-half panel.
    for (const type of meta.keyTypes) {
      if (type === 'aes256-gcm' || type === 'hmac-sha256') continue;
      expect(hasPublicHalf(type)).toBe(true);
    }
  });
});
