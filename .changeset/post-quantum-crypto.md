---
'@adonis-agora/crypto-core': minor
'@adonis-agora/crypto': minor
'@adonis-agora/crypto-react': minor
'@adonis-agora/crypto-dashboard': patch
'@adonis-agora/crypto-integrations': patch
---

**Post-quantum cryptography.** Adds the 18 NIST-standardized key types — ML-KEM (FIPS 203), ML-DSA
(FIPS 204) and SLH-DSA (FIPS 205) — with `encapsulate`/`decapsulate` operations and versioned
`agora:kct1:` ciphertexts, PQ `sign`/`verify` with `agora:sig2:`, and `rewrap({ toKey })` for
migrating ciphertexts between algorithms (including classical ↔ PQ) without returning the plaintext.
A cross-key rewrap takes `aad` for the source and an optional `toAad` to rebind the destination.

The React package gains browser PQ keys via `@noble/post-quantum`: `generatePqKeyPairPq`,
`pqKeyPairFromSeed`, `publicPqKey`, `sealPqTo`/`openPqWith` with `agora:pk2:` (ML-KEM + HKDF-SHA256
+ AES-256-GCM), and `signPq`/`verifyPq`. Interop with the server is tested in both directions for all
18 variants.

Existing key types, envelopes (`agora:ct1:`, `agora:pk1:`, `agora:sig1:`) and JWKS are unchanged;
the frozen crypto kit is untouched. PQ public halves are raw base64url, never JWKS entries, and the
server always derives them from sealed material rather than trusting a stored column.

Note for anyone importing server PQ material in the browser: only the private blob's length is
checked, so key material must stay labelled by algorithm. A same-length blob from another family
yields a different key, and arbitrary bytes as an SLH-DSA key sign but never verify.
