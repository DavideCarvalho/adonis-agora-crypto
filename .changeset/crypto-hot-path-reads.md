---
"@adonis-agora/crypto": patch
---

Reduce crypto hot-path I/O: read a key and its version in one query via an optional
`CryptoStore.keyWithVersion` store method, run the Redis serve loop on a duplicated connection with
a long `BRPOP` that shutdown aborts immediately, and expire reply keys instead of leaking them when a
caller times out.
