---
'@adonis-agora/crypto': patch
---

**Faster shutdown for the Redis transport.** The serve loop parked in `brpop` for a full second, and
`stop()` could only return once that block expired, so shutting a Redis-backed transport down cost a
second of waiting for nothing — a deploy's SIGTERM paid it too.

The loop now also parks on a `wake` list, and `stop()` pushes a token there, so the block returns at
once instead of after the timeout. The token is also how the loop tells a wake-up apart from a real
request. Measured against a real Redis 7.4: shutdown went from ~1070 ms to ~200 ms, and the request
round trip is unchanged (~20 ms either way).

The parking timeout stays at one whole second on purpose: Redis 5.0 parsed `BRPOP`'s timeout as an
integer and rejects a fraction, and only 6.0 accepted floats, so a fractional value would have fixed
the shutdown by breaking anyone on 5.x. `wake` needs no version.
