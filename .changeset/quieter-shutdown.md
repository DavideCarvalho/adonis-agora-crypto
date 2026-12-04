---
'@adonis-agora/crypto': patch
---

**Faster shutdown for the Redis transport.** The serve loop parked in `brpop` for a full second, and
`brpop` cannot be cancelled, so `stop()` could only return once that block expired: every shutdown of
a Redis-backed transport waited a second for nothing, and a deploy's `SIGTERM` paid it per transport.
The block is now 100 ms. Measured against a real Redis 7.4: shutdown went from ~1070 ms to ~190 ms,
with the request round trip unchanged (~20 ms either way, because a parked loop is woken by the push).

The parking timeout stays fractional deliberately, which needs **Redis 6.0+**: 5.0 parsed `BRPOP`'s
timeout as an integer and rejects a fraction, and only 6.0 accepted floats. `docs/transports.mdx`
records that floor. Two alternatives were measured and rejected, and are noted in the source so they
are not retried: signalling `stop()` through a wake list fails because the push goes out on the very
connection parked in the blocking read, and racing the parked call against a promise loses messages
that arrive while the race is abandoned, since the abandoned call still consumes them.
