---
'@adonis-agora/crypto': patch
---

**The Redis transport serves on Redis 5 again.** 1.2.0 moved the serve loop to a fractional `BRPOP`
timeout (100 ms) so `stop()` would not sit out a whole second. Redis 5 parses that timeout as an
integer and rejects a fraction, and the loop died before serving, so on a 5.x server the transport was
a boot failure. 1.1.x ran on Redis 5, which made that a platform floor moved inside a minor.

The driver now probes once, on its first park, with a real `BRPOP` rather than reading `INFO`, and
falls back to a whole-second block when the server refuses the fraction. A proxy or fork that accepts
the syntax still gets the fast path; only a server that actually refuses it pays the second. Only
Redis 5's wording downgrades the block — a network failure still throws. A refused call leaves the
connection usable, measured against Redis 5.0.14: the error comes back in 1 ms and `PING`/`BRPOP` then
behave normally.

Measured against real servers, shutdown:

- Redis 5.0.14 — 1095 ms, what 1.1.x always cost, and it serves again.
- Redis 6.0.20 — 205 ms, the 1.2.0 gain, kept.
