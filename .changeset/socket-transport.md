---
"@adonis-agora/crypto": minor
---

Add `transports.socket()`, a realtime broker driver over an `@adonisjs/socket` v1 channel: the control plane registers a channel on its socket router and the tenant sends the same call envelope through a WebSocket request/ack. `@adonisjs/socket` stays an optional peer loaded lazily on both sides; HTTP and every other driver are unchanged.
