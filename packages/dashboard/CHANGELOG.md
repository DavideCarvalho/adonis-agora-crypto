# @adonis-agora/crypto-dashboard

## 1.0.2

### Patch Changes

- [#54](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/54) [`4491b64`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/4491b649909ddbe44df69131c8ac2f610e8dac39) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - chore(deps): refresh dependency versions within patch/minor ranges.

## 1.0.1

### Patch Changes

- [#52](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/52) [`3bfbdc8`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/3bfbdc8d5f154cb6dbd8f447a5b8c4ed603b17c2) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - **Post-quantum cryptography.** Adds the 18 NIST-standardized key types — ML-KEM (FIPS 203), ML-DSA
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

## 1.0.0

### Major Changes

- [#40](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/40) [`c72dc96`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/c72dc968e997b91eddb9c3b00f014bb8fc6b4ccd) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - 1.0 release candidate: crypto joins the rest of the Agora libraries on the 1.x line. One breaking change: the deprecated `ctx.cryptoEnvelope` alias is gone; read the opened envelope from `ctx.agora.envelope`.

### Minor Changes

- [`ede8939`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/ede8939d298d3a611dc172bb2e0c8b58b971f45f) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Security: federated console commands are authenticated. Before, anyone who could publish on the app's Redis could rotate, delete or re-policy its keys (flip `exportable` / `deletionAllowed`) with any actor and capabilities, and forge the answers.
  
  **Breaking:** an app's `consoleCommands` must resolve a mode, or its web process fails at boot with the line to add (ace commands are not affected). The console side needs nothing:
  
  - **Crypto, automatic on the console:** the console (which always runs a crypto server) seals every command with its own `aes256-gcm` key `console-crypto` in the federated app's partition, created at boot (`controlPlane.crypto: false` turns that off). The owning app opens it with `consoleCommands.crypto: { cipher }`, a client of the console's crypto server for its partition, with no grant: a crypto server lets an app decrypt with the `console-*` keys of its own partition implicitly (decrypt only, never another partition's; an explicit `crypto:decrypt:console-*` is harmless). The app cannot pick this by itself: it runs its own crypto server, not the console's. `crypto.owns` lets a third-party cipher (KMS, Vault, HSM) recognize its ciphertext format.
  - **authkit app-call tokens, automatic:** with `@adonis-agora/authkit-client` booted (`apps` on the console, `service` on the app), each command carries the console app's app-call token and the app verifies it; what authkit granted the console app on the app (`crypto:console:*`, or finer) caps it. `controlPlane.token: false` / `consoleCommands.verifyTenant: false` turn it off.
  - **Token (explicit):** `controlPlane.token` + `consoleCommands.verifyTenant` (a control plane falls back to its own), sealed to the app's own X25519 `console-commands` key, read from the app's store.
  - **Shared secret:** the same `secret` on both sides (HMAC on every command and answer).
  
  In every mode commands over a minute old and replays are refused, answers are authenticated, and a refused token answers `401`. Also breaking: the default crypto key is renamed `crypto-console` → `console-crypto`; a control plane's `consoleCommands` serves no partition until `partitions` lists them; an app refuses a command without capabilities (403, code `capabilities-required`; the console always sends the viewer's, narrowed to the crypto console set, the whole set when `authorize` does not narrow); `crypto:console:read` / `:write` / `:*` work as aliases on tokens and viewer capabilities (compared literally); refusals name who lacks the capability (the viewer, the console's token, or the app's `consoleCommands.capabilities`); no console command may touch the `console-commands` or crypto-mode key.
  
  **Breaking (console):** the console's own partitions now honor `authorize`'s `capabilities` (before, only federated commands did, so a viewer granted `crypto:keys:read` could still create, rotate, re-policy and delete keys locally). Create, rotate, policy and delete need `crypto:keys:manage` (403 with a clear message), a test the key's operations, a rewrap `crypto:rewrap:<key>`; reading metadata and the audit stays allowed to everyone let in. An `authorize` that returns no `capabilities` keeps the whole console set. `authorize` answers take the shape shared by every Agora console (`{ allowed, apps?, tenants?, capabilities?, access? }`; malformed `capabilities` grant nothing, `access: 'read'` keeps reading only (no key test), `anyAuthorize` keeps the deciding grant); `authorizeByToken` takes the same grant (`access`, `apps`, `tenants`, `capabilities`). `/meta` returns the viewer's `capabilities` and the page disables what the viewer may not do.
  
  New: `encrypt` takes an optional `partition` to seal with another partition's key (HTTP, broker transports, service, `CryptoClient`): encrypt only, with an explicit `crypto:seal:<key>` grant (`crypto:*` does not count), audited in the target partition. Every other operation refuses another partition. Clients report a server that predates it instead of returning an unopenable ciphertext. A missing `console-*` key in the target partition is created there (`aes256-gcm`) by the first seal, audited as a creation by the sealing caller (`metadata.provisionedBy: 'seal'`), so separate apps coordinate console keys by themselves; `sealProvisioning: false` turns that off.
  
  New doctor checks: `crypto.console-commands` (resolved modes, error when unauthenticated) and `crypto.console-commands-key` (deep: keys exist and round-trip).
  
  New: `hasKey({ key })` on every crypto operations surface (in process, `CryptoClient`, the broker transports; `POST /v1/has-key`): whether a key exists in the caller's own partition, with decrypt's authorization (an app's own `console-*` keys need none), `false` when missing, never audited. The console key checks use it instead of a decrypt probe, so a boot no longer writes `decrypt` error rows. In crypto mode an automatic authkit app-call token that cannot be minted no longer blocks a command: it goes crypto-only, with one warning naming the grant, and is retried after 5 minutes.

- [#41](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/41) [`c88b503`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/c88b503985d874a571c52ba5ee10b05ea32c50a7) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Keys now carry `updatedAt` / `updatedBy` from the moment they are created (equal to `createdAt` /
  `createdBy`), so every key shows both timestamps; rotations, policy changes and deletes keep moving
  `updatedAt`. Key versions and the audit trail stay append-only (`createdAt` / `at` only). The
  console's key detail always shows Created and Updated (`—` when a key never recorded one), the key
  list's Created cell carries the full timestamp in its tooltip, and `crypto:keys:list` /
  `crypto:keys:show` print the timestamps too. No schema change: the columns already existed.

## 1.0.0-rc.2

### Minor Changes

- [`ede8939`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/ede8939d298d3a611dc172bb2e0c8b58b971f45f) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Security: federated console commands are authenticated. Before, anyone who could publish on the app's Redis could rotate, delete or re-policy its keys (flip `exportable` / `deletionAllowed`) with any actor and capabilities, and forge the answers.
  
  **Breaking:** an app's `consoleCommands` must resolve a mode, or its web process fails at boot with the line to add (ace commands are not affected). The console side needs nothing:
  
  - **Crypto, automatic on the console:** the console (which always runs a crypto server) seals every command with its own `aes256-gcm` key `console-crypto` in the federated app's partition, created at boot (`controlPlane.crypto: false` turns that off). The owning app opens it with `consoleCommands.crypto: { cipher }`, a client of the console's crypto server for its partition, with no grant: a crypto server lets an app decrypt with the `console-*` keys of its own partition implicitly (decrypt only, never another partition's; an explicit `crypto:decrypt:console-*` is harmless). The app cannot pick this by itself: it runs its own crypto server, not the console's. `crypto.owns` lets a third-party cipher (KMS, Vault, HSM) recognize its ciphertext format.
  - **authkit app-call tokens, automatic:** with `@adonis-agora/authkit-client` booted (`apps` on the console, `service` on the app), each command carries the console app's app-call token and the app verifies it; what authkit granted the console app on the app (`crypto:console:*`, or finer) caps it. `controlPlane.token: false` / `consoleCommands.verifyTenant: false` turn it off.
  - **Token (explicit):** `controlPlane.token` + `consoleCommands.verifyTenant` (a control plane falls back to its own), sealed to the app's own X25519 `console-commands` key, read from the app's store.
  - **Shared secret:** the same `secret` on both sides (HMAC on every command and answer).
  
  In every mode commands over a minute old and replays are refused, answers are authenticated, and a refused token answers `401`. Also breaking: the default crypto key is renamed `crypto-console` → `console-crypto`; a control plane's `consoleCommands` serves no partition until `partitions` lists them; an app refuses a command without capabilities (403, code `capabilities-required`; the console always sends the viewer's, narrowed to the crypto console set, the whole set when `authorize` does not narrow); `crypto:console:read` / `:write` / `:*` work as aliases on tokens and viewer capabilities (compared literally); refusals name who lacks the capability (the viewer, the console's token, or the app's `consoleCommands.capabilities`); no console command may touch the `console-commands` or crypto-mode key.
  
  **Breaking (console):** the console's own partitions now honor `authorize`'s `capabilities` (before, only federated commands did, so a viewer granted `crypto:keys:read` could still create, rotate, re-policy and delete keys locally). Create, rotate, policy and delete need `crypto:keys:manage` (403 with a clear message), a test the key's operations, a rewrap `crypto:rewrap:<key>`; reading metadata and the audit stays allowed to everyone let in. An `authorize` that returns no `capabilities` keeps the whole console set. `authorize` answers take the shape shared by every Agora console (`{ allowed, apps?, tenants?, capabilities?, access? }`; malformed `capabilities` grant nothing, `access: 'read'` keeps reading only (no key test), `anyAuthorize` keeps the deciding grant); `authorizeByToken` takes the same grant (`access`, `apps`, `tenants`, `capabilities`). `/meta` returns the viewer's `capabilities` and the page disables what the viewer may not do.
  
  New: `encrypt` takes an optional `partition` to seal with another partition's key (HTTP, broker transports, service, `CryptoClient`): encrypt only, with an explicit `crypto:seal:<key>` grant (`crypto:*` does not count), audited in the target partition. Every other operation refuses another partition. Clients report a server that predates it instead of returning an unopenable ciphertext. A missing `console-*` key in the target partition is created there (`aes256-gcm`) by the first seal, audited as a creation by the sealing caller (`metadata.provisionedBy: 'seal'`), so separate apps coordinate console keys by themselves; `sealProvisioning: false` turns that off.
  
  New doctor checks: `crypto.console-commands` (resolved modes, error when unauthenticated) and `crypto.console-commands-key` (deep: keys exist and round-trip).
  
  New: `hasKey({ key })` on every crypto operations surface (in process, `CryptoClient`, the broker transports; `POST /v1/has-key`): whether a key exists in the caller's own partition, with decrypt's authorization (an app's own `console-*` keys need none), `false` when missing, never audited. The console key checks use it instead of a decrypt probe, so a boot no longer writes `decrypt` error rows. In crypto mode an automatic authkit app-call token that cannot be minted no longer blocks a command: it goes crypto-only, with one warning naming the grant, and is retried after 5 minutes.

## 1.0.0-rc.1

### Minor Changes

- [#41](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/41) [`c88b503`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/c88b503985d874a571c52ba5ee10b05ea32c50a7) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Keys now carry `updatedAt` / `updatedBy` from the moment they are created (equal to `createdAt` /
  `createdBy`), so every key shows both timestamps; rotations, policy changes and deletes keep moving
  `updatedAt`. Key versions and the audit trail stay append-only (`createdAt` / `at` only). The
  console's key detail always shows Created and Updated (`—` when a key never recorded one), the key
  list's Created cell carries the full timestamp in its tooltip, and `crypto:keys:list` /
  `crypto:keys:show` print the timestamps too. No schema change: the columns already existed.

## 1.0.0-rc.0

### Major Changes

- [#40](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/40) [`c72dc96`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/c72dc968e997b91eddb9c3b00f014bb8fc6b4ccd) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - 1.0 release candidate: crypto joins the rest of the Agora libraries on the 1.x line. One breaking change: the deprecated `ctx.cryptoEnvelope` alias is gone; read the opened envelope from `ctx.agora.envelope`.

## 0.4.0

### Minor Changes

- [#38](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/38) [`7f56709`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/7f567098971e8b2e2d2bf2e568c0c7ce56ad72b5) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Federated console. An app that runs crypto standalone (its own store and root key) can appear in another app's console: the console lists it in `console.federatedApps`, reads its key metadata, versions and audit straight from its tables (never the `material` column: a new `metadataOnly` Lucid store), and sends every key operation (create, rotate, policy, delete, test, rewrap; never export) to the app over Redis. The owning app opts in with `consoleCommands` (`actions`, `capabilities`) and runs each operation through its own service and audit, with the other console's viewer as the actor and `console:<appLabel>` as the client; the console's `authorize` may narrow it with a new `capabilities` field. New routes: `GET /api/apps`, `POST /api/keys/:name/test` (a probe round trip, audited, no plaintext), `POST /api/keys/:name/rewrap`. The App picker shows a federated badge and notice, a Test button on the key page, and a read-only federated app disables the key operations.

## 0.3.5

### Patch Changes

- [#37](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/37) [`51276ce`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/51276ce20df3ca59294bd32ad9a3a2eb15c26ac9) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Scope picker: the button is named "App: Hub" / "Organization: Globex" for screen readers, search also matches the hint, the highlight stays on a real option when the list shrinks, and focus returns to the button after a pick.

## 0.3.4

### Patch Changes

- [#36](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/36) [`7aafd49`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/7aafd4999ac4499b1db23bd3482bdbc5f7fd57b1) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Console: the topbar App picker is now the shared kit picker (`ScopeMenu`, a fixed `ScopeChip` when there is only one app), the same one telescope uses; the pick still lives in `?app=` in the hash. Going to another console (switcher, ⌘K, search results, sidebar links) keeps this page's `?app=` and `?tenant=`. The console kit copy is updated from the canonical kit.

## 0.3.3

### Patch Changes

- [#33](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/33) [`686b789`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/686b789d10ce76c5615736ee6fdbb4ada8d33a13) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Console: creatable comboboxes keep the typed text when you leave the field, and server-side suggestions no longer wipe what you are typing.

## 0.3.2

### Patch Changes

- [#32](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/32) [`eac3997`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/eac3997f7054d7c0e3399dbaf232a790338dd906) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Console pickers with autocomplete (the kit's new `ComboSelect`): the topbar app picker, and the Audit page's key and operation filters. The key filter offers the app's keys (searched on the server as you type) and still takes any typed name. The New key dialog lists the key types the server reports in `/meta`.

## 0.3.1

### Patch Changes

- [#30](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/30) [`6239c79`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/6239c79341ffb97cddf3cc171e260144d43372e1) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Console ⌘K: arrow keys now visibly move the selection. The highlighted item was styled with a bare `data-selected:` (cmdk marks every item `true` or `false`) and with the dialog's own surface color, so moving looked like nothing happened.

## 0.3.0

### Minor Changes

- [#28](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/28) [`409e8bd`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/409e8bd8d77624c36e7341c8ba022187bb0583a9) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - The audit trail pages by cursor, so a deep page costs the same as the first and no request counts the whole trail.
  
  - `GET /v1/audit` (and the console's `/api/audit`) accept `first`/`after` (or `last`/`before`) and answer `{ data, meta: { nextCursor, prevCursor, hasNext, hasPrev } }`, seeking on `(at, id)` with no `COUNT(*)`. `page`/`size` keep working and keep the offset envelope with its total.
  - `CryptoClient.auditCursor({ size, after, before, ...filters })` walks it from a tenant; `client.audit()` is unchanged.
  - The console's Audit page walks by cursor: Previous/Next, the walked cursors in the URL (`#/audit?after=…`), so back/forward and shared links still work. It no longer shows a row total.
  - Stores gain an optional `seekAudit` (both built-in stores implement it). The in-memory store's `listAudit` now orders ties on `at` by `id`, like the SQL store.
  - New migration `add_crypto_audit_filter_indexes` (published by `configure`): one index per audit filter (key, operation, result, actor) plus `(app, at, id)`, built `CONCURRENTLY` on Postgres. Opt-in: run it once on existing installs (see Getting started).
  - Fix: `node ace add @adonis-agora/crypto` failed while publishing its stubs (no destination, and backticks the stub template could not compile); the config and migration stubs now publish.

## 0.2.0

### Minor Changes

- [#27](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/27) [`48979d0`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/48979d0b6f9c8cfefbefaab7ac1895aa8a48ecac) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - The console's filters now live in the URL, so a view can be shared, bookmarked and reloaded, and back/forward step through it: the app picked in the topbar, the Keys search and page, and the Audit key, operation, result and page. They sit in the hash's query (`#/audit?app=billing&result=denied`); a value at its default is left out, so existing links (including `#/keys?key=<name>`) open as before, and the picked app is kept when you move between pages.

## 0.1.2

### Patch Changes

- [#22](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/22) [`7523a85`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/7523a8584e2fff63912c444dad4b911e5531719c) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - Three fixes found while building the Agora hub.
  
  **The console mounted two page routes.** It registered `/<path>` **and** `/<path>/`; AdonisJS
  normalizes the trailing slash, so those are the same route and the app died at boot with
  `Duplicate route found. "GET: /<path>"`. One route is registered now (a request to `/<path>/` still
  reaches it, because the router normalizes the URL).
  
  **The console SPA threw "Illegal invocation" in Chrome.** Its API client stored `fetch` and called it
  as `this.fetcher(...)`, which passes the instance as `this`; Chrome's `fetch` only accepts the global
  object, so the console rendered an error while the API itself was fine (Node ignores `this`, which
  is why tests never saw it). The fetcher is bound to `globalThis` once, and the console switcher's
  `fetch` is explicitly `globalThis.fetch`.
  
  **`schema` was accepted and ignored.** `inSchema` only rewrote the table names of another package's
  tables (`config_versions`, `config_audit` — a copy that was never pointed at crypto's own), so the
  `crypto_*` DDL and queries went to `public` whatever `schema` said. It now rewrites `crypto_keys`,
  `crypto_key_versions` and `crypto_audit` in both DDL and queries, inside transactions too. Covered by
  a real-Postgres test (CI gets a Postgres service) that creates a non-default schema, forces
  `search_path` away from it, and checks the tables, the key operations and the audit trail all land
  there.

## 0.1.1

### Patch Changes

- [#13](https://github.com/DavideCarvalho/adonis-agora-crypto/pull/13) [`10bcb45`](https://github.com/DavideCarvalho/adonis-agora-crypto/commit/10bcb455c9531608f5a870724c9faf6bbe099873) Thanks [@DavideCarvalho](https://github.com/DavideCarvalho)! - ⌘K now navigates: it lists every page of the console's sidebar and every other Agora console you can open ("Go to Workflows", found by "durable" too), matched case- and accent-insensitively, before the console's own commands and the cross-console search hits. ⌘K opens even without a search endpoint, and shows the pages and consoles before anything is typed.
