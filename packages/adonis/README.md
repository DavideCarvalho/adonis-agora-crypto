# @adonis-agora/crypto

A crypto server and in-process service for AdonisJS — a small HashiCorp Vault Transit. Named,
versioned keys per app; encrypt, decrypt, rewrap, data keys, sign, verify and hmac over HTTP or in
process; capability-gated, fully audited, and a KMS root for the other Agora libs.

```sh
node ace add @adonis-agora/crypto
```

```ts
import crypto from '@adonis-agora/crypto/services/main'

const { ciphertext } = await crypto.encrypt({ key: 'media', plaintext: url })
const { plaintext } = await crypto.decrypt({ key: 'media', ciphertext })
```

## Live config reload

`config/crypto.ts` may export a plain config or a `configProvider` from `@adonisjs/core`
(`configProvider.create(async (app) => defineConfig({ ... }))`). `crypto.reload()` re-resolves
that source (or takes a config directly: `crypto.reload(nextConfig)`), validates it and swaps the
config-dependent runtime in place; the singleton stays the same and a failed reload keeps the
previous config running.

```ts
import config from '@adonis-agora/config/services/main'
import crypto from '@adonis-agora/crypto/services/main'

config.onChange('crypto.*', () => crypto.reload())
```

Reload covers tenant url/token/partition/transport/timeouts, the server root keyring, store
(reused when its factory is unchanged), `verifyTenant`, `maxBatchSize`, `sealProvisioning`,
`subjects`, control-plane `corsOrigins` and broker transport. Boot-wired `topology`, control-plane
`prefix`, `console`/`consoleCommands` and `envelope` changes are rejected until a restart.

Install `@adonisjs/lucid` for the default store (`stores.lucid()`), or use `stores.memory()`; the
key material is sealed with the Agora crypto kit (the app's `config/encryption.ts` by default).

Docs: <https://davidecarvalho.github.io/agora/docs/crypto>
