# adonis-crypto

A crypto server and client for AdonisJS apps — think HashiCorp Vault Transit or a small KMS. One app
holds named, versioned keys; every other app asks it to encrypt, decrypt, sign or produce a data key,
and no key material ever leaves the server. Includes the 18 NIST post-quantum key types (ML-KEM,
ML-DSA, SLH-DSA) for new keys and for migrating existing ciphertext with `rewrap({ toKey })`. Part of the [Agora](https://davidecarvalho.github.io/agora)
ecosystem.

```
packages/core       @adonis-agora/crypto-core      wire contracts, key types, capabilities, typed client, KMS adapter, remote signer
packages/adonis     @adonis-agora/crypto           the server (standalone/control-plane) and the tenant side: keys, operations, audit, HTTP API
packages/dashboard  @adonis-agora/crypto-dashboard the console (React SPA)
packages/integrations @adonis-agora/crypto-integrations 0.x seams for authkit, agent, config, durable, flags, http
packages/react      @adonis-agora/crypto-react    browser X25519 + post-quantum identity, sealTo/sealPqTo, passphrase-sealed storage
```

```sh
node ace add @adonis-agora/crypto
```

```ts title="config/crypto.ts (the server)"
import { authkitTenantVerifier } from '@adonis-agora/authkit-client'
import { defineConfig } from '@adonis-agora/crypto'

export default defineConfig({
  topology: 'control-plane',
  verifyTenant: authkitTenantVerifier({ issuer: env.get('AUTHKIT_ISSUER'), resource: 'urn:agora:crypto' }),
})
```

With `@adonis-agora/authkit-client` configured in the app (its `service: { name, clientId,
clientSecret }`), one line is enough: the server URL, the token and the partition come from
authkit-client for `urn:agora:crypto`.

```ts title="config/crypto.ts (an app)"
import { defineConfig } from '@adonis-agora/crypto'

export default defineConfig({ topology: 'tenant' })
```

Without authkit-client (a shared secret, your own IdP), pass them yourself; any field you set wins
over the discovered one:

```ts title="config/crypto.ts (the server, shared secret)"
export default defineConfig({
  topology: 'control-plane',
  verifyTenant: sharedSecretVerifier({
    partitions: { streaming: env.get('CRYPTO_SECRET_STREAMING') },
  }),
})
```

```ts title="config/crypto.ts (an app, explicit)"
export default defineConfig({
  topology: 'tenant',
  tenant: {
    url: env.get('CRYPTO_URL'),         // https://crypto.example.com/_crypto
    partition: 'streaming',
    token: env.get('CRYPTO_TOKEN'),
  },
})
```

```ts
import crypto from '@adonis-agora/crypto/services/main'

const { ciphertext } = await crypto.encrypt({ key: 'pii', plaintext: email })
const { plaintext } = await crypto.decrypt({ key: 'pii', ciphertext })
```

## Live config reload

`config/crypto.ts` can export a plain object or a `configProvider` from `@adonisjs/core`:

```ts title="config/crypto.ts"
import { configProvider } from '@adonisjs/core'
import { defineConfig, stores } from '@adonis-agora/crypto'

export default configProvider.create(async () =>
  defineConfig({
    topology: 'standalone',
    app: 'shop',
    store: stores.memory(),
    crypto: { keys: [env.get('CRYPTO_ROOT_KEY')] },
  }),
)
```

Call `crypto.reload()` to re-resolve that source, validate it and swap the live runtime in place
(the `services/main` object and `'agora.crypto'` singleton stay the same). Pass a config directly
with `crypto.reload(nextConfig)`. An invalid config or a failed apply throws and keeps the previous
config running. With `@adonis-agora/config`, subscribe to the keys that may change:

```ts
import config from '@adonis-agora/config/services/main'
import crypto from '@adonis-agora/crypto/services/main'

config.onChange('crypto.*', () => crypto.reload())
```

Reload covers the config-dependent runtime: tenant `url`/`token`/`partition`/transport/timeouts,
the server's root keyring (`crypto.keys` / `crypto.encryption` / `crypto.kms`), `store` (reused
when unchanged), `verifyTenant`, `maxBatchSize`, `sealProvisioning`, `subjects`, control-plane
`corsOrigins` and broker transport. In-flight calls finish with the previous client/service. Changes
to `topology`, control-plane `prefix`, `console`/`consoleCommands` and `envelope` are wired at boot
and rejected on reload (restart to apply them).

- **Keys** are named per app (partition) and versioned: rotating adds a version, and old ciphertext
  keeps opening down to `minDecryptionVersion`. Types are `aes256-gcm`, `x25519`, `ed25519`,
  `hmac-sha256`, plus the 18 post-quantum ones (`ml-kem-*`, `ml-dsa-*`, `slh-dsa-*`).
- **Operations** over HTTP (`/_crypto/v1/...`) or in process: encrypt, decrypt, rewrap (no plaintext
  back), generate data key (envelope), sign, verify, hmac, public key / JWKS, with batch variants.
  KEM keys add `encapsulate`/`decapsulate`.
- **Post-quantum**: ML-KEM, ML-DSA and SLH-DSA keys work with the same verbs, and
  `rewrap({ toKey })` migrates existing ciphertext between algorithms without returning the
  plaintext. See [Post-quantum cryptography](https://davidecarvalho.github.io/agora/docs/crypto/post-quantum).
- **Key material at rest is never plain**: sealed by the Agora crypto kit, rooted in the app's
  encryption service or a cloud KMS (`KmsAdapter`).
- **Authorization** comes from the verified tenant token: `crypto:encrypt:<key>`,
  `crypto:decrypt:<key>`, `crypto:sign:<key>`, `crypto:keys:manage`, …, with `*` wildcards.
- **Everything is audited** — who, app, key, version, operation, result — never the plaintext.
- **Encrypted service-to-service requests**: `cryptoFetch` seals a JSON payload to another app (any
  client that takes a `fetch`), and a middleware on the receiver opens it into the request body — no
  shared secret, one key per hop, audited.
- **Sharing with a person**: an `x25519` key per recipient lets the share be sealed to them
  (`sealTo`), so the server and its database only ever see ciphertext.
- **The server is a KMS root** for every Agora lib: `cryptoServerKms({ client, key })` plugs into
  the crypto kit's envelope encryption, so config, authkit and agent keep no key material.

Docs: <https://davidecarvalho.github.io/agora/docs/crypto>

## Development

```sh
pnpm install
pnpm build
pnpm test
pnpm lint
```
