# @naisho/crypto

The crypto core and protocol layer of the Naisho client: no React, no DOM UI. The app uses only the facade
(`src/facade.ts`) through `createNaisho(options)`.

| Module | What |
|---|---|
| `kdf`, `aead`, `wrap` | HKDF-SHA-256 (WebCrypto), XChaCha20-Poly1305 (libsodium), MK wraps (spec §3.1) |
| `codes`, `padding`, `blobstream`, `safety` | copy/paste codes, buckets and Padmé, streaming attachment encryption, safety codes |
| `opaque` | dual-slot OPAQUE over `@serenity-kit/opaque` (spec §4) |
| `api`, `ws` | HTTP client for every endpoint; MessagePack WebSocket with reconnect and resubscription |
| `store` | encrypted IndexedDB |
| `credential`, `trust`, `link`, `ssk`, `messages`, `mls` | protocol building blocks (spec §6–§11) |
| `naisho` | the facade implementation |

## Build and test

```sh
pnpm -C crypto/naisho-mls build     # OpenMLS → wasm/ (not committed); `pnpm test` builds it when missing
pnpm -C client/packages/crypto test
pnpm -C client/packages/crypto typecheck
```

The protocol tests run several devices against an in-memory server (`test/fake-server.ts`) that implements the
HTTP and WebSocket contract, with the OPAQUE server side from `@serenity-kit/opaque`. Where the crypto core had to
fill gaps in the contract, see `docs/superpowers/notes/crypto-contract-notes.md`.
