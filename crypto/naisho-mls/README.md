# naisho-mls

A thin `wasm-bindgen` wrapper over [OpenMLS](https://github.com/openmls/openmls) 0.9.2 for the Naisho client (spec §6).
Ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, PrivateMessages only, padded to 256-byte blocks, ratchet
tree in the Welcome.

The crate holds no policy. Commits from others are only *staged*: `processMessage` reports the added, removed and
updated leaves with their credentials and signature keys, and the TypeScript layer (`@naisho/crypto`) validates them
against its trust state before calling `mergeStaged` or `discardStaged`. Welcomes work the same way
(`stageWelcome` → `acceptWelcome`/`rejectWelcome`). Own commits stay pending until the delivery service accepts them
(`mergePending`) or refuses them (`clearPending`).

All state lives in an in-memory store. `save()` exports it as bytes (deterministic order); the client encrypts and
persists them and restores them with `MlsClient.load(bytes)`.

## Build

```sh
pnpm -C crypto/naisho-mls build   # wasm-pack → client/packages/crypto/wasm (web target)
cargo test --release              # native tests of the wrapper
```

The generated `client/packages/crypto/wasm/` is **not committed**: CI and the app build produce it, and the tests of
`@naisho/crypto` build it first (`pretest`). `wasm-opt` is disabled because its download fails in our build
environments; the bundle is ~3 MB unoptimised. The getrandom backend for `wasm32-unknown-unknown` is set in
`.cargo/config.toml`.
