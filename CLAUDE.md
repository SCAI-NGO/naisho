# Naisho — notes for Claude

Naisho is a self-hostable, invitation-only, end-to-end encrypted messenger for closed groups. `PROJECT-BRIEF.md` is the original brief; `docs/superpowers/specs/2026-12-02-naisho-v1-design.md` is the approved design and the **wire contract** between server and client. `README.md` describes the product, the threat model and self-hosting.

## Working with the maintainer

- Talk with the maintainer in **German**; everything that lands in the repository stays in British English.
- Where a requirement is ambiguous or several approaches are valid, ask, with your recommendation first; where the next step plainly follows, take it and say that you did.
- Decisions come with their reasons: write the reason into the spec, next to the decision. Architecture and security decisions get an ADR in `docs/adr/`.
- Merges, tags, deployments and deletions only on an explicit yes.

## How we build

- Security first: nothing unencrypted leaves the client; the server is a content-blind relay. Validate at every boundary, never trust input. Never log bodies, ids, routes or IP addresses.
- Do not roll our own crypto: compose audited libraries (opaque-ke, OpenMLS, libsodium, WebCrypto HKDF).
- What do we really need? Cut before adding. No abstractions for needs that may never come.
- Tests first for features and fixes: xUnit for the server, Vitest for the client, `cargo test` for the Rust crates.
- Changing a wire format means changing the spec in the same pull request.

## Layout

| Path | What |
|---|---|
| `server/` | .NET 10 API (`Naisho.slnx`), MongoDB |
| `crypto/naisho-opaque/` | Rust cdylib: OPAQUE server role, loaded by the server through P/Invoke |
| `crypto/naisho-mls/` | Rust → WASM: thin OpenMLS wrapper for the client |
| `client/packages/crypto/` | TypeScript crypto core and protocol (no React) |
| `client/app/` | React + Tailwind + Capacitor app (Android) |
| `deploy/` | compose files: Traefik (Komodo) and Caddy |

## Build and test

```sh
cargo build --release --manifest-path crypto/naisho-opaque/Cargo.toml   # the server needs libnaisho_opaque.so
dotnet test --solution server/Naisho.slnx                              # NAISHO_TEST_MONGO=mongodb://localhost:27017/?directConnection=true
pnpm -C crypto/naisho-mls build                                         # wasm-pack → client/packages/crypto/wasm
pnpm install --frozen-lockfile
pnpm -r test
pnpm -C client/packages/crypto test:integration                         # real server + MongoDB, end to end
pnpm -C client/app build
node client/app/scripts/browser-check.mjs [screenshot dir]              # the built app in Chromium (needs playwright)
```

## Language and style

- Code, comments, docs, commit messages, PR descriptions: British English.
- Source files start with `// SPDX-License-Identifier: AGPL-3.0-or-later` (or the language's comment form).
- Commit messages imperative and free-form, no Conventional Commits prefix.

## Releasing (kumbukumbu's model)

Only when the maintainer asks. Set the version in `version.txt`, `server/src/Naisho.Server/Naisho.Server.csproj` and `client/app/package.json`, add the notes to `CHANGELOG.md`, pull request "Release vX.Y.Z", squash merge, then an annotated tag `vX.Y.Z`. The tag's image build is the release: `:latest` moves only on a release tag, `:prerelease` on every version tag. The Android APK of a tag is built by CI.

## Security audits

Run as blue team: review and test our own code, never exploits against live systems.
