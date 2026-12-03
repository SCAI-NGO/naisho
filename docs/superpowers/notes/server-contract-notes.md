# Server: contract notes

Choices the server workstream made where the spec (`docs/superpowers/specs/2026-12-02-naisho-v1-design.md`) leaves
something open, and the places where it deviates. Each wants either a line in the spec or a change here.

## Wire details the spec leaves open

- **Errors.** Every 4xx carries `{ "error": "<code>" }` and nothing that names an account, device or route. Codes:
  `bad-request`, `unauthorised` (401), `forbidden`, `not-found`, `rate-limited` (429), `too-large` (413),
  `invalid-code`, `invalid-login-name`, `login-name-taken` (409), `instance-full`, `registration-expired` (410),
  `rewraps-required`, `device-public-key-required`, `epoch-closed` (409), `no-wrap` (409), `too-many-devices`,
  `unknown-device`, `pool-full` (409), `quota`, `chunk-length`, `incomplete` (409), `complete` (409),
  `invalid-endpoint`, `cannot-disable-self`, `cannot-delete-self`, `reauth-required` (403).
- **Login signature.** `deviceSignature = Ed25519(deviceKey, UTF-8("naisho/v1/login") ‖ loginIdBytes)`, where
  `loginIdBytes` are the 16 raw bytes of `loginId` (not its base64url text).
- **Login finish answers.** Known device: `{ session, accountId, deviceId, wrappedMk, isAdmin }`. New device:
  `{ session, accountId, pendingDeviceId }` (no `deviceId`, no `wrappedMk`). Duress: `{ jericho: true }`.
  A `deviceId` naming an active device of the account with a missing or wrong signature is a generic 401, not a
  silent downgrade to a pending device. A new device must send `devicePublicKey` (else 400).
- **Login names** are normalised to Unicode NFC and lower-cased (invariant culture) before hashing; 1–64 characters,
  no control characters. The server does not trim.
- **Ids and sizes.** `accountId`, `deviceId`, `loginId`, `registrationId`, `inviteId`: 16 bytes. Routes, pool ids,
  SSK wrap ids, blob ids: 32 bytes. Wrapped MKs: 48–1024 bytes. SSK wraps: 1–256 bytes. Pool entries: ≤ 16 KiB,
  ≤ 100 per upload, ≤ 100 consumable per device and pool; one pool per account. All base64url without padding, canonical (one spelling
  per value).
- **`GET /api/v1/devices`** → `[{ deviceId, publicKey, state: "active" | "pending", createdAt }]`, own account only.
- **SSK wraps.** `PUT /api/v1/ssk/{wrapId}` body `{ wrap }`; `GET` answers `{ wrap }` (404 when absent).
- **Routes over HTTP.** `GET /api/v1/routes/{r}?after=s` → `[{ s, k, b, at }]`, `at` in Unix milliseconds (also in
  the `msg` frame). A body over 256 KiB → 413; `epoch-closed` → 409.
- **WebSocket frames.** Maps with string keys; ids and bodies are MessagePack `bin`, `after`/`s`/`at` integers.
  A `pub`'s `id` may be an integer or a string of ≤ 64 bytes and is echoed unchanged in `ack`/`nack`. A frame
  with an unknown key, a wrong type or a bad size gets `{ t: "nack", e: "bad-request" }` (with `id` when one was
  readable). `routes` in `sub` is an array of `{ r, after }`; in `unsub`, an array of `bin`. Text frames, frames
  over 256 KiB + 4 KiB, or anything but `auth` as the first frame (within 10 s) close the socket. An open socket
  keeps its session alive (re-checked and slid every 60 s, `Naisho__Realtime__SessionCheckSeconds`); a socket
  closes when its session or device ends (logout, device removal, disabled account, Jericho, a new password).
  At most 5000 subscribed routes and 5000 watched wraps per socket. Limits of spec §5.1 (audit H4/H5): 8 waiting
  unauthenticated sockets per address, 512 in all; 4 sockets per session, 16 per account; an 8 MiB outgoing byte
  budget per socket; 30 s per frame send; WebSocket keep-alive timeout 60 s. Kestrel: 8192 connections, 4096
  upgraded.
- **Kinds per route.** `app` and `commit` follow the one-commit rule; `welcome`/`signal` are accepted on any route,
  also after a commit, and never block a commit (spec §5, audit M2).
- **Per-message and per-blob expiry** (additions spec C): `x` (integer seconds, ≥ 60, clamped to the retention) on
  the `pub` frame, `POST /routes/{r}` and `POST /blobs`; stored as `expireAt` with a TTL index; `x < 60` or a
  non-integer → `bad-request`. Lowering a retention clamps stored `expireAt` values (no more `collMod` on
  `createdAt`); expired content is not served before the TTL monitor removes it.
- **CORS** (additions spec A.1): the app's origins, `Naisho__Cors__PwaOrigins` (comma-separated, default
  `https://app.naisho.tidesson.net`) and `Naisho__Cors__Origins__N`; request headers `Authorization`, `Content-Type`,
  `X-Naisho-Reauth`; no credentials, nothing exposed.
- **`GET /api/v1/instance`** → `{ version, retention: { messagesDays, attachmentsDays }, maxFileBytes, maxGroupMembers }`.
- **`GET /api/v1/account`** → `{ usageBytes, quotaBytes }` exactly as specified (no `isAdmin`: the login answer has it).
- **Blobs.** `chunkSize` 1 KiB–1 MiB; every chunk but the last is exactly `chunkSize` bytes, the last exactly the
  rest (else 400 `chunk-length`). `GET /blobs/{id}` (resume state) is the owner's only; chunk downloads need any
  full session and a complete blob. A full instance → 403 `instance-full`, a full quota → 403 `quota`, a file over
  `maxFileBytes` → 413.

## Deviations and decisions to confirm

1. **Pending-device sessions live 1 hour, sliding** (not 12 hours), and a pending device that is not approved
   within 1 hour disappears with its wrap (TTL). At most 5 pending devices per account (the oldest goes). A password
   change removes pending devices (their wrap would be under the old export key): they link again.
2. **Pending scope** may use routes (HTTP and WebSocket: the link channel), `PUT /devices/self/wrap` and `logout`;
   nothing else (no blobs, no pools, no SSK).
3. **Push: content-free wake tokens** (additions spec A.4, replacing the in-memory route registrations of audit H3).
   Registrations are addressed by a device-private `pushKey` (`PUT`/`DELETE /api/v1/push/{pushKey}`); the device shares
   only `wakeToken = SHA-256(pushKey)`, and the database stores `{ _id: SHA-256(wakeToken), kind, endpoint, p256dh?,
   auth?, expiresAt }` in `naisho.pushRegistrations` (TTL 30 days), never an account, device, session or route. Members
   who know a token can wake the device but not move or delete its registration. `POST /api/v1/push/wake` answers 204
   at once and does the lookup in the background (no oracle in content or timing); one wake per token per 30 s, 120
   tokens per session per minute (excess dropped silently), ≤ 64 per call (more: 400). PUTs: 30 per session and 60
   per account per hour (429). Web Push: empty POST, VAPID ES256 JWT (`aud` endpoint origin, `exp` 12 h, `sub` from
   `Naisho__Push__Subject` or the https public URL), `TTL: 3600`, `Urgency: high`, `Topic: naisho`; UnifiedPush: empty
   POST. 404/410 from the push service deletes the registration. Endpoints: absolute `https` on port 443 without
   credentials or fragment, ≤ 2 KiB; connections to public addresses only, checked after DNS, never to IPv4 hidden in
   IPv6 (IPv4-mapped or -compatible, NAT64, 6to4, Teredo); no redirects, no proxy, 5 s connect / 10 s total, bodies
   never read, 16 concurrent sends, 4096 queued at most. The VAPID key (P-256, PKCS#8) is sealed under the KEK with
   the other server secrets and added at the first start of an instance that lacks it. Tests reach a fake push service
   on the loopback only through an internal test hook of the sender (`RedirectForTests`), never through
   configuration. Removing a device or Jericho no longer touches push: nothing links a registration to them.
4. **Blob files** are named by the hex form of the blob id: `{DataPath}/blobs/{first two hex chars}/{hex id}`
   (base64url would put `-`/`_` and mixed case into file names).
5. **Quota usage is the sum of the account's blob records** (over the owner index, bounded by 10 000 blobs per
   account; each blob charged at least 64 KiB), not a counter, so a record removed by the retention TTL frees its
   bytes at once. The instance-wide sum is taken at most once a minute, reservations added meanwhile. Reservations
   are serialised inside the process: one server process per instance.
6. **An account may hold at most 64 active devices** (approve refuses more).
7. **The admin cannot disable or delete its own account** through the admin endpoints (it would lock the instance
   out); its own Jericho is still available.
8. **Disabled accounts**: slot-0 logins fail like a wrong password, existing sessions end. A duress (slot-1) login
   still runs Jericho.
9. **Removing a device** also removes its KeyPackages.
10. **Setup token**: in memory only, printed to stdout (not the logger) once per start while no admin exists, as
    `naisho-invite:<publicUrl>#<secret>`; without `Naisho__PublicUrl` it names `http://localhost:8080` and prints
    a warning line.
11. **"Data protection of the setup secret"** (plan Task 5) is read as: the OPAQUE server setup, the login-name salt
    and the HMAC key live only in `naisho-keys`, which backups leave out. Since audit M8 they are also sealed
    (AES-256-GCM) under a key-encryption key from outside the database: `Naisho__Keys__KekFile`,
    `Naisho__Keys__Kek`, or else `{DataPath}/kek` (0600, made on first start; the server warns at every start).
12. **Rate limits** (memory only, keyed by HMAC of the address or login hash): register 10 per 5 min per address;
    login 30 per 5 min per address; publish 600 per minute per session; KeyPackage claims 30 per minute per session.
    IPv6 addresses count per /64. `X-Forwarded-For` (its last entry) only with `Naisho__Proxy__Trusted=true`.
    Per login name (audit L2) a back-off instead of a window: 10 `login/start` per hour are free, then each further
    one waits twice as long as the last (1 s, 2 s, 4 s … at most 60 s); a correct password starts it over. A guesser
    cannot lock the owner out for more than a minute. When a full table must shed entries, the oldest go, never all
    of them (clearing it handed every limited client a fresh allowance).
13. **Logging floor.** The server drops every configured log filter rule and logs at Warning and above only, so
    `Logging__LogLevel__*` cannot lower it to where ASP.NET logs paths (which carry ids). Exceptions are logged by
    type only (a MongoDB duplicate-key message quotes the key).
14. **Body limits.** 64 KiB unless an endpoint declares more (16 KiB for small JSON bodies, 1 MiB for a blob chunk,
    about 350 KiB for an HTTP route post). Sessions are checked before a body is read, so an unauthenticated body
    is never parsed.
15. **Device public keys** are refused when non-canonical or of small order (libsodium's blocklist), on top of
    libsodium's own checks.

## Running the server tests

```sh
export NAISHO_TEST_MONGO='mongodb://localhost:27017/?directConnection=true'   # a replica set (transactions)
dotnet test --solution server/Naisho.slnx
```

The test project builds the OPAQUE library itself before it builds (`cargo build --release --locked --features
test-client --target-dir crypto/naisho-opaque/target/test-client`; `cargo` must be on the PATH) and copies it
beside the tests twice: as `libnaisho_opaque_test.so`, which the tests' OPAQUE client (`Support/OpaqueClient.cs`)
loads, and as `libnaisho_opaque.so`, which the server under test loads unless `NAISHO_OPAQUE_LIB` names another
build (CI points it at the production build, which works too: the server role is the same). The `test-client`
feature adds the client functions to the C ABI; the production build (`cargo build --release`, the Dockerfile) never
has them. To use prebuilt libraries instead, set `NAISHO_SKIP_CARGO=true` and `NAISHO_OPAQUE_TEST_LIB` (and
optionally `NAISHO_OPAQUE_LIB`). Each test class gets its own databases (`naisho-test-*`, `naisho-keys-test-*`) and
data directory, dropped when it is done.

The OPAQUE interop test against `@serenity-kit/opaque`:

```sh
cargo build --release --locked --manifest-path crypto/naisho-opaque/Cargo.toml
cd crypto/naisho-opaque/tests && pnpm install --frozen-lockfile --ignore-workspace && node interop.mjs
```

## For the lead

- `Directory.Build.props` now disables SourceLink: the repository uses SHA-256 object ids, which SourceLink refuses
  as commit hashes, and the build failed with it on.
- The CI server job needs `cargo` (it already runs `cargo test`), since the test project builds the test library.

## Resolved in integration (2026-12-02)

The spec now states the final contract. Kept as the server had it: the login signature over the raw `loginId`
bytes, `GET /devices` as `{ deviceId, publicKey, state, createdAt }`, `GET /instance` with the limits at top level,
binary ids in WebSocket frames, the pending scope, owner-only blob status, `{ error }` bodies. Changed here:
`register/finish` answers `isAdmin`; publishing to one route is serialised, so concurrent posts are delivered in
sequence order (before, a subscriber could skip a message for good).
