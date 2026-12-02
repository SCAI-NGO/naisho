# Naisho v1 — design

**Status:** approved by Chris, 2026-12-02 (decisions §1). Builds on `PROJECT-BRIEF.md`; where this document and the brief differ, this document wins (multi-device, copy/paste codes).

This document is also the contract between the server (`server/`), the crypto core (`client/packages/crypto`, `crypto/`) and the app (`client/app`). Changing a wire format means changing this document in the same pull request.

---

## 1. Decisions (resolved with Chris, 2026-12-02)

| # | Question (brief §14 and later) | Decision | Reason |
|---|---|---|---|
| 1 | OPAQUE on the .NET server | Rust `cdylib` around `opaque-ke` 4 with the exact cipher suite of `@serenity-kit/opaque` (Ristretto255, TripleDH/SHA-512, Argon2id KSF), called through P/Invoke | One process, no network hop; the OPAQUE server setup never leaves the API process. A sidecar would only add surface. |
| 2 | MLS library | OpenMLS 0.9 through our own thin `wasm-bindgen` wrapper (`crypto/naisho-mls`) | More mature than `ts-mls` (in production use); bundle size (~1 MB) is irrelevant for a bundled app. |
| 3 | iOS | v1 is Android only; iOS later with payload-free APNs | App Store review risk and APNs are their own project. |
| 4 | Device after Jericho | Looks exactly like a fresh install | "Account no longer exists" would itself reveal the event. |
| 5 | SSK revoke latency | Immediate: revoke signal over WSS to open sessions (+ push wake); gone at next session start in any case | |
| 6 | Limits | 64 members per group, 500 accounts per instance (defaults, admin-configurable) | Full-mesh trust grows quadratically. |
| 7 | Admin powers | Create/revoke invites, disable/delete accounts, set quotas, retention and limits. Never read content, never trigger anyone's Jericho. | |
| 8 | Multi-device | **In v1** (overrides brief §11). A new device needs the password **and** a link from an existing device (QR or copy/paste code). | Chris: "multi device sync muss funktionieren". Password alone is not enough to add a device. |
| 9 | Security label | Jericho via server-side deletion of key wraps is **C2Duress+J** (remote share). C3Leviathan needs hardware-bound keys: next step, not promised for v1. | Honesty over marketing (Tidesson protocol §1.3). |
| 10 | Deployment | kumbukumbu's versioning, image build, GHCR, cosign; `compose.yaml` + Traefik/Komodo stack + Caddy variant | Chris's model. |
| 11 | Invites | **Every** invite (admin invite, trust exchange, device link) offers a copy/paste text code as an alternative to the QR code | Chris, 2026-12-02. |

Calls made by Claude without Chris (marked so they can be checked):

- **C1 — Lost only device = lost account.** Reinstalling the app on the only device cannot restore the account (decision 8 makes the password alone insufficient). The admin can invite the person again. Documented in README. Everything expires after 30 days anyway, so a lost account costs little. Recommended: link a second device.
- **C2 — Login name.** OPAQUE needs a handle to find the record. Users pick a private *login name* that is never shown to anyone; the server stores only `SHA-256("naisho/v1/login" ‖ instanceSalt ‖ lowercase(loginName))`. Display names are separate and end-to-end encrypted. The README says to pick a login name that does not identify you.
- **C3 — Two OPAQUE slots in every login.** Each login runs two OPAQUE logins in parallel (slot 0 = real, slot 1 = duress). The server answers both, with opaque-ke's dummy record only for an unknown login name. Every account holds **two real records from its registration on**: slot 1 is registered with a random password the client discards, and a duress password replaces it (audit H2: a missing slot-1 record in the keys database would show who has no duress password). The client can finish at most one slot.
- **C4 — Per-device MK wraps with a device secret.** The server stores, per device, `Outer(exportKey, Inner(deviceSecret, MK))`. A compelled server handing out wraps gives nothing to someone who only has the password; a wiped device plus a pre-event DB snapshot gives nothing either.
- **C5 — Routing capabilities.** Mailboxes ("routes") are 32-byte random or derived identifiers; knowing a route id is the capability to read and post. MLS group routes rotate every epoch (derived from the MLS exporter). The database holds no account-to-route mapping. Every realtime connection is authenticated by a session (membership), so the server *process* could correlate session and routes in RAM; it does not store or log it. Unlinkable access tokens (RFC 9474 blind signatures) are the roadmap item that turns this "won't" into "can't". The same holds for trust edges: `GET /ssk/{wrapId}`, `watch` and `POST /pools/{poolId}/claim` are made with a session, so the running server can see which account fetches whose wrap or claims whose pool. The database stores no such link. To blunt timing correlation the client fetches wraps after login in random order spread over ~8 s (on demand when a message needs a key earlier), pauses a random 0–30 s before auto-creating the 1:1 chat after a trust exchange, and claims the peer's and its own pool up to 1.5 s apart. That is mitigation, not hiding (audit M5).
- **C6 — UnifiedPush.** The server side (endpoint registration, payload-free wake) ships in v1. The Android client side needs a native plugin; v1 reconnects on foreground and the plugin follows (tracked in README roadmap).
- **C7 — No offline unlock.** Opening the app always needs the server (OPAQUE → MK wrap). This is the price of remote-share Jericho and SSK revocability, and consistent with brief §6.2 (no offline history).

---

## 2. Repository layout

```
server/                    .NET 10 solution (Naisho.slnx)
  src/Naisho.Server/       ASP.NET Core minimal API + WebSocket
  tests/Naisho.Server.Tests/
crypto/
  naisho-opaque/           Rust cdylib: OPAQUE server (P/Invoke from .NET) — vendored cipher suite of serenity-kit/opaque
  naisho-mls/              Rust → WASM: thin OpenMLS wrapper for the client
client/                    pnpm workspace
  packages/crypto/         TypeScript crypto core: key hierarchy, wraps, codes, SSK, blobs, MLS facade (no React)
  app/                     React + Tailwind + Vite + Capacitor (Android)
deploy/                    compose files (Traefik/Komodo, Caddy), .env.example
docs/                      self-hosting guide, threat model, protocol, ADRs, specs
version.txt                one version for server and client (kumbukumbu scheme)
```

Versioning and releases follow kumbukumbu: `version.txt`, `Directory.Build.props`, `global.json`, `mise.toml`, image `ghcr.io/scai-ngo/naisho`, `:latest` only on a `v*.*.*` tag, `:prerelease` on every version tag, cosign-signed, base images pinned by digest, locked restores.

---

## 3. Identifiers and keys

| Name | Size | Where it lives | Purpose |
|---|---|---|---|
| `accountId` | 16 B random | server, client | account record key; OPAQUE credential identifier |
| `deviceId` | 16 B random | server, client | device record key |
| `MK` (master key) | 32 B | RAM only; server holds per-device wraps | root of all account keys |
| `deviceSecret` | 32 B | device secure storage only | inner wrap of MK (C4) |
| device auth key | Ed25519 | device secure storage (needed before login) | proves device at login |
| identity key | Ed25519 | in account state under MK, synced to own devices | the account's identity towards contacts |
| `SSK` | 32 B | account state under MK | Sender Storage Key (brief §6.2) |
| `trustSecret` | 32 B | per contact, in account state | result of the QR trust exchange |
| local DB key | 32 B | derived | `HKDF(MK, "naisho/v1/local-db", deviceId)` |

All derivations: HKDF-SHA-256 (WebCrypto on the client), `info` strings start with `naisho/v1/`. All symmetric encryption: XChaCha20-Poly1305 (libsodium), random 24-byte nonce prefixed to the ciphertext. Associated data is stated per use.

### 3.1 MK wrap (C4)

```
inner = AEAD(key = HKDF(deviceSecret, "naisho/v1/mk-inner"),       pt = MK,    ad = accountId ‖ devicePublicKey)
outer = AEAD(key = HKDF(exportKey,    "naisho/v1/mk-outer"),       pt = inner, ad = accountId ‖ devicePublicKey)
```

`accountId` is its 16 raw bytes, `devicePublicKey` the device auth key (32 bytes). Not the `deviceId`: the server assigns that only in `register/finish`, which already carries the first wrap, so the client could not bind it; the device public key is just as unique and known at every point (registration, link step 5, login, the rewrap through `GET /devices`).

The server stores `outer` per active device in the keys database. Password change: the client (logged in, so it has the old export key and enters the new password) fetches every device's `outer`, opens the outer layer with the old export key and closes it with the new one; the inner layers are untouched.

### 3.2 Account state

Contacts, identity key, SSK, group list and settings live in the **local encrypted DB** of every device. Changes are synced to the account's other devices through the **self group** (an MLS group of the account's own devices, §6.4). There is no server-side copy of the account state.

---

## 4. Authentication (OPAQUE)

Cipher suite: identical to `@serenity-kit/opaque` 1.x default (Ristretto255 OPRF, TripleDH over Ristretto255 with SHA-512, Argon2id KSF with serenity-kit's parameters). The server never runs the KSF. Messages are serenity-kit's base64url strings. `userIdentifier` = base64url(accountId). Server identifier: none (serenity-kit default).

### 4.1 Registration (invite or setup token)

1. `POST /api/v1/register/start` `{ code, loginName, registrationRequests: [slot0, slot1] }` — `code` is an invite code or the setup token. Slot 0 is the password, slot 1 a random password the client discards (C3). Validates the code (not consumed yet), creates a pending registration (10 min TTL) with a fresh `accountId`. → `{ registrationId, accountId, registrationResponses: [r0, r1] }`.
2. Client: `finishRegistration` on both → `registrationRecords`, and slot 0's `exportKey`. Generates MK, deviceSecret, device auth key, identity key, SSK; computes the MK wrap.
3. `POST /api/v1/register/finish` `{ registrationId, registrationRecords: [rec0, rec1], devicePublicKey, wrappedMk }` — consumes the code atomically (one use), creates account (admin if setup token), both OPAQUE records, device, session. → `{ accountId, deviceId, session, isAdmin }`. A login name that is taken is refused only here, `409 login-name-taken` (the code is not consumed; the client starts again with another name). Audit L1: `register/start` does not tell, so a code is not a cheap probe for which names exist.

Login names are normalised to Unicode NFC and lower-cased (invariant culture) before hashing; 1–64 characters, no control characters, not trimmed by the server.

### 4.2 Login (C3)

1. `POST /api/v1/login/start` `{ loginName, startLoginRequests: [slot0, slot1] }` → `{ loginId, loginResponses: [r0, r1] }`. Missing slot or unknown login name → dummy record (opaque-ke `None`), indistinguishable. Unknown login names use a stable fake identifier `HMAC(serverKey, loginNameHash)`.
2. Client tries `finishLogin` on both responses; at most one succeeds.
3. `POST /api/v1/login/finish` `{ loginId, slot, finishLoginRequest, deviceId?, deviceSignature?, devicePublicKey?, reauth?, pad? }`. `pad` (a string of ≤ 1024 characters) is ignored: the client fills it so that a slot-0 and a slot-1 finish have the same size on the wire. Every `200` answer below carries a trailing `pad` string that brings the JSON to exactly 2048 bytes (audit L6: a duress answer must not stand out by its length; 2048 leaves room for the largest MK wrap).
   - slot 0, `deviceId` active and `deviceSignature` = Ed25519(device auth key, UTF-8(`"naisho/v1/login"`) ‖ the 16 raw bytes of `loginId`) valid → `{ session, accountId, deviceId, wrappedMk, isAdmin }` (full scope). A `deviceId` naming an active device with a missing or wrong signature is a generic `401`, never a silent downgrade to a pending device.
   - slot 0, device unknown/absent → `{ session, accountId, pendingDeviceId }` with scope `pending-device` (device linking only, §7). The body must carry `devicePublicKey` (else `400 device-public-key-required`); the server creates a *pending* device. The client always sends `devicePublicKey` in slot 0 (the server uses it only for this case).
   - slot 1 → **Jericho** (§8). → `{ jericho: true }`.
   - wrong/failed → `401` (generic).
   - Each `loginId` takes one finish attempt and lives 2 minutes.
4. Login attempts are rate-limited per IP (in memory, short TTL; IPs are never stored) and slowed per login name
   hash: after 10 attempts in an hour each further one must wait twice as long as the last, up to a minute, and a
   correct password resets the count (audit L2: a fixed window let anyone who knows a login name lock its owner out).

### 4.3 Sessions

Bearer token, 32 random bytes base64url, stored as SHA-256 with `accountId`, `deviceId`, scope, `expiresAt` (12 h, sliding on use; `pending-device` sessions 1 h, sliding but never past a hard end 1 h after issue). Every use also checks that the session's device still exists (active for a full session, pending for a pending one): a device removed by its TTL, a password change, the pending limit or `DELETE /devices` takes its sessions with it (audit M3). `Authorization: Bearer …`. The WebSocket passes it as the first frame (never in the URL). `POST /api/v1/logout` deletes it.

### 4.4 Password and duress password

- `POST /api/v1/account/opaque/start` `{ slot, registrationRequest }` → `{ registrationResponse }` (full session and a re-authentication token, §4.5, checked).
- `POST /api/v1/account/opaque/finish` `{ slot, registrationRecord, rewraps?: [{ deviceId, wrappedMk }] }` (re-authentication token, consumed). Slot 0 requires `rewraps` for every active device, and ends every other session of the account (their sockets close: they signed in with the old password). Slot 1 replaces the slot-1 record.
- `GET /api/v1/account/wraps` → `[{ deviceId, wrappedMk }]` (full session; for the rewrap).
- There is no endpoint that deletes a record: "remove the duress password" re-registers slot 1 with a random password the client discards. Records go only with Jericho or the admin's account removal (C3, audit H2).
- The client refuses a duress password equal to the real one (it checks by running a login against slot 0 with the candidate before registering slot 1).
- Whether a duress password is set is not asked of the server (no endpoint): the flag lives in the account state and is synced to the account's devices over the self group.

### 4.5 Re-authentication (audit M1)

A full session alone (a stolen token, an unlocked phone) must not be enough to change the password, set or remove a duress password, run Jericho or manage devices. Those need the password, a moment ago:

1. `POST /api/v1/login/start` as in §4.2, then `POST /api/v1/login/finish` with `Authorization: Bearer <full session>` and `reauth: true` in the body. The session must be full and belong to the login's account, else `401`.
   - slot 0 → `{ reauthToken, pad }`: 32 random bytes, base64url; single use, 5 minutes, bound to the calling session; held in the server's memory only.
   - slot 1 → Jericho, exactly as a duress login (`{ jericho: true, pad }`).
2. The token travels in the header `X-Naisho-Reauth`. Required on `POST /account/opaque/start` (checked, not consumed), `POST /account/opaque/finish` (consumed), `POST /account/jericho`, `DELETE /devices/{id}` and `POST /devices/{id}/approve` (checked). Missing, expired, used or another session's → `403 reauth-required`.

---

## 5. Routes (mailboxes) and realtime

A **route** is a 32-byte identifier (base64url on the wire). Knowing it is the capability to read and post. Kinds of routes and how their ids are made:

| Route | Id |
|---|---|
| MLS group, epoch *n* | `MLS-Exporter("naisho/v1/route", groupId, 32)` of epoch *n* |
| Device welcome inbox | random, sealed inside the device's pool entries (§6.1) |
| Trust channel A↔B | `HKDF(trustSecret, "naisho/v1/trust-route")` |
| Device link | `HKDF(linkSecret, "naisho/v1/link-route")` |
| Account device signals | random, in account state (wipe signal to own devices) |

Server storage per message: `{ route, seq (per route, monotonically increasing; publishing to one route is serialised, so a message is stored and delivered only after every lower seq), kind, body, createdAt, expireAt }`, TTL index on `expireAt` (no delay), where `expireAt = createdAt + min(x, retention)` (additions spec C; without `x`, the retention). `body` ≤ 256 KiB (padded client-side). `kind ∈ { app, commit, welcome, signal }`. The route's head and the message are written in one transaction that the client cannot interrupt.

**Sequence numbers** are large: a route's first message gets `UnixMillis × 1000 + 1`, later ones count up by one (audit L4: a head that expired with its messages and comes back must never reuse a number a client's cursor has passed). They stay below 2^53. Clients must not assume they start at 1 or are small; `after=0` still means "from the start".

**One commit per route:** a route accepts at most one `commit`. After it, any further `app` or `commit` → error `epoch-closed`. `welcome` and `signal` are a namespace of their own on the same sequence: always accepted, also after a commit, and they never block one (audit M2: otherwise anyone who knows a group route could freeze it with one signal, and anyone who learnt an inbox route could close it with a commit). Clients ignore `welcome`/`signal` on group routes and `app`/`commit` on inbox, link, trust and signal routes.

**Junk commits.** Only members know a group's route, so only a member can post a commit that the others cannot apply (a garbage or malicious commit) and so stall the group at that epoch; it is a member's denial of service, as disruptive as leaving and no more. Recovery is the clients': a member whose current route holds a commit it cannot apply marks the group stalled; the member with the smallest identity key creates a new MLS group with the remaining trusted members (Welcomes to their devices, §6.2, unanimity not needed for existing members) and the stalled group is archived locally. The server does not judge commits.

### 5.1 WebSocket `/api/v1/ws`

Binary frames, MessagePack maps with string keys. Route ids (`r`, `routes[].r`, `unsub` entries), SSK wrap ids (`wraps`, `w`) and bodies (`b`) are MessagePack **binary** (ids exactly 32 bytes); `after`, `s` and `at` (Unix milliseconds) are integers. A `pub`'s `id` is an integer or a string of ≤ 64 bytes, echoed unchanged in `ack`/`nack`. A malformed frame gets `{ t: "nack", e: "bad-request" }`. First client frame `{ t: "auth", session }` within 10 s; the server closes the socket on anything else, on text frames and on frames over 256 KiB + 4 KiB. At most 1000 entries per `sub`/`unsub`/`watch` frame, 5000 routes and 5000 watched wraps per socket. A `pending-device` session may not `watch` (`nack forbidden`).

Resource limits (audit H4, H5, M4): the first frame may be at most 256 bytes; at most 8 sockets per client address and 512 in all may wait for their `auth` frame (more → HTTP `429` before the upgrade); at most 4 sockets per session and 16 per account (more are closed with a policy violation right after `auth`). Each socket has an outgoing budget of 8 MiB (queued frames and live messages waiting behind a backlog); a client that lets it fill, or does not take a frame within 30 s, or stops answering WebSocket pings for 60 s, is disconnected and resumes with `sub` and its last `after`. The server re-checks the session every 60 s (and on logout, device removal, a new password, account disable or Jericho at once): a socket closes when its session or its device is gone.

Client → server:

| Frame | Meaning |
|---|---|
| `{ t: "sub", routes: [{ r, after }] }` | subscribe; the server sends backlog after `after` (seq), then live messages |
| `{ t: "unsub", routes: [r] }` | |
| `{ t: "pub", id, r, k, b, x? }` | post body `b` of kind `k` to route `r`; `id` is the client's request id; optional `x` (integer seconds, ≥ 60): the server deletes the message after `min(x, retention)` (additions spec C); `x < 60` → `nack bad-request` |
| `{ t: "watch", wraps: [w] }` | revocation notices for SSK wrap ids (§9) |
| `{ t: "ping" }` | |

Server → client:

| Frame | Meaning |
|---|---|
| `{ t: "ok" }` | auth accepted; also carries `retention: { messagesDays, attachmentsDays }` and `now` (the server's clock, integer ms since the epoch; audit 2, see additions spec C) |
| `{ t: "msg", r, s, k, b, at }` | message `s` on route `r` |
| `{ t: "ack", id, s }` / `{ t: "nack", id, e }` | publish result; `e ∈ { epoch-closed, too-large, rate-limited, bad-request }` |
| `{ t: "revoked", w }` | SSK wrap `w` was deleted. A hint only: the client drops the sender's key and history only after `GET /ssk/{w}` answers `404` |
| `{ t: "pong" }` | |

Clients clamp the announced retention to 1–365 days. A pushed message whose `s` jumps past `cursor + 1` (also on a group route without a cursor yet, such as a new epoch's, where the cursor counts as 0; not on the account's signal route, whose wipe signal must work after the account is gone: audit 2) makes the client fetch the gap over HTTP first; the pushed message is processed only if the route really holds it, so one inflated seq cannot skip messages. A login answer naming this device pending never deletes local data; the old database goes only when a new device link completes (audit L1).

HTTP fallbacks with the same semantics: `GET /api/v1/routes/{r}?after=s` → `[{ s, k, b, at }]` (≤ 500 messages and ≤ 8 MiB of bodies, but at least one message when there is one; audit M5: a client pages on with the last `s` until a page comes back **empty**), `POST /api/v1/routes/{r}` `{ k, b, x? }` → `{ s }` (`409 epoch-closed`, `413 too-large`, `400 bad-request` for `x < 60` or a non-integer `x`). Messages past their `expireAt` are no longer served, even before the TTL monitor removes them. Routes may be used with a full or a `pending-device` session.

A client resends an app message whose publish was cut off by a dropping connection (a fresh MLS ciphertext; receivers drop the duplicate by its payload `id`); it never resends a commit that way. A commit whose ack was lost keeps its pending state: the client reads the route over HTTP and merges if the stored commit is byte-identical to its own, retries if the route has no commit, and otherwise processes the other commit. A device that still cannot follow a group (after `epoch-closed`, catching up leaves it on the same route) drops its copy and posts `resync { groupId, deviceId }` on the account signal route (at most every 10 minutes per group); the own device with the lowest leaf in that group removes the stuck leaf and re-adds the device from a fresh KeyPackage (listed devices only, §6.5), and the stuck device accepts that Welcome for the group it already knew (audit M7).

### 5.1.1 Errors and identifiers

Every 4xx answer is `{ "error": "<code>" }` and names nothing (codes: `bad-request`, `unauthorised`, `forbidden`, `not-found`, `rate-limited`, `too-large`, `invalid-code`, `invalid-login-name`, `login-name-taken`, `instance-full`, `registration-expired`, `rewraps-required`, `device-public-key-required`, `epoch-closed`, `no-wrap`, `too-many-devices`, `unknown-device`, `pool-full`, `quota`, `chunk-length`, `incomplete`, `complete`, `invalid-endpoint`, `cannot-disable-self`, `cannot-delete-self`, `reauth-required`). Binary values are base64url without padding and must be canonical. Sizes: `accountId`, `deviceId`, `loginId`, `registrationId`, `inviteId` 16 bytes; routes, pool ids, SSK wrap ids, blob ids 32 bytes; MK wraps 48–1024 bytes; SSK wraps ≤ 256 bytes; pool entries ≤ 16 KiB, ≤ 100 per upload and ≤ 100 stored per device.

The WebSocket must stay able to carry a second, high-frequency binary stream type later (voice, brief §15): frame type `t` is the extension point.

### 5.2 Push (C6)

Superseded by the additions spec (`2026-12-02-naisho-v1-additions-design.md`) **A.4: content-free wake tokens**. A device registers its Web Push or UnifiedPush endpoint under a secret push key (`PUT /api/v1/push/{pushKey}`), shares only the derived wake token with its groups inside MLS, and a sender's client asks the server to wake the other devices by token (`POST /api/v1/push/wake`). The stored registration names no account, device, session or route (C5), so it may live in the database (and survive restarts); the server sees which session wakes which tokens only at request time, in memory. The route-based `PUT /api/v1/devices/self/push`, which kept route lists in the server's memory (audit H3), is removed.

---

## 6. MLS

- Ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Every **device** is an MLS client with its own signature key. Credential: `BasicCredential(identity = encode({ v: 1, identityKey, deviceId, deviceSigKey, cert }))` where `cert = Ed25519(identityKey, "naisho/v1/device-cert" ‖ deviceId ‖ deviceSigKey)`.
- All messages are `PrivateMessage`s with padding to 256-byte blocks; the app pads the envelope further to buckets (§10).
- Clients **validate every added leaf**: valid cert, and `identityKey` is self or a mutually trusted contact. A commit that adds anything else is not merged; the group is marked "someone you don't trust was added" and the client stops sending to it.

### 6.1 KeyPackages

Each account has a random 32-byte `poolId` (in account state, shared with contacts in the trust exchange).

- `PUT /api/v1/pools/{poolId}` (full session) claims the pool for the account (first writer wins; owner stored for Jericho). An account owns **one** pool: claiming its own again is fine, a second id → `409 pool-full`, another account's → `403`.
- `POST /api/v1/pools/{poolId}/keypackages` `{ deviceId, entries: [b64], lastResort: b64 }` (owner; `deviceId` an active device of the account). Entries are **opaque ciphertext** to the server (≤ 16 KiB each, 0–100 per upload, ≤ 100 stored per device, else `409 pool-full`): the client seals the KeyPackage together with the device's welcome route so that only holders of the pool id (the account's contacts) can open them; the sealing is the crypto core's (client/packages/crypto). `lastResort` replaces the device's previous last-resort entry and is never consumed. Audit M7: in plaintext, the KeyPackages (credential, keys) and welcome routes linked the pool, and so the account, to its devices for anyone with the database.
- `POST /api/v1/pools/{poolId}/claim` (any full session) → `[{ deviceId, entry }]`, one per active device of the pool's account (the oldest entry, else the last-resort one).

### 6.2 1:1 chats

A 1:1 chat is an MLS group containing all devices of both accounts, and nobody else: a client refuses a commit that adds a leaf of any third account to a direct group and flags a Welcome to a "direct" group with other than exactly one other account (both → "compromised", not sendable); a chat's `memberIds` always come from the MLS member list. Reason: the UI shows a 1:1 chat as two people, so a peer could otherwise hide a listener (audit M1). After the trust exchange the side with the lexicographically smaller identity key creates it; if both create one anyway, both serve the same chat and sending uses the one with the smaller group id. The Welcome goes to each device's welcome route.

A welcome-route body is MessagePack `{ w: <MLS Welcome>, m: AEAD(MLS-Exporter("naisho/v1/group-meta", groupId, 32), { kind, name }, ad = groupId) }`: the group's kind (`self`, `direct`, `group`) and name travel with the Welcome, readable only by members of the new epoch, so a joiner never sees a message before it knows what the group is. There is no separate `group-meta` message.

### 6.3 Groups with the unanimity rule (brief §4.5)

1. Inviter sends app message `add-proposal { candidateIdentityKey, proposalId }`.
2. Every member device answers automatically with `add-vote { proposalId, sealed }`, `sealed = AEAD(HKDF(trustSecret with the proposer, "naisho/v1/vote-key"), { proposalId, trust: bool }, ad = "naisho/v1/vote/" ‖ proposalId)` (one vote per account counts; any device of the account may answer). Only the proposer can open it, so other members see that someone voted, never how: a `false` names no one to anyone but the proposer. A device answers only proposers it trusts, and at most 5 automatic answers per proposer account in 10 minutes, so a member cannot probe its contact list with made-up candidates; the proposer treats silence as a failed vote after 2 minutes. (The voter cannot check that the proposer trusts the candidate; the rate limit bounds what a probing proposer learns.) Reason: plain votes told every member who trusts whom (audit M4).
3. On unanimous `true` the inviter claims the candidate's pool (pool id known from the inviter's own trust exchange) and commits the Add of all candidate devices. Any `false` → proposal fails; the UI tells the inviter "not everyone in this group trusts this person", without naming anyone. The candidate learns nothing.
4. Every member validates the commit (§6 rule) regardless of votes — a malicious inviter cannot skip the vote.

New devices of existing members are added without a vote (their cert is signed by an identity already in the group).

### 6.4 Self group

The devices of one account form a self group. It carries: new/revoked contacts (with their key material), new groups, profile changes, device list changes. Its group id is **pinned** in the account state at registration and moves with the device link (§7); a device accepts exactly one self-group Welcome (the pinned id, own devices only) and applies `self-sync` only from that group. Every synced field is validated strictly (32-byte keys, `id = hex(identityKey)`, known state, integer counters; never the own identity). Reason: any device holding the identity key — a seized one — could otherwise create a second "self" group and push fake trusted contacts. The device link (§7) adds the new device to the self group and the new device then appears in all of the account's groups through Adds committed by any existing own device.

### 6.5 Signed device list

Each account keeps a **device list**, signed with its identity key: `{ l, sig }` with `l = encode({ identityKey, version, devices: [{ deviceId, sigKey }] })` (`sigKey` = the device's MLS signature key) and `sig = Ed25519(identityKey, "naisho/v1/device-list" ‖ l)`. `version` starts at 1 and only grows.

- Distribution: to own devices as `self-sync { deviceList }` in the self group (accepted only from a device on the current list, only if it still lists the receiving device, and only with a higher version); to contacts in the trust `confirm` (§11), as app message `device-list { list }` in every group, sent **before** any commit that adds a device of the account, and inside every Welcome's sealed metadata (`lists`, the members' lists the inviter knows). Contacts accept any correctly signed list of a known, non-revoked contact with a higher version (the signature is what counts, so relaying is fine).
- Use: a group leaf (Welcome, added or updated in a commit) and a claimed KeyPackage are accepted only if its `(deviceId, sigKey)` is on its account's current list. Reason: the server's device list is not trusted; without this a seized, removed device plus a compelled server could get the removed device re-added (auditor finding H2).
- **Residual risk** (documented in README): a removed device still holds the identity key, the trust secrets and the master key. It can sign a newer device list that contacts would accept if a malicious member relays it, and it can post a forged `revoke` on a trust route. Own devices never take an own list from outside the self group. Rotating the identity key is a later step.

---

## 7. Device linking (decision 8, decision 11)

Existing device **A** (full session), new device **B** (password login → `pending-device` session, `pendingDeviceId`).

A `pending-device` session may use routes (HTTP and WebSocket: the link channel), `PUT /devices/self/wrap` and `logout`, nothing else. It cannot tell a link route from any other, so it can read and post any route whose id it knows: a capability holder who also knows the password (README threat model). A pending device not approved within 1 hour disappears with its wrap; at most 5 per account (the oldest goes); a password change removes them.

1. A: Settings → Devices → "Link a new device". A creates `linkSecret` (32 B) and shows it as **QR and copy/paste code** (`naisho-link:` + base32 Crockford of `version ‖ linkSecret`, grouped in fives). Valid 10 minutes.
2. B: after logging in, shows "Scan the code from your other device" (camera) or "Paste code".
3. Both derive `linkRoute` and `linkKey = HKDF(linkSecret, "naisho/v1/link-key")`. **Commit, then reveal:** B posts `hello { pendingDeviceId, devicePublicKey, commit = SHA-256("naisho/v1/link-commit" ‖ ephB ‖ nonceB) }` (nonceB 32 random bytes); A answers `answer { eph: ephA }`; B then posts `reveal { eph: ephB, nonce: nonceB }`, and A checks it against the commitment (else `link-commit-mismatch`). All three are sealed under linkKey (ad `naisho/v1/link/hello`, `…/answer`, `…/reveal`). Both derive `channelKey = HKDF(linkSecret ‖ X25519(ephA, ephB), "naisho/v1/link-channel")` and show a 6-digit code `HKDF(channelKey, "naisho/v1/link-confirm", salt = SHA-256(hello ‖ answer ‖ reveal), 4 bytes) mod 10⁶`. The user **types B's code on A** (`approve(password, code)`; a mismatch refuses). Reason: without the commitment, someone who knows the link secret (a compelled server that saw a pasted code) could try ephemeral keys until both screens showed the same digits (~10⁶ X25519 operations); now each side's key is fixed before it sees the other's, so a man in the middle gets one guess in a million (audit M2).
4. A verifies `pendingDeviceId`/`devicePublicKey` against `GET /api/v1/devices` → `[{ deviceId, publicKey, state: "active" | "pending", createdAt }]` (own account, pending devices included), then sends over the channel: MK, account state, and local history (≤ retention), chunked (≤ 128 KiB per part).
5. B computes its MK wrap and calls `PUT /api/v1/devices/self/wrap` `{ wrappedMk }` (pending scope).
6. A calls `POST /api/v1/devices/{pendingDeviceId}/approve` (with a re-authentication token, §4.5); the server activates the device and upgrades B's session to full scope.
7. A signs a new device list with B's `(deviceId, sigKey)` (taken from B's KeyPackages in `ready`, which must all carry the same key), publishes it (§6.5) and sends it to B in `approved { deviceList }`; B checks that it names B and is newer than the transferred one. Then A adds B to the self group and to every group of the account.

`DELETE /api/v1/devices/{deviceId}` (full session and a re-authentication token, §4.5) removes a device: wrap, sessions, KeyPackages. Its push registration is not linked to it (additions A.4): it stops being woken when the groups remove the device and expires after 30 days; a device that can still run deletes its own. The removing device then (1) publishes a device list without it (§6.5), (2) removes its leaves from all groups, (3) once the self group no longer contains it, rotates: a new SSK generation (§9) and a new account signal route and key, sent to own devices as `self-sync { ssk: { key, salt }, signal: { route, key } }`; new SSK wraps for every trusted contact; and `ssk-rekey { salt }` in every group the removed device has left. Nothing new goes into a group that still contains the removed device.

---

## 8. Jericho (brief §6.3)

Triggered by a slot-1 login, also during a re-authentication (or "Destroy my account now" in settings, `POST /api/v1/account/jericho` with a re-authentication token, §4.5).

Server, in two steps that the client cannot interrupt (audit H1: the request's cancellation never reaches them):

1. **Durable first step**, one small transaction: write a tombstone (`wipes`, the account id), delete both OPAQUE records, all device MK wraps, all SSK wraps it owns (each deletion emits `revoked` to watchers), sessions, open logins and the account record; close its sockets (push registrations name no account, additions A.4; the device that survives deletes its own, the rest expire). Once this is written the account can never be opened again. The response goes out now.
2. **Background second step**: its KeyPackage pools, its blobs (files and index) and quota, devices, invites it created, registrations; then the tombstone. It retries; a tombstone left by a crash is finished at the next start and every ten minutes. Afterwards nothing remains that names the account.
3. Messages already in routes stay until their TTL (they are unreadable ciphertext, and routes are not linked to the account).
4. Response `{ jericho: true, pad }` (§4.2). The client wipes: local DB, deviceSecret, device auth key, every cache; then shows the first-run screen.

The account's other devices learn it at their next login attempt (generic failure → local data stays encrypted under an MK whose wraps no longer exist). Only "Destroy my account now" (a full session) posts a wipe signal on the account signal route first, which online own devices act on. A duress login does not: it has no session to post with, and an extra request would make it look different from a normal login.

The duress client must not show anything distinguishing during the event: the same spinner as a normal login, then the first-run screen. On the network it makes the requests a normal login makes next: every `login/finish` body is padded to 1024 bytes (§4.2), and after a duress finish the client opens the WebSocket with a random session and posts real-sized KeyPackage entries for a random pool with a random bearer token (the server answers both as unauthorised) before it wipes (audit L4).

---

## 9. Sender Storage Key (brief §6.2)

- Each account has one SSK (in account state, same on all its devices).
- For each trusted contact the account stores `sskWrap = AEAD(HKDF(trustSecret, "naisho/v1/ssk-wrap-key/" ‖ ownerIdentityKey), SSK)` at `wrapId = HKDF(trustSecret, "naisho/v1/ssk-wrap-id/" ‖ ownerIdentityKey)`.
- `PUT /api/v1/ssk/{wrapId}` `{ wrap }` (owner, full session), `GET /api/v1/ssk/{wrapId}` → `{ wrap }` or `404` (any full session), `DELETE /api/v1/ssk/{wrapId}` (owner).
- Recipients store each received message as `AEAD(HKDF(SSK_sender, "naisho/v1/msg/" ‖ messageId), message)` in the local DB. The sender's SSK is fetched at session start, held in memory only, and dropped on `revoked`.
- Own sent messages are stored under the own SSK.
- No plaintext derived from a message is kept outside that sealed record: a chat's last-message preview is computed from the record when listed (the chat metadata stores only its message id and time), so a revoke removes previews too, and the device link carries no previews.
- Revoking trust deletes the wrap for that contact, so the contact loses access to the history at once.
- **Generations.** A device removal rotates the SSK (§7). Generation *g* > 0 has a random 32-byte `salt_g`, and its wrap uses `HKDF(trustSecret, "naisho/v1/ssk-wrap-key/" ‖ ownerIdentityKey ‖ salt_g)` at `wrapId = HKDF(trustSecret, "naisho/v1/ssk-wrap-id/" ‖ ownerIdentityKey ‖ salt_g)` (generation 0: empty salt, the formulas above). The salt reaches contacts only over MLS (`ssk-rekey { salt }`, after the removal commit), and a new contact in the trust `confirm` (`sskSalt`), so a removed device that knows the trust secret can neither find nor open the new wrap. Older wraps stay, so history stored under older generations stays readable; a revoke deletes every generation's wrap. Stored messages record their generation.

---

## 10. Messages and attachments

Application payload inside MLS (MessagePack): `{ v: 1, id, type, at, … }`, `type ∈ { text, attachment, delivered, add-proposal, add-vote, profile, self-sync, device-list, ssk-rekey }`. Text ≤ 64 KiB. Envelope padded to buckets 512 B, 2 KiB, 8 KiB, 32 KiB, 128 KiB, 256 KiB before MLS encryption.

Delivery state: *sent* = server ack; *delivered* = first `delivered` from another account's device (no read receipts). Every receiving device sends `delivered { ids }`, batched per group within 200 ms.

### 10.1 Attachments

- Per file: random 32-byte key, libsodium `secretstream` (XChaCha20-Poly1305) over the plaintext stream `u64be(length) ‖ content ‖ zeros`, padded to its Padmé size; every chunk but the last holds exactly 64 KiB, the last is tagged `FINAL`. Length prefix and padding are inside the stream, so they are authenticated, and the ciphertext size is a function of the Padmé bucket alone.
- Upload: `POST /api/v1/blobs` `{ size, chunkSize }` → `{ blobId }` (quota checked and reserved for the uploader); `PUT /api/v1/blobs/{id}/chunks/{n}` (raw bytes, ≤ chunkSize); `GET /api/v1/blobs/{id}` → `{ size, chunkSize, received: [n…], complete }` (resume; owner only); `POST /api/v1/blobs/{id}/complete`. Download: `GET /api/v1/blobs/{id}/chunks/{n}` (any full session, complete blobs only; `application/octet-stream`). `DELETE /api/v1/blobs/{id}` (owner). Every chunk but the last is exactly `chunkSize` bytes (1 KiB–1 MiB), chunks count from 0.
- Upload transport chunk: 1 MiB. A downloader takes the sizes from the message, never from the server: the ciphertext size follows from `size`, and the chunks from the 1 MiB transport chunk.
- The MLS message carries `{ blobId, key, name, mime, size, sha256, thumbnail?: { blobId, key, size } }` (the thumbnail's plaintext size, ≤ 4 MiB). The receiver sanitises `name` before storing it: path separators become `_`, control characters and bidirectional marks/overrides go, leading dots go, at most 255 bytes of UTF-8, `file` if nothing is left (audit L5).
- Images: decoded and re-encoded client-side (canvas → JPEG/WebP) which drops all EXIF/GPS; thumbnail ≤ 320 px as separate blob. Camera via Capacitor Camera.
- Other files: decrypted to a temp file, opened with the OS, temp file deleted when the app returns.
- Blobs expire after the attachment retention regardless of downloads.

### 10.2 Quota

Byte-based per uploader account, charged with the padded size at `POST /blobs`, but at least 64 KiB per blob; an account holds at most 10 000 blobs at a time (`403 quota`). Admin sets default per-user quota, instance cap, max file size. `GET /api/v1/account` returns `{ usageBytes, quotaBytes }`.

**Message volume** (audit M5): an account may post at most `Naisho__Limits__MessageBytesPerDay` bytes of message bodies per UTC day over all its sessions (default 512 MiB; counted in memory) on top of 600 posts per minute per session; beyond it, `429 rate-limited` (`nack rate-limited` on the socket).

---

## 11. Trust exchange (brief §4.4, decision 11)

In person, mutual:

1. Each side shows a QR (also as copy/paste code `naisho-trust:`…): `version(2) ‖ identityKey(32) ‖ ephX25519(32) ‖ nonce(16) ‖ poolId(32) ‖ poolSecret(32)` in Crockford base32, groups of five, with a CRC-32 against typos. `poolSecret` opens the account's sealed KeyPackage pool entries (§6.1); a pool entry's associated data is `poolId ‖ deviceId` (16 raw bytes), so the server cannot move an entry to another device.
2. Each side scans the other's (or pastes). Both compute `trustSecret = HKDF(X25519(ephA, ephB) ‖ sorted(nonces), "naisho/v1/trust", sorted(identityKeys))`.
3. Both show the safety code: 6 groups of 5 digits from `SHA-512(sorted(identityKeys))`; the users compare and confirm.
4. Over the trust route (encrypted with keys from trustSecret, signed with identity keys) they exchange profile (display name, avatar later), the signed device list (§6.5) and the current SSK salt (§9, absent for generation 0) in `confirm`, which also carries a **key confirmation** `kc = HKDF(trustSecret, "naisho/v1/trust-confirm", salt = SHA-256("naisho/v1/trust-transcript" ‖ sorted(codeA, codeB)))` over both raw trust codes as that side saw them (ephemeral keys included). A `confirm` whose `kc` differs fails the exchange (`trust-mismatch`). Only when **both** confirmations arrived does each side store its SSK wrap for the other (never before: a wrap uploaded on one-sided confirmation would hand the history key to someone the user may still reject) and mark the contact **trusted**. Reason: the safety code covers the identity keys only; the key confirmation also binds the ephemeral keys (audit M3).
5. Revoke: delete own SSK wrap for the contact, post `revoke` on the trust route, remove from 1:1 group, mark contact revoked; the other side does the same on receipt.

The server sees two posts to a random route and two SSK wrap uploads; nothing names the parties.

---

## 12. Retention (brief §4.8)

Instance settings `messageRetentionDays` (default 30) and `attachmentRetentionDays` (default 30). Server: route messages and blob records carry `expireAt = createdAt + min(x, retention)` with a TTL index on it (for blobs with an hour's delay, as a backstop: a sweeper deletes the file and then the record of every expired blob each minute, so ciphertext does not outlive its expiry by more than a minute (audit 2), and every hour also files without a record); route heads keep a TTL on `updatedAt` with the message retention (`collMod`). Lowering a value moves every `expireAt` later than `createdAt + new retention` back to that (so older content goes at once) and the sweeper purges the blobs; raising one leaves stored content with the expiry it had (reason: the server cannot tell an `x` from the old retention, and keeping content longer than its sender expected is the worse error). Expired content is not served even before the TTL monitor (once a minute) removes it. Clients learn the values at login (`ok` frame, `GET /api/v1/instance` → `{ version, retention: { messagesDays, attachmentsDays }, maxFileBytes, maxGroupMembers }`) and purge local messages and cached files past them on start and every hour.

---

## 13. Admin

First start with no admin: the server generates a setup token and prints it to the console once (and on each start until used). Registering with it creates the admin account.

- `POST /api/v1/admin/invites` `{ expiresHours (1–168, default 48) }` → `{ inviteId, code, expiresAt }` — code shown as QR and copy/paste text.
- **Invite code format** (built by the server, parsed by the client): `naisho-invite:<publicUrl>#<secret>` where `<secret>` is 32 random bytes, base64url without padding, e.g. `naisho-invite:https://naisho.example.org#3q2-7wAA…`. The QR code holds the same text. `register/start` takes the `<secret>` part as `code`. The client may append `!<trust>` (invite and trust in one, additions spec B); that part never goes to the server. The setup token is printed in exactly this format, so the app's normal "join with an invite" flow sets up the admin account.
- `GET /api/v1/admin/invites`, `DELETE /api/v1/admin/invites/{id}`.
- `GET /api/v1/admin/accounts` → `[{ accountId, createdAt, usageBytes, quotaBytes, disabled, isAdmin, devices }]`.
- `PATCH /api/v1/admin/accounts/{id}` `{ disabled?, quotaBytes? }`, `DELETE /api/v1/admin/accounts/{id}` (removes the account like Jericho's step 1; this is account removal, not the user's Jericho, and the README says so).
- `GET/PUT /api/v1/admin/settings` `{ messageRetentionDays, attachmentRetentionDays, defaultQuotaBytes, instanceCapBytes, maxFileBytes, maxAccounts, maxGroupMembers }`.

---

## 14. Server details

- ASP.NET Core minimal API, .NET 10, Kestrel behind Traefik/Caddy. JSON bodies with base64url for binary; strict size limits per endpoint; unknown fields rejected.
- MongoDB deployment (audit M6, L7): a single-node replica set with the oplog at its minimum (990 MB), so deleted records leave the oplog sooner; deleted documents' space in the data files is not scrubbed, which is why the server's disk must be encrypted (docs/self-hosting.md). With a password, the server signs in as `naisho` with `readWrite` and `dbAdmin` on its two databases only (`dbAdmin` for TTL changes by `collMod`); a separate `root` user serves the health check alone. Images are pinned by digest.
- MongoDB: database `naisho` (accounts, devices, sessions, invites, registrations, logins, routes, pools, blobs, settings, wipes, counters, pushRegistrations: endpoints under a hash of a wake token, no owner, additions A.4) and `naisho-keys` (opaque records, OPAQUE server setup, device wraps, SSK wraps). Backups exclude `naisho-keys` (docs/self-hosting.md). The server's own secrets there (OPAQUE server setup, login-name salt, HMAC key, VAPID key) are stored sealed with AES-256-GCM under a key-encryption key that is not in the database (audit M8): `Naisho__Keys__KekFile` (a Docker secret, preferred) or `Naisho__Keys__Kek` (base64, 32 bytes), else `{DataPath}/kek`, made on first start with mode 0600. A copy of `naisho-keys` alone then cannot compute login-name hashes or run OPAQUE as the server; a wrong KEK stops the start. Secrets stored in the clear by an older version are sealed at the next start.
- Blob files on disk under `/data/blobs/{aa}/{blobId}`.
- No request logging, no IP logging; ASP.NET logging at Warning, never logs bodies, routes or ids. Rate limits in memory.
- Security headers on every response; CORS allows only the app's origins (`capacitor://localhost`, `https://localhost`, `http://localhost` for the Android WebView; more through `Naisho__Cors__Origins__0…`, e.g. a dev server). The WebSocket refuses other browser origins too.
- Health: `GET /healthz`.

---

## 15. Client details

- React 19 + Vite + Tailwind 4 + TypeScript, pnpm workspace, Capacitor 7 Android.
- Screens (brief §10): first run (join with invite code / link this device), login, chat list, chat, trust (show/scan/paste), settings (profile, devices, duress, storage, admin section for admins), Jericho setup.
- Markdown: `remark-gfm` + `remark-math` + bounded KaTeX (`trust: false`, `maxSize`, `maxExpand`, input ≤ 64 KiB; commands that move or overlap output disarmed, layout styles beyond 20em refused), parsed and sanitised in a Web Worker that is killed after 1.5 s (the message is then shown as plain text), no raw HTML, Markdown images shown as the text "[image]" (nothing is loaded), links shown as text and opened only after a confirmation that shows the punycode host, no previews.
- Design: biomechanical, quiet; palette oil-black, bone, muted flesh, verdigris; signal red for Jericho; Inter/IBM Plex Sans for text, IBM Plex Mono for codes; display font only for headings; respects `prefers-reduced-motion`. Original artwork only.
- Content-Security-Policy in `index.html`: `default-src 'self'; connect-src 'self' blob: https: wss:; img-src 'self' blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'`. `media-src blob:` lets the voice player play a recording decrypted in memory (additions spec D). No `data:` images: nothing needs them (QR codes are inline SVG, KaTeX's fonts are files). `blob:` in `connect-src` lets the app read its own decrypted object URLs. Because the instance is known only at run time, a second policy is added once a session is open: `connect-src 'self' blob: https://<instance> wss://<instance>`. Browsers enforce both, so connections are then limited to that instance; a policy cannot be lifted, so the app reloads after Jericho. Only for a local end-to-end check, a build with `NAISHO_LOCAL_INSTANCE=http://localhost:<port>` adds that one origin (and its `ws:`) to `connect-src`; the build refuses it together with `CAPACITOR_SYNC`, `NAISHO_RELEASE` or `CAPACITOR_PLATFORM_NAME`.
- No telemetry, no crash reporting, no remote fonts (fonts are bundled).

---

## 16. Testing

- End to end: `pnpm -C client/packages/crypto test:integration` drives crypto-core clients against the real server and MongoDB (setup code, invites, trust, chat with delivered receipts, a 5 MB attachment, the unanimity vote, device linking, SSK revoke, duress login) and searches both databases, the blob files and the server output for every plaintext; `client/app/scripts/browser-check.mjs` does the same core flow with the built app in Chromium.
- Server: xUnit against a real MongoDB (`NAISHO_TEST_MONGO`): auth flows incl. dummy records and duress, one-commit-per-route, quota, retention TTL, Jericho deletes everything, **canary test**: seeded strings never appear in the DB or logs.
- OPAQUE interop: the server's Rust library against `@serenity-kit/opaque` client (Node test).
- Crypto core: Vitest; wrap/unwrap property tests; code encoding round trips; secretstream + padding; MLS: create, add, welcome, message, removal, untrusted-add rejection.
- Jericho end-to-end: snapshot DB before, run Jericho, then assert nothing decrypts from snapshot + wiped device.
- Group unanimity: one member not trusting → no add.
- Markdown: XSS and remote-resource corpus.

---

## 17. Out of scope for v1 (unchanged from brief §11 except multi-device)

Voice (v1.1), metadata stripping for non-image files, account recovery, editing/reactions, federation, desktop, iOS.
