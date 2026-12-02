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
- **C3 — Two OPAQUE slots in every login.** Each login runs two OPAQUE logins in parallel (slot 0 = real, slot 1 = duress). The server answers both, with opaque-ke's dummy record where a slot (or the whole account) does not exist, so nobody can tell whether a duress password exists. The client can finish at most one slot.
- **C4 — Per-device MK wraps with a device secret.** The server stores, per device, `Outer(exportKey, Inner(deviceSecret, MK))`. A compelled server handing out wraps gives nothing to someone who only has the password; a wiped device plus a pre-event DB snapshot gives nothing either.
- **C5 — Routing capabilities.** Mailboxes ("routes") are 32-byte random or derived identifiers; knowing a route id is the capability to read and post. MLS group routes rotate every epoch (derived from the MLS exporter). The database holds no account-to-route mapping. Every realtime connection is authenticated by a session (membership), so the server *process* could correlate session and routes in RAM; it does not store or log it. Unlinkable access tokens (RFC 9474 blind signatures) are the roadmap item that turns this "won't" into "can't".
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
inner = AEAD(key = HKDF(deviceSecret, "naisho/v1/mk-inner"),       pt = MK,    ad = accountId ‖ deviceId)
outer = AEAD(key = HKDF(exportKey,    "naisho/v1/mk-outer"),       pt = inner, ad = accountId ‖ deviceId)
```

The server stores `outer` per active device in the keys database. Password change: the client (logged in, so it has the old export key and enters the new password) fetches every device's `outer`, opens the outer layer with the old export key and closes it with the new one; the inner layers are untouched.

### 3.2 Account state

Contacts, identity key, SSK, group list and settings live in the **local encrypted DB** of every device. Changes are synced to the account's other devices through the **self group** (an MLS group of the account's own devices, §6.4). There is no server-side copy of the account state.

---

## 4. Authentication (OPAQUE)

Cipher suite: identical to `@serenity-kit/opaque` 1.x default (Ristretto255 OPRF, TripleDH over Ristretto255 with SHA-512, Argon2id KSF with serenity-kit's parameters). The server never runs the KSF. Messages are serenity-kit's base64url strings. `userIdentifier` = base64url(accountId). Server identifier: none (serenity-kit default).

### 4.1 Registration (invite or setup token)

1. `POST /api/v1/register/start` `{ code, loginName, registrationRequest }` — `code` is an invite code or the setup token. Validates the code (not consumed yet), checks the login name is free, creates a pending registration (10 min TTL) with a fresh `accountId`. → `{ registrationId, accountId, registrationResponse }`.
2. Client: `finishRegistration` → `registrationRecord`, `exportKey`. Generates MK, deviceSecret, device auth key, identity key, SSK; computes the MK wrap.
3. `POST /api/v1/register/finish` `{ registrationId, registrationRecord, devicePublicKey, wrappedMk }` — consumes the code atomically (one use), creates account (admin if setup token), device, session. → `{ accountId, deviceId, session }`.

### 4.2 Login (C3)

1. `POST /api/v1/login/start` `{ loginName, startLoginRequests: [slot0, slot1] }` → `{ loginId, loginResponses: [r0, r1] }`. Missing slot or unknown login name → dummy record (opaque-ke `None`), indistinguishable. Unknown login names use a stable fake identifier `HMAC(serverKey, loginNameHash)`.
2. Client tries `finishLogin` on both responses; at most one succeeds.
3. `POST /api/v1/login/finish` `{ loginId, slot, finishLoginRequest, deviceId?, deviceSignature? }`
   - slot 0, `deviceId` active and `deviceSignature` = Ed25519(device auth key, `"naisho/v1/login" ‖ loginId`) valid → `{ session, accountId, deviceId, wrappedMk, isAdmin }` (full scope).
   - slot 0, device unknown/absent → `{ session, accountId }` with scope `pending-device` (device linking only, §7). Body carries `devicePublicKey`; the server creates a *pending* device. → also `pendingDeviceId`.
   - slot 1 → **Jericho** (§8). → `{ jericho: true }`.
   - wrong/failed → `401` (generic).
4. Login attempts are rate-limited per login name hash and per IP (in memory, short TTL; IPs are never stored).

### 4.3 Sessions

Bearer token, 32 random bytes base64url, stored as SHA-256 with `accountId`, `deviceId`, scope, `expiresAt` (12 h, sliding on use). `Authorization: Bearer …`. The WebSocket passes it as the first frame (never in the URL). `POST /api/v1/logout` deletes it.

### 4.4 Password and duress password

- `POST /api/v1/account/opaque/start` `{ slot, registrationRequest }` → `{ registrationResponse }` (full session).
- `POST /api/v1/account/opaque/finish` `{ slot, registrationRecord, rewraps?: [{ deviceId, wrappedMk }] }`. Slot 0 requires `rewraps` for every active device. Slot 1 creates/replaces the duress record.
- `GET /api/v1/account/wraps` → `[{ deviceId, wrappedMk }]` (full session; for the rewrap).
- `DELETE /api/v1/account/opaque/1` removes the duress password.
- The client refuses a duress password equal to the real one (it checks by running a login against slot 0 with the candidate before registering slot 1).

---

## 5. Routes (mailboxes) and realtime

A **route** is a 32-byte identifier (base64url on the wire). Knowing it is the capability to read and post. Kinds of routes and how their ids are made:

| Route | Id |
|---|---|
| MLS group, epoch *n* | `MLS-Exporter("naisho/v1/route", groupId, 32)` of epoch *n* |
| Device welcome inbox | random, published with the device's KeyPackages |
| Trust channel A↔B | `HKDF(trustSecret, "naisho/v1/trust-route")` |
| Device link | `HKDF(linkSecret, "naisho/v1/link-route")` |
| Account device signals | random, in account state (wipe signal to own devices) |

Server storage per message: `{ route, seq (per route, monotonically increasing), kind, body, createdAt }`, TTL index on `createdAt` with the message retention. `body` ≤ 256 KiB (padded client-side). `kind ∈ { app, commit, welcome, signal }`.

**One commit per route:** a route accepts at most one `commit`. After it, any further `app` or `commit` → error `epoch-closed`. Welcome and signal routes take no commits.

### 5.1 WebSocket `/api/v1/ws`

Binary frames, MessagePack maps. First client frame `{ t: "auth", session }`; the server closes the socket on anything else.

Client → server:

| Frame | Meaning |
|---|---|
| `{ t: "sub", routes: [{ r, after }] }` | subscribe; the server sends backlog after `after` (seq), then live messages |
| `{ t: "unsub", routes: [r] }` | |
| `{ t: "pub", id, r, k, b }` | post body `b` of kind `k` to route `r`; `id` is the client's request id |
| `{ t: "watch", wraps: [w] }` | revocation notices for SSK wrap ids (§9) |
| `{ t: "ping" }` | |

Server → client:

| Frame | Meaning |
|---|---|
| `{ t: "ok" }` | auth accepted; also carries `retention: { messagesDays, attachmentsDays }` |
| `{ t: "msg", r, s, k, b, at }` | message `s` on route `r` |
| `{ t: "ack", id, s }` / `{ t: "nack", id, e }` | publish result; `e ∈ { epoch-closed, too-large, rate-limited, bad-request }` |
| `{ t: "revoked", w }` | SSK wrap `w` was deleted |
| `{ t: "pong" }` | |

HTTP fallbacks with the same semantics: `GET /api/v1/routes/{r}?after=s` → `[{ s, k, b, at }]` (≤ 500), `POST /api/v1/routes/{r}` `{ k, b }` → `{ s }`.

The WebSocket must stay able to carry a second, high-frequency binary stream type later (voice, brief §15): frame type `t` is the extension point.

### 5.2 Push (C6)

`PUT /api/v1/devices/self/push` `{ endpoint, routes: [r] }` registers a UnifiedPush endpoint (https only) and the routes to wake for (TTL = message retention). On a new message on such a route the server POSTs an empty body to the endpoint (at most once per minute per device). `DELETE` removes it.

---

## 6. MLS

- Ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Every **device** is an MLS client with its own signature key. Credential: `BasicCredential(identity = encode({ v: 1, identityKey, deviceId, deviceSigKey, cert }))` where `cert = Ed25519(identityKey, "naisho/v1/device-cert" ‖ deviceId ‖ deviceSigKey)`.
- All messages are `PrivateMessage`s with padding to 256-byte blocks; the app pads the envelope further to buckets (§10).
- Clients **validate every added leaf**: valid cert, and `identityKey` is self or a mutually trusted contact. A commit that adds anything else is not merged; the group is marked "someone you don't trust was added" and the client stops sending to it.

### 6.1 KeyPackages

Each account has a random `poolId` (in account state, shared with contacts in the trust exchange).

- `PUT /api/v1/pools/{poolId}` (full session) claims the pool for the account (first writer wins; owner stored for Jericho).
- `POST /api/v1/pools/{poolId}/keypackages` `{ deviceId, welcomeRoute, keyPackages: [b64] }` (owner). The last one is a last-resort package that is never consumed.
- `POST /api/v1/pools/{poolId}/claim` (any full session) → `[{ deviceId, welcomeRoute, keyPackage }]`, one per active device of the pool's account.

### 6.2 1:1 chats

A 1:1 chat is an MLS group containing all devices of both accounts. Created by either side after the trust exchange; the Welcome goes to each device's welcome route; the group's id and display data travel inside MLS.

### 6.3 Groups with the unanimity rule (brief §4.5)

1. Inviter sends app message `add-proposal { candidateIdentityKey, proposalId }`.
2. Every member device answers automatically with `add-vote { proposalId, trust: bool }` (one vote per account counts; any device of the account may answer).
3. On unanimous `true` the inviter claims the candidate's pool (pool id known from the inviter's own trust exchange) and commits the Add of all candidate devices. Any `false` → proposal fails; the UI tells the inviter "not everyone in this group trusts this person", without naming anyone. The candidate learns nothing.
4. Every member validates the commit (§6 rule) regardless of votes — a malicious inviter cannot skip the vote.

New devices of existing members are added without a vote (their cert is signed by an identity already in the group).

### 6.4 Self group

The devices of one account form a self group. It carries: new/revoked contacts (with their key material), new groups, profile changes, device list changes. The device link (§7) adds the new device to the self group and the new device then appears in all of the account's groups through Adds committed by any existing own device.

---

## 7. Device linking (decision 8, decision 11)

Existing device **A** (full session), new device **B** (password login → `pending-device` session, `pendingDeviceId`).

1. A: Settings → Devices → "Link a new device". A creates `linkSecret` (32 B) and shows it as **QR and copy/paste code** (`naisho-link:` + base32 Crockford of `version ‖ linkSecret`, grouped in fives). Valid 10 minutes.
2. B: after logging in, shows "Scan the code from your other device" (camera) or "Paste code".
3. Both derive `linkRoute` and `linkKey = HKDF(linkSecret, "naisho/v1/link-key")`. B posts `hello { pendingDeviceId, devicePublicKey, ephX25519 }` encrypted under linkKey; A answers with its ephemeral key; both derive `channelKey = HKDF(linkSecret ‖ X25519(ephA, ephB), "naisho/v1/link-channel")`. Both show a 6-digit confirmation code derived from the transcript; the user confirms on A.
4. A verifies `pendingDeviceId`/`devicePublicKey` against `GET /api/v1/devices` (pending devices are listed with their public key), then sends over the channel: MK, account state, and local history (≤ retention), chunked.
5. B computes its MK wrap and calls `PUT /api/v1/devices/self/wrap` `{ wrappedMk }` (pending scope).
6. A calls `POST /api/v1/devices/{pendingDeviceId}/approve`; the server activates the device and upgrades B's session to full scope.
7. B uploads KeyPackages; A adds B to the self group and to every group of the account.

`DELETE /api/v1/devices/{deviceId}` (full session) removes a device: wrap, sessions, push registration. Own devices then remove its leaves from all groups.

---

## 8. Jericho (brief §6.3)

Triggered by a slot-1 login (or "Destroy my account now" in settings, `POST /api/v1/account/jericho`).

Server, in one transaction where MongoDB allows, then best effort:

1. Delete the account's OPAQUE records (both slots), all device MK wraps, all SSK wraps it owns (each deletion emits `revoked` to watchers), its KeyPackage pools, its blobs (files and index) and quota, sessions, push registrations, devices, invites it created, and the account record. Nothing remains that names the account.
2. Messages already in routes stay until their TTL (they are unreadable ciphertext, and routes are not linked to the account).
3. Response `{ jericho: true }`. The client wipes: local DB, deviceSecret, device auth key, every cache; then shows the first-run screen.

The account's other devices learn it at their next login attempt (generic failure → local data stays encrypted under an MK whose wraps no longer exist). An online own device receives a wipe signal on the account signal route, posted by the duress client before it wipes (best effort).

The duress client must not show anything distinguishing during the event: the same spinner as a normal login, then the first-run screen.

---

## 9. Sender Storage Key (brief §6.2)

- Each account has one SSK (in account state, same on all its devices).
- For each trusted contact the account stores `sskWrap = AEAD(HKDF(trustSecret, "naisho/v1/ssk-wrap-key/" ‖ ownerIdentityKey), SSK)` at `wrapId = HKDF(trustSecret, "naisho/v1/ssk-wrap-id/" ‖ ownerIdentityKey)`.
- `PUT /api/v1/ssk/{wrapId}` (owner, full session), `GET /api/v1/ssk/{wrapId}` (any full session), `DELETE /api/v1/ssk/{wrapId}` (owner).
- Recipients store each received message as `AEAD(HKDF(SSK_sender, "naisho/v1/msg/" ‖ messageId), message)` in the local DB. The sender's SSK is fetched at session start, held in memory only, and dropped on `revoked`.
- Own sent messages are stored under the own SSK.
- Revoking trust deletes the wrap for that contact, so the contact loses access to the history at once.

---

## 10. Messages and attachments

Application payload inside MLS (MessagePack): `{ v: 1, id, type, at, … }`, `type ∈ { text, attachment, delivered, add-proposal, add-vote, profile, group-meta, self-sync, … }`. Text ≤ 64 KiB. Envelope padded to buckets 512 B, 2 KiB, 8 KiB, 32 KiB, 128 KiB, 256 KiB before MLS encryption.

Delivery state: *sent* = server ack; *delivered* = first `delivered` from another account's device (no read receipts).

### 10.1 Attachments

- Per file: random 32-byte key, libsodium `secretstream` (XChaCha20-Poly1305) in 64 KiB plaintext chunks; the whole ciphertext is padded to a Padmé bucket (padding sits inside the stream, after the final content chunk marker, so it is authenticated).
- Upload: `POST /api/v1/blobs` `{ size, chunkSize }` → `{ blobId }` (quota checked and reserved for the uploader); `PUT /api/v1/blobs/{id}/chunks/{n}` (raw bytes, ≤ chunkSize); `GET /api/v1/blobs/{id}` → `{ size, chunkSize, received: [n…], complete }` (resume); `POST /api/v1/blobs/{id}/complete`. Download: `GET /api/v1/blobs/{id}/chunks/{n}` (full session). `DELETE /api/v1/blobs/{id}` (owner).
- Upload transport chunk: 1 MiB.
- The MLS message carries `{ blobId, key, name, mime, size, sha256, thumbnail?: { blobId, key } }`.
- Images: decoded and re-encoded client-side (canvas → JPEG/WebP) which drops all EXIF/GPS; thumbnail ≤ 320 px as separate blob. Camera via Capacitor Camera.
- Other files: decrypted to a temp file, opened with the OS, temp file deleted when the app returns.
- Blobs expire after the attachment retention regardless of downloads.

### 10.2 Quota

Byte-based per uploader account, charged with the padded size at `POST /blobs`. Admin sets default per-user quota, instance cap, max file size. `GET /api/v1/account` returns `{ usageBytes, quotaBytes }`.

---

## 11. Trust exchange (brief §4.4, decision 11)

In person, mutual:

1. Each side shows a QR (also as copy/paste code `naisho-trust:`…): `{ v, identityKey, ephX25519, nonce(16), poolId }`.
2. Each side scans the other's (or pastes). Both compute `trustSecret = HKDF(X25519(ephA, ephB) ‖ sorted(nonces), "naisho/v1/trust", sorted(identityKeys))`.
3. Both show the safety code: 6 groups of 5 digits from `SHA-512(sorted(identityKeys))`; the users compare and confirm.
4. Over the trust route (encrypted with keys from trustSecret, signed with identity keys) they exchange profile (display name, avatar later) and confirm; each side then stores its SSK wrap for the other and the contact becomes **trusted** on both sides only after both confirmations arrived.
5. Revoke: delete own SSK wrap for the contact, post `revoke` on the trust route, remove from 1:1 group, mark contact revoked; the other side does the same on receipt.

The server sees two posts to a random route and two SSK wrap uploads; nothing names the parties.

---

## 12. Retention (brief §4.8)

Instance settings `messageRetentionDays` (default 30) and `attachmentRetentionDays` (default 30). Server: TTL indexes on route messages and blob records (+ a sweeper deleting blob files); lowering a value updates the TTL index (`collMod`) and the sweeper purges older blobs. Clients learn the values at login (`ok` frame, `GET /api/v1/instance`) and purge local messages and cached files past them on start and every hour.

---

## 13. Admin

First start with no admin: the server generates a setup token and prints it to the console once (and on each start until used). Registering with it creates the admin account.

- `POST /api/v1/admin/invites` `{ expiresHours (1–168, default 48) }` → `{ inviteId, code, expiresAt }` — code shown as QR and copy/paste text.
- **Invite code format** (built by the server, parsed by the client): `naisho-invite:<publicUrl>#<secret>` where `<secret>` is 32 random bytes, base64url without padding, e.g. `naisho-invite:https://naisho.example.org#3q2-7wAA…`. The QR code holds the same text. `register/start` takes the `<secret>` part as `code`. The setup token is printed in exactly this format, so the app's normal "join with an invite" flow sets up the admin account.
- `GET /api/v1/admin/invites`, `DELETE /api/v1/admin/invites/{id}`.
- `GET /api/v1/admin/accounts` → `[{ accountId, createdAt, usageBytes, quotaBytes, disabled, isAdmin, devices }]`.
- `PATCH /api/v1/admin/accounts/{id}` `{ disabled?, quotaBytes? }`, `DELETE /api/v1/admin/accounts/{id}` (removes the account like Jericho's step 1; this is account removal, not the user's Jericho, and the README says so).
- `GET/PUT /api/v1/admin/settings` `{ messageRetentionDays, attachmentRetentionDays, defaultQuotaBytes, instanceCapBytes, maxFileBytes, maxAccounts, maxGroupMembers }`.

---

## 14. Server details

- ASP.NET Core minimal API, .NET 10, Kestrel behind Traefik/Caddy. JSON bodies with base64url for binary; strict size limits per endpoint; unknown fields rejected.
- MongoDB: database `naisho` (accounts, devices, sessions, invites, registrations, logins, routes, pools, blobs, settings, push) and `naisho-keys` (opaque records, OPAQUE server setup, device wraps, SSK wraps). Backups exclude `naisho-keys` (docs/self-hosting.md).
- Blob files on disk under `/data/blobs/{aa}/{blobId}`.
- No request logging, no IP logging; ASP.NET logging at Warning, never logs bodies, routes or ids. Rate limits in memory.
- Security headers on every response; CORS allows only the app's origins (`capacitor://localhost`, `https://localhost`, `http://localhost` for the Android WebView; dev origin configurable).
- Health: `GET /healthz`.

---

## 15. Client details

- React 19 + Vite + Tailwind 4 + TypeScript, pnpm workspace, Capacitor 7 Android.
- Screens (brief §10): first run (join with invite code / link this device), login, chat list, chat, trust (show/scan/paste), settings (profile, devices, duress, storage, admin section for admins), Jericho setup.
- Markdown: `react-markdown` + `remark-gfm` + `remark-math` + `rehype-katex` (`trust: false`, `maxSize`, `maxExpand`, input ≤ 64 KiB), no raw HTML, images only from in-app blobs, links shown as text and opened only after confirmation, no previews.
- Design: biomechanical, quiet; palette oil-black, bone, muted flesh, verdigris; signal red for Jericho; Inter/IBM Plex Sans for text, IBM Plex Mono for codes; display font only for headings; respects `prefers-reduced-motion`. Original artwork only.
- Content-Security-Policy in `index.html`: `default-src 'self'; connect-src 'self' https: wss:; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'`.
- No telemetry, no crash reporting, no remote fonts (fonts are bundled).

---

## 16. Testing

- Server: xUnit against a real MongoDB (`NAISHO_TEST_MONGO`): auth flows incl. dummy records and duress, one-commit-per-route, quota, retention TTL, Jericho deletes everything, **canary test**: seeded strings never appear in the DB or logs.
- OPAQUE interop: the server's Rust library against `@serenity-kit/opaque` client (Node test).
- Crypto core: Vitest; wrap/unwrap property tests; code encoding round trips; secretstream + padding; MLS: create, add, welcome, message, removal, untrusted-add rejection.
- Jericho end-to-end: snapshot DB before, run Jericho, then assert nothing decrypts from snapshot + wiped device.
- Group unanimity: one member not trusting → no add.
- Markdown: XSS and remote-resource corpus.

---

## 17. Out of scope for v1 (unchanged from brief §11 except multi-device)

Voice (v1.1), metadata stripping for non-image files, account recovery, editing/reactions, federation, desktop, iOS.
