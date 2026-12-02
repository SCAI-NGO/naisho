# Naisho — Build Brief for Claude Code

> *naisho-banashi* (内緒話) — a conversation just between us.

**Status:** v1 brief · 2026-12-02
**Owner:** Chris Tidesson
**License:** AGPLv3
**Product line:** Tidesson anti-Leviathan line (sibling of Chatsundere, *not* related to Nyx; no shared code for now)
**Target security level:** C3Leviathan (trust-based access + Jericho Option) — v1 must at least fully meet C2Duress + trust-based access

---

## 1. Purpose

Naisho is a **self-hostable, invitation-only messenger for closed user groups**. Every group of people runs its own instance. There is no central provider, no company in the middle, nobody to send a detection order to.

Naisho is for **transient communication, explicitly not an archive.** Messages and attachments expire (30 days default, admin-configurable, see §4.8); the product should never encourage users to treat it as long-term storage.

It is also a political statement against the EU Child Sexual Abuse Regulation ("Chat Control"): private communication between consenting adults stays private, by architecture, not by promise.

**Workflow:** start with `superpowers:brainstorming` on this brief, resolve the open decisions in §14 with Chris, then spec → plan → TDD. Keep `README.md` current from the first commit. All UI, docs and examples in English. `pnpm` for the frontend.

---

## 2. Threat model

**In scope (we defend against):**
- Mass-surveillance mandates on providers (scanning, detection orders, client-side scanning requirements)
- A **compelled or compromised server operator** — the server must never be able to read content, and must not be able to push malicious client code
- **Device seizure and coercion** (border checks, raids, forced disclosure in private disputes) → Jericho Option
- Passive network observers

**Out of scope (state honestly in README):**
- A compromised endpoint OS / targeted spyware on the user's device
- A trusted contact who screenshots or copies messages
- Global traffic analysis by a nation-state adversary
- Modified (malicious) clients run by a trusted contact

---

## 3. Non-negotiables

1. **Nothing unencrypted ever leaves the client.** Not messages, not images, not display names, not group names, not avatars, not trust relationships.
2. The server is a **zero-knowledge relay and blob store**: it routes opaque ciphertext between random identifiers.
3. **No telemetry, no analytics, no crash reporting** phoning home. Ever.
4. **No remote content.** The client never loads anything from a URL inside a message (tracking pixels, link previews, remote images — none of it).
5. **Do not roll our own crypto.** Use audited/standardised protocols and libraries; our job is composition, not primitives.
6. **The kill switch is pulled by the user, never by the operator.**
7. **Client code is never served by the instance server** (see §5.1).

---

## 4. v1 feature scope

### 4.1 Chat
- 1:1 and group chats (a 1:1 chat is an MLS group of two — one protocol for everything)
- Text messages rendered as Markdown (§9)
- Delivery state: sent / delivered (no read receipts in v1 — metadata)
- **Acceptance:** two users on one instance can exchange messages; server DB dump contains no plaintext and no readable names.

### 4.2 Attachments (images and files)

**General (all attachments)**
- Any file type (PDF, documents, archives, …). File name, MIME type and size are part of the **encrypted** message, never server-visible metadata.
- Encrypted client-side in **chunks** (libsodium `secretstream`), chunked upload/download with resume; random per-file key, shipped to recipients inside the MLS message.
- **Upload once, share with many:** in a group the blob is uploaded once; only the key travels via MLS.
- Blob sizes are **padded to size buckets** (size is the one thing the server inevitably sees).
- No server-side previews, no server-side processing of any kind.

**Images**
- From gallery **and camera** (Capacitor Camera plugin; same API surface on Android and iOS)
- **Strip all EXIF/metadata (GPS!) client-side before encryption**; re-encode to be safe
- Client-side thumbnail generation; thumbnail and full image are separate encrypted blobs

**Other files**
- v1: open via the OS ("open with…"/share sheet) after local decryption to a temp location that is wiped afterwards.
- Optional in-app PDF viewer (pdf.js) only if sandboxed with scripts disabled and no network access — otherwise defer.
- Metadata stripping for PDFs/Office files is **not** done in v1; the UI shows a one-line hint that documents can carry author/metadata.

**Acceptance:** an image with GPS EXIF arrives without metadata; a PDF round-trips byte-identical; the server DB and blob store contain no file names, types or plaintext; a 200 MB file uploads in chunks and survives a connection drop.

### 4.2a Storage quota
- The server cannot see content but sees (padded) blob sizes → quotas are **byte-based per account**, charged to the **uploader**.
- Admin sets: default per-user quota, instance-wide cap, max single file size.
- **Blob retention:** see §4.8 — blobs are deleted after expiry regardless of download state; messages referring to expired blobs show "attachment expired".
- Users see their usage; the admin sees per-account usage only as numbers tied to random account IDs.
- Jericho (§6.3) deletes all blobs the user uploaded and frees their quota.

### 4.3 Markdown viewer with KaTeX
- Messages render Markdown with math (`$…$`, `$$…$$`) via KaTeX
- Details in §9 — rendering is a security surface.

### 4.4 Trust model ("admin invites, users trust each other")
- **Instance admin** creates invitations (one-time invite token, short expiry, delivered out-of-band, e.g. as QR).
- An invited user registers and starts with **zero contacts**. Being invited by the admin establishes *membership*, not trust.
- **Users establish trust pairwise and in person**: mutual QR scan exchanging identity keys + a fresh shared secret; both sides confirm a short safety code. The shared secret is used to wrap the contact's key material (key wrapping), so trust is cryptographic, not a flag in a database.
- Trust can be revoked by either side.
- In docs and UI, call it **"trust" / "trusted contacts"** — avoid the term "web of trust".
- **Acceptance:** you cannot message someone you have not mutually trusted; the server cannot tell who trusts whom (§8).

### 4.5 Group chats with full-mesh trust
- A person can be added to a group **only if they have mutual trust with every current member**.
- The server cannot enforce this (it does not know the trust graph), so enforcement is client-side:
  - Inviter proposes the add inside the group (encrypted).
  - Every member's client automatically answers whether it holds a valid trust relationship with the candidate.
  - Only on unanimous "yes" is the MLS Add committed. Any member's client must reject/flag a commit that adds someone it does not trust.
- **Acceptance:** an attempt to add a user who is untrusted by any one member fails, and the failing member is not identified to the candidate.

### 4.6 OPAQUE authentication
- Login via OPAQUE (aPAKE): the server never sees the password or any password-equivalent.
- The OPAQUE **export key** is the root for unwrapping the user's master key (§6).
- Prior art: Chatsundere's OPAQUE integration — take the experience, not the code dependency.

### 4.7 Duress password — Jericho Option (optional per user)
- A user may register a **second password** (a second OPAQUE record).
- Logging in with it **actually destroys data** — no decoy account, no "alternate password" mode. This is the Jericho Option as defined in the Tidesson security levels.
- Effects: see §6.3.
- **Acceptance:** after a Jericho login, neither the device nor the server holds any key that can decrypt that user's history; a forensic copy of the server DB from before the event plus the device afterwards yields nothing readable (see §6.4 on backups).

### 4.8 Retention — everything expires
- **Everything is deleted after its retention period** — messages and attachments alike. Default: **30 days** each.
- The **instance admin** configures retention **separately for messages and for attachments** (instance-wide setting).
- Enforcement on both sides:
  - Server: TTL deletion of mailboxes, stored ciphertext and blobs.
  - Clients: local copies are purged once they pass the retention period (the client learns the instance's retention values at login).
- Retention changes apply to new content; lowering the value also purges existing content older than the new limit.
- **Acceptance:** after the configured period, neither server nor (honest) clients hold the message or attachment; changing the admin setting is reflected in both.

---

## 5. Architecture

### 5.1 Client
- **TypeScript + React + Tailwind**, built with `pnpm`
- Shipped as a **Capacitor app** (Android first; iOS second — App Store review risk noted in §14). Desktop later (Tauri candidate).
- The code is **bundled into the app**, never fetched from the instance server. The instance only speaks an API. A compelled operator therefore cannot ship malicious JS to a single user.
- **Reproducible builds** are a v1 goal; release signing keys are documented.
- Local storage: encrypted at rest (IndexedDB/SQLite via Capacitor), with every key wrapped under the master key.

### 5.2 Server
- **C# / .NET**, minimal API surface
- **Transport: WSS** for realtime delivery (binary frames, e.g. MessagePack; plain WebSockets or SignalR restricted to the WebSocket transport) + a few HTTPS endpoints for OPAQUE and blob up/download. Mobile clients lose the socket in background → UnifiedPush wake-up, then reconnect and drain the mailbox.
- The server is an **MLS Delivery Service** only: it stores KeyPackages and relays MLS messages; it needs no MLS library. Its only server-side crypto is the OPAQUE server role.
- **MongoDB** for opaque records (accounts by random ID, OPAQUE records, encrypted mailboxes, MLS handshake/KeyPackage storage, blob index)
- Key-wrap collections (wrapped MKs, SSK wraps, OPAQUE records) live in a **separate database** so they can be excluded from backups (§6.4); mailboxes use TTL indexes
- Blob storage on disk (or S3-compatible later), content-addressed by random IDs
- No logging of IPs or identifiers beyond what is strictly required for rate limiting (in memory, short TTL)

### 5.3 Crypto building blocks (to be confirmed in brainstorming)
| Concern | Candidate |
|---|---|
| Authentication | OPAQUE (RFC 9807) — `opaque-ke` (Rust); client via WASM (e.g. `@serenity-kit/opaque`); server: evaluate .NET binding vs. small sidecar |
| Messaging (1:1 + groups) | **MLS (RFC 9420)** — evaluate OpenMLS / mls-rs (Rust→WASM) vs. a TypeScript implementation; forward secrecy + post-compromise security |
| Blob / at-rest encryption | libsodium (XChaCha20-Poly1305) |
| Key wrapping | libsodium secretbox / AEAD with per-purpose derived keys (HKDF) |
| QR trust exchange | identity keys + ephemeral X25519, safety code derived from both identity keys |

### 5.4 Push
- **UnifiedPush / ntfy** only, payload = "wake up", nothing else. No FCM/APNs content, no sender, no chat ID.
- iOS constraint (APNs) → §14.

---

## 6. Key hierarchy & Jericho

### 6.1 Hierarchy
```
password ──OPAQUE──▶ export key ──unwraps──▶ Master Key (MK)
                                               ├─ Identity key pair
                                               ├─ Local DB key
                                               ├─ Trust-relationship keys (per contact)
                                               └─ Sender Storage Key (SSK)
```
- The wrapped MK lives on the server (so a reinstall on the same device can log in) — it is useless without the password.

### 6.2 Sender Storage Key (making "everything I ever said" revocable)
- MLS session keys are ephemeral by design; on their own they cannot make *stored* history revocable.
- Therefore, recipients store received messages **re-encrypted under the sender's SSK**, never in plaintext.
- The SSK is provided to each trusted contact **only via the server, wrapped for that contact**, and held **in memory only** on the recipient device (fetched per session, never persisted).
- Consequence: once the server-side wraps of a sender's SSK are destroyed, that sender's messages become unreadable on every honest recipient device at the next session start (or immediately on a revoke signal).
- Trade-off (document it): reading history requires the server to be reachable. No offline history in v1.

### 6.3 Jericho event
On a duress login:
1. Server deletes the user's wrapped MK, both OPAQUE records, all wraps of the user's SSK, the user's mailboxes and all blobs authored by that user.
2. Server emits a revoke signal to the user's trusted contacts' clients → they purge the SSK from memory immediately.
3. Local client wipes its local DB key and DB.
4. Post-state of the device: see §14 (open decision). No decoy account.

### 6.4 Backups
- Crypto-shredding is theatre if yesterday's backup still holds the wrapped MK/SSK.
- Key-wrap collections must be **excluded from backups** or rotated with a very short retention; the self-hosting guide must say so explicitly.

---

## 7. Self-hosting

- One `docker compose up` (API + MongoDB + reverse proxy with automatic TLS, e.g. Caddy)
- First-run: creates the admin account via a one-time setup token printed to the console
- Deployment guide (part of C3): backups (§6.4), disk encryption, no logging, updates
- Target audience includes non-technical groups → make it boring to run. A Raspberry Pi image is a later goal.

---

## 8. Metadata minimisation

- Accounts are random IDs; usernames/display names are encrypted and only visible to trusted contacts.
- The trust graph never exists on the server in plaintext.
- Mailboxes are addressed by rotating random IDs where feasible (sealed-sender-like); the server should not be able to log "A wrote to B" in plaintext.
- No read receipts, no typing indicators, no "last seen" in v1.
- Message padding to fixed size buckets.

---

## 9. Markdown & KaTeX rendering (security surface)

- `react-markdown` + `remark-gfm` + `remark-math` + `rehype-katex` (or equivalent)
- **No raw HTML.** Sanitise output.
- **No remote resources:** image syntax only resolves to in-app encrypted blobs; external URLs are shown as text links, never fetched; no link previews.
- KaTeX with `trust: false`, input length limits, render timeout — math must not become a DoS vector.
- Code blocks: syntax highlighting allowed, no execution.

---

## 10. Design direction

**Biomechanical, slightly horror — minimalist.**

- Mood: organic-mechanical, bone and sinew meet machinery; quiet and unsettling, not gory. Original artwork only — no imitation of any existing artist's or franchise's imagery.
- Palette idea: oil-black and bone, muted flesh tones, verdigris/oxidised accents; one sharp signal colour for alerts (Jericho!).
- Motion: very subtle — "breathing" idle states, organic easing. Respect reduced-motion settings.
- **Typography: legibility wins wherever it matters.** Message text, inputs, safety codes and settings use a highly readable sans (e.g. Inter / IBM Plex Sans) and a clear mono for codes. The biomechanical character lives in chrome, frames, empty states, icons and the display font for headings only.
- Minimal surfaces: chat list, chat, trust (QR), settings. Nothing else in v1.
- The Jericho setup screen must be calm, explicit and unmistakable about what it does.

---

## 11. Out of scope for v1

- Voice/video calls, voice messages (voice → v1.1, see §15)
- Metadata stripping for non-image files
- Multi-device per account (v1: one device per account)
- Account recovery (lost device + lost password = lost account; documented)
- Message editing/reactions
- Federation between instances
- Desktop app

---

## 12. Testing expectations

- TDD per superpowers workflow
- Crypto: test vectors where available; property tests for wrap/unwrap; tests proving the server DB contains no plaintext (seeded canary strings must never appear in DB or logs)
- Jericho: end-to-end test — after the event, reconstruct from a pre-event DB snapshot + post-event device and assert nothing decrypts
- Group add: test the unanimity rule including the "one member doesn't trust" case
- Rendering: XSS and remote-resource test corpus for the Markdown/KaTeX pipeline

---

## 13. Deliverables of the first run

1. Monorepo: `client/` (pnpm), `server/` (.NET), `deploy/` (compose), `docs/`
2. `README.md` with the honest threat model (§2) and self-hosting quick start
3. Working vertical slice: admin invite → register via OPAQUE → mutual QR trust → 1:1 chat with Markdown/KaTeX → image from camera → file attachment with quota
4. Then: groups with the unanimity rule, then Jericho

---

## 14. Open decisions (resolve in brainstorming with Chris)

1. **OPAQUE on the .NET server:** native binding to `opaque-ke` vs. a small sidecar service.
2. **MLS library:** Rust→WASM (OpenMLS / mls-rs) vs. TypeScript implementation — maturity, audit status, bundle size.
3. **iOS:** APNs is unavoidable for background wake-ups on iOS; acceptable with an empty payload? And App Store review risk for an app explicitly built against a regulation.
4. **Device post-state after Jericho:** behave like a fresh install, or show a neutral "account no longer exists"? (No decoy either way.)
5. **SSK revoke latency:** is "unreadable at next session start" acceptable, or must open sessions be purged instantly via push?
6. **Instance limits:** max members per instance/group for v1 (full-mesh trust scales quadratically — likely fine for closed groups, but set a sane cap).
7. **Admin powers:** can the admin remove members? (Should not be able to read anything or trigger anyone's Jericho.)

---

## 15. Roadmap: v1.1 — Voice from within the chat

Not part of the first overnight build, but planned soon after. **v1 must not block it:** keep the WSS layer able to carry a second, binary, high-frequency stream type alongside messages.

**Scope of v1.1**
- Start a voice session **from inside an open chat** (1:1 or group). Participants who have the chat open can join. **No ringing / no incoming-call UI on locked phones yet** (CallKit / ConnectionService is a later step).
- Group voice comes almost for free: the server fans out encrypted frames to all session participants (SFU-lite, content-blind).
- No recording anywhere: the server only ever sees encrypted frames and keeps nothing.

**Design**
- Capture via `getUserMedia` (with built-in echo cancellation / noise suppression), encode **Opus** (WebCodecs, or Opus-WASM fallback), ~24–32 kbit/s.
- Frame encryption: **SFrame (RFC 9605)**, keys derived from the chat's MLS group via the MLS exporter; rekey on membership change.
- Transport: **WSS** binary frames, behind a **transport abstraction** so it can later move to **WebTransport** (QUIC datagrams, no head-of-line blocking) without touching the rest.
- Client-side jitter buffer; graceful degradation on packet delays (drop late frames rather than stall).
- No peer-to-peer connection → participants never learn each other's IP addresses.

**Known trade-off (document it):** over TCP, lossy mobile networks cause audible stalls/latency spikes. Acceptable for v1.1; WebTransport is the upgrade path.
