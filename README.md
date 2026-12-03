# Naisho

> *naisho-banashi* (内緒話): a conversation just between us.

Naisho is a **self-hostable, invitation-only messenger for closed groups**. Every group runs its own instance. There is no central provider, no company in the middle, nobody to send a detection order to.

It is for **transient communication, not an archive**: messages and attachments expire (30 days by default). And it is a statement against the EU Child Sexual Abuse Regulation ("Chat Control"): private communication between consenting adults stays private, by architecture, not by promise.

> **Status: 0.1.0, first build — not yet audited externally.** Do not rely on it where your safety depends on it until an external audit has been published. Android only for now.

Licence: [AGPL-3.0-or-later](LICENSE). Part of the Tidesson anti-Leviathan line. Security level: **C2Duress+J** (see [below](#security-level)).

---

## What it does

- **1:1 and group chats**, end-to-end encrypted with **MLS** (RFC 9420, OpenMLS): forward secrecy and post-compromise security. A 1:1 chat is a group of two.
- **Markdown with maths** (KaTeX), rendered without raw HTML and without ever loading anything from the network.
- **Images and files**, encrypted on the phone in chunks; images lose all metadata (GPS!) before they leave it. Large files resume after a dropped connection.
- **Invite-only membership:** the instance admin hands out one-time invitations (QR code or text code).
- **Trust in person:** you can only write to people you have met and scanned (or exchanged codes with), and compared a safety code with. Groups only admit someone whom **every** member trusts.
- **Several devices per account:** a new device needs your password **and** a code from one of your existing devices.
- **OPAQUE login:** the server never sees your password or anything equivalent to it.
- **Jericho Option** (optional): a second password that, entered at login, **destroys** your account, on every device and on the server. No decoy, no undo.
- **Everything expires:** messages and attachments are deleted after the admin's retention period, on the server and on the phones.
- **Voice messages:** recorded in memory (up to 5 minutes), encrypted on the phone and sent like any attachment; a received one is downloaded only when you play it.
- **Replies, reactions, edits and "delete for everyone"**, @mentions, and groups with admins (rename, avatar, remove members). An admin role is enforced by every member's app, not only by the UI.
- **Read receipts and typing indicator**, both off by default and reciprocal: whoever switches them off neither sends nor sees them.
- **Encrypted backup:** a file plus a recovery code you write down, which together with your password let a new phone take over your account when all your devices are gone.
- **Disappearing messages:** any member of a chat can set a timer (5 minutes to 1 week); new messages are then deleted on every device and on the server when it runs out. A device that is switched off deletes them when it next runs, and someone can still keep a copy, for example with a screenshot.

## Threat model

**Naisho defends against:**

- mass-surveillance mandates on providers: scanning, detection orders, client-side scanning requirements. There is no provider, and the server only ever holds ciphertext;
- a **compelled or compromised server operator**: the server can't read content, names, groups or contact lists, and can't push code to anyone's phone (the app is never served by an instance);
- **device seizure and coercion** (border checks, raids, forced disclosure): nothing readable on the device without the password; retention by default; the Jericho Option;
- passive network observers (TLS, padded messages and attachments).

**Naisho does not defend against (honestly):**

- a compromised phone operating system or targeted spyware on your device;
- a trusted contact who screenshots or copies messages, or runs a modified client;
- global traffic analysis by a nation-state adversary;
- the server operator *correlating in real time* which session talks to which mailbox. The database stores no such link, but the running server process could observe it (see [limits](#known-limits));
- someone who images your phone **and** gets your real password before you can enter the duress password: Jericho's remote key share can be defeated by cutting the network first. Hardware-bound keys (C3Leviathan) are the next step.

### Plaintext declaration

| Party | Sees plaintext |
|---|---|
| Your phone | always, while unlocked (in memory; at rest everything is encrypted under a key that needs the server and your password) |
| Your trusted contacts' phones | what you send them, and your display name |
| The instance server | **never**: not messages, files, file names, names, groups or avatars. It stores no trust relationships, but can observe them at request time ([limits](#known-limits)) |
| Server logs | never: no bodies, identifiers, routes or IP addresses |
| Web Push services (Google, Mozilla, Apple) and UnifiedPush distributors | never: they see only that an empty wake-up reached an endpoint, and when. No content, no sender, no chat |

What the server **does** see: random account and device ids, when an account was created, padded sizes of messages and attachments and when they move, per-account storage usage, and network-level metadata (IP addresses at connection time, not stored).

## Security level

Naisho 0.2.0 targets **C2Duress+J** of the Tidesson Privacy & Security Mission Protocol: zero-knowledge server, OPAQUE, client-side encryption, retention by default, knowledge-based unlock, the Jericho Option via a remote key share (the server deletes your wrapped keys; a pre-event copy of the server database is useless without the device secret that your phone wipes). **C3Leviathan** additionally needs hardware-bound Jericho keys (Android StrongBox) and an external audit; both are on the roadmap, not promised for this release.

## Known limits

- **Recovery only from a backup.** Lose your password and the account is gone; the admin can invite you again. Lose every device and only a backup (Settings → Backup: a file, a recovery code and your password) brings the account back, as it was when the backup was made: contacts you trusted later must be trusted again, and your chats return as your contacts' apps add the new phone. A second linked device keeps everything.
- **Read receipts and typing are visible as traffic.** When they are on, the server sees an extra message on the chat's route when someone reads or types, posted with that account's session: which account and when, never what.
- **No offline history.** Opening the app and reading history needs the server: that is what makes revoking trust and the Jericho Option work.
- **Session ↔ mailbox correlation in RAM** (above). Unlinkable access tokens (RFC 9474 blind signatures) are planned.
- **Who trusts whom is observable at request time.** The database never stores a trust relationship, but every request is made with a session: a server operator who watches live traffic can see which account fetches whose storage-key wrap, watches it, or claims whose key pool (that happens when a chat is created or someone is added). The app spreads these requests out (random order and delay after login, a random pause before the first chat), which blunts timing correlation but does not hide the requests. Blind-signature tokens would.
- **A password alone opens a link session.** Someone who knows your password can start linking a device. That device stays pending (it cannot read your messages or keys) until one of your existing devices approves it after you compare a confirmation code; it disappears after an hour. Its session can only reach mailboxes whose ids it already knows.
- **Deleted is not yet overwritten.** MongoDB keeps recent writes in its oplog (capped at 990 MB) and does not scrub the space of deleted documents, so a disk copy can show ciphertext and ids of wiped accounts for a while. Full-disk encryption on the server is required, not recommended ([docs/self-hosting.md](docs/self-hosting.md#disk-encryption-is-not-optional)).
- **A Jericho is visible as a disappearance.** The server learns nothing about why an account vanished, but an admin who notices an account is gone can guess that its owner used the Jericho Option (or was removed). Naisho makes no attempt to disguise it.
- **Sensitive changes ask for the password again.** Changing a password, setting the Jericho password, removing a device or approving one need a fresh login proof from the same device (a reauth token that lives five minutes). A new password ends every other session.
- **Push links a device to a push endpoint, not to an account.** A device registers its push endpoint under a private key only it knows and shares a derived wake token with its groups; the database holds the endpoint under a hash of that token and nothing else. While a message is sent, the running server sees which session wakes which tokens (the same "won't, not can't" as for mailboxes above).
- **A removed device keeps what it already had.** Removing a device (Settings → Devices) makes every other device and your contacts refuse it from then on (a signed device list), and rotates your storage key and wipe-signal route, so it learns nothing new. It still holds your identity key, master key and the history it had; with the identity key it could, for example, post a forged "trust revoked" to your contacts. Rotating the identity key is on the roadmap.
- **What the local database shows without the key.** Everything on the phone is encrypted. In the clear are only a keyed tag per chat (it groups messages but names no chat or person) and the day (UTC) of each message, so someone holding a locked phone's storage can count messages per unnamed chat per day.
- **The duress setting is visible inside the app.** The server cannot tell whether you have a duress password (both password slots always exist), but anyone using your unlocked app can see in Settings whether one is set, and all your devices know it. Someone who makes you unlock the app may therefore learn that entering a different password would be dangerous.
- **Document metadata** (PDF and Office author names etc.) is not stripped; the app says so when you attach one.
- **What Jericho cannot erase.** After Jericho the app looks freshly installed, but Android still remembers that Naisho is installed, whether it was granted the camera and microphone permissions, and the app's storage size in the system settings. Flash storage may keep deleted blocks until they are overwritten.
- **Push wake-ups** work in the PWA (Web Push: Android browsers, desktop browsers, and iOS 16.4+ once Naisho is on the home screen). The Android app's UnifiedPush integration follows; until then it fetches messages when opened.
- **The PWA is only as trustworthy as the origin that serves it** (see [The PWA](#the-pwa)), and its secret store is weaker than the Android Keystore.
- **On the reference instance, one operator serves both the PWA and the API.** The official PWA (`app.naisho.tidesson.net`) and the reference instance (`naisho.tidesson.net`) are run by the same maintainer, which the separate origin otherwise keeps apart. Members of other instances get code and API from different operators; anyone can check the PWA's files against the release hashes, and the Android app does not depend on the origin at all ([ADR 0002](docs/adr/0002-pwa-origin.md)).
- **An invitation with trust carries the inviter's trust code.** Besides the one-time secret, it holds the admin's identity key and the key that opens the admin's KeyPackage pool, which stay valid after the invitation is used. Someone who reads it and is a member of the instance could use up those KeyPackages or learn the admin's device ids. Hand such invitations over in person, or delete the message that carried them.
- **Disappearing messages follow the later of two clocks.** A device measures the timer by its own clock, moved forward to the server's when that is ahead, so a phone whose clock was set back still deletes them once it is unlocked (which needs the server).

## Self-hosting

```sh
git clone https://github.com/SCAI-NGO/naisho && cd naisho/deploy
cp .env.example .env            # set NAISHO_HOST
docker compose -f compose.yaml -f compose.caddy.yaml up -d
docker compose logs naisho      # the one-time setup code for the admin account
```

Behind an existing Traefik (a Komodo stack): `compose.yaml` + `compose.traefik.yaml`. Read [docs/self-hosting.md](docs/self-hosting.md) before you invite anyone: **never back up the `naisho-keys` database**, use disk encryption, set a database password, keep the key-encryption key apart from the data, keep access logs off.

## The app

The app is built from this repository by CI (Android APK); it talks to an instance's API only and never loads code from it. Release builds will be reproducible and signed; the signing key's fingerprint will be published here.

## The PWA

The same app runs in the browser and installs to the home screen: **https://app.naisho.tidesson.net**, a host name that serves nothing else. It is built by CI from version tags only and served exactly as built, never by an instance, so a compelled instance operator still cannot ship code to anyone. If app stores ever drop Naisho, the PWA keeps working.

- **Offline shell, updates on your tap.** A service worker keeps the whole release (every file checked against its SHA-256) and answers only for those files; it never sees or caches your instance's traffic. A new release installs in the background and shows "Update available"; it takes over when you tap it (or, as browsers enforce, once every window of the app is closed).
- **Notifications** (Settings → Notifications): one generic "New message", without sender, chat, content or count. The push carries no payload at all; your browser's push service sees only that something woke the device. On iPhone and iPad, add Naisho to the home screen first (iOS 16.4 or later).
- **Its integrity rests on its static origin.** Whoever controls the origin can serve different JavaScript to the next visitor, and the browser does not verify releases by itself. Every release publishes the SHA-256 of each file (`pwa-hashes.txt`, an artifact of the PWA workflow), so anyone can compare what the origin serves with a build of the same tag. The Android app does not have this weakness; prefer it where you can.
- **Its secret store is weaker than the Android Keystore.** The device secret and device key are kept in the browser's IndexedDB, sealed under a non-extractable WebCrypto key in the same storage: no page script, export or sync of plain storage can read them, but a forensic copy of the browser profile holds both the key and what it seals. On a computer others can use, use a separate browser profile, and remember that Jericho can only wipe what this browser keeps.

Build it yourself with `pnpm -C client/app build:pwa` (output `client/app/dist-pwa`); `pnpm -C client/app check:pwa` checks the built service worker in Chromium. Serving it yourself is possible ([docs/self-hosting.md](docs/self-hosting.md#serving-the-pwa-yourself)) but puts code delivery and the API into one operator's hands again.

## Development

| Path | What |
|---|---|
| `server/` | .NET 10 API: OPAQUE (via `crypto/naisho-opaque`), MLS delivery service, blobs, admin |
| `crypto/naisho-opaque/` | Rust: OPAQUE server role (opaque-ke), loaded by the server |
| `crypto/naisho-mls/` | Rust → WebAssembly: OpenMLS for the client |
| `client/packages/crypto/` | TypeScript: key hierarchy, protocol, encrypted storage |
| `client/app/` | React + Tailwind + Capacitor app |
| `deploy/` | Compose files |
| `docs/` | design, self-hosting guide |

Build and test: see [CLAUDE.md](CLAUDE.md#build-and-test). The design is [docs/superpowers/specs/2026-12-02-naisho-v1-design.md](docs/superpowers/specs/2026-12-02-naisho-v1-design.md).

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
