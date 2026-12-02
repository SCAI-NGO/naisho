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
| Push servers (UnifiedPush) | never: the payload is empty, a wake-up only |

What the server **does** see: random account and device ids, when an account was created, padded sizes of messages and attachments and when they move, per-account storage usage, and network-level metadata (IP addresses at connection time, not stored).

## Security level

Naisho 0.1.0 targets **C2Duress+J** of the Tidesson Privacy & Security Mission Protocol: zero-knowledge server, OPAQUE, client-side encryption, retention by default, knowledge-based unlock, the Jericho Option via a remote key share (the server deletes your wrapped keys; a pre-event copy of the server database is useless without the device secret that your phone wipes). **C3Leviathan** additionally needs hardware-bound Jericho keys (Android StrongBox) and an external audit; both are on the roadmap, not promised for this release.

## Known limits

- **No account recovery.** Lose your password, or lose your only device, and the account is gone; the admin can invite you again. Link a second device if that matters to you.
- **No offline history.** Opening the app and reading history needs the server: that is what makes revoking trust and the Jericho Option work.
- **Session ↔ mailbox correlation in RAM** (above). Unlinkable access tokens (RFC 9474 blind signatures) are planned.
- **Who trusts whom is observable at request time.** The database never stores a trust relationship, but every request is made with a session: a server operator who watches live traffic can see which account fetches whose storage-key wrap, watches it, or claims whose key pool (that happens when a chat is created or someone is added). The app spreads these requests out (random order and delay after login, a random pause before the first chat), which blunts timing correlation but does not hide the requests. Blind-signature tokens would.
- **A password alone opens a link session.** Someone who knows your password can start linking a device. That device stays pending (it cannot read your messages or keys) until one of your existing devices approves it after you compare a confirmation code; it disappears after an hour. Its session can only reach mailboxes whose ids it already knows.
- **Deleted is not yet overwritten.** MongoDB keeps recent writes in its oplog (capped at 990 MB) and does not scrub the space of deleted documents, so a disk copy can show ciphertext and ids of wiped accounts for a while. Full-disk encryption on the server is required, not recommended ([docs/self-hosting.md](docs/self-hosting.md#disk-encryption-is-not-optional)).
- **A Jericho is visible as a disappearance.** The server learns nothing about why an account vanished, but an admin who notices an account is gone can guess that its owner used the Jericho Option (or was removed). Naisho makes no attempt to disguise it.
- **Sensitive changes ask for the password again.** Changing a password, setting the Jericho password, removing a device or approving one need a fresh login proof from the same device (a reauth token that lives five minutes). A new password ends every other session.
- **Push registrations live in the server's memory only**, so the database never links a device to its mailboxes; after a server restart, phones register again when they next connect.
- **A removed device keeps what it already had.** Removing a device (Settings → Devices) makes every other device and your contacts refuse it from then on (a signed device list), and rotates your storage key and wipe-signal route, so it learns nothing new. It still holds your identity key, master key and the history it had; with the identity key it could, for example, post a forged "trust revoked" to your contacts. Rotating the identity key is on the roadmap.
- **What the local database shows without the key.** Everything on the phone is encrypted. In the clear are only a keyed tag per chat (it groups messages but names no chat or person) and the day (UTC) of each message, so someone holding a locked phone's storage can count messages per unnamed chat per day.
- **The duress setting is visible inside the app.** The server cannot tell whether you have a duress password (both password slots always exist), but anyone using your unlocked app can see in Settings whether one is set, and all your devices know it. Someone who makes you unlock the app may therefore learn that entering a different password would be dangerous.
- **Document metadata** (PDF and Office author names etc.) is not stripped; the app says so when you attach one.
- **What Jericho cannot erase.** After Jericho the app looks freshly installed, but Android still remembers that Naisho is installed, whether it was granted the camera permission, and the app's storage size in the system settings. Flash storage may keep deleted blocks until they are overwritten.
- **Push wake-ups** (UnifiedPush) are supported by the server; the Android client integration follows. Until then the app fetches messages when opened.
- **iOS** later (APNs without payload).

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
