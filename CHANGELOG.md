# Changelog

## 0.2.0 (2026-12-03)

### New

- **Replies and quotes, reactions, edits and "delete for everyone"** (and "delete on this device"). A quote is the reader's own copy of the original, so it disappears with it; a reaction is one emoji and nothing else.
- **Groups with admins:** the creator is the first; admins rename the group, set an avatar, appoint admins and remove members. Every member's app enforces it: a removal by a non-admin breaks the group's rules and stops it.
- **@mentions** from the group's members, marked in the chat list.
- **Enter sends on a desktop**, Shift+Enter starts a new line. On a phone Enter still makes a line break.
- **Read receipts and typing indicator**, off by default and reciprocal (Settings → Privacy).
- **Encrypted backup and a new phone** (Settings → Backup): a file and a recovery code that, with your password, let a new phone take over the account when every device is gone. Contacts' apps put the new phone back into your chats. Only the newest backup works; deleting it revokes every copy of the file.
- **PWA on iPhone and iPad:** launch images instead of a white screen, no zoom into fields, no pull-to-refresh, an Install section in Settings, and the browser is asked to keep Naisho's storage.

### Fixed

- A flaky test of the account destruction: the wipe signal to the other devices could be lost to our own ordering. The destroying device now waits for its echo.
- A received timer change stored its system line after the timer, not before.

### Security

- A blue-team audit of the new code; its findings are fixed or written up ([docs/security/](docs/security/)).

## 0.1.1 (2026-12-03)

### Fixed

- **Linking a new device** showed an empty screen instead of the code to scan.

## 0.1.0 (2026-12-03)

The first version of Naisho: a self-hostable, invitation-only messenger for closed groups, end-to-end encrypted.

### New

- **Chats and groups** encrypted with MLS; Markdown with maths; images (metadata stripped) and files with resumable uploads.
- **Invitations, in-person trust and unanimous group adds**: you only reach people you have met, and a group admits only someone every member trusts.
- **Several devices per account**, each added with your password and a code from a device you already have.
- **OPAQUE login** and the **Jericho Option**: a duress password that destroys the account everywhere.
- **Retention**: messages and attachments expire, 30 days by default, set by the admin.
- **Invite and trust in one:** an admin's invitation can carry the admin's trust code, so the new person registers, shows their answer, both compare one safety code and land in a shared chat.
- **Disappearing messages:** a timer per chat (5 minutes to 1 week), deleted on every device and on the server when it runs out.
- **Voice messages:** recorded in memory (up to 5 minutes), encrypted on the phone, downloaded only when played.
- **The PWA:** the same app in the browser, installable, with content-free notifications through Web Push. It lives at **https://naisho.tidesson.net**, a host name of its own, built from version tags only and never served by an instance, and its service worker checks every file against the hashes of its build and asks before it updates.
- **Self-hosting** with Docker Compose, behind Caddy or Traefik; optionally a self-served PWA on a separate host name, with the same compose stack as the official one.

### Security

- Two internal audit passes before the first release; their findings are fixed or written up as known limits ([docs/security/](docs/security/)). An external audit is still to come.
