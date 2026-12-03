# ADR 0003: An encrypted backup is a dormant device

**Status:** proposed, 2026-12-03 (0.2.0 spec §5), for the maintainer to accept

## Context

The roadmap for 0.2.0 asks for an encrypted backup of keys, contacts and history under a key only the user holds, and
for moving to a new phone. Until now, losing every device lost the account: MK lives only in per-device wraps on the
server (base spec §3.1), each opened with that device's own secret, and new devices come only through a device link
from an existing one (§7).

Options considered:

1. **A file holding MK under a passphrase-derived key.** The server is not needed to restore, but the file is then
   exactly as strong as the passphrase against offline guessing, and any copy works forever.
2. **A server-side backup blob**, refreshed by the device. Always current, but the server keeps every account's whole
   history around, a new endpoint with its own quotas, and a much bigger target for a compelled operator.
3. **A dormant device** (chosen): the backup creates an extra server device with its own credentials and MK wrap,
   approved like a linked device. The file carries its credentials (under a random recovery code) and the account's
   state (under MK).

## Decision

Option 3. Restoring needs the file, the recovery code and the password; MK still only ever comes from the server
after an OPAQUE login (the rate limit and Jericho apply), the recovery code has 160 bits and needs no stretching, and
deleting the dormant device on the server revokes every copy of the file at once. Only the newest backup works.
A restore does not keep the dormant device's credentials: the phone becomes a device of its own and the dormant
device is deleted, so a restored file is useless afterwards (audit 3, H1). After a restore the account starts over everything that can change without the identity key (MLS client, self group,
signal route, SSK generation, device list) and contacts' apps put the new device back into shared chats (`rejoin`).

## Consequences

- No server change: the dormant device uses the existing pending-device, wrap, approval and deletion endpoints.
- A new trust message (`rejoin`) and one relaxed group rule: anyone may remove a member's device that its own account
  no longer lists. Both are in the 0.2.0 spec §5.
- The backup is a snapshot; contacts trusted later must trust again. The app says so.
- The dormant device shows in the device list (marked "Backup"); it counts towards the 64 devices. The account
  remembers its id and syncs it to its own devices.
- Disappearing messages stay out of the file. The file has no header in the clear and a neutral name.
