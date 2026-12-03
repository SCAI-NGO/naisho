# Crypto core: contract notes

Choices the crypto core (`client/packages/crypto`, `crypto/naisho-mls`) made where the spec
(`docs/superpowers/specs/2026-12-02-naisho-v1-design.md`) leaves a gap or could not be followed literally. Each
needs the server to agree (marked **server**) or the spec to be updated (marked **spec**).

## Wire details the server must match

1. **WebSocket frames** (§5.1, **server**): route ids (`r`, `routes[].r`, `unsub` entries) and SSK wrap ids (`wraps`,
   `w`) are **base64url strings**, the same text as in HTTP paths. Bodies (`b`) are MessagePack **binary**. `s` and
   `at` are numbers (`at` in milliseconds since the epoch). `ok` carries `retention`.
2. **Errors** (**server**): HTTP errors carry `{ "error": "<code>" }`; the client reads `status` and `error`. A missing
   SSK wrap is `404`.
3. **SSK wraps** (§9, **server**): `PUT /api/v1/ssk/{wrapId}` body `{ wrap }`, `GET` returns `{ wrap }` (base64url).
4. **Blob chunks** (§10.1, **server**): `PUT …/chunks/{n}` sends the raw bytes as `application/octet-stream`;
   `GET …/chunks/{n}` must answer with `content-type: application/octet-stream`. Chunks are numbered from 0.
5. **Device signature at login** (§4.2, **spec**): the signed message is `"naisho/v1/login" ‖ UTF-8(loginId)`, i.e. the
   loginId string exactly as the server sent it.
6. **`login/finish` slot 0** always carries `devicePublicKey`, also when it carries `deviceId` and `deviceSignature`
   (the server uses it only when it falls back to a pending device).
7. **`register/finish` response** (**server**): may include `isAdmin` (the setup-token account); the client defaults to
   `false`.
8. **`GET /api/v1/devices`** (**server**): lists **every** device of the account (active and pending) with
   `{ deviceId, createdAt, pending, devicePublicKey }`. The client needs the public keys of active devices for the
   password-change rewrap (see 10).
9. **Pending-device sessions** (§7, **server**): the new device uses its `pending-device` session for the WebSocket
   (`sub`/`pub` on the link route) and for `PUT /devices/self/wrap`. The server cannot tell a link route from any
   other route, so a pending session can read and post any route whose id it knows. That is a capability holder
   who also knows the password; acceptable, but worth a line in the threat model. After `approve`, the same token is
   upgraded to full scope (the new device keeps using it).

## Deviations from the spec

10. **MK wrap associated data** (§3.1, **spec**): `ad = accountId ‖ devicePublicKey` (the device auth key, 32 bytes)
    instead of `accountId ‖ deviceId`. The server assigns the deviceId only in `register/finish`, which already carries
    the first wrap, so the client cannot bind it. The device public key is just as unique and is known at every point
    (registration, link step 5, login, rewrap via `GET /devices`). `accountId` is the decoded 16 bytes of its
    base64url form.
11. **Group kind and name** (§6.2/§10, **spec**): they travel with the Welcome, not as an app message. A welcome-route
    body is MessagePack `{ w: <MLS Welcome>, m: AEAD(MLS-Exporter("naisho/v1/group-meta", groupId, 32), { kind, name },
    ad = groupId) }`. Only members of the new epoch can open `m`; the server cannot change it. This removes a race in
    which a joiner saw a text before the `group-meta` message. There is no `group-meta` app message.
12. **Attachment padding** (§10.1, **spec**): the plaintext stream `u64be(length) ‖ content ‖ zeros` is padded to its
    Padmé size, and every secretstream chunk except the last holds exactly 64 KiB (the last is tagged `FINAL`). The
    ciphertext size is then a function of the Padmé bucket alone (not itself a Padmé number). The length prefix and
    padding are inside the stream, so they are authenticated; the reader can frame the stream without hints.
13. **Duress login and the wipe signal** (§8): a duress client has no session, so it cannot post the wipe signal; it
    does not try (an extra request would make the duress login look different). Only "Destroy my account now"
    (full session) posts the wipe signal. Other devices of a duress victim find out at their next login.
14. **`hasDuressPassword`**: no server endpoint exists; the flag lives in account state and is synced to own devices
    over the self group.
15. **Delivered receipts**: every receiving device sends `delivered { ids }` (batched per group, 200 ms). In large
    groups that is many small messages; a later version can let only one device per account answer.
16. **Leaving a group**: the leaver first removes its other own devices (commit), then posts an MLS self-remove
    proposal and deletes the group locally. The remaining member with the lowest leaf index commits the proposal.
17. **1:1 chat creation**: after a trust exchange, the side with the lexicographically smaller identity key creates the
    1:1 group. If both sides create one anyway, both groups are used for the same chat id (`d:<contactId>`); sending
    uses the one with the smaller group id.
18. **Invite codes**: `naisho-invite:<url>#<secret>` per §13; the client rejects plain `http://` except for
    `localhost`, and only sends the secret to the instance named in the code.
19. **Trust and link messages** use route kind `signal`. Trust messages are MessagePack `{ from, m, sig }` sealed with
    `HKDF(trustSecret, "naisho/v1/trust-key")` (ad = trust route) and signed with the identity key over
    `"naisho/v1/trust-msg" ‖ route ‖ m`. Link messages are sealed under `linkKey` (hello, answer) or the channel key
    (data parts of ≤ 128 KiB, `ready`, `approved`), each with its own associated data.
20. **KeyPackages**: every login uploads 5 KeyPackages plus a last-resort one. Claimed KeyPackages are checked before
    use: the leaf credential must verify, name the expected identity key and the same deviceId the server listed —
    otherwise a server could slip its own device into a group.
21. **Local database**: values are sealed with the local DB key; message rows keep a keyed tag of the chat id and the
    UTC day of the message in the clear (for listing and the retention purge); the exact time is sealed and a day's
    messages are ordered in memory (audit L3).

## Facade additions (no existing signature changed incompatibly)

- `NaishoOptions.dbName`, `NaishoOptions.fetch`, `NaishoOptions.WebSocket` (optional; tests run several devices).
- `sendFile(…, thumbnail?: Blob)`: the app passes its already re-encoded thumbnail; it is uploaded as its own blob.
- `openAttachment(messageId, onProgress?, variant?: 'full' | 'thumbnail')` and `Attachment.hasThumbnail`.
  `openAttachment` only keeps safe MIME types (common images except SVG, audio, video, PDF) on the object URL;
  everything else becomes `application/octet-stream`, so a `blob:` URL never renders active content in the app's
  origin.
- Exports: `parseInviteCode(text) → { instanceUrl, secret }`, `NaishoError` (errors carry a `code`), `initMls(bytes)`
  for non-bundler environments.

## Not implemented yet

- Push for the Android app: the facade has `enableNotifications` (additions spec A.4, wake tokens; the PWA uses it
  with Web Push), but the native UnifiedPush plugin that would call it with `kind: 'unifiedpush'` is not written yet.
- Pending add proposals (votes) are kept in memory; an app restart during a vote drops it (the inviter can retry).
- Upload resume across app restarts (within a session, chunks are retried with backoff).
- Identity-key and MK rotation after a device is removed (the SSK and signal key are rotated and the device list
  shuts the device out, spec §6.5 and ADR 0001; the removed device keeps the identity key and MK).
- Client-side enforcement of `maxGroupMembers` (the server's limit applies).

## Resolved in integration (2026-12-02)

The spec now states the final contract, including deviations 10–14 and 16–21 above. Changed here to match the
server: the login signature covers the raw `loginId` bytes (5), WebSocket ids are MessagePack binary (1), `GET
/devices` is read as `{ deviceId, publicKey, state, createdAt }` (8), `GET /instance` is mapped to `InstanceInfo`,
pool ids are 32 bytes. Attachments download without the owner-only blob status: sizes come from the message, and a
thumbnail reference carries its size. Own sent messages are emitted as `message` events; an app message cut off by a
dropping connection is sent again.
