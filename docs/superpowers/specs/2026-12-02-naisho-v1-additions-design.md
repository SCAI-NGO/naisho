# Naisho v1 additions — design

**Status:** approved in scope by Chris, 2026-12-02 ("ja, nehmen wir das noch rein"); details are Claude's calls, marked as such. Target: a good v1 before the EU trilogue on 8 December 2026. Extends `2026-12-02-naisho-v1-design.md` (the base spec); where they differ, this document wins.

Four additions: the PWA as a first-class client with push notifications, "invite and trust in one", disappearing messages per chat, and voice messages.

---

## A. PWA, first class (decision: separate static origin)

**Decision (Chris, 2026-12-02):** the PWA is served from its **own static origin**, never by an instance. The instance stays API-only (brief non-negotiable 7): a compelled instance operator still cannot ship JavaScript to a user. Store-independent: if app stores are forced to drop the app, the PWA still works.

### A.1 Build and hosting

- One codebase: `client/app` builds the Capacitor app (`pnpm -C client/app build`) and the PWA (`pnpm -C client/app build:pwa`, output `client/app/dist-pwa`). The PWA build differs only in: web manifest, service worker, the secure store implementation (A.3), push via Web Push (A.4), no Capacitor plugins.
- **Official origin:** GitHub Pages of this repository, published by CI from version tags only (`.github/workflows/pwa.yml`), with the build's SHA-256 file hashes published as a release asset (`pwa-hashes.txt`) so anyone can compare what the origin serves with a reproducible build. Pages URL: `https://scai-ngo.github.io/naisho/` until a dedicated domain exists (base path configurable at build time: `NAISHO_PWA_BASE`).
- **Self-hosters** may host the PWA themselves on a **separate host name** from their instance (`deploy/compose.pwa.yaml`: a static, read-only Caddy serving a release's `dist-pwa`, pinned by version). The self-hosting guide says plainly that this puts code delivery and the API in one operator's hands again, so the official origin (or the Android app) is the stronger choice.
- Instances allow the official PWA origin in CORS by default (`Naisho__Cors__PwaOrigins`, default `https://scai-ngo.github.io`), plus any configured extra origins.

### A.2 Service worker (Claude's call)

- Precaches the complete, hashed build (`index.html`, JS, CSS, WASM, fonts, icons); serves only from that cache; never caches or proxies API requests; no runtime fetching of anything else. The build bakes every file's SHA-256 into `sw.js` and the installation fails on any mismatch, so a half-updated or mixed origin is never cached; the cache version is derived from those hashes.
- Updates: the browser fetches `sw.js` itself; a new version installs and **waits**. The app shows "Update available (version X)" and activates it only when the user taps it (`skipWaiting` on request). The waiting worker activates by itself only when every window of the app is closed, which browsers enforce; the README states this honestly: **the PWA's integrity rests on its static origin**, verified through published hashes and reproducible builds, not on the instance.
- CSP as in base spec §15, plus `worker-src 'self'` and `manifest-src 'self'`.

### A.3 Secure store in the browser (Claude's call)

The device secret and device auth key are stored in IndexedDB **encrypted under a non-extractable WebCrypto AES-GCM key** that lives in the same IndexedDB (structured-clone of a `CryptoKey` with `extractable: false`). That is weaker than Android Keystore (a forensic copy of the browser profile holds both), and the README says so; it still keeps the raw secrets out of any export/sync of plain storage. `navigator.storage.persist()` is requested so the browser doesn't evict the store.

### A.4 Push notifications: content-free wake tokens (supersedes base spec §5.2)

Goals: a notification for a new message on Android browsers, iOS 16.4+ (installed to the home screen) and desktop browsers; the Android app via UnifiedPush; **no stored link between accounts, routes and push endpoints**.

- **Push key and wake token** (revised in the server work, 2026-12-02; Claude's call): every device creates a random 32-byte **`pushKey`** that it never shares, and derives its **`wakeToken = SHA-256(pushKey)`** (32 bytes), which it shares with its groups. Reason: every group member learns the wake token; had the registration been addressed by `SHA-256(wakeToken)`, any member could compute that, move the registration to an endpoint of its own (and so learn when the device is woken from *all* its groups, including ones the member is not in) or delete it. The push key proves ownership without the server storing whose registration it is.
  - `GET /api/v1/push/vapid` (no session) → `200 { publicKey }`: the server's VAPID key, P-256, uncompressed (65 bytes, base64url), the browser's `applicationServerKey`. Generated once, kept in `naisho-keys` sealed under the KEK with the other server secrets.
  - `PUT /api/v1/push/{pushKey}` (full session) `{ kind: "webpush" | "unifiedpush", endpoint, p256dh?, auth? }` → `204`. The server stores `{ _id: SHA-256(wakeToken) (the "wakeTokenId"), kind, endpoint, p256dh?, auth?, expiresAt }` in `naisho.pushRegistrations` (TTL index on `expiresAt`; 30 days, renewed by every PUT, which replaces the whole registration) and **no account, device, session or route**. `p256dh` (65 bytes, starting `0x04`) and `auth` (16 bytes) are optional and validated when present; the server keeps them but never uses them (it sends no payload). At most 30 PUTs per session and 60 per account per hour (memory only) → `429 rate-limited`.
  - `DELETE /api/v1/push/{pushKey}` (full session) → `204`, also when nothing was registered.
  - Errors: `400 bad-request` (a `pushKey` that is not 32 bytes of canonical base64url, an unknown `kind`, a bad `p256dh`/`auth`, an unknown field), `400 invalid-endpoint`, `401`.
  - Endpoint rules: absolute `https`, port 443, no user info, no fragment, ≤ 2 KiB; an address literal must be public; connections go to public addresses only, checked after DNS resolution (no loopback, private, link-local, CGNAT, documentation, multicast; no IPv4 hidden in IPv6: IPv4-mapped/-compatible, NAT64, 6to4, Teredo).
  - Rotation (every 7 days, and when the push subscription changes): new `pushKey`, `PUT` it, announce the new token, `DELETE` the old key.
- **Sharing:** a device announces its current `wakeToken` inside MLS to every group it is in (app message `wake { token }`, sent on join and on rotation, every 7 days). Members keep the latest token per device in memory/local store.
  - Client details (Claude's call, client work 2026-12-02): "join" also covers someone else joining: after a commit that adds members (its own or another's), a device announces its token to that group again, spread over a few random seconds, so a newcomer learns the tokens of those already there. A token is kept only from another account's device on that account's signed device list (base spec §6.5), at most 30 days (a registration lives no longer). Devices of the sender's own account are never woken (their own message is no news to them). Logout and Jericho delete the registration (best effort, bounded in time) and forget the push key; the app also unsubscribes the browser, so the endpoint dies and the push service answers later wakes with `410`, which deletes any registration left behind. A duress login cannot delete (it has no session): to look like a normal login it makes the same renewal `PUT` a normal login makes, under a random key.
- **Waking:** after a message is accepted (`ack`), the sender's client calls `POST /api/v1/push/wake` (full session) `{ tokens: [wakeToken…] }` (each 32 bytes base64url, ≤ 64 per call; more, or a malformed token → `400 bad-request`) for the other devices of that group. The server answers **`204` at once, whatever happens next**: whether a token is registered, woken, or dropped by a limit (so the answer, in content and in time, says nothing about the tokens). In the background it hashes each token, looks up the registration and sends:
  - Web Push: an **empty** POST (no payload, so no RFC 8291 encryption) with VAPID (RFC 8292: `Authorization: vapid t=<ES256 JWT>, k=<public key>`; claims `aud` = the endpoint's origin, `exp` = now + 12 h, `sub` = `Naisho__Push__Subject` when it is a `mailto:` or `https:` URI, else the public URL when it is https), `TTL: 3600`, `Urgency: high`, `Topic: naisho` (collapses);
  - UnifiedPush: an empty POST.
  At most one wake per token per 30 s and 120 tokens per session per minute; the excess is dropped silently. A push service answering `404` or `410` deletes the registration. Outbound requests: no redirects, no cookies, no proxy, 5 s connect and 10 s overall timeouts, response bodies never read, 16 concurrent sends and at most 4096 waiting (beyond that, dropped).
- **Showing:** the service worker shows one generic notification: title "Naisho", body "New message", tag `naisho` (replaces the previous one), no sender, no chat, no content, no count. A setting "Notifications" (on/off) unsubscribes and deletes the registration. The app clears the notification when opened.
- **What the push service (Google, Mozilla, Apple, the UnifiedPush distributor) sees:** that a wake was sent to an endpoint at a time. No content, no sender. Declared in the README's Plaintext Declaration.
- **What the instance sees at request time:** which session wakes which token ids (RAM only, not stored) — the same "won't, not can't" limit as for routes (base spec C5). Stored data links no account to any endpoint.
- The old route-based push registration (`PUT /devices/self/push`) is removed.

## B. Invite and trust in one (Claude's design)

For inviting someone who is next to you (a partner, a friend), so a non-technical person needs only: scan, choose password, scan back, compare.

- Only admins create invites (unchanged). The admin's "New invitation" dialog offers **"Also trust this person (they are with me)"**, on by default.
- With it on, the invite text becomes `naisho-invite:<publicUrl>#<secret>!<trustPayload>` where `<trustPayload>` is the admin's trust code body (the Crockford part of a `naisho-trust:` code, base spec §11). QR holds the same text. Old-format invites (without `!`) keep working.
- The admin's device keeps that trust exchange pending (ephemeral key and nonce encrypted in the local store) until the invite expires or is revoked.
- The invitee scans/pastes the invite → registers (login name, password, display name) → the app immediately shows **"Show this to <inviter name> to finish"** with the invitee's own trust QR + copy code, and the safety code. The inviter scans it (Contacts → the pending invitation, or the scanner recognises a matching pending exchange) → both see the same safety code → both confirm → trusted, and the 1:1 chat opens on both sides.
- Security is unchanged: both ephemeral keys, both confirmations, key confirmation over the full transcript (as fixed after the audit). If the invite was sent remotely, the safety-code comparison happens by phone or in person, as for any trust exchange.
- As built (Claude's calls, 2026-12-02):
  - `<trustPayload>` is the Crockford body of the admin's v2 trust code without the dashes. A trust part that does not decode (alphabet, CRC-32, length, version) makes the whole invite invalid, so a damaged invite never registers without the exchange it promised.
  - **Recognising the answer:** the invitee's answer is an ordinary v2 trust code whose `nonce` is `HKDF(inviterEph ‖ inviterNonce ‖ inviteeEph, "naisho/v1/invite-answer")[0..16]`. The inviter's device compares a scanned code's nonce against this value for each pending invite; a match completes that invite's exchange (with its stored ephemeral key) even from the ordinary Trust screen. Reason: no new code format; the nonce needs no secrecy because the trust secret is fresh from the two new ephemeral keys, and the safety code and key confirmation authenticate as always. Anyone holding the invite text could make a matching answer, but would still have to pass the safety-code comparison.
  - The inviter's pending record `{ inviteId, expiresAt, ephemeral secret key, own trust code }` lives in the sealed local store of the device that made the invite (not synced to other own devices), at most 7 days and at most 50 at a time; it goes when it is answered, expires or the invite is revoked. Because the server forgets an invite once it is used, the app lists pending exchanges from the local store.
  - The invitee's device derives the trust secret right at registration (its ephemeral key is wiped at once) and keeps only its own code to show, until both confirmed (at most 7 days). The screen says "Show this to the person who invited you": the inviter's display name is not in the invite (it would travel in the clear wherever the invite text goes) and arrives only with the inviter's confirmation.
  - Facade: `admin.createInvite(hours, { trust })`, `AdminInvite.trust`, `resumeInviteTrust(inviteId)`, `pendingInviteeTrust()`.

## C. Disappearing messages per chat (Claude's design)

- Each chat has a timer: Off, 5 minutes, 1 hour, 1 day, 1 week. Default Off (instance retention still applies).
- Any member changes it with an MLS app message `chat-settings { disappearAfter: seconds | 0 }`; every client shows a system line ("Ada set messages to disappear after 1 day.") and the current timer in the chat header.
- Every message carries `expiresAfter` (seconds) copied from the chat's timer when sent. Each device deletes the message (and any cached attachment, thumbnail, preview) at **its own receipt time + expiresAfter** (the sender at its send time). A purge runs at app start, every minute while open, and on resume.
- Server side, the sender asks for earlier deletion of the ciphertext: the `pub` frame and `POST /routes/{r}` take optional `x` (seconds, 60 ≤ x ≤ retention); the server stores `expireAt = createdAt + min(x, retention)` (TTL index on `expireAt`). The sender deletes its uploaded blobs when the timer passes (`DELETE /blobs/{id}`); blobs carry the same optional `x` at creation.
  - Wire (as built): `x` is an integer number of seconds. In the `pub` frame a MessagePack integer (any other type → `nack bad-request`); in `POST /api/v1/routes/{r}` `{ k, b, x? }` and `POST /api/v1/blobs` `{ size, chunkSize, x? }` a JSON integer (a fraction, a string or a boolean → `400 bad-request`). `x < 60` → `bad-request` (reason: the TTL monitor runs once a minute; shorter wishes would promise what the server cannot keep). `x` above the retention is clamped to it, not refused, so clients need not know the retention to the second. Without `x`, the retention applies.
  - Expired messages and blobs are not served (`GET /routes/{r}` leaves them out, blob downloads answer `404`) even before the TTL monitor removes them. Lowering a retention clamps stored `expireAt` values to `createdAt + new retention`; raising it changes nothing stored (base spec §12).
- Honest limit (UI and README): a recipient with a modified client, or a screenshot, can keep a message; offline devices delete when they next run.
- As built in the client (Claude's calls, 2026-12-02):
  - Payloads: `{ type: "chat-settings", disappearAfter }` and `expiresAfter?` on `text` and `attachment`. A receiver accepts integers from 60 seconds to 365 days (and 0 for "off" in `chat-settings`); anything else drops the message as malformed. Reason: a newer client may offer other values, but nobody can make a message vanish faster than the server's TTL can follow, or stay "disappearing" for years. The app itself offers only the five values above (`setDisappearing` refuses others with `bad-timer`).
  - **Concurrent changes:** the newest setting wins by its sender's time, capped at the receiver's now (so a wrong or hostile clock cannot pin a timer), and a local change always sets a time later than the last one seen. Every device thus ends on the same timer; each change still shows its system line.
  - **Purge without decrypting everything:** each device keeps a sealed expiry index `{ messageId → chatId, at, own blob ids }`, so the minute purge touches only what is due. A message past its time is hidden at once, before the purge deletes it. The purge deletes the message, its cached thumbnail and preview, and the sender's blobs (a failed `DELETE` is retried, a `404` counts as done), and emits `messages-removed { chatId, messageIds }` so open screens drop the bubbles. The app purges at start, every minute and when it comes back to the foreground (`purgeExpired()`).
  - Facade: `setDisappearing(chatId, seconds)`, `purgeExpired()`, `ChatSummary.disappearAfter`, `ChatMessage.expiresAt`, `ChatMessage.system: { kind: "timer", seconds, by }` (`by` is `"self"` or the member's contact id).

## D. Voice messages (Claude's design)

- Composer: a microphone button. Tap to start, tap to stop and review (play, discard, send); maximum 5 minutes. Reduced motion respected for the level meter.
- Recording: `MediaRecorder` with `audio/webm;codecs=opus` where supported (Chromium, Android WebView), else `audio/mp4` (Safari/iOS). ~32 kbit/s. Echo cancellation and noise suppression on. Nothing touches disk; chunks stay in memory.
- Sent through the attachment pipeline as `kind: "voice"` with `{ durationMs, waveform: 64 bytes of peak levels }` inside the encrypted message; no file name shown.
- Playback: decrypted into a `blob:` URL in memory, a small player (play/pause, waveform, position); downloads only when played, not on display (no read-receipt-like fetches).
- Android: `RECORD_AUDIO` permission requested on first use only; the permission rationale says recordings are encrypted on the phone.
- Disappearing timers (C) and retention apply as for any attachment.
- As built (Claude's calls, 2026-12-02):
  - Payload: the attachment reference gains `voice: { durationMs, waveform }` (64 bytes, peaks 0–255); its presence is what marks a voice message, so no separate `kind` field. Reason: one field cannot disagree with another. A receiver drops the message if `voice` comes with a non-`audio/` type, a waveform of another length, or a length that is not a whole number of milliseconds between 1 and one hour (the recorder stops at 5 minutes; a newer client may allow more).
  - Sender: `sendVoice(chatId, audio, durationMs, waveform)` accepts only `audio/webm` or `audio/mp4` (codec parameters are dropped from the stored type, so the player gets a type `openAttachment` may hand out), at most 5 minutes (plus 2 s for timer slack) and 8 MiB; else `bad-voice`. The name inside the encrypted message is "Voice message.webm" or ".m4a" and is never shown; the chat list says "Voice message".
  - Recorder: `audio/webm;codecs=opus`, else `audio/mp4`, at 32 kbit/s, mono, echo cancellation and noise suppression. The level meter and waveform come from a Web Audio analyser sampled every 100 ms; without Web Audio the waveform is flat and recording still works. The level meter is hidden for reduced motion. The microphone is released when the recording stops or is discarded.
  - Composer: the microphone button stands where Send is while the message field is empty.
  - CSP: `media-src 'self' blob:` in `index.html` and in the PWA's header (`deploy/compose.pwa.yaml`), for playing decrypted object URLs.
  - Android: `RECORD_AUDIO` and `MODIFY_AUDIO_SETTINGS` (Capacitor's web view grants an audio capture only with both), asked for on first use by the web view; `android.hardware.microphone` is optional. The rationale is in the app ("Recordings are encrypted on this device before they are sent") while the system asks.

---

## Testing

- PWA: Playwright against the built PWA (`vite preview` of `dist-pwa`) with a local server: install SW, go offline → app shell loads; update flow waits for the user; push subscription registers a wake token (Chromium's push service is not available offline: test the server's Web Push request against a local fake push endpoint by injecting it, and the SW's `push` handler by dispatching a synthetic event).
- Server: VAPID JWT and empty-push request format (RFC 8030/8292) against a fake endpoint; wake rate limits; no account/device id stored with registrations (canary-style assertion); per-message `x` TTL.
- Core: wake token announce/rotation; invite-with-trust round trip in the integration test; disappearing timer purges locally and sets `x`; voice attachment metadata round trip.
- App: timer UI and system lines; recorder state machine with a fake `MediaRecorder`; invite dialog option; invitee "show this to finish" screen.
