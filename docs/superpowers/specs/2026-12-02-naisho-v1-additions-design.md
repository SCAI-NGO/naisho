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

- Precaches the complete, hashed build (`index.html`, JS, CSS, WASM, fonts, icons); serves only from that cache; never caches or proxies API requests; no runtime fetching of anything else.
- Updates: the browser fetches `sw.js` itself; a new version installs and **waits**. The app shows "Update available (version X)" and activates it only when the user taps it (`skipWaiting` on request). The waiting worker activates by itself only when every window of the app is closed, which browsers enforce; the README states this honestly: **the PWA's integrity rests on its static origin**, verified through published hashes and reproducible builds, not on the instance.
- CSP as in base spec §15, plus `worker-src 'self'` and `manifest-src 'self'`.

### A.3 Secure store in the browser (Claude's call)

The device secret and device auth key are stored in IndexedDB **encrypted under a non-extractable WebCrypto AES-GCM key** that lives in the same IndexedDB (structured-clone of a `CryptoKey` with `extractable: false`). That is weaker than Android Keystore (a forensic copy of the browser profile holds both), and the README says so; it still keeps the raw secrets out of any export/sync of plain storage. `navigator.storage.persist()` is requested so the browser doesn't evict the store.

### A.4 Push notifications: content-free wake tokens (supersedes base spec §5.2)

Goals: a notification for a new message on Android browsers, iOS 16.4+ (installed to the home screen) and desktop browsers; the Android app via UnifiedPush; **no stored link between accounts, routes and push endpoints**.

- **Wake token:** every device creates a random 32-byte `wakeToken` and registers it with its push subscription:
  - `GET /api/v1/push/vapid` → `{ publicKey }` (server's VAPID key, P-256, generated once, kept in `naisho-keys` wrapped under the KEK).
  - `PUT /api/v1/push/{wakeTokenId}` (full session) `{ kind: "webpush" | "unifiedpush", endpoint, p256dh?, auth? }` where `wakeTokenId = SHA-256(wakeToken)` base64url. The server stores `{ wakeTokenId, kind, endpoint, keys, expiresAt (30 days, renewed on re-register) }` and **no account or device id**. `DELETE /api/v1/push/{wakeTokenId}` removes it.
  - Endpoint rules: https only, port 443, public address after DNS resolution (existing SSRF guard), ≤ 2 KiB.
- **Sharing:** a device announces its current `wakeToken` inside MLS to every group it is in (app message `wake { token }`, sent on join and on rotation, every 7 days). Members keep the latest token per device in memory/local store.
- **Waking:** after a message is accepted (`ack`), the sender's client calls `POST /api/v1/push/wake` (full session) `{ tokens: [wakeToken…] }` (≤ 64) for the other devices of that group. The server hashes each token, looks up the registration and sends:
  - Web Push: an **empty** push (no payload) with VAPID (RFC 8292), `TTL: 3600`, `Urgency: high`, topic `naisho` (collapses);
  - UnifiedPush: an empty POST.
  At most one wake per token per 30 s (excess dropped silently); per-session limit 120 tokens/minute. The server answers `204` regardless of whether tokens exist.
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

## C. Disappearing messages per chat (Claude's design)

- Each chat has a timer: Off, 5 minutes, 1 hour, 1 day, 1 week. Default Off (instance retention still applies).
- Any member changes it with an MLS app message `chat-settings { disappearAfter: seconds | 0 }`; every client shows a system line ("Ada set messages to disappear after 1 day.") and the current timer in the chat header.
- Every message carries `expiresAfter` (seconds) copied from the chat's timer when sent. Each device deletes the message (and any cached attachment, thumbnail, preview) at **its own receipt time + expiresAfter** (the sender at its send time). A purge runs at app start, every minute while open, and on resume.
- Server side, the sender asks for earlier deletion of the ciphertext: the `pub` frame and `POST /routes/{r}` take optional `x` (seconds, 60 ≤ x ≤ retention); the server stores `expireAt = createdAt + min(x, retention)` (TTL index on `expireAt`). The sender deletes its uploaded blobs when the timer passes (`DELETE /blobs/{id}`); blobs carry the same optional `x` at creation.
  - Wire (as built): `x` is an integer number of seconds. In the `pub` frame a MessagePack integer (any other type → `nack bad-request`); in `POST /api/v1/routes/{r}` `{ k, b, x? }` and `POST /api/v1/blobs` `{ size, chunkSize, x? }` a JSON integer (a fraction, a string or a boolean → `400 bad-request`). `x < 60` → `bad-request` (reason: the TTL monitor runs once a minute; shorter wishes would promise what the server cannot keep). `x` above the retention is clamped to it, not refused, so clients need not know the retention to the second. Without `x`, the retention applies.
  - Expired messages and blobs are not served (`GET /routes/{r}` leaves them out, blob downloads answer `404`) even before the TTL monitor removes them. Lowering a retention clamps stored `expireAt` values to `createdAt + new retention`; raising it changes nothing stored (base spec §12).
- Honest limit (UI and README): a recipient with a modified client, or a screenshot, can keep a message; offline devices delete when they next run.

## D. Voice messages (Claude's design)

- Composer: a microphone button. Tap to start, tap to stop and review (play, discard, send); maximum 5 minutes. Reduced motion respected for the level meter.
- Recording: `MediaRecorder` with `audio/webm;codecs=opus` where supported (Chromium, Android WebView), else `audio/mp4` (Safari/iOS). ~32 kbit/s. Echo cancellation and noise suppression on. Nothing touches disk; chunks stay in memory.
- Sent through the attachment pipeline as `kind: "voice"` with `{ durationMs, waveform: 64 bytes of peak levels }` inside the encrypted message; no file name shown.
- Playback: decrypted into a `blob:` URL in memory, a small player (play/pause, waveform, position); downloads only when played, not on display (no read-receipt-like fetches).
- Android: `RECORD_AUDIO` permission requested on first use only; the permission rationale says recordings are encrypted on the phone.
- Disappearing timers (C) and retention apply as for any attachment.

---

## Testing

- PWA: Playwright against the built PWA (`vite preview` of `dist-pwa`) with a local server: install SW, go offline → app shell loads; update flow waits for the user; push subscription registers a wake token (Chromium's push service is not available offline: test the server's Web Push request against a local fake push endpoint by injecting it, and the SW's `push` handler by dispatching a synthetic event).
- Server: VAPID JWT and empty-push request format (RFC 8030/8292) against a fake endpoint; wake rate limits; no account/device id stored with registrations (canary-style assertion); per-message `x` TTL.
- Core: wake token announce/rotation; invite-with-trust round trip in the integration test; disappearing timer purges locally and sets `x`; voice attachment metadata round trip.
- App: timer UI and system lines; recorder state machine with a fake `MediaRecorder`; invite dialog option; invitee "show this to finish" screen.
