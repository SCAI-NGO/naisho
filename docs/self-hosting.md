# Self-hosting Naisho

Naisho is meant to be boring to run. One instance serves one closed group of people; nothing connects instances.

## What you need

- A small Linux server (1 GB RAM is plenty for a few dozen people) with Docker and Docker Compose v2.
- A host name with a DNS record pointing at it.
- Ports 80 and 443 reachable (Caddy shape), or an existing Traefik (Traefik shape).

## Start

```sh
git clone https://github.com/SCAI-NGO/naisho && cd naisho/deploy
cp .env.example .env            # set NAISHO_HOST
docker compose -f compose.yaml -f compose.caddy.yaml up -d
docker compose logs naisho      # prints the one-time setup code: naisho-invite:https://<host>#…
```

Install the Naisho app on your phone, choose **Join with an invitation**, paste the setup code, and register: that account is the instance's admin. The setup code works once and is printed at every start until it has been used. From **Settings → Admin → Invitations** you create an invitation per person; each is shown as a QR code and as a text code to copy.

### Behind an existing Traefik (e.g. Komodo)

`compose.traefik.yaml` expects Traefik with an entry point `websecure`, a certificate resolver `letsencrypt` and an external Docker network `traefik-proxy`. In Komodo, create a stack from this repository with run directory `deploy`, file paths `compose.yaml` and `compose.traefik.yaml`, and the variables of `.env.example` in the stack's Environment. Updates follow `:latest`, which moves only when a release is tagged.

## Things that matter for privacy

### Backups: leave the keys out

Naisho keeps two databases:

| Database | Contents | Back up? |
|---|---|---|
| `naisho` | accounts by random id, devices, invitations, encrypted mailboxes, KeyPackages, blob index, settings | if you want |
| `naisho-keys` | OPAQUE records, the OPAQUE server setup, every wrapped master key and every wrapped Sender Storage Key | **no** |

Crypto-shredding is theatre while yesterday's backup still holds the wrapped keys: a person who uses the Jericho Option, or whose trust is revoked, must not come back from a backup. So **never back up `naisho-keys`**, and keep any backup of `naisho` short-lived. Example:

```sh
docker compose exec mongo mongodump --db naisho --archive > naisho-$(date +%F).archive
```

The consequence is deliberate: if the server's disk dies, every account has to be invited again. Naisho is for transient communication; messages and attachments expire after 30 days anyway.

### The key-encryption key

The server's own secrets in `naisho-keys` (the OPAQUE server setup, the salt of login-name hashes and an HMAC key) are stored encrypted under a key-encryption key (KEK) that is not in the database, so a copy of the database alone cannot be used to test login names or to answer logins as the server. Without configuration the server makes one at first start in the data volume (`/data/kek`, readable by the server's user only) and warns at every start. Better, keep it apart from the data, as a Docker secret:

```sh
head -c 32 /dev/urandom | base64 > naisho-kek   # once; keep it like a password, never in the repository
```

and give the server `Naisho__Keys__KekFile=/run/secrets/naisho-kek` (or the value itself in `Naisho__Keys__Kek`, which is weaker: environment variables show up in `docker inspect`). To move an instance that used `/data/kek`, copy that file's content into the secret. With a wrong or lost KEK the server refuses to start; there is no recovery, as with a lost `naisho-keys`.

### Disk encryption is not optional

Use full-disk encryption on the server (LUKS) so a seized or decommissioned disk reveals nothing, not even the ciphertext and its timing.

It matters more than it seems, because MongoDB does not forget at once what Naisho deletes (audit M6):

- **The oplog.** A replica set (which Naisho needs for transactions) keeps a log of recent writes, deletions of wiped accounts' records included, until newer writes push them out. `compose.yaml` caps it at MongoDB's minimum, 990 MB, and the health check shrinks a larger one of an older instance; on a quiet instance that can still be weeks of history.
- **Free space in the data files.** WiredTiger reuses the space of deleted documents but does not overwrite it; old bytes stay on the disk until something new lands there. MongoDB has no "scrub" command, and `compact` does not promise one either.

What is left there is what the server held anyway: ciphertext, random ids, wrapped keys. A Jericho stays sound, since the wrapped keys are useless without the device secret the phone wipes, but who existed and when is readable from these remnants by anyone who gets the disk. Disk encryption, and destroying the disk (or its LUKS header) when you decommission the server, is the answer.

### The database password and the images

Set `NAISHO_MONGO_PASSWORD` before the first start (audit L7). MongoDB then requires a login, and two users exist: `root`, whose random password the mongo container keeps in its data volume and only its health check uses, and `naisho`, the server's, which may read, write and index the `naisho` and `naisho-keys` databases and nothing else. An instance set up before this release had `naisho` as an administrator; the health check narrows it at the next start.

Better than the variable, which `docker inspect` shows, is a Docker secret: an override file such as

```yaml
services:
  mongo:
    environment:
      NAISHO_MONGO_PASSWORD: ""
      NAISHO_MONGO_PASSWORD_FILE: /run/secrets/naisho-mongo
    secrets: [naisho-mongo]
  naisho:
    environment:
      Naisho__Mongo__Password: ""
      Naisho__Mongo__PasswordFile: /run/secrets/naisho-mongo
    secrets: [naisho-mongo]
secrets:
  naisho-mongo:
    file: ./naisho-mongo.secret
```

The MongoDB and Caddy images are pinned by digest, so a moved tag upstream cannot change what runs. Raise them deliberately when you update (`NAISHO_MONGO_IMAGE`, `NAISHO_CADDY_IMAGE`, or the defaults in the compose files). Both run with `no-new-privileges` and a memory limit (`NAISHO_MONGO_MEM_LIMIT`, `NAISHO_CADDY_MEM_LIMIT`).

### Logging

The Naisho server logs only warnings and errors and never request bodies, identifiers, routes or IP addresses. Your reverse proxy is the other place a record of "who talked when" can appear:

- Caddy: the shipped Caddyfile has no `log` directive; keep it that way.
- Traefik: keep the access log off (the default), or exclude `/api`.
- Docker: the container logs contain only the setup token line and warnings; rotate them (`json-file` with `max-size`).

### Retention

Admins set how long messages and attachments are kept (default 30 days each, separately). Lowering a value also deletes existing content older than the new limit, on the server and on every phone at its next start.

### The PWA and CORS

The instance serves only the API, never the app's code. The browser app (PWA) comes from its own static origin, by default the official one (`https://app.naisho.tidesson.net`), which the server allows in CORS out of the box. `Naisho__Cors__PwaOrigins` (environment `NAISHO_PWA_ORIGINS` in the compose file) is a comma-separated list of the PWA origins your instance accepts: set it empty to allow none, or add the host name of a PWA you serve yourself (e.g. `https://chat-app.example.org`, on a different host name from the instance). Serving the PWA yourself puts code delivery and the API back into one operator's hands; the official origin or the Android app is the stronger choice. Other extra origins (a development server) go in `Naisho__Cors__Origins__0`, `__1`, and so on. Cross-origin calls carry only `Authorization`, `Content-Type` and `X-Naisho-Reauth`; no cookies are used and no response header is exposed.

### Serving the PWA yourself

Only if the official origin is not an option for your group. `deploy/compose.pwa.yaml` runs a static, read-only Caddy that serves one release's PWA on **its own host name** (never the instance's, and nothing else on it), with the CSP also as an HTTP header (which additionally forbids framing). It is the same stack that serves the official origin:

```sh
# in deploy/, with NAISHO_PWA_HOST=app.example.org in .env; the release's "naisho-pwa-vX.Y.Z" artifact unpacked here
mv dist-pwa naisho-pwa
(cd naisho-pwa && sha256sum -c ../pwa-hashes.txt)
docker compose -f compose.pwa.yaml -f compose.pwa.caddy.yaml up -d      # Caddy on ports 80/443
docker compose -f compose.pwa.yaml -f compose.pwa.traefik.yaml up -d    # or behind Traefik (Komodo)
```

The files are served unchanged at the root of the host name, so the release's `pwa-hashes.txt` applies to them. Instead of the CI artifact you can build the same tag yourself (`pnpm -C client/app build:pwa`) and compare the hashes. Then add `https://app.example.org` to the instance's `NAISHO_PWA_ORIGINS`.

Be honest with your users about what this changes: the PWA's integrity rests on the origin that serves it. Whoever runs that origin can ship different JavaScript to the next visitor, and an installed PWA takes an update when the user taps "Update" or when every window of it is closed. Serving it yourself puts code delivery and the API into one operator's hands again, which is exactly what the official origin (and the Android app) keeps apart. Run it on a different machine than the instance at the very least, and update it only to published releases.

### Push

Notifications are content-free wake-ups (no payload, no sender, no chat). The server sends them to the push service a device registered (Web Push: Google, Mozilla, Apple; UnifiedPush: the distributor the phone uses), signed with the instance's VAPID key, which the server creates on first start and keeps sealed in `naisho-keys` like its other secrets. `Naisho__Push__Subject` sets the contact the push services see (`mailto:` or `https:`), by default `Naisho__PublicUrl`. The server needs outbound HTTPS to the internet for this; it connects only to public addresses on port 443. The database holds each registration (its endpoint and a hash of the device's wake token, for 30 days) and nothing that links it to an account or a device.

### Updates

```sh
docker compose pull && docker compose up -d
```

Images are signed with cosign (keyless, GitHub OIDC):

```sh
cosign verify ghcr.io/scai-ngo/naisho:latest \
  --certificate-identity-regexp 'https://github.com/SCAI-NGO/naisho/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## What the operator can and cannot do

The operator (whoever runs the server) can: create and revoke invitations, disable and delete accounts, set quotas, retention and limits, see per-account storage usage as numbers next to random account ids, and see that ciphertext flows.

The operator cannot: read any message, attachment, name, group or contact list; learn who trusts whom from the database; trigger anyone's Jericho Option; push code to anyone's phone (the app is never served by the instance).
