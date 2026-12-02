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

### Disk encryption

Use full-disk encryption on the server (LUKS) so a seized or decommissioned disk reveals nothing, not even the ciphertext and its timing.

### Logging

The Naisho server logs only warnings and errors and never request bodies, identifiers, routes or IP addresses. Your reverse proxy is the other place a record of "who talked when" can appear:

- Caddy: the shipped Caddyfile has no `log` directive; keep it that way.
- Traefik: keep the access log off (the default), or exclude `/api`.
- Docker: the container logs contain only the setup token line and warnings; rotate them (`json-file` with `max-size`).

### Retention

Admins set how long messages and attachments are kept (default 30 days each, separately). Lowering a value also deletes existing content older than the new limit, on the server and on every phone at its next start.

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
