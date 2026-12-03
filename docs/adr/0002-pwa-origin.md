# ADR 0002: The official PWA lives on app.naisho.tidesson.net

**Status:** accepted, 2026-12-03 (security audit 2, finding H1)

## Context

Additions spec A.1 keeps the PWA's code on an origin apart from any instance, so a compelled instance operator cannot
ship code to anyone. The first build published it to GitHub Pages, `https://scai-ngo.github.io/naisho/`. That origin
is shared by every Pages site of the organisation: IndexedDB (the sealed device secret), service worker registrations
and scripting between windows are scoped by origin, not by path, so any other Pages site of the organisation could use
the PWA's keys or script an open Naisho window (audit 2, H1). A path cannot fix that; only an origin of its own can.

Options were a custom domain on GitHub Pages, a separate GitHub organisation used only for the PWA's Pages site, or a
static server of our own on a separate host name.

## Decision

- The official PWA is served at **`https://app.naisho.tidesson.net`**, at the root (`NAISHO_PWA_BASE=/`, now the
  default), by `deploy/compose.pwa.yaml` behind the maintainer's Traefik. The reference instance is
  `https://naisho.tidesson.net`: a different host name, so a different origin.
- CI builds the PWA from version tags only and keeps the build with its `pwa-hashes.txt` as the workflow artifact
  `naisho-pwa-vX.Y.Z`. Nothing is published to GitHub Pages; the maintainer serves exactly that artifact.
- Instances allow `https://app.naisho.tidesson.net` in CORS by default (`DefaultPwaOrigins`).

The maintainer chose this over a custom domain on GitHub Pages because the domain and the host are already his, and
the deployment is the same compose stack self-hosters use.

## Consequences

- The PWA's origin holds nothing but the PWA: H1 is closed.
- **One operator for code and API on the reference instance.** For people on `naisho.tidesson.net`, the same operator
  runs the PWA's origin and the instance, which A.1 otherwise keeps apart. Members of other instances still get code
  and API from different operators. The published hashes let anyone compare what the origin serves with the tag's
  build; the Android app does not depend on the origin at all.
- `tidesson.net` hosts other services. They share the *site* (relevant to cookies, which Naisho does not use), not the
  origin, so they cannot reach the PWA's storage or windows. Nothing else may ever be served on
  `app.naisho.tidesson.net`.
- The hashes stay a workflow artifact, kept 90 days (audit 2, L10): fetch and keep them when a release is cut.
