# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private vulnerability reporting: [Report a vulnerability](https://github.com/SCAI-NGO/naisho/security/advisories/new) (the repository's Security tab). Please don't open a public issue or pull request for one.

A useful report names the version (`GET /api/v1/instance`, the image tag, or the app's About screen), what an attacker needs (no account, an account, a member's role, a victim's click), what they gain, and the steps or a test that shows it.

## What happens then

The report is rated by impact and exploitability, as for the audits (README, "Security process"). Medium and higher is fixed before the next release, a High at once; a Low is fixed if quick, else in the version after. The details stay private until the fix is released.

## Supported versions

The latest release, and its maintenance branch (`maintenance/X.Y`) for fixes of that version. Older versions get no fixes: update to the latest release.

## Scope

Naisho's own code in this repository: the server, the web app, the PDF sidecar, the Eidolon core and the images built from them. What the design does and doesn't protect against is in [docs/security-architecture.md](docs/security-architecture.md), §2; a limit described there is known, not a vulnerability.
