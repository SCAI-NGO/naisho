# ADR 0001: Signed device list and rotation on device removal

**Status:** accepted, 2026-12-02 (security audit, finding H2)

## Context

Removing a device only deleted it on the server and removed its MLS leaves. Clients trusted the server's device list
when claiming KeyPackages, and the credential certificate (identity key over deviceId and signature key) never
expires. A seized device that was removed still held the identity key, the SSK, the trust secrets, the signal key and
valid KeyPackages: with a compelled server it could be listed again and added to new groups, read the SSK wraps and
send the wipe signal.

## Decision

- Every account keeps a **device list** signed by its identity key, with a version that only grows (spec §6.5).
  Group leaves and claimed KeyPackages are accepted only for listed devices; the server's list is ignored for this.
- Own devices take a new own list only from the pinned self group, from a listed device, and only if it still lists
  themselves. Contacts take any correctly signed newer list of a known contact (it reaches them in the trust confirm,
  in every group before an add commit, and in Welcome metadata).
- Removing a device publishes the shorter list, removes the leaves and then rotates the SSK (a new generation whose
  wrap salt travels only over MLS) and the signal route and key.

## Consequences

- A removed device cannot be re-added by the server and learns no new SSK, salt or signal key.
- Older SSK wraps stay on the server so history remains readable; a revoke deletes all generations.
- **Not solved:** the removed device still has the identity key (it can sign lists, which only a malicious group member
  could relay to contacts, and can forge trust-route `revoke` messages), the master key and the trust secrets.
  Rotating the identity key needs a re-verification with every contact and is left for later.
