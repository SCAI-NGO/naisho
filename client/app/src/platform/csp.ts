// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The CSP in index.html must allow any instance (`connect-src https: wss:`): the instance is only known at run
// time. Once a session is open, a second policy narrows connections to that one instance. Browsers enforce every
// policy a document has, so this can only take permissions away; and a policy cannot be removed again, so a device
// that leaves its instance (Jericho) reloads the app to start without it.

let lockedTo: string | null = null;

/** The connect-src of the second policy for an instance URL. */
export function connectPolicy(instanceUrl: string): string {
  const u = new URL(instanceUrl);
  const ws = `${u.protocol === 'https:' ? 'wss:' : 'ws:'}//${u.host}`;
  return `connect-src 'self' blob: ${u.origin} ${ws}`;
}

/** Restricts all further connections to this instance. Idempotent; the first instance wins. */
export function lockConnectionsTo(instanceUrl: string): void {
  if (lockedTo || typeof document === 'undefined') return;
  const meta = document.createElement('meta');
  meta.httpEquiv = 'Content-Security-Policy';
  meta.content = connectPolicy(instanceUrl);
  meta.dataset.naisho = 'instance';
  document.head.appendChild(meta);
  lockedTo = new URL(instanceUrl).origin;
}

/** True if a connection lock was added (and a reload is needed to talk to another instance). */
export function connectionsLocked(): boolean {
  return lockedTo !== null;
}
