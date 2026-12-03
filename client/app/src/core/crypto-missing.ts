// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Stand-in for `@naisho/crypto` while the crypto core is not built in this checkout (see vite.config.ts and the
// tsconfig paths). Production builds without the core refuse to start rather than pretending to be secure.

import type { Naisho, NaishoOptions } from '@naisho/crypto/facade';

export function createNaisho(_options: NaishoOptions): Promise<Naisho> {
  return Promise.reject(new Error('The crypto core (@naisho/crypto) is not part of this build.'));
}

const INVITE_PREFIX = 'naisho-invite:';

/** Same contract as the core's parser: `naisho-invite:<instance URL>#<secret>` (spec §13). */
export function parseInviteCode(text: string): { instanceUrl: string; secret: string } {
  const compact = text.replace(/\s+/g, '');
  if (!compact.toLowerCase().startsWith(INVITE_PREFIX)) throw new Error('not an invite code');
  const rest = compact.slice(INVITE_PREFIX.length);
  const hash = rest.lastIndexOf('#');
  if (hash < 0) throw new Error('not an invite code');
  const url = new URL(rest.slice(0, hash));
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('instance must use https');
  const secret = rest.slice(hash + 1);
  if (!secret) throw new Error('not an invite code');
  return { instanceUrl: url.origin + url.pathname.replace(/\/+$/, ''), secret };
}
