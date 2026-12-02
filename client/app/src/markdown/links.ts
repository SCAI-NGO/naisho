// SPDX-License-Identifier: AGPL-3.0-or-later
//
// What the link dialog shows, and which links it refuses. The URL is parsed like the browser will parse it, so
// what the user confirms is what opens: the host in its ASCII (punycode) form, no user:password@ prefix that
// pushes the real host out of sight, nothing on this device.

import { stripInvisible } from '../core/text';

export type LinkCheck =
  | { ok: true; href: string; scheme: 'https' | 'http' | 'mailto'; host: string; idn: boolean; shown: string }
  | { ok: false; reason: string };

const LOCAL_HOST = /^(localhost|.*\.localhost|0\.0\.0\.0|127(\.\d{1,3}){3}|\[::1?\]|\[::ffff:127(\.\d{1,3}){3}\]|\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\])$/i;

export function checkLink(raw: string, appHost: string = typeof location === 'undefined' ? '' : location.hostname): LinkCheck {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return { ok: false, reason: 'This is not a valid link.' };
  }
  if (url.protocol === 'mailto:') {
    const host = (url.pathname.split('@')[1] ?? '').toLowerCase();
    return { ok: true, href: url.href, scheme: 'mailto', host: stripInvisible(host), idn: host.includes('xn--') || /[^\x00-\x7f]/.test(host), shown: stripInvisible(url.href) };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { ok: false, reason: 'Only web and e-mail links can be opened.' };
  if (url.username || url.password) return { ok: false, reason: 'This link hides its real address behind a user name, a common trick. It is not opened.' };
  const host = url.hostname.toLowerCase();
  if (LOCAL_HOST.test(host) || (appHost && host === appHost.toLowerCase()))
    return { ok: false, reason: 'This link points to this device. It is not opened.' };
  return {
    ok: true,
    href: url.href,
    scheme: url.protocol === 'https:' ? 'https' : 'http',
    host,
    idn: host.split('.').some((label) => label.startsWith('xn--')),
    shown: stripInvisible(url.href),
  };
}
