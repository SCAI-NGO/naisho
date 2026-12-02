// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The service worker's logic (additions spec A.2 and A.4), as plain functions so it can be tested without a browser.
// sw.ts wires them to the worker's events.
//
// - Precache: the complete hashed build, each file checked against the SHA-256 baked into sw.js at build time.
// - Fetch: only same-origin GETs inside the scope are answered, from that cache; navigations get index.html. API
//   requests (another origin) and anything else are never touched: no respondWith, the browser handles them.
// - Push: always exactly one generic notification. The push carries nothing and nothing is read from it.

export interface PrecacheEntry {
  url: string; // relative to the scope, e.g. "assets/index-abc123.js"
  sha256: string; // hex
}

export const CACHE_PREFIX = 'naisho-';
export const cacheName = (version: string): string => `${CACHE_PREFIX}${version}`;

/** The one notification a push ever shows: no sender, no chat, no content, no count. */
export const WAKE_NOTIFICATION = {
  title: 'Naisho',
  body: 'New message',
  tag: 'naisho',
} as const;

export interface RequestLike {
  url: string;
  method: string;
  mode: string;
}

/** Absolute URLs of the precache, resolved against the scope. */
export function precacheUrls(entries: readonly PrecacheEntry[], scope: string): Set<string> {
  return new Set(entries.map((e) => new URL(e.url, scope).href));
}

/**
 * Which cached URL answers this request, or null to leave it alone. Only GETs of this origin inside the scope:
 * a navigation gets index.html (the app has no URLs of its own); a file must be in the precache, exactly, without
 * a query. Everything else, above all every request to an instance, goes to the network untouched.
 */
export function routeRequest(req: RequestLike, scope: string, precached: ReadonlySet<string>): string | null {
  if (req.method !== 'GET') return null;
  let u: URL;
  try {
    u = new URL(req.url);
  } catch {
    return null;
  }
  const s = new URL(scope);
  if (u.origin !== s.origin || !u.pathname.startsWith(s.pathname)) return null;
  if (req.mode === 'navigate') return new URL('index.html', scope).href;
  if (u.search || u.hash) return null;
  return precached.has(u.href) ? u.href : null;
}

export interface CacheLike {
  put(url: string, res: Response): Promise<void>;
  match(url: string): Promise<Response | undefined>;
}

export interface CachesLike {
  open(name: string): Promise<CacheLike>;
  keys(): Promise<string[]>;
  delete(name: string): Promise<boolean>;
}

const toHex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');

/**
 * Fetches every precache entry past the HTTP cache, checks its SHA-256 against the build's, and stores it. Any
 * failure fails the installation (the browser keeps the old worker), so a half or mixed build is never served.
 */
export async function precache(
  caches: CachesLike,
  fetchFn: (url: string, init: RequestInit) => Promise<Response>,
  entries: readonly PrecacheEntry[],
  scope: string,
  version: string,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<void> {
  const cache = await caches.open(cacheName(version));
  const queue = [...entries];
  const worker = async () => {
    for (let e = queue.shift(); e; e = queue.shift()) {
      const url = new URL(e.url, scope).href;
      const res = await fetchFn(url, { cache: 'no-store', credentials: 'omit', redirect: 'error' });
      if (!res.ok) throw new Error(`precache: ${res.status} for ${e.url}`);
      const body = await res.arrayBuffer();
      if (toHex(await subtle.digest('SHA-256', body)) !== e.sha256) throw new Error(`precache: hash mismatch for ${e.url}`);
      const type = res.headers.get('content-type');
      await cache.put(url, new Response(body, { status: 200, headers: type ? { 'content-type': type } : {} }));
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
}

/** On activation: every other version's cache goes. */
export async function dropOldCaches(caches: CachesLike, version: string): Promise<void> {
  const keep = cacheName(version);
  for (const name of await caches.keys()) if (name.startsWith(CACHE_PREFIX) && name !== keep) await caches.delete(name);
}

export interface RegistrationLike {
  showNotification(title: string, options: NotificationOptions & { renotify?: boolean }): Promise<void>;
}

/** The push handler: the payload (there is none) is never read; one generic notification, replacing the last. */
export function showWake(registration: RegistrationLike, scope: string): Promise<void> {
  return registration.showNotification(WAKE_NOTIFICATION.title, {
    body: WAKE_NOTIFICATION.body,
    tag: WAKE_NOTIFICATION.tag,
    renotify: false,
    icon: new URL('icons/icon-192.png', scope).href,
    badge: new URL('icons/badge-96.png', scope).href,
  });
}

/** Messages a page may send the worker. Anything else is ignored. */
export type WorkerMessage = { type: 'skip-waiting' } | { type: 'version' };

export function parseMessage(data: unknown): WorkerMessage | null {
  if (!data || typeof data !== 'object') return null;
  const t = (data as { type?: unknown }).type;
  return t === 'skip-waiting' || t === 'version' ? { type: t } : null;
}

export interface WindowClientLike {
  url: string;
  focus(): Promise<unknown>;
}

/** A tap on the notification: focus a window of the app, or open one. */
export async function focusOrOpen(windows: readonly WindowClientLike[], scope: string, openWindow: (url: string) => Promise<unknown>): Promise<void> {
  const mine = windows.find((w) => w.url.startsWith(scope));
  if (mine) await mine.focus();
  else await openWindow(scope);
}
