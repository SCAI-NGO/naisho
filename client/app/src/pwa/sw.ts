// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The PWA's service worker (additions spec A.2, A.4), built on its own into sw.js by the PWA build
// (scripts/pwa-plugin.ts), which fills in the precache list and the version. Hand-written on purpose: no library,
// nothing fetched at run time, nothing from anywhere but the build.
//
// Updates wait for the user: a new worker installs and waits; it activates when the page asks (the user tapped
// "Update"), or by itself once every window of the app is closed, which browsers enforce.

import { type PrecacheEntry, cacheName, dropOldCaches, focusOrOpen, parseMessage, precache, precacheUrls, routeRequest, showWake } from './sw-logic';

declare const __NAISHO_PRECACHE__: PrecacheEntry[];
declare const __NAISHO_VERSION__: string;
declare const __NAISHO_APP_VERSION__: string;

// The worker's global scope, typed just as far as this file needs it (the app's tsconfig has the DOM library).
interface ExtendableEvent extends Event {
  waitUntil(p: Promise<unknown>): void;
}
interface FetchEvent extends ExtendableEvent {
  request: Request;
  respondWith(r: Promise<Response>): void;
}
interface MessageEventLike extends ExtendableEvent {
  data: unknown;
  source: { type?: string } | null;
  ports: readonly MessagePort[];
}
interface NotificationEventLike extends ExtendableEvent {
  notification: Notification;
}
interface WorkerScope {
  registration: ServiceWorkerRegistration;
  caches: CacheStorage;
  clients: {
    claim(): Promise<void>;
    matchAll(o: { type: 'window'; includeUncontrolled: boolean }): Promise<{ url: string; focus(): Promise<unknown> }[]>;
    openWindow(url: string): Promise<unknown>;
  };
  skipWaiting(): Promise<void>;
  addEventListener(type: 'install' | 'activate' | 'push', fn: (e: ExtendableEvent) => void): void;
  addEventListener(type: 'fetch', fn: (e: FetchEvent) => void): void;
  addEventListener(type: 'message', fn: (e: MessageEventLike) => void): void;
  addEventListener(type: 'notificationclick', fn: (e: NotificationEventLike) => void): void;
}

const sw = self as unknown as WorkerScope;
const VERSION = __NAISHO_VERSION__;
const scope = sw.registration.scope;
const urls = precacheUrls(__NAISHO_PRECACHE__, scope);

sw.addEventListener('install', (e) => {
  // No skipWaiting here: the first install has nothing to wait for, and an update waits for the user.
  e.waitUntil(precache(sw.caches as never, (u, init) => fetch(u, init), __NAISHO_PRECACHE__, scope, VERSION));
});

sw.addEventListener('activate', (e) => {
  e.waitUntil(dropOldCaches(sw.caches as never, VERSION).then(() => sw.clients.claim()));
});

sw.addEventListener('fetch', (e) => {
  const target = routeRequest(e.request, scope, urls);
  if (!target) return; // not ours: the network, exactly as without a worker
  e.respondWith(
    (async () => {
      const cache = await sw.caches.open(cacheName(VERSION));
      return (await cache.match(target)) ?? fetch(e.request);
    })(),
  );
});

sw.addEventListener('message', (e) => {
  if (e.source?.type !== 'window') return;
  const m = parseMessage(e.data);
  if (m?.type === 'skip-waiting') e.waitUntil(sw.skipWaiting());
  if (m?.type === 'version') e.ports[0]?.postMessage({ version: __NAISHO_APP_VERSION__ });
});

sw.addEventListener('push', (e) => {
  e.waitUntil(showWake(sw.registration, scope));
});

sw.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(
    sw.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windows) => focusOrOpen(windows, scope, (u) => sw.clients.openWindow(u))),
  );
});
