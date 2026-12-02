// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment node
// The service worker's logic (additions spec A.2, A.4) without a browser.

import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { manifest, pwaBase, pwaCsp } from '../../../pwa/plugin';
import { type CacheLike, type CachesLike, cacheName, dropOldCaches, focusOrOpen, parseMessage, precache, precacheUrls, routeRequest, showWake } from '../sw-logic';

const SCOPE = 'https://scai-ngo.github.io/naisho/';
const entries = [
  { url: 'index.html', sha256: '' },
  { url: 'assets/index-abc.js', sha256: '' },
  { url: 'assets/naisho_mls_bg-x.wasm', sha256: '' },
  { url: 'icons/icon-192.png', sha256: '' },
];
const urls = precacheUrls(entries, SCOPE);
const get = (url: string, mode = 'no-cors') => ({ url, method: 'GET', mode });

describe('fetch routing', () => {
  it('answers precached files and navigations from the cache', () => {
    expect(routeRequest(get(`${SCOPE}assets/index-abc.js`), SCOPE, urls)).toBe(`${SCOPE}assets/index-abc.js`);
    expect(routeRequest(get(`${SCOPE}assets/naisho_mls_bg-x.wasm`, 'cors'), SCOPE, urls)).toBe(`${SCOPE}assets/naisho_mls_bg-x.wasm`);
    expect(routeRequest(get(SCOPE, 'navigate'), SCOPE, urls)).toBe(`${SCOPE}index.html`);
    expect(routeRequest(get(`${SCOPE}anything?x=1`, 'navigate'), SCOPE, urls)).toBe(`${SCOPE}index.html`);
  });

  it('never touches API requests or anything else', () => {
    const api = 'https://naisho.example.org/api/v1';
    expect(routeRequest(get(`${api}/instance`, 'cors'), SCOPE, urls)).toBeNull();
    expect(routeRequest({ url: `${api}/routes/x`, method: 'POST', mode: 'cors' }, SCOPE, urls)).toBeNull();
    expect(routeRequest(get('https://naisho.example.org/', 'navigate'), SCOPE, urls)).toBeNull();
    // Same origin but outside the scope (another project on the same Pages host), not precached, with a query,
    // or not a GET: left alone.
    expect(routeRequest(get('https://scai-ngo.github.io/other/app.js'), SCOPE, urls)).toBeNull();
    expect(routeRequest(get('https://scai-ngo.github.io/other/', 'navigate'), SCOPE, urls)).toBeNull();
    expect(routeRequest(get(`${SCOPE}assets/unknown.js`), SCOPE, urls)).toBeNull();
    expect(routeRequest(get(`${SCOPE}assets/index-abc.js?v=2`), SCOPE, urls)).toBeNull();
    expect(routeRequest({ url: `${SCOPE}assets/index-abc.js`, method: 'HEAD', mode: 'no-cors' }, SCOPE, urls)).toBeNull();
    expect(routeRequest(get('blob:https://scai-ngo.github.io/1234'), SCOPE, urls)).toBeNull();
    expect(routeRequest(get('not a url'), SCOPE, urls)).toBeNull();
  });
});

function fakeCaches() {
  const stores = new Map<string, Map<string, Response>>();
  const caches: CachesLike = {
    async open(name) {
      const m = stores.get(name) ?? new Map<string, Response>();
      stores.set(name, m);
      const cache: CacheLike = { put: async (u, r) => void m.set(u, r), match: async (u) => m.get(u)?.clone() };
      return cache;
    },
    keys: async () => [...stores.keys()],
    delete: async (n) => stores.delete(n),
  };
  return { caches, stores };
}

describe('precache', () => {
  const files: Record<string, string> = { 'index.html': '<!doctype html>', 'assets/a.js': 'console.log(1)' };
  const list = Object.entries(files).map(([url, body]) => ({ url, sha256: createHash('sha256').update(body).digest('hex') }));
  const server = (overrides: Record<string, string> = {}) =>
    vi.fn(async (url: string, init: RequestInit) => {
      expect(init).toMatchObject({ cache: 'no-store', credentials: 'omit', redirect: 'error' });
      const path = url.slice(SCOPE.length);
      const body = overrides[path] ?? files[path];
      return body === undefined ? new Response('', { status: 404 }) : new Response(body, { headers: { 'content-type': 'text/plain' } });
    });

  it('stores every file of the build after checking its SHA-256', async () => {
    const { caches, stores } = fakeCaches();
    const fetchFn = server();
    await precache(caches, fetchFn, list, SCOPE, 'v1');
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect([...stores.get(cacheName('v1'))!.keys()].sort()).toEqual([`${SCOPE}assets/a.js`, `${SCOPE}index.html`]);
    expect(await stores.get(cacheName('v1'))!.get(`${SCOPE}assets/a.js`)!.text()).toBe('console.log(1)');
  });

  it('fails the installation on a file that is not the build’s, or missing', async () => {
    await expect(precache(fakeCaches().caches, server({ 'assets/a.js': 'evil()' }), list, SCOPE, 'v1')).rejects.toThrow('hash mismatch');
    await expect(precache(fakeCaches().caches, server(), [...list, { url: 'gone.js', sha256: '00' }], SCOPE, 'v1')).rejects.toThrow('404');
  });

  it('drops the caches of other versions on activation', async () => {
    const { caches, stores } = fakeCaches();
    await caches.open(cacheName('old'));
    await caches.open(cacheName('new'));
    await caches.open('someone-else');
    await dropOldCaches(caches, 'new');
    expect([...stores.keys()].sort()).toEqual([cacheName('new'), 'someone-else']);
  });
});

describe('push and messages', () => {
  it('shows exactly one generic notification and reads nothing from the push', async () => {
    const showNotification = vi.fn(async (_title: string, _options: NotificationOptions) => undefined);
    await showWake({ showNotification }, SCOPE);
    expect(showNotification).toHaveBeenCalledTimes(1);
    expect(showNotification).toHaveBeenCalledWith('Naisho', {
      body: 'New message',
      tag: 'naisho',
      renotify: false,
      icon: `${SCOPE}icons/icon-192.png`,
      badge: `${SCOPE}icons/badge-96.png`,
    });
    const options = showNotification.mock.calls[0]![1] as unknown as Record<string, unknown>;
    expect(options.data).toBeUndefined();
  });

  it('accepts only the known page messages', () => {
    expect(parseMessage({ type: 'skip-waiting' })).toEqual({ type: 'skip-waiting' });
    expect(parseMessage({ type: 'version' })).toEqual({ type: 'version' });
    expect(parseMessage({ type: 'cache', url: 'x' })).toBeNull();
    expect(parseMessage('skip-waiting')).toBeNull();
    expect(parseMessage(null)).toBeNull();
  });

  it('focuses an open window of the app on a tap, or opens one', async () => {
    const focus = vi.fn(async () => undefined);
    const open = vi.fn(async () => undefined);
    await focusOrOpen([{ url: 'https://scai-ngo.github.io/other/', focus: vi.fn() }, { url: `${SCOPE}`, focus }], SCOPE, open);
    expect(focus).toHaveBeenCalled();
    expect(open).not.toHaveBeenCalled();
    await focusOrOpen([], SCOPE, open);
    expect(open).toHaveBeenCalledWith(SCOPE);
  });
});

describe('PWA build settings', () => {
  it('adds worker-src and manifest-src to the CSP', () => {
    const html = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; object-src 'none'; base-uri 'none'" />`;
    expect(pwaCsp(html)).toContain("worker-src 'self'; manifest-src 'self'; object-src 'none'");
    expect(() => pwaCsp('<meta />')).toThrow();
  });

  it('takes only a clean base path', () => {
    expect(pwaBase(undefined)).toBe('/naisho/');
    expect(pwaBase('/')).toBe('/');
    expect(pwaBase('/a/b-c/')).toBe('/a/b-c/');
    for (const bad of ['naisho/', '/naisho', '/../', '//evil.example/', '/a b/', 'https://x/']) expect(() => pwaBase(bad)).toThrow();
  });

  it('has a manifest with relative URLs, so it works under any base', () => {
    expect(manifest.start_url).toBe('./');
    expect(manifest.scope).toBe('./');
    for (const i of manifest.icons) expect(i.src).not.toMatch(/^\/|:/);
    expect(manifest.icons.some((i) => i.purpose === 'maskable')).toBe(true);
  });
});
