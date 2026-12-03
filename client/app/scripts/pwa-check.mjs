// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The built PWA in Chromium (additions spec A.2, A.4): the service worker installs and precaches the build, the app
// shell loads offline, an update installs and waits until the user taps "Update", and a push shows exactly the one
// generic notification.
//
//   pnpm -C client/app build:pwa && node client/app/scripts/pwa-check.mjs [dist-pwa directory]
//
// Needs the `playwright` package with Chromium (resolved from the working directory or NODE_PATH). Serves the build
// itself on localhost (a secure context, so service workers run) under the base path it was built for.

import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(join(process.cwd(), 'noop.js'));
const { chromium } = require('playwright');
const dist = resolve(process.argv[2] ?? fileURLToPath(new URL('../dist-pwa', import.meta.url)));
if (!existsSync(join(dist, 'sw.js'))) throw new Error(`no PWA build in ${dist}: run pnpm -C client/app build:pwa first`);
const base = readFileSync(join(dist, 'index.html'), 'utf8').match(/href="([^"]*)manifest\.webmanifest"/)?.[1];
if (!base) throw new Error('index.html names no manifest');

const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf' };

// Two builds: the real one, and an "update" whose sw.js differs by one byte-different comment.
const work = mkdtempSync(join(tmpdir(), 'naisho-pwa-'));
const v1 = join(work, 'v1');
const v2 = join(work, 'v2');
cpSync(dist, v1, { recursive: true });
cpSync(dist, v2, { recursive: true });
writeFileSync(join(v2, 'sw.js'), `${readFileSync(join(v2, 'sw.js'), 'utf8')}\n/* update ${Date.now()} */\n`);

let root = v1;
let offline = false;
const served = [];
const server = createServer((req, res) => {
  if (offline) return req.socket.destroy();
  const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  served.push(path);
  if (!path.startsWith(base)) return res.writeHead(404).end();
  let file = normalize(join(root, path.slice(base.length) || 'index.html'));
  if (!file.startsWith(root)) return res.writeHead(403).end();
  if (!existsSync(file) || file.endsWith('/')) file = join(root, 'index.html');
  res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream', 'cache-control': 'no-cache' });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = `http://localhost:${server.address().port}`;
const url = `${origin}${base}`;

const problems = [];
const check = (ok, what) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) problems.push(what);
};

const browser = await chromium.launch();
try {
  const context = await browser.newContext({ serviceWorkers: 'allow' });
  await context.grantPermissions(['notifications'], { origin });
  const page = await context.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e}`));

  // 1. Install: the worker precaches the build and takes control.
  await page.goto(url);
  await page.getByRole('button', { name: 'Join with an invite code' }).waitFor({ timeout: 20_000 });
  await page.waitForFunction(() => navigator.serviceWorker.controller !== null, null, { timeout: 30_000 });
  const cached = await page.evaluate(async () => {
    const names = await caches.keys();
    const c = await caches.open(names.find((n) => n.startsWith('naisho-')));
    return { names, count: (await c.keys()).length };
  });
  const precacheCount = readdirSync(dist, { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && !(e.parentPath === dist && e.name === 'sw.js') && !e.name.startsWith('splash-')).length; // launch images: iOS only, not precached
  check(cached.names.length === 1 && cached.count === precacheCount && precacheCount > 10, `service worker installed and precached ${cached.count}/${precacheCount} files`);

  // 2. Offline: the app shell still loads, from the cache alone.
  offline = true;
  await context.setOffline(true);
  await page.reload();
  check(await page.getByRole('button', { name: 'Join with an invite code' }).waitFor({ timeout: 15_000 }).then(() => true, () => false), 'app shell loads offline');
  await context.setOffline(false);
  offline = false;

  // 3. Update: a new sw.js installs and waits; nothing changes until the user taps "Update".
  root = v2;
  await page.reload();
  const banner = page.getByText(/^Update available/);
  await banner.waitFor({ timeout: 30_000 });
  const before = await page.evaluate(async () => {
    const reg = await navigator.serviceWorker.getRegistration();
    return { waiting: !!reg.waiting, active: reg.active?.state };
  });
  check(before.waiting && before.active === 'activated', `update installed and waiting (banner: "${await banner.textContent()}")`);
  await page.reload();
  check(await page.evaluate(async () => !!(await navigator.serviceWorker.getRegistration()).waiting), 'a reload alone does not activate the update');
  await page.getByRole('button', { name: 'Update' }).click();
  await page.waitForFunction(async () => !(await navigator.serviceWorker.getRegistration()).waiting, null, { timeout: 30_000 });
  await page.getByRole('button', { name: 'Join with an invite code' }).waitFor({ timeout: 20_000 });
  check(!(await banner.isVisible()), 'the tap activated the update and the app reloaded under it');

  // 4. Push: the worker's push handler shows the one generic notification and nothing else. Headless Chromium
  // refuses notification permission whatever the context grants, so showNotification is recorded (a spy on the
  // registration) and, where the browser does allow notifications, the real one is checked too.
  const [sw] = context.serviceWorkers();
  const shown = await sw.evaluate(async () => {
    const calls = [];
    const real = ServiceWorkerRegistration.prototype.showNotification;
    ServiceWorkerRegistration.prototype.showNotification = function (title, options) {
      calls.push({ title, options: JSON.parse(JSON.stringify(options ?? {})) });
      return real.call(this, title, options).catch(() => undefined);
    };
    try {
      // A script-made event is not trusted, so waitUntil throws after the handler started showing the notification.
      self.dispatchEvent(new PushEvent('push', { data: 'must never be shown' }));
    } catch {
      // expected
    } finally {
      ServiceWorkerRegistration.prototype.showNotification = real;
    }
    await new Promise((r) => setTimeout(r, 300));
    const real2 = Notification.permission === 'granted' ? (await self.registration.getNotifications()).map((n) => ({ title: n.title, body: n.body, tag: n.tag, data: n.data })) : null;
    return { calls, real: real2 };
  });
  const [call] = shown.calls;
  check(
    shown.calls.length === 1 &&
      call.title === 'Naisho' &&
      call.options.body === 'New message' &&
      call.options.tag === 'naisho' &&
      call.options.renotify === false &&
      call.options.data === undefined &&
      !JSON.stringify(call).includes('must never'),
    `push shows one generic notification ${JSON.stringify(call)}`,
  );
  if (shown.real) {
    check(shown.real.length === 1 && shown.real[0].body === 'New message', 'the browser shows it');
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await page.waitForTimeout(300);
    check((await page.evaluate(async () => (await (await navigator.serviceWorker.getRegistration()).getNotifications()).length)) === 0, 'the app clears the notification when in view');
  } else {
    console.log('note this browser denies notifications (headless): checked through the spy only');
  }

  await context.close();
} finally {
  await browser.close();
  server.close();
  rmSync(work, { recursive: true, force: true });
}

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log('PWA check passed');
