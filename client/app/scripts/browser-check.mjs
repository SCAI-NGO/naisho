// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The real app against the real crypto core and server, in Chromium (not the mock): the admin joins with the setup
// code and creates an invite, a second person joins with the pasted invite, both paste each other's trust codes and
// confirm the safety code, then exchange Markdown with maths and an image. Runs the production build under its CSP.
//
//   node client/app/scripts/browser-check.mjs [screenshot directory]
//
// Needs MongoDB (NAISHO_TEST_MONGO or localhost:27017), dotnet and cargo as for the integration test, and the
// `playwright` package with Chromium (resolved from the working directory or NODE_PATH).

import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { deflateSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { startServer } from '../../packages/crypto/test/integration/naisho-server.mjs';

const require = createRequire(join(process.cwd(), 'noop.js'));
const { chromium } = require('playwright');
const app = fileURLToPath(new URL('..', import.meta.url));
const shots = process.argv[2] ? resolve(process.argv[2]) : null;
const SERVER_PORT = 18080;
const APP_URL = 'http://localhost:4173';

/** A small RGB PNG (a soft verdigris pattern), built here so the check needs no fixture. */
function png(w, h) {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (b) => {
    let c = 0xffffffff;
    for (const x of b) c = crcTable[(c ^ x) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.concat([Buffer.from(type), data]);
    const out = Buffer.alloc(t.length + 8);
    out.writeUInt32BE(data.length, 0);
    t.copy(out, 4);
    out.writeUInt32BE(crc(t), t.length + 4);
    return out;
  };
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const t = Math.sin(x / 40) * Math.cos(y / 30);
      const o = y * (w * 3 + 1) + 1 + x * 3;
      raw[o] = (40 + 30 * t + x * 0.2) & 255;
      raw[o + 1] = (90 + 60 * (y / h) + 40 * t) & 255;
      raw[o + 2] = (80 + 50 * (x / w)) & 255;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr.set([8, 2, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

async function page(browser, name, problems) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
  const p = await context.newPage();
  p.on('pageerror', (e) => problems.push(`${name}: ${e}`));
  p.on('console', (m) => m.type() === 'error' && problems.push(`${name}: ${m.text()}`));
  await p.goto(APP_URL);
  return p;
}

const shot = async (p, name) => shots && (await p.screenshot({ path: join(shots, `${name}.png`) }));
const tab = (p, name) => p.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true }).click();

async function register(p, code, loginName, password, displayName) {
  await p.getByRole('button', { name: 'Join with an invite code' }).click();
  await p.getByRole('textbox', { name: 'Code' }).fill(code);
  await p.getByRole('button', { name: 'Continue' }).click();
  await p.getByLabel('Login name').fill(loginName);
  await p.getByLabel('Password', { exact: true }).fill(password);
  await p.getByLabel('Repeat password').fill(password);
  await p.getByLabel('Display name').fill(displayName);
  await p.getByRole('button', { name: 'Create account' }).click();
  await p.getByText('No conversations yet').waitFor({ timeout: 30_000 });
}

if (shots) mkdirSync(shots, { recursive: true });
const server = await startServer({ port: SERVER_PORT, corsOrigins: [APP_URL] });
execFileSync('pnpm', ['build'], { cwd: app, stdio: 'inherit', env: { ...process.env, NAISHO_LOCAL_INSTANCE: server.url } });
const preview = spawn(join(app, 'node_modules/.bin/vite'), ['preview', '--strictPort'], { cwd: app, stdio: 'ignore', detached: true });
const browser = await chromium.launch();
const problems = [];
try {
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(APP_URL)).ok) break;
    } catch {
      if (i > 100) throw new Error('vite preview did not start');
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  const ada = await page(browser, 'ada', problems);
  await register(ada, server.setupCode, 'ada-login', 'correct horse battery', 'Ada');
  await tab(ada, 'Settings');
  await ada.getByRole('link', { name: /Invites, accounts/ }).click();
  await ada.getByRole('button', { name: 'Create invite' }).click();
  const invite = (await ada.getByTestId('share-code').innerText()).trim();
  if (!invite.startsWith(`naisho-invite:${server.url}#`)) throw new Error(`unexpected invite: ${invite}`);
  await shot(ada, '05-invite');

  const bob = await page(browser, 'bob', problems);
  await register(bob, invite, 'bob-login', 'another long password', 'Bob');

  // Trust: each pastes the other's text code, both see the same safety code and confirm.
  await ada.getByRole('link', { name: 'Back' }).click();
  await tab(ada, 'Trust');
  await tab(bob, 'Trust');
  const codeA = (await ada.getByTestId('share-code').innerText()).trim();
  const codeB = (await bob.getByTestId('share-code').innerText()).trim();
  await ada.getByRole('textbox', { name: 'Code' }).fill(codeB);
  await bob.getByRole('textbox', { name: 'Code' }).fill(codeA);
  await ada.getByRole('button', { name: 'Use their code' }).click();
  await bob.getByRole('button', { name: 'Use their code' }).click();
  const [sa, sb] = [await ada.getByTestId('safety-code').innerText(), await bob.getByTestId('safety-code').innerText()];
  if (sa.replace(/\s+/g, ' ') !== sb.replace(/\s+/g, ' ')) throw new Error('the safety codes differ');
  await shot(ada, '03-trust');
  await ada.getByRole('button', { name: 'They match — trust' }).click();
  await bob.getByRole('button', { name: 'They match — trust' }).click();
  await ada.getByText('now trust each other').waitFor({ timeout: 30_000 });
  await bob.getByText('now trust each other').waitFor({ timeout: 30_000 });

  // Markdown with maths one way, text and an image the other.
  await ada.getByRole('button', { name: 'Start a chat' }).click();
  await ada.locator('#composer').fill('**Hello Bob.** Euler, as promised: $e^{i\\pi}+1=0$\n\n- end-to-end encrypted\n- gone after 30 days');
  await ada.getByRole('button', { name: 'Send' }).click();
  await bob.getByRole('button', { name: 'Start a chat' }).click();
  await bob.locator('.katex').first().waitFor({ timeout: 30_000 });
  await bob.locator('#composer').fill('Beautiful. And here is the `verdigris` I mentioned:');
  await bob.getByRole('button', { name: 'Send' }).click();
  await bob.locator('input[type=file]:not([accept])').setInputFiles({ name: 'verdigris.png', mimeType: 'image/png', buffer: png(480, 320) });
  await ada.getByRole('button', { name: /Open image/ }).locator('img').waitFor({ timeout: 60_000 });
  await ada.locator('[title=Delivered]').first().waitFor({ timeout: 30_000 });
  await bob.locator('[title=Delivered]').nth(1).waitFor({ timeout: 30_000 });
  await shot(bob, '02-chat');

  // The full image decrypts into a blob: URL and renders under the CSP.
  await ada.getByRole('button', { name: /Open image/ }).click();
  const size = await ada.locator('[role=dialog] img').evaluate((img) => new Promise((r) => (img.complete ? r([img.naturalWidth, img.naturalHeight]) : (img.onload = () => r([img.naturalWidth, img.naturalHeight])))));
  if (size[0] !== 480 || size[1] !== 320) throw new Error(`the image came back as ${size}`);
  await ada.getByRole('button', { name: 'Close' }).click();
  await ada.getByRole('link', { name: 'Back' }).click();
  await ada.getByText('verdigris').waitFor();
  await shot(ada, '01-chats');

  if (problems.length) throw new Error(`errors in the page:\n${problems.join('\n')}`);
  console.log('browser check passed');
} finally {
  await browser.close();
  for (const pid of [-preview.pid, preview.pid]) {
    try {
      process.kill(pid);
    } catch {
      // already gone
    }
  }
  await server.stop();
}
