// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Renders the PWA's PNG icons (client/app/pwa/icons) from SVG with Chromium, and the iOS launch images
// (pwa/splash.json: CSS width, height and pixel ratio of each portrait screen; iOS shows white without them). The artwork is the app's own eye
// (public/icon.svg): oil-black, a bone outline, a muted flesh inner lid and a verdigris iris. The PNGs are committed;
// run this again only when the artwork changes:
//
//   node client/app/scripts/pwa-icons.mjs
//
// Needs the `playwright` package with Chromium (resolved from the working directory or NODE_PATH).

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(join(process.cwd(), 'noop.js'));
const { chromium } = require('playwright');
const out = fileURLToPath(new URL('../pwa/icons/', import.meta.url));

const eye = (stroke = '#e8e0cf', lid = '#c19a88', iris = '#4f7f6f', pupil = '#0b0b0a') =>
  `<path d="M6 32 C18 12 46 12 58 32 C46 52 18 52 6 32Z" fill="none" stroke="${stroke}" stroke-width="2"/>` +
  `<path d="M12 32 C22 20 42 20 52 32 M12 32 C22 44 42 44 52 32" fill="none" stroke="${lid}" stroke-width="1.2" opacity=".7"/>` +
  `<circle cx="32" cy="32" r="5" fill="${pupil}" stroke="${iris}" stroke-width="2"/>`;

// Two faint bruises behind the eye, as on the app's background.
const ground =
  '<defs><radialGradient id="f" cx="0" cy="0" r="1"><stop offset="0" stop-color="#c19a88" stop-opacity=".16"/><stop offset="1" stop-color="#c19a88" stop-opacity="0"/></radialGradient>' +
  '<radialGradient id="v" cx="1" cy="1" r="1"><stop offset="0" stop-color="#4f7f6f" stop-opacity=".2"/><stop offset="1" stop-color="#4f7f6f" stop-opacity="0"/></radialGradient></defs>';

const icons = {
  // "any": rounded square, the eye filling it as on the launcher icon.
  'icon-192.png': [192, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">${ground}<rect width="64" height="64" rx="14" fill="#0b0b0a"/><rect width="64" height="64" rx="14" fill="url(#f)"/><rect width="64" height="64" rx="14" fill="url(#v)"/>${eye()}</svg>`],
  'icon-512.png': [512, null],
  // "maskable": full bleed; the eye inside the 80 % safe zone, since launchers cut the edges away.
  'icon-maskable-512.png': [512, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">${ground}<rect width="64" height="64" fill="#0b0b0a"/><rect width="64" height="64" fill="url(#f)"/><rect width="64" height="64" fill="url(#v)"/><g transform="translate(32 32) scale(.72) translate(-32 -32)">${eye()}</g></svg>`],
  'apple-touch-icon.png': [180, 'maskable'],
  // Android's status-bar badge: only the alpha channel counts.
  'badge-96.png': [96, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><g transform="translate(32 32) scale(.9) translate(-32 -32)">${eye('#fff', '#fff', '#fff', 'none').replace('stroke-width="2"/>', 'stroke-width="3.2"/>')}</g></svg>`],
};
icons['icon-512.png'][1] = icons['icon-192.png'][1];
icons['apple-touch-icon.png'][1] = icons['icon-maskable-512.png'][1];

const browser = await chromium.launch();
try {
  for (const [name, [size, svg]] of Object.entries(icons)) {
    const page = await browser.newPage({ viewport: { width: size, height: size }, deviceScaleFactor: 1 });
    await page.setContent(`<html><body style="margin:0;background:transparent">${svg.replace('<svg ', `<svg width="${size}" height="${size}" `)}</body></html>`);
    await page.screenshot({ path: join(out, name), omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } });
    await page.close();
    console.log(name);
  }
  const sizes = JSON.parse(readFileSync(fileURLToPath(new URL('../pwa/splash.json', import.meta.url)), 'utf8'));
  for (const [w, h, dpr] of sizes) {
    const name = `splash-${w * dpr}x${h * dpr}.png`;
    const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: dpr });
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="96" height="96">${eye()}</svg>`;
    await page.setContent(`<html><body style="margin:0;background:#0b0b0a;display:grid;place-items:center;height:100vh">${svg}</body></html>`);
    await page.screenshot({ path: join(out, name) });
    await page.close();
    console.log(name);
  }
} finally {
  await browser.close();
}
