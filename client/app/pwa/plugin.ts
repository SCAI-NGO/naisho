// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The PWA build (`pnpm build:pwa`, additions spec A.1/A.2): the same app, plus a web manifest, icons, the CSP
// additions for the worker and the manifest, and the service worker (src/pwa/sw.ts) built on its own into sw.js with
// the precache list of the finished build (every file with its SHA-256) and a version derived from those hashes.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, type Plugin, type ResolvedConfig } from 'vite';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/** The base path of the PWA: `NAISHO_PWA_BASE`, default `/` (the PWA has a host name of its own, ADR 0002). */
export function pwaBase(env: string | undefined): string {
  const base = env ?? '/';
  if (!/^\/([A-Za-z0-9._-]+\/)*$/.test(base) || base.split('/').some((p) => p === '..' || p === '.')) {
    throw new Error('NAISHO_PWA_BASE must be an absolute path that starts and ends with "/", e.g. / or /naisho/');
  }
  return base;
}

/** iOS launch images (scripts/pwa-icons.mjs): CSS width, height and pixel ratio of each portrait screen. */
const SPLASH = JSON.parse(readFileSync(here('./splash.json'), 'utf8')) as [number, number, number][];
const splashName = ([w, h, r]: [number, number, number]) => `splash-${w * r}x${h * r}.png`;

const ICONS = ['icon-192.png', 'icon-512.png', 'icon-maskable-512.png', 'apple-touch-icon.png', 'badge-96.png'];

export const manifest = {
  id: './',
  name: 'Naisho',
  short_name: 'Naisho',
  description: 'End-to-end encrypted messages for closed groups.',
  lang: 'en-GB',
  dir: 'ltr',
  start_url: './',
  scope: './',
  display: 'standalone',
  background_color: '#0b0b0a',
  theme_color: '#0b0b0a',
  icons: [
    { src: 'icons/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
    { src: 'icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
    { src: 'icons/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    { src: 'icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
  ],
};

/** The CSP of base spec §15 plus `worker-src 'self'` and `manifest-src 'self'` (additions spec A.2). */
export function pwaCsp(html: string): string {
  const out = html.replace("object-src 'none'", "worker-src 'self'; manifest-src 'self'; object-src 'none'");
  if (out === html) throw new Error('pwa: the CSP in index.html changed; update pwaCsp');
  return out;
}

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

export function pwa(appVersion: string): Plugin {
  let config: ResolvedConfig;
  return {
    name: 'naisho-pwa',
    apply: 'build',
    configResolved(c) {
      config = c;
    },
    transformIndexHtml(html) {
      const base = config.base;
      const head = [
        `<link rel="manifest" href="${base}manifest.webmanifest" />`,
        `<link rel="apple-touch-icon" href="${base}icons/apple-touch-icon.png" />`,
        '<meta name="mobile-web-app-capable" content="yes" />',
        '<meta name="apple-mobile-web-app-capable" content="yes" />',
        '<meta name="apple-mobile-web-app-status-bar-style" content="black" />',
        '<meta name="apple-mobile-web-app-title" content="Naisho" />',
        ...SPLASH.map(
          (d) =>
            `<link rel="apple-touch-startup-image" media="(device-width: ${d[0]}px) and (device-height: ${d[1]}px) and (-webkit-device-pixel-ratio: ${d[2]}) and (orientation: portrait)" href="${base}icons/${splashName(d)}" />`,
        ),
      ].join('\n    ');
      return pwaCsp(html).replace('</title>', `</title>\n    ${head}`);
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'manifest.webmanifest', source: `${JSON.stringify(manifest, null, 2)}\n` });
      for (const name of [...ICONS, ...SPLASH.map(splashName)]) this.emitFile({ type: 'asset', fileName: `icons/${name}`, source: readFileSync(here(`./icons/${name}`)) });
    },
    async closeBundle() {
      const outDir = resolve(config.root, config.build.outDir);
      const entries = files(outDir)
        .map((p) => relative(outDir, p).split(sep).join('/'))
        // Launch images are read by iOS once, when the app is added to the home screen: not worth precaching.
        .filter((u) => u !== 'sw.js' && !/^icons\/splash-/.test(u))
        .sort()
        .map((url) => ({ url, sha256: createHash('sha256').update(readFileSync(join(outDir, url))).digest('hex') }));
      // The version names the build by its content: any changed file is a new worker and a new cache.
      const version = createHash('sha256')
        .update(entries.map((e) => `${e.sha256}  ${e.url}\n`).join(''))
        .digest('hex')
        .slice(0, 16);
      const out = await build({
        configFile: false,
        logLevel: 'warn',
        root: config.root,
        define: {
          __NAISHO_PRECACHE__: JSON.stringify(entries),
          __NAISHO_VERSION__: JSON.stringify(version),
          __NAISHO_APP_VERSION__: JSON.stringify(appVersion),
        },
        build: {
          write: false,
          target: 'es2022',
          minify: true,
          sourcemap: false,
          lib: { entry: here('../src/pwa/sw.ts'), formats: ['iife'], name: 'naishoServiceWorker', fileName: () => 'sw.js' },
        },
      });
      const output = (Array.isArray(out) ? out[0] : out) as { output: { type: string; code?: string }[] };
      const chunk = output.output.find((o) => o.type === 'chunk');
      if (!chunk?.code || /\bimport\s*\(|\bimport\s+[{*\w]/.test(chunk.code)) throw new Error('pwa: the service worker must build into one classic script');
      writeFileSync(join(outDir, 'sw.js'), `/* SPDX-License-Identifier: AGPL-3.0-or-later */\n${chunk.code}`);
      config.logger.info(`pwa: sw.js precaches ${entries.length} files, version ${version}`);
    },
  };
}
