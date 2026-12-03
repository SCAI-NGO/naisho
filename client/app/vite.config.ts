// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="vitest/config" />
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, type Plugin } from 'vite';
import { pwa, pwaBase } from './pwa/plugin';
import pkg from './package.json' with { type: 'json' };

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const appVersion = pkg.version;

// The crypto core is built in parallel. Until it exports `createNaisho` from src/index.ts, production builds
// resolve `@naisho/crypto` to a stub that refuses to start; `src/core/naisho.ts` is the only importer.
const cryptoEntry = here('../packages/crypto/src/index.ts');
const crypto = existsSync(cryptoEntry) ? cryptoEntry : here('./src/core/crypto-missing.ts');

// The CSP in index.html applies to every build. Only the dev server, which needs React's inline refresh preamble,
// serves the page without it.
const devWithoutCsp: Plugin = {
  name: 'naisho-dev-without-csp',
  apply: 'serve',
  transformIndexHtml: (html) => html.replace(/<meta\s+http-equiv="Content-Security-Policy"[\s\S]*?\/>/, ''),
};

// For a local end-to-end check only: `NAISHO_LOCAL_INSTANCE=http://localhost:8080 pnpm build` lets that one plain-HTTP
// instance (and its ws: socket) through the CSP. Only localhost is accepted; release builds never set it.
const localInstance = process.env.NAISHO_LOCAL_INSTANCE;
if (localInstance && !/^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(localInstance)) throw new Error('NAISHO_LOCAL_INSTANCE must be http://localhost:<port>');
// …and never in a build that could become an app: not for Capacitor, not for a release.
const releaseEnv = ['CAPACITOR_SYNC', 'NAISHO_RELEASE', 'CAPACITOR_PLATFORM_NAME'].filter((k) => process.env[k]);
if (localInstance && releaseEnv.length) throw new Error(`NAISHO_LOCAL_INSTANCE must not be set together with ${releaseEnv.join(', ')}`);
const cspLocalInstance: Plugin = {
  name: 'naisho-csp-local-instance',
  apply: 'build',
  transformIndexHtml: (html) =>
    localInstance ? html.replace("connect-src 'self' blob: https: wss:", `connect-src 'self' blob: https: wss: ${localInstance} ${localInstance.replace(/^http/, 'ws')}`) : html,
};

// A worker has no `document`: in the worker bundle, packages that offer a DOM-based browser build get their plain
// JavaScript build instead (micromark's entity decoder).
const workerWithoutDom: Plugin = {
  name: 'naisho-worker-without-dom',
  enforce: 'pre',
  async resolveId(source, importer, options) {
    if (source !== 'decode-named-character-reference') return null;
    const resolved = await this.resolve(source, importer, { ...options, skipSelf: true });
    return resolved ? { ...resolved, id: resolved.id.replace(/index\.dom\.js$/, 'index.js') } : null;
  },
};

export default defineConfig(({ mode }) => ({
  // `vite build --mode pwa` (pnpm build:pwa): the PWA, served from its own static origin under NAISHO_PWA_BASE.
  ...(mode === 'pwa' ? { base: pwaBase(process.env.NAISHO_PWA_BASE) } : {}),
  define: {
    'import.meta.env.VITE_NAISHO_PWA': JSON.stringify(mode === 'pwa' ? '1' : ''),
    'import.meta.env.VITE_NAISHO_VERSION': JSON.stringify(appVersion),
  },
  plugins: [react(), tailwindcss(), devWithoutCsp, cspLocalInstance, ...(mode === 'pwa' ? [pwa(appVersion)] : [])],
  resolve: {
    alias: [
      { find: /^@naisho\/crypto\/facade$/, replacement: here('../packages/crypto/src/facade.ts') },
      { find: /^@naisho\/crypto$/, replacement: crypto },
    ],
  },
  build: {
    outDir: mode === 'pwa' ? 'dist-pwa' : 'dist',
    target: 'es2022',
    sourcemap: false,
    // Fonts must be files: the CSP's default-src 'self' does not allow data: fonts.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 2000,
  },
  // The Markdown worker (src/markdown/worker.ts) is a module worker, served from 'self' like every other script.
  worker: { format: 'es', plugins: () => [workerWithoutDom] },
  server: { port: 5173, strictPort: true },
  preview: { port: 4173, strictPort: true },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    env: { VITE_NAISHO_MOCK: '1' },
  },
}));
