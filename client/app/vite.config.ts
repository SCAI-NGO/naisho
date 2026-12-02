// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="vitest/config" />
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, type Plugin } from 'vite';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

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

export default defineConfig({
  plugins: [react(), tailwindcss(), devWithoutCsp],
  resolve: {
    alias: [
      { find: /^@naisho\/crypto\/facade$/, replacement: here('../packages/crypto/src/facade.ts') },
      { find: /^@naisho\/crypto$/, replacement: crypto },
    ],
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    // Fonts must be files: the CSP's default-src 'self' does not allow data: fonts.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 2000,
  },
  server: { port: 5173, strictPort: true },
  preview: { port: 4173, strictPort: true },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    env: { VITE_NAISHO_MOCK: '1' },
  },
});
