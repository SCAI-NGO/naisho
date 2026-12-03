// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_NAISHO_MOCK?: string;
  /** '1' in the PWA build (`pnpm build:pwa`): web manifest, service worker, browser secure store, Web Push. */
  readonly VITE_NAISHO_PWA?: string;
  /** The app version (package.json), shown in the update banner. */
  readonly VITE_NAISHO_VERSION?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
