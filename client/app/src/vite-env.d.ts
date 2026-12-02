// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_NAISHO_MOCK?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
