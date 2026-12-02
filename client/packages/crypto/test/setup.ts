// SPDX-License-Identifier: AGPL-3.0-or-later
import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { initMls } from '../src/mls.js';
import { ready } from '../src/sodium.js';

await ready();
initMls(readFileSync(new URL('../wasm/naisho_mls_bg.wasm', import.meta.url)));
