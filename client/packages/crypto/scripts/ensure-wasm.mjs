// SPDX-License-Identifier: AGPL-3.0-or-later
// Builds the OpenMLS WASM module before the tests if it is missing (CI builds it in a separate step).
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';

if (!existsSync(new URL('../wasm/naisho_mls_bg.wasm', import.meta.url))) {
  execFileSync('pnpm', ['-C', new URL('../../../../crypto/naisho-mls', import.meta.url).pathname, 'build'], { stdio: 'inherit' });
}
