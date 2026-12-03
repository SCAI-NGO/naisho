// SPDX-License-Identifier: AGPL-3.0-or-later
import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    setupFiles: ['./test/setup.ts'],
    // The integration tests need the real server and MongoDB: `pnpm test:integration`.
    exclude: [...configDefaults.exclude, 'test/integration/**'],
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
