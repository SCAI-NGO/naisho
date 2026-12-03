// SPDX-License-Identifier: AGPL-3.0-or-later
// The integration tests start the real server (test/integration/naisho-server.mjs) and need MongoDB.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/integration/**/*.test.ts'],
    setupFiles: ['./test/setup.ts'],
    fileParallelism: false,
    testTimeout: 120_000,
    hookTimeout: 300_000,
  },
});
