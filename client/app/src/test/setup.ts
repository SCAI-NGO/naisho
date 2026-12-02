// SPDX-License-Identifier: AGPL-3.0-or-later
// The matchers are added to this package's own `expect`: `@testing-library/jest-dom/vitest` would extend whichever
// vitest pnpm happened to hoist, and the workspace has two.
import * as matchers from '@testing-library/jest-dom/matchers';
import { cleanup } from '@testing-library/react';
import { afterEach, expect } from 'vitest';

expect.extend(matchers);

afterEach(() => {
  cleanup();
  globalThis.localStorage?.clear(); // absent in the node environment
});
