// SPDX-License-Identifier: AGPL-3.0-or-later
// Audit 2: the official origin (GitHub Pages) cannot send `frame-ancestors`, so the app refuses to run in a frame.

import { describe, expect, it } from 'vitest';
import { isFramed } from '../client';

describe('isFramed', () => {
  it('is false for a top-level window and true inside a frame of any origin', () => {
    const top = {} as Window;
    expect(isFramed({ top, self: top } as unknown as Window)).toBe(false);
    expect(isFramed({ top, self: {} } as unknown as Window)).toBe(true);
    expect(isFramed({ top: null, self: {} } as unknown as Window)).toBe(true);
    expect(isFramed(window)).toBe(false);
  });
});
