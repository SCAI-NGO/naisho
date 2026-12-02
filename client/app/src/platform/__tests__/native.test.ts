// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { CLIPBOARD_TTL_MS, copyText } from '../native';

function fakeClipboard(initial = '') {
  let value = initial;
  const clipboard = {
    writeText: vi.fn(async (t: string) => void (value = t)),
    readText: vi.fn(async () => value),
    get value() {
      return value;
    },
    set value(v: string) {
      value = v;
    },
  };
  Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
  return clipboard;
}

describe('copying codes (browser fallback)', () => {
  afterEach(() => vi.useRealTimers());

  it('empties the clipboard after a minute if it still holds the code', async () => {
    vi.useFakeTimers();
    const cb = fakeClipboard();
    expect(await copyText('naisho-link:secret')).toBe(true);
    expect(cb.value).toBe('naisho-link:secret');
    await vi.advanceTimersByTimeAsync(CLIPBOARD_TTL_MS - 1000);
    expect(cb.value).toBe('naisho-link:secret');
    await vi.advanceTimersByTimeAsync(2000);
    expect(cb.value).toBe('');
  });

  it('leaves something the user copied since alone', async () => {
    vi.useFakeTimers();
    const cb = fakeClipboard();
    await copyText('naisho-link:secret');
    cb.value = 'their own text';
    await vi.advanceTimersByTimeAsync(CLIPBOARD_TTL_MS + 1000);
    expect(cb.value).toBe('their own text');
  });
});
