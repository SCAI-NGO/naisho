// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { CLIPBOARD_TTL_MS, copyText, openableName, openWithOs } from '../native';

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

describe('opening attachments', () => {
  it('renames types that could run or render active content to .bin', () => {
    for (const n of ['page.html', 'page.HTM', 'x.xhtml', 'logo.svg', 'app.apk', 'a.js', 'tool.jar', 'setup.exe', 'run.bat', 'go.sh', 'x.html.', 'x.html  '])
      expect(openableName(n).renamed, n).toBe(true);
    expect(openableName('page.html').name).toBe('page.html.bin');
    expect(openableName('minutes.pdf')).toEqual({ name: 'minutes.pdf', renamed: false });
    expect(openableName('../../etc/passwd').name).not.toContain('/');
    expect(openableName('.htaccess').name).toBe('htaccess');
  });

  it('downloads active types in the browser only as .bin', async () => {
    const clicked: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked.push(this.download);
    });
    await openWithOs('blob:x', 'invoice.html', 'text/html');
    await openWithOs('blob:y', 'minutes.pdf', 'application/pdf');
    expect(clicked).toEqual(['invoice.html.bin', 'minutes.pdf']);
    click.mockRestore();
  });
});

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
