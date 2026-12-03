// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { connectionsLocked, connectPolicy, lockConnectionsTo } from '../csp';

describe('content security policy', () => {
  it('narrows connections to the instance once a session is open', () => {
    expect(connectPolicy('https://naisho.example.org/')).toBe("connect-src 'self' blob: https://naisho.example.org wss://naisho.example.org");
    expect(connectPolicy('http://localhost:8080')).toBe("connect-src 'self' blob: http://localhost:8080 ws://localhost:8080");
    expect(connectionsLocked()).toBe(false);
    lockConnectionsTo('https://naisho.example.org');
    lockConnectionsTo('https://other.example'); // the first instance wins; policies can only be added
    const metas = document.head.querySelectorAll('meta[http-equiv="Content-Security-Policy"]');
    expect(metas.length).toBe(1);
    expect(metas[0]!.getAttribute('content')).toContain('wss://naisho.example.org');
    expect(connectionsLocked()).toBe(true);
  });

  it('allows no data: images in the base policy', () => {
    const html = readFileSync(resolve(__dirname, '../../../index.html'), 'utf8');
    const csp = /content="([^"]*default-src[^"]*)"/.exec(html)![1]!;
    expect(csp).toContain("img-src 'self' blob:;");
    expect(csp).toContain("media-src 'self' blob:;"); // voice messages play from decrypted object URLs
    expect(csp).not.toContain('data:');
  });
});
