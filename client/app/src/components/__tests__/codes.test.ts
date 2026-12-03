// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { checkScanned } from '../Codes';

describe('scanned QR codes', () => {
  it('are accepted only with the expected prefix, like pasted ones', () => {
    expect(checkScanned('  naisho-link:abc \n', 'naisho-link:')).toEqual({ ok: true, code: 'naisho-link:abc' });
    expect(checkScanned('NAISHO-LINK:abc', 'naisho-link:')).toEqual({ ok: true, code: 'NAISHO-LINK:abc' });
    expect(checkScanned('naisho-invite:https://evil.example#x', 'naisho-link:')).toEqual({ ok: false, text: 'naisho-invite:https://evil.example#x' });
    expect(checkScanned('https://evil.example/', 'naisho-trust:').ok).toBe(false);
  });
});
