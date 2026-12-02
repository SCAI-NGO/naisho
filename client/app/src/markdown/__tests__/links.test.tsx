// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The link dialog (audit finding 10): what the user confirms is what opens.

import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { stripInvisible } from '../../core/text';
import { checkLink } from '../links';
import { Markdown } from '../Markdown';

describe('checkLink', () => {
  it('shows the host in its punycode form and flags international addresses', () => {
    const r = checkLink('https://раураl.com/login');
    expect(r.ok && r.host).toBe('xn--l-7sba6dbr.com');
    expect(r.ok && r.idn).toBe(true);
    const plain = checkLink('https://example.org/x');
    expect(plain.ok && plain.idn).toBe(false);
  });

  it('refuses user:password@ prefixes that hide the real host', () => {
    expect(checkLink('https://bank.example.com@evil.example/').ok).toBe(false);
    expect(checkLink('https://user:pw@evil.example/').ok).toBe(false);
  });

  it('refuses links to this device and to the app origin', () => {
    for (const u of ['http://localhost:8080/', 'https://127.0.0.1/', 'http://[::1]/', 'https://a.localhost/', 'http://0.0.0.0/', 'http://[::ffff:127.0.0.1]/'])
      expect(checkLink(u, 'naisho.app').ok, u).toBe(false);
    expect(checkLink('https://naisho.app/x', 'naisho.app').ok).toBe(false);
  });

  it('marks plain http and allows mailto', () => {
    const r = checkLink('http://example.org/');
    expect(r.ok && r.scheme).toBe('http');
    const m = checkLink('mailto:someone@example.org');
    expect(m.ok && m.scheme).toBe('mailto');
    expect(m.ok && m.host).toBe('example.org');
    expect(checkLink('javascript:alert(1)').ok).toBe(false);
  });

  it('strips bidi and zero-width characters from what is shown', () => {
    expect(stripInvisible('exe.‮gpj​')).toBe('exe.gpj');
    const r = checkLink('https://example.org/#‮txt.exe');
    expect(r.ok && r.shown).not.toMatch(/[‪-‮​]/);
  });
});

describe('the link dialog', () => {
  it('shows the host prominently and warns about http', () => {
    render(<Markdown text="[my bank](http://xn--bnk-sna.example/login)" />);
    fireEvent.click(screen.getByRole('button', { name: 'my bank' }));
    expect(screen.getByTestId('link-host')).toHaveTextContent('xn--bnk-sna.example');
    expect(screen.getByText(/Not encrypted/)).toBeInTheDocument();
    expect(screen.getByText(/international address/)).toBeInTheDocument();
  });

  it('refuses a link with a user name instead of offering to open it', () => {
    render(<Markdown text="[my bank](https://mybank.example@evil.example/)" />);
    fireEvent.click(screen.getByRole('button', { name: 'my bank' }));
    expect(screen.getByTestId('link-refused')).toHaveTextContent(/user name/);
    expect(screen.queryByRole('button', { name: 'Open in browser' })).toBeNull();
  });
});
