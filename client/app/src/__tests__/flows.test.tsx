// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Key flows against the mock client: first run, every login outcome, trust exchange, Jericho setup, admin gating,
// group adds and chat states.

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { AppProvider } from '../core/app';
import { createMockNaisho } from '../core/mock';
import type { Naisho } from '@naisho/crypto/facade';
import { memoryStore, withReliableClear, type PlatformSecureStore } from '../platform/secureStore';

const INSTANCE = 'https://naisho.example.org';
const INVITE = `naisho-invite:${INSTANCE}#kFAgGBpHhirHMm2BuT7tDVtAVPxR847f9wLSu3YSHyE`;

function renderApp({
  path = '/',
  instance = false,
  delayMs = 0,
  patch,
}: { path?: string; instance?: boolean; delayMs?: number; patch?: (n: Naisho, store: PlatformSecureStore) => void } = {}) {
  // Like the core, the mock remembers the instance and login name only in the secure store.
  const store = memoryStore();
  if (instance) void store.set('login', new TextEncoder().encode(JSON.stringify({ instanceUrl: INSTANCE, loginName: '' })));
  const utils = render(
    <AppProvider
      connect={async (o) => {
        const n = createMockNaisho(o, { delayMs });
        patch?.(n, store);
        return n;
      }}
      secureStore={async () => store}
    >
      <App initialPath={path} />
    </AppProvider>,
  );
  const remembered = async () => {
    const v = await store.get('login');
    return v ? (JSON.parse(new TextDecoder().decode(v)) as { instanceUrl: string }).instanceUrl : null;
  };
  return { ...utils, store, remembered };
}

const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));

async function loginAs(loginName: string, password = 'correct horse battery') {
  await screen.findByLabelText('Password');
  type('Login name', loginName);
  type('Password', password);
  click('Log in');
}

async function readyAs(loginName = 'mara', path = '/', patch?: (n: Naisho, store: PlatformSecureStore) => void) {
  const utils = renderApp({ instance: true, path, patch });
  await loginAs(loginName);
  return utils;
}

describe('first run', () => {
  it('joins with a pasted invite code and creates the account', async () => {
    const { remembered } = renderApp();
    fireEvent.click(await screen.findByRole('button', { name: 'Join with an invite code' }));
    expect(screen.getByText(/Use the setup code from the server log/)).toBeInTheDocument();
    type('Code', INVITE);
    click('Continue');

    expect(await screen.findByText('naisho.example.org')).toBeInTheDocument();
    expect(screen.getByText(/never shown to anyone/)).toBeInTheDocument();
    type('Login name', 'quiet-otter');
    type('Password', 'a long enough password');
    type('Repeat password', 'a long enough password');
    type('Display name', 'Mara');
    click('Create account');

    expect(await screen.findByRole('heading', { name: 'Chats' })).toBeInTheDocument();
    expect(await remembered()).toBe(INSTANCE);
    expect(localStorage.length).toBe(0); // nothing in plain web storage
  });

  it('refuses codes of the wrong kind and short passwords', async () => {
    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: 'Join with an invite code' }));
    type('Code', 'naisho-trust:ABCDE');
    expect(screen.getByRole('button', { name: 'Continue' })).toBeDisabled();
    expect(screen.getByRole('alert')).toHaveTextContent('naisho-invite:');

    type('Code', INVITE);
    click('Continue');
    await screen.findByLabelText('Login name');
    type('Login name', 'x');
    type('Display name', 'X');
    type('Password', 'short');
    type('Repeat password', 'short');
    expect(screen.getByRole('button', { name: 'Create account' })).toBeDisabled();
  });
});

describe('login outcomes', () => {
  it('opens the chats after a normal login', async () => {
    await readyAs('mara');
    expect(await screen.findByRole('heading', { name: 'Chats' })).toBeInTheDocument();
    expect(await screen.findByText('Ines')).toBeInTheDocument();
  });

  it('shows a generic error for a failed login', async () => {
    renderApp({ instance: true });
    await loginAs('mara', 'wrong');
    expect(await screen.findByRole('alert')).toHaveTextContent('That did not work. Check the login name and password.');
  });

  it('after a duress login, looks exactly like a fresh install', async () => {
    const fresh = renderApp();
    await screen.findByRole('button', { name: 'Join with an invite code' });
    const freshHtml = fresh.container.innerHTML;
    fresh.unmount();

    const { container, remembered } = renderApp({ instance: true });
    await loginAs('mara', 'jericho');
    await screen.findByRole('button', { name: 'Join with an invite code' });
    expect(container.innerHTML).toBe(freshHtml);
    expect(await remembered()).toBeNull();
  });

  it('shows the same neutral spinner for every outcome', async () => {
    const seen: string[] = [];
    for (const password of ['correct horse battery', 'jericho', 'wrong']) {
      const r = renderApp({ instance: true, delayMs: 30 });
      await loginAs('mara', password);
      seen.push((await screen.findByRole('status')).textContent!);
      await waitFor(() => expect(screen.queryByText('Opening')).toBeNull());
      r.unmount();
    }
    expect(new Set(seen).size).toBe(1);
  });

  it('asks a new device to be linked with a scanned or pasted code', async () => {
    renderApp({ instance: true });
    await loginAs('newdevice');
    expect(await screen.findByRole('heading', { name: 'Link this device' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Scan QR code/ })).toBeInTheDocument();
    type('Code', 'naisho-link:ABCDE-FGHJK-MNPQR');
    click('Continue');
    expect(await screen.findByRole('heading', { name: 'Chats' })).toBeInTheDocument();
  });
});

describe('trust exchange', () => {
  it('shows my code as QR and text, takes theirs, and compares the safety code', async () => {
    await readyAs('mara', '/trust');
    expect(await screen.findByRole('img', { name: 'QR code' })).toBeInTheDocument();
    expect(screen.getByTestId('share-code').textContent).toMatch(/^naisho-trust:/);
    expect(screen.getByRole('button', { name: 'Copy code' })).toBeInTheDocument();

    type('Code', 'naisho-trust:QWERT-YUIOP');
    click('Use their code');
    const code = await screen.findByTestId('safety-code');
    expect(code.textContent!.replace(/\s/g, '')).toMatch(/^\d{30}$/);
    expect(within(code).getAllByText(/^\d{5}$/)).toHaveLength(6);

    type('Name for them (optional)', 'Mira');
    click('They match — trust');
    expect(await screen.findByText(/now trust each other/)).toHaveTextContent('Mira');
  });
});

describe('Jericho setup', () => {
  it('requires the confirmation phrase before the duress password can be set', async () => {
    await readyAs('mara', '/settings/jericho');
    await screen.findByText(/no decoy account and no way back/i);
    await screen.findByLabelText('Your current password');
    type('Your current password', 'correct horse battery');
    type('Jericho password', 'fall of the walls');
    type('Repeat Jericho password', 'fall of the walls');
    const set = screen.getByRole('button', { name: 'Set Jericho password' });
    expect(set).toBeDisabled();
    type(/To confirm, type “destroy everything”/, 'destroy');
    expect(set).toBeDisabled();
    type(/To confirm, type “destroy everything”/, 'destroy everything');
    expect(set).toBeEnabled();
    fireEvent.click(set);
    expect(await screen.findByText('A Jericho password is set.')).toBeInTheDocument();
  });

  it('refuses a Jericho password equal to the real one', async () => {
    await readyAs('mara', '/settings/jericho');
    await screen.findByLabelText('Jericho password');
    type('Your current password', 'same password here');
    type('Jericho password', 'same password here');
    type('Repeat Jericho password', 'same password here');
    type(/To confirm, type “destroy everything”/, 'destroy everything');
    expect(screen.getByRole('button', { name: 'Set Jericho password' })).toBeDisabled();
    expect(screen.getByText('It must differ from your real password.')).toBeInTheDocument();
  });

  it('destroys the account only after the phrase and a last confirmation, then shows the first run', async () => {
    const { remembered } = await readyAs('mara', '/settings/jericho');
    localStorage.setItem('left-over', 'x');
    const destroy = await screen.findByRole('button', { name: 'Destroy my account' });
    expect(destroy).toBeDisabled();
    type(/To confirm, type “destroy my account now”/, 'destroy my account now');
    fireEvent.click(destroy);
    type('Your password', 'correct horse battery');
    click('Destroy it');
    expect(await screen.findByRole('button', { name: 'Join with an invite code' })).toBeInTheDocument();
    expect(await remembered()).toBeNull();
    expect(localStorage.length).toBe(0); // web storage wiped too
  });
});

describe('Jericho failure paths', () => {
  it('shows the first run only after the wipe succeeded, retrying a failed one', async () => {
    let calls = 0;
    await readyAs('mara', '/settings/jericho', (n) => {
      const real = n.destroyAccount.bind(n);
      n.destroyAccount = async (password) => {
        if (++calls < 3) throw new Error('wipe failed');
        return real(password);
      };
    });
    const destroy = await screen.findByRole('button', { name: 'Destroy my account' });
    type(/To confirm, type “destroy my account now”/, 'destroy my account now');
    fireEvent.click(destroy);
    type('Your password', 'correct horse battery');
    click('Destroy it');
    expect(await screen.findByRole('button', { name: 'Join with an invite code' }, { timeout: 4000 })).toBeInTheDocument();
    expect(calls).toBe(3);
  });

  it('says plainly when the account could not be destroyed, and does not pretend it was', async () => {
    let calls = 0;
    await readyAs('mara', '/settings/jericho', (n) => {
      n.destroyAccount = async () => {
        calls++;
        throw new Error('wipe failed');
      };
    });
    const destroy = await screen.findByRole('button', { name: 'Destroy my account' });
    type(/To confirm, type “destroy my account now”/, 'destroy my account now');
    fireEvent.click(destroy);
    type('Your password', 'correct horse battery');
    click('Destroy it');
    expect(await screen.findByText(/could not be destroyed completely/, undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Join with an invite code' })).toBeNull();
    expect(calls).toBe(3);
  });

  it('finishes a duress login whose local wipe failed part-way, without a distinguishable error', async () => {
    const { remembered } = renderApp({
      instance: true,
      patch: (n, store) => {
        n.login = async () => {
          await store.remove('login'); // the wipe had started …
          throw new Error('secure store failed'); // … and then failed
        };
      },
    });
    await loginAs('mara', 'jericho');
    expect(await screen.findByRole('button', { name: 'Join with an invite code' })).toBeInTheDocument();
    expect(await remembered()).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('retries clearing the secure store and falls back to removing every key', async () => {
    const inner = memoryStore();
    await inner.set('login', new Uint8Array([1]));
    await inner.set('device-secret', new Uint8Array([2]));
    let clears = 0;
    const store = withReliableClear({ ...inner, clear: async () => void (clears++, await Promise.reject(new Error('keystore busy'))) }, undefined, 0);
    await store.clear();
    expect(clears).toBe(3);
    expect(await inner.get('login')).toBeNull();
    expect(await inner.get('device-secret')).toBeNull();
  });
});

describe('admin section', () => {
  it('is hidden from non-admins, also by direct navigation', async () => {
    await readyAs('member', '/settings');
    await screen.findByRole('heading', { name: 'Settings' });
    expect(screen.queryByText('Administration')).toBeNull();
    expect(screen.queryByText(/Invites, accounts/)).toBeNull();
  });

  it('redirects a non-admin away from /admin', async () => {
    await readyAs('member', '/admin');
    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Administration' })).toBeNull();
  });

  it('shows admins invites with QR and copyable code', async () => {
    await readyAs('mara', '/admin');
    expect(await screen.findByRole('heading', { name: 'Administration' })).toBeInTheDocument();
    click('Create invite');
    expect(await screen.findByRole('img', { name: 'QR code' })).toBeInTheDocument();
    expect(screen.getByTestId('share-code').textContent).toMatch(/^naisho-invite:https:\/\/naisho\.example\.org#/);
  });
});

describe('groups and chats', () => {
  it('reports a failed add neutrally, without naming anyone', async () => {
    await readyAs('mara', '/groups/new');
    await screen.findByLabelText('Group name');
    type('Group name', 'Night shift');
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Tomasz' }));
    click('Create group');
    const notice = await screen.findByText('Not everyone in this group trusts this person.');
    for (const name of ['Ines', 'Ruth', 'Tomasz', 'Mara']) expect(notice.textContent).not.toContain(name);
  });

  it('shows unreadable messages, expired attachments and delivery state', async () => {
    await readyAs('mara', '/chat/chat-ines');
    expect(await screen.findByText('This message is no longer readable.')).toBeInTheDocument();
    expect(screen.getByText(/Attachment expired/)).toBeInTheDocument();
    expect(screen.getAllByTitle('Delivered').length).toBeGreaterThan(0);
    expect(screen.getByTitle('Sent')).toBeInTheDocument();
    expect(document.querySelector('.katex')).not.toBeNull();
  });

  it('survives browsers whose scrollIntoView returns a promise (Chromium)', async () => {
    const original = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = () => Promise.resolve() as unknown as void;
    try {
      const { unmount } = await readyAs('mara', '/chat/chat-ines');
      await screen.findByText('See you at the usual place.');
      expect(() => unmount()).not.toThrow();
    } finally {
      Element.prototype.scrollIntoView = original;
    }
  });

  it('sends a message and shows its delivery state', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    expect(screen.getByLabelText('Message')).toHaveAttribute('autocomplete', 'off');
    expect(screen.getByLabelText('Message')).toHaveAttribute('spellcheck', 'false');
    fireEvent.change(screen.getByLabelText('Message'), { target: { value: 'On my way, **now**.' } });
    await act(async () => click('Send'));
    expect(await screen.findByText('now')).toBeInTheDocument();
  });

  describe('the Enter key', () => {
    // jsdom has no matchMedia; each test says whether the device has a fine pointer (mouse or trackpad).
    const pointer = (fine: boolean) =>
      vi.stubGlobal('matchMedia', (query: string) => ({ matches: fine && query === '(pointer: fine)', media: query, addEventListener() {}, removeEventListener() {} }));
    afterEach(() => vi.unstubAllGlobals());

    const draft = async (text: string) => {
      await readyAs('mara', '/chat/chat-ines');
      await screen.findByText('See you at the usual place.');
      fireEvent.change(screen.getByLabelText('Message'), { target: { value: text } });
      return screen.getByLabelText('Message');
    };

    it('sends on a desktop; Shift+Enter and an IME composition do not', async () => {
      pointer(true);
      const box = await draft('Typed at the desk');
      fireEvent.keyDown(box, { key: 'Enter', shiftKey: true });
      fireEvent.keyDown(box, { key: 'Enter', isComposing: true });
      expect(box).toHaveValue('Typed at the desk');
      await act(async () => void fireEvent.keyDown(box, { key: 'Enter' }));
      expect(await screen.findByText('Typed at the desk')).toBeInTheDocument();
      expect(box).toHaveValue('');
    });

    it('starts a new line on a touch screen', async () => {
      pointer(false);
      const box = await draft('Typed on the phone');
      expect(fireEvent.keyDown(box, { key: 'Enter' })).toBe(true); // not prevented: the textarea adds the line break
      expect(box).toHaveValue('Typed on the phone');
      expect(screen.queryByText('Typed on the phone', { ignore: 'textarea' })).toBeNull(); // not sent
    });
  });

  it('never sends an unlabelled image as a document, with its metadata', async () => {
    const { container } = await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    const jpeg = new File([new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0, 16, ...Array(40).fill(0)])], 'upload', { type: 'application/octet-stream' });
    const input = container.ownerDocument.querySelector('input[type=file]:not([accept])') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [jpeg] } });
    // jsdom cannot decode images, so the re-encode fails and the original must not go out either.
    expect(await screen.findByText(/This image could not be prepared, so it was not sent/)).toBeInTheDocument();
    expect(screen.queryByText('Send this file?')).toBeNull();
  });

  it('takes photos inside the app, never through the system camera or a file', async () => {
    const { container } = await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    expect(container.ownerDocument.querySelector('input[capture]')).toBeNull();
    click('Take photo');
    expect(await screen.findByLabelText('Camera')).toBeInstanceOf(HTMLVideoElement);
    expect(await screen.findByText('The camera is not available.')).toBeInTheDocument(); // jsdom has no camera
    expect(within(screen.getByRole('dialog', { name: 'Take a photo' })).getByRole('button', { name: 'Capture' })).toBeDisabled();
    click('Cancel');
    expect(screen.queryByLabelText('Camera')).toBeNull();
  });

  it('warns that documents are sent with their metadata, location data included', async () => {
    const { container } = await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    const input = container.ownerDocument.querySelector('input[type=file]:not([accept])') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(['%PDF-1.7 hello'], 'minutes.pdf', { type: 'application/pdf' })] } });
    expect(await screen.findByText('Send this file?')).toBeInTheDocument();
    expect(screen.getByText(/location data/)).toBeInTheDocument();
  });

  it('disables sending in a group where someone untrusted was added', async () => {
    await readyAs('mara', '/chat/chat-allotment');
    expect(await screen.findByRole('alert')).toHaveTextContent('This conversation broke its rules.');
    expect(screen.getByLabelText('Message')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Record voice message' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Attach file' })).toBeDisabled();
  });
});
