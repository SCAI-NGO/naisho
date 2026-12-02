// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Invite and trust in one (additions spec B): the admin's option, the inviter scanning the answer, and the invitee's
// "Show this to finish" screen.

import { fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { trustBody } from '../core/mock';
import { click, INVITE, readyAs, renderApp, type } from '../test/app';

describe('invite and trust in one', () => {
  it('offers the trust option, on by default, and puts the trust code into the invite', async () => {
    await readyAs('mara', '/admin');
    const option = await screen.findByRole('checkbox', { name: /Also trust this person \(they are with me\)/ });
    expect(option).toBeChecked();
    click('Create invite');
    await screen.findByRole('img', { name: 'QR code' });
    expect(screen.getByTestId('share-code').textContent).toMatch(/^naisho-invite:https:\/\/naisho\.example\.org#[A-Za-z0-9_-]{43}![0-9A-Z]+$/);
    expect(screen.getAllByRole('link', { name: 'Scan their answer' }).length).toBeGreaterThan(0);
  });

  it('makes a plain invite with the option off', async () => {
    await readyAs('mara', '/admin');
    fireEvent.click(await screen.findByRole('checkbox', { name: /Also trust this person/ }));
    click('Create invite');
    await screen.findByRole('img', { name: 'QR code' });
    expect(screen.getByTestId('share-code').textContent).not.toContain('!');
    expect(screen.queryByRole('link', { name: 'Scan their answer' })).toBeNull();
  });

  it('lets the inviter scan the answer, compare, and opens the chat', async () => {
    await readyAs('mara', '/admin');
    fireEvent.click(await screen.findByRole('button', { name: 'Create invite' }));
    fireEvent.click((await screen.findAllByRole('link', { name: 'Scan their answer' }))[0]!);
    expect(await screen.findByRole('heading', { name: 'Finish the invitation' })).toBeInTheDocument();
    await screen.findByLabelText('Code'); // the field comes once the pending exchange is resumed
    type('Code', 'naisho-trust:WRONG-CODE1');
    click('Use their code');
    expect(await screen.findByText(/This is not the answer to your invitation/)).toBeInTheDocument();
    type('Code', 'naisho-trust:ABCDE-FGHJK');
    click('Use their code');
    const code = await screen.findByTestId('safety-code');
    expect(within(code).getAllByText(/^\d{5}$/)).toHaveLength(6);
    click('They match — trust');
    expect(await screen.findByRole('heading', { name: 'Bea' })).toBeInTheDocument(); // the 1:1 chat
  });

  it('shows the invitee their code and the safety code right after joining, then opens the chat', async () => {
    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: 'Join with an invite code' }));
    type('Code', `${INVITE}!${trustBody()}`);
    click('Continue');
    await screen.findByLabelText('Login name');
    type('Login name', 'quiet-otter');
    type('Password', 'a long enough password');
    type('Repeat password', 'a long enough password');
    type('Display name', 'Bea');
    click('Create account');

    expect(await screen.findByRole('heading', { name: 'Show this to finish' })).toBeInTheDocument();
    expect(screen.getByText(/Show this to the person who invited you/)).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'QR code' })).toBeInTheDocument();
    expect(screen.getByTestId('share-code').textContent).toMatch(/^naisho-trust:/);
    expect(screen.getByRole('button', { name: 'Copy code' })).toBeInTheDocument();
    expect(within(screen.getByTestId('safety-code')).getAllByText(/^\d{5}$/)).toHaveLength(6);
    click('They match — trust');
    expect(await screen.findByRole('heading', { name: 'Ada' })).toBeInTheDocument(); // the 1:1 chat
  });

  it('refuses an invite whose trust part is damaged', async () => {
    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: 'Join with an invite code' }));
    type('Code', `${INVITE}!${trustBody().slice(0, -3)}`);
    click('Continue');
    expect(await screen.findByText('This invite code is not valid.')).toBeInTheDocument();
  });
});
