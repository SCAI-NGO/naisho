// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Sensitive steps ask for the current password again; registration and trust errors are said plainly.

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { codedError } from '../core/errors';
import { click, INVITE, readyAs, renderApp, type } from '../test/app';

describe('asking for the password again', () => {
  it('removes a device only with the right password, and says calmly when it is wrong', async () => {
    await readyAs('mara', '/settings');
    await screen.findByText('d-21be04');
    click('Remove');
    const dialog = await screen.findByRole('dialog', { name: 'Remove this device?' });
    type('Your password', 'wrong');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('That password is not right.');
    type('Your password', 'correct horse battery');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(screen.queryByText('d-21be04')).toBeNull());
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('removes the Jericho password only with the real password', async () => {
    await readyAs('mara', '/settings/jericho', (n) => {
      n.hasDuressPassword = async () => true;
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Remove it' }));
    const dialog = await screen.findByRole('dialog', { name: 'Remove the Jericho password?' });
    type('Your password', 'wrong');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('That password is not right.');
  });

  it('does not retry destroying the account with a wrong password', async () => {
    let calls = 0;
    await readyAs('mara', '/settings/jericho', (n) => {
      const real = n.destroyAccount.bind(n);
      n.destroyAccount = async (password) => {
        calls++;
        return real(password);
      };
    });
    await screen.findByRole('button', { name: 'Destroy my account' });
    type(/To confirm, type “destroy my account now”/, 'destroy my account now');
    click('Destroy my account');
    type('Your password', 'wrong');
    click('Destroy it');
    expect(await screen.findByText('That password is not right.')).toBeInTheDocument();
    expect(calls).toBe(1);
    expect(screen.queryByRole('button', { name: 'Join with an invite code' })).toBeNull();
  });

  it('shows the link code while it waits for the new device', async () => {
    await readyAs('mara', '/settings/link', (n) => {
      const start = n.startDeviceLink.bind(n);
      n.startDeviceLink = () => {
        const o = start();
        o.waitForDevice = () => new Promise(() => {}); // the new device has not answered yet
        return o;
      };
    });
    expect(await screen.findByText('Valid for ten minutes, for one device.')).toBeInTheDocument();
  });

  it('links a device only after the number shown there is typed here, with the password', async () => {
    let shown = '';
    await readyAs('mara', '/settings/link', (n) => {
      const start = n.startDeviceLink.bind(n);
      n.startDeviceLink = () => {
        const o = start();
        const wait = o.waitForDevice.bind(o);
        o.waitForDevice = async () => {
          const r = await wait();
          shown = r.confirmationCode;
          return r;
        };
        return o;
      };
    });
    await screen.findByLabelText('Number on the new device');
    expect(screen.queryByText(shown)).toBeNull(); // typed here, never shown here
    type('Number on the new device', String((Number(shown) + 1) % 1_000_000).padStart(6, '0'));
    type('Your password', 'correct horse battery');
    click('Link it');
    expect(await screen.findByText(/That number is not the one on the new device/)).toBeInTheDocument();
    type('Number on the new device', shown);
    type('Your password', 'wrong');
    click('Link it');
    expect(await screen.findByText('That password is not right.')).toBeInTheDocument();
    type('Your password', 'correct horse battery');
    click('Link it');
    expect(await screen.findByText('The new device is ready.')).toBeInTheDocument();
  });
});

describe('registration and trust errors', () => {
  it('asks for another login name when the chosen one is taken', async () => {
    renderApp();
    fireEvent.click(await screen.findByRole('button', { name: 'Join with an invite code' }));
    type('Code', INVITE);
    click('Continue');
    await screen.findByLabelText('Login name');
    type('Login name', 'taken');
    type('Password', 'a long enough password');
    type('Repeat password', 'a long enough password');
    type('Display name', 'Mara');
    click('Create account');
    expect(await screen.findByText('That login name is taken. Choose another.')).toBeInTheDocument();
    expect(screen.getByLabelText('Login name')).toHaveValue('');
    type('Login name', 'quiet-otter');
    click('Create account');
    expect(await screen.findByRole('heading', { name: 'Chats' })).toBeInTheDocument();
  });

  it('says plainly when the trust codes do not match', async () => {
    await readyAs('mara', '/trust', (n) => {
      const start = n.startTrustExchange.bind(n);
      n.startTrustExchange = async () => {
        const x = await start();
        x.confirm = async () => {
          throw codedError('trust-mismatch');
        };
        return x;
      };
    });
    await screen.findByRole('img', { name: 'QR code' });
    type('Code', 'naisho-trust:QWERT-YUIOP');
    click('Use their code');
    await screen.findByTestId('safety-code');
    click('They match — trust');
    expect(await screen.findByText('The codes don’t match. Start again, in person.')).toBeInTheDocument();
  });
});
