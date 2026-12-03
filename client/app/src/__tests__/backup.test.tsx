// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Encrypted backup (0.2.0 spec §5) against the mock client: making one in Settings, restoring it on a new phone.

import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { AppProvider } from '../core/app';
import { createMockNaisho } from '../core/mock';
import { memoryStore } from '../platform/secureStore';

const INSTANCE = 'https://naisho.example.org';

function renderApp(instance: boolean, path = '/') {
  const store = memoryStore();
  if (instance) void store.set('login', new TextEncoder().encode(JSON.stringify({ instanceUrl: INSTANCE, loginName: '' })));
  render(
    <AppProvider connect={async (o) => createMockNaisho(o, { delayMs: 0 })} secureStore={async () => store}>
      <App initialPath={path} />
    </AppProvider>,
  );
}

const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const backupFile = () => new File(['NAISHO-BACKUP-1\nmock'], 'naisho-backup.naisho');

describe('backup', () => {
  it('makes a backup, shows the code once and lists the backup device', async () => {
    renderApp(true, '/settings');
    await screen.findByLabelText('Password');
    type('Login name', 'mara');
    type('Password', 'correct horse battery');
    click('Log in');
    await screen.findByText('No backup yet.', { exact: false });
    click('Make a backup');
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Your password'), { target: { value: 'correct horse battery' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Make it' }));
    const code = await screen.findByTestId('recovery-code');
    expect(code.textContent).toMatch(/^naisho-backup:/);
    const done = screen.getByRole('button', { name: 'Done' });
    expect(done).toBeDisabled(); // not before the file is saved and the code written down
    fireEvent.click(screen.getByRole('checkbox'));
    expect(done).toBeDisabled();
    const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    click('Save the file');
    await screen.findByText(/^Saved:/);
    expect(download).toHaveBeenCalledOnce();
    download.mockRestore();
    fireEvent.click(done);
    await screen.findByText('Last backup:', { exact: false });
    expect(await screen.findByText((_, el) => el?.tagName === 'SPAN' && /^Backup · added/.test(el.textContent ?? ''))).toBeTruthy();
  });

  it('restores on a new phone and explains each failure', async () => {
    renderApp(false);
    fireEvent.click(await screen.findByRole('button', { name: 'Restore from a backup' }));
    const input = await screen.findByLabelText('Backup file');
    fireEvent.change(input, { target: { files: [new File(['%PDF'], 'x.pdf')] } });
    type('Recovery code', 'naisho-backup:AAAAA');
    type('Login name', 'mara');
    type('Password', 'correct horse battery');
    click('Restore');
    expect(await screen.findByText('This is not a Naisho backup file.')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Backup file'), { target: { files: [backupFile()] } });
    type('Recovery code', 'naisho-backup:WRONG');
    type('Password', 'correct horse battery');
    click('Restore');
    expect(await screen.findByText(/does not open this file/)).toBeTruthy();
    type('Recovery code', 'naisho-backup:AAAAA');
    type('Password', 'correct horse battery');
    click('Restore');
    expect(await screen.findByRole('navigation', {}, { timeout: 3000 }).catch(() => screen.findByText('Chats'))).toBeTruthy();
  });
});
