// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 0.2.0 messenger basics against the mock client: replies, reactions, edits, deletes, mentions, privacy settings
// and group details.

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from '../App';
import { AppProvider } from '../core/app';
import { createMockNaisho } from '../core/mock';
import type { Naisho } from '@naisho/crypto/facade';
import { memoryStore, type PlatformSecureStore } from '../platform/secureStore';

const INSTANCE = 'https://naisho.example.org';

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


const actionsOf = (text: string) => {
  const bubble = screen.getByText(text).closest('li')!;
  return within(bubble).getByRole('button', { name: 'Message actions' });
};

describe('messages', () => {
  it('replies with a quote of the message', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('Did you get the notes from Thursday?');
    fireEvent.click(actionsOf('Did you get the notes from Thursday?'));
    fireEvent.click(await screen.findByRole('button', { name: 'Reply' }));
    expect(screen.getByText('Replying to Ines')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Message'), { target: { value: 'Got them.' } });
    await act(async () => click('Send'));
    const reply = (await screen.findByText('Got them.')).closest('li')!;
    expect(within(reply).getByRole('button', { name: 'Reply to Ines' })).toHaveTextContent('Did you get the notes from Thursday?');
    expect(screen.queryByText('Replying to Ines')).not.toBeInTheDocument();
  });

  it('reacts, changes and removes a reaction', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('Did you get the notes from Thursday?');
    fireEvent.click(actionsOf('Did you get the notes from Thursday?'));
    await act(async () => fireEvent.click(await screen.findByRole('button', { name: 'React with ❤️' })));
    const chip = await screen.findByRole('button', { name: /❤️ from You/ });
    expect(chip).toHaveAttribute('aria-pressed', 'true');
    await act(async () => fireEvent.click(chip));
    await waitFor(() => expect(screen.queryByRole('button', { name: /❤️ from You/ })).not.toBeInTheDocument());
  });

  it('edits and deletes your own message, never someone else’s', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    fireEvent.click(actionsOf('Did you get the notes from Thursday?'));
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete for everyone' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));

    fireEvent.click(actionsOf('See you at the usual place.'));
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    expect(screen.getByText('Editing your message')).toBeInTheDocument();
    expect(screen.getByLabelText('Message')).toHaveValue('See you at the usual place.');
    fireEvent.change(screen.getByLabelText('Message'), { target: { value: 'See you at the old mill.' } });
    await act(async () => click('Save'));
    const edited = (await screen.findByText('See you at the old mill.')).closest('li')!;
    expect(within(edited).getByText('edited')).toBeInTheDocument();

    fireEvent.click(actionsOf('See you at the old mill.'));
    fireEvent.click(await screen.findByRole('button', { name: 'Delete for everyone' }));
    await act(async () => click('Delete'));
    expect(await screen.findByText('Deleted message')).toBeInTheDocument();
    expect(screen.queryByText('See you at the old mill.')).not.toBeInTheDocument();
  });

  it('deletes someone else’s message on this device only', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('Did you get the notes from Thursday?');
    fireEvent.click(actionsOf('Did you get the notes from Thursday?'));
    fireEvent.click(await screen.findByRole('button', { name: 'Delete on this device' }));
    expect(screen.getByText('Only this device forgets it. Everyone else keeps their copy.')).toBeInTheDocument();
    await act(async () => click('Delete'));
    await waitFor(() => expect(screen.queryByText('Did you get the notes from Thursday?')).not.toBeInTheDocument());
  });

  it('offers group members to mention after @', async () => {
    await readyAs('mara', '/chat/chat-reading');
    await screen.findByText('Fine by me. Chapter 1–3 by Sunday?');
    const box = screen.getByLabelText('Message') as HTMLTextAreaElement;
    fireEvent.change(box, { target: { value: 'Ask @ru', selectionStart: 7 } });
    fireEvent.click(await screen.findByRole('button', { name: '@Ruth' }));
    expect(box.value).toBe('Ask @Ruth ');
  });

  it('shows the quote and reactions of received messages', async () => {
    await readyAs('mara', '/chat/chat-reading');
    const msg = (await screen.findByText('Fine by me. Chapter 1–3 by Sunday?')).closest('li')!;
    expect(within(msg).getByRole('button', { name: 'Reply to Ruth' })).toBeInTheDocument();
    expect(within(msg).getByRole('button', { name: /👍 from Ruth, You/ })).toBeInTheDocument();
  });
});

describe('privacy', () => {
  it('has read receipts and typing off by default and switches them', async () => {
    await readyAs('mara', '/settings');
    const receipts = await screen.findByRole('switch', { name: /Read receipts/ });
    const typing = screen.getByRole('switch', { name: /Typing indicator/ });
    await waitFor(() => expect(receipts).not.toBeDisabled());
    expect(receipts).not.toBeChecked();
    expect(typing).not.toBeChecked();
    await act(async () => fireEvent.click(receipts));
    expect(receipts).toBeChecked();
  });
});

describe('groups', () => {
  it('lets an admin rename the group and shows the system line', async () => {
    await readyAs('mara', '/chat/chat-reading');
    fireEvent.click(await screen.findByRole('button', { name: 'Group details: Reading circle' }));
    expect(screen.getAllByText('admin')).toHaveLength(2);
    fireEvent.change(screen.getByLabelText('Group name'), { target: { value: 'Book club' } });
    await act(async () => click('Rename'));
    expect(await screen.findByText('You renamed the group to “Book club”.')).toBeInTheDocument();
  });

  it('shows a member only what admins can do', async () => {
    await readyAs('mara', '/chat/chat-allotment');
    fireEvent.click(await screen.findByRole('button', { name: 'Group details: Allotment' }));
    expect(screen.getByText('Only admins can rename the group, change its picture or remove people.')).toBeInTheDocument();
    expect(screen.queryByLabelText('Group name')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument();
  });
});
