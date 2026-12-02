// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Disappearing messages (additions spec C): the timer picker, the system line, the header mark and removal.

import { act, fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { formatTimer, shortTimer, timerLine } from '../components/Disappearing';
import { click, readyAs } from '../test/app';

describe('disappearing messages', () => {
  it('words the timer for people', () => {
    expect([0, 300, 3600, 86_400, 604_800].map(formatTimer)).toEqual(['Off', '5 minutes', '1 hour', '1 day', '1 week']);
    expect(formatTimer(7200)).toBe('2 hours');
    expect([300, 3600, 86_400, 604_800].map(shortTimer)).toEqual(['5 min', '1 h', '1 d', '1 wk']);
    expect(timerLine('Ada', 86_400)).toBe('Ada set messages to disappear after 1 day.');
    expect(timerLine('You', 0)).toBe('You turned disappearing messages off.');
  });

  it('sets a timer with the picker, shows it in the header and as a line in the chat, and marks new messages', async () => {
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    expect(screen.queryByTestId('chat-timer')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Disappearing messages: Off' }));
    const dialog = await screen.findByRole('dialog', { name: 'Disappearing messages' });
    expect(within(dialog).getByText('Someone can still keep a copy, for example with a screenshot.')).toBeInTheDocument();
    expect(within(dialog).getByRole('radio', { name: 'Off' })).toBeChecked();
    fireEvent.click(within(dialog).getByRole('radio', { name: '1 day' }));
    await act(async () => fireEvent.click(within(dialog).getByRole('button', { name: 'Set' })));

    expect(await screen.findByText('You set messages to disappear after 1 day.')).toBeInTheDocument();
    expect((await screen.findByTestId('chat-timer')).textContent).toBe('1 d');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByTitle('Disappears')).toBeNull();

    fireEvent.change(screen.getByLabelText('Message'), { target: { value: 'gone tomorrow' } });
    await act(async () => click('Send'));
    await screen.findByText('gone tomorrow');
    expect(screen.getAllByTitle('Disappears')).toHaveLength(1);

    fireEvent.click(screen.getByRole('button', { name: 'Disappearing messages: 1 day' }));
    const again = await screen.findByRole('dialog', { name: 'Disappearing messages' });
    fireEvent.click(within(again).getByRole('radio', { name: 'Off' }));
    await act(async () => fireEvent.click(within(again).getByRole('button', { name: 'Set' })));
    expect(await screen.findByText('You turned disappearing messages off.')).toBeInTheDocument();
  });

  it('removes messages whose time has come', async () => {
    const { clients } = await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    const n = clients.at(-1)!;
    await act(async () => n.setDisappearing('chat-ines', 300));
    fireEvent.change(screen.getByLabelText('Message'), { target: { value: 'five minutes' } });
    await act(async () => click('Send'));
    await screen.findByText('five minutes');

    const now = Date.now;
    Date.now = () => now() + 301_000;
    try {
      await act(async () => n.purgeExpired());
    } finally {
      Date.now = now;
    }
    expect(screen.queryByText('five minutes')).toBeNull();
    expect(screen.getByText('See you at the usual place.')).toBeInTheDocument();
  });
});
