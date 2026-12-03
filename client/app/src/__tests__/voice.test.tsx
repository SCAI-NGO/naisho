// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Voice messages (additions spec D) in the chat: record, review, send; the player fetches only when played.

import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WavePlayer } from '../components/Voice';
import { FakeRecorder, fakeStream } from '../test/fakeMedia';
import { click, readyAs } from '../test/app';

describe('voice messages', () => {
  const play = vi.fn(async () => undefined);
  let getUserMedia: ReturnType<typeof vi.fn>;
  const saved = { mediaDevices: Object.getOwnPropertyDescriptor(navigator, 'mediaDevices'), createObjectURL: URL.createObjectURL, revokeObjectURL: URL.revokeObjectURL };

  beforeEach(() => {
    getUserMedia = vi.fn(async () => fakeStream());
    Object.defineProperty(navigator, 'mediaDevices', { configurable: true, value: { getUserMedia } });
    vi.stubGlobal('MediaRecorder', FakeRecorder);
    URL.createObjectURL = vi.fn(() => 'blob:fake');
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLMediaElement.prototype, 'play').mockImplementation(play);
    vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => undefined);
  });
  afterEach(() => {
    cleanup(); // unmount while the media stubs are still in place
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    play.mockClear();
    if (saved.mediaDevices) Object.defineProperty(navigator, 'mediaDevices', saved.mediaDevices);
    else delete (navigator as { mediaDevices?: unknown }).mediaDevices;
    URL.createObjectURL = saved.createObjectURL;
    URL.revokeObjectURL = saved.revokeObjectURL;
  });

  it('shows a received recording as a player and decrypts it only when played', async () => {
    const opened: string[] = [];
    await readyAs('mara', '/chat/chat-ines', (n) => {
      const open = n.openAttachment.bind(n);
      n.openAttachment = (id, ...rest) => (opened.push(id), open(id, ...rest));
    });
    const button = await screen.findByRole('button', { name: 'Play voice message' });
    expect(screen.getByText('0:09')).toBeInTheDocument();
    expect(screen.queryByText('Voice message')).toBeNull(); // no file name shown
    expect(opened).toEqual([]);
    fireEvent.click(button);
    expect(await screen.findByRole('button', { name: 'Pause voice message' })).toBeInTheDocument();
    expect(opened).toEqual(['m6v']);
    expect(play).toHaveBeenCalledTimes(1);
  });

  it('records, lets you listen, and sends with the length and waveform', async () => {
    const sent: { type: string; durationMs: number; bars: number }[] = [];
    await readyAs('mara', '/chat/chat-ines', (n) => {
      const send = n.sendVoice.bind(n);
      n.sendVoice = (chatId, audio, durationMs, waveform, onProgress) => (sent.push({ type: audio.type, durationMs, bars: waveform.length }), send(chatId, audio, durationMs, waveform, onProgress));
    });
    await screen.findByText('See you at the usual place.');
    expect(screen.queryByRole('button', { name: 'Send' })).toBeNull(); // the microphone takes its place while empty
    await act(async () => click('Record voice message'));
    expect(getUserMedia).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('timer', { name: 'Recording time' })).toBeInTheDocument();
    await act(async () => click('Stop'));

    click('Play your recording');
    await waitFor(() => expect(play).toHaveBeenCalledTimes(1));
    await act(async () => click('Send'));
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ type: 'audio/webm', bars: 64 });
    expect(sent[0]!.durationMs).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Play voice message' })).toHaveLength(2));
    expect(screen.getByRole('button', { name: 'Record voice message' })).toBeInTheDocument();
  });

  it('discards a recording without sending it', async () => {
    const { clients } = await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    const sendVoice = vi.spyOn(clients.at(-1)!, 'sendVoice');
    await act(async () => click('Record voice message'));
    await act(async () => click('Stop'));
    await act(async () => click('Discard'));
    expect(sendVoice).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Record voice message' })).toBeInTheDocument();
  });

  it('explains a refused microphone', async () => {
    getUserMedia.mockRejectedValue(new DOMException('no', 'NotAllowedError'));
    await readyAs('mara', '/chat/chat-ines');
    await screen.findByText('See you at the usual place.');
    await act(async () => click('Record voice message'));
    expect(screen.getByRole('alert')).toHaveTextContent('Naisho may not use the microphone.');
    click('Close');
    expect(screen.getByRole('button', { name: 'Record voice message' })).toBeInTheDocument();
  });
});

describe('the voice player', () => {
  it('lets go of a recording decrypted after the player went (audit 2)', async () => {
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    let resolve!: (url: string) => void;
    const load = () => new Promise<string>((r) => (resolve = r));
    const view = render(<WavePlayer waveform={new Uint8Array(64)} durationMs={1000} label="voice message" load={load} />);
    fireEvent.click(screen.getByRole('button', { name: 'Play voice message' }));
    view.unmount();
    await act(async () => resolve('blob:late'));
    expect(revoke).toHaveBeenCalledWith('blob:late');
    revoke.mockRestore();
  });
});
