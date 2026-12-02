// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FakeRecorder, FakeTrack, fakeStream } from '../../test/fakeMedia';
import { MAX_VOICE_MS, peaks, pickMime, type RecorderEnv, type RecorderState, VoiceRecorder } from '../voice';

describe('the voice recorder', () => {
  let now = 1_000_000;
  let track: FakeTrack;
  let states: RecorderState[];
  let getUserMedia: ReturnType<typeof vi.fn<RecorderEnv['getUserMedia']>>;
  const env = (): RecorderEnv => ({ getUserMedia, MediaRecorder: FakeRecorder as unknown as typeof MediaRecorder, now: () => now });

  beforeEach(() => {
    vi.useFakeTimers();
    track = new FakeTrack();
    states = [];
    getUserMedia = vi.fn(async () => fakeStream(track));
    FakeRecorder.supported = ['audio/webm;codecs=opus', 'audio/mp4'];
  });
  afterEach(() => vi.useRealTimers());

  it('records Opus in WebM with echo cancellation and noise suppression, then offers it for review', async () => {
    const r = new VoiceRecorder(env(), (s) => states.push(s));
    await r.start();
    expect(getUserMedia).toHaveBeenCalledWith({ audio: { echoCancellation: true, noiseSuppression: true, channelCount: 1 }, video: false });
    expect(FakeRecorder.last!.options).toEqual({ mimeType: 'audio/webm;codecs=opus', audioBitsPerSecond: 32_000 });
    expect(states.map((s) => s.kind)).toEqual(['asking', 'recording']);
    now += 4_200;
    r.stop();
    const review = r.state as Extract<RecorderState, { kind: 'review' }>;
    expect(review.kind).toBe('review');
    expect(review.durationMs).toBe(4_200);
    expect(review.audio.type).toBe('audio/webm');
    expect(review.waveform).toHaveLength(64);
    expect(track.stopped).toBe(true); // the microphone is released
  });

  it('falls back to MP4 and refuses where neither is there', async () => {
    FakeRecorder.supported = ['audio/mp4'];
    expect(pickMime(FakeRecorder as unknown as typeof MediaRecorder)).toBe('audio/mp4');
    FakeRecorder.supported = [];
    const r = new VoiceRecorder(env(), (s) => states.push(s));
    await r.start();
    expect(r.state).toEqual({ kind: 'failed', reason: 'unsupported' });
  });

  it('says so when the microphone is refused', async () => {
    getUserMedia = vi.fn(async () => {
      throw new DOMException('no', 'NotAllowedError');
    });
    const r = new VoiceRecorder(env(), (s) => states.push(s));
    await r.start();
    expect(r.state).toEqual({ kind: 'failed', reason: 'denied' });
  });

  it('stops by itself after 5 minutes', async () => {
    const r = new VoiceRecorder(env(), (s) => states.push(s));
    await r.start();
    now += MAX_VOICE_MS + 50;
    vi.advanceTimersByTime(MAX_VOICE_MS);
    expect(r.state.kind).toBe('review');
    expect((r.state as { durationMs: number }).durationMs).toBe(MAX_VOICE_MS);
  });

  it('discards while recording and after review, keeping nothing', async () => {
    const r = new VoiceRecorder(env(), (s) => states.push(s));
    await r.start();
    r.discard();
    expect(r.state).toEqual({ kind: 'idle' });
    expect(track.stopped).toBe(true);
    await r.start();
    r.stop();
    r.discard();
    expect(r.state).toEqual({ kind: 'idle' });
  });

  it('folds levels into 64 peaks, the loudest at full height', () => {
    expect([...peaks([])]).toEqual(new Array(64).fill(0));
    const p = peaks(Array.from({ length: 640 }, (_, i) => (i === 320 ? 0.5 : 0.1)));
    expect(p).toHaveLength(64);
    expect(p[32]).toBe(255);
    expect(p[0]).toBe(51);
    expect(peaks([0.2, 0.4])[63]).toBe(255); // fewer levels than bars
  });
});
