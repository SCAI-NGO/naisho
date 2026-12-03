// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The voice recorder (additions spec D): MediaRecorder at about 32 kbit/s, Opus in WebM where the platform has it
// (Chromium, Android WebView), else AAC in MP4 (Safari). The recording stays in memory; nothing is written to disk.

export const MAX_VOICE_MS = 5 * 60_000;
export const WAVEFORM_BARS = 64;

export type RecorderState =
  | { kind: 'idle' }
  | { kind: 'asking' }
  | { kind: 'recording'; startedAt: number; level: number }
  | { kind: 'review'; audio: Blob; durationMs: number; waveform: Uint8Array }
  | { kind: 'failed'; reason: 'denied' | 'unsupported' };

/** What the recorder needs from the platform; tests pass fakes. */
export interface RecorderEnv {
  getUserMedia: (c: MediaStreamConstraints) => Promise<MediaStream>;
  MediaRecorder: typeof MediaRecorder;
  /** For the level meter and the waveform; without it the waveform stays flat. */
  AudioContext?: typeof AudioContext;
  now: () => number;
}

export function browserEnv(): RecorderEnv | null {
  const md = typeof navigator !== 'undefined' ? navigator.mediaDevices : undefined;
  if (!md?.getUserMedia || typeof MediaRecorder === 'undefined') return null;
  return {
    getUserMedia: (c) => md.getUserMedia(c),
    MediaRecorder,
    AudioContext: typeof AudioContext !== 'undefined' ? AudioContext : undefined,
    now: () => Date.now(),
  };
}

export function pickMime(R: typeof MediaRecorder): string | null {
  for (const m of ['audio/webm;codecs=opus', 'audio/mp4']) if (R.isTypeSupported(m)) return m;
  return null;
}

/** Folds the sampled levels (0–1) into `bars` peaks of 0–255, scaled so the loudest is full height. */
export function peaks(levels: number[], bars = WAVEFORM_BARS): Uint8Array {
  const out = new Uint8Array(bars);
  if (!levels.length) return out;
  const max = Math.max(...levels) || 1;
  for (let i = 0; i < bars; i++) {
    const from = Math.floor((i * levels.length) / bars);
    const to = Math.max(from + 1, Math.floor(((i + 1) * levels.length) / bars));
    let p = 0;
    for (let j = from; j < to && j < levels.length; j++) p = Math.max(p, levels[j]!);
    out[i] = Math.round((p / max) * 255);
  }
  return out;
}

/** One recording at a time: start, stop (to review) or discard. `onChange` gets every state. */
export class VoiceRecorder {
  state: RecorderState = { kind: 'idle' };
  private stream?: MediaStream;
  private recorder?: MediaRecorder;
  private chunks: Blob[] = [];
  private levels: number[] = [];
  private audioCtx?: AudioContext;
  private timers: ReturnType<typeof setInterval>[] = [];
  private maxTimer?: ReturnType<typeof setTimeout>;
  private keep = false;

  constructor(
    private env: RecorderEnv,
    private onChange: (s: RecorderState) => void,
  ) {}

  private set(s: RecorderState) {
    this.state = s;
    this.onChange(s);
  }

  async start(): Promise<void> {
    if (this.state.kind === 'asking' || this.state.kind === 'recording') return;
    const mime = pickMime(this.env.MediaRecorder);
    if (!mime) return this.set({ kind: 'failed', reason: 'unsupported' });
    this.set({ kind: 'asking' });
    try {
      this.stream = await this.env.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, channelCount: 1 }, video: false });
    } catch {
      return this.set({ kind: 'failed', reason: 'denied' });
    }
    if ((this.state as RecorderState).kind !== 'asking') return this.release(); // discarded while asking
    this.chunks = [];
    this.levels = [];
    this.keep = false;
    const rec = new this.env.MediaRecorder(this.stream, { mimeType: mime, audioBitsPerSecond: 32_000 });
    this.recorder = rec;
    rec.ondataavailable = (e) => e.data.size && this.chunks.push(e.data);
    const startedAt = this.env.now();
    rec.onstop = () => {
      const durationMs = Math.min(MAX_VOICE_MS, Math.max(1, this.env.now() - startedAt));
      const audio = new Blob(this.chunks, { type: (rec.mimeType || mime).split(';')[0] });
      const waveform = peaks(this.levels);
      this.chunks = [];
      this.release();
      if (this.keep && audio.size) this.set({ kind: 'review', audio, durationMs, waveform });
      else this.set({ kind: 'idle' });
    };
    rec.start(1000);
    this.set({ kind: 'recording', startedAt, level: 0 });
    this.meter();
    this.maxTimer = setTimeout(() => this.stop(), MAX_VOICE_MS);
  }

  /** Stops and keeps the recording for review. */
  stop(): void {
    if (this.state.kind !== 'recording' || !this.recorder) return;
    this.keep = true;
    this.recorder.stop();
  }

  /** Drops the recording or the review, and lets go of the microphone. */
  discard(): void {
    this.keep = false;
    if (this.state.kind === 'recording' && this.recorder) return this.recorder.stop();
    this.release();
    this.chunks = [];
    this.set({ kind: 'idle' });
  }

  private meter() {
    const Ctx = this.env.AudioContext;
    if (!Ctx || !this.stream) return;
    try {
      this.audioCtx = new Ctx();
      const analyser = this.audioCtx.createAnalyser();
      analyser.fftSize = 512;
      this.audioCtx.createMediaStreamSource(this.stream).connect(analyser);
      const buf = new Float32Array(analyser.fftSize);
      this.timers.push(
        setInterval(() => {
          analyser.getFloatTimeDomainData(buf);
          let peak = 0;
          for (const v of buf) peak = Math.max(peak, Math.abs(v));
          this.levels.push(peak);
          if (this.state.kind === 'recording') this.set({ ...this.state, level: Math.min(1, peak) });
        }, 100),
      );
    } catch {
      // No meter and a flat waveform; the recording itself is unaffected.
    }
  }

  private release() {
    for (const t of this.timers) clearInterval(t);
    clearTimeout(this.maxTimer);
    this.timers = [];
    this.stream?.getTracks().forEach((t) => t.stop());
    this.stream = undefined;
    this.recorder = undefined;
    void this.audioCtx?.close().catch(() => undefined);
    this.audioCtx = undefined;
  }
}

export function formatDuration(ms: number): string {
  const s = Math.round(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
