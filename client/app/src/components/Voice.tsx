// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Voice messages (additions spec D): the recorder panel in the composer and the player in the chat. A received
// recording is downloaded and decrypted only when it is played, never on display.

import { useEffect, useRef, useState } from 'react';
import { formatDuration, MAX_VOICE_MS, type RecorderState } from '../media/voice';
import { Button } from './ui';

/** Plays audio that `load` decrypts or makes on the first press; the object URL is revoked when the player goes. */
export function WavePlayer({ waveform, durationMs, load, label }: { waveform: Uint8Array; durationMs: number; load: () => Promise<string>; label: string }) {
  const audio = useRef<HTMLAudioElement | null>(null);
  const url = useRef<string | null>(null);
  const [playing, setPlaying] = useState(false);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const [position, setPosition] = useState(0);
  const gone = useRef(false);

  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      audio.current?.pause();
      if (url.current) URL.revokeObjectURL(url.current);
    };
  }, []);

  const toggle = async () => {
    if (playing) {
      audio.current?.pause();
      return setPlaying(false);
    }
    if (!audio.current) {
      setLoading(true);
      setFailed(false);
      try {
        const loaded = await load();
        // The player went (a disappearing message was removed, the chat closed) while it decrypted: let go at once.
        if (gone.current) return URL.revokeObjectURL(loaded);
        url.current = loaded;
      } catch {
        if (!gone.current) setFailed(true);
        return;
      } finally {
        if (!gone.current) setLoading(false);
      }
      const el = new Audio(url.current);
      el.ontimeupdate = () => setPosition(el.currentTime * 1000);
      el.onended = () => {
        setPlaying(false);
        setPosition(0);
      };
      audio.current = el;
    }
    try {
      await audio.current.play();
      setPlaying(true);
    } catch {
      setFailed(true);
    }
  };

  const done = durationMs ? Math.min(1, position / durationMs) : 0;
  return (
    <div className="flex items-center gap-2.5">
      <button
        type="button"
        onClick={() => void toggle()}
        disabled={loading}
        aria-label={playing ? `Pause ${label}` : `Play ${label}`}
        className="grid h-10 w-10 shrink-0 place-items-center rounded-full bg-verdigris text-oil disabled:opacity-50"
      >
        <svg viewBox="0 0 24 24" className="h-5 w-5" fill="currentColor" aria-hidden="true">
          <path d={playing ? 'M7 5h3.5v14H7zM13.5 5H17v14h-3.5z' : 'M8 5v14l11-7z'} />
        </svg>
      </button>
      <Waveform waveform={waveform} done={done} />
      <span className="w-10 shrink-0 text-right text-xs tabular-nums text-bone-faint">{formatDuration(playing || position ? position : durationMs)}</span>
      {failed && (
        <span role="alert" className="shrink-0 text-xs text-flesh">
          Could not play
        </span>
      )}
    </div>
  );
}

function Waveform({ waveform, done }: { waveform: Uint8Array; done: number }) {
  const n = waveform.length || 1;
  return (
    <svg viewBox={`0 0 ${n * 3} 32`} preserveAspectRatio="none" className="h-8 min-w-0 flex-1" aria-hidden="true">
      {[...waveform].map((v, i) => {
        const h = Math.max(2, (v / 255) * 30);
        return <rect key={i} x={i * 3} y={(32 - h) / 2} width={2} height={h} rx={1} className={i / n < done ? 'fill-verdigris' : 'fill-bone-faint'} />;
      })}
    </svg>
  );
}

/** The composer while recording or reviewing. */
export function RecorderPanel({ state, onStop, onDiscard, onSend, sending }: { state: RecorderState; onStop: () => void; onDiscard: () => void; onSend: () => void; sending: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (state.kind !== 'recording') return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [state.kind]);

  if (state.kind === 'asking')
    return (
      <div className="flex min-h-11 items-center gap-3">
        <p className="flex-1 text-sm text-bone-dim">Allow the microphone to record. Recordings are encrypted on this device before they are sent.</p>
        <Button variant="ghost" onClick={onDiscard}>
          Cancel
        </Button>
      </div>
    );
  if (state.kind === 'failed')
    return (
      <div className="flex min-h-11 items-center gap-3">
        <p role="alert" className="flex-1 text-sm text-flesh">
          {state.reason === 'denied' ? 'Naisho may not use the microphone. Allow it in the settings to record.' : 'This device cannot record voice messages.'}
        </p>
        <Button variant="ghost" onClick={onDiscard}>
          Close
        </Button>
      </div>
    );
  if (state.kind === 'recording') {
    const elapsed = Math.max(0, Math.min(MAX_VOICE_MS, now - state.startedAt));
    return (
      <div className="flex min-h-11 items-center gap-3">
        <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-signal" aria-hidden="true" />
        <span className="text-sm tabular-nums text-bone" role="timer" aria-label="Recording time">
          {formatDuration(elapsed)}
        </span>
        <span className="sr-only">Recording. At most 5 minutes.</span>
        {/* The level meter moves with the voice; for reduced motion it is not shown. */}
        <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-oil-3 motion-reduce:invisible" aria-hidden="true">
          <span className="block h-full bg-verdigris" style={{ width: `${Math.round(state.level * 100)}%` }} />
        </span>
        <Button variant="ghost" onClick={onDiscard}>
          Discard
        </Button>
        <Button onClick={onStop}>Stop</Button>
      </div>
    );
  }
  if (state.kind === 'review')
    return (
      <div className="flex flex-col gap-2">
        <ReviewPlayer audio={state.audio} durationMs={state.durationMs} waveform={state.waveform} />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onDiscard} disabled={sending}>
            Discard
          </Button>
          <Button onClick={onSend} disabled={sending}>
            Send
          </Button>
        </div>
      </div>
    );
  return null;
}

function ReviewPlayer({ audio, durationMs, waveform }: { audio: Blob; durationMs: number; waveform: Uint8Array }) {
  return <WavePlayer waveform={waveform} durationMs={durationMs} label="your recording" load={async () => URL.createObjectURL(audio)} />;
}
