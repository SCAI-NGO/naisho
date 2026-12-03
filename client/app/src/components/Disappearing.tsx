// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Disappearing messages (additions spec C): the timer picker, the header mark and the system line in the chat.

import { useState } from 'react';
import { Dialog } from './Dialog';
import { Button, ErrorLine } from './ui';

export const TIMER_OPTIONS = [0, 300, 3600, 86_400, 604_800] as const;

/** "5 minutes", "1 hour", "1 day", "1 week"; other values (from newer clients) in the largest whole unit. */
export function formatTimer(seconds: number): string {
  if (!seconds) return 'Off';
  const units: [number, string][] = [
    [604_800, 'week'],
    [86_400, 'day'],
    [3600, 'hour'],
    [60, 'minute'],
  ];
  for (const [size, name] of units) {
    if (seconds >= size && seconds % size === 0) {
      const n = seconds / size;
      return `${n} ${name}${n === 1 ? '' : 's'}`;
    }
  }
  const minutes = Math.max(1, Math.round(seconds / 60));
  return `${minutes} minute${minutes === 1 ? '' : 's'}`;
}

/** Short form for the chat header: "5 min", "1 h", "1 d", "1 wk". */
export function shortTimer(seconds: number): string {
  if (seconds % 604_800 === 0) return `${seconds / 604_800} wk`;
  if (seconds % 86_400 === 0) return `${seconds / 86_400} d`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.max(1, Math.round(seconds / 60))} min`;
}

export function TimerIcon({ className = 'h-4 w-4' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M7 3h10M7 21h10M8 3c0 5 8 5 8 9s-8 4-8 9M16 3c0 5-8 5-8 9s8 4 8 9" />
    </svg>
  );
}

export function TimerPicker({ current, onPick, onClose }: { current: number; onPick: (seconds: number) => Promise<void>; onClose: () => void }) {
  const [choice, setChoice] = useState(current);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const save = async () => {
    if (choice === current) return onClose();
    setBusy(true);
    setFailed(false);
    try {
      await onPick(choice);
      onClose();
    } catch {
      setFailed(true);
      setBusy(false);
    }
  };
  return (
    <Dialog title="Disappearing messages" onClose={busy ? () => undefined : onClose}>
      <p className="text-sm leading-relaxed text-bone-dim">New messages in this chat disappear from every device in it after this time. A device that is switched off deletes them when it next runs.</p>
      <fieldset className="mt-3 flex flex-col gap-1">
        <legend className="sr-only">Disappear after</legend>
        {TIMER_OPTIONS.map((s) => (
          <label key={s} className="flex min-h-11 items-center gap-3 rounded-md px-2 hover:bg-oil-3">
            <input type="radio" name="timer" className="h-5 w-5 accent-verdigris" checked={choice === s} onChange={() => setChoice(s)} />
            <span className="text-bone">{formatTimer(s)}</span>
          </label>
        ))}
      </fieldset>
      <p className="mt-3 text-xs leading-relaxed text-bone-faint">Someone can still keep a copy, for example with a screenshot.</p>
      {failed && <ErrorLine>The timer was not changed. Try again.</ErrorLine>}
      <div className="mt-4 flex justify-end gap-3">
        <Button variant="ghost" onClick={onClose} disabled={busy}>
          Cancel
        </Button>
        <Button onClick={() => void save()} disabled={busy}>
          Set
        </Button>
      </div>
    </Dialog>
  );
}

/** "Ada set messages to disappear after 1 day." */
export function timerLine(by: string, seconds: number): string {
  if (!seconds) return `${by} turned disappearing messages off.`;
  return `${by} set messages to disappear after ${formatTimer(seconds)}.`;
}
