// SPDX-License-Identifier: AGPL-3.0-or-later

import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react';
import { useId } from 'react';
import { Link } from 'react-router';
import { Vertebrae } from './Ornaments';

type Variant = 'primary' | 'ghost' | 'danger' | 'quiet';

const variants: Record<Variant, string> = {
  primary: 'bg-verdigris text-oil hover:bg-verdigris-bright border-verdigris',
  ghost: 'bg-transparent text-bone border-sinew hover:border-bone-dim',
  danger: 'bg-signal text-bone border-signal hover:brightness-110',
  quiet: 'bg-transparent text-bone-dim border-transparent hover:text-bone',
};

export function Button({ variant = 'primary', className = '', ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-11 items-center justify-center gap-2 rounded-md border px-4 text-[0.95rem] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${variants[variant]} ${className}`}
      {...rest}
    />
  );
}

/**
 * Every text field: no autofill, no autocorrect, no spell check, no learning keyboards, no password managers
 * (data-lpignore and friends). What is typed in Naisho stays out of other apps' dictionaries and vaults.
 */
export const PRIVATE_INPUT = {
  autoComplete: 'off',
  autoCorrect: 'off',
  autoCapitalize: 'off',
  spellCheck: false,
  'data-lpignore': 'true',
  'data-1p-ignore': 'true',
  'data-bwignore': 'true',
  'data-form-type': 'other',
} as const;

export function Field({ label, hint, error, ...input }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: ReactNode; error?: string | null }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-sm font-medium text-bone-dim">
        {label}
      </label>
      <input
        id={id}
        className="min-h-11 rounded-md border border-sinew bg-oil-3 px-3 text-bone placeholder:text-bone-faint focus:border-verdigris focus:outline-none"
        aria-describedby={hint ? id + '-hint' : undefined}
        {...input}
        {...PRIVATE_INPUT}
      />
      {hint && (
        <p id={id + '-hint'} className="text-xs leading-relaxed text-bone-faint">
          {hint}
        </p>
      )}
      {error && <p className="text-sm text-flesh">{error}</p>}
    </div>
  );
}

export function TextArea({ label, ...rest }: React.TextareaHTMLAttributes<HTMLTextAreaElement> & { label: string }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-sm font-medium text-bone-dim">
        {label}
      </label>
      <textarea
        id={id}
        className="min-h-24 rounded-md border border-sinew bg-oil-3 p-3 font-mono text-sm text-bone placeholder:text-bone-faint focus:border-verdigris focus:outline-none"
        {...rest}
        {...PRIVATE_INPUT}
      />
    </div>
  );
}

/** The neutral wait indicator: identical for every outcome it precedes. */
export function Spinner({ label = 'Please wait' }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="flex flex-col items-center gap-4 py-10">
      <svg viewBox="0 0 48 48" className="h-12 w-12 breathe" aria-hidden="true">
        <circle cx="24" cy="24" r="18" fill="none" stroke="var(--color-sinew)" strokeWidth="2" />
        <path d="M24 6 A18 18 0 0 1 42 24" fill="none" stroke="var(--color-verdigris)" strokeWidth="2.5" strokeLinecap="round" className="spin" />
        <circle cx="24" cy="24" r="3" fill="var(--color-bone-dim)" />
      </svg>
      <span className="text-sm text-bone-dim">{label}</span>
    </div>
  );
}

export function TopBar({ title, back, right }: { title: ReactNode; back?: string; right?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 border-b border-sinew bg-oil/95 pt-[env(safe-area-inset-top)] backdrop-blur">
      <div className="flex h-14 items-center gap-2 px-3">
        {back && (
          <Link to={back} aria-label="Back" className="grid h-10 w-10 place-items-center rounded-md text-bone-dim hover:text-bone">
            <svg viewBox="0 0 24 24" className="h-5 w-5" aria-hidden="true">
              <path d="M15 5 L8 12 L15 19" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </Link>
        )}
        <h1 className="min-w-0 flex-1 truncate font-display text-lg tracking-wide text-bone">{title}</h1>
        {right}
      </div>
      <Vertebrae className="h-1.5 w-full text-sinew" />
    </header>
  );
}

export function Section({ title, children, tone }: { title: string; children: ReactNode; tone?: 'danger' }) {
  return (
    <section className={`frame bg-oil-2 p-4 ${tone === 'danger' ? 'frame-danger' : ''}`}>
      <h2 className={`mb-3 font-display text-sm uppercase tracking-[0.18em] ${tone === 'danger' ? 'text-signal' : 'text-flesh'}`}>{title}</h2>
      {children}
    </section>
  );
}

export function ErrorLine({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="text-sm text-flesh">
      {children}
    </p>
  );
}

export function formatBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function formatTime(at: number, now = Date.now()): string {
  const d = new Date(at);
  const sameDay = new Date(now).toDateString() === d.toDateString();
  return sameDay
    ? d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}
