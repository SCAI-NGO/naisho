// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Original ornaments drawn for Naisho: segmented vertebra lines, sinew curves, rivets. Decorative only.

import { useId } from 'react';

/** A horizontal row of small vertebrae, used as a divider under bars and frames. */
export function Vertebrae({ className = '' }: { className?: string }) {
  const id = useId();
  return (
    <svg className={className} aria-hidden="true" preserveAspectRatio="none" viewBox="0 0 240 6">
      <defs>
        <pattern id={id} width="12" height="6" patternUnits="userSpaceOnUse">
          <path d="M1 3 Q3 0.6 6 1.6 Q9 0.6 11 3 Q9 5.4 6 4.4 Q3 5.4 1 3Z" fill="currentColor" />
        </pattern>
      </defs>
      <rect width="240" height="6" fill={`url(#${id})`} />
    </svg>
  );
}

export function Rivet({ className = '' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 10 10" aria-hidden="true">
      <circle cx="5" cy="5" r="4" fill="var(--color-oil-3)" stroke="currentColor" strokeWidth="1" />
      <circle cx="4" cy="4" r="1.2" fill="currentColor" opacity=".6" />
    </svg>
  );
}

/** The Naisho mark: an almond of two sinews held by a spine — something closed, kept between two. */
export function Mark({ className = '' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 64 64" aria-hidden="true">
      <path d="M6 32 C18 12 46 12 58 32 C46 52 18 52 6 32Z" fill="none" stroke="var(--color-bone)" strokeWidth="1.6" />
      <path d="M12 32 C22 20 42 20 52 32" fill="none" stroke="var(--color-flesh)" strokeWidth="1" opacity=".7" />
      <path d="M12 32 C22 44 42 44 52 32" fill="none" stroke="var(--color-flesh)" strokeWidth="1" opacity=".7" />
      {[20, 25, 30, 35, 40, 45].map((y, i) => (
        <path key={y} d={`M${29 + (i % 2) * 0.5} ${y} q3 -2 6 0 q-3 2.2 -6 0Z`} fill="var(--color-bone-dim)" />
      ))}
      <circle cx="32" cy="32" r="4.5" fill="var(--color-oil)" stroke="var(--color-verdigris)" strokeWidth="1.6" className="breathe" />
      <circle cx="6" cy="32" r="1.6" fill="var(--color-verdigris)" />
      <circle cx="58" cy="32" r="1.6" fill="var(--color-verdigris)" />
    </svg>
  );
}

/** A sinew curve with rivets, for empty states and onboarding. */
export function Sinew({ className = '' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 320 120" aria-hidden="true" fill="none">
      <path d="M0 90 C60 20 110 120 170 60 S270 10 320 50" stroke="var(--color-sinew)" strokeWidth="6" strokeLinecap="round" />
      <path d="M0 90 C60 20 110 120 170 60 S270 10 320 50" stroke="var(--color-flesh-dim)" strokeWidth="1.2" strokeDasharray="2 5" />
      <path d="M0 98 C70 40 120 128 180 70 S280 24 320 60" stroke="var(--color-sinew)" strokeWidth="1.4" opacity=".7" />
      {[
        [62, 56],
        [170, 60],
        [262, 30],
      ].map(([x, y]) => (
        <g key={x} transform={`translate(${x} ${y})`}>
          <circle r="5" fill="var(--color-oil-2)" stroke="var(--color-verdigris)" strokeWidth="1.2" />
          <circle r="1.6" fill="var(--color-verdigris)" />
        </g>
      ))}
    </svg>
  );
}

/** Ribs curving round an empty space: the empty-state picture. */
export function Ribcage({ className = '' }: { className?: string }) {
  return (
    <svg className={`${className} breathe`} viewBox="0 0 120 120" aria-hidden="true" fill="none">
      <path d="M60 10 V110" stroke="var(--color-bone-dim)" strokeWidth="1.2" strokeDasharray="5 3" />
      {[28, 44, 60, 76, 92].map((y, i) => {
        const w = 34 - Math.abs(2 - i) * 5;
        return (
          <g key={y} stroke="var(--color-sinew)" strokeWidth="3" strokeLinecap="round">
            <path d={`M58 ${y} C${58 - w} ${y - 10} ${58 - w - 6} ${y + 10} ${60 - w} ${y + 16}`} />
            <path d={`M62 ${y} C${62 + w} ${y - 10} ${62 + w + 6} ${y + 10} ${60 + w} ${y + 16}`} />
          </g>
        );
      })}
      <circle cx="60" cy="60" r="3" fill="var(--color-verdigris)" />
    </svg>
  );
}

export function EmptyState({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center px-8 py-16 text-center">
      <Ribcage className="h-28 w-28" />
      <p className="mt-6 font-display text-base tracking-wide text-bone">{title}</p>
      {children && <div className="mt-2 max-w-xs text-sm leading-relaxed text-bone-dim">{children}</div>}
    </div>
  );
}
