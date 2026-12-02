// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Button } from './ui';

export function Dialog({ title, children, onClose, tone = 'normal' }: { title: string; children: ReactNode; onClose: () => void; tone?: 'normal' | 'danger' }) {
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    box.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && close.current();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  // A portal: dialogs are opened from inside message text (links), where a <div> may not appear.
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-end justify-center bg-oil/80 p-4 pb-[max(1rem,env(safe-area-inset-bottom))] sm:items-center" onClick={onClose}>
      <div
        ref={box}
        role="dialog"
        aria-modal="true"
        aria-labelledby={id}
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
        className={`frame w-full max-w-md bg-oil-2 p-5 outline-none ${tone === 'danger' ? 'frame-danger' : ''}`}
      >
        <h2 id={id} className={`font-display text-lg tracking-wide ${tone === 'danger' ? 'text-signal' : 'text-bone'}`}>
          {title}
        </h2>
        <div className="mt-3 text-[0.95rem] leading-relaxed">{children}</div>
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  onConfirm,
  onCancel,
  tone = 'normal',
  busy = false,
}: {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  onCancel: () => void;
  tone?: 'normal' | 'danger';
  busy?: boolean;
}) {
  return (
    <Dialog title={title} onClose={onCancel} tone={tone}>
      {children}
      <div className="mt-5 flex justify-end gap-3">
        <Button variant="ghost" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
        <Button variant={tone === 'danger' ? 'danger' : 'primary'} onClick={onConfirm} disabled={busy}>
          {confirmLabel}
        </Button>
      </div>
    </Dialog>
  );
}
