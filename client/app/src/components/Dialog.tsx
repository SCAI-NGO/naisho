// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { errorCode, WRONG_PASSWORD } from '../core/errors';
import { Button, ErrorLine, Field } from './ui';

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

/**
 * Asks for the current password before a sensitive step (the core re-authenticates with it, spec §4.5). A wrong
 * password gets one calm, generic line; the dialog stays open for another try. After the duress password the core
 * wipes the device and the app shows the first run, so nothing is said here.
 */
export function PasswordDialog({
  title,
  children,
  confirmLabel,
  onSubmit,
  onCancel,
  failure = 'That did not work. Try again.',
  tone = 'normal',
}: {
  title: string;
  children?: ReactNode;
  confirmLabel: string;
  onSubmit: (password: string) => Promise<void>;
  onCancel: () => void;
  failure?: string;
  tone?: 'normal' | 'danger';
}) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => () => void (alive.current = false), []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(password);
    } catch (err) {
      if (!alive.current || errorCode(err) === 'wiped') return;
      setPassword('');
      setError(errorCode(err) === 'wrong-password' ? WRONG_PASSWORD : failure);
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <Dialog title={title} onClose={busy ? () => undefined : onCancel} tone={tone}>
      <form className="flex flex-col gap-4" onSubmit={submit}>
        {children}
        <Field label="Your password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <ErrorLine>{error}</ErrorLine>}
        <div className="flex justify-end gap-3">
          <Button variant="ghost" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" variant={tone === 'danger' ? 'danger' : 'primary'} disabled={!password || busy}>
            {busy ? 'Please wait' : confirmLabel}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
