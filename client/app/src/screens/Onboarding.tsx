// SPDX-License-Identifier: AGPL-3.0-or-later
//
// First run, login and linking this device. A login shows the same neutral spinner whatever happens next; after a
// duress login the first run appears exactly as after an install.

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useApp } from '../core/app';
import { errorCode } from '../core/errors';
import { instanceFromInvite } from '../core/naisho';
import { CodeInput } from '../components/Codes';
import { Mark, Sinew } from '../components/Ornaments';
import { Button, ErrorLine, Field, Spinner, TextArea } from '../components/ui';

export const MIN_PASSWORD = 10;

function Shell({ children, title, lead }: { children: ReactNode; title: string; lead?: ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-md flex-col px-4 pt-[max(2.5rem,env(safe-area-inset-top))] pb-[max(1.5rem,env(safe-area-inset-bottom))]">
      <div className="flex flex-col items-center text-center">
        <Mark className="h-20 w-20" />
        <h1 className="mt-4 font-display text-2xl tracking-wide text-bone">{title}</h1>
        {lead && <p className="mt-2 max-w-sm text-[0.95rem] leading-relaxed text-bone-dim">{lead}</p>}
      </div>
      <div className="mt-8 flex flex-1 flex-col gap-4">{children}</div>
    </main>
  );
}

type Step = 'start' | 'invite' | 'account' | 'existing' | 'restore';

export function FirstRun() {
  const [step, setStep] = useState<Step>('start');
  const [invite, setInvite] = useState('');

  if (step === 'invite')
    return (
      <Shell title="Join" lead="Scan the invite code you were given, or paste it.">
        <CodeInput
          prefix="naisho-invite:"
          onCode={(code) => {
            setInvite(code);
            setStep('account');
          }}
        />
        <p className="text-center text-xs leading-relaxed text-bone-faint">Setting up a new instance? Use the setup code from the server log.</p>
        <Button variant="quiet" onClick={() => setStep('start')}>
          Back
        </Button>
      </Shell>
    );
  if (step === 'account') return <CreateAccount invite={invite} onBack={() => setStep('invite')} />;
  if (step === 'existing') return <ExistingAccount onBack={() => setStep('start')} />;
  if (step === 'restore') return <RestoreBackup onBack={() => setStep('start')} />;

  return (
    <Shell title="Naisho" lead="A conversation just between us. Invitation only, end-to-end encrypted, and nothing is kept for long.">
      <Sinew className="mx-auto w-full max-w-xs opacity-80" />
      <div className="mt-auto flex flex-col gap-3">
        <Button onClick={() => setStep('invite')}>Join with an invite code</Button>
        <Button variant="ghost" onClick={() => setStep('existing')}>
          I already have an account
        </Button>
        <Button variant="quiet" onClick={() => setStep('restore')}>
          Restore from a backup
        </Button>
      </div>
    </Shell>
  );
}

function CreateAccount({ invite, onBack }: { invite: string; onBack: () => void }) {
  const { register } = useApp();
  const [loginName, setLoginName] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const instance = instanceFromInvite(invite);

  const problem =
    !instance
      ? 'This invite code is not valid.'
      : password && password.length < MIN_PASSWORD
        ? `Use at least ${MIN_PASSWORD} characters.`
        : repeat && repeat !== password
          ? 'The passwords differ.'
          : null;
  const ready = !!instance && loginName.trim() && displayName.trim() && password.length >= MIN_PASSWORD && repeat === password;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await register(invite, loginName.trim(), password, displayName.trim());
    } catch (err) {
      setBusy(false);
      if (errorCode(err) === 'login-name-taken') {
        // The invite is not used up by this: choose another name and register again.
        setLoginName('');
        setError('That login name is taken. Choose another.');
      } else setError('That did not work. The code may have expired or been used already.');
    }
  };

  if (busy) return <Shell title="Creating your account">{<Spinner />}</Shell>;
  return (
    <Shell title="Your account" lead={instance ? <span className="font-mono text-sm">{new URL(instance).host}</span> : undefined}>
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <Field
          label="Login name"
          value={loginName}
          onChange={(e) => setLoginName(e.target.value)}
          hint="Private: never shown to anyone, not even your contacts. Pick one that does not identify you."
        />
        <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} hint="There is no recovery. If you forget it, the account is gone." />
        <Field label="Repeat password" type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
        <Field label="Display name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} hint="What your trusted contacts see. It is encrypted; the server never sees it." />
        {problem && <ErrorLine>{problem}</ErrorLine>}
        {error && <ErrorLine>{error}</ErrorLine>}
        <Button type="submit" disabled={!ready}>
          Create account
        </Button>
        <Button variant="quiet" onClick={onBack}>
          Back
        </Button>
      </form>
    </Shell>
  );
}

/** The password form shared by the login screen and "I already have an account". */
function PasswordLogin({ initialName, askInstance, onBack }: { initialName: string; askInstance: boolean; onBack?: () => void }) {
  const { login } = useApp();
  const [instance, setInstance] = useState('');
  const [loginName, setLoginName] = useState(initialName);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => () => void (alive.current = false), []);

  const instanceUrl = askInstance ? normaliseInstance(instance) : undefined;
  const ready = loginName.trim() && password && (!askInstance || instanceUrl);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await login(loginName.trim(), password, instanceUrl ?? undefined);
    } catch {
      if (!alive.current) return;
      setPassword('');
      setError('That did not work. Check the login name and password.');
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  if (busy) return <Spinner label="Opening" />;
  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      {askInstance && (
        <Field label="Instance address" inputMode="url" placeholder="naisho.example.org" value={instance} onChange={(e) => setInstance(e.target.value)} />
      )}
      <Field label="Login name" value={loginName} onChange={(e) => setLoginName(e.target.value)} />
      <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      {error && <ErrorLine>{error}</ErrorLine>}
      <Button type="submit" disabled={!ready}>
        Log in
      </Button>
      {onBack && (
        <Button variant="quiet" onClick={onBack}>
          Back
        </Button>
      )}
    </form>
  );
}

export function normaliseInstance(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(t) ? t : `https://${t}`);
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function ExistingAccount({ onBack }: { onBack: () => void }) {
  return (
    <Shell title="Log in" lead="On a new device you also need one of your other devices to link this one.">
      <PasswordLogin initialName="" askInstance onBack={onBack} />
    </Shell>
  );
}

const RESTORE_ERRORS: Record<string, string> = {
  'backup-bad-file': 'This is not a Naisho backup file.',
  'backup-wrong-code': 'The recovery code does not open this file. Check the code, and that this is your Naisho backup file (it is named backup-…bin).',
  'backup-device-gone': 'This backup no longer works: a newer backup replaced it, or it was deleted.',
  'backup-for-another-instance': 'This backup belongs to another instance.',
};

/** A new phone takes over the account from a backup (0.2.0 spec §5). */
function RestoreBackup({ onBack }: { onBack: () => void }) {
  const { restore } = useApp();
  const [file, setFile] = useState<File | null>(null);
  const [code, setCode] = useState('');
  const [loginName, setLoginName] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => () => void (alive.current = false), []);

  const ready = file && code.trim() && loginName.trim() && password;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await restore(file, code.trim(), loginName.trim(), password);
    } catch (err) {
      if (!alive.current) return;
      setPassword('');
      setError(RESTORE_ERRORS[errorCode(err) ?? ''] ?? 'That did not work. Check the login name and password.');
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  if (busy) return <Spinner label="Restoring" />;
  return (
    <Shell
      title="Restore"
      lead="For when all your devices are gone. Every other device of the account is signed out. Your chats come back as your contacts' apps add this device again."
    >
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <label className="flex flex-col gap-1.5 text-sm text-bone-dim">
          Backup file
          <input
            type="file"
            className="text-sm text-bone file:mr-3 file:min-h-11 file:rounded-md file:border file:border-sinew file:bg-oil-2 file:px-4 file:text-bone"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </label>
        <TextArea label="Recovery code" placeholder="naisho-backup:…" value={code} onChange={(e) => setCode(e.target.value)} />
        <Field label="Login name" value={loginName} onChange={(e) => setLoginName(e.target.value)} />
        <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <ErrorLine>{error}</ErrorLine>}
        <Button type="submit" disabled={!ready}>
          Restore
        </Button>
        <Button variant="quiet" onClick={onBack}>
          Back
        </Button>
      </form>
    </Shell>
  );
}

export function Login({ loginName }: { loginName: string }) {
  return (
    <Shell title="Naisho">
      <PasswordLogin initialName={loginName} askInstance={false} />
    </Shell>
  );
}

export function LinkThisDevice() {
  const { naisho, linked, logout } = useApp();
  const join = useRef(naisho!.joinDeviceLink());
  const [stage, setStage] = useState<'code' | 'checking' | 'compare' | 'done'>('code');
  const [confirmation, setConfirmation] = useState('');
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const j = join.current;
    return () => j.cancel();
  }, []);

  const submitCode = async (text: string) => {
    setStage('checking');
    setError(null);
    try {
      const { confirmationCode } = await join.current.useCode(text);
      setConfirmation(confirmationCode);
      setStage('compare');
      const session = await join.current.complete(setProgress);
      setStage('done');
      linked(session);
    } catch {
      join.current = naisho!.joinDeviceLink();
      setStage('code');
      setError('Linking did not work. Create a new code on your other device and try again.');
    }
  };

  return (
    <Shell title="Link this device" lead="Your account lives on another device. There, open Settings → Devices → Link a new device, then scan its code here or paste it.">
      {stage === 'code' && <CodeInput prefix="naisho-link:" onCode={submitCode} error={error} />}
      {stage === 'checking' && <Spinner />}
      {stage === 'compare' && (
        <div className="flex flex-col items-center gap-4 text-center">
          <p className="text-bone-dim">Check that your other device shows the same number, then confirm there.</p>
          <p data-testid="link-confirmation" className="font-mono text-4xl tracking-[0.3em] text-bone">
            {confirmation}
          </p>
          {progress > 0 ? (
            <progress className="w-full accent-verdigris" value={progress} max={1} aria-label="Transferring" />
          ) : (
            <Spinner label="Waiting for your other device" />
          )}
        </div>
      )}
      <Button variant="quiet" className="mt-auto" onClick={() => void logout()}>
        Cancel
      </Button>
    </Shell>
  );
}
