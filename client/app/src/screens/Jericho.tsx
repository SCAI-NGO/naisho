// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The Jericho Option (brief §4.7, spec §8). Calm, explicit, unmistakable: entering this password destroys the
// account for good. No decoy, no undo. Every destructive step requires typing a phrase.

import { useState, type FormEvent } from 'react';
import { useApp, useNaisho } from '../core/app';
import { useLive } from '../core/useLive';
import { PasswordDialog } from '../components/Dialog';
import { errorCode } from '../core/errors';
import { Button, ErrorLine, Field, Section, Spinner, TopBar } from '../components/ui';

export const JERICHO_PHRASE = 'destroy everything';
export const DESTROY_PHRASE = 'destroy my account now';
const DESTROY_ATTEMPTS = 3;
const RETRY_PAUSE_MS = 400;

const matches = (typed: string, phrase: string) => typed.trim().toLowerCase() === phrase;

function Consequences() {
  return (
    <ul className="flex flex-col gap-2.5 text-[0.95rem] leading-relaxed text-bone">
      <li className="flex gap-3">
        <Dot />
        Your account and all its messages are destroyed — on this device, on every other device of yours, and on the server.
      </li>
      <li className="flex gap-3">
        <Dot />
        Your contacts lose access to everything you ever sent them.
      </li>
      <li className="flex gap-3">
        <Dot />
        Afterwards this device looks as if Naisho had just been installed.
      </li>
      <li className="flex gap-3">
        <Dot />
        There is no decoy account and no way back. Nobody can undo it — not you, not the administrator.
      </li>
    </ul>
  );
}

function Dot() {
  return <span aria-hidden="true" className="mt-2.5 h-1.5 w-1.5 shrink-0 rounded-full bg-signal" />;
}

export function Jericho() {
  const naisho = useNaisho();
  const { becomeFresh } = useApp();
  const { data: has, reload } = useLive((n) => n.hasDuressPassword(), []);
  const [replacing, setReplacing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [destroyFailed, setDestroyFailed] = useState(false);

  // The device is shown as fresh only once the wipe really happened; a failed attempt is retried, then reported. A
  // wrong password is not retried: the dialog says so and stays open. Resolves false when it finally failed.
  const destroy = async (password: string): Promise<boolean> => {
    setDestroyFailed(false);
    for (let attempt = 0; attempt < DESTROY_ATTEMPTS; attempt++) {
      try {
        await naisho.destroyAccount(password);
        becomeFresh();
        return true;
      } catch (e) {
        const code = errorCode(e);
        if (code === 'wrong-password') throw e;
        if (code === 'wiped') {
          // The Jericho password itself: the core already destroyed everything.
          becomeFresh();
          return true;
        }
        await new Promise((r) => setTimeout(r, RETRY_PAUSE_MS));
      }
    }
    setDestroyFailed(true);
    return false;
  };

  return (
    <>
      <TopBar title="Jericho" back="/settings" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        <Section title="The Jericho password" tone="danger">
          <p className="mb-4 text-[0.95rem] leading-relaxed text-bone-dim">
            You can set a second password. If you ever enter it at login — on any of your devices, for example because someone forces you to open the app — the
            following happens at once, and <strong className="text-bone">irreversibly</strong>:
          </p>
          <Consequences />
          <p className="mt-4 text-sm leading-relaxed text-bone-dim">
            While it happens, the screen shows the same waiting sign as every login. Choose a password you can type calmly and that is unlike your real one.
          </p>
        </Section>

        {has === null ? (
          <Spinner />
        ) : has && !replacing ? (
          <Section title="Status">
            <p className="text-bone">A Jericho password is set.</p>
            <div className="mt-4 flex flex-wrap gap-3">
              <Button variant="ghost" onClick={() => setReplacing(true)}>
                Replace it
              </Button>
              <Button variant="ghost" onClick={() => setRemoving(true)}>
                Remove it
              </Button>
            </div>
          </Section>
        ) : (
          <SetJericho
            onDone={() => {
              setReplacing(false);
              reload();
            }}
          />
        )}

        <DestroyNow onDestroy={destroy} failed={destroyFailed} />
      </div>
      {removing && (
        <PasswordDialog
          title="Remove the Jericho password?"
          confirmLabel="Remove"
          failure="It was not removed. Try again."
          onCancel={() => setRemoving(false)}
          onSubmit={async (password) => {
            await naisho.removeDuressPassword(password);
            setRemoving(false);
            reload();
          }}
        >
          <p className="text-bone-dim">Entering it at login will then simply fail, like any wrong password. Confirm with your real password.</p>
        </PasswordDialog>
      )}
    </>
  );
}

function SetJericho({ onDone }: { onDone: () => void }) {
  const naisho = useNaisho();
  const [current, setCurrent] = useState('');
  const [jericho, setJericho] = useState('');
  const [repeat, setRepeat] = useState('');
  const [phrase, setPhrase] = useState('');
  const [state, setState] = useState<'idle' | 'busy' | 'error'>('idle');

  const problem = jericho && jericho === current ? 'It must differ from your real password.' : repeat && repeat !== jericho ? 'The passwords differ.' : null;
  const ready = current && jericho.length >= 8 && jericho === repeat && jericho !== current && matches(phrase, JERICHO_PHRASE);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setState('busy');
    try {
      await naisho.setDuressPassword(current, jericho);
      onDone();
    } catch {
      setState('error');
    }
  };

  return (
    <Section title="Set the Jericho password" tone="danger">
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <Field label="Your current password" type="password" value={current} onChange={(e) => setCurrent(e.target.value)} />
        <Field label="Jericho password" type="password" value={jericho} onChange={(e) => setJericho(e.target.value)} hint="At least 8 characters." />
        <Field label="Repeat Jericho password" type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
        <Field
          label={`To confirm, type “${JERICHO_PHRASE}”`}
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          hint="Entering the Jericho password at login destroys your account and all its messages on every device and on the server. It cannot be undone."
        />
        {problem && <ErrorLine>{problem}</ErrorLine>}
        {state === 'error' && <ErrorLine>It was not set. Check your current password.</ErrorLine>}
        <Button type="submit" variant="danger" disabled={!ready || state === 'busy'}>
          Set Jericho password
        </Button>
      </form>
    </Section>
  );
}

function DestroyNow({ onDestroy, failed }: { onDestroy: (password: string) => Promise<boolean>; failed: boolean }) {
  const [phrase, setPhrase] = useState('');
  const [asking, setAsking] = useState(false);
  return (
    <Section title="Destroy my account now" tone="danger">
      <p className="mb-4 text-[0.95rem] leading-relaxed text-bone-dim">The same as entering the Jericho password: everything listed above happens now.</p>
      <Field label={`To confirm, type “${DESTROY_PHRASE}”`} value={phrase} onChange={(e) => setPhrase(e.target.value)} />
      {failed && (
        <div className="mt-4">
          <ErrorLine>
            Your account could not be destroyed completely. Nothing is shown as gone until it is. Try again; if it keeps failing, uninstall Naisho from
            this device.
          </ErrorLine>
        </div>
      )}
      <Button variant="danger" className="mt-4 w-full" disabled={!matches(phrase, DESTROY_PHRASE)} onClick={() => setAsking(true)}>
        Destroy my account
      </Button>
      {asking && (
        <PasswordDialog
          title="Destroy your account?"
          confirmLabel="Destroy it"
          tone="danger"
          onCancel={() => setAsking(false)}
          onSubmit={async (password) => {
            if (!(await onDestroy(password))) setAsking(false);
          }}
        >
          <p className="text-bone">This is the last step. It cannot be undone.</p>
        </PasswordDialog>
      )}
    </Section>
  );
}
