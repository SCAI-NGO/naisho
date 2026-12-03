// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import type { DeviceInfo, DeviceLinkOffer } from '@naisho/crypto/facade';
import { useApp, useNaisho, useSession } from '../core/app';
import { useLive } from '../core/useLive';
import { CodeShare } from '../components/Codes';
import { PasswordDialog } from '../components/Dialog';
import { errorCode, WRONG_PASSWORD } from '../core/errors';
import { Button, ErrorLine, Field, formatBytes, Section, TopBar } from '../components/ui';
import { Markdown } from '../markdown/Markdown';
import { NotificationsSettings } from '../components/NotificationsSettings';
import { PrivacySettings } from '../components/PrivacySettings';
import { BackupSettings } from '../components/BackupSettings';
import { InstallSettings } from '../components/InstallSettings';
import { MIN_PASSWORD } from './Onboarding';
import pkg from '../../package.json';

export function Settings() {
  const session = useSession();
  const { logout, hardwareBackedStore } = useApp();
  const [devicesRev, setDevicesRev] = useState(0);
  return (
    <>
      <TopBar title="Settings" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        <InstallSettings />
        <Profile />
        <Devices key={devicesRev} />
        <BackupSettings onChange={() => setDevicesRev((r) => r + 1)} />
        <Section title="Security">
          <div className="flex flex-col gap-3">
            <ChangePassword />
            <Link to="/settings/jericho" className="flex min-h-11 items-center justify-between rounded-md border border-signal/50 px-4 text-bone hover:border-signal">
              <span>Jericho password and account destruction</span>
              <span aria-hidden="true" className="text-signal">›</span>
            </Link>
            {!hardwareBackedStore && (
              <p className="text-xs leading-relaxed text-flesh">
                Here the device secret is sealed by the browser, not by hardware: a copy of this browser profile holds the key together with what it seals. The Android app keeps it in the Android Keystore.
              </p>
            )}
          </div>
        </Section>
        <PrivacySettings />
        <NotificationsSettings />
        <Storage />
        {session.isAdmin && (
          <Section title="Administration">
            <Link to="/admin" className="flex min-h-11 items-center justify-between rounded-md border border-sinew px-4 text-bone hover:border-bone-dim">
              <span>Invites, accounts and instance settings</span>
              <span aria-hidden="true">›</span>
            </Link>
          </Section>
        )}
        <About />
        <Button variant="ghost" onClick={() => void logout()}>
          Log out
        </Button>
      </div>
    </>
  );
}

function Profile() {
  const naisho = useNaisho();
  const [name, setName] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => {
    naisho.profile().then((p) => setName(p.displayName), () => setName(''));
  }, [naisho]);
  return (
    <Section title="Profile">
      <form
        className="flex flex-col gap-3"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!name?.trim()) return;
          await naisho.setDisplayName(name.trim());
          setSaved(true);
        }}
      >
        <Field label="Display name" value={name ?? ''} onChange={(e) => (setName(e.target.value), setSaved(false))} hint="Shown to your trusted contacts only, end-to-end encrypted." />
        <Button type="submit" variant="ghost" disabled={!name?.trim()}>
          {saved ? 'Saved' : 'Save'}
        </Button>
      </form>
    </Section>
  );
}

function Devices() {
  const naisho = useNaisho();
  const { data: devices, reload } = useLive((n) => n.devices(), []);
  const [removing, setRemoving] = useState<DeviceInfo | null>(null);
  return (
    <Section title="Devices">
      <ul className="flex flex-col gap-2">
        {devices?.map((d) => (
          <li key={d.deviceId} className="flex items-center gap-3 rounded-md border border-sinew px-3 py-2.5">
            <span className="flex-1">
              <span className="block font-mono text-sm text-bone">{d.deviceId.slice(0, 12)}</span>
              <span className="text-xs text-bone-faint">
                {d.current ? 'This device · ' : ''}
                {d.backup ? 'Backup · ' : ''}
                {d.pending ? 'Waiting to be linked' : `added ${new Date(d.createdAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}`}
              </span>
            </span>
            {!d.current && !d.backup && (
              <Button variant="quiet" className="min-h-9 px-2 text-sm" onClick={() => setRemoving(d)}>
                Remove
              </Button>
            )}
          </li>
        ))}
      </ul>
      <Link to="/settings/link" className="mt-3 flex min-h-11 items-center justify-center rounded-md bg-verdigris px-4 font-medium text-oil">
        Link a new device
      </Link>
      <p className="mt-2 text-xs leading-relaxed text-bone-faint">If you lose your only device, the account is lost with it, unless you have a backup. A second device keeps it alive.</p>
      {removing && (
        <PasswordDialog
          title="Remove this device?"
          confirmLabel="Remove"
          tone="danger"
          failure="The device was not removed completely. Try again."
          onCancel={() => setRemoving(null)}
          onSubmit={async (password) => {
            try {
              await naisho.removeDevice(removing.deviceId, password);
            } finally {
              reload();
            }
            setRemoving(null);
          }}
        >
          <p className="text-bone-dim">
            <span className="font-mono text-bone">{removing.deviceId.slice(0, 12)}</span> loses access at once. What is stored on it stays encrypted and can no longer be opened.
          </p>
        </PasswordDialog>
      )}
    </Section>
  );
}

export function LinkDevice() {
  const naisho = useNaisho();
  // State, not a ref: the offer is made in the effect, after the first render, and showing its code needs a render.
  const [offer, setOffer] = useState<DeviceLinkOffer | null>(null);
  const [stage, setStage] = useState<'show' | 'compare' | 'transfer' | 'done' | 'failed'>('show');
  const [typed, setTyped] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState(0);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const o = naisho.startDeviceLink();
    setOffer(o);
    setStage('show');
    setTyped('');
    setPassword('');
    setError(null);
    // The number is not shown here: the user types the one the new device shows (a tap on "matches" could approve a
    // device that is not theirs).
    o.waitForDevice().then(
      () => setStage('compare'),
      () => setStage((s) => (s === 'show' ? 'failed' : s)),
    );
    return () => o.cancel();
  }, [naisho, attempt]);

  const digits = typed.replace(/\D/g, '');
  const approve = async (e: FormEvent) => {
    e.preventDefault();
    if (digits.length !== 6 || !password) return;
    setStage('transfer');
    setProgress(0);
    setError(null);
    try {
      await offer!.approve(password, digits, setProgress);
      setStage('done');
    } catch (err) {
      const code = errorCode(err);
      if (code === 'wiped') return;
      setPassword('');
      if (code === 'wrong-password' || code === 'link-code-mismatch') {
        setError(code === 'wrong-password' ? WRONG_PASSWORD : 'That number is not the one on the new device. Check it and type it again.');
        setStage('compare');
      } else setStage('failed');
    }
  };

  return (
    <>
      <TopBar title="Link a new device" back="/settings" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        {stage === 'show' && offer && (
          <Section title="On the new device">
            <p className="mb-4 text-[0.95rem] leading-relaxed text-bone-dim">Install Naisho there, choose “I already have an account” and log in. Then scan this code or paste it.</p>
            <CodeShare code={offer.code} label="Valid for ten minutes, for one device." />
          </Section>
        )}
        {stage === 'compare' && (
          <Section title="Confirm">
            <form className="flex flex-col gap-4" onSubmit={approve}>
              <p className="text-[0.95rem] leading-relaxed text-bone-dim">The new device now shows a six-digit number. Type it here, with your password.</p>
              <Field
                label="Number on the new device"
                inputMode="numeric"
                maxLength={7}
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
              />
              <Field label="Your password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
              {error && <ErrorLine>{error}</ErrorLine>}
              <Button type="submit" disabled={digits.length !== 6 || !password}>
                Link it
              </Button>
              <Button variant="ghost" onClick={() => setAttempt((a) => a + 1)}>
                Cancel
              </Button>
              <p className="text-xs leading-relaxed text-bone-faint">
                Linking copies your keys, contacts and recent messages to the new device. If the number never fits, cancel: the device asking may not be yours.
              </p>
            </form>
          </Section>
        )}
        {stage === 'transfer' && (
          <Section title="Transferring">
            <progress className="w-full accent-verdigris" value={progress} max={1} aria-label="Transferring" />
          </Section>
        )}
        {stage === 'done' && (
          <Section title="Linked">
            <p className="text-bone">The new device is ready.</p>
            <Link to="/settings" className="mt-4 inline-block text-verdigris-bright underline">
              Back to settings
            </Link>
          </Section>
        )}
        {stage === 'failed' && (
          <Section title="Not linked">
            <ErrorLine>Linking did not complete. Nothing was transferred.</ErrorLine>
            <Button className="mt-4" onClick={() => setAttempt((a) => a + 1)}>
              Try again
            </Button>
          </Section>
        )}
      </div>
    </>
  );
}

function ChangePassword() {
  const naisho = useNaisho();
  const [open, setOpen] = useState(false);
  const [old, setOld] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [state, setState] = useState<'idle' | 'busy' | 'done' | 'error' | 'wrong'>('idle');
  if (!open)
    return (
      <Button variant="ghost" onClick={() => setOpen(true)}>
        Change password
      </Button>
    );
  const ok = old && next.length >= MIN_PASSWORD && next === repeat && next !== old;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ok) return;
    setState('busy');
    try {
      await naisho.changePassword(old, next);
      setState('done');
      setOld('');
      setNext('');
      setRepeat('');
    } catch (err) {
      setState(errorCode(err) === 'wrong-password' ? 'wrong' : 'error');
    }
  };
  return (
    <form className="flex flex-col gap-3 rounded-md border border-sinew p-3" onSubmit={submit}>
      <Field label="Current password" type="password" value={old} onChange={(e) => setOld(e.target.value)} />
      <Field label="New password" type="password" value={next} onChange={(e) => setNext(e.target.value)} hint={`At least ${MIN_PASSWORD} characters.`} />
      <Field label="Repeat new password" type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      {state === 'wrong' && <ErrorLine>{WRONG_PASSWORD}</ErrorLine>}
      {state === 'error' && <ErrorLine>The password was not changed. Check the current password.</ErrorLine>}
      {state === 'done' && <p className="text-sm text-verdigris-bright">Password changed on all your devices.</p>}
      <div className="flex gap-3">
        <Button type="submit" disabled={!ok || state === 'busy'}>
          {state === 'busy' ? 'Changing…' : 'Change password'}
        </Button>
        <Button variant="quiet" onClick={() => setOpen(false)}>
          Close
        </Button>
      </div>
    </form>
  );
}

function Storage() {
  const { data: usage } = useLive((n) => n.usage(), []);
  const { data: instance } = useLive((n) => n.instance(), []);
  const pct = usage && usage.quotaBytes > 0 ? Math.min(100, (usage.usageBytes / usage.quotaBytes) * 100) : 0;
  return (
    <Section title="Storage">
      {usage ? (
        <>
          <div className="h-2 overflow-hidden rounded-full bg-oil-3" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)} aria-label="Storage used">
            <div className="h-full bg-verdigris" style={{ width: `${pct}%` }} />
          </div>
          <p className="mt-2 text-sm text-bone-dim">
            {formatBytes(usage.usageBytes)} of {formatBytes(usage.quotaBytes)} used by files you sent
          </p>
        </>
      ) : (
        <p className="text-sm text-bone-faint">…</p>
      )}
      {instance && (
        <p className="mt-2 text-xs leading-relaxed text-bone-faint">
          Messages are deleted after {instance.retention.messagesDays} days and files after {instance.retention.attachmentsDays} days, everywhere.
        </p>
      )}
    </Section>
  );
}

function About() {
  return (
    <Section title="About">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-bone-faint">Version</dt>
        <dd className="font-mono text-bone">{pkg.version}</dd>
        <dt className="text-bone-faint">Licence</dt>
        <dd className="text-bone">AGPL-3.0</dd>
        <dt className="text-bone-faint">Source</dt>
        <dd className="text-bone">
          <Markdown text="[github.com/SCAI-NGO/naisho](https://github.com/SCAI-NGO/naisho)" />
        </dd>
      </dl>
      <p className="mt-3 text-xs leading-relaxed text-bone-faint">No telemetry, no analytics, nothing loaded from anywhere but your instance.</p>
    </Section>
  );
}

