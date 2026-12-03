// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Administration (spec §13): invites, accounts by random id, instance settings. Admins never see content, names or
// who talks to whom — there is nothing like that to show.

import { useEffect, useState, type FormEvent } from 'react';
import { Link, Navigate } from 'react-router';
import type { AdminAccount, AdminInvite, AdminSettings } from '@naisho/crypto/facade';
import { useNaisho, useSession } from '../core/app';
import { useLive } from '../core/useLive';
import { CodeShare } from '../components/Codes';
import { ConfirmDialog } from '../components/Dialog';
import { Button, ErrorLine, Field, formatBytes, Section, TopBar } from '../components/ui';

const MiB = 1024 * 1024;

export function Admin() {
  const session = useSession();
  if (!session.isAdmin) return <Navigate to="/settings" replace />;
  return (
    <>
      <TopBar title="Administration" back="/settings" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        <Invites />
        <Accounts />
        <InstanceSettings />
      </div>
    </>
  );
}

function Invites() {
  const naisho = useNaisho();
  const { data: invites, reload } = useLive((n) => n.admin.invites(), []);
  const [hours, setHours] = useState(48);
  const [withTrust, setWithTrust] = useState(true);
  const [fresh, setFresh] = useState<AdminInvite | null>(null);
  const [revoking, setRevoking] = useState<AdminInvite | null>(null);
  const [error, setError] = useState(false);

  const create = async () => {
    setError(false);
    try {
      setFresh(await naisho.admin.createInvite(hours, { trust: withTrust }));
      reload();
    } catch {
      setError(true);
    }
  };

  return (
    <Section title="Invites">
      {fresh ? (
        <div className="flex flex-col gap-4">
          <CodeShare
            code={{ text: fresh.code, expiresAt: fresh.expiresAt }}
            label={
              fresh.trust
                ? 'Let them scan this. Once their account is made, their screen shows a code for you: scan it to trust each other.'
                : 'One use. Give it to one person, in person if you can.'
            }
          />
          {fresh.trust && (
            <Link to={`/trust/invite/${encodeURIComponent(fresh.inviteId)}`} className="flex min-h-11 items-center justify-center rounded-md bg-verdigris px-4 font-medium text-oil">
              Scan their answer
            </Link>
          )}
          <Button variant="ghost" onClick={() => setFresh(null)}>
            Done
          </Button>
        </div>
      ) : (
        <div className="flex flex-col gap-3">
        <div className="flex items-end gap-3">
          <label className="flex flex-1 flex-col gap-1.5 text-sm font-medium text-bone-dim">
            Valid for
            <select value={hours} onChange={(e) => setHours(Number(e.target.value))} className="min-h-11 rounded-md border border-sinew bg-oil-3 px-3 text-bone">
              {[1, 6, 24, 48, 72, 168].map((h) => (
                <option key={h} value={h}>
                  {h < 24 ? `${h} hour${h > 1 ? 's' : ''}` : `${h / 24} day${h > 24 ? 's' : ''}`}
                </option>
              ))}
            </select>
          </label>
          <Button onClick={create}>Create invite</Button>
        </div>
          <label className="flex min-h-11 items-start gap-3 text-sm leading-relaxed text-bone">
            <input type="checkbox" className="mt-0.5 h-5 w-5 shrink-0 accent-verdigris" checked={withTrust} onChange={(e) => setWithTrust(e.target.checked)} />
            <span>
              Also trust this person (they are with me)
              <span className="block text-xs text-bone-faint">You compare a safety code with them right after they join. Only for someone next to you.</span>
            </span>
          </label>
        </div>
      )}
      {error && <ErrorLine>No invite was created.</ErrorLine>}
      <ul className="mt-4 flex flex-col gap-2">
        {invites?.map((i) => {
          const expired = i.expiresAt < Date.now();
          return (
            <li key={i.inviteId} className="flex items-center gap-3 rounded-md border border-sinew px-3 py-2">
              <span className="flex-1 text-sm">
                <span className="font-mono text-bone">{i.inviteId}</span>
                <span className="block text-xs text-bone-faint">
                  {i.used ? 'used' : expired ? 'expired' : `open until ${new Date(i.expiresAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}`}
                </span>
              </span>
              {i.trust && !expired && (
                <Link to={`/trust/invite/${encodeURIComponent(i.inviteId)}`} className="px-2 text-sm text-verdigris-bright underline">
                  Scan their answer
                </Link>
              )}
              {!i.used && !expired && (
                <Button variant="quiet" className="min-h-9 px-2 text-sm" onClick={() => setRevoking(i)}>
                  Revoke
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {revoking && (
        <ConfirmDialog
          title="Revoke this invite?"
          confirmLabel="Revoke"
          onCancel={() => setRevoking(null)}
          onConfirm={async () => {
            await naisho.admin.revokeInvite(revoking.inviteId);
            setRevoking(null);
            reload();
          }}
        >
          <p className="text-bone-dim">Nobody can register with it afterwards.</p>
        </ConfirmDialog>
      )}
    </Section>
  );
}

function Accounts() {
  const naisho = useNaisho();
  const { data: accounts, reload } = useLive((n) => n.admin.accounts(), []);
  const [deleting, setDeleting] = useState<AdminAccount | null>(null);
  const [quotaFor, setQuotaFor] = useState<string | null>(null);
  const [quotaMb, setQuotaMb] = useState('');

  const update = async (id: string, change: { disabled?: boolean; quotaBytes?: number }) => {
    await naisho.admin.updateAccount(id, change);
    reload();
  };

  return (
    <Section title="Accounts">
      <p className="mb-3 text-xs leading-relaxed text-bone-faint">Accounts are random ids. Names, contacts and content are not known to the server.</p>
      <ul className="flex flex-col gap-2">
        {accounts?.map((a) => (
          <li key={a.accountId} className={`rounded-md border px-3 py-2.5 ${a.disabled ? 'border-dashed border-sinew opacity-70' : 'border-sinew'}`}>
            <div className="flex items-baseline gap-2">
              <span className="font-mono text-sm text-bone">{a.accountId}</span>
              {a.isAdmin && <span className="rounded-sm bg-verdigris/20 px-1.5 text-[0.7rem] uppercase tracking-wider text-verdigris-bright">admin</span>}
              {a.disabled && <span className="rounded-sm bg-flesh/20 px-1.5 text-[0.7rem] uppercase tracking-wider text-flesh">disabled</span>}
            </div>
            <div className="mt-1 text-xs text-bone-faint">
              {formatBytes(a.usageBytes)} of {formatBytes(a.quotaBytes)} · {a.devices} device{a.devices === 1 ? '' : 's'} · since{' '}
              {new Date(a.createdAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}
            </div>
            {quotaFor === a.accountId ? (
              <form
                className="mt-2 flex items-end gap-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  const mb = Number(quotaMb);
                  if (!Number.isFinite(mb) || mb <= 0) return;
                  await update(a.accountId, { quotaBytes: Math.round(mb * MiB) });
                  setQuotaFor(null);
                }}
              >
                <div className="flex-1">
                  <Field label="Quota (MB)" type="number" min={1} inputMode="numeric" value={quotaMb} onChange={(e) => setQuotaMb(e.target.value)} />
                </div>
                <Button type="submit">Save</Button>
                <Button variant="quiet" onClick={() => setQuotaFor(null)}>
                  Cancel
                </Button>
              </form>
            ) : (
              !a.isAdmin && (
                <div className="mt-2 flex flex-wrap gap-1">
                  <Button variant="quiet" className="min-h-9 px-2 text-sm" onClick={() => void update(a.accountId, { disabled: !a.disabled })}>
                    {a.disabled ? 'Enable' : 'Disable'}
                  </Button>
                  <Button
                    variant="quiet"
                    className="min-h-9 px-2 text-sm"
                    onClick={() => {
                      setQuotaFor(a.accountId);
                      setQuotaMb(String(Math.round(a.quotaBytes / MiB)));
                    }}
                  >
                    Quota
                  </Button>
                  <Button variant="quiet" className="min-h-9 px-2 text-sm text-flesh" onClick={() => setDeleting(a)}>
                    Delete
                  </Button>
                </div>
              )
            )}
          </li>
        ))}
      </ul>
      {deleting && (
        <ConfirmDialog
          title="Delete this account?"
          confirmLabel="Delete account"
          tone="danger"
          onCancel={() => setDeleting(null)}
          onConfirm={async () => {
            await naisho.admin.deleteAccount(deleting.accountId);
            setDeleting(null);
            reload();
          }}
        >
          <p className="text-bone-dim">
            <span className="font-mono text-bone">{deleting.accountId}</span> is removed with its keys, devices and files. This is account removal, not the user’s
            Jericho; it cannot be undone.
          </p>
        </ConfirmDialog>
      )}
    </Section>
  );
}

type SettingsForm = Record<keyof AdminSettings, string>;

const fields: { key: keyof AdminSettings; label: string; unit: number; hint?: string }[] = [
  { key: 'messageRetentionDays', label: 'Keep messages for (days)', unit: 1 },
  { key: 'attachmentRetentionDays', label: 'Keep files for (days)', unit: 1, hint: 'Lowering a retention value also deletes what is already older.' },
  { key: 'defaultQuotaBytes', label: 'Default quota per account (MB)', unit: MiB },
  { key: 'instanceCapBytes', label: 'Storage cap for the instance (MB)', unit: MiB },
  { key: 'maxFileBytes', label: 'Largest file (MB)', unit: MiB },
  { key: 'maxAccounts', label: 'Most accounts', unit: 1 },
  { key: 'maxGroupMembers', label: 'Most members per group', unit: 1 },
];

function InstanceSettings() {
  const naisho = useNaisho();
  const [form, setForm] = useState<SettingsForm | null>(null);
  const [state, setState] = useState<'idle' | 'saved' | 'error'>('idle');
  useEffect(() => {
    naisho.admin.settings().then((s) => setForm(Object.fromEntries(fields.map((f) => [f.key, String(Math.round(s[f.key] / f.unit))])) as SettingsForm));
  }, [naisho]);

  if (!form) return null;
  const parsed = Object.fromEntries(fields.map((f) => [f.key, Math.round(Number(form[f.key]) * f.unit)])) as unknown as AdminSettings;
  const valid = fields.every((f) => Number.isInteger(Number(form[f.key])) && Number(form[f.key]) >= 1);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    try {
      await naisho.admin.updateSettings(parsed);
      setState('saved');
    } catch {
      setState('error');
    }
  };

  return (
    <Section title="Instance settings">
      <form className="flex flex-col gap-3" onSubmit={submit}>
        {fields.map((f) => (
          <Field
            key={f.key}
            label={f.label}
            type="number"
            min={1}
            inputMode="numeric"
            value={form[f.key]}
            hint={f.hint}
            onChange={(e) => {
              setForm({ ...form, [f.key]: e.target.value });
              setState('idle');
            }}
          />
        ))}
        {!valid && <ErrorLine>Every value must be a whole number of at least 1.</ErrorLine>}
        {state === 'error' && <ErrorLine>The settings were not saved.</ErrorLine>}
        <Button type="submit" disabled={!valid}>
          {state === 'saved' ? 'Saved' : 'Save settings'}
        </Button>
      </form>
    </Section>
  );
}
