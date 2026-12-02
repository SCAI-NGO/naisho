// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import type { Contact } from '@naisho/crypto/facade';
import { useNaisho, useSession } from '../core/app';
import { useLive } from '../core/useLive';
import { contactLabels } from '../core/text';
import { ConfirmDialog } from '../components/Dialog';
import { SafetyCode } from '../components/Codes';
import { EmptyState } from '../components/Ornaments';
import { Button, Field, TopBar } from '../components/ui';

export function Contacts() {
  const naisho = useNaisho();
  const navigate = useNavigate();
  const { data: contacts } = useLive((n) => n.contacts(), ['contacts-changed']);
  const [open, setOpen] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Contact | null>(null);
  const [busy, setBusy] = useState(false);
  const labels = useMemo(() => contactLabels(contacts ?? []), [contacts]);
  const label = (c: Contact) => labels.get(c.id) ?? '?';
  const trusted = contacts?.filter((c) => c.state !== 'revoked') ?? [];
  const revoked = contacts?.filter((c) => c.state === 'revoked') ?? [];

  return (
    <>
      <TopBar title="Contacts" />
      <PendingInvites />
      {contacts && trusted.length === 0 && (
        <EmptyState title="Nobody trusted yet">
          Trust is made in person. Open <Link to="/trust" className="text-verdigris-bright underline">Trust</Link> together.
        </EmptyState>
      )}
      <ul className="divide-y divide-sinew/70">
        {trusted.map((c) => (
          <li key={c.id} className="px-4 py-3">
            <button type="button" className="flex w-full items-center gap-3 text-left" onClick={() => setOpen(open === c.id ? null : c.id)} aria-expanded={open === c.id}>
              <span className="grid h-10 w-10 place-items-center rounded-full border border-sinew bg-oil-2 font-display text-bone-dim">{label(c).slice(0, 1).toUpperCase()}</span>
              <span className="flex-1">
                <span className="block text-bone">{label(c)}</span>
                <span className="text-xs text-bone-faint">{c.state === 'pending' ? 'Waiting for confirmation' : `Trusted since ${new Date(c.trustedAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'long' })}`}</span>
              </span>
            </button>
            {open === c.id && (
              <div className="mt-4 flex flex-col gap-4 pl-13">
                <div>
                  <p className="mb-2 text-xs uppercase tracking-[0.16em] text-bone-faint">Safety code</p>
                  <SafetyCode code={c.safetyCode} />
                </div>
                <div className="flex flex-wrap gap-3">
                  <Button onClick={async () => navigate(`/chat/${encodeURIComponent(await naisho.openDirectChat(c.id))}`)} disabled={c.state !== 'trusted'}>
                    Message
                  </Button>
                  <Button variant="ghost" onClick={() => setRevoking(c)}>
                    Revoke trust
                  </Button>
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>
      {revoked.length > 0 && (
        <div className="px-4 pt-6">
          <p className="mb-2 text-xs uppercase tracking-[0.16em] text-bone-faint">No longer trusted</p>
          <ul className="flex flex-col gap-1 text-sm text-bone-faint">
            {revoked.map((c) => (
              <li key={c.id}>{label(c)}</li>
            ))}
          </ul>
        </div>
      )}
      {revoking && (
        <ConfirmDialog
          title={`Revoke trust in ${label(revoking)}?`}
          confirmLabel="Revoke trust"
          tone="danger"
          busy={busy}
          onCancel={() => setRevoking(null)}
          onConfirm={async () => {
            setBusy(true);
            try {
              await naisho.revokeTrust(revoking.id);
            } finally {
              setBusy(false);
              setRevoking(null);
              setOpen(null);
            }
          }}
        >
          <p className="text-bone-dim">
            They lose access to everything you ever sent them, at once, and your chat with them ends. To trust each other again you have to meet in person.
          </p>
        </ConfirmDialog>
      )}
    </>
  );
}

/** Admins: invitations that still wait for the invitee's answer code (additions spec B). */
function PendingInvites() {
  const session = useSession();
  if (!session.isAdmin) return null;
  return <PendingInviteList />;
}

function PendingInviteList() {
  const { data: invites } = useLive((n) => n.admin.invites(), ['contacts-changed']);
  const pending = invites?.filter((i) => i.trust && i.expiresAt > Date.now()) ?? [];
  if (!pending.length) return null;
  return (
    <div className="border-b border-sinew px-4 py-3">
      <p className="mb-2 text-xs uppercase tracking-[0.16em] text-bone-faint">Waiting for an invitation answer</p>
      <ul className="flex flex-col gap-2">
        {pending.map((i) => (
          <li key={i.inviteId} className="flex items-center justify-between gap-3">
            <span className="text-sm text-bone-dim">
              Invitation, open until {new Date(i.expiresAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}
            </span>
            <Link to={`/trust/invite/${encodeURIComponent(i.inviteId)}`} className="text-sm text-verdigris-bright underline">
              Scan their answer
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function NewGroup() {
  const naisho = useNaisho();
  const navigate = useNavigate();
  const { data: contacts } = useLive((n) => n.contacts(), ['contacts-changed']);
  const { data: instance } = useLive((n) => n.instance(), []);
  const [name, setName] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const labels = useMemo(() => contactLabels(contacts ?? []), [contacts]);
  const trusted = contacts?.filter((c) => c.state === 'trusted') ?? [];
  const max = (instance?.limits.maxGroupMembers ?? 64) - 1;

  const toggle = (id: string) =>
    setPicked((p) => {
      const n = new Set(p);
      if (n.has(id)) n.delete(id);
      else if (n.size < max) n.add(id);
      return n;
    });

  return (
    <>
      <TopBar title="New group" back="/" />
      <form
        className="mx-auto flex max-w-xl flex-col gap-5 p-4"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!name.trim() || picked.size === 0) return;
          setBusy(true);
          const id = await naisho.createGroup(name.trim(), [...picked]);
          navigate(`/chat/${encodeURIComponent(id)}`, { replace: true });
        }}
      >
        <Field label="Group name" value={name} onChange={(e) => setName(e.target.value)} hint="Encrypted; only members see it." />
        <fieldset className="flex flex-col gap-1">
          <legend className="mb-2 text-sm font-medium text-bone-dim">People</legend>
          {trusted.length === 0 && <p className="text-sm text-bone-faint">You can only add people you trust.</p>}
          {trusted.map((c) => (
            <label key={c.id} className="flex min-h-11 items-center gap-3 rounded-md px-2 hover:bg-oil-2">
              <input type="checkbox" className="h-5 w-5 accent-verdigris" checked={picked.has(c.id)} onChange={() => toggle(c.id)} />
              <span className="text-bone">{labels.get(c.id)}</span>
            </label>
          ))}
        </fieldset>
        <p className="text-sm leading-relaxed text-bone-faint">
          Each person is added only if everyone already in the group trusts them. If not, you will only learn that not everyone does — never who.
        </p>
        <Button type="submit" disabled={busy || !name.trim() || picked.size === 0}>
          Create group
        </Button>
      </form>
    </>
  );
}
