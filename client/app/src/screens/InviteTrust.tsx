// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Invite and trust in one (additions spec B), for someone next to you: they scan the invite, choose a password, show
// their code back, and both compare the safety code. The inviter's side takes the answer (InviteAnswer); the
// invitee's side shows it right after registering (InviteeFinish).

import { useEffect, useRef, useState } from 'react';
import { Navigate, useNavigate, useParams } from 'react-router';
import type { InviteeTrust, TrustExchange } from '@naisho/crypto/facade';
import { useNaisho } from '../core/app';
import { errorCode } from '../core/errors';
import { CodeInput, CodeShare, SafetyCode } from '../components/Codes';
import { Button, ErrorLine, Field, Section, Spinner, TopBar } from '../components/ui';

const MISMATCH = 'The codes don’t match. Start again, in person.';

/** Compare, confirm, and open the 1:1 chat. Shared by both sides. */
function Compare({ safetyCode, onConfirm, onDiffer, nameField }: { safetyCode: string; onConfirm: (name?: string) => void; onDiffer: () => void; nameField: boolean }) {
  const [name, setName] = useState('');
  return (
    <Section title="Compare the safety code">
      <p className="mb-5 text-[0.95rem] leading-relaxed text-bone-dim">
        The other screen shows a code too. Read it out to each other. Confirm only if <strong className="text-bone">every group</strong> matches.
      </p>
      <SafetyCode code={safetyCode} />
      <div className="mt-6 flex flex-col gap-4">
        {nameField && <Field label="Name for them (optional)" value={name} onChange={(e) => setName(e.target.value)} hint="Only on your devices. Otherwise you see the name they chose." />}
        <Button onClick={() => onConfirm(name.trim() || undefined)}>They match — trust</Button>
        <Button variant="ghost" onClick={onDiffer}>
          They differ — cancel
        </Button>
      </div>
    </Section>
  );
}

/** The inviter scans the invitee's answer to a pending invite with trust. */
export function InviteAnswer() {
  const { inviteId = '' } = useParams();
  const naisho = useNaisho();
  const navigate = useNavigate();
  const exchange = useRef<TrustExchange | null>(null);
  const [stage, setStage] = useState<'loading' | 'scan' | 'compare' | 'waiting' | 'gone' | 'failed'>('loading');
  const [safety, setSafety] = useState('');
  const [contactId, setContactId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [failure, setFailure] = useState('');

  useEffect(() => {
    let live = true;
    naisho.resumeInviteTrust(decodeURIComponent(inviteId)).then(
      (x) => {
        if (!live) return x.cancel();
        exchange.current = x;
        setStage('scan');
      },
      () => live && setStage('gone'),
    );
    return () => {
      live = false;
      exchange.current?.cancel();
      exchange.current = null;
    };
  }, [naisho, inviteId]);

  const theirs = async (text: string) => {
    setError(null);
    try {
      const r = await exchange.current!.acceptTheirCode(text);
      setSafety(r.safetyCode);
      setContactId(r.contactId);
      setStage('compare');
    } catch (e) {
      setError(errorCode(e) === 'not-invite-answer' ? 'This is not the answer to your invitation. Ask them to show the code on their screen again.' : 'This code did not work. Ask them to show it again.');
    }
  };

  const confirm = async (name?: string) => {
    setStage('waiting');
    try {
      await exchange.current!.confirm(name);
      navigate(`/chat/${encodeURIComponent(await naisho.openDirectChat(contactId))}`, { replace: true });
    } catch (e) {
      setFailure(errorCode(e) === 'trust-mismatch' ? MISMATCH : 'The exchange did not complete. Start again together, in person.');
      setStage('failed');
    }
  };

  return (
    <>
      <TopBar title="Finish the invitation" back="/contacts" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        {stage === 'loading' && <Spinner />}
        {stage === 'scan' && (
          <Section title="Their code">
            <p className="mb-4 text-[0.95rem] leading-relaxed text-bone-dim">Once their account is made, their screen says “Show this to finish”. Scan that code, or paste it.</p>
            <CodeInput prefix="naisho-trust:" onCode={theirs} error={error} submitLabel="Use their code" />
          </Section>
        )}
        {stage === 'compare' && <Compare safetyCode={safety} nameField onConfirm={confirm} onDiffer={() => navigate('/trust', { replace: true })} />}
        {stage === 'waiting' && <Spinner label="Waiting for them to confirm" />}
        {stage === 'gone' && (
          <Section title="Nothing to finish">
            <p className="text-bone-dim">This invitation no longer waits for an answer. To trust them, meet and use Trust together.</p>
          </Section>
        )}
        {stage === 'failed' && (
          <Section title="Not finished">
            <ErrorLine>{failure}</ErrorLine>
            <Button className="mt-4" onClick={() => navigate('/trust', { replace: true })}>
              Trust in person
            </Button>
          </Section>
        )}
      </div>
    </>
  );
}

/** Right after registering with an invite that carried the inviter's trust code: show this, compare, confirm. */
export function InviteeFinish() {
  const naisho = useNaisho();
  const navigate = useNavigate();
  const [pending, setPending] = useState<InviteeTrust | null | undefined>(undefined);
  const [stage, setStage] = useState<'show' | 'waiting' | 'failed'>('show');
  const [failure, setFailure] = useState('');

  useEffect(() => {
    let live = true;
    naisho.pendingInviteeTrust().then(
      (t) => live && setPending(t),
      () => live && setPending(null),
    );
    return () => void (live = false);
  }, [naisho]);

  if (pending === undefined) return <Spinner />;
  if (pending === null) return <Navigate to="/" replace />;

  const confirm = async () => {
    setStage('waiting');
    try {
      const contact = await pending.confirm();
      navigate(`/chat/${encodeURIComponent(await naisho.openDirectChat(contact.id))}`, { replace: true });
    } catch (e) {
      setFailure(errorCode(e) === 'trust-mismatch' ? MISMATCH : 'The exchange did not complete. Start again together, in person.');
      setStage('failed');
    }
  };

  return (
    <>
      <TopBar title="Almost there" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        {stage === 'show' && (
          <>
            <Section title="Show this to finish">
              <p className="mb-4 text-[0.95rem] leading-relaxed text-bone-dim">
                Show this to the person who invited you. They scan it; then you both see the same safety code.
              </p>
              <CodeShare code={{ text: pending.myCode.text }} label="Let them scan this." />
            </Section>
            <Compare
              safetyCode={pending.safetyCode}
              nameField={false}
              onConfirm={() => void confirm()}
              onDiffer={async () => {
                await pending.dismiss().catch(() => undefined);
                navigate('/trust', { replace: true });
              }}
            />
            <Button variant="quiet" onClick={() => navigate('/', { replace: true })}>
              Not now
            </Button>
          </>
        )}
        {stage === 'waiting' && <Spinner label="Waiting for them to confirm" />}
        {stage === 'failed' && (
          <Section title="Not finished">
            <ErrorLine>{failure}</ErrorLine>
            <Button className="mt-4" onClick={() => navigate('/trust', { replace: true })}>
              Trust in person
            </Button>
          </Section>
        )}
      </div>
    </>
  );
}
