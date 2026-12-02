// SPDX-License-Identifier: AGPL-3.0-or-later
//
// In-person trust exchange (spec §11): show my code, take theirs, compare the safety code, confirm.

import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import type { Contact, TrustExchange } from '@naisho/crypto/facade';
import { useNaisho } from '../core/app';
import { errorCode } from '../core/errors';
import { cleanName } from '../core/text';
import { CodeInput, CodeShare, SafetyCode } from '../components/Codes';
import { Button, ErrorLine, Field, Section, Spinner, TopBar } from '../components/ui';

type Stage = { kind: 'loading' } | { kind: 'exchange' } | { kind: 'compare'; safetyCode: string } | { kind: 'waiting' } | { kind: 'done'; contact: Contact } | { kind: 'failed'; mismatch?: boolean };

export function Trust() {
  const naisho = useNaisho();
  const navigate = useNavigate();
  const exchange = useRef<TrustExchange | null>(null);
  const [stage, setStage] = useState<Stage>({ kind: 'loading' });
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let live = true;
    naisho.startTrustExchange().then(
      (x) => {
        if (!live) return x.cancel();
        exchange.current = x;
        setStage({ kind: 'exchange' });
      },
      () => live && setStage({ kind: 'failed' }),
    );
    return () => {
      live = false;
      exchange.current?.cancel();
      exchange.current = null;
    };
  }, [naisho, attempt]);

  const restart = () => {
    setError(null);
    setName('');
    setStage({ kind: 'loading' });
    setAttempt((a) => a + 1);
  };

  const theirs = async (text: string) => {
    setError(null);
    try {
      const { safetyCode } = await exchange.current!.acceptTheirCode(text);
      setStage({ kind: 'compare', safetyCode });
    } catch {
      setError('This code did not work. Ask them to show it again.');
    }
  };

  const confirm = async () => {
    setStage({ kind: 'waiting' });
    try {
      const contact = await exchange.current!.confirm(name.trim() || undefined);
      setStage({ kind: 'done', contact });
    } catch (e) {
      setStage({ kind: 'failed', mismatch: errorCode(e) === 'trust-mismatch' });
    }
  };

  return (
    <>
      <TopBar title="Trust someone" />
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-4">
        {stage.kind === 'loading' && <Spinner />}
        {stage.kind === 'exchange' && exchange.current && (
          <>
            <p className="text-[0.95rem] leading-relaxed text-bone-dim">
              Meet in person. Each of you shows this screen; scan each other’s code (or exchange the text), then compare the safety code.
            </p>
            <Section title="Your code">
              <CodeShare code={exchange.current.myCode} label="Let them scan this." />
            </Section>
            <Section title="Their code">
              <CodeInput prefix="naisho-trust:" onCode={theirs} error={error} submitLabel="Use their code" />
            </Section>
          </>
        )}
        {stage.kind === 'compare' && (
          <Section title="Compare the safety code">
            <p className="mb-5 text-[0.95rem] leading-relaxed text-bone-dim">
              Their screen shows a code too. Read it out to each other. Confirm only if <strong className="text-bone">every group</strong> matches.
            </p>
            <SafetyCode code={stage.safetyCode} />
            <div className="mt-6 flex flex-col gap-4">
              <Field label="Name for them (optional)" value={name} onChange={(e) => setName(e.target.value)} hint="Only on your devices. Otherwise you see the name they chose." />
              <Button onClick={confirm}>They match — trust</Button>
              <Button variant="ghost" onClick={restart}>
                They differ — cancel
              </Button>
            </div>
          </Section>
        )}
        {stage.kind === 'waiting' && <Spinner label="Waiting for them to confirm" />}
        {stage.kind === 'done' && (
          <Section title="Trusted">
            <p className="text-bone">
              You and <strong>{cleanName(stage.contact.displayName)}</strong> now trust each other.
            </p>
            <div className="mt-4 flex flex-col gap-3">
              <Button onClick={async () => navigate(`/chat/${encodeURIComponent(await naisho.openDirectChat(stage.contact.id))}`)}>Start a chat</Button>
              <Button variant="ghost" onClick={restart}>
                Trust someone else
              </Button>
            </div>
          </Section>
        )}
        {stage.kind === 'failed' && (
          <Section title="Not finished">
            <ErrorLine>{stage.mismatch ? 'The codes don’t match. Start again, in person.' : 'The exchange did not complete. Nothing was saved. Start again together.'}</ErrorLine>
            <Button className="mt-4" onClick={restart}>
              Start again
            </Button>
          </Section>
        )}
      </div>
    </>
  );
}
