// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Settings → Privacy (0.2.0 spec §2): read receipts and typing indicators, both off by default and reciprocal.

import { useEffect, useState } from 'react';
import { useNaisho } from '../core/app';
import { ErrorLine, Section } from './ui';

type Privacy = { readReceipts: boolean; typingIndicators: boolean };

export function PrivacySettings() {
  const naisho = useNaisho();
  const [p, setP] = useState<Privacy | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    naisho.privacy().then(setP, () => setError('The privacy settings could not be loaded.'));
  }, [naisho]);
  const set = async (change: Partial<Privacy>) => {
    if (!p) return;
    const before = p;
    setP({ ...p, ...change });
    setError(null);
    try {
      await naisho.setPrivacy(change);
    } catch {
      setP(before);
      setError('The setting was not saved.');
    }
  };
  return (
    <Section title="Privacy">
      <div className="flex flex-col gap-4">
        <Switch
          label="Read receipts"
          hint="Others see when you have read their messages, and you see when they have read yours. Off: neither."
          checked={!!p?.readReceipts}
          disabled={!p}
          onChange={(v) => void set({ readReceipts: v })}
        />
        <Switch
          label="Typing indicator"
          hint="Others see when you are typing, and you see when they are. Off: neither."
          checked={!!p?.typingIndicators}
          disabled={!p}
          onChange={(v) => void set({ typingIndicators: v })}
        />
        <p className="text-xs leading-relaxed text-bone-faint">
          Both are sent end-to-end encrypted, like messages. The server still sees that your account sent something to the chat when you read or type, never what.
          The setting applies on all your devices.
        </p>
        {error && <ErrorLine>{error}</ErrorLine>}
      </div>
    </Section>
  );
}

function Switch({ label, hint, checked, disabled, onChange }: { label: string; hint: string; checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-start justify-between gap-4">
      <span>
        <span className="block text-bone">{label}</span>
        <span className="block text-sm leading-relaxed text-bone-dim">{hint}</span>
      </span>
      <input
        type="checkbox"
        role="switch"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-1 h-6 w-11 shrink-0 cursor-pointer appearance-none rounded-full border border-sinew bg-oil-3 transition-colors before:block before:h-5 before:w-5 before:translate-x-0 before:rounded-full before:bg-bone-dim before:transition-transform checked:border-verdigris checked:bg-verdigris/40 checked:before:translate-x-5 checked:before:bg-bone disabled:opacity-50"
      />
    </label>
  );
}
