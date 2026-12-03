// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Encrypted backup (0.2.0 spec §5): make one, see when the last one was made, delete it. The file goes wherever the
// user keeps files; the recovery code is shown once and never stored by the app.

import { useState } from 'react';
import type { NewBackup } from '@naisho/crypto/facade';
import { useNaisho } from '../core/app';
import { useLive } from '../core/useLive';
import { copyText, saveFile } from '../platform/native';
import { Dialog, PasswordDialog } from './Dialog';
import { Button, Section } from './ui';

const day = (at: number) => new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });

/** `onChange`: the backup device came or went (the device list shows it). */
export function BackupSettings({ onChange }: { onChange?: () => void }) {
  const naisho = useNaisho();
  const { data: info, reload } = useLive((n) => n.backupInfo(), []);
  const [asking, setAsking] = useState<'create' | 'delete' | null>(null);
  const [made, setMade] = useState<NewBackup | null>(null);
  return (
    <Section title="Backup">
      <p className="text-sm leading-relaxed text-bone-dim">
        {info ? `Last backup: ${day(info.createdAt)}.` : 'No backup yet.'} A backup holds your keys, contacts and messages, encrypted. With it, your recovery code and your
        password, a new phone takes over this account when all your devices are lost.
      </p>
      <div className="mt-3 flex flex-col gap-2">
        <Button onClick={() => setAsking('create')}>{info ? 'Make a new backup' : 'Make a backup'}</Button>
        {info && (
          <Button variant="quiet" onClick={() => setAsking('delete')}>
            Delete the backup
          </Button>
        )}
      </div>
      <p className="mt-2 text-xs leading-relaxed text-bone-faint">
        A backup is a snapshot: contacts you add later are not in it. Only the newest backup works. Still have a device? Link the new one instead, it keeps everything.
      </p>
      {asking === 'create' && (
        <PasswordDialog
          title={info ? 'Replace the backup?' : 'Make a backup?'}
          confirmLabel="Make it"
          failure="The backup was not made. Try again."
          onCancel={() => setAsking(null)}
          onSubmit={async (password) => {
            const b = await naisho.createBackup(password);
            setAsking(null);
            setMade(b);
            reload();
            onChange?.();
          }}
        >
          {info && <p className="text-bone-dim">The old backup file stops working.</p>}
        </PasswordDialog>
      )}
      {asking === 'delete' && (
        <PasswordDialog
          title="Delete the backup?"
          confirmLabel="Delete"
          tone="danger"
          failure="The backup was not deleted. Try again."
          onCancel={() => setAsking(null)}
          onSubmit={async (password) => {
            await naisho.deleteBackup(password);
            setAsking(null);
            reload();
            onChange?.();
          }}
        >
          <p className="text-bone-dim">The backup file stops working at once, wherever copies of it are.</p>
        </PasswordDialog>
      )}
      {made && <NewBackupDialog backup={made} onClose={() => setMade(null)} />}
    </Section>
  );
}

function NewBackupDialog({ backup, onClose }: { backup: NewBackup; onClose: () => void }) {
  const [saved, setSaved] = useState<string | null>(null);
  const [saveFailed, setSaveFailed] = useState(false);
  const [noted, setNoted] = useState(false);
  const [copied, setCopied] = useState(false);
  const save = async () => {
    setSaveFailed(false);
    try {
      setSaved((await saveFile(backup.file, backup.fileName)) ?? backup.fileName);
    } catch {
      setSaveFailed(true);
    }
  };
  return (
    <Dialog title="Your backup" onClose={() => undefined}>
      <div className="flex flex-col gap-4">
        <div>
          <p className="text-bone-dim">1. Save the file somewhere that is not this phone: a computer, a USB stick, your cloud storage.</p>
          <Button className="mt-2 w-full" variant="ghost" onClick={() => void save()}>
            {saved ? 'Saved again' : 'Save the file'}
          </Button>
          {saved && <p className="mt-1 text-xs text-verdigris-bright">Saved: {saved}</p>}
          {saveFailed && <p className="mt-1 text-xs text-signal">The file could not be saved. Try again.</p>}
        </div>
        <div>
          <p className="text-bone-dim">2. Write the recovery code down, on paper, and keep it apart from the file. It is shown only now.</p>
          <p data-testid="recovery-code" className="mt-2 select-all break-all rounded-md border border-sinew bg-oil-3 p-3 font-mono text-sm leading-relaxed text-bone">
            {backup.recoveryCode}
          </p>
          <Button
            className="mt-2 w-full"
            variant="quiet"
            onClick={() => void copyText(backup.recoveryCode).then(setCopied)}
          >
            {copied ? 'Copied' : 'Copy the code'}
          </Button>
        </div>
        <label className="flex items-start gap-3 text-sm text-bone">
          <input type="checkbox" className="mt-1 h-4 w-4 accent-verdigris" checked={noted} onChange={(e) => setNoted(e.target.checked)} />
          <span>I saved the file and wrote the code down.</span>
        </label>
        <Button disabled={!saved || !noted} onClick={onClose}>
          Done
        </Button>
        <p className="text-xs leading-relaxed text-bone-faint">The file alone opens nothing: a restore takes the file, the code and your password.</p>
      </div>
    </Dialog>
  );
}
