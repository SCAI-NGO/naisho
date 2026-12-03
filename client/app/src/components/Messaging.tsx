// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Messenger basics (0.2.0 spec §1–§3): message actions, reactions, quotes, mentions, typing and group details.

import { useEffect, useRef, useState } from 'react';
import type { ChatMessage, ChatSummary, Contact } from '@naisho/crypto/facade';
import { useNaisho } from '../core/app';
import { cleanName } from '../core/text';
import { copyText } from '../platform/native';
import { prepareAvatar } from '../media/image';
import { ConfirmDialog, Dialog } from './Dialog';
import { Button, ErrorLine, Field, PRIVATE_INPUT } from './ui';

export const QUICK_REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🙏'] as const;

/** Press and hold (touch), right click (mouse) or the context-menu key opens the actions of a message. */
export function useLongPress(onLongPress: () => void, ms = 450) {
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const clear = () => clearTimeout(timer.current);
  useEffect(() => clear, []);
  return {
    onPointerDown: (e: React.PointerEvent) => {
      if (e.pointerType === 'mouse') return;
      clear();
      timer.current = setTimeout(onLongPress, ms);
    },
    onPointerUp: clear,
    onPointerLeave: clear,
    onPointerCancel: clear,
    onContextMenu: (e: React.MouseEvent) => {
      e.preventDefault();
      clear();
      onLongPress();
    },
  };
}

export function name(id: string | 'self', names: Map<string, string>): string {
  return id === 'self' ? 'You' : (names.get(id) ?? 'Someone');
}

export function Quote({ replyTo, names, onClick }: { replyTo: NonNullable<ChatMessage['replyTo']>; names: Map<string, string>; onClick?: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="mb-1.5 block w-full rounded-sm border-l-2 border-verdigris bg-oil/40 px-2 py-1 text-left"
      aria-label={`Reply to ${name(replyTo.senderId, names)}`}
    >
      <span className="block text-xs font-semibold text-verdigris-bright">{name(replyTo.senderId, names)}</span>
      <span className="block truncate text-xs text-bone-dim">{replyTo.preview || 'Message'}</span>
    </button>
  );
}

export function Reactions({ message, names, onToggle }: { message: ChatMessage; names: Map<string, string>; onToggle: (emoji: string) => void }) {
  if (!message.reactions?.length) return null;
  return (
    <ul className="mt-1.5 flex flex-wrap gap-1" aria-label="Reactions">
      {message.reactions.map((r) => {
        const mine = r.senderIds.includes('self');
        const who = r.senderIds.map((id) => name(id, names)).join(', ');
        return (
          <li key={r.emoji}>
            <button
              type="button"
              onClick={() => onToggle(mine ? '' : r.emoji)}
              title={who}
              aria-label={`${r.emoji} from ${who}${mine ? ', tap to remove yours' : ''}`}
              aria-pressed={mine}
              className={`flex items-center gap-1 rounded-full border px-2 py-0.5 text-sm ${mine ? 'border-verdigris bg-verdigris/15' : 'border-sinew bg-oil/40'}`}
            >
              <span>{r.emoji}</span>
              {r.senderIds.length > 1 && <span className="text-xs text-bone-dim">{r.senderIds.length}</span>}
            </button>
          </li>
        );
      })}
    </ul>
  );
}

/** The sheet of things to do with one message. */
export function MessageActions({
  message,
  onClose,
  onReply,
  onEdit,
  onReact,
  onDelete,
}: {
  message: ChatMessage;
  onClose: () => void;
  onReply: () => void;
  onEdit: () => void;
  onReact: (emoji: string) => void;
  onDelete: (forMe: boolean) => void;
}) {
  const own = message.senderId === 'self';
  const mine = message.reactions?.find((r) => r.senderIds.includes('self'))?.emoji;
  const [confirm, setConfirm] = useState<'everyone' | 'me' | null>(null);
  if (confirm)
    return (
      <ConfirmDialog
        title={confirm === 'everyone' ? 'Delete for everyone?' : 'Delete on this device?'}
        confirmLabel="Delete"
        tone="danger"
        onCancel={onClose}
        onConfirm={() => onDelete(confirm === 'me')}
      >
        <p className="text-bone-dim">
          {confirm === 'everyone'
            ? 'Every device in this chat removes it, attachment included. Someone who already copied it, or who runs a modified app, may keep it.'
            : 'Only this device forgets it. Everyone else keeps their copy.'}
        </p>
      </ConfirmDialog>
    );
  const canAct = !message.deleted && !message.unreadable && !message.system;
  return (
    <Dialog title="Message" onClose={onClose}>
      {canAct && (
        <div className="flex justify-between gap-1" role="group" aria-label="React">
          {QUICK_REACTIONS.map((e) => (
            <button
              key={e}
              type="button"
              aria-pressed={mine === e}
              aria-label={mine === e ? `Remove ${e}` : `React with ${e}`}
              onClick={() => onReact(mine === e ? '' : e)}
              className={`grid h-11 w-11 place-items-center rounded-full text-xl ${mine === e ? 'bg-verdigris/25 ring-1 ring-verdigris' : 'hover:bg-oil-3'}`}
            >
              {e}
            </button>
          ))}
        </div>
      )}
      <ul className="mt-3 flex flex-col">
        {canAct && <Action label="Reply" onClick={onReply} />}
        {canAct && message.text && (
          // Touch screens: a long press opens this sheet instead of the text selection, so copying lives here.
          <Action label="Copy text" onClick={() => void copyText(message.text!).finally(onClose)} />
        )}
        {canAct && own && message.text !== undefined && <Action label="Edit" onClick={onEdit} />}
        {canAct && own && <Action label="Delete for everyone" danger onClick={() => setConfirm('everyone')} />}
        <Action label="Delete on this device" danger onClick={() => setConfirm('me')} />
      </ul>
      <div className="mt-2 flex justify-end">
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
    </Dialog>
  );
}

function Action({ label, onClick, danger }: { label: string; onClick: () => void; danger?: boolean }) {
  return (
    <li>
      <button type="button" onClick={onClick} className={`w-full rounded-md px-3 py-3 text-left hover:bg-oil-3 ${danger ? 'text-signal' : 'text-bone'}`}>
        {label}
      </button>
    </li>
  );
}

/** "@" followed by the start of a name, at the cursor: the members whose names match. */
export function mentionQuery(text: string, cursor: number): { start: number; query: string } | null {
  const before = text.slice(0, cursor);
  const m = /(^|\s)@([^\s@]{0,32})$/u.exec(before);
  return m ? { start: before.length - m[2]!.length - 1, query: m[2]!.toLowerCase() } : null;
}

/** The ids of picked mentions whose "@Name" is still in the text. */
export function mentionsIn(text: string, picked: Map<string, string>): string[] {
  return [...picked.entries()].filter(([, label]) => text.includes(`@${label}`)).map(([id]) => id);
}

export function MentionPicker({ members, names, query, onPick }: { members: string[]; names: Map<string, string>; query: string; onPick: (id: string) => void }) {
  const matches = members.filter((id) => (names.get(id) ?? '').toLowerCase().startsWith(query)).slice(0, 6);
  if (!matches.length) return null;
  return (
    <ul className="mb-2 overflow-hidden rounded-md border border-sinew bg-oil-3" role="listbox" aria-label="Mention someone">
      {matches.map((id) => (
        <li key={id} role="option" aria-selected={false}>
          <button type="button" className="w-full px-3 py-2 text-left text-sm text-bone hover:bg-oil-2" onMouseDown={(e) => e.preventDefault()} onClick={() => onPick(id)}>
            @{names.get(id)}
          </button>
        </li>
      ))}
    </ul>
  );
}

export function TypingLine({ ids, names }: { ids: string[]; names: Map<string, string> }) {
  if (!ids.length) return null;
  const who = ids.map((id) => name(id, names));
  const text = who.length === 1 ? `${who[0]} is typing…` : who.length === 2 ? `${who[0]} and ${who[1]} are typing…` : 'Several people are typing…';
  return (
    <p className="px-4 pb-1 text-xs italic text-bone-faint" aria-live="polite">
      {text}
    </p>
  );
}

/** "Ines changed the group name to …" and friends. */
export function groupLine(sys: Extract<NonNullable<ChatMessage['system']>, { kind: 'group' }>, names: Map<string, string>): string {
  const by = name(sys.by, names);
  switch (sys.change) {
    case 'name':
      return `${by} renamed the group to “${cleanName(sys.name ?? '')}”.`;
    case 'avatar':
      return `${by} changed the group picture.`;
    case 'admins':
      return `${by} changed who the admins are.`;
    case 'removed':
      return `${by} removed ${sys.who ? name(sys.who, names) : 'someone'}.`;
  }
}

export function useGroupAvatar(chat: ChatSummary | undefined): string | null {
  const naisho = useNaisho();
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    if (!chat?.avatarId) return setUrl(null);
    let live = true;
    let made: string | null = null;
    naisho.groupAvatar(chat.id).then(
      (u) => (live ? setUrl((made = u)) : u && URL.revokeObjectURL(u)),
      () => undefined,
    );
    return () => {
      live = false;
      if (made?.startsWith('blob:')) URL.revokeObjectURL(made);
    };
  }, [naisho, chat?.id, chat?.avatarId]);
  return url;
}

export function GroupAvatar({ chat, className = 'h-11 w-11' }: { chat: ChatSummary; className?: string }) {
  const url = useGroupAvatar(chat);
  return url ? <img src={url} alt="" className={`${className} shrink-0 rounded-full border border-sinew object-cover`} /> : null;
}

/** Members, admins and (for admins) the group's name, picture, members and roles. */
export function GroupInfo({ chat, contacts, names, onClose }: { chat: ChatSummary; contacts: Contact[]; names: Map<string, string>; onClose: () => void }) {
  const naisho = useNaisho();
  const [title, setTitle] = useState(cleanName(chat.title));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const picker = useRef<HTMLInputElement>(null);
  const admins = new Set(chat.admins ?? []);
  const known = new Set(contacts.map((c) => c.id));
  const act = async (f: () => Promise<void>, failed: string) => {
    setBusy(true);
    setError(null);
    try {
      await f();
    } catch (e) {
      const code = (e as { code?: string }).code;
      setError(code === 'last-admin' ? 'A group needs at least one admin.' : failed);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title="Group" onClose={onClose}>
      <div className="flex items-center gap-3">
        <GroupAvatar chat={chat} className="h-16 w-16" />
        {chat.isAdmin && (
          <div className="flex flex-wrap gap-2">
            <Button variant="ghost" disabled={busy} onClick={() => picker.current?.click()}>
              {chat.avatarId ? 'Change picture' : 'Add picture'}
            </Button>
            {chat.avatarId && (
              <Button variant="quiet" disabled={busy} onClick={() => act(() => naisho.updateGroup(chat.id, { avatar: null }), 'The picture was not removed.')}>
                Remove
              </Button>
            )}
          </div>
        )}
      </div>
      <input
        ref={picker}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = '';
          if (f) void act(async () => naisho.updateGroup(chat.id, { avatar: await prepareAvatar(f) }), 'This picture could not be used.');
        }}
      />
      {chat.isAdmin && (
        <form
          className="mt-4 flex items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (title.trim() && title.trim() !== cleanName(chat.title)) void act(() => naisho.updateGroup(chat.id, { name: title.trim() }), 'The name was not changed.');
          }}
        >
          <div className="flex-1">
            <Field label="Group name" value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} {...PRIVATE_INPUT} />
          </div>
          <Button type="submit" disabled={busy || !title.trim() || title.trim() === cleanName(chat.title)}>
            Rename
          </Button>
        </form>
      )}
      <h3 className="mt-5 text-xs font-semibold uppercase tracking-wider text-bone-faint">Members</h3>
      <ul className="mt-2 flex flex-col divide-y divide-sinew/60">
        {['self', ...chat.memberIds].map((id) => (
          <li key={id} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-2">
            <span className="min-w-0 flex-1 basis-40 truncate text-bone">{id === 'self' ? 'You' : known.has(id) ? names.get(id) : 'Someone you have not trusted'}</span>
            {admins.has(id) && <span className="rounded-sm border border-verdigris/60 px-1.5 text-[0.7rem] uppercase tracking-wider text-verdigris-bright">admin</span>}
            {chat.isAdmin && (
              <span className="flex w-full justify-end gap-1">
                <Button
                  variant="quiet"
                  className="min-h-9 px-2 text-xs"
                  disabled={busy}
                  onClick={() => act(() => naisho.setAdmin(chat.id, id, !admins.has(id)), 'The roles were not changed.')}
                >
                  {admins.has(id) ? 'Remove admin' : 'Make admin'}
                </Button>
                {id !== 'self' && (
                  <Button variant="quiet" className="min-h-9 px-2 text-xs text-signal" disabled={busy} onClick={() => setRemoving(id)}>
                    Remove
                  </Button>
                )}
              </span>
            )}
          </li>
        ))}
      </ul>
      {!chat.isAdmin && <p className="mt-3 text-sm text-bone-faint">Only admins can rename the group, change its picture or remove people.</p>}
      {error && <ErrorLine>{error}</ErrorLine>}
      <div className="mt-4 flex justify-end">
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
      {removing && (
        <ConfirmDialog
          title={`Remove ${names.get(removing) ?? 'this person'}?`}
          confirmLabel="Remove"
          tone="danger"
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            const id = removing;
            setRemoving(null);
            void act(() => naisho.removeFromGroup(chat.id, id), 'They were not removed.');
          }}
        >
          <p className="text-bone-dim">All their devices leave the group. To come back, everyone has to agree again.</p>
        </ConfirmDialog>
      )}
    </Dialog>
  );
}
