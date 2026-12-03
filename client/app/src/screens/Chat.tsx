// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import type { ChatMessage, ChatSummary, Contact } from '@naisho/crypto/facade';
import { useNaisho } from '../core/app';
import { useLive } from '../core/useLive';
import { cleanName, contactLabels } from '../core/text';
import { ConfirmDialog, Dialog } from '../components/Dialog';
import { useToast } from '../components/Layout';
import { EmptyState } from '../components/Ornaments';
import { Button, formatBytes, formatTime, PRIVATE_INPUT, TopBar } from '../components/ui';
import { Markdown } from '../markdown/Markdown';
import { DOCUMENT_HINT, imageName, isImageFile, prepareImage } from '../media/image';
import { openableName, openWithOs } from '../platform/native';
import { CameraCapture } from '../components/Camera';
import { shortTimer, timerLine, TimerIcon, TimerPicker, formatTimer } from '../components/Disappearing';
import { RecorderPanel, WavePlayer } from '../components/Voice';
import { browserEnv, type RecorderState, VoiceRecorder } from '../media/voice';
import {
  GroupAvatar,
  GroupInfo,
  MentionPicker,
  MessageActions,
  Quote,
  Reactions,
  TypingLine,
  groupLine,
  mentionQuery,
  mentionsIn,
  name,
  useLongPress,
} from '../components/Messaging';

const MAX_TEXT_BYTES = 64 * 1024;
const encoder = new TextEncoder();

function useMessages(chatId: string) {
  const naisho = useNaisho();
  const [messages, setMessages] = useState<ChatMessage[] | null>(null);
  useEffect(() => {
    let live = true;
    naisho.messages(chatId).then((m) => live && setMessages(m.sort((a, b) => a.at - b.at)));
    const off = naisho.on((e) => {
      if (e.type === 'message' && e.message.chatId === chatId) {
        setMessages((ms) => (ms && !ms.some((m) => m.id === e.message.id) ? [...ms, e.message] : ms));
        void naisho.markRead(chatId);
      } else if (e.type === 'message-updated' && e.message.chatId === chatId) {
        setMessages((ms) => ms?.map((m) => (m.id === e.message.id ? e.message : m)) ?? ms);
      } else if (e.type === 'message-state' && e.chatId === chatId) {
        setMessages((ms) => ms?.map((m) => (m.id === e.messageId ? { ...m, state: e.state } : m)) ?? ms);
      } else if (e.type === 'messages-removed' && e.chatId === chatId) {
        // Disappeared: the bubbles go, and with them every decrypted copy they held (thumbnails, opened files).
        const gone = new Set(e.messageIds);
        setMessages((ms) => ms?.filter((m) => !gone.has(m.id)) ?? ms);
      }
    });
    void naisho.markRead(chatId);
    return () => {
      live = false;
      off();
    };
  }, [naisho, chatId]);
  return messages;
}

/** Who is typing in this chat now (only while typing indicators are on, 0.2.0 spec §2). */
function useTyping(chatId: string): string[] {
  const naisho = useNaisho();
  const [until, setUntil] = useState<Map<string, number>>(new Map());
  const [, tick] = useState(0);
  useEffect(() => {
    setUntil(new Map());
    return naisho.on((e) => {
      if (e.type === 'typing' && e.chatId === chatId) setUntil((m) => new Map(m).set(e.senderId, e.until));
      // A message from someone ends their typing.
      if (e.type === 'message' && e.message.chatId === chatId) setUntil((m) => (m.has(e.message.senderId) ? new Map([...m].filter(([k]) => k !== e.message.senderId)) : m));
    });
  }, [naisho, chatId]);
  const now = Date.now();
  const active = [...until].filter(([, t]) => t > now).map(([id]) => id);
  useEffect(() => {
    if (!active.length) return;
    const t = setTimeout(() => tick((x) => x + 1), 1000);
    return () => clearTimeout(t);
  });
  return active;
}

export function Chat() {
  const { id = '' } = useParams();
  const chatId = decodeURIComponent(id);
  const naisho = useNaisho();
  const navigate = useNavigate();
  const toast = useToast();
  const { data: chats } = useLive((n) => n.chats(), ['chats-changed']);
  const { data: contacts } = useLive((n) => n.contacts(), ['contacts-changed']);
  const chat = chats?.find((c) => c.id === chatId);
  const messages = useMessages(chatId);
  const [adding, setAdding] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [timer, setTimer] = useState(false);
  const [info, setInfo] = useState(false);
  const [acting, setActing] = useState<ChatMessage | null>(null);
  const [replyTo, setReplyTo] = useState<ChatMessage | null>(null);
  const [editing, setEditing] = useState<ChatMessage | null>(null);
  const typing = useTyping(chatId);
  const bottom = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottom.current?.scrollIntoView?.({ block: 'end' });
  }, [messages?.length]);

  const names = useMemo(() => contactLabels(contacts ?? []), [contacts]);
  const react = (m: ChatMessage, emoji: string) => void naisho.react(chatId, m.id, emoji).catch(() => toast('The reaction was not sent.', 'alert'));

  if (chats && !chat) {
    return (
      <>
        <TopBar title="Chat" back="/" />
        <EmptyState title="This conversation is gone" />
      </>
    );
  }

  return (
    <div className="flex h-dvh flex-col">
      <TopBar
        title={
          chat?.kind === 'group' ? (
            <button type="button" className="flex min-w-0 items-center gap-2 text-left" onClick={() => setInfo(true)} aria-label={`Group details: ${cleanName(chat.title)}`}>
              <GroupAvatar chat={chat} className="h-8 w-8" />
              <span className="truncate">{cleanName(chat.title)}</span>
            </button>
          ) : chat ? (
            cleanName(chat.title)
          ) : (
            ''
          )
        }
        back="/"
        right={
          chat && (
            <div className="flex gap-1">
              <Button
                variant="quiet"
                className="min-h-9 px-2 text-sm"
                onClick={() => setTimer(true)}
                disabled={chat.compromised}
                aria-label={`Disappearing messages: ${formatTimer(chat.disappearAfter ?? 0)}`}
              >
                <TimerIcon />
                {chat.disappearAfter ? <span data-testid="chat-timer">{shortTimer(chat.disappearAfter)}</span> : null}
              </Button>
              {chat.kind === 'group' && (
                <>
                  <Button variant="quiet" className="min-h-9 px-2 text-sm" onClick={() => setAdding(true)} disabled={chat.compromised}>
                    Add
                  </Button>
                  <Button variant="quiet" className="min-h-9 px-2 text-sm" onClick={() => setLeaving(true)}>
                    Leave
                  </Button>
                </>
              )}
            </div>
          )
        }
      />
      {chat?.compromised && (
        <div role="alert" className="border-b border-signal/60 bg-signal/10 px-4 py-3 text-sm leading-relaxed text-bone">
          <strong className="font-semibold text-signal">This conversation broke its rules.</strong> Someone you have not trusted was added, or someone
          who is no admin removed a member. Sending is switched off: anything you write here could be read by people you did not choose.
        </div>
      )}
      <div className="flex-1 overflow-y-auto px-3 py-4">
        {messages?.length === 0 && <EmptyState title="Nothing here yet">Messages disappear after the instance’s retention period.</EmptyState>}
        <ol className="flex flex-col gap-2.5">
          {messages?.map((m) =>
            m.system ? (
              <SystemLine
                key={m.id}
                timer={m.system.kind === 'timer'}
                text={m.system.kind === 'timer' ? timerLine(name(m.system.by, names), m.system.seconds) : groupLine(m.system, names)}
              />
            ) : (
              <MessageBubble
                key={m.id}
                message={m}
                names={names}
                senderName={chat?.kind === 'group' && m.senderId !== 'self' ? (names.get(m.senderId) ?? 'Someone') : null}
                onActions={() => setActing(m)}
                onReact={(e) => react(m, e)}
              />
            ),
          )}
        </ol>
        <div ref={bottom} />
      </div>
      <TypingLine ids={typing} names={names} />
      {chat && (
        <Composer
          chat={chat}
          names={names}
          replyTo={replyTo}
          editing={editing}
          onDone={() => {
            setReplyTo(null);
            setEditing(null);
          }}
          onError={(t) => toast(t, 'alert')}
        />
      )}
      {acting && (
        <MessageActions
          message={acting}
          onClose={() => setActing(null)}
          onReply={() => {
            setEditing(null);
            setReplyTo(acting);
            setActing(null);
          }}
          onEdit={() => {
            setReplyTo(null);
            setEditing(acting);
            setActing(null);
          }}
          onReact={(e) => {
            react(acting, e);
            setActing(null);
          }}
          onDelete={(forMe) => {
            const m = acting;
            setActing(null);
            void naisho.deleteMessage(chatId, m.id, forMe).catch(() => toast('The message was not deleted.', 'alert'));
          }}
        />
      )}
      {info && chat && contacts && <GroupInfo chat={chat} contacts={contacts} names={names} onClose={() => setInfo(false)} />}
      {adding && chat && contacts && (
        <AddMember
          chat={chat}
          contacts={contacts}
          onClose={() => setAdding(false)}
          onAdd={async (cid) => {
            setAdding(false);
            await naisho.addToGroup(chat.id, cid);
          }}
        />
      )}
      {timer && chat && <TimerPicker current={chat.disappearAfter ?? 0} onPick={(s) => naisho.setDisappearing(chat.id, s)} onClose={() => setTimer(false)} />}
      {leaving && chat && (
        <ConfirmDialog
          title="Leave this group?"
          confirmLabel="Leave"
          tone="danger"
          onCancel={() => setLeaving(false)}
          onConfirm={async () => {
            await naisho.leaveGroup(chat.id);
            navigate('/');
          }}
        >
          <p className="text-bone-dim">You will no longer receive its messages. Someone in the group has to add you again to come back.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

function SystemLine({ text, timer }: { text: string; timer: boolean }) {
  return (
    <li className="flex justify-center">
      <p className="flex items-center gap-1.5 rounded-full border border-sinew px-3 py-1 text-center text-xs text-bone-faint">
        {timer && <TimerIcon className="h-3.5 w-3.5" />}
        {text}
      </p>
    </li>
  );
}

function StateMark({ state }: { state: ChatMessage['state'] }) {
  const label = { sending: 'Sending', sent: 'Sent', delivered: 'Delivered', read: 'Read', failed: 'Not sent' }[state];
  if (state === 'failed') return <span className="text-xs text-signal">{label}</span>;
  return (
    <span className={`inline-flex items-center gap-1 text-[0.7rem] ${state === 'read' ? 'text-verdigris-bright' : 'text-bone-faint'}`} title={label}>
      <svg viewBox="0 0 20 12" className="h-3 w-5" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
        {state === 'sending' && <circle cx="10" cy="6" r="4" strokeDasharray="2 2" />}
        {state !== 'sending' && <path d="M2 6.5 L5.5 10 L12 2" />}
        {(state === 'delivered' || state === 'read') && <path d="M8 6.5 L11.5 10 L18 2" />}
      </svg>
      <span className="sr-only">{label}</span>
    </span>
  );
}

function MessageBubble({
  message: m,
  senderName,
  names,
  onActions,
  onReact,
}: {
  message: ChatMessage;
  senderName: string | null;
  names: Map<string, string>;
  onActions: () => void;
  onReact: (emoji: string) => void;
}) {
  const self = m.senderId === 'self';
  const press = useLongPress(onActions);
  return (
    <li className={`group flex items-center gap-1 ${self ? 'justify-end' : 'justify-start'}`} id={`m-${m.id}`}>
      {self && <ActionsButton onClick={onActions} />}
      <div className={`bubble max-w-[86%] px-3.5 py-2.5 [-webkit-touch-callout:none] [@media(pointer:coarse)]:select-none ${self ? 'bubble-self' : 'bubble-other'} ${m.mentions?.includes('self') ? 'ring-1 ring-flesh/70' : ''}`} {...press}>
        {senderName && <div className="mb-1 text-xs font-semibold text-flesh">{senderName}</div>}
        {m.deleted ? (
          <p className="text-sm italic text-bone-faint">Deleted message</p>
        ) : m.unreadable ? (
          <p className="text-sm italic text-bone-faint">This message is no longer readable.</p>
        ) : (
          <>
            {m.replyTo && <Quote replyTo={m.replyTo} names={names} onClick={() => document.getElementById(`m-${m.replyTo!.id}`)?.scrollIntoView?.({ block: 'center' })} />}
            {m.attachment && (m.attachment.voice ? <VoiceMessage message={m} /> : <AttachmentView message={m} />)}
            {m.text && <Markdown text={m.text} />}
          </>
        )}
        <Reactions message={m} names={names} onToggle={onReact} />
        <div className="mt-1 flex items-center justify-end gap-2 text-[0.7rem] text-bone-faint">
          {m.editedAt !== undefined && !m.deleted && <span>edited</span>}
          {m.expiresAt !== undefined && (
            <span title="Disappears" className="inline-flex">
              <TimerIcon className="h-3 w-3" />
              <span className="sr-only">Disappears</span>
            </span>
          )}
          <time dateTime={new Date(m.at).toISOString()}>{formatTime(m.at)}</time>
          {self && <StateMark state={m.state} />}
        </div>
      </div>
      {!self && <ActionsButton onClick={onActions} />}
    </li>
  );
}

/** Always reachable by keyboard and screen readers; shown on hover for the mouse; touch uses press and hold. */
function ActionsButton({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label="Message actions"
      className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-bone-faint opacity-0 focus:opacity-100 group-hover:opacity-100 hover:text-bone [@media(hover:none)]:sr-only"
    >
      <svg viewBox="0 0 24 24" className="h-4 w-4" fill="currentColor" aria-hidden="true">
        <circle cx="5" cy="12" r="1.8" />
        <circle cx="12" cy="12" r="1.8" />
        <circle cx="19" cy="12" r="1.8" />
      </svg>
    </button>
  );
}

function VoiceMessage({ message }: { message: ChatMessage }) {
  const naisho = useNaisho();
  const a = message.attachment!;
  if (a.expired) return <div className="mb-1 rounded-md border border-dashed border-sinew px-3 py-2 text-sm text-bone-faint">Voice message expired</div>;
  return (
    <div className="mb-1 w-64 max-w-full">
      <WavePlayer waveform={a.voice!.waveform} durationMs={a.voice!.durationMs} label="voice message" load={async () => (await naisho.openAttachment(message.id)).url} />
    </div>
  );
}

function AttachmentView({ message }: { message: ChatMessage }) {
  const naisho = useNaisho();
  const toast = useToast();
  const a = message.attachment!;
  const [progress, setProgress] = useState<number | null>(null);
  const [viewing, setViewing] = useState<{ url: string; name: string } | null>(null);
  const [confirmActive, setConfirmActive] = useState(false);

  useEffect(() => () => void (viewing?.url.startsWith('blob:') && URL.revokeObjectURL(viewing.url)), [viewing]);

  // The thumbnail is decrypted on demand and lives only as long as this view.
  const [thumbnail, setThumbnail] = useState<string | undefined>(a.thumbnail);
  useEffect(() => {
    if (a.thumbnail || !a.hasThumbnail || a.expired) return;
    let live = true;
    let url: string | undefined;
    naisho.openAttachment(message.id, undefined, 'thumbnail').then(
      (t) => (live ? setThumbnail((url = t.url)) : URL.revokeObjectURL(t.url)),
      () => undefined,
    );
    return () => {
      live = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [naisho, message.id, a.thumbnail, a.hasThumbnail, a.expired]);

  if (a.expired)
    return (
      <div className="mb-1 rounded-md border border-dashed border-sinew px-3 py-2 text-sm text-bone-faint">
        Attachment expired <span className="block truncate text-xs">{a.name}</span>
      </div>
    );

  // Files another app could run or render as a web page are opened only as raw data, and only after a warning.
  const active = !a.isImage && openableName(a.name).renamed;
  const open = async (confirmed = false) => {
    if (active && !confirmed) return setConfirmActive(true);
    setProgress(0);
    try {
      const file = await naisho.openAttachment(message.id, setProgress);
      if (a.isImage) setViewing({ url: file.url, name: file.name });
      else {
        await openWithOs(file.url, file.name, file.mime);
        if (file.url.startsWith('blob:')) URL.revokeObjectURL(file.url);
      }
    } catch {
      toast('The attachment could not be opened. It may have expired.', 'alert');
    } finally {
      setProgress(null);
    }
  };

  return (
    <div className="mb-1">
      {a.isImage ? (
        <button type="button" onClick={() => void open()} className="block overflow-hidden rounded-md border border-sinew" aria-label={`Open image ${a.name}`}>
          {thumbnail ? <img src={thumbnail} alt="" className="max-h-64 w-full object-cover" /> : <span className="block px-6 py-8 text-sm text-bone-dim">Image · {formatBytes(a.size)}</span>}
        </button>
      ) : (
        <button type="button" onClick={() => void open()} className="flex w-full items-center gap-3 rounded-md border border-sinew bg-oil/40 px-3 py-2.5 text-left">
          <svg viewBox="0 0 24 24" className="h-7 w-7 shrink-0 text-flesh" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
            <path d="M6 3h8l4 4v14H6z M14 3v4h4" />
          </svg>
          <span className="min-w-0">
            <span className="block truncate text-sm text-bone">{a.name}</span>
            <span className="text-xs text-bone-faint">{formatBytes(a.size)} · tap to open</span>
          </span>
        </button>
      )}
      {progress !== null && <progress className="mt-1 h-1 w-full accent-verdigris" value={progress} max={1} aria-label="Decrypting" />}
      {confirmActive && (
        <ConfirmDialog
          title="Open this file as raw data?"
          confirmLabel="Open as .bin"
          onCancel={() => setConfirmActive(false)}
          onConfirm={() => {
            setConfirmActive(false);
            void open(true);
          }}
        >
          <p className="text-bone-dim">
            Files of this type can run code or show web pages in the app that opens them. It is handed over as{' '}
            <span className="break-all font-mono text-bone">{openableName(a.name).name}</span>, which apps treat as plain data.
          </p>
        </ConfirmDialog>
      )}
      {viewing && (
        <Dialog title={viewing.name} onClose={() => setViewing(null)}>
          <img src={viewing.url} alt="" className="max-h-[70vh] w-full rounded-md object-contain" />
          <div className="mt-4 flex justify-end">
            <Button variant="ghost" onClick={() => setViewing(null)}>
              Close
            </Button>
          </div>
        </Dialog>
      )}
    </div>
  );
}

function Composer({
  chat,
  names,
  replyTo,
  editing,
  onDone,
  onError,
}: {
  chat: ChatSummary;
  names: Map<string, string>;
  replyTo: ChatMessage | null;
  editing: ChatMessage | null;
  onDone: () => void;
  onError: (text: string) => void;
}) {
  const naisho = useNaisho();
  const [text, setText] = useState('');
  const [cursor, setCursor] = useState(0);
  const mentionPicks = useRef(new Map<string, string>());
  const input = useRef<HTMLTextAreaElement>(null);
  const draft = useRef('');
  useEffect(() => {
    if (editing) {
      draft.current = text;
      setText(editing.text ?? '');
      mentionPicks.current = new Map((editing.mentions ?? []).filter((id) => id !== 'self').map((id) => [id, names.get(id) ?? '']));
    }
    if (editing || replyTo) input.current?.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editing, replyTo]);
  const mention = chat.kind === 'group' ? mentionQuery(text, cursor) : null;
  const pickMention = (id: string) => {
    if (!mention) return;
    const label = names.get(id) ?? '';
    mentionPicks.current.set(id, label);
    const next = `${text.slice(0, mention.start)}@${label} ${text.slice(cursor)}`;
    setText(next);
    const at = mention.start + label.length + 2;
    setCursor(at);
    requestAnimationFrame(() => input.current?.setSelectionRange(at, at));
  };
  const [sending, setSending] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [pendingDoc, setPendingDoc] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [camera, setCamera] = useState(false);
  const bytes = useMemo(() => encoder.encode(text).length, [text]);
  const disabled = !!chat.compromised;
  const [voice, setVoice] = useState<RecorderState>({ kind: 'idle' });
  const recorder = useRef<VoiceRecorder | null>(null);
  useEffect(() => () => recorder.current?.discard(), []);

  const record = () => {
    const env = browserEnv();
    if (!env) return setVoice({ kind: 'failed', reason: 'unsupported' });
    recorder.current = new VoiceRecorder(env, setVoice);
    void recorder.current.start();
  };

  const sendVoice = async () => {
    if (voice.kind !== 'review') return;
    setSending(true);
    setProgress(0);
    try {
      await naisho.sendVoice(chat.id, voice.audio, voice.durationMs, voice.waveform, setProgress);
      recorder.current?.discard();
    } catch {
      onError('The voice message was not sent.');
    } finally {
      setSending(false);
      setProgress(null);
    }
  };

  const send = async () => {
    const t = text.trim();
    if (!t || bytes > MAX_TEXT_BYTES || disabled) return;
    setSending(true);
    const mentions = mentionsIn(t, mentionPicks.current);
    try {
      if (editing) await naisho.editMessage(chat.id, editing.id, t, mentions);
      else await naisho.sendText(chat.id, t, { replyTo: replyTo?.id, mentions: mentions.length ? mentions : undefined });
      setText(editing ? draft.current : '');
      mentionPicks.current = new Map();
      onDone();
    } catch {
      onError(editing ? 'The message was not changed.' : 'The message was not sent.');
    } finally {
      setSending(false);
    }
  };

  const upload = async (blob: Blob, name: string, thumbnail?: Blob) => {
    const { limits } = await naisho.instance();
    if (blob.size > limits.maxFileBytes) return onError(`Files can be at most ${formatBytes(limits.maxFileBytes)} on this instance.`);
    setProgress(0);
    try {
      await naisho.sendFile(chat.id, blob, name, setProgress, thumbnail);
    } catch {
      onError('The file was not sent.');
    } finally {
      setProgress(null);
    }
  };

  const sendImage = async (file: File) => {
    let prepared;
    try {
      prepared = await prepareImage(file);
    } catch {
      // Never fall back to sending the original: it may carry location data.
      return onError('This image could not be prepared, so it was not sent. The original may carry location data.');
    }
    await upload(prepared.image, imageName(file.name), prepared.thumbnail);
  };

  const picked = async (file: File | undefined) => {
    if (!file) return;
    // Anything that looks like an image by type, name or content is re-encoded or refused, never sent as is.
    let image = true;
    try {
      image = await isImageFile(file);
    } catch {
      // Unreadable: treat it as an image, which then fails to decode and is not sent.
    }
    if (image) void sendImage(file);
    else setPendingDoc(file);
  };


  return (
    <div className="border-t border-sinew bg-oil-2 px-3 pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
      {progress !== null && <progress className="mb-2 h-1 w-full accent-verdigris" value={progress} max={1} aria-label="Uploading" />}
      {bytes > MAX_TEXT_BYTES * 0.9 && <p className="mb-1 text-xs text-flesh">{`${Math.round(bytes / 1024)} of 64 KiB`}</p>}
      {(replyTo || editing) && (
        <div className="mb-2 flex items-center gap-2 rounded-md border-l-2 border-verdigris bg-oil-3 px-2 py-1.5">
          <span className="min-w-0 flex-1">
            <span className="block text-xs font-semibold text-verdigris-bright">{editing ? 'Editing your message' : `Replying to ${name(replyTo!.senderId, names)}`}</span>
            <span className="block truncate text-xs text-bone-dim">{(editing ?? replyTo)!.text ?? (editing ?? replyTo)!.attachment?.name ?? ''}</span>
          </span>
          <button
            type="button"
            aria-label={editing ? 'Cancel editing' : 'Cancel reply'}
            className="grid h-8 w-8 place-items-center text-bone-dim hover:text-bone"
            onClick={() => {
              if (editing) setText(draft.current);
              onDone();
            }}
          >
            ×
          </button>
        </div>
      )}
      {mention && <MentionPicker members={chat.memberIds} names={names} query={mention.query} onPick={pickMention} />}
      {voice.kind !== 'idle' ? (
        <RecorderPanel
          state={voice}
          sending={sending}
          onStop={() => recorder.current?.stop()}
          onDiscard={() => (recorder.current ? recorder.current.discard() : setVoice({ kind: 'idle' }))}
          onSend={() => void sendVoice()}
        />
      ) : (
      <div className="flex items-end gap-1.5">
        <IconButton label="Attach file" onClick={() => fileInput.current?.click()} disabled={disabled} d="M16 7l-7.5 7.5a2.5 2.5 0 0 0 3.5 3.5L19.5 10a4.5 4.5 0 0 0-6.4-6.4L5.6 11.1a6.5 6.5 0 0 0 9.2 9.2L20 15" />
        <IconButton label="Take photo" onClick={() => setCamera(true)} disabled={disabled} d="M4 8h3l2-3h6l2 3h3v11H4z M12 17a4 4 0 1 0 0-8 4 4 0 0 0 0 8z" />
        <label className="sr-only" htmlFor="composer">
          Message
        </label>
        <textarea
          id="composer"
          rows={1}
          value={text}
          disabled={disabled}
          placeholder={disabled ? 'Sending is switched off' : 'Message'}
          ref={input}
          onChange={(e) => {
            setText(e.target.value);
            setCursor(e.target.selectionStart ?? e.target.value.length);
            if (e.target.value) naisho.typing(chat.id);
          }}
          onSelect={(e) => setCursor(e.currentTarget.selectionStart ?? 0)}
          onKeyDown={(e) => {
            // With a mouse or trackpad (a desktop), Enter sends and Shift+Enter starts a new line. On a touch screen
            // Enter keeps its line break: the send button is right there. Never while an IME is still composing.
            if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing || !window.matchMedia?.('(pointer: fine)').matches) return;
            e.preventDefault();
            if (!sending) void send();
          }}
          {...PRIVATE_INPUT}
          className="max-h-40 min-h-11 flex-1 resize-none rounded-md border border-sinew bg-oil-3 px-3 py-2.5 text-[0.95rem] text-bone placeholder:text-bone-faint focus:border-verdigris focus:outline-none"
          style={{ fieldSizing: 'content' } as React.CSSProperties}
        />
        {text.trim() || editing ? (
          <IconButton label={editing ? 'Save' : 'Send'} onClick={send} disabled={disabled || sending || bytes > MAX_TEXT_BYTES} primary d="M4 12l16-8-6 16-2.5-6.5z" />
        ) : (
          <IconButton label="Record voice message" onClick={record} disabled={disabled} d="M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z M5 11a7 7 0 0 0 14 0 M12 18v3" />
        )}
      </div>
      )}
      <input ref={fileInput} type="file" className="hidden" onChange={(e) => (void picked(e.target.files?.[0]), (e.target.value = ''))} />
      {camera && (
        // In the app, not the system camera: the photo never touches the disk or the gallery.
        <CameraCapture
          onClose={() => setCamera(false)}
          onPhoto={(photo) => {
            setCamera(false);
            void sendImage(photo);
          }}
        />
      )}
      {pendingDoc && (
        <ConfirmDialog
          title="Send this file?"
          confirmLabel="Send"
          onCancel={() => setPendingDoc(null)}
          onConfirm={() => {
            const f = pendingDoc;
            setPendingDoc(null);
            void upload(f, f.name);
          }}
        >
          <p className="truncate font-mono text-sm text-bone">{pendingDoc.name}</p>
          <p className="text-sm text-bone-faint">{formatBytes(pendingDoc.size)}</p>
          <p className="mt-3 text-sm text-bone-dim">{DOCUMENT_HINT}</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

function IconButton({ label, d, onClick, disabled, primary }: { label: string; d: string; onClick: () => void; disabled?: boolean; primary?: boolean }) {
  return (
    <button
      type="button"
      aria-label={label}
      onClick={onClick}
      disabled={disabled}
      className={`grid h-11 w-11 shrink-0 place-items-center rounded-md disabled:opacity-40 ${primary ? 'bg-verdigris text-oil' : 'text-bone-dim hover:text-bone'}`}
    >
      <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true">
        <path d={d} />
      </svg>
    </button>
  );
}

function AddMember({ chat, contacts, onClose, onAdd }: { chat: ChatSummary; contacts: Contact[]; onClose: () => void; onAdd: (id: string) => void }) {
  const labels = contactLabels(contacts);
  const candidates = contacts.filter((c) => c.state === 'trusted' && !chat.memberIds.includes(c.id));
  return (
    <Dialog title="Add someone" onClose={onClose}>
      <p className="text-sm text-bone-dim">Everyone in the group is asked, automatically, whether they trust this person. Only if all do, they are added.</p>
      <ul className="mt-3 flex flex-col gap-1">
        {candidates.length === 0 && <li className="text-sm text-bone-faint">None of your trusted contacts is missing from this group.</li>}
        {candidates.map((c) => (
          <li key={c.id}>
            <button type="button" className="w-full rounded-md px-3 py-2.5 text-left text-bone hover:bg-oil-3" onClick={() => onAdd(c.id)}>
              {labels.get(c.id)}
            </button>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex justify-end">
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
    </Dialog>
  );
}
