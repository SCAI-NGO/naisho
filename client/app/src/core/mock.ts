// SPDX-License-Identifier: AGPL-3.0-or-later
//
// In-memory stand-in for the crypto core, used only when VITE_NAISHO_MOCK=1 (development, tests, screenshots).
// It is never part of a production build. Conventions for trying the flows by hand:
//   login name "newdevice"            → link-required
//   login name "member"               → a normal, non-admin account
//   password "jericho" (or the duress password set in settings) → fresh (everything is forgotten)
//   password "wrong"                  → failure (wrong-password where the current password is asked again)
//   login name "taken" at registration → login-name-taken
// Any invite or link code with the right prefix is accepted.
// Backups: a file that starts with NAISHO-BACKUP-1 and any naisho-backup: code restore; a code with "WRONG" does not.

import type {
  AdminAccount,
  AdminInvite,
  AdminSettings,
  ChatMessage,
  ChatSummary,
  Contact,
  DeviceInfo,
  DeviceLinkJoin,
  DeviceLinkOffer,
  InviteeTrust,
  LoginResult,
  Naisho,
  NaishoEvent,
  NaishoOptions,
  Session,
  TrustExchange,
} from '@naisho/crypto/facade';
import { codedError } from './errors';

export interface MockOptions {
  delayMs?: number;
}

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const MiB = 1024 * 1024;
const HOUR = 3600_000;

function randomCode(prefix: string, chars = 40): string {
  const bytes = crypto.getRandomValues(new Uint8Array(chars));
  const body = Array.from(bytes, (b) => CROCKFORD[b % 32]).join('');
  return prefix + (body.match(/.{1,5}/g) ?? []).join('-');
}

/** A trust code body that passes the core's invite parser (Crockford base32 with its CRC-32), like a real one. */
export function trustBody(): string {
  const payload = new Uint8Array(145);
  crypto.getRandomValues(payload);
  payload[0] = 2;
  let c = 0xffffffff;
  for (const b of [...new TextEncoder().encode('naisho-trust'), ...payload]) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  c = (c ^ 0xffffffff) >>> 0;
  const all = [...payload, c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255];
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of all) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(acc >> bits) & 31];
    }
  }
  if (bits > 0) out += CROCKFORD[(acc << (5 - bits)) & 31];
  return out;
}

const safety = () => Array.from({ length: 6 }, () => digits(5)).join(' ');

function digits(n: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => String(b % 10)).join('');
}

function svgUrl(hue: number, label: string): string {
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="220" viewBox="0 0 320 220">` +
    `<defs><radialGradient id="g" cx="40%" cy="35%" r="80%"><stop offset="0" stop-color="hsl(${hue} 22% 52%)"/>` +
    `<stop offset="1" stop-color="hsl(${hue} 18% 12%)"/></radialGradient></defs>` +
    `<rect width="320" height="220" fill="url(#g)"/>` +
    `<path d="M0 170 C80 120 140 210 320 140 L320 220 L0 220Z" fill="hsl(${hue} 15% 8% / .7)"/>` +
    `<text x="16" y="204" font-family="sans-serif" font-size="13" fill="#e8e0cf" opacity=".7">${label}</text></svg>`;
  // A blob: URL like the real core's, since the CSP allows no data: images. (jsdom has no createObjectURL.)
  if (typeof URL.createObjectURL !== 'function') return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  return URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml' }));
}

interface State {
  session: Session | null;
  displayName: string;
  duress: string | null;
  password: string;
  contacts: Contact[];
  chats: ChatSummary[];
  messages: Map<string, ChatMessage[]>;
  devices: DeviceInfo[];
  invites: AdminInvite[];
  accounts: AdminAccount[];
  settings: AdminSettings;
  inviteeTrust: { contactId: string; code: string; safetyCode: string } | null;
  privacy: { readReceipts: boolean; typingIndicators: boolean };
  avatars: Map<string, Blob>;
}

function seed(): State {
  const now = Date.now();
  const contacts: Contact[] = [
    { id: 'c-ines', displayName: 'Ines', safetyCode: '30521 88412 07733 51960 24187 66305', trustedAt: now - 20 * 24 * HOUR, state: 'trusted' },
    { id: 'c-tomasz', displayName: 'Tomasz', safetyCode: '91844 20067 35512 77409 18233 40951', trustedAt: now - 9 * 24 * HOUR, state: 'trusted' },
    { id: 'c-ruth', displayName: 'Ruth', safetyCode: '55109 63284 11970 08426 93351 27718', trustedAt: now - 3 * 24 * HOUR, state: 'trusted' },
  ];
  const ines: ChatMessage[] = [
    { id: 'm1', chatId: 'chat-ines', senderId: 'c-ines', at: now - 26 * HOUR, text: 'Did you get the notes from Thursday?', state: 'delivered' },
    { id: 'm2', chatId: 'chat-ines', senderId: 'c-ines', at: now - 25 * HOUR, text: '', state: 'delivered', unreadable: true },
    {
      id: 'm3', chatId: 'chat-ines', senderId: 'self', at: now - 5 * HOUR, state: 'delivered',
      text: 'Yes. The decay rate is **not** linear, it is\n\n$$N(t) = N_0 e^{-\\lambda t}$$\n\nso after $t_{1/2} = \\frac{\\ln 2}{\\lambda}$ half of it is gone. Same as our messages, really.',
    },
    {
      id: 'm4', chatId: 'chat-ines', senderId: 'c-ines', at: now - 4 * HOUR, state: 'delivered',
      attachment: { blobId: 'b1', name: 'harbour.jpg', mime: 'image/jpeg', size: 412_331, isImage: true, thumbnail: svgUrl(160, 'harbour.jpg') },
    },
    {
      id: 'm5', chatId: 'chat-ines', senderId: 'c-ines', at: now - 3 * HOUR, state: 'delivered',
      text: 'Script for the backup, in case:\n\n```bash\nrsync -a --delete ./notes/ /mnt/vault/notes/\n```\n\nSee https://example.org/guide before you run it.',
    },
    {
      id: 'm6', chatId: 'chat-ines', senderId: 'self', at: now - 2 * HOUR, state: 'delivered',
      attachment: { blobId: 'b2', name: 'minutes-2026-11.pdf', mime: 'application/pdf', size: 88_204, isImage: false, expired: true },
    },
    {
      id: 'm6v', chatId: 'chat-ines', senderId: 'c-ines', at: now - 90 * 60_000, state: 'delivered',
      attachment: {
        blobId: 'b3', name: 'Voice message', mime: 'audio/webm', size: 41_200, isImage: false,
        voice: { durationMs: 9_400, waveform: Uint8Array.from({ length: 64 }, (_, i) => Math.round(60 + 180 * Math.abs(Math.sin(i / 4)))) },
      },
    },
    { id: 'm7', chatId: 'chat-ines', senderId: 'self', at: now - 40 * 60_000, text: 'See you at the usual place.', state: 'sent' },
  ];
  const group: ChatMessage[] = [
    { id: 'g1', chatId: 'chat-reading', senderId: 'c-ruth', at: now - 50 * HOUR, text: 'Next book: *The Rings of Saturn*.', state: 'delivered' },
    {
      id: 'g2', chatId: 'chat-reading', senderId: 'c-tomasz', at: now - 49 * HOUR, text: 'Fine by me. Chapter 1–3 by Sunday?', state: 'delivered',
      replyTo: { id: 'g1', senderId: 'c-ruth', preview: 'Next book: *The Rings of Saturn*.' }, reactions: [{ emoji: '👍', senderIds: ['c-ruth', 'self'] }],
    },
  ];
  const compromised: ChatMessage[] = [
    { id: 'x1', chatId: 'chat-allotment', senderId: 'c-tomasz', at: now - 80 * HOUR, text: 'Water rota for December attached soon.', state: 'delivered' },
  ];
  return {
    session: null,
    displayName: 'Mara',
    duress: null,
    password: '',
    contacts,
    chats: [
      { id: 'chat-ines', kind: 'direct', title: 'Ines', memberIds: ['c-ines'], unread: 2, lastMessage: { preview: 'See you at the usual place.', at: now - 40 * 60_000, fromSelf: true } },
      { id: 'chat-reading', kind: 'group', title: 'Reading circle', memberIds: ['c-ruth', 'c-tomasz'], unread: 0, admins: ['self', 'c-ruth'], isAdmin: true, lastMessage: { preview: 'Fine by me. Chapter 1–3 by Sunday?', at: now - 49 * HOUR, fromSelf: false } },
      { id: 'chat-allotment', kind: 'group', title: 'Allotment', memberIds: ['c-tomasz'], unread: 0, compromised: true, admins: ['c-tomasz'], isAdmin: false, lastMessage: { preview: 'Water rota for December attached soon.', at: now - 80 * HOUR, fromSelf: false } },
    ],
    messages: new Map([
      ['chat-ines', ines],
      ['chat-reading', group],
      ['chat-allotment', compromised],
    ]),
    devices: [
      { deviceId: 'd-7f3a9c', createdAt: now - 30 * 24 * HOUR, current: true, pending: false },
      { deviceId: 'd-21be04', createdAt: now - 12 * 24 * HOUR, current: false, pending: false },
    ],
    invites: [
      { inviteId: 'i-1', code: '', expiresAt: now + 30 * HOUR, used: false },
      { inviteId: 'i-2', code: '', expiresAt: now - 10 * HOUR, used: true },
    ],
    accounts: [
      { accountId: '8f1c2a7e90b34d51', createdAt: now - 40 * 24 * HOUR, usageBytes: 182 * MiB, quotaBytes: 1024 * MiB, disabled: false, isAdmin: true, devices: 2 },
      { accountId: '3b77d0e15a6c9f28', createdAt: now - 20 * 24 * HOUR, usageBytes: 41 * MiB, quotaBytes: 1024 * MiB, disabled: false, isAdmin: false, devices: 1 },
      { accountId: 'c0e94a1d27f8b365', createdAt: now - 3 * 24 * HOUR, usageBytes: 0, quotaBytes: 512 * MiB, disabled: true, isAdmin: false, devices: 1 },
    ],
    inviteeTrust: null,
    privacy: { readReceipts: false, typingIndicators: false },
    avatars: new Map(),
    settings: {
      messageRetentionDays: 30,
      attachmentRetentionDays: 30,
      defaultQuotaBytes: 1024 * MiB,
      instanceCapBytes: 50 * 1024 * MiB,
      maxFileBytes: 200 * MiB,
      maxAccounts: 500,
      maxGroupMembers: 64,
    },
  };
}

const BACKUP_MAGIC = 'NAISHO-BACKUP-1\n';

/** FileReader rather than Blob.arrayBuffer: the test DOM has only the former. */
function readHead(blob: Blob): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(new Uint8Array(r.result as ArrayBuffer));
    r.onerror = () => reject(r.error);
    r.readAsArrayBuffer(blob);
  });
}

async function checkBackup(file: Blob | Uint8Array, recoveryCode: string): Promise<void> {
  const head = file instanceof Uint8Array ? file.slice(0, BACKUP_MAGIC.length) : await readHead(file.slice(0, BACKUP_MAGIC.length));
  if (new TextDecoder().decode(head) !== BACKUP_MAGIC) throw codedError('backup-bad-file');
  if (!/^naisho-backup:/i.test(recoveryCode.trim()) || /WRONG/i.test(recoveryCode)) throw codedError('backup-wrong-code');
}

/** The mock's stand-in for `backupInstance`: every backup belongs to the mock instance. */
export async function mockBackupInstance(file: Blob, recoveryCode: string): Promise<string> {
  await checkBackup(file, recoveryCode);
  return 'https://naisho.example.org';
}

export function createMockNaisho(options: NaishoOptions, mock: MockOptions = {}): Naisho {
  const delayMs = mock.delayMs ?? 350;
  const wait = <T>(value: T, ms = delayMs): Promise<T> => new Promise((r) => setTimeout(() => r(value), ms));
  const listeners = new Set<(e: NaishoEvent) => void>();
  const emit = (e: NaishoEvent) => listeners.forEach((l) => l(e));
  let s = seed();
  // Like the core: the remembered login (and with it the instance) lives in the secure store, under 'login'.
  const remember = (loginName: string) =>
    options.secureStore.set('login', new TextEncoder().encode(JSON.stringify({ instanceUrl: options.instanceUrl, loginName })));

  const checkPassword = async (password: string) => {
    await wait(null);
    if (s.duress !== null && password === s.duress) {
      await wipe();
      emit({ type: 'wiped' });
      throw codedError('wiped');
    }
    if (password === 'wrong' || !password) throw codedError('wrong-password');
  };
  const requireSession = () => {
    if (!s.session) throw new Error('not logged in');
    return s.session;
  };
  const newSession = (loginName: string): Session => ({
    accountId: '8f1c2a7e90b34d51',
    deviceId: 'd-7f3a9c',
    isAdmin: loginName.toLowerCase() !== 'member',
  });
  const wipe = async () => {
    s = seed();
    await options.secureStore.clear();
  };
  const chat = (id: string) => {
    const c = s.chats.find((x) => x.id === id);
    if (!c) throw new Error('no such chat');
    return c;
  };
  const push = (m: ChatMessage, preview: string) => {
    const list = s.messages.get(m.chatId) ?? [];
    list.push(m);
    s.messages.set(m.chatId, list);
    const c = chat(m.chatId);
    c.lastMessage = { preview, at: m.at, fromSelf: m.senderId === 'self' };
    emit({ type: 'message', message: m });
    emit({ type: 'chats-changed' });
  };
  const find = (chatId: string, id: string) => {
    const m = (s.messages.get(chatId) ?? []).find((x) => x.id === id && !x.deleted);
    if (!m) throw codedError('unknown-message');
    return m;
  };
  const system = (chatId: string, sys: NonNullable<ChatMessage['system']>) => {
    const m: ChatMessage = { id: 'm-' + digits(10), chatId, senderId: 'self', at: Date.now(), state: 'sent', system: sys };
    const list = s.messages.get(chatId) ?? [];
    list.push(m);
    s.messages.set(chatId, list);
    emit({ type: 'message', message: m });
  };
  const expiry = (chatId: string) => {
    const t = chat(chatId).disappearAfter;
    return t ? Date.now() + t * 1000 : undefined;
  };
  const progress = async (onProgress?: (f: number) => void) => {
    for (let i = 1; i <= 5; i++) {
      await wait(null, delayMs / 3);
      onProgress?.(i / 5);
    }
  };
  const deliver = (m: ChatMessage) => {
    setTimeout(() => {
      m.state = 'sent';
      emit({ type: 'message-state', chatId: m.chatId, messageId: m.id, state: 'sent' });
    }, delayMs);
    setTimeout(() => {
      m.state = 'delivered';
      emit({ type: 'message-state', chatId: m.chatId, messageId: m.id, state: 'delivered' });
    }, delayMs * 4);
    // With read receipts on, the mock's contacts read everything a moment later.
    if (s.privacy.readReceipts)
      setTimeout(() => {
        m.state = 'read';
        emit({ type: 'message-state', chatId: m.chatId, messageId: m.id, state: 'read' });
      }, delayMs * 8);
  };

  // One in-person exchange. Mock conventions: a code containing "WRONG" is not the answer to an invitation.
  const exchange = async (invite?: AdminInvite): Promise<TrustExchange> => {
    await wait(null, delayMs / 2);
    let pending: Contact | null = null;
    return {
      myCode: { text: randomCode('naisho-trust:', 60), expiresAt: Date.now() + 10 * 60_000 },
      async acceptTheirCode(text) {
        await wait(null);
        if (!/^naisho-trust:/i.test(text.trim())) throw new Error('invalid code');
        if (invite && /WRONG/i.test(text)) throw codedError('not-invite-answer');
        const safetyCode = safety();
        pending = { id: 'c-' + digits(8), displayName: invite ? 'Bea' : 'New contact', safetyCode, trustedAt: 0, state: 'pending' };
        return { safetyCode, contactId: pending.id };
      },
      async confirm(displayNameForThem) {
        await wait(null, delayMs * 2);
        if (!pending) throw new Error('no code yet');
        const contact: Contact = { ...pending, displayName: displayNameForThem || pending.displayName, state: 'trusted', trustedAt: Date.now() };
        s.contacts.push(contact);
        if (invite) invite.trust = undefined;
        emit({ type: 'contacts-changed' });
        return contact;
      },
      cancel: () => void (pending = null),
    };
  };

  const naisho: Naisho = {
    instance: () => wait({ version: '0.1.0-mock', retention: { messagesDays: 30, attachmentsDays: 30 }, limits: { maxFileBytes: 200 * MiB, maxGroupMembers: 64 } }),

    async register(inviteCode, loginName, password, displayName) {
      await wait(null);
      if (!/^naisho-invite:/i.test(inviteCode.trim())) throw new Error('invalid invite');
      if (loginName.toLowerCase() === 'taken') throw codedError('login-name-taken');
      s.displayName = displayName;
      s.password = password;
      s.contacts = [];
      s.chats = [];
      s.messages = new Map();
      s.devices = [s.devices[0]!];
      s.session = newSession(loginName);
      if (inviteCode.includes('!')) {
        // Invite and trust in one: the inviter is pending until both confirmed.
        const contact: Contact = { id: 'c-inviter', displayName: '', safetyCode: safety(), trustedAt: 0, state: 'pending' };
        s.contacts = [contact];
        s.inviteeTrust = { contactId: contact.id, code: randomCode('naisho-trust:', 60), safetyCode: contact.safetyCode };
      }
      await remember(loginName);
      return s.session;
    },

    async login(loginName, password): Promise<LoginResult> {
      await wait(null, delayMs * 2);
      if (password === 'jericho' || (s.duress !== null && password === s.duress)) {
        await wipe();
        return { kind: 'fresh' };
      }
      if (password === 'wrong' || password.length < 4) throw new Error('login failed');
      await remember(loginName);
      if (loginName.toLowerCase() === 'newdevice') return { kind: 'link-required' };
      s.session = newSession(loginName);
      return { kind: 'ok', session: s.session };
    },

    async logout() {
      s.session = null;
    },
    async rememberedLogin() {
      const v = await options.secureStore.get('login');
      if (!v) return null;
      try {
        return JSON.parse(new TextDecoder().decode(v)) as { instanceUrl: string; loginName: string };
      } catch {
        return null;
      }
    },

    startDeviceLink(): DeviceLinkOffer {
      let cancelled = false;
      let shown = '';
      return {
        code: { text: randomCode('naisho-link:'), expiresAt: Date.now() + 10 * 60_000 },
        async waitForDevice() {
          await wait(null, delayMs * 6);
          if (cancelled) throw new Error('cancelled');
          shown = digits(6);
          return { confirmationCode: shown };
        },
        async approve(password, confirmationCode, onProgress) {
          if (!shown || confirmationCode.replace(/\s/g, '') !== shown) throw codedError('link-code-mismatch');
          await checkPassword(password);
          await progress(onProgress);
          s.devices.push({ deviceId: 'd-' + digits(6), createdAt: Date.now(), current: false, pending: false });
        },
        cancel: () => void (cancelled = true),
      };
    },

    joinDeviceLink(): DeviceLinkJoin {
      return {
        async useCode(text) {
          await wait(null);
          if (!/^naisho-link:/i.test(text.trim())) throw new Error('invalid code');
          return { confirmationCode: digits(6) };
        },
        async complete(onProgress) {
          await wait(null, delayMs * 3);
          await progress(onProgress);
          s.session = newSession((await naisho.rememberedLogin())?.loginName ?? '');
          return s.session;
        },
        cancel: () => undefined,
      };
    },

    profile: async () => ({ displayName: s.displayName }),
    async setDisplayName(name) {
      requireSession();
      s.displayName = name;
    },
    contacts: async () => s.contacts.map((c) => ({ ...c })),

    startTrustExchange: () => exchange(),
    resumeInviteTrust: async (inviteId) => {
      const invite = s.invites.find((i) => i.inviteId === inviteId && i.trust);
      if (!invite) throw codedError('no-pending-invite');
      return exchange(invite);
    },
    async pendingInviteeTrust(): Promise<InviteeTrust | null> {
      const t = s.inviteeTrust;
      if (!t) return null;
      return {
        myCode: { text: t.code },
        safetyCode: t.safetyCode,
        contactId: t.contactId,
        async confirm() {
          await wait(null, delayMs * 2);
          const c = s.contacts.find((x) => x.id === t.contactId)!;
          Object.assign(c, { displayName: 'Ada', state: 'trusted', trustedAt: Date.now() });
          s.inviteeTrust = null;
          emit({ type: 'contacts-changed' });
          return { ...c };
        },
        async dismiss() {
          s.inviteeTrust = null;
        },
      };
    },
    async revokeTrust(contactId) {
      await wait(null);
      const c = s.contacts.find((x) => x.id === contactId);
      if (c) c.state = 'revoked';
      s.chats = s.chats.filter((ch) => !(ch.kind === 'direct' && ch.memberIds[0] === contactId));
      emit({ type: 'contacts-changed' });
      emit({ type: 'chats-changed' });
    },

    chats: async () => s.chats.map((c) => ({ ...c })).sort((a, b) => (b.lastMessage?.at ?? 0) - (a.lastMessage?.at ?? 0)),

    async openDirectChat(contactId) {
      const existing = s.chats.find((c) => c.kind === 'direct' && c.memberIds[0] === contactId);
      if (existing) return existing.id;
      const contact = s.contacts.find((c) => c.id === contactId && c.state === 'trusted');
      if (!contact) throw new Error('not trusted');
      const id = 'chat-' + contactId;
      s.chats.push({ id, kind: 'direct', title: contact.displayName, memberIds: [contactId], unread: 0 });
      s.messages.set(id, []);
      emit({ type: 'chats-changed' });
      return id;
    },

    async createGroup(name, contactIds) {
      await wait(null);
      const id = 'chat-' + digits(8);
      s.chats.push({ id, kind: 'group', title: name, memberIds: [], unread: 0 });
      s.messages.set(id, []);
      emit({ type: 'chats-changed' });
      contactIds.forEach((cid, i) => setTimeout(() => void naisho.addToGroup(id, cid), delayMs * (i + 1)));
      return id;
    },

    async addToGroup(chatId, contactId) {
      const c = chat(chatId);
      // The mock pretends that someone in every group distrusts Tomasz, so the neutral failure can be seen.
      const ok = contactId !== 'c-tomasz';
      if (ok && !c.memberIds.includes(contactId)) c.memberIds.push(contactId);
      emit({ type: 'group-add-result', chatId, contactId, ok });
      emit({ type: 'chats-changed' });
    },

    async leaveGroup(chatId) {
      s.chats = s.chats.filter((c) => c.id !== chatId);
      emit({ type: 'chats-changed' });
    },

    messages: async (chatId) => (s.messages.get(chatId) ?? []).map((m) => ({ ...m })),

    async sendText(chatId, markdown, opts) {
      if (chat(chatId).compromised) throw new Error('sending disabled');
      const m: ChatMessage = { id: 'm-' + digits(10), chatId, senderId: 'self', at: Date.now(), text: markdown, state: 'sending', expiresAt: expiry(chatId) };
      if (opts?.replyTo) {
        const t = find(chatId, opts.replyTo);
        m.replyTo = { id: t.id, senderId: t.senderId, preview: t.deleted ? 'Deleted message' : (t.text ?? t.attachment?.name ?? '').slice(0, 100) };
      }
      if (opts?.mentions?.length) m.mentions = opts.mentions;
      push(m, markdown.slice(0, 80));
      deliver(m);
      return { ...m };
    },

    async sendFile(chatId, file, name, onProgress) {
      if (chat(chatId).compromised) throw new Error('sending disabled');
      await progress(onProgress);
      const isImage = file.type.startsWith('image/');
      const thumbnail = isImage && typeof URL.createObjectURL === 'function' ? URL.createObjectURL(file) : undefined;
      const m: ChatMessage = {
        id: 'm-' + digits(10), chatId, senderId: 'self', at: Date.now(), state: 'sending', expiresAt: expiry(chatId),
        attachment: { blobId: 'b-' + digits(8), name, mime: file.type || 'application/octet-stream', size: file.size, isImage, thumbnail },
      };
      push(m, isImage ? 'Image' : name);
      deliver(m);
      return { ...m };
    },

    async sendVoice(chatId, audio, durationMs, waveform, onProgress) {
      if (chat(chatId).compromised) throw new Error('sending disabled');
      if (!/^audio\/(webm|mp4)/.test(audio.type) || waveform.length !== 64 || durationMs <= 0 || durationMs > 302_000) throw codedError('bad-voice');
      await progress(onProgress);
      const mime = audio.type.split(';')[0]!;
      const m: ChatMessage = {
        id: 'm-' + digits(10), chatId, senderId: 'self', at: Date.now(), state: 'sending', expiresAt: expiry(chatId),
        attachment: { blobId: 'b-' + digits(8), name: 'Voice message', mime, size: audio.size, isImage: false, voice: { durationMs, waveform: Uint8Array.from(waveform) } },
      };
      push(m, 'Voice message');
      deliver(m);
      return { ...m };
    },

    async openAttachment(messageId, onProgress) {
      await progress(onProgress);
      const m = [...s.messages.values()].flat().find((x) => x.id === messageId);
      const a = m?.attachment;
      if (!a || a.expired) throw new Error('attachment expired');
      if (a.isImage) return { url: svgUrl(200, a.name), name: a.name, mime: a.mime }; // fresh: the app revokes it
      const blob = new Blob(['mock attachment'], { type: a.mime });
      return { url: URL.createObjectURL(blob), name: a.name, mime: a.mime };
    },

    async setDisappearing(chatId, seconds) {
      if (![0, 300, 3600, 86_400, 604_800].includes(seconds)) throw codedError('bad-timer');
      const c = chat(chatId);
      if (c.compromised) throw new Error('sending disabled');
      await wait(null, delayMs / 2);
      c.disappearAfter = seconds || undefined;
      const m: ChatMessage = { id: 'm-' + digits(10), chatId, senderId: 'self', at: Date.now(), state: 'sent', system: { kind: 'timer', seconds, by: 'self' } };
      const list = s.messages.get(chatId) ?? [];
      list.push(m);
      s.messages.set(chatId, list);
      emit({ type: 'message', message: m });
      emit({ type: 'chats-changed' });
    },

    async purgeExpired() {
      const now = Date.now();
      for (const [chatId, list] of s.messages) {
        const gone = list.filter((m) => m.expiresAt !== undefined && m.expiresAt <= now).map((m) => m.id);
        if (!gone.length) continue;
        s.messages.set(chatId, list.filter((m) => !gone.includes(m.id)));
        emit({ type: 'messages-removed', chatId, messageIds: gone });
      }
    },

    async markRead(chatId) {
      const c = s.chats.find((x) => x.id === chatId);
      if (c && (c.unread || c.mentioned)) {
        c.unread = 0;
        c.mentioned = undefined;
        emit({ type: 'chats-changed' });
      }
    },

    async react(chatId, messageId, emoji) {
      const m = find(chatId, messageId);
      const rest = (m.reactions ?? []).map((r) => ({ ...r, senderIds: r.senderIds.filter((x) => x !== 'self') })).filter((r) => r.senderIds.length);
      if (emoji) {
        const r = rest.find((x) => x.emoji === emoji);
        if (r) r.senderIds.push('self');
        else rest.push({ emoji, senderIds: ['self'] });
      }
      m.reactions = rest.length ? rest : undefined;
      emit({ type: 'message-updated', message: { ...m } });
    },

    async editMessage(chatId, messageId, markdown) {
      const m = find(chatId, messageId);
      if (m.senderId !== 'self') throw codedError('not-own-message');
      m.text = markdown;
      m.editedAt = Date.now();
      emit({ type: 'message-updated', message: { ...m } });
    },

    async deleteMessage(chatId, messageId, forMe) {
      const m = find(chatId, messageId);
      if (forMe) {
        s.messages.set(chatId, (s.messages.get(chatId) ?? []).filter((x) => x.id !== messageId));
        emit({ type: 'messages-removed', chatId, messageIds: [messageId] });
        return;
      }
      if (m.senderId !== 'self') throw codedError('not-own-message');
      for (const k of ['text', 'attachment', 'reactions', 'editedAt', 'replyTo', 'mentions'] as const) delete m[k];
      m.deleted = true;
      emit({ type: 'message-updated', message: { ...m } });
    },

    typing(chatId) {
      // The mock's contacts answer in kind: someone in the chat "types" for a moment.
      if (!s.privacy.typingIndicators) return;
      const other = chat(chatId).memberIds[0];
      if (other) setTimeout(() => emit({ type: 'typing', chatId, senderId: other, until: Date.now() + 3000 }), delayMs);
    },

    privacy: async () => ({ ...s.privacy }),
    async setPrivacy(change) {
      await wait(null, delayMs / 2);
      s.privacy = { ...s.privacy, ...Object.fromEntries(Object.entries(change).filter(([, v]) => typeof v === 'boolean')) };
    },

    async updateGroup(chatId, change) {
      const c = chat(chatId);
      if (!c.isAdmin) throw codedError('not-admin');
      await wait(null, delayMs / 2);
      if (change.name !== undefined) {
        c.title = change.name.trim();
        system(chatId, { kind: 'group', change: 'name', name: c.title, by: 'self' });
      }
      if (change.avatar !== undefined) {
        if (change.avatar) s.avatars.set(chatId, change.avatar);
        else s.avatars.delete(chatId);
        c.avatarId = change.avatar ? digits(8) : undefined;
        system(chatId, { kind: 'group', change: 'avatar', by: 'self' });
      }
      emit({ type: 'chats-changed' });
    },
    async removeFromGroup(chatId, contactId) {
      const c = chat(chatId);
      if (!c.isAdmin) throw codedError('not-admin');
      c.memberIds = c.memberIds.filter((x) => x !== contactId);
      c.admins = c.admins?.filter((x) => x !== contactId);
      system(chatId, { kind: 'group', change: 'removed', who: contactId, by: 'self' });
      emit({ type: 'chats-changed' });
    },
    async setAdmin(chatId, contactId, admin) {
      const c = chat(chatId);
      if (!c.isAdmin) throw codedError('not-admin');
      const admins = new Set(c.admins ?? []);
      if (admin) admins.add(contactId);
      else admins.delete(contactId);
      if (!admins.size) throw codedError('last-admin');
      c.admins = [...admins];
      c.isAdmin = admins.has('self');
      system(chatId, { kind: 'group', change: 'admins', by: 'self' });
      emit({ type: 'chats-changed' });
    },
    async groupAvatar(chatId) {
      const b = s.avatars.get(chatId);
      return b && typeof URL.createObjectURL === 'function' ? URL.createObjectURL(b) : null;
    },

    devices: async () => s.devices.map((d) => ({ ...d })),
    async backupInfo() {
      const b = s.devices.find((d) => d.backup);
      return b ? { deviceId: b.deviceId, createdAt: b.createdAt } : null;
    },
    async createBackup(password) {
      await checkPassword(password);
      const info = { deviceId: 'b-' + digits(6), createdAt: Date.now() };
      s.devices = [...s.devices.filter((d) => !d.backup), { ...info, current: false, pending: false, backup: true }];
      const code = digits(32).replace(/(.{5})/g, '$1-').replace(/-$/, '');
      return {
        file: new Blob([BACKUP_MAGIC, 'mock'], { type: 'application/octet-stream' }),
        fileName: `naisho-backup-${new Date().toISOString().slice(0, 10)}.naisho`,
        recoveryCode: `naisho-backup:${code}`,
        info,
      };
    },
    async deleteBackup(password) {
      await checkPassword(password);
      s.devices = s.devices.filter((d) => !d.backup);
    },
    async restoreBackup(file, recoveryCode, loginName, password): Promise<LoginResult> {
      await checkBackup(file, recoveryCode);
      const r = await this.login(loginName, password);
      if (r.kind === 'ok') s.devices = [{ deviceId: r.session.deviceId, createdAt: Date.now(), current: true, pending: false }];
      return r.kind === 'link-required' ? { kind: 'ok', session: (s.session = newSession(loginName)) } : r;
    },
    async removeDevice(deviceId, password) {
      await checkPassword(password);
      s.devices = s.devices.filter((d) => d.deviceId !== deviceId);
    },
    async changePassword(oldPassword, newPassword) {
      await wait(null, delayMs * 2);
      if (oldPassword === 'wrong') throw codedError('wrong-password');
      if (newPassword.length < 8) throw new Error('password change failed');
      s.password = newPassword;
    },
    hasDuressPassword: async () => s.duress !== null,
    async setDuressPassword(currentPassword, duressPassword) {
      await wait(null, delayMs * 2);
      if (currentPassword === 'wrong') throw codedError('wrong-password');
      if (duressPassword === currentPassword) throw new Error('rejected');
      s.duress = duressPassword;
    },
    async removeDuressPassword(password) {
      await checkPassword(password);
      s.duress = null;
    },
    async destroyAccount(password) {
      await checkPassword(password);
      await wait(null, delayMs * 2);
      await wipe();
    },
    usage: async () => ({ usageBytes: 182 * MiB, quotaBytes: 1024 * MiB }),
    async enableNotifications(subscription) {
      await wait(null);
      if (!/^https:\/\//.test(subscription.endpoint)) throw new Error('bad-subscription');
    },
    disableNotifications: async () => undefined,
    // A fixed, well-formed uncompressed P-256 point: the mock never reaches a push service.
    vapidPublicKey: async () => Uint8Array.from({ length: 65 }, (_, i) => (i === 0 ? 4 : i)),

    admin: {
      async createInvite(expiresHours = 48, opts) {
        await wait(null);
        const secret = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const invite: AdminInvite = {
          inviteId: 'i-' + digits(6),
          code: `naisho-invite:${options.instanceUrl}#${secret}${opts?.trust ? '!' + trustBody() : ''}`,
          expiresAt: Date.now() + expiresHours * HOUR,
          used: false,
          trust: opts?.trust || undefined,
        };
        s.invites.unshift({ ...invite, code: '' });
        return invite;
      },
      invites: async () => s.invites.map((i) => ({ ...i })),
      async revokeInvite(inviteId) {
        s.invites = s.invites.filter((i) => i.inviteId !== inviteId);
      },
      accounts: async () => s.accounts.map((a) => ({ ...a })),
      async updateAccount(accountId, change) {
        const a = s.accounts.find((x) => x.accountId === accountId);
        if (a) Object.assign(a, change);
      },
      async deleteAccount(accountId) {
        s.accounts = s.accounts.filter((a) => a.accountId !== accountId);
      },
      settings: async () => ({ ...s.settings }),
      async updateSettings(settings) {
        await wait(null);
        s.settings = { ...settings };
      },
    },

    on(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
  return naisho;
}
