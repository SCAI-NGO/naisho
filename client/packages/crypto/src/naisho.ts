// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The app-facing client (facade.ts): accounts, devices, trust, chats and groups on top of OpenMLS, libsodium and
// OPAQUE. All state-changing work runs through one serial queue per session, so MLS state, cursors and the local
// database never race. Nothing leaves this module unencrypted.

import { decode, encode } from '@msgpack/msgpack';
import { open, seal } from './aead.js';
import { Api, ApiError, toTime } from './api.js';
import { decryptBlob, encryptBlob, encryptedSize, rechunk, streamOf } from './blobstream.js';
import { type Bytes, b64url, compare, concat, equal, fromB64url, hex, idBytes, utf8 } from './bytes.js';
import { type BackupSecrets, MAX_BACKUP_BYTES, decodeRecoveryCode, newRecoveryCode, openBackupFile, openInner, sealBackupFile, sealInner } from './backup.js';
import { parseInviteCode } from './codes.js';
import { type IdentityKeys, makeCredential, verifyCredential } from './credential.js';
import type {
  AdminInvite,
  Attachment,
  BackupInfo,
  ChatMessage,
  ChatSummary,
  Contact,
  DeviceInfo,
  DeviceLinkJoin,
  DeviceLinkOffer,
  InstanceInfo,
  InviteeTrust,
  LoginResult,
  Naisho,
  NaishoEvent,
  NaishoOptions,
  NewBackup,
  PushSubscriptionInfo,
  SecureStore,
  Session,
  TrustExchange,
} from './facade.js';
import { type DeviceEntry, type DeviceList, listed, openDeviceList, signDeviceList } from './devicelist.js';
import { hkdf } from './kdf.js';
import { LINK_TTL_MS, confirmationCode, decodeLinkCode, encodeLinkCode, linkChannel, linkCommitment, linkKeys } from './link.js';
import {
  type AttachmentRef,
  DISAPPEAR_OPTIONS,
  MAX_AVATAR,
  MAX_MENTIONS,
  MAX_READ_IDS,
  MAX_TEXT,
  MAX_THUMBNAIL,
  MAX_VOICE_MS,
  type Payload,
  VOICE_WAVEFORM,
  type SyncedContact,
  decodePayload,
  encodePayload,
  reactionOk,
  sanitiseFileName,
} from './messages.js';
import { type CommitOut, type MemberInfo, MlsClient, type Processed, type WelcomeInfo, ensureMls } from './mls.js';
import { opaqueLogin, opaqueReady, opaqueRegister } from './opaque.js';
import { openPoolEntry, sealPoolEntry } from './pool.js';
import { PUSH_SECURE_KEYS, PushWake, bounded, deviceKey, loadRegistration, parseRegistration } from './push.js';
import { safetyCode } from './safety.js';
import { na, randomBytes, ready, wipe } from './sodium.js';
import { openStored, sealStored, sskWrapId, unwrapSsk, wrapSsk } from './ssk.js';
import { type StoredMessage, Store } from './store.js';
import {
  type TrustCode,
  type TrustKeys,
  decodeTrustCode,
  deriveTrust,
  encodeTrustCode,
  inviteAnswerNonce,
  keyConfirmation,
  openTrustMessage,
  sealTrustMessage,
  trustCodeBody,
  trustKeysFrom,
  trustTranscript,
} from './trust.js';
import { rewrapOuter, unwrapMk, wrapMk } from './wrap.js';
import { PublishError, RouteSocket, type WebSocketCtor } from './ws.js';

const DAY = 86_400_000;

/** Random spreads against timing correlation by the server (spec §1 C5). Tests shorten them. */
export const timing = { sskSpreadMs: 8_000, autoChatMs: 30_000, claimGapMs: 1_500 };
const VOTE_BUDGET = 5;
const VOTE_WINDOW_MS = 10 * 60_000;
const PROPOSAL_TIMEOUT_MS = 2 * 60_000;
const RESYNC_INTERVAL_MS = 10 * 60_000;
const MAX_RETENTION_DAYS = 365;
/** Everything this core keeps in the secure store (removed one by one if `clear` fails). */
const SECURE_KEYS = ['device-secret', 'device-auth-sk', 'device-auth-pk', 'device-id', 'login', ...PUSH_SECURE_KEYS];
const TRANSPORT_CHUNK = 1 << 20;
/** Typing indicators (0.2.0 spec §2): sent at most every 4 s per chat, shown for 6 s after the last one. */
const TYPING_SEND_MS = 4_000;
const TYPING_SHOWN_MS = 6_000;
const LINK_PART = 128 * 1024;
const KEY_PACKAGES_PER_LOGIN = 5;
/** Disappearing messages (additions spec C): the purge runs this often while the app is open. */
const EXPIRY_PURGE_MS = 60_000;
/**
 * How far the server's clock may move this device's expiry clock forward (audit 2): a clock set back, say on a
 * seized phone, must not keep disappearing messages. Only forward, and only for disappearing messages, so a hostile
 * server can at most make those go early; never beyond the longest timer.
 */
const MAX_CLOCK_AHEAD_MS = 366 * 86_400_000;
const MAX_BLOB_TRASH = 1000;
/** Invite and trust in one (additions spec B): a pending exchange lives at most as long as the longest invite. */
const INVITE_TRUST_MAX_MS = 7 * DAY;
const MAX_INVITE_TRUSTS = 50;
/** Destroying the account: how long to wait for the own wipe signal's echo, and the grace after it (sendWipeSignal). */
const WIPE_ECHO_MS = 2_000;
const WIPE_GRACE_MS = 250;
/** After a restore, joined groups learn the new SSK salt for this long (0.2.0 spec §5). */
const ANNOUNCE_SALT_MS = 30 * DAY;
const SAFE_MIME = /^(image\/(jpeg|png|webp|gif|avif)|audio\/(mpeg|ogg|mp4|aac|webm|wav)|video\/(mp4|webm|ogg)|application\/pdf)$/;

// ---- persisted state ----

interface AccountState {
  accountId: string;
  isAdmin: boolean;
  identity: IdentityKeys;
  ssk: Bytes; // the current SSK (= sskKeys at the last generation)
  /** Every SSK generation (spec §9): a device removal rotates the SSK; older ones still open stored history. */
  sskKeys: Bytes[];
  /** The wrap salt of each generation (generation 0: empty). New salts reach contacts over MLS only. */
  sskSalts: Bytes[];
  /** Signed, versioned list of this account's devices (spec §6.5). */
  deviceList: Bytes;
  poolId: Bytes;
  poolSecret: Bytes; // seals the pool entries (KeyPackage + welcome route); shared with contacts in the trust code
  displayName: string;
  signalRoute: Bytes;
  signalKey: Bytes;
  hasDuress: boolean;
  /** Read receipts and typing indicators (0.2.0 spec §2): both off unless the user switched them on. */
  prefs?: { readReceipts?: boolean; typing?: boolean };
  /** The current backup's dormant device (0.2.0 spec §5), known to every own device through self-sync. */
  backupId?: string;
  /** The one self group (spec §6.4). Pinned at registration and moved with the device link; no other group is ever
   * treated as the self group, so a second "self" group (from a seized device or anyone) cannot sync state. */
  selfGroupId: Bytes;
}

interface DeviceState {
  welcomeRoute: Bytes;
  welcomeCursor: number;
  signalCursor: number;
  /** Restored from a backup (0.2.0 spec §5): until then, every group this device joins learns its new SSK salt. */
  announceSaltUntil?: number;
}

interface ContactRec extends SyncedContact {
  safetyCode: string;
  transcript?: Bytes; // while pending: hash of both trust codes as this device saw them (key confirmation)
  wrapPending?: boolean; // trusted, but our SSK wrap upload has not gone through yet
  myConfirmed?: boolean;
  theirConfirmed?: boolean;
}

interface GroupRec {
  groupId: Bytes;
  kind: 'self' | 'direct' | 'group';
  name: string;
  peer?: string; // direct groups: the contact id
  route: Bytes;
  cursor: number;
  awaitingTrust?: boolean;
  compromised?: boolean;
  resyncing?: boolean; // stuck on an old epoch; waiting for a fresh Welcome from an own device (audit M7)
  resyncAt?: number;
  /** Groups (0.2.0 spec §3): admins as hex identity keys (own included); absent = a group from 0.1.0, all admins. */
  admins?: string[];
  /** Groups: a small JPEG or WebP, set by an admin. */
  avatar?: Bytes;
}

interface ChatMeta {
  unread: number;
  // No preview text here: it is computed from the message (sealed under the sender's SSK) when listed, so a revoked
  // SSK takes the preview with it (audit M6).
  last?: { messageId: string; at: number; fromSelf: boolean };
  /** Disappearing messages (additions spec C): the chat's timer in seconds, and the sender time of that setting. */
  disappearAfter?: number;
  disappearSetAt?: number;
  /** An unread message names this account (0.2.0 spec §1.6). */
  mentioned?: boolean;
  /** Ids of received messages not read yet, for the read receipt (at most MAX_READ_IDS, newest kept). */
  unreadIds?: string[];
}

type GroupChange = 'name' | 'avatar' | 'admins' | 'removed';

interface MessageContent {
  text?: string;
  attachment?: AttachmentRef;
  system?: { kind: 'timer'; seconds: number } | { kind: 'group'; change: GroupChange; name?: string; who?: string };
  replyTo?: string;
  mentions?: string[];
}

/** A sealed piece of a message record that someone other than its sender wrote: sealed under the writer's SSK. */
interface SealedBy {
  gen: number;
  body: Bytes;
}

interface MessageRecord extends StoredMessage {
  sender: string; // 'self' or a contact id
  gen?: number; // SSK generation the body is sealed under (absent: 0)
  state: ChatMessage['state'];
  body?: Bytes; // sealed under the sender's SSK; dropped when the sender revokes
  expiresAt?: number; // disappearing: this device deletes it then (inside the sealed record)
  /** 0.2.0 spec §1: one reaction per account (key: contact id or 'self'), each sealed under its writer's SSK. */
  reactions?: Record<string, SealedBy>;
  editedAt?: number;
  deleted?: boolean;
}

/** A message that disappears (additions spec C); `blobs`: our own uploads, deleted on the server at the same time. */
interface Expiring {
  chatId: string;
  at: number;
  blobs?: string[];
}

/** The inviter's half of an invite with trust (additions spec B), kept in the local store until it is answered. */
interface InviteTrustRec {
  inviteId: string;
  expiresAt: number;
  ephSk: Bytes;
  mine: TrustCode;
}

/** The invitee's half: the contact is pending; only the code to show is kept (its ephemeral key is gone already). */
interface InviteeTrustRec {
  contactId: string;
  code: string;
  expiresAt: number;
}

type RouteTarget =
  | { type: 'group'; gid: string }
  | { type: 'welcome' }
  | { type: 'trust'; cid: string }
  | { type: 'signal' }
  | { type: 'link'; onMessage: (body: Bytes) => void };

interface Proposal {
  gid: string;
  candidate: string;
  votes: Map<string, boolean>;
}

interface Ctx {
  accountId: string;
  deviceId: string;
  mk: Bytes;
  store: Store;
  mls: MlsClient;
  account: AccountState;
  device: DeviceState;
  contacts: Map<string, ContactRec>;
  groups: Map<string, GroupRec>;
  chats: Map<string, ChatMeta>;
  trustKeys: Map<string, TrustKeys>;
  ssks: Map<string, Bytes>; // `${contactId}:${generation}` -> that contact's SSK
  theirWraps: Map<string, string>; // wrapId (b64url) -> contact id
  socket: RouteSocket;
  routes: Map<string, RouteTarget>;
  queue: Promise<unknown>;
  retention: { messagesDays: number; attachmentsDays: number };
  timers: ReturnType<typeof setInterval>[];
  proposals: Map<string, Proposal>;
  voteLog: Map<string, number[]>; // proposer -> times of our automatic votes (rate limit)
  delivered: Map<string, Set<string>>;
  deliveredTimer?: ReturnType<typeof setTimeout>;
  trustWaiters: Map<string, { resolve: () => void; reject: (e: Error) => void }>;
  inviteTrusts: InviteTrustRec[];
  inviteeTrust?: InviteeTrustRec;
  expiring: Map<string, Expiring>; // message id -> when it goes
  clockAhead: number; // ms the server's clock is ahead of ours (0 when it is not): expiry uses our clock plus this
  blobTrash: string[]; // own blobs whose deletion has to be retried
  closed: boolean;
  push: PushWake; // wake tokens (additions spec A.4)
  /** Set while this device destroys the account: its own wipe signal must not wipe it before the server did. */
  destroying?: boolean;
  /** Called with every seq that arrives on the account signal route, before the queue (see destroyAccount). */
  onSignalSeq?: (s: number) => void;
  /** When this device last told each chat that the user types (rate limit, 0.2.0 spec §2). */
  typingSent: Map<string, number>;
}

interface PendingLink {
  token: string;
  accountId: string;
  pendingDeviceId: string;
  exportKey: Bytes;
}

/** The inner layer of a backup file (0.2.0 spec §5). */
interface BackupContent {
  account: AccountState;
  contacts: ContactRec[];
  chats: [string, ChatMeta][];
  history: MessageRecord[];
}

interface LinkTransfer {
  mk: Bytes;
  accountId: string;
  account: AccountState;
  contacts: ContactRec[];
  chats: [string, ChatMeta][];
  history: MessageRecord[];
  groupCount: number;
}

export class NaishoError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

const fail = (code: string): never => {
  throw new NaishoError(code);
};

export function createNaisho(options: NaishoOptions): Naisho {
  return new NaishoClient(options);
}

class NaishoClient implements Naisho {
  private readonly api: Api;
  private readonly fetchFn: NaishoOptions['fetch'];
  private readonly secure: SecureStore;
  private readonly dbName: string;
  private readonly wsUrl: string;
  private readonly WS: WebSocketCtor;
  private readonly listeners = new Set<(e: NaishoEvent) => void>();
  private ctx: Ctx | undefined;
  private pendingLink: PendingLink | undefined;

  constructor(options: NaishoOptions) {
    const base = options.instanceUrl.replace(/\/+$/, '');
    const u = new URL(base);
    if (u.protocol !== 'https:' && u.hostname !== 'localhost' && u.hostname !== '127.0.0.1') fail('instance-must-use-https');
    this.api = new Api(base, options.fetch);
    this.fetchFn = options.fetch;
    this.secure = options.secureStore;
    this.dbName = options.dbName ?? 'naisho';
    this.wsUrl = `${base.replace(/^http/, 'ws')}/api/v1/ws`;
    this.WS = (options.WebSocket ?? (globalThis as unknown as { WebSocket: WebSocketCtor }).WebSocket) as WebSocketCtor;
  }

  private emit(e: NaishoEvent): void {
    for (const l of this.listeners) {
      try {
        l(e);
      } catch {
        // a listener's failure is the app's problem
      }
    }
  }

  on(listener: (event: NaishoEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private get c(): Ctx {
    if (!this.ctx || this.ctx.closed) fail('not-logged-in');
    return this.ctx!;
  }

  /** Runs `fn` after everything queued before it; the queue survives failures. */
  private run<T>(fn: () => Promise<T>): Promise<T> {
    const c = this.c;
    const p = c.queue.then(fn);
    c.queue = p.catch(() => undefined);
    return p;
  }

  private static async init(): Promise<void> {
    await ready();
    await opaqueReady();
    await ensureMls();
  }

  // ---- instance ----

  async instance(): Promise<InstanceInfo> {
    return this.api.instance();
  }

  // ---- registration and login ----

  async register(inviteCode: string, loginName: string, password: string, displayName: string): Promise<Session> {
    await NaishoClient.init();
    const invite = parseInviteCode(inviteCode);
    if (invite.instanceUrl !== this.api.base) fail('invite-for-another-instance');
    if (!loginName.trim() || !password) fail('missing-credentials');
    // Both slots always get a record (the server must not learn whether a duress password exists): slot 1 starts
    // with a random password that is discarded at once.
    const reg = opaqueRegister(password);
    const dummy = opaqueRegister(b64url(randomBytes(32)));
    const start = await this.api.registerStart(invite.secret, loginName.trim(), [reg.registrationRequest, dummy.registrationRequest]);
    const { registrationRecord, exportKey } = reg.finish(start.registrationResponses[0]);
    const slot1 = dummy.finish(start.registrationResponses[1]);
    wipe(slot1.exportKey);

    const s = na();
    const mk = randomBytes(32);
    const deviceSecret = randomBytes(32);
    const deviceAuth = s.crypto_sign_keypair();
    const idk = s.crypto_sign_keypair();
    const wrappedMk = await wrapMk(mk, deviceSecret, exportKey, start.accountId, deviceAuth.publicKey);
    wipe(exportKey);
    const fin = await this.api.registerFinish(start.registrationId, [registrationRecord, slot1.registrationRecord], deviceAuth.publicKey, wrappedMk).catch((e) => {
      // The name was taken in the meantime; the invite is not consumed, so the app can start over.
      if (e instanceof ApiError && e.status === 409) fail('login-name-taken');
      throw e;
    });

    await this.secure.set('device-secret', deviceSecret);
    await this.secure.set('device-auth-sk', deviceAuth.privateKey);
    await this.secure.set('device-auth-pk', deviceAuth.publicKey);
    await this.secure.set('device-id', utf8(fin.deviceId));
    await this.secure.set('login', utf8(JSON.stringify({ instanceUrl: this.api.base, loginName: loginName.trim() })));

    const account: AccountState = {
      accountId: fin.accountId,
      isAdmin: !!fin.isAdmin,
      identity: { pk: idk.publicKey, sk: idk.privateKey },
      ssk: new Uint8Array(0), // set right below
      sskKeys: [],
      sskSalts: [new Uint8Array(0)],
      deviceList: new Uint8Array(0), // set right below
      poolId: randomBytes(32),
      poolSecret: randomBytes(32),
      displayName: displayName.trim().slice(0, 200),
      signalRoute: randomBytes(32),
      signalKey: randomBytes(32),
      hasDuress: false,
      selfGroupId: new Uint8Array(0), // set right below, once the group exists
    };
    const device: DeviceState = { welcomeRoute: randomBytes(32), welcomeCursor: 0, signalCursor: 0 };
    const mls = MlsClient.generate();
    mls.setCredential(makeCredential(account.identity, fin.deviceId, mls.signaturePublicKey()));
    const selfGid = mls.createGroup();
    account.selfGroupId = selfGid;
    account.ssk = randomBytes(32);
    account.sskKeys = [account.ssk];
    account.deviceList = signDeviceList(account.identity, 1, [{ deviceId: fin.deviceId, sigKey: mls.signaturePublicKey() }]);
    const selfGroup: GroupRec = { groupId: selfGid, kind: 'self', name: '', route: mls.exportSecret(selfGid, 'naisho/v1/route', selfGid, 32), cursor: 0 };
    this.api.token = fin.session;
    await this.api.claimPool(account.poolId);
    await this.startSession(fin.session, mk, fin.accountId, fin.deviceId, {
      account,
      device,
      mls,
      groups: [selfGroup],
      contacts: [],
      chats: [],
      history: [],
    });
    // Invite and trust in one: start the invitee's half right away (best effort: a normal exchange still works).
    if (invite.trust) await this.beginInviteeTrust(this.c, invite.trust).catch(() => undefined);
    return { accountId: fin.accountId, deviceId: fin.deviceId, isAdmin: account.isAdmin };
  }

  async login(loginName: string, password: string): Promise<LoginResult> {
    const a = await this.authenticate(loginName, password);
    if (a.kind === 'fresh') return a;
    if (a.kind === 'ok') {
      await this.startSession(a.session, a.mk, a.accountId, a.deviceId);
      return { kind: 'ok', session: { accountId: a.accountId, deviceId: a.deviceId, isAdmin: a.isAdmin } };
    }
    // The server says this device is not (or no longer) active. That could be a lie, so nothing is deleted here:
    // the old local data is replaced only when the user completes a new device link (audit L1).
    this.pendingLink = { token: a.session, accountId: a.accountId, pendingDeviceId: a.pendingDeviceId, exportKey: a.exportKey };
    return { kind: 'link-required' };
  }

  /**
   * The OPAQUE login and the device's part of it. With `device`, logs in as that device (a restored backup, 0.2.0
   * spec §5) and stores its credentials only once the server accepted them; otherwise as the device in the secure
   * store, or as a new (pending) one. The duress password runs Jericho and wipes this device (spec §8).
   */
  private async authenticate(
    loginName: string,
    password: string,
    device?: { deviceId: string; authSk: Bytes; authPk: Bytes; deviceSecret: Bytes },
  ): Promise<
    | { kind: 'fresh' }
    | { kind: 'ok'; session: string; mk: Bytes; accountId: string; deviceId: string; isAdmin: boolean }
    | { kind: 'pending'; session: string; accountId: string; pendingDeviceId: string; exportKey: Bytes }
  > {
    await NaishoClient.init();
    if (this.ctx) await this.logout();
    const l = opaqueLogin(password);
    const start = await this.api.loginStart(loginName.trim(), l.startLoginRequests);
    const hit = l.finish(start.loginResponses);
    if (!hit) fail('login-failed');

    if (hit!.slot === 1) {
      // Duress (spec §8): the server's Jericho, then the local wipe. No wipe signal here: without a session the
      // server would refuse it, and an extra request would make this login look different from a normal one.
      wipe(hit!.exportKey);
      await this.api.loginFinish({ loginId: start.loginId, slot: 1, finishLoginRequest: hit!.finishLoginRequest }).catch(() => undefined);
      await this.decoyFollowUp();
      await this.wipeLocal();
      return { kind: 'fresh' };
    }

    const s = na();
    let deviceIdRaw = device ? utf8(device.deviceId) : await this.secure.get('device-id');
    let authSk = device ? device.authSk : await this.secure.get('device-auth-sk');
    let authPk = device ? device.authPk : await this.secure.get('device-auth-pk');
    if (!authSk || !authPk) {
      const kp = s.crypto_sign_keypair();
      authSk = kp.privateKey;
      authPk = kp.publicKey;
      await this.secure.set('device-auth-sk', authSk);
      await this.secure.set('device-auth-pk', authPk);
      await this.secure.set('device-secret', randomBytes(32));
      deviceIdRaw = null;
    }
    const deviceId = deviceIdRaw ? new TextDecoder().decode(deviceIdRaw) : undefined;
    const res = await this.api.loginFinish({
      loginId: start.loginId,
      slot: 0,
      finishLoginRequest: hit!.finishLoginRequest,
      deviceId,
      deviceSignature: deviceId ? s.crypto_sign_detached(concat(utf8('naisho/v1/login'), fromB64url(start.loginId)), authSk) : undefined,
      devicePublicKey: authPk,
    });

    if (res.wrappedMk && res.session && res.accountId && res.deviceId) {
      if (device && res.deviceId !== device.deviceId) {
        wipe(hit!.exportKey);
        this.api.token = res.session;
        await this.api.logout().catch(() => undefined);
        this.api.token = undefined;
        fail('backup-device-gone');
      }
      const deviceSecret = device ? device.deviceSecret : ((await this.secure.get('device-secret')) ?? fail('device-secret-missing'));
      const mk = await unwrapMk(fromB64url(res.wrappedMk), deviceSecret!, hit!.exportKey, res.accountId, authPk);
      wipe(hit!.exportKey);
      await this.secure.set('login', utf8(JSON.stringify({ instanceUrl: this.api.base, loginName: loginName.trim() })));
      return { kind: 'ok', session: res.session, mk, accountId: res.accountId, deviceId: res.deviceId, isAdmin: !!res.isAdmin };
    }
    if (device) {
      // The backup's dormant device is no longer active (a newer backup, or a removed device): nothing to restore.
      wipe(hit!.exportKey);
      if (res.session) {
        this.api.token = res.session;
        await this.api.logout().catch(() => undefined);
        this.api.token = undefined;
      }
      return fail('backup-device-gone');
    }
    await this.secure.set('login', utf8(JSON.stringify({ instanceUrl: this.api.base, loginName: loginName.trim() })));
    if (res.session && res.pendingDeviceId && res.accountId) {
      return { kind: 'pending', session: res.session, accountId: res.accountId, pendingDeviceId: res.pendingDeviceId, exportKey: hit!.exportKey };
    }
    wipe(hit!.exportKey);
    return fail('login-failed');
  }

  /**
   * After a duress login, the requests a normal login makes next (spec §8): the realtime connection with a session
   * and the KeyPackage upload with a bearer token, both random (the server answers them as unauthorised), with
   * real-sized bodies. On the network the duress login then looks like a normal one (audit L4).
   */
  private async decoyFollowUp(): Promise<void> {
    try {
      const ws = new this.WS(this.wsUrl);
      ws.binaryType = 'arraybuffer';
      ws.onopen = () => ws.send(encode({ t: 'auth', session: b64url(randomBytes(32)) }));
      ws.onmessage = ws.onerror = ws.onclose = null;
      setTimeout(() => ws.close(), 2_000);
    } catch {
      // nothing to pretend with
    }
    const mls = MlsClient.generate();
    try {
      const s = na();
      const idk = s.crypto_sign_keypair();
      const deviceId = b64url(randomBytes(16));
      mls.setCredential(makeCredential({ pk: idk.publicKey, sk: idk.privateKey }, deviceId, mls.signaturePublicKey()));
      wipe(idk.privateKey);
      const poolId = randomBytes(32);
      const poolSecret = randomBytes(32);
      const route = randomBytes(32);
      const kps = mls.keyPackages(KEY_PACKAGES_PER_LOGIN, true) as Bytes[];
      const entries = await Promise.all(kps.map((kp) => sealPoolEntry(poolId, poolSecret, deviceId, kp, route)));
      this.api.token = b64url(randomBytes(32));
      await this.api.uploadKeyPackages(poolId, deviceId, entries.slice(0, -1), entries[entries.length - 1]!).catch(() => undefined);
      // With notifications on, a normal login renews the push registration: the same request, under a random key.
      // (The real registration cannot be deleted without a session; the app unsubscribes the browser, so the push
      // service soon answers 410 and the instance drops it.)
      const push = await loadRegistration(this.secure);
      if (push) await this.api.putPush(randomBytes(32), push.reg).catch(() => undefined);
    } finally {
      this.api.token = undefined;
      mls.free();
    }
  }

  async logout(): Promise<void> {
    if (this.pendingLink) {
      wipe(this.pendingLink.exportKey);
      this.pendingLink = undefined;
    }
    const c = this.ctx;
    if (!c) return;
    // A logged-out device is not woken: the registration goes (best effort) and the push key is forgotten.
    await c.push.disable().catch(() => undefined);
    await this.api.logout().catch(() => undefined);
    this.closeCtx(c);
  }

  private closeCtx(c: Ctx): void {
    c.closed = true;
    c.push?.stop();
    c.socket.close();
    for (const t of c.timers) clearInterval(t);
    clearTimeout(c.deliveredTimer);
    c.store.close();
    wipe(c.mk);
    c.mls.free();
    // Every key this session held in memory (audit L2). JavaScript may have copies we cannot reach (strings,
    // engine internals), but none of ours stays readable.
    const a = c.account;
    for (const k of [a.identity.sk, a.ssk, ...a.sskKeys, a.signalKey, a.poolSecret]) wipe(k);
    for (const ct of c.contacts.values()) for (const k of [ct.trustSecret, ct.poolSecret]) wipe(k);
    for (const k of c.ssks.values()) wipe(k);
    for (const k of c.trustKeys.values()) for (const x of [k.trustSecret, k.key]) wipe(x);
    for (const t of c.inviteTrusts) wipe(t.ephSk);
    c.ssks.clear();
    c.trustKeys.clear();
    if (this.ctx === c) this.ctx = undefined;
    this.api.token = undefined;
  }

  async rememberedLogin(): Promise<{ instanceUrl: string; loginName: string } | null> {
    const v = await this.secure.get('login');
    if (!v) return null;
    try {
      const o = JSON.parse(new TextDecoder().decode(v)) as { instanceUrl: string; loginName: string };
      return typeof o.instanceUrl === 'string' && typeof o.loginName === 'string' ? o : null;
    } catch {
      return null;
    }
  }

  // ---- session ----

  private async startSession(
    token: string,
    mk: Bytes,
    accountId: string,
    deviceId: string,
    initial?: { account: AccountState; device: DeviceState; mls: MlsClient; groups: GroupRec[]; contacts: ContactRec[]; chats: [string, ChatMeta][]; history: MessageRecord[] },
  ): Promise<void> {
    this.api.token = token;
    const store = await Store.open(this.dbName, await hkdf(mk, 'naisho/v1/local-db', idBytes(deviceId)));
    if (initial) {
      await store.put({
        account: initial.account,
        device: initial.device,
        mls: initial.mls.save(),
        groups: initial.groups,
        contacts: initial.contacts,
        chats: initial.chats,
      });
      await store.putMessages(initial.history);
      initial.mls.free();
    }
    const account = await store.get<AccountState>('account');
    const device = await store.get<DeviceState>('device');
    const mlsState = await store.get<Bytes>('mls');
    if (!account || !device || !mlsState || account.accountId !== accountId) {
      store.close();
      return fail('local-state-missing');
    }
    const c: Ctx = {
      accountId,
      deviceId,
      mk,
      store,
      mls: MlsClient.load(mlsState),
      account,
      device,
      contacts: new Map((await store.get<ContactRec[]>('contacts'))?.map((x) => [x.id, x]) ?? []),
      groups: new Map((await store.get<GroupRec[]>('groups'))?.map((g) => [hex(g.groupId), g]) ?? []),
      chats: new Map(
        ((await store.get<[string, ChatMeta][]>('chats')) ?? []).map(([id, m]) => [
          id,
          {
            unread: m.unread,
            last: m.last?.messageId ? { messageId: m.last.messageId, at: m.last.at, fromSelf: m.last.fromSelf } : undefined,
            disappearAfter: validTimer(m.disappearAfter) ? m.disappearAfter || undefined : undefined,
            disappearSetAt: Number.isSafeInteger(m.disappearSetAt) ? m.disappearSetAt : undefined,
          },
        ]),
      ),
      trustKeys: new Map(),
      ssks: new Map(),
      theirWraps: new Map(),
      socket: undefined as unknown as RouteSocket,
      routes: new Map(),
      queue: Promise.resolve(),
      retention: { messagesDays: 30, attachmentsDays: 30 },
      timers: [],
      proposals: new Map(),
      voteLog: new Map(),
      delivered: new Map(),
      trustWaiters: new Map(),
      inviteTrusts: (await store.get<InviteTrustRec[]>('invite-trusts')) ?? [],
      inviteeTrust: await store.get<InviteeTrustRec>('invitee-trust'),
      expiring: new Map((await store.get<[string, Expiring][]>('expiring')) ?? []),
      blobTrash: (await store.get<string[]>('blob-trash')) ?? [],
      clockAhead: 0,
      closed: false,
      typingSent: new Map(),
      push: undefined as unknown as PushWake,
    };
    // A linked device brings the history: its disappearing messages keep their times.
    if (initial) for (const m of initial.history) if (typeof m.expiresAt === 'number') c.expiring.set(m.id, { chatId: m.chatId, at: m.expiresAt });
    c.push = new PushWake(this.secure, this.api, this.pushHost(c), account.identity.pk, await store.get('wake'));
    this.ctx = c;
    this.pendingLink = undefined;

    c.socket = new RouteSocket(this.wsUrl, () => this.api.token, this.WS, {
      onMessage: (r, s, k, b) => {
        if (c.closed) return;
        if (c.routes.get(r)?.type === 'signal') c.onSignalSeq?.(s);
        void this.run(() => this.onRouteMessage(c, r, s, k, b)).catch(() => undefined);
      },
      onRevoked: (w) => {
        if (c.closed) return;
        void this.run(() => this.onRevoked(c, w)).catch(() => undefined);
      },
      onConnection: (online, retention, serverNow) => {
        if (serverNow !== undefined && !c.closed) {
          const ahead = Math.min(MAX_CLOCK_AHEAD_MS, Math.max(0, serverNow - Date.now()));
          const later = ahead > c.clockAhead + 1_000;
          c.clockAhead = ahead;
          if (later) void this.run(() => this.purgeExpiredIn(c)).catch(() => undefined);
        }
        if (retention && Number.isFinite(retention.messagesDays) && Number.isFinite(retention.attachmentsDays)) {
          // Clamped, so a hostile server can neither purge everything at once (0) nor keep history forever.
          const clamp = (d: number) => Math.min(MAX_RETENTION_DAYS, Math.max(1, Math.floor(d)));
          const next = { messagesDays: clamp(retention.messagesDays), attachmentsDays: clamp(retention.attachmentsDays) };
          const changed = next.messagesDays !== c.retention.messagesDays;
          c.retention = next;
          if (changed) void this.run(() => this.purge(c)).catch(() => undefined);
        }
        this.emit({ type: 'connection', online });
      },
      cursor: (r) => this.cursorOf(c, r),
    });

    this.watch(c, account.signalRoute, { type: 'signal' });
    this.watch(c, device.welcomeRoute, { type: 'welcome' });
    for (const ct of c.contacts.values()) {
      if (ct.state === 'revoked') continue;
      this.watch(c, (await this.trustKeysOf(c, ct)).route, { type: 'trust', cid: ct.id });
    }
    // SSK wraps are fetched in the background, in random order, spread over a few seconds: a burst of authenticated
    // fetches right after login would show the server the whole contact list at once (spec §1 C5). A message that
    // needs a key before then fetches it on demand.
    for (const ct of shuffle([...c.contacts.values()].filter((x) => x.state === 'trusted'))) {
      const t = setTimeout(() => void (c.closed ? undefined : this.loadSsks(c, ct)), Math.random() * timing.sskSpreadMs);
      c.timers.push(t as unknown as ReturnType<typeof setInterval>);
    }
    for (const ct of c.contacts.values()) if (ct.state === 'trusted' && ct.wrapPending) await this.putWrapFor(c, ct);
    for (const g of c.groups.values()) if (!g.awaitingTrust && !g.compromised && !g.resyncing) this.watch(c, g.route, { type: 'group', gid: hex(g.groupId) });

    await this.run(async () => {
      const kps = c.mls.keyPackages(KEY_PACKAGES_PER_LOGIN, true) as Bytes[];
      const entries = await Promise.all(kps.map((kp) => sealPoolEntry(account.poolId, account.poolSecret, deviceId, kp, device.welcomeRoute)));
      await this.api.uploadKeyPackages(account.poolId, deviceId, entries.slice(0, -1), entries[entries.length - 1]!);
      await this.save(c);
      await this.purge(c);
      await this.purgeExpiredIn(c);
    });
    c.timers.push(setInterval(() => void this.run(() => this.purge(c)).catch(() => undefined), 3_600_000));
    c.timers.push(setInterval(() => void this.run(() => this.purgeExpiredIn(c)).catch(() => undefined), EXPIRY_PURGE_MS));
    // Push: renew the registration (or rotate it when it is a week old), then check the rotation hourly.
    void c.push.start();
    c.timers.push(setInterval(() => void c.push.tick(), 3_600_000));
  }

  /** The session's side of the wake tokens (push.ts). */
  private pushHost(c: Ctx) {
    return {
      groups: () => [...c.groups.values()].filter((g) => g.kind !== 'self' && this.sendable(c, g)).map((g) => hex(g.groupId)),
      announce: (gid: string, token: Bytes) =>
        c.closed
          ? Promise.resolve()
          : this.run(async () => {
              const g = c.groups.get(gid);
              if (g && g.kind !== 'self' && this.sendable(c, g)) await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'wake', token });
            }),
      othersIn: (gid: string) => {
        const g = c.groups.get(gid);
        if (!g || c.closed) return [];
        const out: string[] = [];
        for (const m of c.mls.members(g.groupId) as MemberInfo[]) {
          const cred = verifyCredential(m.credential, m.sigKey);
          if (cred && !equal(cred.identityKey, c.account.identity.pk)) out.push(deviceKey(cred.identityKey, cred.deviceId));
        }
        return out;
      },
    };
  }

  private cursorOf(c: Ctx, r: string): number {
    const t = c.routes.get(r);
    if (!t) return 0;
    switch (t.type) {
      case 'group': {
        const g = c.groups.get(t.gid);
        return g && b64url(g.route) === r ? g.cursor : 0;
      }
      case 'welcome':
        return c.device.welcomeCursor;
      case 'signal':
        return c.device.signalCursor;
      case 'trust':
        return c.contacts.get(t.cid)?.trustCursor ?? 0;
      case 'link':
        return 0;
    }
  }

  private watch(c: Ctx, route: Bytes, target: RouteTarget): void {
    const r = b64url(route);
    c.routes.set(r, target);
    c.socket.subscribe([r]);
  }

  private unwatch(c: Ctx, route: Bytes): void {
    const r = b64url(route);
    c.routes.delete(r);
    c.socket.unsubscribe([r]);
  }

  private async save(c: Ctx): Promise<void> {
    if (c.closed) return;
    await c.store.put({
      account: c.account,
      device: c.device,
      mls: c.mls.save(),
      groups: [...c.groups.values()],
      contacts: [...c.contacts.values()],
      chats: [...c.chats.entries()],
      'invite-trusts': c.inviteTrusts,
      'invitee-trust': c.inviteeTrust,
      expiring: [...c.expiring.entries()],
      'blob-trash': c.blobTrash,
      wake: c.push.entries(),
    });
  }

  private async publish(c: Ctx, route: Bytes, kind: string, body: Bytes, x?: number): Promise<number> {
    return c.socket.publish(b64url(route), kind, body, x);
  }

  private async onRouteMessage(c: Ctx, r: string, s: number, k: string, b: Bytes): Promise<void> {
    if (c.closed) return;
    const t0 = c.routes.get(r);
    const cur = this.cursorOf(c, r);
    if (!t0 || s <= cur) return;
    if (t0.type !== 'link' && (cur > 0 || t0.type === 'group') && s > cur + 1) {
      // A gap: fetch it over HTTP and process it first. The pushed message counts only if the route really holds
      // it, so one inflated seq cannot move the cursor past messages we never saw (audit L1), also not on a new
      // epoch's group route, whose cursor starts at 0 (audit 2). (A new head after expiry also jumps; then the gap
      // is simply empty.) The account's signal route is left out at 0: a wipe signal must work after the account is
      // gone from the server, when no fetch would.
      let seen = false;
      let after = cur;
      pages: for (;;) {
        const page = await this.api.getRoute(fromB64url(r), after);
        if (!page.length) break;
        for (const m of page) {
          if (m.s > s) break pages;
          if (m.s === s) {
            seen = true;
            break pages;
          }
          if (c.routes.get(r) && m.s > this.cursorOf(c, r)) await this.processRouteMessage(c, r, m.s, m.k, m.b);
          after = m.s;
        }
      }
      if (!seen) return;
      if (!c.routes.get(r) || s <= this.cursorOf(c, r)) return;
    }
    await this.processRouteMessage(c, r, s, k, b);
  }

  private async processRouteMessage(c: Ctx, r: string, s: number, k: string, b: Bytes): Promise<void> {
    const t = c.routes.get(r);
    if (!t) return;
    switch (t.type) {
      case 'group': {
        const g = c.groups.get(t.gid);
        if (!g) return;
        await this.handleGroupMessage(c, g, k, b);
        if (b64url(g.route) === r) g.cursor = s;
        break;
      }
      case 'welcome':
        c.device.welcomeCursor = s;
        if (k === 'welcome') await this.handleWelcome(c, b);
        break;
      case 'trust': {
        const ct = c.contacts.get(t.cid);
        if (!ct) return;
        ct.trustCursor = s;
        if (k === 'signal') await this.handleTrust(c, ct, b);
        break;
      }
      case 'signal':
        c.device.signalCursor = s;
        if (k === 'signal') await this.handleSignal(c, b);
        return;
      case 'link':
        if (k === 'signal') t.onMessage(b);
        return;
    }
    await this.save(c);
  }

  // ---- identity and trust helpers ----

  private classify(c: Ctx, identityKey: Bytes): 'self' | 'trusted' | 'pending' | 'untrusted' {
    if (equal(identityKey, c.account.identity.pk)) return 'self';
    const ct = c.contacts.get(hex(identityKey));
    if (ct?.state === 'trusted') return 'trusted';
    if (ct?.state === 'pending') return 'pending';
    return 'untrusted';
  }

  private async trustKeysOf(c: Ctx, ct: ContactRec): Promise<TrustKeys> {
    let k = c.trustKeys.get(ct.id);
    if (!k) {
      k = await trustKeysFrom(ct.trustSecret);
      c.trustKeys.set(ct.id, k);
    }
    return k;
  }

  private async loadSsk(c: Ctx, ct: ContactRec, gen = contactGen(ct)): Promise<Bytes | undefined> {
    const cached = c.ssks.get(`${ct.id}:${gen}`);
    if (cached) return cached;
    const salt = contactSalt(ct, gen);
    if (!salt) return undefined;
    const wrapId = await sskWrapId(ct.trustSecret, ct.identityKey, salt);
    c.theirWraps.set(b64url(wrapId), ct.id);
    c.socket.watch([b64url(wrapId)]);
    const wrap = await this.api.getSsk(wrapId);
    if (!wrap) return undefined;
    const ssk = await unwrapSsk(ct.trustSecret, ct.identityKey, wrap, salt);
    if (c.closed) return undefined;
    c.ssks.set(`${ct.id}:${gen}`, ssk);
    return ssk;
  }

  /** Every SSK generation of a contact (best effort). */
  private async loadSsks(c: Ctx, ct: ContactRec): Promise<void> {
    for (let gen = 0; gen <= contactGen(ct); gen++) await this.loadSsk(c, ct, gen).catch(() => undefined);
  }

  private dropSsks(c: Ctx, cid: string): void {
    for (const [k, v] of [...c.ssks]) {
      if (!k.startsWith(`${cid}:`)) continue;
      wipe(v);
      c.ssks.delete(k);
    }
  }

  private async onRevoked(c: Ctx, w: string): Promise<void> {
    const cid = c.theirWraps.get(w);
    if (!cid) return;
    // A `revoked` frame is only a hint (the server could forge one to destroy history): the wrap must really be gone.
    try {
      if (await this.api.getSsk(fromB64url(w))) return;
    } catch {
      return; // cannot tell now; the next session start checks again
    }
    this.dropSsks(c, cid);
    // The sender revoked our access to their history: drop what we stored under their key.
    const gone = (await c.store.allMessages()).filter((m) => (m as MessageRecord).sender === cid && (m as MessageRecord).body);
    await c.store.putMessages(gone.map((m) => ({ ...m, body: undefined })));
    this.emit({ type: 'chats-changed' });
  }

  private memberIdentity(m: MemberInfo): Bytes | null {
    return verifyCredential(m.credential, m.sigKey)?.identityKey ?? null;
  }

  /** The current device list of an account (self or a contact), verified. */
  private deviceListOf(c: Ctx, identityKey: Bytes): DeviceList | null {
    if (equal(identityKey, c.account.identity.pk)) return cachedList(c.account.deviceList, identityKey);
    const ct = c.contacts.get(hex(identityKey));
    return ct?.deviceList ? cachedList(ct.deviceList, identityKey) : null;
  }

  /**
   * A group leaf or KeyPackage is acceptable only for a device on its account's signed list (spec §6.5), and the
   * account must be self or trusted ('pending' while a trust exchange is still settling; checked again later).
   */
  private checkMember(c: Ctx, m: MemberInfo): 'ok' | 'pending' | 'bad' {
    const cred = verifyCredential(m.credential, m.sigKey);
    if (!cred) return 'bad';
    const cls = this.classify(c, cred.identityKey);
    if (cls === 'untrusted') return 'bad';
    if (cls === 'pending') return 'pending';
    return listed(this.deviceListOf(c, cred.identityKey), cred.deviceId, cred.deviceSigKey) ? 'ok' : 'bad';
  }

  /** Takes a newer signed list of a contact (relayed by anyone: the identity signature is what counts). */
  private acceptContactList(c: Ctx, raw: unknown): void {
    const l = openDeviceList(raw);
    if (!l || equal(l.identityKey, c.account.identity.pk)) return;
    const ct = c.contacts.get(hex(l.identityKey));
    if (!ct || ct.state === 'revoked') return;
    const cur = ct.deviceList ? cachedList(ct.deviceList, ct.identityKey) : null;
    if (cur && cur.version >= l.version) return;
    ct.deviceList = (raw as Bytes).slice();
  }

  /** Takes a newer own list, but only one that still lists this device (a stale or hostile list is ignored). */
  private acceptOwnList(c: Ctx, raw: unknown): void {
    const l = openDeviceList(raw, c.account.identity.pk);
    const cur = cachedList(c.account.deviceList, c.account.identity.pk);
    if (!l || (cur && cur.version >= l.version)) return;
    if (!listed(l, c.deviceId, c.mls.signaturePublicKey())) return;
    c.account.deviceList = (raw as Bytes).slice();
  }

  /** Signs and sends a new own device list: the self group first, then every group (before any add commit). */
  private async publishOwnList(c: Ctx, devices: DeviceEntry[]): Promise<void> {
    const cur = cachedList(c.account.deviceList, c.account.identity.pk);
    c.account.deviceList = signDeviceList(c.account.identity, (cur?.version ?? 0) + 1, devices);
    await this.save(c);
    const self = this.selfGroup(c);
    if (self) await this.groupSend(c, self, { v: 1, id: newId(), at: Date.now(), type: 'self-sync', deviceList: c.account.deviceList });
    for (const g of [...c.groups.values()]) {
      if (g === self || !this.sendable(c, g)) continue;
      await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'device-list', list: c.account.deviceList }).catch(() => undefined);
    }
  }

  // ---- groups ----

  private routeOf(c: Ctx, gid: Bytes): Bytes {
    return c.mls.exportSecret(gid, 'naisho/v1/route', gid, 32);
  }

  private advanceEpoch(c: Ctx, g: GroupRec): void {
    this.unwatch(c, g.route);
    g.route = this.routeOf(c, g.groupId);
    g.cursor = 0;
    this.watch(c, g.route, { type: 'group', gid: hex(g.groupId) });
  }

  /** Fetches what is on the group's current route over HTTP and processes it (used after `epoch-closed`). */
  private async catchUp(c: Ctx, g: GroupRec): Promise<void> {
    const route = g.route;
    // Pages are capped (500 messages, ~8 MiB): keep paging until an empty page.
    for (;;) {
      const page = await this.api.getRoute(route, g.cursor);
      if (!page.length) return;
      for (const m of page) {
        if (!equal(route, g.route) || g.compromised) return;
        if (m.s <= g.cursor) continue;
        await this.handleGroupMessage(c, g, m.k, m.b);
        if (!equal(route, g.route)) return;
        g.cursor = m.s;
      }
    }
  }

  private sendable(c: Ctx, g: GroupRec): boolean {
    if (g.compromised || g.awaitingTrust || g.resyncing || !c.groups.has(hex(g.groupId))) return false;
    if (g.kind === 'direct' && c.contacts.get(g.peer ?? '')?.state !== 'trusted') return false;
    return true;
  }

  /** `x`: the server may delete the ciphertext after this many seconds (disappearing messages, additions spec C). */
  private async groupSend(c: Ctx, g: GroupRec, payload: Payload, x?: number): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      if (!this.sendable(c, g)) fail('chat-not-sendable');
      const ct = c.mls.encrypt(g.groupId, encodePayload(payload));
      try {
        await this.publish(c, g.route, 'app', ct, x);
        await this.save(c);
        return;
      } catch (e) {
        if (!(e instanceof PublishError) || attempt >= 4) throw e;
        if (e.code === 'epoch-closed') await this.catchUpOrResync(c, g);
        // The connection dropped before the ack: send again (a fresh ciphertext; receivers drop the duplicate by
        // its payload id). Commits are never resent this way (see groupCommit).
        else if (e.code === 'disconnected' || e.code === 'offline') await sleep(250 * (attempt + 1));
        else throw e;
      }
    }
  }

  private async welcomeEnvelope(c: Ctx, g: GroupRec, welcome: Bytes): Promise<Bytes> {
    // The group's kind and name ride along, sealed under a key only members of the new epoch can derive.
    const key = c.mls.exportSecret(g.groupId, 'naisho/v1/group-meta', g.groupId, 32);
    const lists = [c.account.deviceList];
    for (const id of this.otherAccounts(c, g)) {
      const l = c.contacts.get(id)?.deviceList;
      if (l) lists.push(l);
    }
    // Groups also pass on their admins and avatar (0.2.0 spec §3), so a joiner knows who governs the group.
    const extra = g.kind === 'group' ? { admins: g.admins, avatar: g.avatar } : {};
    return encode({ w: welcome, m: seal(key, encode({ kind: g.kind, name: g.name, lists, ...extra }, { ignoreUndefined: true }), g.groupId) });
  }

  private async groupCommit(c: Ctx, g: GroupRec, make: () => CommitOut, welcomeRoutes: Bytes[] = [], retry = true): Promise<boolean> {
    for (let attempt = 0; ; attempt++) {
      if (g.compromised || !c.groups.has(hex(g.groupId))) return false;
      const out = make();
      try {
        await this.publish(c, g.route, 'commit', out.commit);
      } catch (e) {
        if (e instanceof PublishError && (e.code === 'disconnected' || e.code === 'offline')) {
          // The ack was lost: whether the server stored our commit decides between merging and retrying, else
          // this device would be stuck on an old epoch (audit M7). Ask over HTTP.
          const fate = await this.commitFate(c, g, out.commit);
          if (fate !== 'ours') {
            c.mls.clearPending(g.groupId);
            if (fate === 'theirs') await this.catchUpOrResync(c, g);
            if (attempt < 4 && (fate === 'none' || retry)) continue;
            return false;
          }
        } else {
          c.mls.clearPending(g.groupId);
          if (e instanceof PublishError && e.code === 'epoch-closed') {
            await this.catchUpOrResync(c, g);
            if (retry && attempt < 4) continue;
            return false;
          }
          throw e;
        }
      }
      c.mls.mergePending(g.groupId);
      this.advanceEpoch(c, g);
      if (out.welcome && welcomeRoutes.length) {
        const env = await this.welcomeEnvelope(c, g, out.welcome);
        for (const r of welcomeRoutes) await this.publish(c, r, 'welcome', env);
        c.push.joined(hex(g.groupId)); // the new devices learn our wake token
      }
      await this.save(c);
      this.emit({ type: 'chats-changed' });
      return true;
    }
  }

  /**
   * After a lost ack: is the commit on the group's route ours ('ours'), someone else's ('theirs'), or is there
   * none ('none')? App messages stored before it are processed on the way (they belong to the current epoch).
   */
  private async commitFate(c: Ctx, g: GroupRec, commit: Bytes): Promise<'ours' | 'theirs' | 'none'> {
    for (let attempt = 0; ; attempt++) {
      try {
        let after = g.cursor;
        for (;;) {
          const page = await this.api.getRoute(g.route, after);
          if (!page.length) return 'none';
          for (const m of page) {
            after = m.s;
            if (m.k === 'commit') return equal(m.b, commit) ? 'ours' : 'theirs';
            if (m.k === 'app' && m.s > g.cursor) {
              await this.handleGroupMessage(c, g, m.k, m.b);
              g.cursor = m.s;
            }
          }
        }
      } catch (e) {
        if (attempt >= 5 || c.closed) throw e;
        await sleep(500 * 2 ** attempt);
      }
    }
  }

  /**
   * Catches up after `epoch-closed`. If the route stays the same, this device cannot process the commit that closed
   * it (it missed or lost one): it is stuck. Then it drops its copy of the group and asks its own devices to remove
   * and re-add it (a `resync` on the account signal route); the fresh Welcome restores it.
   */
  private async catchUpOrResync(c: Ctx, g: GroupRec): Promise<void> {
    const before = g.route;
    await this.catchUp(c, g);
    if (!equal(before, g.route) || g.compromised || !c.groups.has(hex(g.groupId))) return;
    await this.requestResync(c, g);
    fail('group-resyncing');
  }

  private async requestResync(c: Ctx, g: GroupRec): Promise<void> {
    const now = Date.now();
    if (g.resyncAt && now - g.resyncAt < RESYNC_INTERVAL_MS) return;
    g.resyncAt = now;
    g.resyncing = true;
    this.unwatch(c, g.route);
    try {
      c.mls.deleteGroup(g.groupId);
    } catch {
      // already gone
    }
    await this.save(c);
    await this.publish(c, c.account.signalRoute, 'signal', seal(c.account.signalKey, encode({ t: 'resync', groupId: g.groupId, deviceId: c.deviceId }), c.account.signalRoute)).catch(() => undefined);
    this.emit({ type: 'chats-changed' });
  }

  /** Another own device is stuck in a group: the own device with the lowest leaf removes and re-adds it. */
  private async handleResync(c: Ctx, groupId: Bytes, deviceId: string): Promise<void> {
    const g = c.groups.get(hex(groupId));
    if (!g || g.compromised || g.resyncing || deviceId === c.deviceId) return;
    const own = (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => {
      const id = this.memberIdentity(m);
      return id && equal(id, c.account.identity.pk);
    });
    const stuck = own.filter((m) => verifyCredential(m.credential, m.sigKey)?.deviceId === deviceId);
    const helpers = own.filter((m) => !stuck.includes(m)).map((m) => m.index);
    if (!stuck.length || Math.min(...helpers) !== c.mls.ownIndex(g.groupId)) return;
    const list = cachedList(c.account.deviceList, c.account.identity.pk);
    if (!list?.devices.some((d) => d.deviceId === deviceId)) return;
    const { kps, routes } = await this.claimFor(c, c.account.poolId, c.account.poolSecret, c.account.identity.pk);
    const i = kps.findIndex((kp) => {
      const info = c.mls.keyPackageInfo(kp) as MemberInfo;
      return verifyCredential(info.credential, info.sigKey)?.deviceId === deviceId;
    });
    if (i < 0) return;
    if (!(await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(stuck.map((m) => m.index))) as CommitOut).catch(() => false))) return;
    await this.groupCommit(c, g, () => c.mls.addMembers(g.groupId, [kps[i]!]) as CommitOut, [routes[i]!]).catch(() => false);
  }

  private async handleGroupMessage(c: Ctx, g: GroupRec, kind: string, body: Bytes): Promise<void> {
    if (g.compromised || (kind !== 'app' && kind !== 'commit')) return;
    let p: Processed;
    try {
      p = c.mls.processMessage(body) as Processed;
    } catch {
      return; // not decryptable for us (e.g. sent before we joined)
    }
    switch (p.kind) {
      case 'app':
        return this.handleApp(c, g, p);
      case 'commit':
        return this.handleCommit(c, g, p);
      case 'proposal': {
        // A member leaves; the remaining member with the lowest leaf index commits the removal.
        const leaver = p.removed[0]?.index;
        const others = (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => m.index !== leaver).map((m) => m.index);
        if (others.length && Math.min(...others) === c.mls.ownIndex(g.groupId)) {
          await this.groupCommit(c, g, () => c.mls.commitPending(g.groupId) as CommitOut, [], false);
        }
        return;
      }
    }
  }

  private async handleCommit(c: Ctx, g: GroupRec, p: Processed): Promise<void> {
    const before = c.mls.members(g.groupId) as MemberInfo[];
    let ok = true;
    for (const m of p.added) {
      const id = this.memberIdentity(m);
      if (this.checkMember(c, m) !== 'ok') ok = false;
      if (g.kind === 'self' && (!id || this.classify(c, id) !== 'self')) ok = false;
      // A 1:1 chat holds the devices of two accounts, never a third person (whom the UI would not show).
      if (g.kind === 'direct' && (!id || (this.classify(c, id) !== 'self' && hex(id) !== g.peer))) ok = false;
    }
    for (const m of p.updated) {
      const id = this.memberIdentity(m);
      const prev = before.find((x) => x.index === m.index);
      const prevId = prev && this.memberIdentity(prev);
      if (!id || !prevId || !equal(id, prevId) || this.checkMember(c, m) !== 'ok') ok = false;
    }
    // Groups (0.2.0 spec §3): someone who leaves, or an account removing its own devices, needs nobody's leave;
    // removing another account takes an admin. A modified client that tries it breaks the group's rules.
    const committer = p.sender ? this.memberIdentity(p.sender) : null;
    if (g.kind === 'group') {
      for (const m of p.removed) {
        const id = this.memberIdentity(m);
        if (p.left.includes(m.index) || (id && committer && equal(id, committer))) continue;
        // A device its own account no longer lists (a restored backup, 0.2.0 spec §5) may go by anyone's hand.
        const cred = verifyCredential(m.credential, m.sigKey);
        if (id && cred && !listed(this.deviceListOf(c, id), cred.deviceId, cred.deviceSigKey)) continue;
        if (!committer || !this.isAdmin(c, g, hex(committer))) ok = false;
      }
    }
    if (!ok) {
      // Someone this device does not trust was added: never merge, stop using the group (spec §6).
      c.mls.discardStaged(g.groupId);
      g.compromised = true;
      this.unwatch(c, g.route);
      this.emit({ type: 'chats-changed' });
      return;
    }
    c.mls.mergeStaged(g.groupId);
    if (p.selfRemoved) {
      await this.dropGroup(c, g);
      return;
    }
    this.advanceEpoch(c, g);
    if (p.added.length) c.push.joined(hex(g.groupId));
    if (g.kind === 'group' && committer) await this.noteRemovals(c, g, p, committer);
    if (p.added.length || p.removed.length) this.emit({ type: 'chats-changed' });
  }

  /** A system line for every other account an admin removed from a group (0.2.0 spec §3). */
  private async noteRemovals(c: Ctx, g: GroupRec, p: Processed, committer: Bytes): Promise<void> {
    const chatId = this.chatIdOf(g);
    if (!chatId) return;
    const gone = new Set<string>();
    for (const m of p.removed) {
      const id = this.memberIdentity(m);
      if (id && !equal(id, committer) && !p.left.includes(m.index) && !this.memberAccounts(c, g).has(hex(id))) gone.add(hex(id));
    }
    const by = equal(committer, c.account.identity.pk) ? 'self' : hex(committer);
    for (const who of gone) {
      const rec = await this.storeMessage(c, chatId, newId(), Date.now(), by, 'delivered', { system: { kind: 'group', change: 'removed', who } });
      if (rec) this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
    }
  }

  private async dropGroup(c: Ctx, g: GroupRec): Promise<void> {
    this.unwatch(c, g.route);
    c.groups.delete(hex(g.groupId));
    try {
      c.mls.deleteGroup(g.groupId);
    } catch {
      // already gone
    }
    this.emit({ type: 'chats-changed' });
  }

  private chatIdOf(g: GroupRec): string | null {
    if (g.kind === 'direct' && g.peer) return `d:${g.peer}`;
    if (g.kind === 'group') return `g:${hex(g.groupId)}`;
    return null;
  }

  /**
   * Changes to the chat (0.2.0 spec §1, §3): reactions, edits, deletes and group updates. A device never receives
   * its own MLS messages, so the sending device applies its change through here as well, right after the send.
   */
  private async applyChange(c: Ctx, g: GroupRec, payload: Payload, senderId: string, fromSelf: boolean): Promise<void> {
    switch (payload.type) {
      case 'reaction':
      case 'edit':
      case 'delete': {
        const chatId = this.chatIdOf(g);
        const rec = chatId ? ((await c.store.getMessage(payload.target)) as MessageRecord | undefined) : undefined;
        // Only a message of this chat, still there; edits and deletes only by its own sender (0.2.0 spec §1).
        if (!rec || rec.chatId !== chatId || rec.deleted || !rec.body) return;
        // System lines (a timer, an admin's change or removal) are the group's record: nobody edits, deletes or
        // reacts to them (audit 0.2.0 L5).
        if ((await this.contentOf(c, rec))?.system) return;
        if (payload.type === 'reaction') {
          if (rec.expiresAt !== undefined && rec.expiresAt <= this.expiryNow(c)) return;
          if (payload.emoji === '') {
            if (!rec.reactions?.[senderId]) return;
            delete rec.reactions[senderId];
          } else {
            const sealed = await this.sealBy(c, senderId, `${rec.id}/reaction/${senderId}`, encode(payload.emoji));
            if (!sealed) return;
            rec.reactions = { ...rec.reactions, [senderId]: sealed };
          }
        } else {
          if (rec.sender !== senderId) return;
          if (payload.type === 'edit') {
            const old = await this.contentOf(c, rec);
            if (!old || old.text === undefined) return; // only a text can be edited
            const mentions = this.mentionsIn(c, g, payload.mentions);
            const content: MessageContent = { text: payload.text, replyTo: old.replyTo, mentions: mentions.length ? mentions : undefined };
            const sealed = await this.sealBy(c, senderId, rec.id, encode(content, { ignoreUndefined: true }));
            if (!sealed) return;
            rec.gen = sealed.gen;
            rec.body = sealed.body;
            rec.editedAt = Math.min(payload.at, Date.now());
          } else {
            rec.body = undefined;
            rec.reactions = undefined;
            rec.editedAt = undefined;
            rec.deleted = true;
          }
        }
        await c.store.putMessages([rec]);
        this.emit({ type: 'message-updated', message: await this.toChatMessage(c, rec) });
        if (payload.type !== 'reaction') this.emit({ type: 'chats-changed' });
        return;
      }
      case 'group-update': {
        const chatId = this.chatIdOf(g);
        if (!chatId || g.kind !== 'group' || !this.isAdmin(c, g, fromSelf ? hex(c.account.identity.pk) : senderId)) return;
        if (await c.store.getMessage(payload.id)) return;
        const at = Math.min(payload.at, Date.now());
        const lines: MessageContent['system'][] = [];
        if (payload.name !== undefined) {
          g.name = payload.name.trim().slice(0, 200);
          lines.push({ kind: 'group', change: 'name', name: g.name });
        }
        if (payload.avatar !== undefined) {
          if (payload.avatar === null) g.avatar = undefined;
          else if (avatarMime(payload.avatar)) g.avatar = payload.avatar.slice();
          else return;
          lines.push({ kind: 'group', change: 'avatar' });
        }
        if (payload.admins !== undefined) {
          // Only accounts that are in the group; never an empty list (the last admin cannot leave it without one).
          const members = new Set([...this.memberAccounts(c, g), hex(c.account.identity.pk)]);
          const admins = [...new Set(payload.admins)].filter((a) => members.has(a));
          if (!admins.length) return;
          g.admins = admins;
          lines.push({ kind: 'group', change: 'admins' });
        }
        let i = 0;
        for (const system of lines) {
          const rec = await this.storeMessage(c, chatId, i++ === 0 ? payload.id : `${payload.id}.${i}`, at, senderId, fromSelf ? 'sent' : 'delivered', { system });
          if (rec) this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
        }
        await this.save(c);
        this.emit({ type: 'chats-changed' });
        return;
      }
    }
  }

  private async handleApp(c: Ctx, g: GroupRec, p: Processed): Promise<void> {
    if (!p.sender || !p.plaintext) return;
    const sender = verifyCredential(p.sender.credential, p.sender.sigKey);
    if (!sender) return;
    const payload = decodePayload(p.plaintext);
    if (!payload) return;
    const fromSelf = equal(sender.identityKey, c.account.identity.pk);
    const senderId = fromSelf ? 'self' : hex(sender.identityKey);

    switch (payload.type) {
      case 'text':
      case 'attachment': {
        const chatId = this.chatIdOf(g);
        if (!chatId) return;
        if (await c.store.getMessage(payload.id)) return;
        const content: MessageContent = payload.type === 'text' ? { text: payload.text } : { attachment: { ...payload.attachment, name: sanitiseFileName(payload.attachment.name) } };
        if (payload.replyTo) content.replyTo = payload.replyTo;
        // Only members can be named (0.2.0 spec §1.6): anyone else is dropped, so a mention never names an outsider.
        const mentions = this.mentionsIn(c, g, payload.mentions);
        if (mentions.length) content.mentions = mentions;
        const at = Math.min(payload.at, Date.now());
        // A disappearing message goes at this device's receipt time plus its timer (additions spec C).
        const expiresAt = payload.expiresAfter ? this.expiryNow(c) + payload.expiresAfter * 1000 : undefined;
        const rec = await this.storeMessage(c, chatId, payload.id, at, senderId, fromSelf ? 'sent' : 'delivered', content, expiresAt);
        if (!rec) return;
        const meta = c.chats.get(chatId) ?? { unread: 0 };
        if (!fromSelf) {
          meta.unread++;
          meta.unreadIds = [...(meta.unreadIds ?? []), payload.id].slice(-MAX_READ_IDS);
          if (mentions.includes(hex(c.account.identity.pk))) meta.mentioned = true;
        }
        meta.last = { messageId: payload.id, at, fromSelf };
        c.chats.set(chatId, meta);
        if (!fromSelf) this.queueDelivered(c, g, payload.id);
        this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
        this.emit({ type: 'chats-changed' });
        return;
      }
      case 'chat-settings': {
        const chatId = this.chatIdOf(g);
        if (!chatId) return;
        if (await c.store.getMessage(payload.id)) return;
        // The newest setting wins, by its sender's time (capped at now, so nobody can pin it with a future time);
        // every device then ends up with the same timer whatever order concurrent changes arrived in.
        const at = Math.min(payload.at, Date.now());
        const meta = c.chats.get(chatId) ?? { unread: 0 };
        if (at < (meta.disappearSetAt ?? 0)) return;
        // The system line first, then the setting: whoever sees the new timer also finds its line.
        const rec = await this.storeMessage(c, chatId, payload.id, at, senderId, fromSelf ? 'sent' : 'delivered', { system: { kind: 'timer', seconds: payload.disappearAfter } });
        const meta2 = c.chats.get(chatId) ?? meta;
        if (at < (meta2.disappearSetAt ?? 0)) return;
        meta2.disappearAfter = payload.disappearAfter || undefined;
        meta2.disappearSetAt = at;
        c.chats.set(chatId, meta2);
        if (rec) this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
        this.emit({ type: 'chats-changed' });
        return;
      }
      case 'reaction':
      case 'edit':
      case 'delete':
      case 'group-update':
        return this.applyChange(c, g, payload, senderId, fromSelf);
      case 'read': {
        // Shown only to someone who sends read receipts too (0.2.0 spec §2): off means neither way.
        if (fromSelf || !c.account.prefs?.readReceipts) return;
        const chatId = this.chatIdOf(g);
        for (const id of payload.ids) {
          const rec = (await c.store.getMessage(id)) as MessageRecord | undefined;
          if (!rec || rec.sender !== 'self' || rec.chatId !== chatId || rec.state === 'read' || rec.state === 'failed') continue;
          rec.state = 'read';
          await c.store.putMessages([rec]);
          this.emit({ type: 'message-state', chatId: rec.chatId, messageId: id, state: 'read' });
        }
        return;
      }
      case 'typing': {
        const chatId = this.chatIdOf(g);
        if (fromSelf || !chatId || !c.account.prefs?.typing) return;
        // Not stored anywhere: an event for the open chat, ending by itself after a few seconds.
        this.emit({ type: 'typing', chatId, senderId, until: payload.on ? Date.now() + TYPING_SHOWN_MS : Date.now() });
        return;
      }
      case 'delivered': {
        if (fromSelf) return;
        for (const id of payload.ids) {
          const rec = (await c.store.getMessage(id)) as MessageRecord | undefined;
          if (!rec || rec.sender !== 'self' || rec.state === 'delivered' || rec.chatId !== this.chatIdOf(g)) continue;
          rec.state = 'delivered';
          await c.store.putMessages([rec]);
          this.emit({ type: 'message-state', chatId: rec.chatId, messageId: id, state: 'delivered' });
        }
        return;
      }
      case 'add-proposal': {
        if (fromSelf || g.kind !== 'group') return;
        // Votes go to the proposer only (sealed under our trust secret with them), so other members never learn
        // whom we trust; answers are rate-limited per proposer, so nobody can probe our contact list (spec §6.3).
        const proposer = c.contacts.get(senderId);
        if (!proposer || proposer.state !== 'trusted' || !this.voteBudget(c, senderId)) return;
        const trust = this.classify(c, payload.candidateIdentityKey) === 'trusted';
        const sealed = seal(await voteKey(proposer.trustSecret), encode({ proposalId: payload.proposalId, trust }), utf8(`naisho/v1/vote/${payload.proposalId}`));
        await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'add-vote', proposalId: payload.proposalId, sealed });
        return;
      }
      case 'add-vote': {
        const pr = c.proposals.get(payload.proposalId);
        const voter = c.contacts.get(senderId);
        if (!pr || fromSelf || pr.gid !== hex(g.groupId) || voter?.state !== 'trusted') return;
        let trust: boolean;
        try {
          const v = decode(open(await voteKey(voter.trustSecret), payload.sealed, utf8(`naisho/v1/vote/${payload.proposalId}`))) as { proposalId?: unknown; trust?: unknown };
          if (v.proposalId !== payload.proposalId || typeof v.trust !== 'boolean') return;
          trust = v.trust;
        } catch {
          return; // not addressed to us
        }
        pr.votes.set(senderId, (pr.votes.get(senderId) ?? true) && trust);
        await this.checkProposal(c, payload.proposalId);
        return;
      }
      case 'profile': {
        const ct = c.contacts.get(senderId);
        if (!ct || fromSelf) return;
        ct.displayName = payload.displayName;
        this.emit({ type: 'contacts-changed' });
        this.emit({ type: 'chats-changed' });
        return;
      }
      case 'self-sync':
        // Only from the pinned self group, and only from a device on the current own list.
        if (fromSelf && this.isSelfGroup(c, g) && listed(this.deviceListOf(c, sender.identityKey), sender.deviceId, sender.deviceSigKey)) await this.applySelfSync(c, payload);
        return;
      case 'device-list':
        if (!fromSelf) this.acceptContactList(c, payload.list);
        return;
      case 'wake':
        // Kept only from another account's device on its signed list (spec §6.5); saved with the session state.
        if (!fromSelf && g.kind !== 'self') c.push.received(sender, payload.token, this.deviceListOf(c, sender.identityKey));
        return;
      case 'ssk-rekey': {
        const ct = c.contacts.get(senderId);
        if (fromSelf || !ct || ct.state !== 'trusted') return;
        const salts = ct.sskSalts ?? [new Uint8Array(0)];
        if (salts.length >= 64 || salts.some((x) => equal(x, payload.salt))) return;
        ct.sskSalts = [...salts, payload.salt.slice()];
        await this.loadSsk(c, ct).catch(() => undefined);
        return;
      }
    }
  }

  /** At most VOTE_BUDGET automatic answers per proposer account in VOTE_WINDOW_MS. */
  private voteBudget(c: Ctx, proposer: string): boolean {
    const now = Date.now();
    const recent = (c.voteLog.get(proposer) ?? []).filter((t) => t > now - VOTE_WINDOW_MS);
    if (recent.length >= VOTE_BUDGET) {
      c.voteLog.set(proposer, recent);
      return false;
    }
    recent.push(now);
    c.voteLog.set(proposer, recent);
    return true;
  }

  private queueDelivered(c: Ctx, g: GroupRec, id: string): void {
    const gid = hex(g.groupId);
    const set = c.delivered.get(gid) ?? new Set();
    set.add(id);
    c.delivered.set(gid, set);
    c.deliveredTimer ??= setTimeout(() => {
      c.deliveredTimer = undefined;
      // Logged out meanwhile: `run` would throw outside any catch (an unhandled error that failed tests at random).
      if (c.closed) return;
      const batch = [...c.delivered.entries()];
      c.delivered.clear();
      void this.run(async () => {
        for (const [gid2, ids] of batch) {
          const g2 = c.groups.get(gid2);
          if (g2 && this.sendable(c, g2)) await this.groupSend(c, g2, { v: 1, id: newId(), at: Date.now(), type: 'delivered', ids: [...ids] }).catch(() => undefined);
        }
      }).catch(() => undefined);
    }, 200);
  }

  private async storeMessage(
    c: Ctx,
    chatId: string,
    id: string,
    at: number,
    sender: string,
    state: ChatMessage['state'],
    content: MessageContent,
    expiresAt?: number,
    ownBlobs?: string[],
  ): Promise<MessageRecord | null> {
    const sealed = await this.sealBy(c, sender, id, encode(content, { ignoreUndefined: true }));
    if (!sealed) return null;
    const rec: MessageRecord = { id, chatId, at, sender, gen: sealed.gen, state, body: sealed.body, expiresAt };
    await c.store.putMessages([rec]);
    if (expiresAt !== undefined) {
      c.expiring.set(id, { chatId, at: expiresAt, blobs: ownBlobs?.length ? ownBlobs : undefined });
      await this.save(c);
    }
    return rec;
  }

  /**
   * Seals what `writer` wrote under the writer's current SSK (spec §9), bound to `id`: a message body, an edit, or a
   * reaction to someone else's message (0.2.0 spec §1). A revoke by the writer takes it with it.
   */
  private async sealBy(c: Ctx, writer: string, id: string, plain: Bytes): Promise<SealedBy | null> {
    const ct = writer === 'self' ? undefined : c.contacts.get(writer);
    const gen = ct ? contactGen(ct) : c.account.sskKeys.length - 1;
    const ssk = writer === 'self' ? c.account.ssk : await this.sskOf(c, writer, gen);
    return ssk ? { gen, body: await sealStored(ssk, id, plain) } : null;
  }

  private async openBy(c: Ctx, writer: string, id: string, sealed: SealedBy): Promise<Bytes | null> {
    const ssk = writer === 'self' ? c.account.sskKeys[sealed.gen] : (c.ssks.get(`${writer}:${sealed.gen}`) ?? (await this.sskOf(c, writer, sealed.gen)));
    if (!ssk) return null;
    try {
      return await openStored(ssk, id, sealed.body);
    } catch {
      return null;
    }
  }

  /** The mentioned contact ids that are members of the group (own account included). */
  private mentionsIn(c: Ctx, g: GroupRec, ids: string[] | undefined): string[] {
    if (!ids?.length || g.kind === 'self') return [];
    const members = new Set([...this.memberAccounts(c, g), hex(c.account.identity.pk)]);
    return [...new Set(ids)].filter((id) => members.has(id)).slice(0, MAX_MENTIONS);
  }

  /**
   * Admin of a group (0.2.0 spec §3): on its admin list and still in it. A group from 0.1.0 has no list, and a group
   * whose admins have all left has none in it: then every member is one, so a group never ends up ungoverned.
   */
  private isAdmin(c: Ctx, g: GroupRec, account: string): boolean {
    if (g.kind !== 'group') return false;
    const members = new Set([...this.memberAccounts(c, g), hex(c.account.identity.pk)]);
    const current = (g.admins ?? []).filter((a) => members.has(a));
    return current.length ? current.includes(account) : members.has(account);
  }

  private async sskOf(c: Ctx, cid: string, gen: number): Promise<Bytes | undefined> {
    const ct = c.contacts.get(cid);
    if (!ct) return undefined;
    return c.ssks.get(`${cid}:${gen}`) ?? (ct.state === 'trusted' ? this.loadSsk(c, ct, gen).catch(() => undefined) : undefined);
  }

  private async contentOf(c: Ctx, rec: MessageRecord): Promise<MessageContent | null> {
    if (!rec.body) return null;
    const gen = rec.gen ?? 0;
    const ssk = rec.sender === 'self' ? c.account.sskKeys[gen] : (c.ssks.get(`${rec.sender}:${gen}`) ?? (await this.sskOf(c, rec.sender, gen)));
    if (!ssk) return null;
    try {
      return decode(await openStored(ssk, rec.id, rec.body)) as MessageContent;
    } catch {
      return null;
    }
  }

  private async toChatMessage(c: Ctx, rec: MessageRecord): Promise<ChatMessage> {
    const content = await this.contentOf(c, rec);
    const msg: ChatMessage = { id: rec.id, chatId: rec.chatId, senderId: rec.sender, at: rec.at, state: rec.state };
    if (rec.expiresAt !== undefined) msg.expiresAt = rec.expiresAt;
    if (rec.deleted) return { ...msg, deleted: true };
    if (!content) return { ...msg, unreadable: true };
    const own = hex(c.account.identity.pk);
    const who = (id: string): string => (id === own ? 'self' : id);
    if (content.system?.kind === 'timer') msg.system = { kind: 'timer', seconds: content.system.seconds, by: rec.sender };
    if (content.system?.kind === 'group') {
      const sys = content.system;
      msg.system = { kind: 'group', change: sys.change, by: rec.sender, ...(sys.name !== undefined && { name: sys.name }), ...(sys.who !== undefined && { who: who(sys.who) }) };
    }
    if (content.text !== undefined) msg.text = content.text;
    if (content.mentions?.length) msg.mentions = content.mentions.map(who);
    if (rec.editedAt !== undefined) msg.editedAt = rec.editedAt;
    if (content.replyTo) {
      const target = (await c.store.getMessage(content.replyTo)) as MessageRecord | undefined;
      if (target && target.chatId === rec.chatId) {
        const tc = target.deleted ? null : await this.contentOf(c, target);
        msg.replyTo = { id: target.id, senderId: target.sender, preview: target.deleted ? 'Deleted message' : tc ? preview(tc) : '' };
      }
    }
    if (rec.reactions) {
      const by = new Map<string, string[]>();
      for (const [writer, sealed] of Object.entries(rec.reactions)) {
        const plain = await this.openBy(c, writer, `${rec.id}/reaction/${writer}`, sealed);
        if (!plain) continue;
        let emoji: unknown;
        try {
          emoji = decode(plain);
        } catch {
          continue;
        }
        if (typeof emoji !== 'string' || !emoji || !reactionOk(emoji)) continue;
        by.set(emoji, [...(by.get(emoji) ?? []), writer]);
      }
      if (by.size) msg.reactions = [...by.entries()].map(([emoji, senderIds]) => ({ emoji, senderIds }));
    }
    if (content.attachment) {
      const a = content.attachment;
      const att: Attachment = { blobId: a.blobId, name: a.name, mime: a.mime, size: a.size, isImage: /^image\//.test(a.mime) };
      if (a.thumbnail) att.hasThumbnail = true;
      if (a.voice) att.voice = { durationMs: a.voice.durationMs, waveform: Uint8Array.from(a.voice.waveform) };
      if (rec.at < Date.now() - c.retention.attachmentsDays * DAY) att.expired = true;
      msg.attachment = att;
    }
    return msg;
  }

  private async handleWelcome(c: Ctx, body: Bytes): Promise<void> {
    let env: { w: Bytes; m: Bytes };
    let info: WelcomeInfo;
    try {
      env = decode(body) as { w: Bytes; m: Bytes };
      info = c.mls.stageWelcome(env.w) as WelcomeInfo;
    } catch {
      return;
    }
    const gid = info.groupId;
    const resyncing = c.groups.get(hex(gid))?.resyncing ? c.groups.get(hex(gid)) : undefined;
    if ((c.groups.has(hex(gid)) && !resyncing) || info.members.some((m) => this.memberIdentity(m) === null)) {
      c.mls.rejectWelcome(gid);
      return;
    }
    c.mls.acceptWelcome(gid);
    let meta: { kind: GroupRec['kind']; name: string; admins?: string[]; avatar?: Bytes } = { kind: 'group', name: '' };
    try {
      const key = c.mls.exportSecret(gid, 'naisho/v1/group-meta', gid, 32);
      const m = decode(open(key, env.m, gid)) as { kind: string; name?: string; lists?: unknown; admins?: unknown; avatar?: unknown };
      if (m.kind === 'self' || m.kind === 'direct' || m.kind === 'group') meta = { kind: m.kind, name: String(m.name ?? '').slice(0, 200) };
      if (meta.kind === 'group' && Array.isArray(m.admins) && m.admins.length <= 64 && m.admins.every((a) => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a))) meta.admins = m.admins as string[];
      if (meta.kind === 'group' && m.avatar instanceof Uint8Array && m.avatar.length <= MAX_AVATAR && avatarMime(m.avatar)) meta.avatar = m.avatar.slice();
      // The inviter passes on the members' signed device lists, so a joiner with an older copy can check the leaves.
      if (Array.isArray(m.lists)) for (const l of m.lists.slice(0, 64)) this.acceptContactList(c, l);
    } catch {
      // keep the default
    }
    const ids: Bytes[] = [];
    let pending = false;
    for (const m of info.members) {
      const check = this.checkMember(c, m);
      if (check === 'bad') {
        this.forgetMlsGroup(c, gid);
        return;
      }
      if (check === 'pending') pending = true;
      ids.push(this.memberIdentity(m)!);
    }
    const accounts = [...new Set(ids.map(hex))];
    const others = accounts.filter((a) => a !== hex(c.account.identity.pk));
    // Only the pinned self group may be a self group, and only once; never a group someone else created as "self".
    const isPinned = equal(gid, c.account.selfGroupId);
    if (meta.kind === 'self' ? !isPinned || others.length > 0 || (c.groups.has(hex(gid)) && !resyncing) : isPinned) {
      this.forgetMlsGroup(c, gid);
      return;
    }
    if (resyncing && resyncing.kind !== meta.kind) {
      this.forgetMlsGroup(c, gid);
      return;
    }
    const g: GroupRec = { groupId: gid, kind: meta.kind, name: meta.name, route: this.routeOf(c, gid), cursor: 0, admins: meta.admins, avatar: meta.avatar };
    if (resyncing) c.groups.delete(hex(gid));
    if (g.kind === 'direct') {
      g.peer = others[0];
      if (others.length !== 1) g.compromised = true; // a "1:1" chat with a third person (or nobody) is not one
    }
    if (pending) g.awaitingTrust = true;
    c.groups.set(hex(gid), g);
    if (!g.awaitingTrust && !g.compromised) {
      this.watch(c, g.route, { type: 'group', gid: hex(gid) });
      c.push.joined(hex(gid));
      // Restored from a backup: the group's members learn the new SSK salt (over MLS only, spec §9).
      if ((c.device.announceSaltUntil ?? 0) > Date.now() && g.kind !== 'self') {
        await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'ssk-rekey', salt: ownSalt(c.account) }).catch(() => undefined);
      }
    }
    this.emit({ type: 'chats-changed' });
  }

  /** Groups joined while a member was still pending trust: open them once trust settled, or flag them. */
  private recheckAwaiting(c: Ctx): void {
    for (const g of c.groups.values()) {
      if (!g.awaitingTrust) continue;
      const classes = (c.mls.members(g.groupId) as MemberInfo[]).map((m) => this.checkMember(c, m));
      if (classes.includes('bad')) {
        g.awaitingTrust = false;
        g.compromised = true;
      } else if (!classes.includes('pending')) {
        g.awaitingTrust = false;
        this.watch(c, g.route, { type: 'group', gid: hex(g.groupId) });
        c.push.joined(hex(g.groupId));
      }
    }
  }

  // ---- self group ----

  private isSelfGroup(c: Ctx, g: GroupRec): boolean {
    return g.kind === 'self' && c.account.selfGroupId.length > 0 && equal(g.groupId, c.account.selfGroupId);
  }

  private selfGroup(c: Ctx): GroupRec | undefined {
    const g = c.groups.get(hex(c.account.selfGroupId));
    return g && this.isSelfGroup(c, g) && !g.compromised ? g : undefined;
  }

  /** Drops an MLS group this device just joined but refuses to use. */
  private forgetMlsGroup(c: Ctx, gid: Bytes): void {
    if (c.groups.has(hex(gid)) && !c.groups.get(hex(gid))!.resyncing) return; // never touch a group we already use
    try {
      c.mls.deleteGroup(gid);
    } catch {
      // already gone
    }
  }

  private async selfSync(c: Ctx, body: { contact?: SyncedContact; displayName?: string; hasDuress?: boolean; deviceList?: Bytes; prefs?: AccountState['prefs']; backup?: string | null }): Promise<void> {
    const g = this.selfGroup(c);
    if (!g) return;
    await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'self-sync', ...body }).catch(() => undefined);
  }

  private async applySelfSync(c: Ctx, p: Payload & { type: 'self-sync' }): Promise<void> {
    if (typeof p.displayName === 'string') c.account.displayName = p.displayName.slice(0, 200);
    // (the sender is one of this account's devices in the pinned self group; still, take nothing unchecked)
    if (typeof p.hasDuress === 'boolean') c.account.hasDuress = p.hasDuress;
    if (p.prefs && typeof p.prefs === 'object') {
      const prefs = { ...c.account.prefs };
      if (typeof p.prefs.readReceipts === 'boolean') prefs.readReceipts = p.prefs.readReceipts;
      if (typeof p.prefs.typing === 'boolean') prefs.typing = p.prefs.typing;
      c.account.prefs = prefs;
    }
    if (p.deviceList !== undefined) this.acceptOwnList(c, p.deviceList);
    if (p.backup === null) c.account.backupId = undefined;
    else if (typeof p.backup === 'string' && p.backup.length > 0 && p.backup.length <= 64) c.account.backupId = p.backup;
    const key32 = (x: unknown): x is Bytes => x instanceof Uint8Array && x.length === 32;
    if (p.ssk && key32(p.ssk.key) && key32(p.ssk.salt) && !c.account.sskSalts.some((x) => equal(x, p.ssk!.salt)) && c.account.sskSalts.length < 64) {
      c.account.sskKeys = [...c.account.sskKeys, p.ssk.key.slice()];
      c.account.sskSalts = [...c.account.sskSalts, p.ssk.salt.slice()];
      c.account.ssk = c.account.sskKeys[c.account.sskKeys.length - 1]!;
    }
    if (p.signal && key32(p.signal.route) && key32(p.signal.key) && !equal(p.signal.route, c.account.signalRoute)) {
      this.unwatch(c, c.account.signalRoute);
      c.account.signalRoute = p.signal.route.slice();
      c.account.signalKey = p.signal.key.slice();
      c.device.signalCursor = 0;
      this.watch(c, c.account.signalRoute, { type: 'signal' });
    }
    const s = p.contact === undefined ? undefined : validSyncedContact(p.contact);
    if (s && !equal(s.identityKey, c.account.identity.pk)) {
      const prev = c.contacts.get(s.id);
      const ct: ContactRec = { ...prev, ...s, safetyCode: safetyCode(c.account.identity.pk, s.identityKey) };
      c.contacts.set(ct.id, ct);
      if (ct.state === 'revoked') {
        this.dropSsks(c, ct.id);
        this.unwatch(c, (await this.trustKeysOf(c, ct)).route);
      } else {
        this.watch(c, (await this.trustKeysOf(c, ct)).route, { type: 'trust', cid: ct.id });
        if (ct.state === 'trusted') await this.loadSsks(c, ct);
      }
      this.recheckAwaiting(c);
      this.emit({ type: 'contacts-changed' });
    }
    this.emit({ type: 'chats-changed' });
  }

  private syncedContact(ct: ContactRec): SyncedContact {
    return {
      id: ct.id,
      identityKey: ct.identityKey,
      poolId: ct.poolId,
      poolSecret: ct.poolSecret,
      trustSecret: ct.trustSecret,
      displayName: ct.displayName,
      state: ct.state,
      trustedAt: ct.trustedAt,
      trustCursor: ct.trustCursor,
      deviceList: ct.deviceList,
      sskSalts: ct.sskSalts,
    };
  }

  // ---- trust ----

  async startTrustExchange(): Promise<TrustExchange> {
    const c = this.c;
    const eph = na().crypto_box_keypair();
    const mine: TrustCode = { identityKey: c.account.identity.pk, eph: eph.publicKey, nonce: randomBytes(16), poolId: c.account.poolId, poolSecret: c.account.poolSecret };
    return this.trustExchange(c, { ephSk: eph.privateKey, mine });
  }

  async resumeInviteTrust(inviteId: string): Promise<TrustExchange> {
    const c = this.c;
    const rec = this.liveInviteTrusts(c).find((t) => t.inviteId === inviteId) ?? fail('no-pending-invite');
    return this.trustExchange(c, { ephSk: rec!.ephSk, mine: rec!.mine }, inviteId);
  }

  private liveInviteTrusts(c: Ctx): InviteTrustRec[] {
    const now = Date.now();
    return c.inviteTrusts.filter((t) => t.expiresAt > now);
  }

  /** The pending invite (if any) whose trust code this scanned code answers (additions spec B). */
  private async inviteAnswered(c: Ctx, theirs: TrustCode, only?: string): Promise<InviteTrustRec | undefined> {
    for (const t of this.liveInviteTrusts(c)) {
      if (only !== undefined && t.inviteId !== only) continue;
      if (equal(theirs.nonce, await inviteAnswerNonce(t.mine.eph, t.mine.nonce, theirs.eph))) return t;
    }
    return undefined;
  }

  /**
   * One in-person exchange (spec §11). `own` is this side's ephemeral key and code: fresh, or those of a pending
   * invite with trust (`inviteId`). A fresh exchange that is fed the answer to a pending invite completes that
   * invite's exchange instead (the answer was made from the invite's code, not from this one).
   */
  private trustExchange(c: Ctx, own: { ephSk: Bytes; mine: TrustCode }, inviteId?: string): TrustExchange {
    let contactId: string | undefined;
    let cancelled = false;
    const self = this;
    return {
      myCode: { text: encodeTrustCode(own.mine) },
      async acceptTheirCode(text: string) {
        if (cancelled) fail('cancelled');
        const theirs = decodeTrustCode(text);
        const invite = await self.inviteAnswered(c, theirs, inviteId);
        if (inviteId !== undefined && !invite) fail('not-invite-answer');
        const use = invite ? { ephSk: invite.ephSk, mine: invite.mine } : own;
        // (A code that fails here, such as one's own, leaves the key for another try.)
        const keys = await deriveTrust(use.ephSk, use.mine, theirs);
        wipe(use.ephSk);
        if (inviteId === undefined) wipe(own.ephSk); // a fresh key that answered nothing is not needed either
        const r = await self.run(() => self.beginTrust(c, use.mine, theirs, keys, invite?.inviteId));
        contactId = r.contactId;
        return r;
      },
      async confirm(displayNameForThem?: string) {
        if (cancelled || !contactId) fail('no-code-yet');
        return self.confirmTrust(c, contactId!, displayNameForThem);
      },
      cancel() {
        cancelled = true;
        // The key of a pending invite stays (in the store) until the invite is answered, expires or is revoked.
        if (inviteId === undefined) wipe(own.ephSk);
      },
    };
  }

  /** Both codes are known: a pending contact with its trust secret and the transcript for key confirmation. */
  private async beginTrust(c: Ctx, mine: TrustCode, theirs: TrustCode, keys: TrustKeys, inviteId?: string): Promise<{ safetyCode: string; contactId: string }> {
    // The answered invite's key is used up, whatever happens next.
    if (inviteId !== undefined) c.inviteTrusts = c.inviteTrusts.filter((t) => t.inviteId !== inviteId);
    const id = hex(theirs.identityKey);
    const code = safetyCode(mine.identityKey, theirs.identityKey);
    const prev = c.contacts.get(id);
    if (prev?.state === 'trusted') {
      await this.save(c);
      fail('already-trusted');
    }
    const ct: ContactRec = {
      id,
      identityKey: theirs.identityKey,
      poolId: theirs.poolId,
      poolSecret: theirs.poolSecret,
      trustSecret: keys.trustSecret,
      displayName: prev?.displayName ?? '',
      state: 'pending',
      trustedAt: 0,
      trustCursor: 0,
      safetyCode: code,
      transcript: await trustTranscript(mine, theirs),
    };
    c.contacts.set(id, ct);
    c.trustKeys.set(id, keys);
    this.watch(c, keys.route, { type: 'trust', cid: id });
    await this.save(c);
    return { safetyCode: code, contactId: id };
  }

  private async confirmTrust(c: Ctx, id: string, displayNameForThem?: string): Promise<Contact> {
    const done = new Promise<void>((resolve, reject) => c.trustWaiters.set(id, { resolve, reject }));
    await this.run(async () => {
      const ct = c.contacts.get(id) ?? fail('unknown-contact');
      if (!ct!.transcript) fail('no-code-yet');
      const keys = await this.trustKeysOf(c, ct!);
      // No SSK wrap yet: it is stored only once both sides confirmed (finishTrust).
      if (displayNameForThem?.trim()) ct!.displayName = displayNameForThem.trim().slice(0, 200);
      const sskSalt = ownSalt(c.account);
      const kc = await keyConfirmation(ct!.trustSecret, ct!.transcript!);
      await this.publish(c, keys.route, 'signal', sealTrustMessage(keys, c.account.identity, { type: 'confirm', displayName: c.account.displayName, deviceList: c.account.deviceList, sskSalt: sskSalt.length ? sskSalt : undefined, kc }));
      await this.save(c);
    });
    await done;
    return this.toContact(c.contacts.get(id)!);
  }

  /** The invitee's half of an invite with trust: answer the inviter's code with a fresh key, right after registering. */
  private async beginInviteeTrust(c: Ctx, inviterCode: string): Promise<void> {
    const theirs = decodeTrustCode(inviterCode);
    const eph = na().crypto_box_keypair();
    const mine: TrustCode = {
      identityKey: c.account.identity.pk,
      eph: eph.publicKey,
      nonce: await inviteAnswerNonce(theirs.eph, theirs.nonce, eph.publicKey),
      poolId: c.account.poolId,
      poolSecret: c.account.poolSecret,
    };
    let keys: TrustKeys;
    try {
      keys = await deriveTrust(eph.privateKey, mine, theirs);
    } finally {
      wipe(eph.privateKey);
    }
    await this.run(async () => {
      const { contactId } = await this.beginTrust(c, mine, theirs, keys);
      c.inviteeTrust = { contactId, code: encodeTrustCode(mine), expiresAt: Date.now() + INVITE_TRUST_MAX_MS };
      await this.save(c);
    });
  }

  async pendingInviteeTrust(): Promise<InviteeTrust | null> {
    const c = this.c;
    const rec = c.inviteeTrust;
    const ct = rec && c.contacts.get(rec.contactId);
    if (!rec || !ct || ct.state !== 'pending' || rec.expiresAt <= Date.now()) return null;
    return {
      myCode: { text: rec.code, expiresAt: rec.expiresAt },
      safetyCode: ct.safetyCode,
      contactId: rec.contactId,
      confirm: (name?: string) => this.confirmTrust(c, rec.contactId, name),
      dismiss: () =>
        this.run(async () => {
          if (c.inviteeTrust?.contactId === rec.contactId) c.inviteeTrust = undefined;
          await this.save(c);
        }),
    };
  }

  private async handleTrust(c: Ctx, ct: ContactRec, body: Bytes): Promise<void> {
    const r = openTrustMessage(await this.trustKeysOf(c, ct), body);
    if (!r) return;
    const fromMe = equal(r.from, c.account.identity.pk);
    if (!fromMe && !equal(r.from, ct.identityKey)) return;
    if (r.msg.type === 'confirm') {
      // Key confirmation over both trust codes as each side saw them: a man in the middle who swapped the ephemeral
      // keys (and so knows both trust secrets) cannot make this match without the identity keys' signatures.
      if (ct.state === 'pending' && (!ct.transcript || !r.msg.kc || !equal(r.msg.kc, await keyConfirmation(ct.trustSecret, ct.transcript)))) {
        c.trustWaiters.get(ct.id)?.reject(new NaishoError('trust-mismatch'));
        c.trustWaiters.delete(ct.id);
        return;
      }
      if (fromMe) ct.myConfirmed = true;
      else {
        ct.theirConfirmed = true;
        if (!ct.displayName) ct.displayName = r.msg.displayName;
        if (r.msg.deviceList) this.acceptContactListFor(c, ct, r.msg.deviceList);
        if (r.msg.sskSalt && !ct.sskSalts) ct.sskSalts = [r.msg.sskSalt.slice()];
      }
      if (ct.myConfirmed && ct.theirConfirmed && ct.state === 'pending') await this.finishTrust(c, ct);
    } else if (r.msg.type === 'revoke' && !fromMe && ct.state !== 'revoked') {
      await this.revokeLocal(c, ct, false);
    } else if (r.msg.type === 'rejoin' && !fromMe && ct.state === 'trusted') {
      // A restored backup (0.2.0 spec §5): only a strictly newer list, signed with the contact's identity key.
      const l = openDeviceList(r.msg.deviceList, ct.identityKey);
      const cur = ct.deviceList ? cachedList(ct.deviceList, ct.identityKey) : null;
      if (!l || (cur && l.version <= cur.version)) return;
      ct.deviceList = r.msg.deviceList.slice();
      await this.save(c);
      for (const g of [...c.groups.values()]) {
        if (g.kind === 'self' || !this.memberAccounts(c, g).has(ct.id)) continue;
        await this.readmit(c, g, ct).catch(() => undefined);
      }
    }
  }

  /**
   * After a contact restored a backup (0.2.0 spec §5): the member with the lowest leaf among the other accounts
   * relays the contact's new device list, removes the contact's devices that are no longer on it and adds the new
   * ones. In a 1:1 chat it then sends this account's current SSK salt, which the backup may not know yet.
   */
  private async readmit(c: Ctx, g: GroupRec, ct: ContactRec): Promise<void> {
    if (g.compromised || g.resyncing || g.awaitingTrust || !this.sendable(c, g)) return;
    const isTheirs = (m: MemberInfo) => {
      const id = this.memberIdentity(m);
      return !!id && equal(id, ct.identityKey);
    };
    const helpers = (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => !isTheirs(m)).map((m) => m.index);
    if (!helpers.length || Math.min(...helpers) !== c.mls.ownIndex(g.groupId)) return;
    await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'device-list', list: ct.deviceList! });
    const stale = () =>
      (c.mls.members(g.groupId) as MemberInfo[])
        .filter((m) => {
          if (!isTheirs(m)) return false;
          const cred = verifyCredential(m.credential, m.sigKey);
          return !cred || !listed(this.deviceListOf(c, ct.identityKey), cred.deviceId, cred.deviceSigKey);
        })
        .map((m) => m.index);
    // Stale devices out and new ones in with one commit: the account never leaves the group in between, so an admin
    // that restored stays one (no moment without admins, when everyone would be; audit 0.2.0 M3).
    const staleNow = new Set(stale());
    // Devices of theirs already in the group and still listed need no add.
    const present = new Set(
      (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => isTheirs(m) && !staleNow.has(m.index)).map((m) => verifyCredential(m.credential, m.sigKey)?.deviceId),
    );
    const claimed = await this.claimFor(c, ct.poolId, ct.poolSecret, ct.identityKey);
    const kps: Bytes[] = [];
    const routes: Bytes[] = [];
    claimed.kps.forEach((kp, i) => {
      const info = c.mls.keyPackageInfo(kp) as MemberInfo;
      if (present.has(verifyCredential(info.credential, info.sigKey)?.deviceId)) return;
      kps.push(kp);
      routes.push(claimed.routes[i]!);
    });
    if (!kps.length) {
      // No new device to add: the stale ones go anyway, a lost phone must not stay in the chat.
      if (stale().length) await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(stale())) as CommitOut);
      return;
    }
    if (!(await this.groupCommit(c, g, () => c.mls.replaceMembers(g.groupId, Uint32Array.from(stale()), kps) as CommitOut, routes))) return;
    const salt = ownSalt(c.account);
    if (g.kind === 'direct' && salt.length) await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'ssk-rekey', salt });
  }

  private acceptContactListFor(_c: Ctx, ct: ContactRec, raw: Bytes): void {
    const l = openDeviceList(raw, ct.identityKey);
    const cur = ct.deviceList ? cachedList(ct.deviceList, ct.identityKey) : null;
    if (l && (!cur || l.version > cur.version)) ct.deviceList = raw.slice();
  }

  /** Stores our SSK wrap for a contact (current generation); retried at the next session start if it fails. */
  private async putWrapFor(c: Ctx, ct: ContactRec): Promise<void> {
    const { wrapId, wrap } = await wrapSsk(ct.trustSecret, c.account.identity.pk, c.account.ssk, ownSalt(c.account));
    try {
      await this.api.putSsk(wrapId, wrap);
      ct.wrapPending = undefined;
    } catch {
      ct.wrapPending = true;
    }
  }

  private async finishTrust(c: Ctx, ct: ContactRec): Promise<void> {
    ct.state = 'trusted';
    if (c.inviteeTrust?.contactId === ct.id) c.inviteeTrust = undefined;
    ct.trustedAt = Date.now();
    ct.transcript = undefined;
    await this.putWrapFor(c, ct);
    await this.loadSsk(c, ct).catch(() => undefined);
    this.recheckAwaiting(c);
    await this.save(c);
    await this.selfSync(c, { contact: this.syncedContact(ct) });
    this.emit({ type: 'contacts-changed' });
    c.trustWaiters.get(ct.id)?.resolve();
    c.trustWaiters.delete(ct.id);
    // One side creates the 1:1 chat right away, so both find it without a race.
    if (compare(c.account.identity.pk, ct.identityKey) < 0) {
      // After a random pause, so the pool claim does not sit right next to the two trust-route posts (spec §1 C5).
      setTimeout(() => void (c.closed ? undefined : this.openDirectChat(ct.id).catch(() => undefined)), Math.random() * timing.autoChatMs);
    }
  }

  async revokeTrust(contactId: string): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const ct = c.contacts.get(contactId) ?? fail('unknown-contact');
      await this.revokeLocal(c, ct!, true);
    });
  }

  private async revokeLocal(c: Ctx, ct: ContactRec, notify: boolean): Promise<void> {
    const keys = await this.trustKeysOf(c, ct);
    for (const salt of c.account.sskSalts) {
      const wrapId = await sskWrapId(ct.trustSecret, c.account.identity.pk, salt);
      await this.api.deleteSsk(wrapId).catch((e) => {
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      });
    }
    if (notify) await this.publish(c, keys.route, 'signal', sealTrustMessage(keys, c.account.identity, { type: 'revoke' })).catch(() => undefined);
    ct.state = 'revoked';
    for (const g of [...c.groups.values()]) {
      if (g.kind !== 'direct' || g.peer !== ct.id || g.compromised || g.resyncing) continue;
      const leaves = (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => {
        const id = this.memberIdentity(m);
        return id && equal(id, ct.identityKey);
      });
      if (leaves.length) await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(leaves.map((l) => l.index))) as CommitOut).catch(() => false);
    }
    this.unwatch(c, keys.route);
    await this.save(c);
    await this.selfSync(c, { contact: this.syncedContact(ct) });
    this.emit({ type: 'contacts-changed' });
    this.emit({ type: 'chats-changed' });
  }

  private toContact(ct: ContactRec): Contact {
    return { id: ct.id, displayName: ct.displayName, safetyCode: ct.safetyCode, trustedAt: ct.trustedAt, state: ct.state };
  }

  async contacts(): Promise<Contact[]> {
    return [...this.c.contacts.values()].map((x) => this.toContact(x));
  }

  // ---- profile ----

  async profile(): Promise<{ displayName: string }> {
    return { displayName: this.c.account.displayName };
  }

  async setDisplayName(name: string): Promise<void> {
    const c = this.c;
    const displayName = name.trim().slice(0, 200);
    await this.run(async () => {
      c.account.displayName = displayName;
      await this.save(c);
      await this.selfSync(c, { displayName });
      for (const g of c.groups.values()) {
        if (g.kind === 'direct' && this.sendable(c, g)) await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'profile', displayName }).catch(() => undefined);
      }
    });
  }

  // ---- chats ----

  private directGroup(c: Ctx, contactId: string): GroupRec | undefined {
    // A clean group first; a compromised one only so the chat still shows (flagged, not sendable).
    const gs = [...c.groups.values()].filter((g) => g.kind === 'direct' && g.peer === contactId);
    gs.sort((a, b) => compare(a.groupId, b.groupId));
    return gs.find((g) => !g.compromised && !g.awaitingTrust && !g.resyncing) ?? gs.find((g) => !g.compromised) ?? gs[0];
  }

  private groupOfChat(c: Ctx, chatId: string): GroupRec {
    if (chatId.startsWith('d:')) return this.directGroup(c, chatId.slice(2)) ?? fail('unknown-chat');
    if (chatId.startsWith('g:')) return c.groups.get(chatId.slice(2)) ?? fail('unknown-chat');
    return fail('unknown-chat');
  }

  async chats(): Promise<ChatSummary[]> {
    const c = this.c;
    const out = new Map<string, ChatSummary>();
    for (const g of c.groups.values()) {
      const id = this.chatIdOf(g);
      if (!id || out.has(id)) continue;
      const meta = c.chats.get(id) ?? { unread: 0 };
      const members = g.resyncing ? new Set<string>(g.peer ? [g.peer] : []) : this.memberAccounts(c, g);
      const g2 = g.kind === 'direct' ? (this.directGroup(c, g.peer!) ?? g) : g;
      const title = g.kind === 'direct' ? c.contacts.get(g.peer!)?.displayName ?? '' : g.name;
      out.set(id, {
        id,
        kind: g.kind === 'direct' ? 'direct' : 'group',
        title,
        memberIds: [...(g2 === g || g2.resyncing ? members : this.memberAccounts(c, g2))],
        lastMessage: meta.last && { preview: await this.previewOf(c, meta.last.messageId), at: meta.last.at, fromSelf: meta.last.fromSelf },
        unread: meta.unread,
        compromised: g2.compromised || undefined,
        disappearAfter: meta.disappearAfter || undefined,
        mentioned: (meta.unread > 0 && meta.mentioned) || undefined,
        ...(g.kind === 'group' && this.groupRoles(c, g)),
      });
    }
    return [...out.values()].sort((a, b) => (b.lastMessage?.at ?? 0) - (a.lastMessage?.at ?? 0));
  }

  private groupRoles(c: Ctx, g: GroupRec): Pick<ChatSummary, 'admins' | 'isAdmin' | 'avatarId'> {
    const own = hex(c.account.identity.pk);
    const members = [...this.memberAccounts(c, g), own];
    return {
      admins: members.filter((m) => this.isAdmin(c, g, m)).map((m) => (m === own ? 'self' : m)),
      isAdmin: this.isAdmin(c, g, own),
      avatarId: g.avatar ? hex(na().crypto_generichash(8, g.avatar, null)) : undefined,
    };
  }

  private async previewOf(c: Ctx, messageId: string): Promise<string> {
    const rec = (await c.store.getMessage(messageId)) as MessageRecord | undefined;
    if (rec?.deleted) return 'Deleted message';
    const content = rec && (await this.contentOf(c, rec));
    return content ? preview(content) : '';
  }

  /** Claims KeyPackages of an account and keeps only those that really belong to it (and not to `skipDevice`). */
  private async claimFor(c: Ctx, poolId: Bytes, poolSecret: Bytes, identityKey: Bytes, skipDevice?: string): Promise<{ kps: Bytes[]; routes: Bytes[] }> {
    const kps: Bytes[] = [];
    const routes: Bytes[] = [];
    for (const k of await this.api.claimKeyPackages(poolId)) {
      if (k.deviceId === skipDevice) continue;
      const e = await openPoolEntry(poolId, poolSecret, k.deviceId, k.entry);
      if (!e) continue;
      let info: MemberInfo;
      try {
        info = c.mls.keyPackageInfo(e.keyPackage) as MemberInfo;
      } catch {
        continue;
      }
      const cred = verifyCredential(info.credential, info.sigKey);
      if (!cred || !equal(cred.identityKey, identityKey) || cred.deviceId !== k.deviceId) continue;
      if (!listed(this.deviceListOf(c, identityKey), cred.deviceId, cred.deviceSigKey)) continue; // removed or never linked
      kps.push(e.keyPackage);
      routes.push(e.welcomeRoute);
    }
    return { kps, routes };
  }

  private async createMlsGroup(c: Ctx, kind: GroupRec['kind'], name: string, peer?: ContactRec): Promise<GroupRec> {
    const gid = c.mls.createGroup();
    const g: GroupRec = { groupId: gid, kind, name, peer: peer?.id, route: this.routeOf(c, gid), cursor: 0 };
    if (kind === 'group') g.admins = [hex(c.account.identity.pk)]; // whoever creates a group is its first admin
    c.groups.set(hex(gid), g);
    this.watch(c, g.route, { type: 'group', gid: hex(gid) });
    const theirs = peer ? await this.claimFor(c, peer.poolId, peer.poolSecret, peer.identityKey) : { kps: [], routes: [] };
    if (peer) await sleep(Math.random() * timing.claimGapMs);
    const own = await this.claimFor(c, c.account.poolId, c.account.poolSecret, c.account.identity.pk, c.deviceId);
    if (peer && !theirs.kps.length) {
      await this.dropGroup(c, g);
      fail('contact-has-no-devices');
    }
    const kps = [...own.kps, ...theirs.kps];
    if (kps.length) {
      const ok = await this.groupCommit(c, g, () => c.mls.addMembers(gid, kps) as CommitOut, [...own.routes, ...theirs.routes]);
      if (!ok) fail('group-create-failed');
    } else await this.save(c);
    return g;
  }

  async openDirectChat(contactId: string): Promise<string> {
    const c = this.c;
    return this.run(async () => {
      const ct = c.contacts.get(contactId);
      if (ct?.state !== 'trusted') fail('contact-not-trusted');
      if (!this.directGroup(c, contactId)?.compromised && this.directGroup(c, contactId)) return `d:${contactId}`;
      await this.createMlsGroup(c, 'direct', '', ct);
      this.emit({ type: 'chats-changed' });
      return `d:${contactId}`;
    });
  }

  async createGroup(name: string, contactIds: string[]): Promise<string> {
    const c = this.c;
    for (const id of contactIds) if (c.contacts.get(id)?.state !== 'trusted') fail('contact-not-trusted');
    const g = await this.run(() => this.createMlsGroup(c, 'group', name.trim().slice(0, 200)));
    const chatId = `g:${hex(g.groupId)}`;
    this.emit({ type: 'chats-changed' });
    // Adds go one by one through the vote; results arrive as events.
    void (async () => {
      for (const id of contactIds) {
        const result = new Promise<void>((resolve) => {
          const off = this.on((e) => {
            if (e.type === 'group-add-result' && e.chatId === chatId && e.contactId === id) {
              off();
              resolve();
            }
          });
        });
        await this.addToGroup(chatId, id).catch(() => this.emit({ type: 'group-add-result', chatId, contactId: id, ok: false }));
        await result;
      }
    })();
    return chatId;
  }

  async addToGroup(chatId: string, contactId: string): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      if (g.kind !== 'group' || !this.sendable(c, g)) fail('chat-not-sendable');
      const ct = c.contacts.get(contactId);
      if (ct?.state !== 'trusted') fail('contact-not-trusted');
      const proposalId = newId();
      c.proposals.set(proposalId, { gid: hex(g.groupId), candidate: contactId, votes: new Map() });
      // Members who do not trust us, or whose rate limit we hit, stay silent: the proposal fails after a while.
      const timer = setTimeout(() => {
        const pr = c.proposals.get(proposalId);
        if (!pr || c.closed) return;
        c.proposals.delete(proposalId);
        this.emit({ type: 'group-add-result', chatId: `g:${pr.gid}`, contactId: pr.candidate, ok: false });
      }, PROPOSAL_TIMEOUT_MS);
      c.timers.push(timer as unknown as ReturnType<typeof setInterval>);
      if (this.otherAccounts(c, g, contactId).length) {
        await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'add-proposal', candidateIdentityKey: ct!.identityKey, proposalId });
      }
      await this.checkProposal(c, proposalId);
    });
  }

  private memberAccounts(c: Ctx, g: GroupRec): Set<string> {
    return new Set(this.otherAccounts(c, g));
  }

  private otherAccounts(c: Ctx, g: GroupRec, exclude?: string): string[] {
    const out = new Set<string>();
    for (const m of c.mls.members(g.groupId) as MemberInfo[]) {
      const id = this.memberIdentity(m);
      if (id && !equal(id, c.account.identity.pk) && hex(id) !== exclude) out.add(hex(id));
    }
    return [...out];
  }

  private async checkProposal(c: Ctx, proposalId: string): Promise<void> {
    const pr = c.proposals.get(proposalId);
    if (!pr) return;
    const g = c.groups.get(pr.gid);
    const chatId = `g:${pr.gid}`;
    const finish = (ok: boolean) => {
      c.proposals.delete(proposalId);
      this.emit({ type: 'group-add-result', chatId, contactId: pr.candidate, ok });
    };
    if (!g) return finish(false);
    const needed = this.otherAccounts(c, g, pr.candidate);
    if (needed.some((a) => pr.votes.get(a) === false)) return finish(false);
    if (!needed.every((a) => pr.votes.get(a) === true)) return;
    const ct = c.contacts.get(pr.candidate);
    if (ct?.state !== 'trusted') return finish(false);
    const { kps, routes } = await this.claimFor(c, ct.poolId, ct.poolSecret, ct.identityKey);
    if (!kps.length) return finish(false);
    const ok = await this.groupCommit(c, g, () => c.mls.addMembers(g.groupId, kps) as CommitOut, routes).catch(() => false);
    finish(ok);
  }

  async leaveGroup(chatId: string): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      const ownOthers = (g.resyncing ? [] : (c.mls.members(g.groupId) as MemberInfo[])).filter((m) => {
        const id = this.memberIdentity(m);
        return id && equal(id, c.account.identity.pk) && m.index !== c.mls.ownIndex(g.groupId);
      });
      if (!g.compromised && ownOthers.length) {
        await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(ownOthers.map((m) => m.index))) as CommitOut).catch(() => false);
      }
      if (!g.compromised && !g.resyncing && c.groups.has(hex(g.groupId))) {
        await this.publish(c, g.route, 'app', c.mls.leaveProposal(g.groupId)).catch(() => undefined);
      }
      await this.dropGroup(c, g);
      const msgs = (await c.store.allMessages()).filter((m) => m.chatId === chatId).map((m) => m.id);
      await c.store.deleteMessages(msgs);
      c.chats.delete(chatId);
      await this.save(c);
    });
  }

  async messages(chatId: string, before?: number, limit = 50): Promise<ChatMessage[]> {
    const c = this.c;
    const recs = (await c.store.listMessages(chatId, before ?? Infinity, Math.min(Math.max(limit, 1), 500))) as MessageRecord[];
    const out: ChatMessage[] = [];
    const now = this.expiryNow(c);
    // Disappeared but not purged yet (the purge runs every minute): never shown.
    for (const r of recs) if (r.expiresAt === undefined || r.expiresAt > now) out.push(await this.toChatMessage(c, r));
    return out.reverse();
  }

  /** `expiresAfter`: the chat's timer when the send started (the blobs were uploaded with it already). */
  private async sendContent(chatId: string, content: MessageContent, expiresAfter = this.timerOf(this.c, chatId)): Promise<ChatMessage> {
    const c = this.c;
    return this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      if (!this.sendable(c, g)) fail('chat-not-sendable');
      const id = newId();
      const at = Date.now();
      // The sender's copy goes at its send time plus the timer; its uploads go on the server at the same time.
      const a = content.attachment;
      const blobs = a ? [a.blobId, ...(a.thumbnail ? [a.thumbnail.blobId] : [])] : undefined;
      const rec = (await this.storeMessage(c, chatId, id, at, 'self', 'sending', content, expiresAfter ? this.expiryNow(c) + expiresAfter * 1000 : undefined, blobs))!;
      this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
      const x = expiresAfter || undefined;
      const thread = { replyTo: content.replyTo, mentions: content.mentions };
      const payload: Payload =
        content.text !== undefined
          ? { v: 1, id, at, type: 'text', text: content.text, expiresAfter: x, ...thread }
          : { v: 1, id, at, type: 'attachment', attachment: content.attachment!, expiresAfter: x, ...thread };
      try {
        await this.groupSend(c, g, payload, x);
        rec.state = 'sent';
        c.push.sent(hex(g.groupId)); // acked: wake the other accounts' devices of this group
      } catch {
        rec.state = 'failed';
      }
      await c.store.putMessages([rec]);
      const meta = c.chats.get(chatId) ?? { unread: 0 };
      meta.last = { messageId: id, at, fromSelf: true };
      c.chats.set(chatId, meta);
      await this.save(c);
      this.emit({ type: 'message-state', chatId, messageId: id, state: rec.state });
      this.emit({ type: 'chats-changed' });
      return this.toChatMessage(c, rec);
    });
  }

  async sendText(chatId: string, markdown: string, options?: { replyTo?: string; mentions?: string[] }): Promise<ChatMessage> {
    if (utf8(markdown).length > MAX_TEXT) fail('text-too-long');
    if (!markdown.trim()) fail('empty-message');
    const c = this.c;
    const content: MessageContent = { text: markdown };
    if (options?.replyTo) {
      const target = (await c.store.getMessage(options.replyTo)) as MessageRecord | undefined;
      if (!target || target.chatId !== chatId) fail('unknown-message');
      content.replyTo = options.replyTo;
    }
    const mentions = this.mentionsIn(c, this.groupOfChat(c, chatId), options?.mentions);
    if (mentions.length) content.mentions = mentions;
    return this.sendContent(chatId, content);
  }

  /** Sends a change to the chat and applies it here (a device never receives its own MLS messages). */
  private async sendChange(c: Ctx, g: GroupRec, payload: Payload, x?: number): Promise<void> {
    await this.groupSend(c, g, payload, x);
    await this.applyChange(c, g, payload, 'self', true);
  }

  /** A message of this chat that is still there (and, for `own`, this account's). */
  private async ownedMessage(c: Ctx, chatId: string, messageId: string, own: boolean, shared = true): Promise<MessageRecord> {
    const rec = (await c.store.getMessage(messageId)) as MessageRecord | undefined;
    if (!rec || rec.chatId !== chatId || rec.deleted) fail('unknown-message');
    if (own && rec!.sender !== 'self') fail('not-own-message');
    if (shared && (await this.contentOf(c, rec!))?.system) fail('system-message');
    return rec!;
  }

  async react(chatId: string, messageId: string, emoji: string): Promise<void> {
    if (!reactionOk(emoji)) fail('bad-reaction');
    const c = this.c;
    await this.ownedMessage(c, chatId, messageId, false);
    await this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      const x = this.timerOf(c, chatId) || undefined;
      await this.sendChange(c, g, { v: 1, id: newId(), at: Date.now(), type: 'reaction', target: messageId, emoji, expiresAfter: x }, x);
    });
  }

  async editMessage(chatId: string, messageId: string, markdown: string, mentions?: string[]): Promise<void> {
    if (utf8(markdown).length > MAX_TEXT) fail('text-too-long');
    if (!markdown.trim()) fail('empty-message');
    const c = this.c;
    const rec = await this.ownedMessage(c, chatId, messageId, true);
    if ((await this.contentOf(c, rec))?.text === undefined) fail('not-editable');
    await this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      const m = this.mentionsIn(c, g, mentions);
      const x = this.timerOf(c, chatId) || undefined;
      await this.sendChange(c, g, { v: 1, id: newId(), at: Date.now(), type: 'edit', target: messageId, text: markdown, mentions: m.length ? m : undefined, expiresAfter: x }, x);
    });
  }

  async deleteMessage(chatId: string, messageId: string, forMe = false): Promise<void> {
    const c = this.c;
    const rec = await this.ownedMessage(c, chatId, messageId, !forMe, !forMe);
    await this.run(async () => {
      if (forMe) {
        await c.store.deleteMessages([messageId]);
        c.expiring.delete(messageId);
        await this.save(c);
        this.emit({ type: 'messages-removed', chatId, messageIds: [messageId] });
        return;
      }
      const g = this.groupOfChat(c, chatId);
      await this.sendChange(c, g, { v: 1, id: newId(), at: Date.now(), type: 'delete', target: messageId }, this.timerOf(c, chatId) || undefined);
      // Our own upload goes from the server at once (0.2.0 spec §1.4).
      const a = (await this.contentOf(c, rec))?.attachment;
      for (const blobId of a ? [a.blobId, ...(a.thumbnail ? [a.thumbnail.blobId] : [])] : []) await this.api.deleteBlob(blobId).catch(() => undefined);
    });
  }

  typing(chatId: string): void {
    const c = this.ctx;
    if (!c || c.closed || !c.account.prefs?.typing) return;
    const now = Date.now();
    if (now - (c.typingSent.get(chatId) ?? 0) < TYPING_SEND_MS) return;
    c.typingSent.set(chatId, now);
    void this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      // The server may drop it after a minute (its floor): nobody needs it later.
      if (this.sendable(c, g)) await this.groupSend(c, g, { v: 1, id: newId(), at: now, type: 'typing', on: true }, 60);
    }).catch(() => undefined);
  }

  async privacy(): Promise<{ readReceipts: boolean; typingIndicators: boolean }> {
    const p = this.c.account.prefs;
    return { readReceipts: !!p?.readReceipts, typingIndicators: !!p?.typing };
  }

  async setPrivacy(change: { readReceipts?: boolean; typingIndicators?: boolean }): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const prefs = { ...c.account.prefs };
      if (typeof change.readReceipts === 'boolean') prefs.readReceipts = change.readReceipts;
      if (typeof change.typingIndicators === 'boolean') prefs.typing = change.typingIndicators;
      c.account.prefs = prefs;
      await this.save(c);
      await this.selfSync(c, { prefs });
    });
  }

  private adminGroup(c: Ctx, chatId: string): GroupRec {
    const g = this.groupOfChat(c, chatId);
    if (g.kind !== 'group') fail('not-a-group');
    if (!this.isAdmin(c, g, hex(c.account.identity.pk))) fail('not-admin');
    if (!this.sendable(c, g)) fail('chat-not-sendable');
    return g;
  }

  async updateGroup(chatId: string, change: { name?: string; avatar?: Blob | null }): Promise<void> {
    const c = this.c;
    const name = change.name?.trim().slice(0, 200);
    if (change.name !== undefined && !name) fail('empty-name');
    let avatar: Bytes | null | undefined;
    if (change.avatar === null) avatar = null;
    else if (change.avatar) {
      avatar = new Uint8Array(await change.avatar.arrayBuffer());
      if (avatar.length > MAX_AVATAR || !avatarMime(avatar)) fail('bad-avatar');
    }
    if (name === undefined && avatar === undefined) return;
    await this.run(async () => {
      const g = this.adminGroup(c, chatId);
      await this.sendChange(c, g, { v: 1, id: newId(), at: Date.now(), type: 'group-update', name, avatar });
    });
  }

  async setAdmin(chatId: string, contactId: string, admin: boolean): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const g = this.adminGroup(c, chatId);
      const own = hex(c.account.identity.pk);
      const id = contactId === 'self' ? own : contactId;
      const members = [...this.memberAccounts(c, g), own];
      if (!members.includes(id)) fail('not-a-member');
      const current = members.filter((m) => this.isAdmin(c, g, m));
      const admins = admin ? [...new Set([...current, id])] : current.filter((a) => a !== id);
      if (!admins.length) fail('last-admin');
      await this.sendChange(c, g, { v: 1, id: newId(), at: Date.now(), type: 'group-update', admins });
    });
  }

  async removeFromGroup(chatId: string, contactId: string): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const g = this.adminGroup(c, chatId);
      const ct = c.contacts.get(contactId);
      const leaves = (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => hex(this.memberIdentity(m) ?? new Uint8Array()) === contactId);
      if (!ct || !leaves.length) fail('not-a-member');
      if (!(await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(leaves.map((l) => l.index))) as CommitOut))) fail('remove-failed');
      const rec = await this.storeMessage(c, chatId, newId(), Date.now(), 'self', 'sent', { system: { kind: 'group', change: 'removed', who: contactId } });
      if (rec) this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
    });
  }

  async groupAvatar(chatId: string): Promise<string | null> {
    const c = this.c;
    const g = this.groupOfChat(c, chatId);
    const mime = g.avatar && avatarMime(g.avatar);
    return mime ? URL.createObjectURL(new Blob([g.avatar as BlobPart], { type: mime })) : null;
  }

  private async uploadBlob(c: Ctx, source: AsyncIterable<Bytes>, size: number, onProgress?: (f: number) => void, x?: number): Promise<{ blobId: string; key: Bytes; sha256: Bytes }> {
    const enc = encryptBlob(source, size);
    const { blobId } = await this.api.createBlob(enc.size, TRANSPORT_CHUNK, x);
    let n = 0;
    let sent = 0;
    for await (const piece of rechunk(enc.chunks, TRANSPORT_CHUNK)) {
      for (let attempt = 0; ; attempt++) {
        try {
          await this.api.putBlobChunk(blobId, n, piece);
          break;
        } catch (e) {
          if (attempt >= 5 || (e instanceof ApiError && e.status < 500 && e.status !== 429)) throw e;
          await sleep(500 * 2 ** attempt);
        }
      }
      n++;
      sent += piece.length;
      onProgress?.(sent / enc.size);
    }
    await this.api.completeBlob(blobId);
    if (c.closed) fail('not-logged-in');
    return { blobId, key: enc.key, sha256: enc.sha256() };
  }

  async sendFile(chatId: string, file: File | Blob, name: string, onProgress?: (fraction: number) => void, thumbnail?: Blob): Promise<ChatMessage> {
    const c = this.c;
    const g = this.groupOfChat(c, chatId);
    if (!this.sendable(c, g)) fail('chat-not-sendable');
    const timer = this.timerOf(c, chatId);
    const x = timer || undefined;
    if (thumbnail && thumbnail.size > MAX_THUMBNAIL) fail('thumbnail-too-large');
    const main = await this.uploadBlob(c, streamOf(file), file.size, onProgress, x);
    const thumb = thumbnail ? await this.uploadBlob(c, streamOf(thumbnail), thumbnail.size, undefined, x) : undefined;
    const attachment: AttachmentRef = {
      blobId: main.blobId,
      key: main.key,
      name: sanitiseFileName(name),
      mime: (file.type || 'application/octet-stream').slice(0, 256),
      size: file.size,
      sha256: main.sha256,
      thumbnail: thumb && { blobId: thumb.blobId, key: thumb.key, size: thumbnail!.size },
    };
    return this.sendContent(chatId, { attachment }, timer);
  }

  async sendVoice(chatId: string, audio: Blob, durationMs: number, waveform: Uint8Array, onProgress?: (fraction: number) => void): Promise<ChatMessage> {
    const c = this.c;
    // Only the two formats the recorder makes, without codec parameters, so the player gets a type it may play.
    const mime = /^audio\/(webm|mp4)(;|$)/.exec(audio.type)?.[0].replace(/;$/, '') ?? fail('bad-voice');
    if (!Number.isSafeInteger(durationMs) || durationMs <= 0 || durationMs > MAX_VOICE_MS + 2_000) fail('bad-voice');
    if (!(waveform instanceof Uint8Array) || waveform.length !== VOICE_WAVEFORM || audio.size <= 0 || audio.size > MAX_VOICE_BYTES) fail('bad-voice');
    const g = this.groupOfChat(c, chatId);
    if (!this.sendable(c, g)) fail('chat-not-sendable');
    const timer = this.timerOf(c, chatId);
    const main = await this.uploadBlob(c, streamOf(audio), audio.size, onProgress, timer || undefined);
    const attachment: AttachmentRef = {
      blobId: main.blobId,
      key: main.key,
      name: mime === 'audio/webm' ? 'Voice message.webm' : 'Voice message.m4a',
      mime,
      size: audio.size,
      sha256: main.sha256,
      voice: { durationMs, waveform: Uint8Array.from(waveform) },
    };
    return this.sendContent(chatId, { attachment }, timer);
  }

  /** The time disappearing messages are measured by: ours, or the server's when ours is behind (audit 2). */
  private expiryNow(c: Ctx): number {
    return Date.now() + c.clockAhead;
  }

  private timerOf(c: Ctx, chatId: string): number {
    return c.chats.get(chatId)?.disappearAfter ?? 0;
  }

  async setDisappearing(chatId: string, seconds: number): Promise<void> {
    const c = this.c;
    if (!(DISAPPEAR_OPTIONS as readonly number[]).includes(seconds)) fail('bad-timer');
    await this.run(async () => {
      const g = this.groupOfChat(c, chatId);
      if (!this.sendable(c, g)) fail('chat-not-sendable');
      const id = newId();
      const at = Math.max(Date.now(), (c.chats.get(chatId)?.disappearSetAt ?? 0) + 1);
      await this.groupSend(c, g, { v: 1, id, at, type: 'chat-settings', disappearAfter: seconds });
      const meta = c.chats.get(chatId) ?? { unread: 0 };
      meta.disappearAfter = seconds || undefined;
      meta.disappearSetAt = at;
      c.chats.set(chatId, meta);
      const rec = await this.storeMessage(c, chatId, id, at, 'self', 'sent', { system: { kind: 'timer', seconds } });
      await this.save(c);
      if (rec) this.emit({ type: 'message', message: await this.toChatMessage(c, rec) });
      this.emit({ type: 'chats-changed' });
    });
  }

  async purgeExpired(): Promise<void> {
    const c = this.c;
    await this.run(() => this.purgeExpiredIn(c));
  }

  /**
   * Disappearing messages (additions spec C): deletes every message whose time has come, tells the app (which drops
   * any decrypted copy, thumbnails included), and deletes our own uploads of them on the server.
   */
  private async purgeExpiredIn(c: Ctx): Promise<void> {
    if (c.closed) return;
    const now = this.expiryNow(c);
    const due = [...c.expiring.entries()].filter(([, e]) => e.at <= now);
    if (!due.length && !c.blobTrash.length) return;
    if (due.length) {
      await c.store.deleteMessages(due.map(([id]) => id));
      const byChat = new Map<string, string[]>();
      for (const [id, e] of due) {
        c.expiring.delete(id);
        byChat.set(e.chatId, [...(byChat.get(e.chatId) ?? []), id]);
        if (e.blobs) c.blobTrash.push(...e.blobs);
        const meta = c.chats.get(e.chatId);
        if (meta?.last?.messageId === id) meta.last = undefined;
      }
      for (const [chatId, messageIds] of byChat) this.emit({ type: 'messages-removed', chatId, messageIds });
      this.emit({ type: 'chats-changed' });
    }
    // Own uploads: gone on the server too (it would delete them at `x` anyway). Retried at the next purge.
    const left: string[] = [];
    for (const blobId of c.blobTrash.splice(0)) {
      await this.api.deleteBlob(blobId).catch((e) => {
        if (!(e instanceof ApiError && e.status === 404)) left.push(blobId);
      });
    }
    c.blobTrash = left.slice(-MAX_BLOB_TRASH);
    await this.save(c);
  }

  async openAttachment(messageId: string, onProgress?: (fraction: number) => void, variant: 'full' | 'thumbnail' = 'full'): Promise<{ url: string; name: string; mime: string }> {
    const c = this.c;
    const rec = (await c.store.getMessage(messageId)) as MessageRecord | undefined;
    const a = rec && (await this.contentOf(c, rec))?.attachment;
    if (!a) fail('no-attachment');
    if (rec!.at < Date.now() - c.retention.attachmentsDays * DAY || (rec!.expiresAt !== undefined && rec!.expiresAt <= this.expiryNow(c))) fail('attachment-expired');
    const ref = variant === 'thumbnail' ? a!.thumbnail ?? fail('no-thumbnail') : a!;
    // Sizes come from the sender's message, never from the server: every chunk but the last is TRANSPORT_CHUNK long.
    const plainSize = variant === 'thumbnail' ? (ref as { size: number }).size : a!.size;
    const count = Math.max(1, Math.ceil(encryptedSize(plainSize) / TRANSPORT_CHUNK));
    const api = this.api;
    async function* download() {
      for (let n = 0; n < count; n++) {
        yield await api.getBlobChunk(ref!.blobId, n);
        onProgress?.((n + 1) / count);
      }
    }
    const parts: Bytes[] = [];
    let digest: Bytes | undefined;
    let total = 0;
    for await (const p of decryptBlob(ref!.key, download(), (d) => (digest = d))) {
      parts.push(p);
      total += p.length;
    }
    if (total !== plainSize || (variant === 'full' && (!digest || !equal(digest, a!.sha256)))) fail('attachment-corrupt');
    const mime = variant === 'thumbnail' ? 'image/jpeg' : a!.mime;
    const blob = new Blob(parts as BlobPart[], { type: SAFE_MIME.test(mime) ? mime : 'application/octet-stream' });
    return { url: URL.createObjectURL(blob), name: a!.name, mime: a!.mime };
  }

  async markRead(chatId: string): Promise<void> {
    const c = this.c;
    await this.run(async () => {
      const meta = c.chats.get(chatId);
      if (meta && (meta.unread || meta.unreadIds?.length)) {
        const ids = meta.unreadIds ?? [];
        meta.unread = 0;
        meta.mentioned = undefined;
        meta.unreadIds = undefined;
        await this.save(c);
        this.emit({ type: 'chats-changed' });
        // Read receipts only while the user has them on (off by default, 0.2.0 spec §2).
        if (c.account.prefs?.readReceipts && ids.length) {
          const g = this.groupOfChat(c, chatId);
          if (this.sendable(c, g)) await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'read', ids }, this.timerOf(c, chatId) || undefined).catch(() => undefined);
        }
      }
    });
  }

  // ---- retention ----

  private async purge(c: Ctx): Promise<void> {
    if (c.closed) return;
    const cutoff = Date.now() - c.retention.messagesDays * DAY;
    const n = await c.store.deleteMessagesBefore(cutoff);
    let changed = n > 0;
    // Pending invites with trust: their ephemeral keys go when the invite can no longer be used.
    const now = Date.now();
    for (const t of c.inviteTrusts) if (t.expiresAt <= now) wipe(t.ephSk);
    const live = c.inviteTrusts.filter((t) => t.expiresAt > now);
    if (live.length !== c.inviteTrusts.length || (c.inviteeTrust && c.inviteeTrust.expiresAt <= now)) {
      c.inviteTrusts = live;
      if (c.inviteeTrust && c.inviteeTrust.expiresAt <= now) c.inviteeTrust = undefined;
      await this.save(c);
    }
    for (const [id, meta] of c.chats) {
      if (meta.last && meta.last.at < cutoff) {
        meta.last = undefined;
        changed = true;
      }
      if (!meta.last && !meta.unread && !meta.disappearAfter) c.chats.delete(id);
    }
    if (changed) {
      await this.save(c);
      this.emit({ type: 'chats-changed' });
    }
  }

  // ---- devices ----

  async devices(): Promise<DeviceInfo[]> {
    const c = this.c;
    const server = await this.api.devices();
    const backups = this.backupDevices(c, server);
    return server.map((d) => ({
      deviceId: d.deviceId,
      createdAt: d.createdAt,
      current: d.deviceId === c.deviceId,
      pending: d.pending,
      backup: backups.some((b) => b.deviceId === d.deviceId) || undefined,
    }));
  }

  // ---- backup (0.2.0 spec §5) ----

  /**
   * The current backup's dormant device: the one whose id the account remembers (set when the backup was made, synced
   * to the own devices), never just any device missing from the list (audit 0.2.0 L4).
   */
  private backupDevices<T extends { deviceId: string; pending: boolean; createdAt: number }>(c: Ctx, server: T[]): T[] {
    const id = c.account.backupId;
    return id ? server.filter((d) => d.deviceId === id && !d.pending && d.deviceId !== c.deviceId) : [];
  }

  async backupInfo(): Promise<BackupInfo | null> {
    const c = this.c;
    const b = this.backupDevices(c, await this.api.devices())[0];
    return b ? { deviceId: b.deviceId, createdAt: b.createdAt } : null;
  }

  /**
   * A new device of this account, approved at once (the backup's dormant device, or a restored phone's own): a login
   * as a new device gives a pending session that stores the device's MK wrap, and `approve` approves it with a reauth
   * token of a full session, exactly as for a linked device (spec §7).
   */
  private async newApprovedDevice(
    loginName: string,
    password: string,
    mk: Bytes,
    accountId: string,
    exportKey: Bytes,
    approve: (pendingDeviceId: string) => Promise<void>,
  ): Promise<{ deviceId: string; session: string; authSk: Bytes; authPk: Bytes; deviceSecret: Bytes }> {
    const auth = na().crypto_sign_keypair();
    const deviceSecret = randomBytes(32);
    const side = new Api(this.api.base, this.fetchFn);
    const l = opaqueLogin(password);
    const start = await side.loginStart(loginName, l.startLoginRequests);
    const hit = l.finish(start.loginResponses);
    if (!hit || hit.slot !== 0) {
      if (hit) wipe(hit.exportKey);
      return fail('wrong-password');
    }
    wipe(hit.exportKey);
    const res = await side.loginFinish({ loginId: start.loginId, slot: 0, finishLoginRequest: hit.finishLoginRequest, devicePublicKey: auth.publicKey });
    if (!res.session || !res.pendingDeviceId) fail('backup-failed');
    side.token = res.session;
    await side.putOwnWrap(await wrapMk(mk, deviceSecret, exportKey, accountId, auth.publicKey));
    await approve(res.pendingDeviceId!);
    return { deviceId: res.pendingDeviceId!, session: res.session!, authSk: auth.privateKey, authPk: auth.publicKey, deviceSecret };
  }

  /**
   * Deletes devices with as few password proofs as the server allows: one reauth token, renewed only when the server
   * refuses it (it may treat tokens as single use, spec §4.5; and each proof counts against its login rate limit).
   * Returns the ids that could not be deleted.
   */
  private async deleteDevices(deviceIds: string[], password: string): Promise<string[]> {
    const left: string[] = [];
    let token: string | undefined;
    const fresh = async () => {
      const r = await this.reauth(password);
      wipe(r.exportKey);
      return r.token;
    };
    for (const id of deviceIds) {
      try {
        token ??= await fresh();
        try {
          await this.api.deleteDevice(id, token);
        } catch (e) {
          if (!(e instanceof ApiError && e.status === 403)) throw e;
          token = await fresh();
          await this.api.deleteDevice(id, token);
        }
      } catch (e) {
        if (e instanceof NaishoError && e.code === 'wiped') throw e;
        left.push(id);
      }
    }
    return left;
  }

  async createBackup(password: string): Promise<NewBackup> {
    const c = this.c;
    const remembered = (await this.rememberedLogin()) ?? fail('no-login-name');
    const { token, exportKey } = await this.reauth(password);
    const before = this.backupDevices(c, await this.api.devices());
    let dev: Awaited<ReturnType<NaishoClient['newApprovedDevice']>>;
    try {
      // 1. The dormant device. Its session ends at once: it only ever logs in when the backup is restored.
      dev = await this.newApprovedDevice(remembered!.loginName, password, c.mk, c.accountId, exportKey, (id) => this.api.approveDevice(id, token));
      const side = new Api(this.api.base, this.fetchFn);
      side.token = dev.session;
      await side.logout().catch(() => undefined);
    } finally {
      wipe(exportKey);
    }
    // 2. Every own device learns which device is the backup.
    await this.run(async () => {
      c.account.backupId = dev.deviceId;
      await this.save(c);
      await this.selfSync(c, { backup: dev.deviceId });
    });
    // 3. The file: the state, sealed under MK, inside the dormant device's credentials, sealed under the code.
    //    Disappearing messages stay out: they must not outlive their timer in a file (audit 0.2.0 M1).
    const salt = randomBytes(32);
    const inner = await this.run(async () => {
      const content: BackupContent = {
        account: { ...c.account, backupId: undefined },
        contacts: [...c.contacts.values()].map((x) => ({ ...x, myConfirmed: undefined, theirConfirmed: undefined })),
        chats: [...c.chats.entries()],
        history: ((await c.store.allMessages()) as MessageRecord[]).filter((m) => m.expiresAt === undefined),
      };
      const plain = encode(content, { ignoreUndefined: true });
      try {
        return await sealInner(c.mk, salt, plain);
      } finally {
        plain.fill(0);
      }
    });
    const code = newRecoveryCode();
    const secrets: BackupSecrets = { instance: this.api.base, accountId: c.accountId, deviceId: dev.deviceId, authSk: dev.authSk, authPk: dev.authPk, deviceSecret: dev.deviceSecret, salt };
    const file = await sealBackupFile(code.key, secrets, inner);
    for (const k of [code.key, dev.authSk, dev.deviceSecret]) wipe(k);
    // 4. Only one backup works at a time: the previous one's device goes (its file stops working).
    if (before.length) await this.deleteDevices(before.map((b) => b.deviceId), password);
    const createdAt = (await this.api.devices()).find((d) => d.deviceId === dev.deviceId)?.createdAt ?? Date.now();
    const day = new Date(createdAt).toISOString().slice(0, 10);
    return {
      file: new Blob([file as BlobPart], { type: 'application/octet-stream' }),
      // A neutral name: a cloud folder need not tell anyone that its owner uses Naisho (audit 0.2.0 I2).
      fileName: `backup-${day}.bin`,
      recoveryCode: code.text,
      info: { deviceId: dev.deviceId, createdAt },
    };
  }

  async deleteBackup(password: string): Promise<void> {
    const c = this.c;
    const ids = this.backupDevices(c, await this.api.devices()).map((b) => b.deviceId);
    if (ids.length && (await this.deleteDevices(ids, password)).length) fail('backup-not-deleted');
    await this.run(async () => {
      c.account.backupId = undefined;
      await this.save(c);
      await this.selfSync(c, { backup: null });
    });
  }

  async restoreBackup(file: Blob | Uint8Array, recoveryCode: string, loginName: string, password: string): Promise<LoginResult> {
    await NaishoClient.init();
    let code: Bytes;
    try {
      code = decodeRecoveryCode(recoveryCode);
    } catch {
      return fail('backup-wrong-code');
    }
    if (!(file instanceof Uint8Array) && file.size > MAX_BACKUP_BYTES) fail('backup-bad-file');
    const bytes = file instanceof Uint8Array ? file : new Uint8Array(await file.arrayBuffer());
    const { secrets, inner } = await openBackupFile(code, bytes).catch((e: Error) => fail(e.message === 'backup-bad-file' ? 'backup-bad-file' : 'backup-wrong-code'));
    wipe(code);
    if (secrets.instance !== this.api.base) fail('backup-for-another-instance');
    const previousLogin = await this.secure.get('login');
    const a = await this.authenticate(loginName, password, secrets);
    if (a.kind === 'fresh') return a;
    if (a.kind !== 'ok' || a.accountId !== secrets.accountId) return fail('backup-device-gone');
    // From here on a failure leaves nothing behind: the dormant session ends, and the remembered login is as before
    // (audit 0.2.0 L6).
    this.api.token = a.session;
    const undo = async () => {
      await this.api.logout().catch(() => undefined);
      this.api.token = undefined;
      if (previousLogin) await this.secure.set('login', previousLogin);
      else await this.secure.remove('login');
    };
    let t: BackupContent;
    let dev: Awaited<ReturnType<NaishoClient['newApprovedDevice']>>;
    try {
      try {
        t = decode(await openInner(a.mk, secrets.salt, inner)) as BackupContent;
        if (t.account?.accountId !== a.accountId || !Array.isArray(t.contacts) || !Array.isArray(t.chats) || !Array.isArray(t.history)) throw new Error();
        if (t.account.sskSalts.length >= 64) throw new Error();
      } catch {
        return fail('backup-bad-file');
      }
      // This phone does not keep the dormant device's credentials: it becomes a device of its own, approved by the
      // dormant device's session, and the dormant device goes below. The file is then useless (audit 0.2.0 H1).
      const proof = await this.reauthWithoutSession(loginName, password);
      try {
        dev = await this.newApprovedDevice(loginName, password, a.mk, a.accountId, proof.exportKey, (id) => this.api.approveDevice(id, proof.token));
      } finally {
        wipe(proof.exportKey);
      }
    } catch (e) {
      await undo();
      throw e;
    }
    await this.api.logout().catch(() => undefined);
    await this.secure.set('device-secret', dev.deviceSecret);
    await this.secure.set('device-auth-sk', dev.authSk);
    await this.secure.set('device-auth-pk', dev.authPk);
    await this.secure.set('device-id', utf8(dev.deviceId));
    wipe(dev.deviceSecret);
    wipe(dev.authSk);
    const deviceId = dev.deviceId;
    const account = t.account;
    // A new start for everything a lost device knew and that can change without the identity key: MLS client and
    // groups, self group, signal route, SSK generation, and a device list naming only this device. The version jumps
    // to the current time in seconds, so it beats any list the account published after the backup was made.
    const mls = MlsClient.generate();
    mls.setCredential(makeCredential(account.identity, deviceId, mls.signaturePublicKey()));
    const selfGid = mls.createGroup();
    account.selfGroupId = selfGid;
    account.backupId = undefined;
    const prev = openDeviceList(account.deviceList, account.identity.pk);
    account.deviceList = signDeviceList(account.identity, Math.max((prev?.version ?? 0) + 1, Math.floor(Date.now() / 1000)), [{ deviceId, sigKey: mls.signaturePublicKey() }]);
    account.ssk = randomBytes(32);
    account.sskKeys = [...account.sskKeys, account.ssk];
    account.sskSalts = [...account.sskSalts, randomBytes(32)];
    account.signalRoute = randomBytes(32);
    account.signalKey = randomBytes(32);
    const device: DeviceState = { welcomeRoute: randomBytes(32), welcomeCursor: 0, signalCursor: 0, announceSaltUntil: Date.now() + ANNOUNCE_SALT_MS };
    const selfGroup: GroupRec = { groupId: selfGid, kind: 'self', name: '', route: mls.exportSecret(selfGid, 'naisho/v1/route', selfGid, 32), cursor: 0 };
    // Trusted contacts get the new SSK wrap at the session start; pending trust exchanges cannot be finished.
    const contacts = t.contacts.filter((x) => x.state !== 'pending').map((x) => (x.state === 'trusted' ? { ...x, wrapPending: true } : x));
    await Store.destroy(this.dbName);
    await this.startSession(dev.session, a.mk, a.accountId, deviceId, { account, device, mls, groups: [selfGroup], contacts, chats: t.chats, history: t.history });
    const c = this.c;
    // Every other device of the account goes: the dormant one, the lost phone, any other.
    const others = (await this.api.devices()).filter((d) => d.deviceId !== deviceId).map((d) => d.deviceId);
    const left = await this.deleteDevices(others, password);
    if (left.length) await sleep(2_000).then(() => this.deleteDevices(left, password));
    // The contacts' apps put this device into the chats they share with it.
    await this.run(async () => {
      for (const ct of c.contacts.values()) {
        if (ct.state !== 'trusted') continue;
        const keys = await this.trustKeysOf(c, ct);
        await this.publish(c, keys.route, 'signal', sealTrustMessage(keys, account.identity, { type: 'rejoin', deviceList: account.deviceList })).catch(() => undefined);
      }
    });
    return { kind: 'ok', session: { accountId: a.accountId, deviceId, isAdmin: a.isAdmin } };
  }

  async removeDevice(deviceId: string, password: string): Promise<void> {
    const c = this.c;
    if (deviceId === c.deviceId) fail('cannot-remove-current-device');
    const { token, exportKey } = await this.reauth(password);
    wipe(exportKey);
    await this.api.deleteDevice(deviceId, token);
    await this.run(async () => {
      // 1. A new signed device list without it: contacts and own devices refuse its leaves and KeyPackages from now.
      const list = cachedList(c.account.deviceList, c.account.identity.pk);
      if (list?.devices.some((d) => d.deviceId === deviceId)) await this.publishOwnList(c, list.devices.filter((d) => d.deviceId !== deviceId));
      // 2. Remove its leaves everywhere.
      const leavesOf = (g: GroupRec) =>
        (c.mls.members(g.groupId) as MemberInfo[]).filter((m) => {
          const cred = verifyCredential(m.credential, m.sigKey);
          return cred?.deviceId === deviceId && equal(cred.identityKey, c.account.identity.pk);
        });
      for (const g of [...c.groups.values()]) {
        if (g.compromised || g.resyncing) continue;
        const leaves = leavesOf(g);
        if (leaves.length) await this.groupCommit(c, g, () => c.mls.removeMembers(g.groupId, Uint32Array.from(leaves.map((l) => l.index))) as CommitOut).catch(() => false);
      }
      // 3. Rotate what it knew and what can be rotated without the identity key: the SSK (a new generation, its salt
      //    sent over MLS only) and the account signal route and key. Only into groups it has really left.
      const clean = [...c.groups.values()].filter((g) => !g.compromised && !g.resyncing && !leavesOf(g).length);
      const self = this.selfGroup(c);
      if (!self || !clean.includes(self)) fail('device-removal-incomplete');
      const ssk = randomBytes(32);
      const salt = randomBytes(32);
      const signal = { route: randomBytes(32), key: randomBytes(32) };
      await this.groupSend(c, self!, { v: 1, id: newId(), at: Date.now(), type: 'self-sync', ssk: { key: ssk, salt }, signal });
      c.account.sskKeys = [...c.account.sskKeys, ssk];
      c.account.sskSalts = [...c.account.sskSalts, salt];
      c.account.ssk = ssk;
      this.unwatch(c, c.account.signalRoute);
      c.account.signalRoute = signal.route;
      c.account.signalKey = signal.key;
      c.device.signalCursor = 0;
      this.watch(c, signal.route, { type: 'signal' });
      await this.save(c);
      for (const ct of c.contacts.values()) {
        if (ct.state !== 'trusted') continue;
        const { wrapId, wrap } = await wrapSsk(ct.trustSecret, c.account.identity.pk, ssk, salt);
        await this.api.putSsk(wrapId, wrap).catch(() => undefined);
      }
      for (const g of clean) {
        if (g !== self && this.sendable(c, g)) await this.groupSend(c, g, { v: 1, id: newId(), at: Date.now(), type: 'ssk-rekey', salt }).catch(() => undefined);
      }
    });
  }

  startDeviceLink(): DeviceLinkOffer {
    const c = this.c;
    const secret = randomBytes(32);
    const expiresAt = Date.now() + LINK_TTL_MS;
    const inbox = new Inbox();
    const keysP = linkKeys(secret);
    let route: Bytes | undefined;
    let channel: Bytes | undefined;
    let device: { pendingDeviceId: string; devicePublicKey: Bytes } | undefined;
    let code: string | undefined;
    let cancelled = false;
    const self = this;

    const started = keysP.then((k) => {
      route = k.route;
      this.watch(c, k.route, { type: 'link', onMessage: (b) => inbox.push(b) });
      return k;
    });
    const cleanup = () => {
      if (route && !c.closed) this.unwatch(c, route);
      wipe(secret);
      wipe(channel);
    };

    return {
      code: { text: encodeLinkCode(secret), expiresAt },
      async waitForDevice() {
        const k = await started;
        const helloCt = await inbox.next((b) => {
          try {
            const h = decode(open(k.key, b, utf8('naisho/v1/link/hello'))) as Record<string, unknown>;
            return typeof h.pendingDeviceId === 'string' && h.devicePublicKey instanceof Uint8Array && h.commit instanceof Uint8Array && h.commit.length === 32;
          } catch {
            return false;
          }
        }, expiresAt - Date.now());
        const h = decode(open(k.key, helloCt, utf8('naisho/v1/link/hello'))) as { pendingDeviceId: string; devicePublicKey: Bytes; commit: Bytes };
        // Commit-then-reveal (spec §7): the new device committed to its key before seeing ours, and we answer before
        // it reveals, so someone who knows the link secret gets one guess at the 6 digits, not a search.
        const eph = na().crypto_box_keypair();
        const answer = seal(k.key, encode({ eph: eph.publicKey }), utf8('naisho/v1/link/answer'));
        await self.publish(c, k.route, 'signal', answer);
        const revealCt = await inbox.next((b) => {
          try {
            const r = decode(open(k.key, b, utf8('naisho/v1/link/reveal'))) as Record<string, unknown>;
            return r.eph instanceof Uint8Array && r.eph.length === 32 && r.nonce instanceof Uint8Array && r.nonce.length === 32;
          } catch {
            return false;
          }
        }, expiresAt - Date.now());
        const r = decode(open(k.key, revealCt, utf8('naisho/v1/link/reveal'))) as { eph: Bytes; nonce: Bytes };
        if (!equal(await linkCommitment(r.eph, r.nonce), h.commit)) {
          wipe(eph.privateKey);
          fail('link-commit-mismatch');
        }
        device = { pendingDeviceId: h.pendingDeviceId, devicePublicKey: h.devicePublicKey };
        channel = await linkChannel(secret, eph.privateKey, r.eph);
        wipe(eph.privateKey);
        code = await confirmationCode(channel, helloCt, answer, revealCt);
        return { confirmationCode: code };
      },
      async approve(password, typedCode, onProgress) {
        if (cancelled || !channel || !device || !code) fail('link-not-ready');
        // The user types the code the new device shows: a mere "OK" tap cannot approve a different device.
        if (typeof typedCode !== 'string' || typedCode.replace(/\s/g, '') !== code) fail('link-code-mismatch');
        const k = await started;
        const ch = channel!;
        const dev = device!;
        // The password first: nothing leaves this device for the new one without it. A mistyped password (or code,
        // above) leaves the offer as it is, so the user can try again without starting over.
        let reauth = await self.reauth(password);
        wipe(reauth.exportKey);
        if (cancelled) fail('cancelled');
        try {
          const listed = (await self.api.devices()).find((d) => d.deviceId === dev.pendingDeviceId);
          if (!listed || !listed.pending || !listed.devicePublicKey || !equal(listed.devicePublicKey, dev.devicePublicKey)) fail('link-device-mismatch');

          const transfer = await self.run(async (): Promise<Bytes> => {
            const t: LinkTransfer = {
              mk: c.mk,
              accountId: c.accountId,
              account: c.account,
              contacts: [...c.contacts.values()].map((x) => ({ ...x, myConfirmed: undefined, theirConfirmed: undefined })),
              chats: [...c.chats.entries()],
              history: (await c.store.allMessages()) as MessageRecord[],
              groupCount: [...c.groups.values()].filter((g) => !g.compromised && !g.resyncing).length,
            };
            return encode(t, { ignoreUndefined: true });
          });
          const n = Math.max(1, Math.ceil(transfer.length / LINK_PART));
          for (let i = 0; i < n; i++) {
            const part = transfer.subarray(i * LINK_PART, (i + 1) * LINK_PART);
            await self.publish(c, k.route, 'signal', seal(ch, encode({ t: 'data', i, n, part }), utf8('naisho/v1/link/data')));
            onProgress?.((i + 1) / (n + 1));
          }
          transfer.fill(0);

          const readyMsg = await inbox.next((b) => {
            try {
              return (decode(open(ch, b, utf8('naisho/v1/link/ready'))) as { t?: string }).t === 'ready';
            } catch {
              return false;
            }
          }, LINK_TTL_MS);
          const r = decode(open(ch, readyMsg, utf8('naisho/v1/link/ready'))) as { welcomeRoute: Bytes; keyPackages: Bytes[] };
          // The new device's MLS signature key, from its own KeyPackages, goes onto a new signed device list.
          let newSigKey: Bytes | undefined;
          const kps = (Array.isArray(r.keyPackages) ? r.keyPackages : []).filter((kp) => {
            try {
              const info = c.mls.keyPackageInfo(kp) as MemberInfo;
              const cred = verifyCredential(info.credential, info.sigKey);
              if (!cred || !equal(cred.identityKey, c.account.identity.pk) || cred.deviceId !== dev.pendingDeviceId) return false;
              if (newSigKey && !equal(newSigKey, cred.deviceSigKey)) return false;
              newSigKey = cred.deviceSigKey;
              return true;
            } catch {
              return false;
            }
          });
          if (!newSigKey || !(r.welcomeRoute instanceof Uint8Array) || r.welcomeRoute.length !== 32) fail('link-bad-data');
          const cur = cachedList(c.account.deviceList, c.account.identity.pk);
          const devices = [...(cur?.devices ?? []).filter((d) => d.deviceId !== dev.pendingDeviceId), { deviceId: dev.pendingDeviceId, sigKey: newSigKey! }];
          await self.api.approveDevice(dev.pendingDeviceId, reauth.token).catch(async (e) => {
            // The token lives 5 minutes; a slow transfer may have outlived it.
            if (!(e instanceof ApiError && e.status === 403)) throw e;
            reauth = await self.reauth(password);
            wipe(reauth.exportKey);
            await self.api.approveDevice(dev.pendingDeviceId, reauth.token);
          });
          // Add the new device to the self group and every group of the account, after the new list went out.
          await self.run(async () => {
            await self.publishOwnList(c, devices);
            await self.publish(c, k.route, 'signal', seal(ch, encode({ t: 'approved', deviceList: c.account.deviceList }), utf8('naisho/v1/link/approved')));
            const groups = [...c.groups.values()].filter((g) => !g.compromised && !g.resyncing).sort((a) => (a.kind === 'self' ? -1 : 1));
            for (const g of groups) {
              const kp = kps.shift();
              if (!kp) break;
              await self.groupCommit(c, g, () => c.mls.addMembers(g.groupId, [kp]) as CommitOut, [r.welcomeRoute]).catch(() => false);
            }
          });
          onProgress?.(1);
        } finally {
          cleanup();
        }
      },
      cancel() {
        cancelled = true;
        inbox.close();
        cleanup();
      },
    };
  }

  joinDeviceLink(): DeviceLinkJoin {
    const pending = this.pendingLink ?? fail('no-pending-link');
    const inbox = new Inbox();
    let socket: RouteSocket | undefined;
    let channel: Bytes | undefined;
    let keys: { route: Bytes; key: Bytes } | undefined;
    const self = this;
    const close = () => {
      socket?.close();
      socket = undefined;
    };
    return {
      async useCode(text: string) {
        const secret = decodeLinkCode(text);
        keys = await linkKeys(secret);
        const route = b64url(keys.route);
        socket = new RouteSocket(self.wsUrl, () => pending!.token, self.WS, {
          onMessage: (_r, _s, k, b) => k === 'signal' && inbox.push(b),
          onRevoked: () => undefined,
          onConnection: () => undefined,
          cursor: () => 0,
        });
        socket.subscribe([route]);
        const eph = na().crypto_box_keypair();
        const nonce = randomBytes(32);
        const authPk = (await self.secure.get('device-auth-pk')) ?? fail('device-key-missing');
        const commit = await linkCommitment(eph.publicKey, nonce);
        const hello = seal(keys.key, encode({ pendingDeviceId: pending!.pendingDeviceId, devicePublicKey: authPk, commit }), utf8('naisho/v1/link/hello'));
        await socket.publish(route, 'signal', hello);
        const k = keys;
        const answer = await inbox.next((b) => {
          try {
            return (decode(open(k.key, b, utf8('naisho/v1/link/answer'))) as { eph?: unknown }).eph instanceof Uint8Array;
          } catch {
            return false;
          }
        }, LINK_TTL_MS);
        const a = decode(open(keys.key, answer, utf8('naisho/v1/link/answer'))) as { eph: Bytes };
        const reveal = seal(keys.key, encode({ eph: eph.publicKey, nonce }), utf8('naisho/v1/link/reveal'));
        await socket.publish(route, 'signal', reveal);
        channel = await linkChannel(secret, eph.privateKey, a.eph);
        wipe(eph.privateKey);
        wipe(secret);
        return { confirmationCode: await confirmationCode(channel, hello, answer, reveal) };
      },
      async complete(onProgress) {
        if (!channel || !keys || !socket) fail('link-not-ready');
        const ch = channel!;
        const route = b64url(keys!.route);
        try {
          const parts: Bytes[] = [];
          let total = 0;
          while (total === 0 || parts.filter(Boolean).length < total) {
            const m = await inbox.next((b) => {
              try {
                return (decode(open(ch, b, utf8('naisho/v1/link/data'))) as { t?: string }).t === 'data';
              } catch {
                return false;
              }
            }, LINK_TTL_MS);
            const d = decode(open(ch, m, utf8('naisho/v1/link/data'))) as { i: number; n: number; part: Bytes };
            if (!Number.isInteger(d.n) || d.n < 1 || d.n > 100_000 || !Number.isInteger(d.i) || d.i < 0 || d.i >= d.n) fail('link-bad-data');
            total = d.n;
            parts[d.i] = d.part;
            onProgress?.(parts.filter(Boolean).length / (total + 1));
          }
          const t = decode(concat(...parts)) as LinkTransfer;
          if (t.accountId !== pending!.accountId || !(t.mk instanceof Uint8Array) || t.mk.length !== 32) fail('link-bad-data');

          const deviceSecret = (await self.secure.get('device-secret')) ?? fail('device-secret-missing');
          const authPk = (await self.secure.get('device-auth-pk')) ?? fail('device-key-missing');
          self.api.token = pending!.token;
          await self.api.putOwnWrap(await wrapMk(t.mk, deviceSecret!, pending!.exportKey, t.accountId, authPk!));
          wipe(pending!.exportKey);

          const deviceId = pending!.pendingDeviceId;
          const mls = MlsClient.generate();
          mls.setCredential(makeCredential(t.account.identity, deviceId, mls.signaturePublicKey()));
          const device: DeviceState = { welcomeRoute: randomBytes(32), welcomeCursor: 0, signalCursor: 0 };
          const keyPackages = mls.keyPackages(t.groupCount + 2, false) as Bytes[];
          await socket!.publish(route, 'signal', seal(ch, encode({ t: 'ready', welcomeRoute: device.welcomeRoute, keyPackages }), utf8('naisho/v1/link/ready')));
          const approved = await inbox.next((b) => {
            try {
              return (decode(open(ch, b, utf8('naisho/v1/link/approved'))) as { t?: string }).t === 'approved';
            } catch {
              return false;
            }
          }, LINK_TTL_MS);
          close();
          // The new signed device list, which must name this device with its signature key.
          const list = (decode(open(ch, approved, utf8('naisho/v1/link/approved'))) as { deviceList?: unknown }).deviceList;
          const l = openDeviceList(list, t.account.identity.pk);
          const prev = openDeviceList(t.account.deviceList, t.account.identity.pk);
          if (!l || !listed(l, deviceId, mls.signaturePublicKey()) || (prev && l.version <= prev.version)) fail('link-bad-data');
          t.account.deviceList = (list as Bytes).slice();

          // Only now, with a working link, does the old local database of this device (if any) go.
          await Store.destroy(self.dbName);
          await self.secure.set('device-id', utf8(deviceId));
          await self.startSession(pending!.token, t.mk, t.accountId, deviceId, {
            account: t.account,
            device,
            mls,
            groups: [],
            contacts: t.contacts,
            chats: t.chats,
            history: t.history,
          });
          onProgress?.(1);
          return { accountId: t.accountId, deviceId, isAdmin: t.account.isAdmin };
        } finally {
          close();
        }
      },
      cancel() {
        inbox.close();
        close();
      },
    };
  }

  // ---- passwords, duress, Jericho ----

  /** Checks a password locally (never finishes the login on the server). The caller wipes the export key. */
  private async verifyPassword(password: string): Promise<{ slot: 0 | 1; exportKey: Bytes } | null> {
    const remembered = (await this.rememberedLogin()) ?? fail('no-login-name');
    const l = opaqueLogin(password);
    const start = await this.api.loginStart(remembered!.loginName, l.startLoginRequests);
    const hit = l.finish(start.loginResponses);
    return hit && { slot: hit.slot, exportKey: hit.exportKey };
  }

  /**
   * Re-authentication for sensitive calls (spec §4.4): a full OPAQUE login bound to the current session gives a
   * single-use token. The duress password here runs Jericho, exactly as at the login screen.
   */
  private async reauth(password: string): Promise<{ token: string; exportKey: Bytes }> {
    this.c;
    const remembered = (await this.rememberedLogin()) ?? fail('no-login-name');
    return this.reauthWithoutSession(remembered!.loginName, password);
  }

  /** The reauth itself, for the current API session (also one without a local session yet: a backup restore). */
  private async reauthWithoutSession(loginName: string, password: string): Promise<{ token: string; exportKey: Bytes }> {
    const l = opaqueLogin(password);
    const start = await this.api.loginStart(loginName, l.startLoginRequests);
    const hit = l.finish(start.loginResponses);
    if (!hit) fail('wrong-password');
    const res = await this.api.loginFinish({ loginId: start.loginId, slot: hit!.slot, finishLoginRequest: hit!.finishLoginRequest, reauth: true }).catch((e) => {
      wipe(hit!.exportKey);
      if (e instanceof ApiError && e.status === 401) fail('wrong-password');
      throw e;
    });
    if (hit!.slot === 1 || res.jericho) {
      wipe(hit!.exportKey);
      await this.wipeLocal();
      this.emit({ type: 'wiped' });
      return fail('wiped');
    }
    if (typeof res.reauthToken !== 'string') {
      wipe(hit!.exportKey);
      return fail('reauth-failed');
    }
    return { token: res.reauthToken, exportKey: hit!.exportKey };
  }

  async changePassword(oldPassword: string, newPassword: string): Promise<void> {
    const c = this.c;
    if (!newPassword || newPassword === oldPassword) fail('bad-new-password');
    const candidate = await this.verifyPassword(newPassword);
    if (candidate) wipe(candidate.exportKey);
    if (candidate?.slot === 1) fail('equals-duress-password');
    const old = await this.reauth(oldPassword);
    let exportKey: Bytes | undefined;
    try {
      const reg = opaqueRegister(newPassword);
      const { registrationResponse } = await this.api.opaqueStart(0, reg.registrationRequest, old.token);
      const fin = reg.finish(registrationResponse);
      exportKey = fin.exportKey;
      const keys = new Map((await this.api.devices()).map((d) => [d.deviceId, d.devicePublicKey]));
      const rewraps = [];
      for (const w of await this.api.wraps()) {
        const dk = keys.get(w.deviceId) ?? fail('device-key-missing');
        rewraps.push({ deviceId: w.deviceId, wrappedMk: await rewrapOuter(w.wrappedMk, old.exportKey, exportKey, c.accountId, dk!) });
      }
      await this.api.opaqueFinish(0, fin.registrationRecord, old.token, rewraps);
    } finally {
      wipe(old.exportKey);
      wipe(exportKey);
    }
  }

  async hasDuressPassword(): Promise<boolean> {
    return this.c.account.hasDuress;
  }

  /** Registers slot 1 anew (a real duress password, or a discarded random one to remove it). */
  private async registerSlot1(currentPassword: string, newSlot1: string): Promise<void> {
    const { token, exportKey } = await this.reauth(currentPassword);
    wipe(exportKey);
    const reg = opaqueRegister(newSlot1);
    const { registrationResponse } = await this.api.opaqueStart(1, reg.registrationRequest, token);
    const fin = reg.finish(registrationResponse);
    wipe(fin.exportKey);
    await this.api.opaqueFinish(1, fin.registrationRecord, token);
  }

  async setDuressPassword(currentPassword: string, duressPassword: string): Promise<void> {
    const c = this.c;
    if (!duressPassword || duressPassword === currentPassword) fail('duress-equals-password');
    const candidate = await this.verifyPassword(duressPassword);
    if (candidate) wipe(candidate.exportKey);
    if (candidate?.slot === 0) fail('duress-equals-password');
    await this.registerSlot1(currentPassword, duressPassword);
    await this.run(async () => {
      c.account.hasDuress = true;
      await this.save(c);
      await this.selfSync(c, { hasDuress: true });
    });
  }

  /** Slot 1 always has a record (spec §4.4): removing the duress password replaces it with a random one. */
  async removeDuressPassword(password: string): Promise<void> {
    const c = this.c;
    await this.registerSlot1(password, b64url(randomBytes(32)));
    await this.run(async () => {
      c.account.hasDuress = false;
      await this.save(c);
      await this.selfSync(c, { hasDuress: false });
    });
  }

  async destroyAccount(password: string): Promise<void> {
    const { token, exportKey } = await this.reauth(password);
    wipe(exportKey);
    const c = this.c;
    c.destroying = true;
    await this.sendWipeSignal().catch(() => undefined);
    // While the session still exists: the registration goes too (bounded, best effort).
    await this.ctx?.push.disable(3_000).catch(() => undefined);
    await this.api.jericho(token).catch(() => undefined);
    await this.wipeLocal();
  }

  /**
   * Posts the wipe signal to the account's other devices (best effort), then waits until it came back on this
   * device's own socket (at most 2 s) and a moment more. Reason: Jericho closes every socket of the account, and the
   * server drops what is still queued on a closed socket, so destroying the account right after the post raced the
   * signal to the other devices (it was lost about one time in four under load).
   */
  private async sendWipeSignal(): Promise<void> {
    const c = this.c;
    let seen: () => void = () => undefined;
    let seq = Infinity;
    const echoed = new Promise<void>((resolve) => (seen = resolve));
    c.onSignalSeq = (s) => s >= seq && seen();
    try {
      seq = (await this.api.postRoute(c.account.signalRoute, 'signal', seal(c.account.signalKey, encode({ t: 'wipe' }), c.account.signalRoute))).s;
      if (c.device.signalCursor >= seq) seen();
      await bounded(echoed, WIPE_ECHO_MS).catch(() => undefined);
      await sleep(WIPE_GRACE_MS);
    } finally {
      c.onSignalSeq = undefined;
    }
  }

  private async handleSignal(c: Ctx, body: Bytes): Promise<void> {
    let m: { t?: string; groupId?: unknown; deviceId?: unknown };
    try {
      m = decode(open(c.account.signalKey, body, c.account.signalRoute)) as typeof m;
    } catch {
      return;
    }
    if (m.t === 'resync') {
      if (m.groupId instanceof Uint8Array && typeof m.deviceId === 'string') await this.handleResync(c, m.groupId, m.deviceId);
      return;
    }
    if (m.t !== 'wipe' || c.destroying) return;
    // Best effort and bounded: the account is being destroyed, the session may already be gone.
    await bounded(c.push.disable(2_000), 3_000).catch(() => undefined);
    await this.wipeLocal();
    this.emit({ type: 'wiped' });
  }

  /**
   * Jericho on this device. Keys leave memory first, whatever happens next; then the database and the secure store
   * go, retried, and if clearing the secure store keeps failing, its known keys are removed one by one. Never throws:
   * the duress path must end on the first-run screen in any case.
   */
  private async wipeLocal(): Promise<void> {
    const c = this.ctx;
    if (c) {
      try {
        this.closeCtx(c);
      } catch {
        wipe(c.mk);
        this.ctx = undefined;
      }
    }
    if (this.pendingLink) wipe(this.pendingLink.exportKey);
    this.pendingLink = undefined;
    this.api.token = undefined;
    let dbGone = false;
    let secureGone = false;
    for (let attempt = 0; attempt < 3 && !(dbGone && secureGone); attempt++) {
      if (attempt) await sleep(100 * attempt);
      if (!dbGone) dbGone = await Store.destroy(this.dbName);
      if (!secureGone) secureGone = await this.secure.clear().then(() => true, () => false);
    }
    if (!secureGone) for (const k of SECURE_KEYS) await this.secure.remove(k).catch(() => undefined);
  }

  async usage() {
    this.c;
    return this.api.account();
  }

  // ---- notifications (additions spec A.4) ----

  async enableNotifications(subscription: PushSubscriptionInfo): Promise<void> {
    const c = this.c;
    const reg = parseRegistration(subscription) ?? fail('bad-subscription');
    await c.push.enable(reg!);
  }

  async disableNotifications(): Promise<void> {
    await this.c.push.disable();
  }

  async vapidPublicKey(): Promise<Uint8Array> {
    const { publicKey } = await this.api.vapid();
    let key: Bytes | undefined;
    try {
      key = fromB64url(publicKey);
    } catch {
      key = undefined;
    }
    if (!key || key.length !== 65 || key[0] !== 0x04) fail('bad-vapid-key');
    return key!;
  }

  // ---- admin ----

  readonly admin = {
    createInvite: async (expiresHours?: number, options?: { trust?: boolean }): Promise<AdminInvite> => {
      const c = this.c;
      const r = await this.api.createInvite(expiresHours);
      let code = r.code.startsWith('naisho-invite:') ? r.code : `naisho-invite:${this.api.base}#${r.code}`;
      // Only the server's own form is extended, never something else it might send.
      parseInviteCode(code);
      if (code.includes('!')) fail('bad-invite');
      const expiresAt = toTime(r.expiresAt);
      if (!options?.trust) return { inviteId: r.inviteId, code, expiresAt, used: false };
      // Invite and trust in one (additions spec B): the code carries this account's trust code; the ephemeral key
      // waits in the (encrypted) local store for the invitee's answer.
      const eph = na().crypto_box_keypair();
      const mine: TrustCode = { identityKey: c.account.identity.pk, eph: eph.publicKey, nonce: randomBytes(16), poolId: c.account.poolId, poolSecret: c.account.poolSecret };
      code = `${code}!${trustCodeBody(mine)}`;
      await this.run(async () => {
        const rec: InviteTrustRec = { inviteId: r.inviteId, expiresAt: Math.min(expiresAt, Date.now() + INVITE_TRUST_MAX_MS), ephSk: eph.privateKey, mine };
        const keep = this.liveInviteTrusts(c).slice(-(MAX_INVITE_TRUSTS - 1));
        for (const t of c.inviteTrusts) if (!keep.includes(t)) wipe(t.ephSk);
        c.inviteTrusts = [...keep, rec];
        await this.save(c);
      });
      return { inviteId: r.inviteId, code, expiresAt, used: false, trust: true };
    },
    invites: async (): Promise<AdminInvite[]> => {
      const pending = this.ctx && !this.ctx.closed ? this.liveInviteTrusts(this.ctx) : [];
      const listed = (await this.api.invites()).map((i) => ({
        inviteId: i.inviteId,
        code: i.code ?? '',
        expiresAt: toTime(i.expiresAt),
        used: !!i.used,
        trust: pending.some((t) => t.inviteId === i.inviteId) || undefined,
      }));
      // The server forgets an invite once it is used; its trust exchange is exactly what still waits then.
      for (const t of pending) if (!listed.some((i) => i.inviteId === t.inviteId)) listed.push({ inviteId: t.inviteId, code: '', expiresAt: t.expiresAt, used: true, trust: true });
      return listed;
    },
    revokeInvite: async (inviteId: string) => {
      // The pending trust exchange goes with the invite (also when the server no longer knows it).
      await this.api.revokeInvite(inviteId).catch((e) => {
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      });
      const c = this.ctx;
      if (!c || c.closed) return;
      await this.run(async () => {
        for (const t of c.inviteTrusts) if (t.inviteId === inviteId) wipe(t.ephSk);
        c.inviteTrusts = c.inviteTrusts.filter((t) => t.inviteId !== inviteId);
        await this.save(c);
      });
    },
    accounts: async () => (await this.api.adminAccounts()).map((a) => ({ ...a, createdAt: toTime(a.createdAt) })),
    updateAccount: (accountId: string, change: { disabled?: boolean; quotaBytes?: number }) => this.api.updateAccount(accountId, change),
    deleteAccount: (accountId: string) => this.api.deleteAccount(accountId),
    settings: () => this.api.adminSettings(),
    updateSettings: (s: Parameters<Api['updateAdminSettings']>[0]) => this.api.updateAdminSettings(s),
  };
}

// ---- small helpers ----

const voteKey = (trustSecret: Bytes): Promise<Bytes> => hkdf(trustSecret, 'naisho/v1/vote-key');

const MAX_VOICE_BYTES = 8 << 20; // ~32 kbit/s for 5 minutes is about 1.2 MB; room for a recorder that ignores the rate
const validTimer = (x: unknown): x is number | undefined => x === undefined || x === 0 || (Number.isSafeInteger(x) && (x as number) >= 60 && (x as number) <= 365 * 86_400);

const EMPTY = new Uint8Array(0);

/** The newest SSK generation of a contact (index into its salts). */
const contactGen = (ct: { sskSalts?: Bytes[] }): number => (ct.sskSalts?.length ?? 1) - 1;

const contactSalt = (ct: { sskSalts?: Bytes[] }, gen: number): Bytes | undefined => (ct.sskSalts ? ct.sskSalts[gen] : gen === 0 ? EMPTY : undefined);

const ownSalt = (a: AccountState): Bytes => a.sskSalts[a.sskSalts.length - 1] ?? EMPTY;

const listCache = new WeakMap<Bytes, DeviceList | null>();

function cachedList(raw: Bytes, identityKey: Bytes): DeviceList | null {
  if (!listCache.has(raw)) listCache.set(raw, openDeviceList(raw, identityKey));
  return listCache.get(raw) ?? null;
}

/** Strict shape check of a contact arriving over the self group: every field, no extras taken over. */
function validSyncedContact(v: unknown): SyncedContact | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  const key = (x: unknown): x is Bytes => x instanceof Uint8Array && x.length === 32;
  if (!key(o.identityKey) || !key(o.poolId) || !key(o.poolSecret) || !key(o.trustSecret)) return null;
  if (o.id !== hex(o.identityKey)) return null;
  if (typeof o.displayName !== 'string' || o.displayName.length > 200) return null;
  if (o.state !== 'pending' && o.state !== 'trusted' && o.state !== 'revoked') return null;
  if (!Number.isSafeInteger(o.trustedAt) || (o.trustedAt as number) < 0) return null;
  if (!Number.isSafeInteger(o.trustCursor) || (o.trustCursor as number) < 0) return null;
  if (o.deviceList !== undefined && !openDeviceList(o.deviceList, o.identityKey)) return null;
  if (o.sskSalts !== undefined && (!Array.isArray(o.sskSalts) || o.sskSalts.length < 1 || o.sskSalts.length > 64 || !o.sskSalts.every((x, i) => x instanceof Uint8Array && (x.length === 32 || (i === 0 && x.length === 0))))) return null;
  return {
    id: o.id,
    identityKey: o.identityKey.slice(),
    poolId: o.poolId.slice(),
    poolSecret: o.poolSecret.slice(),
    trustSecret: o.trustSecret.slice(),
    displayName: o.displayName,
    state: o.state,
    trustedAt: o.trustedAt as number,
    trustCursor: o.trustCursor as number,
    deviceList: o.deviceList === undefined ? undefined : (o.deviceList as Bytes).slice(),
    sskSalts: o.sskSalts === undefined ? undefined : (o.sskSalts as Bytes[]).map((x) => x.slice()),
  };
}

const newId = (): string => b64url(randomBytes(16));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function shuffle<T>(xs: T[]): T[] {
  for (let i = xs.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [xs[i], xs[j]] = [xs[j]!, xs[i]!];
  }
  return xs;
}

function preview(content: MessageContent): string {
  if (content.system?.kind === 'group') return content.system.change === 'name' ? `Group renamed` : 'Group changed';
  if (content.text !== undefined) return content.text.replace(/\s+/g, ' ').slice(0, 100);
  if (content.attachment?.voice) return 'Voice message';
  return content.attachment ? `📎 ${content.attachment.name}`.slice(0, 100) : '';
}

/** The image type of a group avatar by its magic bytes (0.2.0 spec §3): JPEG or WebP, nothing else. */
/** The avatar's type, if it is a JPEG or WebP of at most MAX_AVATAR_SIDE pixels a side (audit 0.2.0 L3). */
function avatarMime(b: Bytes): 'image/jpeg' | 'image/webp' | null {
  const size = imageSize(b);
  if (!size || size.w < 1 || size.h < 1 || size.w > MAX_AVATAR_SIDE || size.h > MAX_AVATAR_SIDE) return null;
  return size.mime;
}

const MAX_AVATAR_SIDE = 512;

/** Width and height from the header alone (JPEG SOF, WebP VP8/VP8L/VP8X), so a small file cannot unpack into a huge bitmap. */
export function imageSize(b: Bytes): { mime: 'image/jpeg' | 'image/webp'; w: number; h: number } | null {
  const u16 = (i: number) => (b[i]! << 8) | b[i + 1]!;
  const le16 = (i: number) => b[i]! | (b[i + 1]! << 8);
  const le24 = (i: number) => b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16);
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8) {
    let i = 2;
    while (i + 4 <= b.length) {
      if (b[i] !== 0xff) return null;
      const marker = b[i + 1]!;
      if (marker === 0xff) {
        i++;
        continue;
      }
      if (marker === 0xd9 || marker === 0xda) return null; // end, or image data before any frame header
      const len = u16(i + 2);
      if (len < 2) return null;
      // Start of frame: every SOFn but DHT (C4), JPG (C8) and DAC (CC).
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        if (i + 9 > b.length) return null;
        return { mime: 'image/jpeg', h: u16(i + 5), w: u16(i + 7) };
      }
      i += 2 + len;
    }
    return null;
  }
  if (b.length >= 30 && String.fromCharCode(...b.subarray(0, 4)) === 'RIFF' && String.fromCharCode(...b.subarray(8, 12)) === 'WEBP') {
    const chunk = String.fromCharCode(...b.subarray(12, 16));
    if (chunk === 'VP8 ' && b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a) return { mime: 'image/webp', w: le16(26) & 0x3fff, h: le16(28) & 0x3fff };
    if (chunk === 'VP8L' && b[20] === 0x2f) {
      const bits = b[21]! | (b[22]! << 8) | (b[23]! << 16) | (b[24]! << 24);
      return { mime: 'image/webp', w: (bits & 0x3fff) + 1, h: ((bits >>> 14) & 0x3fff) + 1 };
    }
    if (chunk === 'VP8X') return { mime: 'image/webp', w: le24(24) + 1, h: le24(27) + 1 };
  }
  return null;
}

/** A queue of incoming bodies that flows can wait on with a predicate. */
class Inbox {
  private items: Bytes[] = [];
  private waiters: { match: (b: Bytes) => boolean; resolve: (b: Bytes) => void; reject: (e: Error) => void }[] = [];
  private closed = false;

  push(b: Bytes): void {
    const i = this.waiters.findIndex((w) => w.match(b));
    if (i >= 0) this.waiters.splice(i, 1)[0]!.resolve(b);
    else this.items.push(b);
  }

  next(match: (b: Bytes) => boolean, timeoutMs: number): Promise<Bytes> {
    if (this.closed) return Promise.reject(new NaishoError('cancelled'));
    const i = this.items.findIndex(match);
    if (i >= 0) return Promise.resolve(this.items.splice(i, 1)[0]!);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== entry);
        reject(new NaishoError('link-timeout'));
      }, Math.max(1, timeoutMs));
      const entry = {
        match,
        resolve: (b: Bytes) => {
          clearTimeout(t);
          resolve(b);
        },
        reject: (e: Error) => {
          clearTimeout(t);
          reject(e);
        },
      };
      this.waiters.push(entry);
    });
  }

  close(): void {
    this.closed = true;
    for (const w of this.waiters.splice(0)) w.reject(new NaishoError('cancelled'));
  }
}
