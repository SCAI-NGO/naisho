// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The surface the app uses. The crypto core implements it (`createNaisho`); the app depends on nothing else from
// this package. Everything here is plaintext only inside the device: what crosses the network is encrypted below.

export type Bytes = Uint8Array;

export interface InstanceInfo {
  version: string;
  retention: { messagesDays: number; attachmentsDays: number };
  limits: { maxFileBytes: number; maxGroupMembers: number };
}

export interface Session {
  accountId: string;
  deviceId: string;
  isAdmin: boolean;
}

/** Result of a login: a normal session, a device that still has to be linked, or (after a duress password) nothing. */
export type LoginResult =
  | { kind: 'ok'; session: Session }
  | { kind: 'link-required' } // password correct, but this device is not linked yet (spec §7)
  | { kind: 'fresh' }; // duress: the device is wiped; the app shows the first-run screen as after an install

export interface Contact {
  id: string; // stable local id (hex of the identity key)
  displayName: string;
  safetyCode: string; // "12345 67890 …" (6 groups of 5 digits)
  trustedAt: number;
  state: 'pending' | 'trusted' | 'revoked';
}

export interface ChatSummary {
  id: string;
  kind: 'direct' | 'group';
  title: string; // contact name for direct chats, group name for groups
  memberIds: string[]; // contact ids (self excluded)
  lastMessage?: { preview: string; at: number; fromSelf: boolean };
  unread: number;
  compromised?: boolean; // someone untrusted was added: the app shows a warning and disables sending (spec §6)
  /** Disappearing messages (additions spec C): the chat's timer in seconds; absent or 0 = off. */
  disappearAfter?: number;
  /** An unread message names you (0.2.0 spec §1.6). */
  mentioned?: boolean;
  /** Groups (0.2.0 spec §3): the admins' contact ids (`self` for you); everyone else is a plain member. */
  admins?: string[];
  /** Groups: you may rename it, change its avatar, remove members and appoint admins. */
  isAdmin?: boolean;
  /** Groups: an avatar is set (`groupAvatar` decrypts it); changes with every new avatar. */
  avatarId?: string;
}

export interface Attachment {
  blobId: string;
  name: string;
  mime: string;
  size: number;
  isImage: boolean;
  thumbnail?: string; // object URL of the decrypted thumbnail, if loaded
  hasThumbnail?: boolean; // a thumbnail exists: openAttachment(id, undefined, 'thumbnail')
  expired?: boolean;
  /** A voice message (additions spec D): its length and 64 peak levels (0–255); the audio itself via openAttachment. */
  voice?: { durationMs: number; waveform: Uint8Array };
}

export interface ChatMessage {
  id: string;
  chatId: string;
  senderId: string | 'self';
  at: number;
  text?: string; // Markdown source
  attachment?: Attachment;
  /** `read`: someone read it; shown only while you have read receipts on yourself (0.2.0 spec §2). */
  state: 'sending' | 'sent' | 'delivered' | 'read' | 'failed';
  unreadable?: boolean; // the sender's SSK was revoked: content is gone
  /** The message it answers, as this device has it (absent when that one is gone). */
  replyTo?: { id: string; senderId: string | 'self'; preview: string };
  /** Contact ids the text names; `self` when it names you. */
  mentions?: string[];
  /** Reactions: one per account, grouped by emoji; `self` marks your own. */
  reactions?: { emoji: string; senderIds: string[] }[];
  /** The sender changed the text (when). */
  editedAt?: number;
  /** The sender deleted it for everyone: only this marker is left. */
  deleted?: boolean;
  /** When this device deletes the message (disappearing messages, additions spec C). */
  expiresAt?: number;
  /** A line about the chat rather than a message: someone (`by`) set the timer to `seconds` (0 = off). */
  system?: { kind: 'timer'; seconds: number; by: string | 'self' } | { kind: 'group'; change: 'name' | 'avatar' | 'admins' | 'removed'; name?: string; who?: string | 'self'; by: string | 'self' };
}

export interface DeviceInfo {
  deviceId: string;
  createdAt: number;
  current: boolean;
  pending: boolean;
  /** The dormant device of the current backup (0.2.0 spec §5): it only ever logs in when a backup is restored. */
  backup?: boolean;
}

/** The current backup (0.2.0 spec §5), as this account's devices know it. */
export interface BackupInfo {
  createdAt: number;
  deviceId: string;
}

/** A freshly made backup: the file to keep somewhere safe, and the recovery code, shown once, to write down. */
export interface NewBackup {
  file: Blob;
  fileName: string;
  recoveryCode: string;
  info: BackupInfo;
}

/** A push subscription: Web Push (the PWA) or UnifiedPush (the Android app). */
export interface PushSubscriptionInfo {
  kind: 'webpush' | 'unifiedpush';
  endpoint: string; // absolute https URL of the push service
  p256dh?: Uint8Array; // Web Push: the subscription's P-256 key (65 bytes); kept by the server, never used
  auth?: Uint8Array; // Web Push: the subscription's auth secret (16 bytes); kept by the server, never used
}

export interface UsageInfo {
  usageBytes: number;
  quotaBytes: number;
}

export interface AdminSettings {
  messageRetentionDays: number;
  attachmentRetentionDays: number;
  defaultQuotaBytes: number;
  instanceCapBytes: number;
  maxFileBytes: number;
  maxAccounts: number;
  maxGroupMembers: number;
}

export interface AdminAccount {
  accountId: string;
  createdAt: number;
  usageBytes: number;
  quotaBytes: number;
  disabled: boolean;
  isAdmin: boolean;
  devices: number;
}

export interface AdminInvite {
  inviteId: string;
  code: string; // naisho-invite:… (only returned right after creation; listed invites carry an empty string)
  expiresAt: number;
  used: boolean;
  /** Invite and trust in one (additions spec B): this device still waits for the invitee's answer code. */
  trust?: boolean;
}

/** A code shown as QR and as copy/paste text (decision 11). */
export interface ShareCode {
  text: string; // e.g. "naisho-trust:ABCDE-FGHIJ-…"
  expiresAt?: number;
}

/** In-person trust exchange (spec §11). */
export interface TrustExchange {
  myCode: ShareCode;
  /** Feed the other person's scanned or pasted code. Resolves with the safety code to compare. */
  acceptTheirCode(text: string): Promise<{ safetyCode: string; contactId: string }>;
  /** Both people compared the safety code: confirm and finish (resolves when both sides confirmed). */
  confirm(displayNameForThem?: string): Promise<Contact>;
  cancel(): void;
}

/**
 * Invite and trust in one, seen from the invitee (additions spec B): after registering with an invite that carried
 * the inviter's trust code, the invitee shows `myCode` to the inviter, both compare `safetyCode` and confirm.
 */
export interface InviteeTrust {
  myCode: ShareCode;
  safetyCode: string;
  contactId: string;
  /** Both compared the safety code: confirm (resolves when both sides confirmed; `trust-mismatch` otherwise). */
  confirm(displayNameForThem?: string): Promise<Contact>;
  /** Forget the pending exchange (the contact stays pending until a normal trust exchange). */
  dismiss(): Promise<void>;
}

/** Linking a new device, seen from the existing device (spec §7). */
export interface DeviceLinkOffer {
  code: ShareCode;
  /** Resolves when the new device has connected, with a 6-digit code to compare on both screens. */
  waitForDevice(): Promise<{ confirmationCode: string }>;
  /**
   * The user typed the 6-digit code shown on the new device (`confirmationCode`, must equal the one
   * `waitForDevice` returned, else `link-code-mismatch`) and the account password: transfer and approve.
   */
  approve(password: string, confirmationCode: string, onProgress?: (fraction: number) => void): Promise<void>;
  cancel(): void;
}

/** Linking, seen from the new device (after a login that returned `link-required`). */
export interface DeviceLinkJoin {
  /** Feed the scanned or pasted code; resolves with the 6-digit code to compare. */
  useCode(text: string): Promise<{ confirmationCode: string }>;
  /** Resolves with a session once the existing device approved and the transfer finished. */
  complete(onProgress?: (fraction: number) => void): Promise<Session>;
  cancel(): void;
}

export type NaishoEvent =
  | { type: 'message'; message: ChatMessage }
  | { type: 'message-state'; chatId: string; messageId: string; state: ChatMessage['state'] }
  | { type: 'chats-changed' }
  | { type: 'contacts-changed' }
  | { type: 'group-add-result'; chatId: string; contactId: string; ok: boolean } // ok=false: not everyone trusts them
  | { type: 'connection'; online: boolean }
  | { type: 'messages-removed'; chatId: string; messageIds: string[] } // disappeared: drop them and any decrypted copy
  | { type: 'message-updated'; message: ChatMessage } // edited, deleted for everyone, or its reactions changed
  | { type: 'typing'; chatId: string; senderId: string; until: number } // only while typing indicators are on (§2)
  | { type: 'wiped' }; // the account was destroyed elsewhere (Jericho on another device)

export interface Naisho {
  instance(): Promise<InstanceInfo>;

  // Onboarding and sessions
  register(inviteCode: string, loginName: string, password: string, displayName: string): Promise<Session>;
  login(loginName: string, password: string): Promise<LoginResult>;
  logout(): Promise<void>;
  /** The remembered login name and instance on this device, if any (the password is never stored). */
  rememberedLogin(): Promise<{ instanceUrl: string; loginName: string } | null>;
  startDeviceLink(): DeviceLinkOffer;
  joinDeviceLink(): DeviceLinkJoin;

  // Profile and contacts
  profile(): Promise<{ displayName: string }>;
  setDisplayName(name: string): Promise<void>;
  contacts(): Promise<Contact[]>;
  /**
   * `acceptTheirCode` also recognises the answer to one of this device's pending invites with trust (additions spec
   * B) and then completes that exchange instead.
   */
  startTrustExchange(): Promise<TrustExchange>;
  /** The inviter's side of an invite with trust: take the invitee's answer code (`not-invite-answer` otherwise). */
  resumeInviteTrust(inviteId: string): Promise<TrustExchange>;
  /** The invitee's side of an invite with trust, until it is confirmed or dismissed. */
  pendingInviteeTrust(): Promise<InviteeTrust | null>;
  revokeTrust(contactId: string): Promise<void>;

  // Chats
  chats(): Promise<ChatSummary[]>;
  openDirectChat(contactId: string): Promise<string>; // chat id (creates the MLS group if needed)
  createGroup(name: string, contactIds: string[]): Promise<string>; // each add goes through the unanimity vote
  addToGroup(chatId: string, contactId: string): Promise<void>; // result arrives as a 'group-add-result' event
  leaveGroup(chatId: string): Promise<void>;
  messages(chatId: string, before?: number, limit?: number): Promise<ChatMessage[]>;
  /** `thumbnail`: an optional preview the app made (≤ 320 px, metadata already stripped); sent as its own blob. */
  sendFile(chatId: string, file: File | Blob, name: string, onProgress?: (fraction: number) => void, thumbnail?: Blob): Promise<ChatMessage>;
  /**
   * A voice message (additions spec D): an `audio/webm` or `audio/mp4` recording of at most 5 minutes and 8 MiB, its
   * length and 64 peak levels; anything else is refused with `bad-voice`.
   */
  sendVoice(chatId: string, audio: Blob, durationMs: number, waveform: Uint8Array, onProgress?: (fraction: number) => void): Promise<ChatMessage>;
  /**
   * Decrypts an attachment (or its thumbnail) into memory and returns an object URL (the app revokes it when done).
   * Only well-known image, audio, video and PDF types keep their MIME type on the object URL; everything else is
   * `application/octet-stream`, so a blob URL can never render as active content in the app's origin.
   */
  openAttachment(messageId: string, onProgress?: (fraction: number) => void, variant?: 'full' | 'thumbnail'): Promise<{ url: string; name: string; mime: string }>;
  markRead(chatId: string): Promise<void>;

  // Messenger basics (0.2.0 spec §1–§3)
  /** A text that answers `replyTo` and names `mentions` (contact ids of members). */
  sendText(chatId: string, markdown: string, options?: { replyTo?: string; mentions?: string[] }): Promise<ChatMessage>;
  /** One emoji per account and message; `''` removes yours. */
  react(chatId: string, messageId: string, emoji: string): Promise<void>;
  /** Changes the text of your own message, for everyone. */
  editMessage(chatId: string, messageId: string, markdown: string, mentions?: string[]): Promise<void>;
  /** Deletes your own message for everyone (its attachment too); `forMe` deletes any message on this device only. */
  deleteMessage(chatId: string, messageId: string, forMe?: boolean): Promise<void>;
  /** Tells the chat you are typing (rate-limited; does nothing while typing indicators are off). */
  typing(chatId: string): void;
  /** Read receipts and typing indicators, both off by default; the setting is the account's, on all its devices. */
  privacy(): Promise<{ readReceipts: boolean; typingIndicators: boolean }>;
  setPrivacy(change: { readReceipts?: boolean; typingIndicators?: boolean }): Promise<void>;
  /** Groups, admins only (`not-admin` otherwise): rename, set or clear the avatar, remove a member, appoint or demote. */
  updateGroup(chatId: string, change: { name?: string; avatar?: Blob | null }): Promise<void>;
  removeFromGroup(chatId: string, contactId: string): Promise<void>;
  setAdmin(chatId: string, contactId: string, admin: boolean): Promise<void>;
  /** The group's avatar as an object URL (the app revokes it), or null. */
  groupAvatar(chatId: string): Promise<string | null>;
  /**
   * Disappearing messages (additions spec C): 0 (off), 300, 3600, 86400 or 604800 seconds. Every member sees a system
   * line; new messages carry the timer.
   */
  setDisappearing(chatId: string, seconds: number): Promise<void>;
  /** Deletes what has disappeared now (the core also does it at start and every minute); the app calls it on resume. */
  purgeExpired(): Promise<void>;

  // Devices, security, storage
  devices(): Promise<DeviceInfo[]>;
  /** Sensitive calls take the current password (server re-authentication, spec §4.4); the duress password wipes. */
  removeDevice(deviceId: string, password: string): Promise<void>;
  /**
   * Encrypted backup (0.2.0 spec §5): keys, contacts, chats and history, sealed under a new recovery code and the
   * master key. Replaces the previous backup (its file stops working). Needs the password.
   */
  createBackup(password: string): Promise<NewBackup>;
  backupInfo(): Promise<BackupInfo | null>;
  /** Makes the current backup file useless (its dormant device is removed on the server). */
  deleteBackup(password: string): Promise<void>;
  /**
   * Restores a backup on this device (0.2.0 spec §5): every other device of the account is removed, and the chats
   * come back as the contacts' apps add this device again. The duress password works here as at the login.
   */
  restoreBackup(file: Blob | Uint8Array, recoveryCode: string, loginName: string, password: string): Promise<LoginResult>;
  changePassword(oldPassword: string, newPassword: string): Promise<void>;
  hasDuressPassword(): Promise<boolean>;
  setDuressPassword(currentPassword: string, duressPassword: string): Promise<void>;
  removeDuressPassword(password: string): Promise<void>;
  /** "Destroy my account now": the same as a duress login (spec §8). */
  destroyAccount(password: string): Promise<void>;
  usage(): Promise<UsageInfo>;

  // Notifications (additions spec A.4): content-free wake tokens
  /**
   * Registers this device's push subscription with the instance under a device-private push key (renewed when it is
   * the same subscription, rotated when it changed) and announces the derived wake token to this device's groups.
   */
  enableNotifications(subscription: PushSubscriptionInfo): Promise<void>;
  /** Deletes the registration (best effort) and forgets the push key. */
  disableNotifications(): Promise<void>;
  /** The instance's VAPID public key (65 bytes, uncompressed P-256): the browser's `applicationServerKey`. */
  vapidPublicKey(): Promise<Uint8Array>;

  // Admin (only for admins)
  admin: {
    /** `trust`: invite and trust in one (additions spec B): the code also carries this account's trust code. */
    createInvite(expiresHours?: number, options?: { trust?: boolean }): Promise<AdminInvite>;
    invites(): Promise<AdminInvite[]>;
    revokeInvite(inviteId: string): Promise<void>;
    accounts(): Promise<AdminAccount[]>;
    updateAccount(accountId: string, change: { disabled?: boolean; quotaBytes?: number }): Promise<void>;
    deleteAccount(accountId: string): Promise<void>;
    settings(): Promise<AdminSettings>;
    updateSettings(settings: AdminSettings): Promise<void>;
  };

  on(listener: (event: NaishoEvent) => void): () => void;
}

export interface NaishoOptions {
  /** e.g. https://naisho.example.org; from the invite code on first run, remembered afterwards. */
  instanceUrl: string;
  /** Secure storage for the device secret and device auth key (Capacitor secure storage on Android). */
  secureStore: SecureStore;
  /** Name of the local IndexedDB database (default `naisho`). Tests run several devices in one process. */
  dbName?: string;
  /** Transport overrides for tests (default: global `fetch` and `WebSocket`). */
  fetch?: (input: string, init?: RequestInit) => Promise<Response>;
  WebSocket?: new (url: string) => {
    binaryType: string;
    readyState: number;
    onopen: ((ev: unknown) => void) | null;
    onmessage: ((ev: { data: unknown }) => void) | null;
    onclose: ((ev: unknown) => void) | null;
    onerror: ((ev: unknown) => void) | null;
    send(data: Uint8Array): void;
    close(): void;
  };
}

export interface SecureStore {
  get(key: string): Promise<Bytes | null>;
  set(key: string, value: Bytes): Promise<void>;
  remove(key: string): Promise<void>;
  clear(): Promise<void>;
}
