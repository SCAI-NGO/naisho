// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Push notifications with content-free wake tokens (additions spec A.4).
//
// Every device keeps a random 32-byte `pushKey` in its secure store. It is never synced and never sent to anyone but
// our own instance, which addresses the registration by it (PUT/DELETE /api/v1/push/{pushKey}). The device shares
// only `wakeToken = SHA-256(pushKey)` with its groups, inside MLS (`wake { token }`), on join and on rotation (every
// 7 days). A member who knows a token can wake the device, but cannot move or delete its registration. After a
// message of ours is acked, the other accounts' devices of that group are woken (one call per group per ~2 s). The
// push itself is empty: the device learns nothing but "something arrived" and fetches over its normal connection.

import { type Bytes, b64url, equal, fromB64url, hex, utf8 } from './bytes.js';
import { type DeviceList, listed } from './devicelist.js';
import type { PushSubscriptionInfo, SecureStore } from './facade.js';
import { na, randomBytes } from './sodium.js';

/** The secure-store keys of this module (wiped with everything else on Jericho). */
export const PUSH_SECURE_KEYS = ['push-key', 'push-sub'] as const;

const DAY = 86_400_000;
export const ROTATE_MS = 7 * DAY;
/** Tokens are rotated every 7 days and registrations live 30: an older token can no longer wake anything. */
export const TOKEN_MAX_AGE_MS = 30 * DAY;
export const WAKE_INTERVAL_MS = 2_000;
export const MAX_TOKENS_PER_CALL = 64;
/** At most this many remembered tokens (devices of other accounts). */
const MAX_TOKENS = 4096;
/** A renewal of the same subscription within this long is skipped (the app and the session start both renew). */
const RENEW_GAP_MS = 3_600_000;
/** Spread of announcements after a join, so a group's members do not all answer a new member at once. */
export const pushTiming = { announceSpreadMs: 3_000 };
const MAX_ENDPOINT = 2048;

export interface Registration {
  kind: 'webpush' | 'unifiedpush';
  endpoint: string;
  p256dh?: Bytes;
  auth?: Bytes;
}

export interface PushApi {
  putPush(pushKey: Bytes, reg: Registration): Promise<void>;
  deletePush(pushKey: Bytes): Promise<void>;
  wake(tokens: Bytes[]): Promise<void>;
}

/** What the push logic needs from the session. */
export interface PushHost {
  /** Hex ids of the groups (not the self group) this device can send to now. */
  groups(): string[];
  /** Sends `wake { token }` into a group through the session's queue (a no-op when it is not sendable). */
  announce(gid: string, token: Bytes): Promise<void>;
  /** `deviceKey(identityKey, deviceId)` of every device of another account in a group. */
  othersIn(gid: string): string[];
}

export interface StoredToken {
  token: Bytes;
  at: number;
}

interface Saved {
  key: Bytes;
  reg: Registration;
  rotatedAt: number;
}

export const wakeTokenOf = (pushKey: Bytes): Bytes => na().crypto_hash_sha256(pushKey);

export const deviceKey = (identityKey: Bytes, deviceId: string): string => `${hex(identityKey)}:${deviceId}`;

/** Validates a subscription from the app; null when it is not one the server would take. */
export function parseRegistration(s: PushSubscriptionInfo | null | undefined): Registration | null {
  if (!s || (s.kind !== 'webpush' && s.kind !== 'unifiedpush')) return null;
  if (typeof s.endpoint !== 'string' || s.endpoint.length > MAX_ENDPOINT) return null;
  let u: URL;
  try {
    u = new URL(s.endpoint);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || (u.port && u.port !== '443')) return null;
  const p256dh = s.p256dh === undefined ? undefined : new Uint8Array(s.p256dh);
  const auth = s.auth === undefined ? undefined : new Uint8Array(s.auth);
  if (p256dh && (p256dh.length !== 65 || p256dh[0] !== 0x04)) return null;
  if (auth && auth.length !== 16) return null;
  const reg: Registration = { kind: s.kind, endpoint: s.endpoint };
  if (p256dh) reg.p256dh = p256dh;
  if (auth) reg.auth = auth;
  return reg;
}

const sameReg = (a: Registration, b: Registration): boolean =>
  a.kind === b.kind && a.endpoint === b.endpoint && optEqual(a.p256dh, b.p256dh) && optEqual(a.auth, b.auth);
const optEqual = (a?: Bytes, b?: Bytes) => (a === undefined || b === undefined ? a === b : equal(a, b));

/** This device's registration, from the secure store. */
export async function loadRegistration(secure: SecureStore): Promise<Saved | null> {
  try {
    const key = await secure.get('push-key');
    const raw = await secure.get('push-sub');
    if (!key || key.length !== 32 || !raw) return null;
    const o = JSON.parse(new TextDecoder().decode(raw)) as { kind?: unknown; endpoint?: unknown; p256dh?: unknown; auth?: unknown; rotatedAt?: unknown };
    const reg = parseRegistration({
      kind: o.kind as Registration['kind'],
      endpoint: o.endpoint as string,
      p256dh: typeof o.p256dh === 'string' ? fromB64url(o.p256dh) : undefined,
      auth: typeof o.auth === 'string' ? fromB64url(o.auth) : undefined,
    });
    if (!reg || typeof o.rotatedAt !== 'number') return null;
    return { key, reg, rotatedAt: o.rotatedAt };
  } catch {
    return null;
  }
}

async function saveRegistration(secure: SecureStore, s: Saved): Promise<void> {
  const sub = { kind: s.reg.kind, endpoint: s.reg.endpoint, p256dh: s.reg.p256dh && b64url(s.reg.p256dh), auth: s.reg.auth && b64url(s.reg.auth), rotatedAt: s.rotatedAt };
  await secure.set('push-key', s.key);
  await secure.set('push-sub', utf8(JSON.stringify(sub)));
}

export async function forgetRegistration(secure: SecureStore): Promise<void> {
  for (const k of PUSH_SECURE_KEYS) await secure.remove(k).catch(() => undefined);
}

/** Resolves with `p`, or after `ms` with undefined: a wipe never waits on the network for long. */
export function bounded<T>(p: Promise<T>, ms: number): Promise<T | undefined> {
  let t: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    p,
    new Promise<undefined>((r) => {
      t = setTimeout(() => r(undefined), ms);
    }),
  ]).finally(() => clearTimeout(t));
}

/** The push state of one session. */
export class PushWake {
  /** The latest wake token per device of other accounts (persisted in the local database). */
  readonly tokens = new Map<string, StoredToken>();
  private own: Bytes | undefined;
  private renewedAt = 0;
  private stopped = false;
  private readonly lastWake = new Map<string, number>();
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly announceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private background: Promise<unknown> = Promise.resolve();
  private ops: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly secure: SecureStore,
    private readonly api: PushApi,
    private readonly host: PushHost,
    private readonly self: Bytes, // this account's identity key: own devices are never woken
    stored: unknown,
    private readonly now: () => number = Date.now,
  ) {
    if (Array.isArray(stored)) {
      for (const e of stored.slice(0, MAX_TOKENS)) {
        if (!Array.isArray(e) || typeof e[0] !== 'string') continue;
        const v = e[1] as Partial<StoredToken> | undefined;
        if (v?.token instanceof Uint8Array && v.token.length === 32 && typeof v.at === 'number') this.tokens.set(e[0], { token: v.token, at: v.at });
      }
    }
  }

  /** For the local database. */
  entries(): [string, StoredToken][] {
    return [...this.tokens.entries()];
  }

  /** This device's current wake token, if notifications are on. */
  get token(): Bytes | undefined {
    return this.own;
  }

  /** Waits for background work (announcements, deleting a rotated-out key). For tests. */
  idle(): Promise<unknown> {
    return this.background;
  }

  /** At session start: rotate when due, else renew the registration (keeps its 30-day TTL). Never throws. */
  start(): Promise<void> {
    return this.serial(() => this.doStart());
  }

  private async doStart(): Promise<void> {
    const saved = await loadRegistration(this.secure);
    if (!saved || this.stopped) return;
    this.own = wakeTokenOf(saved.key);
    if (this.now() - saved.rotatedAt >= ROTATE_MS || saved.rotatedAt > this.now() + DAY) {
      await this.rotate(saved.reg, saved).catch(() => undefined);
      return;
    }
    await this.api.putPush(saved.key, saved.reg).then(() => void (this.renewedAt = this.now()), () => undefined);
  }

  /** Rotation check for long sessions (the client calls it hourly). */
  tick(): Promise<void> {
    return this.serial(async () => {
      const saved = await loadRegistration(this.secure);
      if (saved && !this.stopped && this.now() - saved.rotatedAt >= ROTATE_MS) await this.rotate(saved.reg, saved).catch(() => undefined);
    });
  }

  enable(reg: Registration): Promise<void> {
    if (this.stopped) return Promise.reject(new Error('push: session closed'));
    return this.serial(() => this.doEnable(reg));
  }

  /** Registration changes run one after another, so a renewal and a rotation never race. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.ops.then(fn);
    this.ops = p.catch(() => undefined);
    return p;
  }

  private async doEnable(reg: Registration): Promise<void> {
    const saved = await loadRegistration(this.secure);
    if (saved && sameReg(saved.reg, reg) && this.now() - saved.rotatedAt < ROTATE_MS) {
      this.own = wakeTokenOf(saved.key);
      if (this.now() - this.renewedAt >= RENEW_GAP_MS) {
        await this.api.putPush(saved.key, reg);
        this.renewedAt = this.now();
      }
      return;
    }
    await this.rotate(reg, saved ?? undefined);
  }

  /** New key, PUT it, then (in the background) announce the new token and DELETE the old key (spec A.4). */
  private async rotate(reg: Registration, old?: Saved): Promise<void> {
    const key = randomBytes(32);
    await this.api.putPush(key, reg);
    await saveRegistration(this.secure, { key, reg, rotatedAt: this.now() });
    this.own = wakeTokenOf(key);
    this.renewedAt = this.now();
    const token = this.own;
    this.background = this.background.then(async () => {
      for (const gid of this.host.groups()) {
        if (this.stopped || this.own !== token) return;
        await this.host.announce(gid, token).catch(() => undefined);
      }
      if (old && !equal(old.key, key)) await this.api.deletePush(old.key).catch(() => undefined);
    });
  }

  /** Deletes the registration (best effort, bounded in time) and forgets the push key. Never throws. */
  async disable(timeoutMs = 5_000): Promise<void> {
    // Waits for a registration change in flight (bounded), so it cannot store a key after this forgot it.
    await bounded(this.ops, timeoutMs);
    const saved = await loadRegistration(this.secure);
    this.own = undefined;
    this.renewedAt = 0;
    for (const t of this.announceTimers.values()) clearTimeout(t);
    this.announceTimers.clear();
    try {
      if (saved) await bounded(this.api.deletePush(saved.key).catch(() => undefined), timeoutMs);
    } finally {
      await forgetRegistration(this.secure);
    }
  }

  /** This device joined a group, or someone joined one of ours: tell them our token (spread, once per burst). */
  joined(gid: string): void {
    if (!this.own || this.stopped || this.announceTimers.has(gid)) return;
    const t = setTimeout(() => {
      this.announceTimers.delete(gid);
      const token = this.own;
      if (token && !this.stopped) this.background = this.background.then(() => this.host.announce(gid, token).catch(() => undefined));
    }, Math.random() * pushTiming.announceSpreadMs);
    this.announceTimers.set(gid, t);
  }

  /**
   * A `wake { token }` from a group member. Kept only from another account's device that is on that account's
   * signed device list (base spec §6.5). Returns whether it was kept.
   */
  received(sender: { identityKey: Bytes; deviceId: string; deviceSigKey: Bytes }, token: Bytes, list: DeviceList | null): boolean {
    if (token.length !== 32 || equal(sender.identityKey, this.self)) return false;
    if (!list || !equal(list.identityKey, sender.identityKey) || !listed(list, sender.deviceId, sender.deviceSigKey)) return false;
    const key = deviceKey(sender.identityKey, sender.deviceId);
    this.tokens.delete(key);
    this.tokens.set(key, { token: token.slice(), at: this.now() });
    const cutoff = this.now() - TOKEN_MAX_AGE_MS;
    for (const [k, v] of this.tokens) if (v.at < cutoff) this.tokens.delete(k);
    // Oldest first (insertion order): drop the stalest when over the cap.
    while (this.tokens.size > MAX_TOKENS) this.tokens.delete(this.tokens.keys().next().value!);
    return true;
  }

  /** Our message in this group was acked: wake the others' devices, at most one call per group per ~2 s. */
  sent(gid: string): void {
    if (this.stopped || this.timers.has(gid)) return;
    const wait = (this.lastWake.get(gid) ?? -Infinity) + WAKE_INTERVAL_MS - this.now();
    if (wait <= 0) return void this.fire(gid);
    this.timers.set(
      gid,
      setTimeout(() => {
        this.timers.delete(gid);
        this.fire(gid);
      }, wait),
    );
  }

  private fire(gid: string): void {
    if (this.stopped) return;
    this.lastWake.set(gid, this.now());
    const cutoff = this.now() - TOKEN_MAX_AGE_MS;
    const seen = new Set<string>();
    const tokens: Bytes[] = [];
    for (const d of this.host.othersIn(gid)) {
      const t = this.tokens.get(d);
      if (!t || t.at < cutoff || seen.has(b64url(t.token))) continue;
      seen.add(b64url(t.token));
      tokens.push(t.token);
    }
    for (let i = 0; i < tokens.length; i += MAX_TOKENS_PER_CALL) void this.api.wake(tokens.slice(i, i + MAX_TOKENS_PER_CALL)).catch(() => undefined);
  }

  stop(): void {
    this.stopped = true;
    for (const t of [...this.timers.values(), ...this.announceTimers.values()]) clearTimeout(t);
    this.timers.clear();
    this.announceTimers.clear();
    this.own = undefined;
  }
}
