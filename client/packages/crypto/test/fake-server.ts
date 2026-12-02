// SPDX-License-Identifier: AGPL-3.0-or-later
//
// An in-memory implementation of the server contract (spec §4–§13) for protocol tests: HTTP through a `fetch`
// function and WebSockets through a WebSocket-like class. It follows the contract, not the real server's code, and
// keeps everything it stores inspectable so tests can assert what the server sees.

import { decode, encode } from '@msgpack/msgpack';
import * as opaque from '@serenity-kit/opaque';
import { b64url, concat, fromB64url, utf8 } from '../src/bytes.js';
import { na, randomBytes } from '../src/sodium.js';
import type { WebSocketLike } from '../src/ws.js';

type Json = Record<string, unknown>;

interface Account {
  accountId: string;
  loginHash: string;
  records: [string | null, string | null];
  isAdmin: boolean;
  createdAt: number;
  disabled: boolean;
  quotaBytes: number;
  usageBytes: number;
}

interface Device {
  deviceId: string;
  accountId: string;
  publicKey: Uint8Array;
  pending: boolean;
  wrap?: Uint8Array;
  createdAt: number;
}

interface Session {
  accountId: string;
  deviceId?: string;
  scope: 'full' | 'pending-device';
  isAdmin: boolean;
}

interface RouteMsg {
  s: number;
  k: string;
  b: Uint8Array;
  at: number;
  x?: number; // requested expiry in seconds (additions spec C)
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

/** The id the server stores a push registration under: SHA-256(wakeToken) = SHA-256(SHA-256(pushKey)). */
const wakeId = (pushKey: Uint8Array): string => b64url(na().crypto_hash_sha256(na().crypto_hash_sha256(pushKey)));

const json = (status: number, body: unknown): Response =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

export class FakeServer {
  readonly baseUrl = 'https://naisho.test';
  readonly serverSetup = opaque.server.createSetup();
  settings = {
    messageRetentionDays: 30,
    attachmentRetentionDays: 30,
    defaultQuotaBytes: 1 << 30,
    instanceCapBytes: 1 << 40,
    maxFileBytes: 512 << 20,
    maxAccounts: 500,
    maxGroupMembers: 64,
  };
  readonly accounts = new Map<string, Account>();
  readonly devices = new Map<string, Device>();
  readonly sessions = new Map<string, Session>();
  readonly invites = new Map<string, { inviteId: string; expiresAt: number; used: boolean; admin: boolean }>();
  readonly registrations = new Map<string, { code: string; loginHash: string; accountId: string; expires: number }>();
  readonly logins = new Map<string, { accountId: string | null; states: [string, string] }>();
  readonly routes = new Map<string, { msgs: RouteMsg[]; committed: boolean; seq: number }>();
  readonly pools = new Map<string, { owner: string; devices: Map<string, { entries: string[]; lastResort?: string }> }>();
  /** Re-authentication tokens: token -> { session token, expiry }. */
  readonly reauths = new Map<string, { session: string; expires: number }>();
  /** Every HTTP request (method, path, time), for timing checks. */
  readonly requests: { method: string; path: string; at: number }[] = [];
  /** Lengths of every login/finish body (they must all be the same). */
  readonly loginFinishSizes: number[] = [];
  readonly ssk = new Map<string, { owner: string; wrap: string }>();
  readonly blobs = new Map<string, { owner: string; size: number; chunkSize: number; chunks: Map<number, Uint8Array>; complete: boolean; x?: number }>();
  readonly sockets = new Set<FakeSocket>();
  /** The next publish of this kind is stored, but its ack is lost with the connection. */
  dropNextAck: string | undefined;
  /** Messages per `GET /routes` page (tests lower it to exercise paging). */
  routePageMessages = 500;
  /** How far the server's clock (the `now` of the `ok` frame) is ahead of the test's. */
  clockOffsetMs = 0;
  /** Every request body, for canary checks. */
  readonly log: string[] = [];
  /** Push registrations by SHA-256(wakeToken) (base64url), every `wake` call's tokens, and every endpoint pushed. */
  readonly pushRegistrations = new Map<string, { kind: string; endpoint: string; p256dh?: string; auth?: string }>();
  readonly wakeCalls: string[][] = [];
  readonly pushed: string[] = [];
  readonly vapidPublicKey = concat(new Uint8Array([4]), randomBytes(64));
  private readonly opaqueSlotKey = randomBytes(32);

  constructor() {
    const self = this;
    this.WebSocket = class extends FakeSocket {
      constructor(url: string) {
        super(self, url);
      }
    };
  }

  readonly WebSocket: new (url: string) => WebSocketLike;

  readonly fetch = async (input: string, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(input);
    if (url.origin !== this.baseUrl) throw new TypeError('fetch failed');
    const method = init.method ?? 'GET';
    const raw = init.body instanceof Uint8Array ? init.body : undefined;
    const body = typeof init.body === 'string' ? (JSON.parse(init.body) as Json) : {};
    if (typeof init.body === 'string') this.log.push(init.body);
    const headers = (init.headers as Record<string, string> | undefined) ?? {};
    const auth = headers.authorization;
    const token = auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
    if (url.pathname === '/api/v1/login/finish' && typeof init.body === 'string') this.loginFinishSizes.push(init.body.length);
    this.requests.push({ method, path: url.pathname, at: Date.now() });
    try {
      const result = await this.handle(method, url.pathname, url.searchParams, body, raw, token, headers['x-naisho-reauth']);
      if (result instanceof Response) return result;
      return result === undefined ? new Response(null, { status: 204 }) : json(200, result);
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: e.code });
      throw e;
    }
  };

  // ---- helpers for tests ----

  createInvite(admin = false): string {
    const secret = b64url(randomBytes(32));
    this.invites.set(secret, { inviteId: b64url(randomBytes(16)), expiresAt: Date.now() + 48 * 3600e3, used: false, admin });
    return `naisho-invite:${this.baseUrl}#${secret}`;
  }

  dropConnections(): void {
    for (const s of [...this.sockets]) s.serverClose();
  }

  /** Everything the server stores, serialised, for canary checks. */
  dump(): string {
    const parts: string[] = [];
    for (const r of this.routes.values()) for (const m of r.msgs) parts.push(Buffer.from(m.b).toString('latin1'));
    for (const b of this.blobs.values()) for (const c of b.chunks.values()) parts.push(Buffer.from(c).toString('latin1'));
    parts.push(JSON.stringify([...this.accounts.values()]), JSON.stringify([...this.ssk.values()]), JSON.stringify([...this.pools.values()].map((p) => [...p.devices.values()])));
    parts.push(...this.log);
    return parts.join('\n');
  }

  // ---- HTTP ----

  private session(token: string | undefined, scope: 'full' | 'any' = 'full'): Session {
    const s = token ? this.sessions.get(token) : undefined;
    if (!s) throw new HttpError(401, 'unauthorised');
    if (scope === 'full' && s.scope !== 'full') throw new HttpError(403, 'forbidden');
    return s;
  }

  private newSession(s: Session): string {
    const token = b64url(randomBytes(32));
    this.sessions.set(token, s);
    return token;
  }

  private loginHash(loginName: string): string {
    return b64url(na().crypto_generichash(32, utf8(`naisho/v1/login${loginName.toLowerCase()}`), null));
  }

  /** Sensitive endpoints need a fresh re-authentication token bound to the calling session (spec §4.4). */
  private requireReauth(token: string | undefined, reauth: string | undefined, consume: boolean): void {
    const r = reauth ? this.reauths.get(reauth) : undefined;
    if (!r || r.session !== token || r.expires < Date.now()) throw new HttpError(403, 'reauth-required');
    if (consume) this.reauths.delete(reauth!);
  }

  private async handle(method: string, path: string, q: URLSearchParams, body: Json, raw: Uint8Array | undefined, token?: string, reauth?: string): Promise<unknown> {
    const p = path.split('/').filter(Boolean).slice(2); // drop api/v1
    const route = `${method} /${p.map((x, i) => (i > 0 && x !== 'self' && /^(routes|pools|ssk|blobs|devices|invites|accounts|chunks|push)$/.test(p[i - 1]!) ? ':' : x)).join('/')}`;
    const arg = (i: number) => decodeURIComponent(p[i]!);
    switch (route) {
      case 'GET /instance':
        return {
          version: '0.1.0',
          retention: { messagesDays: this.settings.messageRetentionDays, attachmentsDays: this.settings.attachmentRetentionDays },
          maxFileBytes: this.settings.maxFileBytes,
          maxGroupMembers: this.settings.maxGroupMembers,
        };

      case 'POST /register/start': {
        const code = body.code as string;
        const inv = this.invites.get(code);
        if (!inv || inv.used || inv.expiresAt < Date.now()) throw new HttpError(400, 'invalid-code');
        const loginHash = this.loginHash(body.loginName as string);
        if ([...this.accounts.values()].some((a) => a.loginHash === loginHash)) throw new HttpError(409, 'login-name-taken');
        const accountId = b64url(randomBytes(16));
        const registrationId = b64url(randomBytes(16));
        this.registrations.set(registrationId, { code, loginHash, accountId, expires: Date.now() + 600e3 });
        const reqs = body.registrationRequests as [string, string];
        if (!Array.isArray(reqs) || reqs.length !== 2) throw new HttpError(400, 'bad-request');
        const registrationResponses = reqs.map((registrationRequest) => opaque.server.createRegistrationResponse({ serverSetup: this.serverSetup, userIdentifier: accountId, registrationRequest }).registrationResponse);
        return { registrationId, accountId, registrationResponses };
      }

      case 'POST /register/finish': {
        const reg = this.registrations.get(body.registrationId as string);
        if (!reg || reg.expires < Date.now()) throw new HttpError(400, 'invalid-registration');
        this.registrations.delete(body.registrationId as string);
        const inv = this.invites.get(reg.code);
        if (!inv || inv.used) throw new HttpError(400, 'invalid-code');
        inv.used = true;
        const recs = body.registrationRecords as [string, string];
        if (!Array.isArray(recs) || recs.length !== 2 || typeof recs[0] !== 'string' || typeof recs[1] !== 'string') throw new HttpError(400, 'bad-request');
        const acc: Account = { accountId: reg.accountId, loginHash: reg.loginHash, records: [recs[0], recs[1]], isAdmin: inv.admin, createdAt: Date.now(), disabled: false, quotaBytes: this.settings.defaultQuotaBytes, usageBytes: 0 };
        this.accounts.set(acc.accountId, acc);
        const deviceId = b64url(randomBytes(16));
        this.devices.set(deviceId, { deviceId, accountId: acc.accountId, publicKey: fromB64url(body.devicePublicKey as string), pending: false, wrap: fromB64url(body.wrappedMk as string), createdAt: Date.now() });
        const session = this.newSession({ accountId: acc.accountId, deviceId, scope: 'full', isAdmin: acc.isAdmin });
        return { accountId: acc.accountId, deviceId, session, isAdmin: acc.isAdmin };
      }

      case 'POST /login/start': {
        const loginHash = this.loginHash(body.loginName as string);
        const acc = [...this.accounts.values()].find((a) => a.loginHash === loginHash);
        const userIdentifier = acc?.accountId ?? b64url(na().crypto_generichash(16, utf8(loginHash), this.opaqueSlotKey));
        const reqs = body.startLoginRequests as [string, string];
        const states = [0, 1].map((slot) =>
          opaque.server.startLogin({ serverSetup: this.serverSetup, userIdentifier, registrationRecord: acc?.records[slot] ?? null, startLoginRequest: reqs[slot]! }),
        );
        const loginId = b64url(randomBytes(16));
        this.logins.set(loginId, { accountId: acc?.accountId ?? null, states: [states[0]!.serverLoginState, states[1]!.serverLoginState] });
        return { loginId, loginResponses: [states[0]!.loginResponse, states[1]!.loginResponse] };
      }

      case 'POST /login/finish': {
        const login = this.logins.get(body.loginId as string);
        this.logins.delete(body.loginId as string);
        const slot = body.slot as number;
        if (!login || !login.accountId || (slot !== 0 && slot !== 1)) throw new HttpError(401, 'login-failed');
        try {
          opaque.server.finishLogin({ serverLoginState: login.states[slot]!, finishLoginRequest: body.finishLoginRequest as string });
        } catch {
          throw new HttpError(401, 'login-failed');
        }
        const acc = this.accounts.get(login.accountId)!;
        if (!acc.records[slot]) throw new HttpError(401, 'login-failed');
        if (acc.disabled) throw new HttpError(401, 'login-failed');
        if (slot === 1) {
          this.jericho(acc.accountId);
          return { jericho: true };
        }
        if (body.reauth === true) {
          const s = token ? this.sessions.get(token) : undefined;
          if (!s || s.scope !== 'full' || s.accountId !== acc.accountId) throw new HttpError(401, 'unauthorised');
          const reauthToken = b64url(randomBytes(32));
          this.reauths.set(reauthToken, { session: token!, expires: Date.now() + 300e3 });
          return { reauthToken };
        }
        const dev = typeof body.deviceId === 'string' ? this.devices.get(body.deviceId) : undefined;
        if (dev && dev.accountId === acc.accountId && !dev.pending && typeof body.deviceSignature === 'string') {
          const ok = na().crypto_sign_verify_detached(fromB64url(body.deviceSignature), concat(utf8('naisho/v1/login'), fromB64url(body.loginId as string)), dev.publicKey);
          if (ok) {
            const session = this.newSession({ accountId: acc.accountId, deviceId: dev.deviceId, scope: 'full', isAdmin: acc.isAdmin });
            return { session, accountId: acc.accountId, deviceId: dev.deviceId, wrappedMk: b64url(dev.wrap!), isAdmin: acc.isAdmin };
          }
        }
        if (typeof body.devicePublicKey !== 'string') throw new HttpError(400, 'bad-request');
        const pendingDeviceId = b64url(randomBytes(16));
        this.devices.set(pendingDeviceId, { deviceId: pendingDeviceId, accountId: acc.accountId, publicKey: fromB64url(body.devicePublicKey), pending: true, createdAt: Date.now() });
        const session = this.newSession({ accountId: acc.accountId, deviceId: pendingDeviceId, scope: 'pending-device', isAdmin: acc.isAdmin });
        return { session, accountId: acc.accountId, pendingDeviceId };
      }

      case 'POST /logout':
        if (token) this.sessions.delete(token);
        return undefined;

      case 'POST /account/opaque/start': {
        const s = this.session(token);
        this.requireReauth(token, reauth, false);
        const { registrationResponse } = opaque.server.createRegistrationResponse({ serverSetup: this.serverSetup, userIdentifier: s.accountId, registrationRequest: body.registrationRequest as string });
        return { registrationResponse };
      }

      case 'POST /account/opaque/finish': {
        const s = this.session(token);
        this.requireReauth(token, reauth, true);
        const acc = this.accounts.get(s.accountId)!;
        const slot = body.slot as 0 | 1;
        if (slot === 0) {
          const rewraps = (body.rewraps as { deviceId: string; wrappedMk: string }[] | undefined) ?? [];
          const active = [...this.devices.values()].filter((d) => d.accountId === s.accountId && !d.pending);
          if (active.some((d) => !rewraps.find((r) => r.deviceId === d.deviceId))) throw new HttpError(400, 'rewraps-required');
          for (const r of rewraps) this.devices.get(r.deviceId)!.wrap = fromB64url(r.wrappedMk);
          for (const [t, other] of this.sessions) if (other.accountId === s.accountId && t !== token) this.sessions.delete(t);
        }
        acc.records[slot] = body.registrationRecord as string;
        return undefined;
      }

      case 'GET /account/wraps': {
        const s = this.session(token);
        return [...this.devices.values()].filter((d) => d.accountId === s.accountId && !d.pending).map((d) => ({ deviceId: d.deviceId, wrappedMk: b64url(d.wrap!) }));
      }

      case 'GET /account': {
        const s = this.session(token);
        const a = this.accounts.get(s.accountId)!;
        return { usageBytes: a.usageBytes, quotaBytes: a.quotaBytes };
      }

      case 'POST /account/jericho': {
        const s = this.session(token);
        this.requireReauth(token, reauth, true);
        this.jericho(s.accountId);
        return { jericho: true };
      }

      case 'GET /routes/:': {
        this.session(token, 'any');
        const after = Number(q.get('after') ?? 0);
        const r = this.routes.get(arg(1));
        // ≤ 500 messages and about 8 MiB per page (spec §5.1); clients page until an empty answer.
        const out: { s: number; k: string; b: string; at: number }[] = [];
        let bytes = 0;
        for (const m of r?.msgs ?? []) {
          if (m.s <= after) continue;
          if (out.length >= this.routePageMessages || (out.length && bytes + m.b.length > 8 << 20)) break;
          bytes += m.b.length;
          out.push({ s: m.s, k: m.k, b: b64url(m.b), at: m.at });
        }
        return out;
      }

      case 'POST /routes/:': {
        this.session(token, 'any');
        return { s: this.post(arg(1), body.k as string, fromB64url(body.b as string), body.x) };
      }

      case 'PUT /pools/:': {
        const s = this.session(token);
        const id = arg(1);
        const pool = this.pools.get(id);
        if (pool && pool.owner !== s.accountId) throw new HttpError(409, 'taken');
        if (!pool) this.pools.set(id, { owner: s.accountId, devices: new Map() });
        return undefined;
      }

      case 'POST /pools/:/keypackages': {
        const s = this.session(token);
        const pool = this.pools.get(arg(1));
        if (!pool || pool.owner !== s.accountId) throw new HttpError(403, 'forbidden');
        if (body.deviceId !== s.deviceId) throw new HttpError(403, 'forbidden');
        const entries = body.entries as string[];
        if (!Array.isArray(entries) || entries.length > 100 || typeof body.lastResort !== 'string' || 'keyPackages' in body || 'welcomeRoute' in body) throw new HttpError(400, 'bad-request');
        const entry = pool.devices.get(s.deviceId!) ?? { entries: [] };
        entry.entries.push(...entries);
        entry.entries.splice(0, Math.max(0, entry.entries.length - 100));
        entry.lastResort = body.lastResort;
        pool.devices.set(s.deviceId!, entry);
        return undefined;
      }

      case 'POST /pools/:/claim': {
        this.session(token);
        const pool = this.pools.get(arg(1));
        if (!pool) throw new HttpError(404, 'not-found');
        const out = [];
        for (const [deviceId, d] of pool.devices) {
          const dev = this.devices.get(deviceId);
          if (!dev || dev.pending) continue;
          const entry = d.entries.shift() ?? d.lastResort;
          if (entry) out.push({ deviceId, entry });
        }
        return out;
      }

      case 'PUT /ssk/:': {
        const s = this.session(token);
        const cur = this.ssk.get(arg(1));
        if (cur && cur.owner !== s.accountId) throw new HttpError(403, 'forbidden');
        this.ssk.set(arg(1), { owner: s.accountId, wrap: body.wrap as string });
        return undefined;
      }

      case 'GET /ssk/:': {
        this.session(token);
        const w = this.ssk.get(arg(1));
        if (!w) throw new HttpError(404, 'not-found');
        return { wrap: w.wrap };
      }

      case 'DELETE /ssk/:': {
        const s = this.session(token);
        const w = this.ssk.get(arg(1));
        if (!w) throw new HttpError(404, 'not-found');
        if (w.owner !== s.accountId) throw new HttpError(403, 'forbidden');
        this.deleteSsk(arg(1));
        return undefined;
      }

      case 'GET /devices': {
        const s = this.session(token);
        return [...this.devices.values()]
          .filter((d) => d.accountId === s.accountId)
          .map((d) => ({ deviceId: d.deviceId, publicKey: b64url(d.publicKey), state: d.pending ? 'pending' : 'active', createdAt: new Date(d.createdAt).toISOString() }));
      }

      case 'PUT /devices/self/wrap': {
        const s = this.session(token, 'any');
        const d = this.devices.get(s.deviceId!);
        if (!d || !d.pending) throw new HttpError(400, 'bad-request');
        d.wrap = fromB64url(body.wrappedMk as string);
        return undefined;
      }

      case 'POST /devices/:/approve': {
        const s = this.session(token);
        this.requireReauth(token, reauth, true);
        const d = this.devices.get(arg(1));
        if (!d || d.accountId !== s.accountId || !d.pending || !d.wrap) throw new HttpError(400, 'bad-request');
        d.pending = false;
        for (const sess of this.sessions.values()) if (sess.deviceId === d.deviceId) sess.scope = 'full';
        return undefined;
      }

      case 'DELETE /devices/:': {
        const s = this.session(token);
        this.requireReauth(token, reauth, true);
        const d = this.devices.get(arg(1));
        if (!d || d.accountId !== s.accountId) throw new HttpError(404, 'not-found');
        this.devices.delete(d.deviceId);
        for (const [t, sess] of this.sessions) if (sess.deviceId === d.deviceId) this.sessions.delete(t);
        for (const pool of this.pools.values()) pool.devices.delete(d.deviceId);
        return undefined;
      }

      case 'POST /blobs': {
        const s = this.session(token);
        const a = this.accounts.get(s.accountId)!;
        const size = body.size as number;
        if (body.x !== undefined && (!Number.isSafeInteger(body.x) || (body.x as number) < 60)) throw new HttpError(400, 'bad-request');
        if (size > this.settings.maxFileBytes * 1.2) throw new HttpError(413, 'too-large');
        if (a.usageBytes + size > a.quotaBytes) throw new HttpError(413, 'quota');
        a.usageBytes += size;
        const blobId = b64url(randomBytes(16));
        this.blobs.set(blobId, { owner: s.accountId, size, chunkSize: body.chunkSize as number, chunks: new Map(), complete: false, x: body.x as number | undefined });
        return { blobId };
      }

      case 'PUT /blobs/:/chunks/:': {
        const s = this.session(token);
        const b = this.blobs.get(arg(1));
        if (!b || b.owner !== s.accountId || b.complete || !raw || raw.length > b.chunkSize) throw new HttpError(400, 'bad-request');
        b.chunks.set(Number(arg(3)), raw.slice());
        return undefined;
      }

      case 'GET /blobs/:': {
        const s = this.session(token);
        const b = this.blobs.get(arg(1));
        if (!b || b.owner !== s.accountId) throw new HttpError(404, 'not-found');
        return { size: b.size, chunkSize: b.chunkSize, received: [...b.chunks.keys()].sort((x, y) => x - y), complete: b.complete };
      }

      case 'POST /blobs/:/complete': {
        const s = this.session(token);
        const b = this.blobs.get(arg(1));
        if (!b || b.owner !== s.accountId) throw new HttpError(404, 'not-found');
        const total = [...b.chunks.values()].reduce((n, c) => n + c.length, 0);
        if (total !== b.size) throw new HttpError(400, 'incomplete');
        b.complete = true;
        return undefined;
      }

      case 'GET /blobs/:/chunks/:': {
        this.session(token);
        const b = this.blobs.get(arg(1));
        const c = b?.complete ? b.chunks.get(Number(arg(3))) : undefined;
        if (!c) throw new HttpError(404, 'not-found');
        return new Response(c as BodyInit, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
      }

      case 'DELETE /blobs/:': {
        const s = this.session(token);
        const b = this.blobs.get(arg(1));
        if (!b || b.owner !== s.accountId) throw new HttpError(404, 'not-found');
        this.blobs.delete(arg(1));
        return undefined;
      }

      case 'POST /admin/invites': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        const code = this.createInvite();
        const secret = code.split('#')[1]!;
        const inv = this.invites.get(secret)!;
        return { inviteId: inv.inviteId, code, expiresAt: inv.expiresAt };
      }

      case 'DELETE /admin/invites/:': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        const hit = [...this.invites.entries()].find(([, i]) => i.inviteId === arg(2));
        if (!hit) throw new HttpError(404, 'not-found');
        this.invites.delete(hit[0]);
        return undefined;
      }

      case 'GET /admin/invites': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        return [...this.invites.values()].map((i) => ({ inviteId: i.inviteId, code: '', expiresAt: i.expiresAt, used: i.used }));
      }

      case 'GET /admin/settings': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        return this.settings;
      }

      case 'PUT /admin/settings': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        this.settings = { ...this.settings, ...(body as typeof this.settings) };
        return undefined;
      }

      case 'GET /admin/accounts': {
        const s = this.session(token);
        if (!s.isAdmin) throw new HttpError(403, 'forbidden');
        return [...this.accounts.values()].map((a) => ({
          accountId: a.accountId,
          createdAt: a.createdAt,
          usageBytes: a.usageBytes,
          quotaBytes: a.quotaBytes,
          disabled: a.disabled,
          isAdmin: a.isAdmin,
          devices: [...this.devices.values()].filter((d) => d.accountId === a.accountId).length,
        }));
      }

      // Push (additions spec A.4): registrations by SHA-256(wakeToken), never by account or device.
      case 'GET /push/:': {
        if (arg(1) !== 'vapid') throw new HttpError(404, 'not-found');
        return { publicKey: b64url(this.vapidPublicKey) };
      }
      case 'PUT /push/:': {
        this.session(token);
        const key = fromB64url(arg(1));
        if (key.length !== 32 || !['webpush', 'unifiedpush'].includes(body.kind as string) || typeof body.endpoint !== 'string') throw new HttpError(400, 'bad-request');
        for (const k of Object.keys(body)) if (!['kind', 'endpoint', 'p256dh', 'auth'].includes(k)) throw new HttpError(400, 'bad-request');
        this.pushRegistrations.set(wakeId(key), { kind: body.kind as string, endpoint: body.endpoint, p256dh: body.p256dh as string | undefined, auth: body.auth as string | undefined });
        return undefined;
      }
      case 'DELETE /push/:': {
        this.session(token);
        const key = fromB64url(arg(1));
        if (key.length !== 32) throw new HttpError(400, 'bad-request');
        this.pushRegistrations.delete(wakeId(key));
        return undefined;
      }
      case 'POST /push/:': {
        this.session(token);
        if (arg(1) !== 'wake') throw new HttpError(404, 'not-found');
        const tokens = body.tokens;
        if (!Array.isArray(tokens) || tokens.length > 64 || tokens.some((t) => typeof t !== 'string' || fromB64url(t).length !== 32)) throw new HttpError(400, 'bad-request');
        this.wakeCalls.push(tokens as string[]);
        for (const t of tokens as string[]) {
          const reg = this.pushRegistrations.get(b64url(na().crypto_hash_sha256(fromB64url(t))));
          if (reg) this.pushed.push(reg.endpoint);
        }
        return undefined;
      }

      default:
        throw new HttpError(404, 'not-found');
    }
  }

  jericho(accountId: string): void {
    this.accounts.delete(accountId);
    for (const [id, d] of this.devices) if (d.accountId === accountId) this.devices.delete(id);
    for (const [t, s] of this.sessions) if (s.accountId === accountId) this.sessions.delete(t);
    for (const [id, w] of this.ssk) if (w.owner === accountId) this.deleteSsk(id);
    for (const [id, p] of this.pools) if (p.owner === accountId) this.pools.delete(id);
    for (const [id, b] of this.blobs) if (b.owner === accountId) this.blobs.delete(id);
  }

  private deleteSsk(wrapId: string): void {
    this.ssk.delete(wrapId);
    for (const sock of this.sockets) if (sock.watched.has(wrapId)) sock.deliver({ t: 'revoked', w: fromB64url(wrapId) });
  }

  /** Stores a message on a route; throws `epoch-closed` after the route's commit. Returns the seq. */
  post(route: string, k: string, b: Uint8Array, x?: unknown): number {
    if (!['app', 'commit', 'welcome', 'signal'].includes(k)) throw new HttpError(400, 'bad-request');
    if (x !== undefined && (!Number.isSafeInteger(x) || (x as number) < 60)) throw new HttpError(400, 'bad-request');
    if (b.length > 256 * 1024 + 1024) throw new HttpError(413, 'too-large');
    const r = this.routes.get(route) ?? { msgs: [], committed: false, seq: 0 };
    this.routes.set(route, r);
    if ((k === 'app' || k === 'commit') && r.committed) throw new HttpError(409, 'epoch-closed');
    if (k === 'commit') r.committed = true;
    const m: RouteMsg = { s: ++r.seq, k, b: b.slice(), at: Date.now(), x: x as number | undefined };
    r.msgs.push(m);
    for (const sock of this.sockets) if (sock.routes.has(route)) sock.deliver({ t: 'msg', r: fromB64url(route), s: m.s, k, b: m.b, at: m.at });
    return m.s;
  }

  onFrame(sock: FakeSocket, f: Record<string, unknown>): void {
    if (!sock.session) {
      const s = f.t === 'auth' && typeof f.session === 'string' ? this.sessions.get(f.session) : undefined;
      if (!s) return sock.serverClose();
      sock.session = f.session as string;
      sock.deliver({ t: 'ok', now: Date.now() + this.clockOffsetMs, retention: { messagesDays: this.settings.messageRetentionDays, attachmentsDays: this.settings.attachmentRetentionDays } });
      return;
    }
    if (!this.sessions.has(sock.session)) return sock.serverClose();
    switch (f.t) {
      case 'sub':
        for (const { r: rb, after } of f.routes as { r: Uint8Array; after: number }[]) {
          const r = b64url(rb);
          sock.routes.add(r);
          for (const m of this.routes.get(r)?.msgs ?? []) if (m.s > after) sock.deliver({ t: 'msg', r: rb, s: m.s, k: m.k, b: m.b, at: m.at });
        }
        break;
      case 'unsub':
        for (const r of f.routes as Uint8Array[]) sock.routes.delete(b64url(r));
        break;
      case 'watch':
        for (const w of f.wraps as Uint8Array[]) sock.watched.add(b64url(w));
        break;
      case 'pub':
        try {
          const seq = this.post(b64url(f.r as Uint8Array), f.k as string, f.b as Uint8Array, f.x);
          if (this.dropNextAck === f.k) {
            // Malicious or unlucky: stored, but the connection dies before the ack.
            this.dropNextAck = undefined;
            sock.serverClose();
            break;
          }
          sock.deliver({ t: 'ack', id: f.id, s: seq });
        } catch (e) {
          sock.deliver({ t: 'nack', id: f.id, e: e instanceof HttpError ? e.code : 'bad-request' });
        }
        break;
      case 'ping':
        sock.deliver({ t: 'pong' });
        break;
    }
  }
}

class FakeSocket implements WebSocketLike {
  binaryType = 'arraybuffer';
  readyState = 0;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  session: string | undefined;
  readonly routes = new Set<string>();
  readonly watched = new Set<string>();

  constructor(
    private readonly server: FakeServer,
    readonly url: string,
  ) {
    if (!url.startsWith('wss://naisho.test/api/v1/ws')) throw new Error('bad url');
    server.sockets.add(this);
    server.requests.push({ method: 'WS', path: '/api/v1/ws', at: Date.now() });
    setTimeout(() => {
      if (this.readyState !== 0) return;
      this.readyState = 1;
      this.onopen?.({});
    }, 0);
  }

  send(data: Uint8Array): void {
    if (this.readyState !== 1) return;
    const f = decode(data) as Record<string, unknown>;
    setTimeout(() => this.readyState === 1 && this.server.onFrame(this, f), 0);
  }

  deliver(frame: Record<string, unknown>): void {
    const data = encode(frame);
    setTimeout(() => this.readyState === 1 && this.onmessage?.({ data: data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) }), 0);
  }

  close(): void {
    this.serverClose();
  }

  serverClose(): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.server.sockets.delete(this);
    setTimeout(() => this.onclose?.({}), 0);
  }
}
