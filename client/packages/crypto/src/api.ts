// SPDX-License-Identifier: AGPL-3.0-or-later
//
// HTTP client for every endpoint of the spec. JSON bodies; binary as base64url strings.

import { type Bytes, b64url, fromB64url } from './bytes.js';
import type { AdminSettings, InstanceInfo } from './facade.js';
import { randomBytes } from './sodium.js';

/** Every `login/finish` body is exactly this long (both slots, reauthentication too), so its size names no slot. */
export const LOGIN_FINISH_SIZE = 1024;

/**
 * Serialises `obj` with a trailing `pad` field (canonical base64url of random bytes) so the JSON text is exactly
 * `size` characters. Base64url cannot have a length of 4k+1, so in that case one space after the opening brace
 * takes up the odd character.
 */
export function padJson(obj: Record<string, unknown>, size: number): string {
  const base = JSON.stringify({ ...obj, pad: '' });
  let n = size - base.length;
  if (n < 0) throw new Error('api: body too large to pad');
  let lead = '';
  if (n % 4 === 1) {
    lead = ' ';
    n -= 1;
  }
  const bytes = Math.floor(n / 4) * 3 + (n % 4 === 2 ? 1 : n % 4 === 3 ? 2 : 0);
  const pad = b64url(randomBytes(bytes));
  return `{${lead}${base.slice(1, -2)}${pad}"}`;
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`api: ${status} ${code}`);
  }
}

export interface LoginFinishResult {
  session?: string;
  accountId?: string;
  deviceId?: string;
  wrappedMk?: string;
  isAdmin?: boolean;
  pendingDeviceId?: string;
  jericho?: boolean;
  reauthToken?: string;
}

/** A claimed pool entry: AEAD(poolKey, { keyPackage, welcomeRoute }), opened by the caller. */
export interface ClaimedEntry {
  deviceId: string;
  entry: Bytes;
}

export interface RouteMessage {
  s: number;
  k: string;
  b: Bytes;
  at: number;
}

export interface ServerDevice {
  deviceId: string;
  createdAt: number;
  pending: boolean;
  devicePublicKey: Bytes;
}

export const toTime = (v: unknown): number => (typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : 0);

export class Api {
  token: string | undefined;

  constructor(
    readonly base: string,
    private readonly fetchFn: FetchFn = (i, init) => fetch(i, init),
  ) {}

  private async call<T>(method: string, path: string, body?: unknown, raw?: Bytes, extra?: { reauth?: string; json?: string }): Promise<T> {
    const headers: Record<string, string> = {};
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (extra?.reauth) headers['x-naisho-reauth'] = extra.reauth;
    let payload: BodyInit | undefined;
    if (raw) {
      headers['content-type'] = 'application/octet-stream';
      payload = raw as BodyInit;
    } else if (extra?.json !== undefined) {
      headers['content-type'] = 'application/json';
      payload = extra.json;
    } else if (body !== undefined) {
      headers['content-type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await this.fetchFn(this.base + path, { method, headers, body: payload, credentials: 'omit', redirect: 'error', cache: 'no-store' });
    if (!res.ok) {
      let code = 'error';
      try {
        const j = (await res.json()) as { error?: string };
        if (typeof j.error === 'string') code = j.error;
      } catch {
        // no JSON body
      }
      throw new ApiError(res.status, code);
    }
    if (res.status === 204) return undefined as T;
    const type = res.headers.get('content-type') ?? '';
    if (type.includes('application/json')) return (await res.json()) as T;
    if (type.includes('application/octet-stream')) return new Uint8Array(await res.arrayBuffer()) as T;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  async instance(): Promise<InstanceInfo> {
    const r = await this.call<{ version: string; retention: { messagesDays: number; attachmentsDays: number }; maxFileBytes: number; maxGroupMembers: number }>('GET', '/api/v1/instance');
    return { version: r.version, retention: r.retention, limits: { maxFileBytes: r.maxFileBytes, maxGroupMembers: r.maxGroupMembers } };
  }

  /** Both OPAQUE slots are always registered (slot 1 with a discarded random password when no duress is set). */
  registerStart(code: string, loginName: string, registrationRequests: [string, string]) {
    return this.call<{ registrationId: string; accountId: string; registrationResponses: [string, string] }>('POST', '/api/v1/register/start', { code, loginName, registrationRequests });
  }

  registerFinish(registrationId: string, registrationRecords: [string, string], devicePublicKey: Bytes, wrappedMk: Bytes) {
    return this.call<{ accountId: string; deviceId: string; session: string; isAdmin?: boolean }>('POST', '/api/v1/register/finish', {
      registrationId,
      registrationRecords,
      devicePublicKey: b64url(devicePublicKey),
      wrappedMk: b64url(wrappedMk),
    });
  }

  loginStart(loginName: string, startLoginRequests: [string, string]) {
    return this.call<{ loginId: string; loginResponses: [string, string] }>('POST', '/api/v1/login/start', { loginName, startLoginRequests });
  }

  /** The body is padded to LOGIN_FINISH_SIZE, so a duress (slot 1) finish has the size of a normal one. */
  loginFinish(body: { loginId: string; slot: 0 | 1; finishLoginRequest: string; deviceId?: string; deviceSignature?: Bytes; devicePublicKey?: Bytes; reauth?: true }) {
    const json = padJson(
      {
        ...body,
        deviceSignature: body.deviceSignature && b64url(body.deviceSignature),
        devicePublicKey: body.devicePublicKey && b64url(body.devicePublicKey),
      },
      LOGIN_FINISH_SIZE,
    );
    return this.call<LoginFinishResult>('POST', '/api/v1/login/finish', undefined, undefined, { json });
  }

  logout() {
    return this.call<void>('POST', '/api/v1/logout');
  }

  opaqueStart(slot: 0 | 1, registrationRequest: string, reauth: string) {
    return this.call<{ registrationResponse: string }>('POST', '/api/v1/account/opaque/start', { slot, registrationRequest }, undefined, { reauth });
  }

  opaqueFinish(slot: 0 | 1, registrationRecord: string, reauth: string, rewraps?: { deviceId: string; wrappedMk: Bytes }[]) {
    return this.call<void>(
      'POST',
      '/api/v1/account/opaque/finish',
      { slot, registrationRecord, rewraps: rewraps?.map((r) => ({ deviceId: r.deviceId, wrappedMk: b64url(r.wrappedMk) })) },
      undefined,
      { reauth },
    );
  }

  async wraps(): Promise<{ deviceId: string; wrappedMk: Bytes }[]> {
    const r = await this.call<{ deviceId: string; wrappedMk: string }[]>('GET', '/api/v1/account/wraps');
    return r.map((w) => ({ deviceId: w.deviceId, wrappedMk: fromB64url(w.wrappedMk) }));
  }

  account() {
    return this.call<{ usageBytes: number; quotaBytes: number }>('GET', '/api/v1/account');
  }

  jericho(reauth: string) {
    return this.call<{ jericho: true }>('POST', '/api/v1/account/jericho', undefined, undefined, { reauth });
  }

  // Routes (HTTP fallback of the WebSocket)

  async getRoute(route: Bytes, after: number): Promise<RouteMessage[]> {
    const r = await this.call<{ s: number; k: string; b: string; at: unknown }[]>('GET', `/api/v1/routes/${b64url(route)}?after=${after}`);
    return r.map((m) => ({ s: m.s, k: m.k, b: fromB64url(m.b), at: toTime(m.at) }));
  }

  postRoute(route: Bytes, k: string, b: Bytes) {
    return this.call<{ s: number }>('POST', `/api/v1/routes/${b64url(route)}`, { k, b: b64url(b) });
  }

  // Push with content-free wake tokens (additions spec A.4)

  vapid() {
    return this.call<{ publicKey: string }>('GET', '/api/v1/push/vapid');
  }

  /** Registers (or renews, replacing it whole) the push endpoint under this device's private push key. */
  putPush(pushKey: Bytes, reg: { kind: string; endpoint: string; p256dh?: Bytes; auth?: Bytes }) {
    return this.call<void>('PUT', `/api/v1/push/${b64url(pushKey)}`, {
      kind: reg.kind,
      endpoint: reg.endpoint,
      p256dh: reg.p256dh && b64url(reg.p256dh),
      auth: reg.auth && b64url(reg.auth),
    });
  }

  deletePush(pushKey: Bytes) {
    return this.call<void>('DELETE', `/api/v1/push/${b64url(pushKey)}`);
  }

  /** Wakes the devices behind these tokens; the server answers 204 whatever it does with them. */
  wake(tokens: Bytes[]) {
    return this.call<void>('POST', '/api/v1/push/wake', { tokens: tokens.map(b64url) });
  }

  // KeyPackage pools

  claimPool(poolId: Bytes) {
    return this.call<void>('PUT', `/api/v1/pools/${b64url(poolId)}`);
  }

  /** Entries are sealed under the pool key: the server never sees KeyPackages or welcome routes. */
  uploadKeyPackages(poolId: Bytes, deviceId: string, entries: Bytes[], lastResort: Bytes) {
    return this.call<void>('POST', `/api/v1/pools/${b64url(poolId)}/keypackages`, {
      deviceId,
      entries: entries.map(b64url),
      lastResort: b64url(lastResort),
    });
  }

  async claimKeyPackages(poolId: Bytes): Promise<ClaimedEntry[]> {
    const r = await this.call<{ deviceId: string; entry: string }[]>('POST', `/api/v1/pools/${b64url(poolId)}/claim`);
    return r.map((k) => ({ deviceId: k.deviceId, entry: fromB64url(k.entry) }));
  }

  // SSK wraps

  putSsk(wrapId: Bytes, wrap: Bytes) {
    return this.call<void>('PUT', `/api/v1/ssk/${b64url(wrapId)}`, { wrap: b64url(wrap) });
  }

  async getSsk(wrapId: Bytes): Promise<Bytes | null> {
    try {
      const r = await this.call<{ wrap: string }>('GET', `/api/v1/ssk/${b64url(wrapId)}`);
      return fromB64url(r.wrap);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }

  deleteSsk(wrapId: Bytes) {
    return this.call<void>('DELETE', `/api/v1/ssk/${b64url(wrapId)}`);
  }

  // Devices

  async devices(): Promise<ServerDevice[]> {
    const r = await this.call<{ deviceId: string; publicKey: string; state: 'active' | 'pending'; createdAt: unknown }[]>('GET', '/api/v1/devices');
    return r.map((d) => ({ deviceId: d.deviceId, createdAt: toTime(d.createdAt), pending: d.state !== 'active', devicePublicKey: fromB64url(d.publicKey) }));
  }

  putOwnWrap(wrappedMk: Bytes) {
    return this.call<void>('PUT', '/api/v1/devices/self/wrap', { wrappedMk: b64url(wrappedMk) });
  }

  approveDevice(deviceId: string, reauth: string) {
    return this.call<void>('POST', `/api/v1/devices/${encodeURIComponent(deviceId)}/approve`, undefined, undefined, { reauth });
  }

  deleteDevice(deviceId: string, reauth: string) {
    return this.call<void>('DELETE', `/api/v1/devices/${encodeURIComponent(deviceId)}`, undefined, undefined, { reauth });
  }

  // Blobs

  /** `x`: the server deletes the blob after this many seconds (≥ 60; additions spec C). */
  createBlob(size: number, chunkSize: number, x?: number) {
    return this.call<{ blobId: string }>('POST', '/api/v1/blobs', x === undefined ? { size, chunkSize } : { size, chunkSize, x });
  }

  putBlobChunk(blobId: string, n: number, data: Bytes) {
    return this.call<void>('PUT', `/api/v1/blobs/${encodeURIComponent(blobId)}/chunks/${n}`, undefined, data);
  }

  blobStatus(blobId: string) {
    return this.call<{ size: number; chunkSize: number; received: number[]; complete: boolean }>('GET', `/api/v1/blobs/${encodeURIComponent(blobId)}`);
  }

  completeBlob(blobId: string) {
    return this.call<void>('POST', `/api/v1/blobs/${encodeURIComponent(blobId)}/complete`);
  }

  getBlobChunk(blobId: string, n: number) {
    return this.call<Bytes>('GET', `/api/v1/blobs/${encodeURIComponent(blobId)}/chunks/${n}`);
  }

  deleteBlob(blobId: string) {
    return this.call<void>('DELETE', `/api/v1/blobs/${encodeURIComponent(blobId)}`);
  }

  // Admin

  createInvite(expiresHours?: number) {
    return this.call<{ inviteId: string; code: string; expiresAt: unknown }>('POST', '/api/v1/admin/invites', expiresHours === undefined ? {} : { expiresHours });
  }

  invites() {
    return this.call<{ inviteId: string; code?: string; expiresAt: unknown; used: boolean }[]>('GET', '/api/v1/admin/invites');
  }

  revokeInvite(inviteId: string) {
    return this.call<void>('DELETE', `/api/v1/admin/invites/${encodeURIComponent(inviteId)}`);
  }

  adminAccounts() {
    return this.call<{ accountId: string; createdAt: unknown; usageBytes: number; quotaBytes: number; disabled: boolean; isAdmin: boolean; devices: number }[]>('GET', '/api/v1/admin/accounts');
  }

  updateAccount(accountId: string, change: { disabled?: boolean; quotaBytes?: number }) {
    return this.call<void>('PATCH', `/api/v1/admin/accounts/${encodeURIComponent(accountId)}`, change);
  }

  deleteAccount(accountId: string) {
    return this.call<void>('DELETE', `/api/v1/admin/accounts/${encodeURIComponent(accountId)}`);
  }

  adminSettings() {
    return this.call<AdminSettings>('GET', '/api/v1/admin/settings');
  }

  updateAdminSettings(settings: AdminSettings) {
    return this.call<void>('PUT', '/api/v1/admin/settings', settings);
  }
}
