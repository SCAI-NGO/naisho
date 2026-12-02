// SPDX-License-Identifier: AGPL-3.0-or-later
//
// HTTP client for every endpoint of the spec. JSON bodies; binary as base64url strings.

import { type Bytes, b64url, fromB64url } from './bytes.js';
import type { AdminSettings, InstanceInfo } from './facade.js';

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
}

export interface ClaimedKeyPackage {
  deviceId: string;
  welcomeRoute: Bytes;
  keyPackage: Bytes;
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

  private async call<T>(method: string, path: string, body?: unknown, raw?: Bytes): Promise<T> {
    const headers: Record<string, string> = {};
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    let payload: BodyInit | undefined;
    if (raw) {
      headers['content-type'] = 'application/octet-stream';
      payload = raw as BodyInit;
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

  registerStart(code: string, loginName: string, registrationRequest: string) {
    return this.call<{ registrationId: string; accountId: string; registrationResponse: string }>('POST', '/api/v1/register/start', { code, loginName, registrationRequest });
  }

  registerFinish(registrationId: string, registrationRecord: string, devicePublicKey: Bytes, wrappedMk: Bytes) {
    return this.call<{ accountId: string; deviceId: string; session: string; isAdmin?: boolean }>('POST', '/api/v1/register/finish', {
      registrationId,
      registrationRecord,
      devicePublicKey: b64url(devicePublicKey),
      wrappedMk: b64url(wrappedMk),
    });
  }

  loginStart(loginName: string, startLoginRequests: [string, string]) {
    return this.call<{ loginId: string; loginResponses: [string, string] }>('POST', '/api/v1/login/start', { loginName, startLoginRequests });
  }

  loginFinish(body: { loginId: string; slot: 0 | 1; finishLoginRequest: string; deviceId?: string; deviceSignature?: Bytes; devicePublicKey?: Bytes }) {
    return this.call<LoginFinishResult>('POST', '/api/v1/login/finish', {
      ...body,
      deviceSignature: body.deviceSignature && b64url(body.deviceSignature),
      devicePublicKey: body.devicePublicKey && b64url(body.devicePublicKey),
    });
  }

  logout() {
    return this.call<void>('POST', '/api/v1/logout');
  }

  opaqueStart(slot: 0 | 1, registrationRequest: string) {
    return this.call<{ registrationResponse: string }>('POST', '/api/v1/account/opaque/start', { slot, registrationRequest });
  }

  opaqueFinish(slot: 0 | 1, registrationRecord: string, rewraps?: { deviceId: string; wrappedMk: Bytes }[]) {
    return this.call<void>('POST', '/api/v1/account/opaque/finish', {
      slot,
      registrationRecord,
      rewraps: rewraps?.map((r) => ({ deviceId: r.deviceId, wrappedMk: b64url(r.wrappedMk) })),
    });
  }

  async wraps(): Promise<{ deviceId: string; wrappedMk: Bytes }[]> {
    const r = await this.call<{ deviceId: string; wrappedMk: string }[]>('GET', '/api/v1/account/wraps');
    return r.map((w) => ({ deviceId: w.deviceId, wrappedMk: fromB64url(w.wrappedMk) }));
  }

  deleteDuress() {
    return this.call<void>('DELETE', '/api/v1/account/opaque/1');
  }

  account() {
    return this.call<{ usageBytes: number; quotaBytes: number }>('GET', '/api/v1/account');
  }

  jericho() {
    return this.call<{ jericho: true }>('POST', '/api/v1/account/jericho');
  }

  // Routes (HTTP fallback of the WebSocket)

  async getRoute(route: Bytes, after: number): Promise<RouteMessage[]> {
    const r = await this.call<{ s: number; k: string; b: string; at: unknown }[]>('GET', `/api/v1/routes/${b64url(route)}?after=${after}`);
    return r.map((m) => ({ s: m.s, k: m.k, b: fromB64url(m.b), at: toTime(m.at) }));
  }

  postRoute(route: Bytes, k: string, b: Bytes) {
    return this.call<{ s: number }>('POST', `/api/v1/routes/${b64url(route)}`, { k, b: b64url(b) });
  }

  putPush(endpoint: string, routes: Bytes[]) {
    return this.call<void>('PUT', '/api/v1/devices/self/push', { endpoint, routes: routes.map(b64url) });
  }

  deletePush() {
    return this.call<void>('DELETE', '/api/v1/devices/self/push');
  }

  // KeyPackage pools

  claimPool(poolId: Bytes) {
    return this.call<void>('PUT', `/api/v1/pools/${b64url(poolId)}`);
  }

  uploadKeyPackages(poolId: Bytes, deviceId: string, welcomeRoute: Bytes, keyPackages: Bytes[]) {
    return this.call<void>('POST', `/api/v1/pools/${b64url(poolId)}/keypackages`, {
      deviceId,
      welcomeRoute: b64url(welcomeRoute),
      keyPackages: keyPackages.map(b64url),
    });
  }

  async claimKeyPackages(poolId: Bytes): Promise<ClaimedKeyPackage[]> {
    const r = await this.call<{ deviceId: string; welcomeRoute: string; keyPackage: string }[]>('POST', `/api/v1/pools/${b64url(poolId)}/claim`);
    return r.map((k) => ({ deviceId: k.deviceId, welcomeRoute: fromB64url(k.welcomeRoute), keyPackage: fromB64url(k.keyPackage) }));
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

  approveDevice(deviceId: string) {
    return this.call<void>('POST', `/api/v1/devices/${encodeURIComponent(deviceId)}/approve`);
  }

  deleteDevice(deviceId: string) {
    return this.call<void>('DELETE', `/api/v1/devices/${encodeURIComponent(deviceId)}`);
  }

  // Blobs

  createBlob(size: number, chunkSize: number) {
    return this.call<{ blobId: string }>('POST', '/api/v1/blobs', { size, chunkSize });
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
