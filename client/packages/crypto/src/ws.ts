// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Realtime connection (spec §5.1): binary MessagePack frames, the session as the first frame, reconnect with
// exponential backoff and jitter, and resubscription from the caller's current cursors after every reconnect.
// Route ids and SSK wrap ids travel as MessagePack binary (32 bytes); this class speaks base64url strings to its
// callers, the same text as in HTTP paths.

import { decode, encode } from '@msgpack/msgpack';
import { b64url, fromB64url } from './bytes.js';

export interface WebSocketLike {
  binaryType: string;
  readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: Uint8Array): void;
  close(): void;
}

export type WebSocketCtor = new (url: string) => WebSocketLike;

export class PublishError extends Error {
  constructor(readonly code: string) {
    super(`publish: ${code}`);
  }
}

export interface SocketHandlers {
  onMessage(route: string, seq: number, kind: string, body: Uint8Array, at: number): void;
  onRevoked(wrapId: string): void;
  /** `serverNow`: the server's clock at login (ms since the epoch), when it said. */
  onConnection(online: boolean, retention?: { messagesDays: number; attachmentsDays: number }, serverNow?: number): void;
  /** Current cursor of a subscribed route (the seq after which the server should resend). */
  cursor(route: string): number;
}

type Frame = Record<string, unknown> & { t: string };

export class RouteSocket {
  private ws: WebSocketLike | undefined;
  private online = false;
  private closed = false;
  private attempt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private nextId = 1;
  private readonly routes = new Set<string>();
  private readonly watched = new Set<string>();
  private readonly pending = new Map<number, { resolve: (s: number) => void; reject: (e: Error) => void }>();
  private readonly waiters: (() => void)[] = [];

  constructor(
    private readonly url: string,
    private readonly session: () => string | undefined,
    private readonly Ctor: WebSocketCtor,
    private readonly handlers: SocketHandlers,
  ) {
    this.connect();
  }

  get isOnline(): boolean {
    return this.online;
  }

  private connect(): void {
    if (this.closed) return;
    const ws = new this.Ctor(this.url);
    this.ws = ws;
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      const session = this.session();
      if (!session) return ws.close();
      this.send({ t: 'auth', session });
    };
    ws.onmessage = (ev) => this.receive(ev.data);
    ws.onerror = () => undefined;
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = undefined;
      const was = this.online;
      this.online = false;
      for (const p of this.pending.values()) p.reject(new PublishError('disconnected'));
      this.pending.clear();
      if (was) this.handlers.onConnection(false);
      if (this.closed) return;
      const delay = Math.min(30_000, 500 * 2 ** this.attempt++) * (0.5 + Math.random() / 2);
      this.timer = setTimeout(() => this.connect(), delay);
    };
  }

  private send(frame: Frame): void {
    this.ws?.send(encode(frame, { ignoreUndefined: true }));
  }

  private receive(data: unknown): void {
    let f: Frame;
    try {
      const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : (data as Uint8Array);
      f = decode(bytes) as Frame;
      if (!f || typeof f !== 'object' || typeof f.t !== 'string') return;
    } catch {
      return;
    }
    switch (f.t) {
      case 'ok': {
        this.online = true;
        this.attempt = 0;
        if (this.routes.size) this.sendSub([...this.routes]);
        if (this.watched.size) this.sendWatch([...this.watched]);
        const retention = f.retention as { messagesDays: number; attachmentsDays: number } | undefined;
        this.handlers.onConnection(true, retention, Number.isSafeInteger(f.now) ? (f.now as number) : undefined);
        for (const w of this.waiters.splice(0)) w();
        break;
      }
      case 'msg': {
        const r = f.r instanceof Uint8Array ? b64url(f.r) : undefined;
        if (r && typeof f.s === 'number' && typeof f.k === 'string' && f.b instanceof Uint8Array && this.routes.has(r)) {
          this.handlers.onMessage(r, f.s, f.k, f.b, typeof f.at === 'number' ? f.at : Date.now());
        }
        break;
      }
      case 'ack':
      case 'nack': {
        const p = this.pending.get(f.id as number);
        if (!p) break;
        this.pending.delete(f.id as number);
        if (f.t === 'ack') p.resolve(f.s as number);
        else p.reject(new PublishError(typeof f.e === 'string' ? f.e : 'bad-request'));
        break;
      }
      case 'revoked':
        if (f.w instanceof Uint8Array) this.handlers.onRevoked(b64url(f.w));
        break;
    }
  }

  subscribe(routes: string[]): void {
    const fresh = routes.filter((r) => !this.routes.has(r));
    for (const r of fresh) this.routes.add(r);
    if (this.online && fresh.length) this.sendSub(fresh);
  }

  private sendSub(routes: string[]): void {
    // The server takes at most 1000 entries per frame.
    for (let i = 0; i < routes.length; i += 500) {
      this.send({ t: 'sub', routes: routes.slice(i, i + 500).map((r) => ({ r: fromB64url(r), after: this.handlers.cursor(r) })) });
    }
  }

  unsubscribe(routes: string[]): void {
    const gone = routes.filter((r) => this.routes.delete(r));
    if (this.online) for (let i = 0; i < gone.length; i += 500) this.send({ t: 'unsub', routes: gone.slice(i, i + 500).map(fromB64url) });
  }

  watch(wrapIds: string[]): void {
    const fresh = wrapIds.filter((w) => !this.watched.has(w));
    for (const w of fresh) this.watched.add(w);
    if (this.online && fresh.length) this.sendWatch(fresh);
  }

  private sendWatch(wraps: string[]): void {
    for (let i = 0; i < wraps.length; i += 500) this.send({ t: 'watch', wraps: wraps.slice(i, i + 500).map(fromB64url) });
  }

  /** Waits for an authenticated connection (or fails after `timeoutMs`). */
  whenOnline(timeoutMs = 15_000): Promise<void> {
    if (this.online) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new PublishError('offline')), timeoutMs);
      this.waiters.push(() => {
        clearTimeout(t);
        resolve();
      });
    });
  }

  /** `x`: ask the server to delete the message after this many seconds (≥ 60; additions spec C). */
  async publish(route: string, kind: string, body: Uint8Array, x?: number): Promise<number> {
    await this.whenOnline();
    // A socket that is closing but has not told us yet would swallow the frame.
    if (this.ws?.readyState !== 1) throw new PublishError('disconnected');
    const id = this.nextId++;
    return new Promise<number>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.send({ t: 'pub', id, r: fromB64url(route), k: kind, b: body, x });
    });
  }

  close(): void {
    this.closed = true;
    clearTimeout(this.timer);
    const ws = this.ws;
    this.ws = undefined;
    this.online = false;
    for (const p of this.pending.values()) p.reject(new PublishError('disconnected'));
    this.pending.clear();
    ws?.close();
  }
}
