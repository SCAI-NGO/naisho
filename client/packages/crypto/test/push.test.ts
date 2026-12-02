// SPDX-License-Identifier: AGPL-3.0-or-later
// Push with content-free wake tokens (additions spec A.4): the push module on its own, then through the client
// against the fake server.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { b64url } from '../src/bytes.js';
import { openDeviceList, signDeviceList } from '../src/devicelist.js';
import type { Naisho } from '../src/facade.js';
import { createNaisho } from '../src/naisho.js';
import { type PushApi, type PushHost, PushWake, ROTATE_MS, bounded, deviceKey, loadRegistration, parseRegistration, pushTiming, wakeTokenOf } from '../src/push.js';
import { na, randomBytes } from '../src/sodium.js';
import { FakeServer } from './fake-server.js';
import { MemorySecureStore, registered, sleep, trust, until } from './helpers.js';

const ENDPOINT = 'https://push.example.org/send/abc';
const reg = (endpoint = ENDPOINT) => ({ kind: 'webpush' as const, endpoint, p256dh: new Uint8Array([4, ...randomBytes(64)]), auth: randomBytes(16) });

function fakeApi() {
  const calls: { op: 'put' | 'delete' | 'wake'; key?: string; tokens?: string[] }[] = [];
  const api: PushApi = {
    putPush: async (key) => void calls.push({ op: 'put', key: b64url(key) }),
    deletePush: async (key) => void calls.push({ op: 'delete', key: b64url(key) }),
    wake: async (tokens) => void calls.push({ op: 'wake', tokens: tokens.map(b64url) }),
  };
  return { api, calls };
}

function fakeHost(groups: string[] = ['g1', 'g2'], members: Record<string, string[]> = {}) {
  const announced: { gid: string; token: string }[] = [];
  const host: PushHost = {
    groups: () => groups,
    announce: async (gid, token) => void announced.push({ gid, token: b64url(token) }),
    othersIn: (gid) => members[gid] ?? [],
  };
  return { host, announced };
}

const identity = () => {
  const kp = na().crypto_sign_keypair();
  return { pk: kp.publicKey, sk: kp.privateKey };
};

afterEach(() => {
  vi.useRealTimers();
});

describe('push module', () => {
  it('accepts only subscriptions the server would take', () => {
    expect(parseRegistration(reg())).toMatchObject({ kind: 'webpush', endpoint: ENDPOINT });
    expect(parseRegistration({ kind: 'unifiedpush', endpoint: 'https://up.example.org/x' })).toEqual({ kind: 'unifiedpush', endpoint: 'https://up.example.org/x' });
    expect(parseRegistration({ kind: 'webpush', endpoint: 'http://push.example.org/x' })).toBeNull();
    expect(parseRegistration({ kind: 'webpush', endpoint: 'https://u:p@push.example.org/x' })).toBeNull();
    expect(parseRegistration({ kind: 'webpush', endpoint: 'https://push.example.org:8443/x' })).toBeNull();
    expect(parseRegistration({ kind: 'webpush', endpoint: 'https://push.example.org/x#f' })).toBeNull();
    expect(parseRegistration({ kind: 'webpush', endpoint: `https://push.example.org/${'x'.repeat(2048)}` })).toBeNull();
    expect(parseRegistration({ kind: 'apns' as never, endpoint: ENDPOINT })).toBeNull();
    expect(parseRegistration({ ...reg(), p256dh: randomBytes(65).fill(3) })).toBeNull();
    expect(parseRegistration({ ...reg(), auth: randomBytes(15) })).toBeNull();
  });

  it('registers under a fresh push key, stores it, and announces SHA-256(pushKey) to every group', async () => {
    const secure = new MemorySecureStore();
    const { api, calls } = fakeApi();
    const { host, announced } = fakeHost();
    const p = new PushWake(secure, api, host, randomBytes(32), undefined);
    await p.enable(reg());
    await p.idle();
    const saved = (await loadRegistration(secure))!;
    expect(saved.key).toHaveLength(32);
    expect(calls).toEqual([{ op: 'put', key: b64url(saved.key) }]);
    const token = b64url(wakeTokenOf(saved.key));
    expect(token).not.toBe(b64url(saved.key));
    expect(announced).toEqual([
      { gid: 'g1', token },
      { gid: 'g2', token },
    ]);
    expect(b64url(p.token!)).toBe(token);
  });

  it('renews the same subscription without a new key, and rotates when the subscription changes', async () => {
    const secure = new MemorySecureStore();
    const { api, calls } = fakeApi();
    const { host, announced } = fakeHost(['g1']);
    let now = 1_000_000;
    const p = new PushWake(secure, api, host, randomBytes(32), undefined, () => now);
    const r = reg();
    await p.enable(r);
    const first = (await loadRegistration(secure))!.key;
    await p.enable(r); // within the renewal gap: nothing
    expect(calls).toHaveLength(1);
    now += 2 * 3_600_000;
    await p.enable(r); // renewal: same key
    expect(calls.map((c) => c.op)).toEqual(['put', 'put']);
    expect(calls[1]!.key).toBe(b64url(first));
    await p.enable(reg('https://push.example.org/send/other'));
    await p.idle();
    const second = (await loadRegistration(secure))!.key;
    expect(b64url(second)).not.toBe(b64url(first));
    // New key PUT, the new token announced, then the old key DELETEd (spec A.4).
    expect(calls.slice(2)).toEqual([
      { op: 'put', key: b64url(second) },
      { op: 'delete', key: b64url(first) },
    ]);
    expect(announced.map((a) => a.token)).toEqual([b64url(wakeTokenOf(first)), b64url(wakeTokenOf(second))]);
  });

  it('rotates a week-old key at session start and renews a younger one', async () => {
    const secure = new MemorySecureStore();
    const { api, calls } = fakeApi();
    const { host, announced } = fakeHost(['g1']);
    let now = 5_000_000;
    await new PushWake(secure, api, host, randomBytes(32), undefined, () => now).enable(reg());
    const first = (await loadRegistration(secure))!.key;
    calls.length = 0;
    announced.length = 0;

    now += ROTATE_MS - 1;
    const young = new PushWake(secure, api, host, randomBytes(32), undefined, () => now);
    await young.start();
    expect(calls).toEqual([{ op: 'put', key: b64url(first) }]);

    now += 2;
    const old = new PushWake(secure, api, host, randomBytes(32), undefined, () => now);
    await old.start();
    await old.idle();
    const second = (await loadRegistration(secure))!.key;
    expect(calls.slice(1)).toEqual([
      { op: 'put', key: b64url(second) },
      { op: 'delete', key: b64url(first) },
    ]);
    expect(announced).toEqual([{ gid: 'g1', token: b64url(wakeTokenOf(second)) }]);
  });

  it('keeps a wake token only from another account’s listed device', () => {
    const me = identity();
    const them = identity();
    const p = new PushWake(new MemorySecureStore(), fakeApi().api, fakeHost().host, me.pk, undefined);
    const sigKey = randomBytes(32);
    const list = signDeviceList(them, 1, [{ deviceId: 'dev-1', sigKey }]);
    const opened = openDeviceList(list)!;
    const token = randomBytes(32);

    expect(p.received({ identityKey: them.pk, deviceId: 'dev-2', deviceSigKey: sigKey }, token, opened)).toBe(false); // not listed
    expect(p.received({ identityKey: them.pk, deviceId: 'dev-1', deviceSigKey: randomBytes(32) }, token, opened)).toBe(false); // wrong key
    expect(p.received({ identityKey: them.pk, deviceId: 'dev-1', deviceSigKey: sigKey }, token, null)).toBe(false); // no list
    expect(p.received({ identityKey: them.pk, deviceId: 'dev-1', deviceSigKey: sigKey }, randomBytes(31), opened)).toBe(false);
    const mine = openDeviceList(signDeviceList(me, 1, [{ deviceId: 'mine', sigKey }]))!;
    expect(p.received({ identityKey: me.pk, deviceId: 'mine', deviceSigKey: sigKey }, token, mine)).toBe(false); // own account
    // Another account's list for this sender is no good either.
    expect(p.received({ identityKey: them.pk, deviceId: 'mine', deviceSigKey: sigKey }, token, mine)).toBe(false);
    expect(p.tokens.size).toBe(0);

    expect(p.received({ identityKey: them.pk, deviceId: 'dev-1', deviceSigKey: sigKey }, token, opened)).toBe(true);
    expect(p.entries()).toEqual([[deviceKey(them.pk, 'dev-1'), { token, at: expect.any(Number) }]]);
    // Persisted entries come back.
    const again = new PushWake(new MemorySecureStore(), fakeApi().api, fakeHost().host, me.pk, p.entries());
    expect(again.tokens.get(deviceKey(them.pk, 'dev-1'))!.token).toEqual(token);
  });

  it('wakes the other devices of a group at most once per ~2 s, in calls of at most 64 tokens', async () => {
    vi.useFakeTimers();
    const me = identity();
    const devices = Array.from({ length: 70 }, (_, i) => `acct:${i}`);
    const { api, calls } = fakeApi();
    const p = new PushWake(new MemorySecureStore(), api, fakeHost([], { g1: [...devices, 'acct:unknown'], g2: ['acct:0'] }).host, me.pk, undefined);
    for (const d of devices) p.tokens.set(d, { token: randomBytes(32), at: Date.now() });

    p.sent('g1');
    expect(calls.map((c) => c.tokens!.length)).toEqual([64, 6]);
    p.sent('g1');
    p.sent('g1');
    p.sent('g2'); // another group is not held back
    expect(calls).toHaveLength(3);
    expect(calls[2]!.tokens).toEqual([b64url(p.tokens.get('acct:0')!.token)]);
    await vi.advanceTimersByTimeAsync(1_999);
    expect(calls).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toHaveLength(5); // one more call for g1 (64 + 6 tokens), for both sends in the window
    await vi.advanceTimersByTimeAsync(10_000);
    expect(calls).toHaveLength(5);
  });

  it('skips tokens older than a registration can live', () => {
    const { api, calls } = fakeApi();
    const p = new PushWake(new MemorySecureStore(), api, fakeHost([], { g: ['a:1', 'a:2'] }).host, randomBytes(32), [
      ['a:1', { token: randomBytes(32), at: Date.now() - 31 * 86_400_000 }],
      ['a:2', { token: randomBytes(32), at: Date.now() }],
    ]);
    p.sent('g');
    expect(calls[0]!.tokens).toHaveLength(1);
    expect(calls[0]!.tokens![0]).toBe(b64url(p.tokens.get('a:2')!.token));
  });

  it('deletes the registration and forgets the key, even when the server cannot be reached', async () => {
    const secure = new MemorySecureStore();
    const { api, calls } = fakeApi();
    const p = new PushWake(secure, api, fakeHost([]).host, randomBytes(32), undefined);
    await p.enable(reg());
    const key = (await loadRegistration(secure))!.key;
    await p.disable();
    expect(calls.at(-1)).toEqual({ op: 'delete', key: b64url(key) });
    expect(secure.map.size).toBe(0);
    expect(p.token).toBeUndefined();

    await p.enable(reg());
    api.deletePush = () => new Promise(() => undefined); // hangs
    const t0 = Date.now();
    await p.disable(50);
    expect(Date.now() - t0).toBeLessThan(1_000);
    expect(secure.map.size).toBe(0);
    expect(await bounded(Promise.resolve(1), 10)).toBe(1);
  });
});

describe('push through the client', () => {
  const sub = (n: string) => ({ kind: 'webpush' as const, endpoint: `https://push.example.org/${n}` });

  it('shares wake tokens in a 1:1 chat and wakes the other side after an ack', async () => {
    pushTiming.announceSpreadMs = 20;
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    expect(await a.n.vapidPublicKey()).toEqual(server.vapidPublicKey);
    await a.n.enableNotifications(sub('alice'));
    await b.n.enableNotifications(sub('bob'));
    // Stored by SHA-256(wakeToken) alone: no account, device or session anywhere in the registration.
    expect(server.pushRegistrations.size).toBe(2);
    const keyA = (await loadRegistration(a.secure))!.key;
    const keyB = (await loadRegistration(b.secure))!.key;
    expect(server.pushRegistrations.has(b64url(na().crypto_hash_sha256(wakeTokenOf(keyA))))).toBe(true);
    const stored = JSON.stringify([...server.pushRegistrations]);
    for (const id of [...server.accounts.keys(), ...server.devices.keys(), ...server.sessions.keys()]) expect(stored).not.toContain(id);
    // The push key never travels anywhere but the push endpoint paths; the wake token never in clear.
    expect(server.dump()).not.toContain(b64url(keyA));
    expect(server.dump()).not.toContain(b64url(wakeTokenOf(keyB)));

    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob joins');
    const tokenOf = (x: Naisho) => (x as unknown as { ctx: { push: PushWake } }).ctx.push;
    const tA = b64url(wakeTokenOf(keyA));
    const tB = b64url(wakeTokenOf(keyB));
    await until(() => [...tokenOf(a.n).tokens.values()].some((v) => b64url(v.token) === tB), 'alice learns bob’s token');
    await until(() => [...tokenOf(b.n).tokens.values()].some((v) => b64url(v.token) === tA), 'bob learns alice’s token');

    await a.n.sendText(chat, 'wake up');
    await until(() => server.wakeCalls.some((c) => c.includes(tB)), 'bob woken');
    expect(server.wakeCalls.flat()).not.toContain(tA); // never our own devices
    expect(server.pushed).toContain('https://push.example.org/bob');

    // Logging out deletes the registration and forgets the key.
    await b.n.logout();
    expect(server.pushRegistrations.has(b64url(na().crypto_hash_sha256(wakeTokenOf(keyB))))).toBe(false);
    expect(await loadRegistration(b.secure)).toBeNull();
  });

  it('keeps tokens across a restart (local store) and rotates after a week', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.enableNotifications(sub('alice'));
    const first = (await loadRegistration(a.secure))!.key;
    // A week later, the next session start rotates: new key registered, old one deleted.
    const raw = JSON.parse(new TextDecoder().decode((await a.secure.get('push-sub'))!));
    await a.secure.set('push-sub', new TextEncoder().encode(JSON.stringify({ ...raw, rotatedAt: Date.now() - ROTATE_MS - 1 })));
    const dbName = (a.n as unknown as { dbName: string }).dbName;
    const again = createNaisho({ instanceUrl: server.baseUrl, secureStore: a.secure, dbName, fetch: server.fetch, WebSocket: server.WebSocket });
    expect((await again.login('login-alice', 'pw-alice')).kind).toBe('ok');
    await until(async () => {
      const k = (await loadRegistration(a.secure))?.key;
      return k && b64url(k) !== b64url(first);
    }, 'rotated');
    const second = (await loadRegistration(a.secure))!.key;
    await until(() => !server.pushRegistrations.has(b64url(na().crypto_hash_sha256(wakeTokenOf(first)))), 'old key deleted');
    expect(server.pushRegistrations.has(b64url(na().crypto_hash_sha256(wakeTokenOf(second))))).toBe(true);
    await again.logout();
  });

  it('mirrors the renewal after a duress login, wipes the push key, and deletes the registration on Jericho', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.setDuressPassword('pw-alice', 'duress');
    await a.n.enableNotifications(sub('alice'));
    const dbName = (a.n as unknown as { dbName: string }).dbName;
    const fresh = () => createNaisho({ instanceUrl: server.baseUrl, secureStore: a.secure, dbName, fetch: server.fetch, WebSocket: server.WebSocket });
    // The app was closed without logging out: the next login renews (a PUT), and so does the duress decoy.
    const quit = (n: Naisho) => {
      const x = n as unknown as { closeCtx: (c: unknown) => void; ctx: unknown };
      x.closeCtx(x.ctx);
    };
    let last = a.n;
    const pattern = async (password: string) => {
      quit(last);
      const from = server.requests.length;
      last = fresh();
      await last.login('login-alice', password);
      const pattern = () => {
        const reqs = server.requests.slice(from);
        const after = reqs.slice(reqs.findIndex((r) => r.path === '/api/v1/login/finish') + 1);
        return after.map((r) => `${r.method} ${r.path.replace(/[A-Za-z0-9_-]{16,}/g, ':')}`).sort();
      };
      // The renewal runs in the background after the login: wait for it (a fixed pause was flaky under load),
      // then a little longer, so any request a duress login made beyond the normal ones would show.
      await until(() => pattern().some((p) => p.startsWith('PUT /api/v1/push/')), 'the renewal');
      await sleep(300);
      return pattern();
    };
    const normal = await pattern('pw-alice');
    expect(normal).toEqual(['POST /api/v1/pools/:/keypackages', 'PUT /api/v1/push/:', 'WS /api/v1/ws']);
    const key = (await loadRegistration(a.secure))!.key;
    const duress = await pattern('duress');
    expect(duress).toEqual(normal);
    expect(a.secure.map.size).toBe(0);
    // The decoy used a random key: the real registration was not touched by it (the app unsubscribes the browser).
    expect(server.pushRegistrations.has(b64url(na().crypto_hash_sha256(wakeTokenOf(key))))).toBe(true);

    // "Destroy my account now" has a session: the registration goes with the account.
    const server2 = new FakeServer();
    const c = await registered(server2, 'carol');
    await c.n.enableNotifications(sub('carol'));
    expect(server2.pushRegistrations.size).toBe(1);
    await c.n.destroyAccount('pw-carol');
    expect(server2.pushRegistrations.size).toBe(0);
    expect(c.secure.map.size).toBe(0);
  });

  it('ignores a wake token from a device that is not on its account’s list', async () => {
    pushTiming.announceSpreadMs = 20;
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    await until(async () => (await a.n.chats()).length === 1, 'alice joins');
    // Wait until alice reads the chat: a group joined while trust was still settling is checked again once it has,
    // and would then meet the list changed below (that made this test fail at random).
    const before = await b.n.sendText(chat, 'before the wake');
    await until(async () => (await a.n.messages(`d:${t.bId}`)).some((m) => m.id === before.id), 'alice reads the chat');
    type Any = { run: (f: () => Promise<void>) => Promise<void>; groupSend: (...x: unknown[]) => Promise<void>; groupOfChat: (...x: unknown[]) => unknown; ctx: { account: { deviceList: Uint8Array; identity: { pk: Uint8Array; sk: Uint8Array } }; push: PushWake } };
    const B = b.n as unknown as Any;
    const A = a.n as unknown as Any;
    // Bob's list as alice holds it no longer names his device (a removed device trying to stay reachable).
    const contact = (A.ctx as unknown as { contacts: Map<string, { deviceList?: Uint8Array }> }).contacts.get(t.bId)!;
    contact.deviceList = signDeviceList(B.ctx.account.identity, 99, [{ deviceId: 'someone-else', sigKey: randomBytes(32) }]);
    const token = randomBytes(32);
    await B.run(() => B.groupSend(B.ctx, B.groupOfChat(B.ctx, chat), { v: 1, id: 'w1', at: Date.now(), type: 'wake', token }));
    await b.n.sendText(chat, 'after the wake');
    await until(async () => (await a.n.messages(`d:${t.bId}`)).some((m) => m.text === 'after the wake'), 'alice receives');
    expect([...A.ctx.push.tokens.values()].some((v) => b64url(v.token) === b64url(token))).toBe(false);
  });
});
