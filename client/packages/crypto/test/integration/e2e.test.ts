// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The crypto core against the real server and MongoDB (plan Task 9): onboarding through the printed setup code,
// invites, trust exchange with the copy/paste codes, 1:1 chat with delivered receipts, a multi-megabyte attachment,
// a group under the unanimity rule, a linked second device, an SSK revoke and a duress login. Afterwards both
// databases and the blob directory are searched for every plaintext the clients handled.

import { createHash, randomBytes as nodeRandom } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '@msgpack/msgpack';
import { Binary, MongoClient } from 'mongodb';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fromB64url, hex } from '../../src/bytes.js';
import type { ChatMessage, Naisho, NaishoEvent } from '../../src/facade.js';
import { createNaisho } from '../../src/naisho.js';
import { MemorySecureStore, blobUrlBytes, indexedDbNames, until } from '../helpers.js';
import { mongoUrl, startServer } from './naisho-server.mjs';

type Server = Awaited<ReturnType<typeof startServer>>;

interface Person {
  n: Naisho;
  secure: MemorySecureStore;
  dbName: string;
  events: NaishoEvent[];
  requests: { method: string; path: string; status: number }[];
  loginName: string;
  password: string;
  accountId?: string;
  deviceId?: string;
}

const run = hex(nodeRandom(4));
const CANARY = {
  names: [`AdaCanary${run}`, `BobCanary${run}`, `CarolCanary${run}`, `DaveCanary${run}`],
  logins: [`ada-login-canary-${run}`, `bob-login-canary-${run}`, `carol-login-canary-${run}`, `dave-login-canary-${run}`],
  texts: [
    `first secret canary ${run}`,
    `reply canary ${run}`,
    `group canary ${run}`,
    `second device canary ${run}`,
    `back to the second device ${run}`,
    `carol's own canary ${run}`,
    `dave says thanks canary ${run}`,
    `wake canary ${run}`,
    `restored phone canary ${run}`,
  ],
  files: [`holiday-canary-${run}.bin`, `carols-canary-${run}.txt`],
  group: `Group canary ${run}`,
  passwords: [`pw-ada-${run}`, `pw-bob-${run}`, `pw-carol-${run}`, `pw-dave-${run}`, `duress-carol-${run}`],
};
const ATTACHMENT_BYTES = 5 * 1024 * 1024 + 12_345;

let server: Server;
let mongo: MongoClient;
let dbCounter = 0;

function person(i: number): Person {
  const secure = new MemorySecureStore();
  const dbName = `naisho-it-${run}-${++dbCounter}`;
  const tag = CANARY.logins[i]!.split('-')[0];
  const debug = process.env.NAISHO_IT_DEBUG === '1';
  const t0 = Date.now();
  const log = (...a: unknown[]) => debug && console.log(`[${((Date.now() - t0) / 1000).toFixed(2)}] ${tag}`, ...a);
  const requests: Person['requests'] = [];
  const n = createNaisho({
    instanceUrl: server.url,
    secureStore: secure,
    dbName,
    fetch: async (u, init) => {
      const r = await fetch(u, init);
      requests.push({ method: init?.method ?? 'GET', path: new URL(u).pathname, status: r.status });
      log(init?.method ?? 'GET', u.replace(server.url, '').slice(0, 40), r.status);
      return r;
    },
    WebSocket: class extends WebSocket {
      override send(d: Parameters<WebSocket['send']>[0]) {
        log('ws>', JSON.stringify(decode(d as Uint8Array), (_k, v) => (v instanceof Uint8Array ? `bin${v.length}` : v)).slice(0, 160));
        super.send(d);
      }
      constructor(u: string) {
        super(u);
        this.addEventListener('message', (e) => log('ws<', JSON.stringify(decode(new Uint8Array(e.data as ArrayBuffer)), (_k, v) => (v instanceof Uint8Array ? `bin${v.length}` : v)).slice(0, 160)));
        this.addEventListener('close', (e) => log('ws closed', e.code));
      }
    } as never,
  });
  const events: NaishoEvent[] = [];
  n.on((e) => events.push(e));
  return { n, secure, dbName, events, requests, loginName: CANARY.logins[i]!, password: CANARY.passwords[i]! };
}

async function trust(a: Person, b: Person): Promise<{ aId: string; bId: string }> {
  // Each side pastes the other's text code (decision 11), then both compare and confirm the safety code.
  const ta = await a.n.startTrustExchange();
  const tb = await b.n.startTrustExchange();
  expect(ta.myCode.text).toMatch(/^naisho-trust:[0-9A-Z]{5}(-[0-9A-Z]{1,5})+$/);
  const ra = await ta.acceptTheirCode(tb.myCode.text);
  const rb = await tb.acceptTheirCode(ta.myCode.text);
  expect(ra.safetyCode).toBe(rb.safetyCode);
  expect(ra.safetyCode).toMatch(/^\d{5}( \d{5}){5}$/);
  const [ca, cb] = await Promise.all([ta.confirm(), tb.confirm()]);
  expect(ca.state).toBe('trusted');
  expect(cb.state).toBe('trusted');
  return { aId: rb.contactId, bId: ra.contactId };
}

async function received(p: Person, chatId: string, text: string): Promise<ChatMessage> {
  return until(async () => (await p.n.messages(chatId)).find((m) => m.text === text), `${p.loginName} receives "${text}"`, 30_000);
}

async function stateOf(p: Person, chatId: string, id: string): Promise<ChatMessage['state'] | undefined> {
  return (await p.n.messages(chatId)).find((m) => m.id === id)?.state;
}

/** Every value of every document in both databases, binaries as raw bytes. */
async function dumpDatabases(): Promise<{ collection: string; doc: unknown; text: string }[]> {
  const out: { collection: string; doc: unknown; text: string }[] = [];
  for (const name of [server.database, server.keysDatabase]) {
    const db = mongo.db(name);
    for (const c of await db.listCollections().toArray()) {
      for (const doc of await db.collection(c.name).find().toArray()) {
        const parts: string[] = [];
        const walk = (v: unknown): void => {
          if (v instanceof Binary) parts.push(Buffer.from(v.buffer).toString('latin1'));
          else if (typeof v === 'string') parts.push(v);
          else if (Array.isArray(v)) v.forEach(walk);
          else if (v && typeof v === 'object' && !(v instanceof Date)) Object.values(v).forEach(walk);
          else parts.push(String(v));
        };
        walk(doc);
        out.push({ collection: `${name}.${c.name}`, doc, text: parts.join('\u0000') });
      }
    }
  }
  return out;
}

function blobFiles(): string[] {
  const root = join(server.dataPath, 'blobs');
  if (!existsSync(root)) return [];
  return readdirSync(root).flatMap((d) => readdirSync(join(root, d)).map((f) => join(root, d, f)));
}

describe('crypto core against the real server', () => {
  const ada = {} as Person;
  const bob = {} as Person;
  const carol = {} as Person;
  const dave = {} as Person;
  let bob2: Person;
  let ids: { adaBob: { aId: string; bId: string }; adaCarol: { aId: string; bId: string } };
  let direct: { ada: string; bob: string };
  let groupChat: string;
  let attachmentId: string;
  let carolBlobs: string[] = [];

  beforeAll(async () => {
    server = await startServer();
    mongo = await MongoClient.connect(mongoUrl);
  }, 300_000);

  afterAll(async () => {
    for (const p of [ada, bob, carol, dave, bob2]) await p?.n?.logout().catch(() => undefined);
    await mongo?.close();
    await server?.stop();
  });

  it('makes the admin with the setup code from stdout, who invites two people', async () => {
    expect(server.setupCode).toMatch(new RegExp(`^naisho-invite:${server.url}#`));
    Object.assign(ada, person(0));
    const s = await ada.n.register(server.setupCode, ada.loginName, ada.password, CANARY.names[0]!);
    expect(s.isAdmin).toBe(true);
    Object.assign(ada, s);
    const info = await ada.n.instance();
    expect(info.limits.maxGroupMembers).toBeGreaterThan(1);
    expect(info.retention.messagesDays).toBe(30);

    for (const [p, i] of [[bob, 1], [carol, 2]] as const) {
      const invite = await ada.n.admin.createInvite(24);
      expect(invite.code.startsWith(`naisho-invite:${server.url}#`)).toBe(true);
      Object.assign(p, person(i));
      const ps = await p.n.register(invite.code, p.loginName, p.password, CANARY.names[i]!);
      expect(ps.isAdmin).toBe(false);
      Object.assign(p, ps);
    }
    // An invite is used once.
    const accounts = await ada.n.admin.accounts();
    expect(accounts).toHaveLength(3);
    expect((await ada.n.devices()).map((d) => d.current)).toEqual([true]);
  });

  it('exchanges trust with the copy/paste codes', async () => {
    ids = { adaBob: await trust(ada, bob), adaCarol: await trust(ada, carol) };
    expect((await bob.n.contacts())[0]?.displayName).toBe(CANARY.names[0]);
    expect((await ada.n.contacts()).map((c) => c.displayName).sort()).toEqual([CANARY.names[1], CANARY.names[2]].sort());
  });

  it('invites and trusts dave in one: scan, register, scan back, compare (additions spec B)', async () => {
    const invite = await ada.n.admin.createInvite(24, { trust: true });
    expect(invite.code).toMatch(new RegExp(`^naisho-invite:${server.url}#[A-Za-z0-9_-]{43}![0-9A-Z]+$`));
    Object.assign(dave, person(3));
    Object.assign(dave, await dave.n.register(invite.code, dave.loginName, dave.password, CANARY.names[3]!));

    // Dave's screen right after registering: his answer code and the safety code.
    const answer = (await dave.n.pendingInviteeTrust())!;
    expect(answer.myCode.text).toMatch(/^naisho-trust:/);
    expect((await ada.n.admin.invites()).find((i) => i.inviteId === invite.inviteId)?.trust).toBe(true);

    // Ada's ordinary scanner recognises the answer to her invite.
    const x = await ada.n.startTrustExchange();
    const seen = await x.acceptTheirCode(answer.myCode.text);
    expect(seen.safetyCode).toBe(answer.safetyCode);
    const [ca, cb] = await Promise.all([x.confirm(), answer.confirm()]);
    expect(ca).toMatchObject({ displayName: CANARY.names[3], state: 'trusted' });
    expect(cb).toMatchObject({ displayName: CANARY.names[0], state: 'trusted' });
    expect(await dave.n.pendingInviteeTrust()).toBeNull();

    const chat = await dave.n.openDirectChat(answer.contactId);
    await dave.n.sendText(chat, CANARY.texts[6]!);
    await received(ada, `d:${seen.contactId}`, CANARY.texts[6]!);
  });

  it('chats 1:1 both ways and marks messages delivered', async () => {
    direct = { ada: await ada.n.openDirectChat(ids.adaBob.bId), bob: `d:${ids.adaBob.aId}` };
    await until(async () => (await bob.n.chats()).some((c) => c.id === direct.bob), 'bob has the chat', 30_000);

    const m1 = await ada.n.sendText(direct.ada, CANARY.texts[0]!);
    expect(m1.state).toBe('sent');
    const got = await received(bob, direct.bob, CANARY.texts[0]!);
    expect(got.senderId).toBe(ids.adaBob.aId);
    await until(async () => (await stateOf(ada, direct.ada, m1.id)) === 'delivered', 'ada sees delivered', 30_000);

    const m2 = await bob.n.sendText(direct.bob, CANARY.texts[1]!);
    await received(ada, direct.ada, CANARY.texts[1]!);
    await until(async () => (await stateOf(bob, direct.bob, m2.id)) === 'delivered', 'bob sees delivered', 30_000);
  });

  it('registers push under a private key, wakes by token, and stores no account or device with it', async () => {
    // The endpoint must be public for the server to take it; this one never resolves, so nothing is sent anywhere
    // (the server's own tests cover the actual sending against a fake push service).
    const endpoint = `https://push.naisho.invalid/${run}`;
    const vapid = await bob.n.vapidPublicKey();
    expect(vapid).toHaveLength(65);
    expect(vapid[0]).toBe(4);
    const p256dh = new Uint8Array([4, ...nodeRandom(64)]);
    await bob.n.enableNotifications({ kind: 'webpush', endpoint, p256dh, auth: new Uint8Array(nodeRandom(16)) });
    await ada.n.enableNotifications({ kind: 'webpush', endpoint: `${endpoint}/ada` });

    const regs = mongo.db(server.database).collection('pushRegistrations');
    const docs = await regs.find().toArray();
    expect(docs).toHaveLength(2);
    const bobKey = bob.secure.map.get('push-key')!;
    const bobToken = createHash('sha256').update(bobKey).digest();
    const bobDoc = docs.find((d) => d.endpoint === endpoint)!;
    expect(Buffer.from((bobDoc._id as unknown as Binary).buffer)).toEqual(createHash('sha256').update(bobToken).digest());
    expect(Object.keys(bobDoc).sort()).toEqual(['_id', 'auth', 'endpoint', 'expiresAt', 'kind', 'p256dh']);
    // Canary: none of the account, device or session ids appears in any registration.
    const text = JSON.stringify(docs, (_k, v) => (v instanceof Binary ? Buffer.from(v.buffer).toString('hex') : v));
    for (const p of [ada, bob]) {
      for (const id of [p.accountId!, p.deviceId!]) {
        expect(text).not.toContain(id);
        expect(text).not.toContain(Buffer.from(fromB64url(id)).toString('hex'));
      }
    }

    // The raw endpoints: PUT, wake and DELETE answer 204 (wake whatever the tokens are).
    const token = (bob.n as unknown as { api: { token: string } }).api.token;
    const call = (method: string, path: string, body?: unknown) =>
      fetch(`${server.url}/api/v1/push/${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const spareKey = Buffer.from(nodeRandom(32)).toString('base64url');
    expect((await call('PUT', spareKey, { kind: 'unifiedpush', endpoint: `${endpoint}/spare` })).status).toBe(204);
    expect((await call('POST', 'wake', { tokens: [Buffer.from(nodeRandom(32)).toString('base64url'), bobToken.toString('base64url')] })).status).toBe(204);
    expect((await call('DELETE', spareKey)).status).toBe(204);
    expect((await call('DELETE', spareKey)).status).toBe(204); // also when nothing is registered
    expect((await call('PUT', 'not-a-key', { kind: 'webpush', endpoint })).status).toBe(400);
    expect((await call('PUT', spareKey, { kind: 'webpush', endpoint: 'https://127.0.0.1/x' })).status).toBe(400);

    // Ada learns bob's token inside MLS and wakes him after her message is acked; the server answers 204.
    await until(() => [...(ada.n as unknown as { ctx: { push: { tokens: Map<string, { token: Uint8Array }> } } }).ctx.push.tokens.values()].some((t) => Buffer.from(t.token).equals(bobToken)), 'ada knows bob’s wake token', 30_000);
    const before = ada.requests.length;
    await ada.n.sendText(direct.ada, CANARY.texts[7]!);
    await received(bob, direct.bob, CANARY.texts[7]!);
    await until(() => ada.requests.slice(before).some((r) => r.method === 'POST' && r.path === '/api/v1/push/wake' && r.status === 204), 'ada wakes bob', 10_000);

    // Turning notifications off deletes the registration.
    await bob.n.disableNotifications();
    expect(await regs.countDocuments({ endpoint })).toBe(0);
    expect(bob.secure.map.has('push-key')).toBe(false);
  });

  it('sends a multi-megabyte attachment that arrives byte for byte', async () => {
    const bytes = new Uint8Array(ATTACHMENT_BYTES);
    for (let i = 0; i < bytes.length; i += 65_536) bytes.set(nodeRandom(Math.min(65_536, bytes.length - i)), i);
    const progress: number[] = [];
    const sent = await ada.n.sendFile(direct.ada, new Blob([bytes], { type: 'application/octet-stream' }), CANARY.files[0]!, (f) => progress.push(f));
    expect(sent.state).toBe('sent');
    expect(progress.at(-1)).toBe(1);
    attachmentId = sent.id;
    const msg = await until(async () => (await bob.n.messages(direct.bob)).find((m) => m.id === sent.id), 'bob gets the attachment', 30_000);
    expect(msg.attachment?.name).toBe(CANARY.files[0]);
    expect(msg.attachment?.size).toBe(ATTACHMENT_BYTES);
    const opened = await bob.n.openAttachment(msg.id);
    const back = await blobUrlBytes(opened.url);
    URL.revokeObjectURL(opened.url);
    expect(back.length).toBe(bytes.length);
    expect(Buffer.compare(Buffer.from(back), Buffer.from(bytes))).toBe(0);
    expect((await ada.n.usage()).usageBytes).toBeGreaterThan(ATTACHMENT_BYTES);
  });

  it('sends a disappearing voice message whose ciphertext the server keeps only as long as the timer (additions spec C, D)', async () => {
    await ada.n.setDisappearing(direct.ada, 300);
    await until(async () => (await bob.n.chats()).find((c) => c.id === direct.bob)?.disappearAfter === 300, 'bob sees the timer', 30_000);
    const audio = nodeRandom(20_000);
    const waveform = Uint8Array.from({ length: 64 }, (_, i) => i * 3);
    const before = new Date();
    const sent = await ada.n.sendVoice(direct.ada, new Blob([audio], { type: 'audio/webm;codecs=opus' }), 7_000, waveform);
    const got = await until(async () => (await bob.n.messages(direct.bob)).find((m) => m.id === sent.id), 'bob gets the voice message', 30_000);
    expect(got.attachment?.voice).toEqual({ durationMs: 7_000, waveform });
    expect(got.expiresAt).toBeGreaterThan(Date.now() + 290_000);
    const opened = await bob.n.openAttachment(got.id);
    expect(opened.mime).toBe('audio/webm');
    expect(Buffer.compare(Buffer.from(await blobUrlBytes(opened.url)), Buffer.from(audio))).toBe(0);
    URL.revokeObjectURL(opened.url);

    // The server's copies go after 5 minutes, not after the retention.
    const db = mongo.db(server.database);
    const soon = (d: { createdAt: Date; expireAt: Date }) => d.expireAt.getTime() - d.createdAt.getTime() === 300_000;
    const msgs = await db.collection<{ createdAt: Date; expireAt: Date }>('messages').find({ createdAt: { $gte: new Date(before.getTime() - 1000) } }).toArray();
    expect(msgs.some(soon)).toBe(true);
    const blobs = await db.collection<{ createdAt: Date; expireAt: Date }>('blobs').find({ createdAt: { $gte: new Date(before.getTime() - 1000) } }).toArray();
    expect(blobs.some(soon)).toBe(true);
    await ada.n.setDisappearing(direct.ada, 0);
    await until(async () => (await bob.n.chats()).find((c) => c.id === direct.bob)?.disappearAfter === undefined, 'bob sees it off', 30_000);
  });

  it('refuses a group add when one member does not trust the candidate, and allows it once they do', async () => {
    groupChat = await ada.n.createGroup(CANARY.group, [ids.adaBob.bId]);
    await until(async () => ada.events.some((e) => e.type === 'group-add-result' && e.contactId === ids.adaBob.bId && e.ok), 'bob is added');
    await until(async () => (await bob.n.chats()).some((c) => c.id === groupChat && c.title === CANARY.group), 'bob has the group', 30_000);

    // Bob does not know Carol: his device votes no, and the add fails without naming him.
    const result = () => ada.events.filter((e) => e.type === 'group-add-result' && e.contactId === ids.adaCarol.bId) as { ok: boolean }[];
    await ada.n.addToGroup(groupChat, ids.adaCarol.bId);
    await until(() => result().length === 1, 'the vote finishes', 30_000);
    expect(result()[0]!.ok).toBe(false);
    expect((await carol.n.chats()).some((c) => c.id === groupChat)).toBe(false);

    await trust(bob, carol);
    await ada.n.addToGroup(groupChat, ids.adaCarol.bId);
    await until(() => result().length === 2, 'the second vote finishes', 30_000);
    expect(result()[1]!.ok).toBe(true);
    await until(async () => (await carol.n.chats()).some((c) => c.id === groupChat && c.title === CANARY.group), 'carol has the group', 30_000);

    await carol.n.sendText(groupChat, CANARY.texts[2]!);
    await received(ada, groupChat, CANARY.texts[2]!);
    await received(bob, groupChat, CANARY.texts[2]!);
    const file = await carol.n.sendFile(groupChat, new Blob([`${CANARY.texts[5]}\n`.repeat(200)], { type: 'text/plain' }), CANARY.files[1]!);
    carolBlobs = [file.attachment!.blobId];
    await until(async () => (await bob.n.messages(groupChat)).some((m) => m.id === file.id), 'bob gets carol\'s file', 30_000);
  });

  it('links a second device of bob, which then sends and receives', async () => {
    bob2 = { ...person(1) };
    const login = await bob2.n.login(bob.loginName, bob.password);
    expect(login.kind).toBe('link-required');
    const offer = bob.n.startDeviceLink();
    expect(offer.code.text).toMatch(/^naisho-link:/);
    const join = bob2.n.joinDeviceLink();
    const [a, b] = await Promise.all([offer.waitForDevice(), join.useCode(offer.code.text)]);
    expect(a.confirmationCode).toBe(b.confirmationCode);
    const [, session] = await Promise.all([offer.approve(bob.password, b.confirmationCode), join.complete()]);
    expect(session.accountId).toBe(bob.accountId);
    const devices = await bob.n.devices();
    expect(devices).toHaveLength(2);
    expect(devices.every((d) => !d.pending)).toBe(true);

    // The history came along, and the new device joins the existing chats.
    expect((await bob2.n.messages(direct.bob)).some((m) => m.text === CANARY.texts[0])).toBe(true);
    await until(async () => {
      const chats = await bob2.n.chats();
      return chats.some((c) => c.id === direct.bob) && chats.some((c) => c.id === groupChat);
    }, 'bob2 is in both chats', 30_000);

    await ada.n.sendText(direct.ada, CANARY.texts[3]!);
    await received(bob2, direct.bob, CANARY.texts[3]!);
    await received(bob, direct.bob, CANARY.texts[3]!);
    await bob2.n.sendText(direct.bob, CANARY.texts[4]!);
    await received(ada, direct.ada, CANARY.texts[4]!);
    await received(bob, direct.bob, CANARY.texts[4]!); // own other device, through the 1:1 group
  });

  it('makes the stored history unreadable when ada revokes her SSK for bob', async () => {
    const before = await bob.n.messages(direct.bob);
    expect(before.find((m) => m.text === CANARY.texts[0])).toBeDefined();
    await ada.n.revokeTrust(ids.adaBob.bId);
    for (const p of [bob, bob2]) {
      await until(async () => {
        const msgs = await p.n.messages(direct.bob);
        return msgs.filter((m) => m.senderId === ids.adaBob.aId).every((m) => m.unreadable && m.text === undefined);
      }, `${p.loginName}'s copy of ada's messages is gone`, 30_000);
      // Bob's own messages stay readable: they are under his own SSK.
      expect((await p.n.messages(direct.bob)).some((m) => m.text === CANARY.texts[1] || m.text === CANARY.texts[4])).toBe(true);
    }
    await until(async () => (await bob.n.contacts()).find((c) => c.id === ids.adaBob.aId)?.state === 'revoked', 'bob sees the revoke', 30_000);
    await expect(bob.n.openAttachment(attachmentId)).rejects.toThrow();
  });

  it('restores ada from an encrypted backup on a new phone, and carol talks to it (0.2.0 spec §5)', async () => {
    const backup = await ada.n.createBackup(ada.password);
    expect((await ada.n.devices()).filter((d) => d.backup)).toHaveLength(1);
    const file = new Uint8Array(await backup.file.arrayBuffer());
    const phone = person(0);
    const r = await phone.n.restoreBackup(file, backup.recoveryCode, ada.loginName, ada.password);
    expect(r.kind).toBe('ok');
    expect((await phone.n.devices()).map((d) => d.current)).toEqual([true]); // the old phone and the backup device are gone
    expect((await phone.n.contacts()).find((c) => c.id === ids.adaCarol.bId)?.state).toBe('trusted');
    const chat = await until(async () => (await phone.n.chats()).find((c) => c.kind === 'direct' && c.memberIds.includes(ids.adaCarol.bId))?.id, 'carol re-added the phone', 60_000);
    await phone.n.sendText(chat, CANARY.texts[8]!);
    await received(carol, `d:${ids.adaCarol.aId}`, CANARY.texts[8]!);
    await ada.n.logout().catch(() => undefined);
    Object.assign(ada, phone, { deviceId: r.kind === 'ok' ? r.session.deviceId : undefined });
  });

  it('wipes carol completely with her duress password (Jericho)', async () => {
    await carol.n.setDuressPassword(carol.password, CANARY.passwords[4]!);
    expect(await carol.n.hasDuressPassword()).toBe(true);
    const files = blobFiles();
    const carolHex = carolBlobs.map((b) => hex(fromB64url(b)));
    expect(files.some((f) => carolHex.some((h) => f.endsWith(h)))).toBe(true);
    await carol.n.logout();

    const r = await carol.n.login(carol.loginName, CANARY.passwords[4]!);
    expect(r.kind).toBe('fresh');
    expect(carol.secure.map.size).toBe(0);
    expect(await indexedDbNames()).not.toContain(carol.dbName);
    expect(await carol.n.rememberedLogin()).toBeNull();
    await expect(carol.n.login(carol.loginName, carol.password)).rejects.toThrow('login-failed');

    // Nothing on the server names her any more: no document holds her account or device id, and her blobs are gone.
    const accountId = Buffer.from(fromB64url(carol.accountId!)).toString('latin1');
    const deviceId = Buffer.from(fromB64url(carol.deviceId!)).toString('latin1');
    const docs = await dumpDatabases();
    const naming = docs.filter((d) => !d.collection.endsWith('.messages') && (d.text.includes(accountId) || d.text.includes(deviceId) || d.text.includes(carol.accountId!) || d.text.includes(carol.deviceId!)));
    expect(naming.map((d) => d.collection)).toEqual([]);
    expect(blobFiles().filter((f) => carolHex.some((h) => f.endsWith(h)))).toEqual([]);
    expect((await ada.n.admin.accounts()).map((a) => a.accountId)).not.toContain(carol.accountId);
  });

  it('leaves no plaintext in either database, the blob files or the server output', async () => {
    const docs = await dumpDatabases();
    expect(docs.length).toBeGreaterThan(20);
    const corpus = [...docs.map((d) => d.text), ...blobFiles().map((f) => readFileSync(f).toString('latin1')), server.output()];
    const canaries = [...CANARY.names, ...CANARY.logins, ...CANARY.texts, ...CANARY.files, CANARY.group, ...CANARY.passwords];
    for (const canary of canaries) {
      for (const form of [canary, canary.toLowerCase(), Buffer.from(canary).toString('base64'), Buffer.from(canary).toString('base64url')]) {
        const hit = corpus.findIndex((t) => t.includes(form));
        expect(hit, `"${form}" found in ${docs[hit]?.collection ?? 'files or output'}`).toBe(-1);
      }
    }
    // The blob directory holds ciphertext only: a 5 MB file of random bytes padded to its Padmé bucket.
    expect(blobFiles().map((f) => statSync(f).size).some((s) => s > ATTACHMENT_BYTES)).toBe(true);
  });
});
