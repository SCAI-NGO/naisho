// SPDX-License-Identifier: AGPL-3.0-or-later
// Protocol scenarios against the in-memory fake server.

import { describe, expect, it, vi } from 'vitest';
import { b64url } from '../src/bytes.js';
import { randomBytes } from '../src/sodium.js';
import { FakeServer } from './fake-server.js';
import { blobUrlBytes, device, indexedDbNames, registered, trust, until } from './helpers.js';

describe('accounts', () => {
  it('registers with an invite, logs in again and opens the wrapped master key', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    expect(await a.n.profile()).toEqual({ displayName: 'alice' });
    expect(await a.n.rememberedLogin()).toEqual({ instanceUrl: server.baseUrl, loginName: 'login-alice' });
    await a.n.logout();
    const r = await a.n.login('login-alice', 'pw-alice');
    expect(r.kind).toBe('ok');
    expect(await a.n.profile()).toEqual({ displayName: 'alice' });
    await a.n.logout();
    await expect(a.n.login('login-alice', 'wrong')).rejects.toThrow('login-failed');
    await expect(a.n.login('nobody', 'wrong')).rejects.toThrow('login-failed');
  });

  it('refuses a used invite and an invite for another instance', async () => {
    const server = new FakeServer();
    const code = server.createInvite();
    await device(server).n.register(code, 'x', 'pw', 'x');
    await expect(device(server).n.register(code, 'y', 'pw', 'y')).rejects.toThrow();
    await expect(device(server).n.register(code.replace('naisho.test', 'evil.test'), 'z', 'pw', 'z')).rejects.toThrow('invite-for-another-instance');
  });

  it('asks an unknown device to be linked', async () => {
    const server = new FakeServer();
    await registered(server, 'alice');
    const other = device(server);
    expect(await other.n.login('login-alice', 'pw-alice')).toEqual({ kind: 'link-required' });
  });

  it('changes the password and keeps the device working', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.changePassword('pw-alice', 'new-pw');
    await a.n.logout();
    await expect(a.n.login('login-alice', 'pw-alice')).rejects.toThrow();
    expect((await a.n.login('login-alice', 'new-pw')).kind).toBe('ok');
  });

  it('wipes everything on a duress login', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.setDuressPassword('pw-alice', 'duress');
    expect(await a.n.hasDuressPassword()).toBe(true);
    await expect(a.n.setDuressPassword('pw-alice', 'pw-alice')).rejects.toThrow();
    await a.n.logout();
    expect(await indexedDbNames()).toContain(a.dbName);

    expect(await a.n.login('login-alice', 'duress')).toEqual({ kind: 'fresh' });
    expect(a.secure.map.size).toBe(0);
    expect(await indexedDbNames()).not.toContain(a.dbName);
    expect(server.accounts.size).toBe(0);
    expect([...server.devices.values()]).toHaveLength(0);
    await expect(a.n.login('login-alice', 'pw-alice')).rejects.toThrow('login-failed');
  });
});

describe('trust and 1:1 chats', () => {
  it('exchanges trust with equal safety codes and messages with delivered state', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    expect(t.a).toBe(t.b);
    expect(t.a).toMatch(/^\d{5}( \d{5}){5}$/);
    expect((await a.n.contacts())[0]).toMatchObject({ displayName: 'bob', state: 'trusted', safetyCode: t.a });
    expect((await b.n.contacts())[0]).toMatchObject({ displayName: 'alice', state: 'trusted' });

    const chat = await a.n.openDirectChat(t.bId);
    const sent = await a.n.sendText(chat, 'hello **bob**');
    expect(sent.state).toBe('sent');
    const got = await until(async () => (await b.n.messages(`d:${t.aId}`)).find((m) => m.id === sent.id), 'bob receives');
    expect(got).toMatchObject({ text: 'hello **bob**', senderId: t.aId });
    await until(async () => (await a.n.messages(chat)).find((m) => m.id === sent.id)?.state === 'delivered', 'delivered');
    expect(a.events.some((e) => e.type === 'message-state' && e.state === 'delivered')).toBe(true);

    const reply = await b.n.sendText(`d:${t.aId}`, 'hi alice');
    await until(async () => (await a.n.messages(chat)).find((m) => m.id === reply.id), 'alice receives');
    const chats = await a.n.chats();
    expect(chats).toHaveLength(1);
    expect(chats[0]).toMatchObject({ kind: 'direct', title: 'bob', memberIds: [t.bId], unread: 1 });
    await a.n.markRead(chat);
    expect((await a.n.chats())[0]!.unread).toBe(0);

    expect(server.dump()).not.toContain('hello **bob**');
    expect(server.dump()).not.toContain('hi alice');
  });

  it('reconnects and catches up from its cursors after the connection drops', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob has the chat');
    server.dropConnections();
    const m = await a.n.sendText(chat, 'after the drop');
    const got = await until(async () => (await b.n.messages(`d:${t.aId}`)).find((x) => x.id === m.id), 'bob catches up');
    expect(got.text).toBe('after the drop');
    expect((await b.n.messages(`d:${t.aId}`)).filter((x) => x.id === m.id)).toHaveLength(1);
    expect(b.events.some((e) => e.type === 'connection' && !e.online)).toBe(true);
  });

  it('cannot message an untrusted or revoked contact', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    await expect(a.n.openDirectChat('00'.repeat(32))).rejects.toThrow('contact-not-trusted');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await a.n.revokeTrust(t.bId);
    await expect(a.n.sendText(chat, 'still there?')).rejects.toThrow('chat-not-sendable');
    await until(async () => (await b.n.contacts())[0]?.state === 'revoked', 'bob sees the revoke');
    await expect(b.n.sendText(`d:${t.aId}`, 'hello?')).rejects.toThrow();
  });

  it('makes stored history unreadable when the sender revokes its SSK', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    const m = await b.n.sendText(chat, 'secret history');
    const aChat = `d:${t.bId}`;
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === m.id && x.text === 'secret history'), 'alice stores it');
    await b.n.revokeTrust(t.aId);
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === m.id)?.unreadable, 'unreadable');
    expect((await a.n.messages(aChat)).find((x) => x.id === m.id)!.text).toBeUndefined();
  });

  it('round-trips an attachment byte-identical', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    const data = randomBytes(3 * 1024 * 1024 + 123);
    const progress: number[] = [];
    const sent = await a.n.sendFile(chat, new Blob([data as BlobPart], { type: 'application/pdf' }), 'report.pdf', (f) => progress.push(f), new Blob([randomBytes(1000) as BlobPart], { type: 'image/jpeg' }));
    expect(progress.at(-1)).toBe(1);
    expect(sent.attachment).toMatchObject({ name: 'report.pdf', mime: 'application/pdf', size: data.length, isImage: false, hasThumbnail: true });
    const got = await until(async () => (await b.n.messages(`d:${t.aId}`)).find((x) => x.id === sent.id), 'bob receives the file');
    const opened = await b.n.openAttachment(got.id);
    expect(opened).toMatchObject({ name: 'report.pdf', mime: 'application/pdf' });
    expect(Buffer.from(await blobUrlBytes(opened.url)).equals(Buffer.from(data))).toBe(true);
    const thumb = await b.n.openAttachment(got.id, undefined, 'thumbnail');
    expect((await blobUrlBytes(thumb.url)).length).toBe(1000);
    const dump = server.dump();
    expect(dump).not.toContain('report.pdf');
    expect(dump).not.toContain('application/pdf');
  });

  it('purges local messages past the retention period', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await a.n.sendText(chat, 'old news');
    expect(await a.n.messages(chat)).toHaveLength(1);
    const now = Date.now();
    const spy = vi.spyOn(Date, 'now').mockReturnValue(now + 31 * 86_400_000);
    try {
      const anyA = a.n as unknown as { run: (f: () => Promise<void>) => Promise<void>; purge: (c: unknown) => Promise<void>; ctx: unknown };
      await anyA.run(() => anyA.purge(anyA.ctx));
    } finally {
      spy.mockRestore();
    }
    expect(await a.n.messages(chat)).toHaveLength(0);
  });
});

describe('groups', () => {
  async function mesh(server: FakeServer) {
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const c = await registered(server, 'carol');
    const d = await registered(server, 'dave');
    const ab = await trust(a, b);
    const ac = await trust(a, c);
    const bc = await trust(b, c);
    const ad = await trust(a, d);
    await trust(b, d);
    return { a, b, c, d, ids: { b: ab.bId, c: ac.bId, d: ad.bId, aFromC: ac.aId, cFromB: bc.bId } };
  }

  it('adds only with a unanimous vote and flags a commit that adds an untrusted member', async () => {
    const server = new FakeServer();
    const { a, b, c, d, ids } = await mesh(server);

    const chatId = await a.n.createGroup('plotters', [ids.b, ids.c]);
    await until(() => a.events.filter((e) => e.type === 'group-add-result' && e.chatId === chatId && e.ok).length === 2, 'b and c added');
    const groupOn = async (x: typeof b) => (await x.n.chats()).find((ch) => ch.kind === 'group');
    await until(() => groupOn(b), 'bob joins');
    await until(async () => (await groupOn(c))?.memberIds.length === 2, 'carol sees everyone');
    expect((await groupOn(b))!.title).toBe('plotters');

    const m = await a.n.sendText(chatId, 'welcome');
    await until(async () => (await c.n.messages(chatId)).find((x) => x.id === m.id), 'carol gets the group message');

    // Carol does not trust dave: the vote fails and dave is never added.
    await a.n.addToGroup(chatId, ids.d);
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.contactId === ids.d), 'vote result');
    expect(a.events.find((e) => e.type === 'group-add-result' && e.contactId === ids.d)).toMatchObject({ ok: false });
    expect(await groupOn(d)).toBeUndefined();
    expect((await groupOn(a))!.memberIds.sort()).toEqual([ids.b, ids.c].sort());

    // A malicious inviter skips the vote: carol refuses the commit and flags the group.
    const anyA = a.n as unknown as {
      run<T>(f: () => Promise<T>): Promise<T>;
      ctx: { groups: Map<string, { groupId: Uint8Array }>; mls: { addMembers(g: Uint8Array, k: Uint8Array[]): unknown }; contacts: Map<string, { poolId: Uint8Array; poolSecret: Uint8Array; identityKey: Uint8Array }> };
      claimFor(c: unknown, p: Uint8Array, s: Uint8Array, i: Uint8Array): Promise<{ kps: Uint8Array[]; routes: Uint8Array[] }>;
      groupCommit(c: unknown, g: unknown, make: () => unknown, routes: Uint8Array[]): Promise<boolean>;
    };
    await anyA.run(async () => {
      const ctx = anyA.ctx;
      const g = ctx.groups.get(chatId.slice(2))!;
      const dave = ctx.contacts.get(ids.d)!;
      const { kps, routes } = await anyA.claimFor(ctx, dave.poolId, dave.poolSecret, dave.identityKey);
      await anyA.groupCommit(ctx, g, () => ctx.mls.addMembers(g.groupId, kps), routes);
    });
    await until(async () => (await groupOn(c))?.compromised, 'carol flags the group');
    await expect(c.n.sendText(chatId, 'anyone?')).rejects.toThrow('chat-not-sendable');
    // Bob trusts dave, so for him the add is fine.
    await until(async () => (await groupOn(b))?.memberIds.includes(ids.d), 'bob sees dave');
    expect((await groupOn(b))!.compromised).toBeFalsy();
  });
});

describe('device linking', () => {
  it('moves the master key, contacts and history, and the new device then receives new messages', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    const before = await a.n.sendText(chat, 'before the link');
    const bChat = `d:${t.aId}`;
    await until(async () => (await b.n.messages(bChat)).find((m) => m.id === before.id), 'bob has it');

    const a2 = device(server);
    expect(await a2.n.login('login-alice', 'pw-alice')).toEqual({ kind: 'link-required' });
    const offer = a.n.startDeviceLink();
    expect(offer.code.text).toMatch(/^naisho-link:[0-9A-Z-]+$/);
    const join = a2.n.joinDeviceLink();
    const [offerCode, joinCode] = await Promise.all([offer.waitForDevice(), join.useCode(offer.code.text)]);
    expect(offerCode.confirmationCode).toMatch(/^\d{6}$/);
    expect(joinCode.confirmationCode).toBe(offerCode.confirmationCode);
    const [, session] = await Promise.all([offer.approve('pw-alice', joinCode.confirmationCode), join.complete()]);
    expect(session.accountId).toBe((await a.n.devices()).find((d) => d.current) && session.accountId);

    expect((await a2.n.contacts())[0]).toMatchObject({ id: t.bId, state: 'trusted', displayName: 'bob' });
    expect(await a2.n.profile()).toEqual({ displayName: 'alice' });
    expect((await a2.n.messages(chat)).map((m) => m.text)).toContain('before the link');
    expect((await a.n.devices()).filter((d) => !d.pending)).toHaveLength(2);

    await until(async () => (await a2.n.chats()).find((c) => c.id === chat), 'a2 joins the 1:1 group');
    const after = await b.n.sendText(bChat, 'after the link');
    await until(async () => (await a2.n.messages(chat)).find((m) => m.id === after.id && m.text === 'after the link'), 'a2 receives');
    await until(async () => (await a.n.messages(chat)).find((m) => m.id === after.id), 'a still receives');

    const fromA2 = await a2.n.sendText(chat, 'from my new phone');
    await until(async () => (await b.n.messages(bChat)).find((m) => m.id === fromA2.id), 'bob receives from a2');
    await until(async () => (await a.n.messages(chat)).find((m) => m.id === fromA2.id && m.senderId === 'self'), 'own device sees it as self');

    // The new device logs in on its own afterwards.
    await a2.n.logout();
    expect((await a2.n.login('login-alice', 'pw-alice')).kind).toBe('ok');
  });

  it('wipes the other own devices when the account is destroyed', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const a2 = device(server);
    await a2.n.login('login-alice', 'pw-alice');
    const offer = a.n.startDeviceLink();
    const join = a2.n.joinDeviceLink();
    const [, shown] = await Promise.all([offer.waitForDevice(), join.useCode(offer.code.text)]);
    await Promise.all([offer.approve('pw-alice', shown.confirmationCode), join.complete()]);
    // Both devices listen on the account signal route before the destruction (the signal is best effort).
    const signalRoute = b64url((a2.n as unknown as { ctx: { account: { signalRoute: Uint8Array } } }).ctx.account.signalRoute);
    await until(() => [...server.sockets].filter((s) => s.routes.has(signalRoute)).length === 2, 'both devices subscribed');
    await a.n.destroyAccount('pw-alice');
    await until(() => a2.events.find((e) => e.type === 'wiped'), 'a2 wiped');
    expect(a2.secure.map.size).toBe(0);
    expect(a.secure.map.size).toBe(0);
    expect(server.accounts.size).toBe(0);
  });
});
