// SPDX-License-Identifier: AGPL-3.0-or-later
// The v1 additions (additions spec B, C, D) against the in-memory fake server.

import { describe, expect, it, vi } from 'vitest';
import { parseInviteCode } from '../src/codes.js';
import { decodePayload, encodePayload } from '../src/messages.js';
import { FakeServer } from './fake-server.js';
import { blobUrlBytes, device, registered, sleep, trust, until } from './helpers.js';

describe('B: invite and trust in one', () => {
  it('parses old invites, invites with trust, and refuses a damaged trust part', async () => {
    const server = new FakeServer();
    const admin = await registered(server, 'ada', true);
    const plain = await admin.n.admin.createInvite(1);
    expect(plain.code).not.toContain('!');
    expect(parseInviteCode(plain.code).trust).toBeUndefined();
    const withTrust = await admin.n.admin.createInvite(1, { trust: true });
    expect(withTrust.trust).toBe(true);
    const [base, body] = withTrust.code.split('!') as [string, string];
    expect(parseInviteCode(withTrust.code)).toMatchObject({ instanceUrl: server.baseUrl, trust: `naisho-trust:${body}` });
    expect(base).toBe(withTrust.code.slice(0, withTrust.code.indexOf('!')));
    // Damaged: a typo (checksum), a cut, a character outside the alphabet, an empty part.
    const flip = body[5] === 'A' ? 'B' : 'A';
    for (const bad of [`${base}!${body.slice(0, 5)}${flip}${body.slice(6)}`, `${base}!${body.slice(0, -5)}`, `${base}!${body}*`, `${base}!`]) {
      expect(() => parseInviteCode(bad)).toThrow();
      await expect(device(server).n.register(bad, 'x', 'pw', 'x')).rejects.toThrow();
    }
  });

  it('trusts inviter and invitee after scan, register, scan back and compare', async () => {
    const server = new FakeServer();
    const admin = await registered(server, 'ada', true);
    const invite = await admin.n.admin.createInvite(48, { trust: true });
    expect((await admin.n.admin.invites()).find((i) => i.inviteId === invite.inviteId)?.trust).toBe(true);

    const bob = device(server);
    await bob.n.register(invite.code, 'login-bob', 'pw-bob', 'bob');
    const answer = (await bob.n.pendingInviteeTrust())!;
    expect(answer).not.toBeNull();
    expect(answer.myCode.text).toMatch(/^naisho-trust:/);
    expect((await bob.n.contacts())[0]).toMatchObject({ id: answer.contactId, state: 'pending' });

    // The inviter's ordinary scanner recognises the answer to its pending invite.
    const x = await admin.n.startTrustExchange();
    const seen = await x.acceptTheirCode(answer.myCode.text);
    expect(seen.safetyCode).toBe(answer.safetyCode);
    const [ca, cb] = await Promise.all([x.confirm(), answer.confirm()]);
    expect(ca).toMatchObject({ displayName: 'bob', state: 'trusted' });
    expect(cb).toMatchObject({ displayName: 'ada', state: 'trusted', id: answer.contactId });
    expect(await bob.n.pendingInviteeTrust()).toBeNull();
    expect((await admin.n.admin.invites()).find((i) => i.inviteId === invite.inviteId)?.trust).toBeUndefined();

    const chat = await bob.n.openDirectChat(answer.contactId);
    const m = await bob.n.sendText(chat, 'thank you for the invite');
    await until(async () => (await admin.n.messages(`d:${seen.contactId}`)).find((y) => y.id === m.id), 'ada receives');
  });

  it('keeps the pending exchange across a restart and takes only the answer to that invite', async () => {
    const server = new FakeServer();
    const admin = await registered(server, 'ada', true);
    const invite = await admin.n.admin.createInvite(48, { trust: true });
    const bob = device(server);
    await bob.n.register(invite.code, 'login-bob', 'pw-bob', 'bob');
    const answer = (await bob.n.pendingInviteeTrust())!;

    await admin.n.logout();
    expect((await admin.n.login('login-ada', 'pw-ada')).kind).toBe('ok');
    const carol = await registered(server, 'carol');
    const other = await carol.n.startTrustExchange();
    await expect((await admin.n.resumeInviteTrust(invite.inviteId)).acceptTheirCode(other.myCode.text)).rejects.toThrow('not-invite-answer');

    const x = await admin.n.resumeInviteTrust(invite.inviteId);
    expect((await x.acceptTheirCode(answer.myCode.text)).safetyCode).toBe(answer.safetyCode);
    await Promise.all([x.confirm(), answer.confirm()]);
    // Used up: the invite's key is gone.
    await expect(admin.n.resumeInviteTrust(invite.inviteId)).rejects.toThrow('no-pending-invite');
  });

  it('forgets the pending exchange when the invite is revoked', async () => {
    const server = new FakeServer();
    const admin = await registered(server, 'ada', true);
    const invite = await admin.n.admin.createInvite(48, { trust: true });
    await admin.n.admin.revokeInvite(invite.inviteId);
    await expect(admin.n.resumeInviteTrust(invite.inviteId)).rejects.toThrow('no-pending-invite');
  });

  it('leaves a pending invite alone during an ordinary exchange with someone else', async () => {
    const server = new FakeServer();
    const admin = await registered(server, 'ada', true);
    const invite = await admin.n.admin.createInvite(48, { trust: true });
    const carol = await registered(server, 'carol');
    const t = await trust(admin, carol);
    expect(t.a).toBe(t.b);
    expect((await admin.n.admin.invites()).find((i) => i.inviteId === invite.inviteId)?.trust).toBe(true);
  });
});

describe('C: disappearing messages', () => {
  async function pair() {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chatA = await a.n.openDirectChat(t.bId);
    const chatB = `d:${t.aId}`;
    await until(async () => (await b.n.chats()).some((c) => c.id === chatB), 'bob has the chat');
    return { server, a, b, t, chatA, chatB };
  }

  it('sets a timer for everyone, with a system line, and messages carry it to the server', async () => {
    const { server, a, b, t, chatA, chatB } = await pair();
    await expect(a.n.setDisappearing(chatA, 42)).rejects.toThrow('bad-timer');
    await a.n.setDisappearing(chatA, 3600);
    expect((await a.n.chats())[0]!.disappearAfter).toBe(3600);
    await until(async () => (await b.n.chats())[0]!.disappearAfter === 3600, 'bob sees the timer');
    const line = (await b.n.messages(chatB)).find((m) => m.system);
    expect(line?.system).toEqual({ kind: 'timer', seconds: 3600, by: t.aId });
    expect((await a.n.messages(chatA)).find((m) => m.system)?.system).toEqual({ kind: 'timer', seconds: 3600, by: 'self' });

    const before = Date.now();
    const m = await a.n.sendText(chatA, 'gone in an hour');
    expect(m.expiresAt).toBeGreaterThanOrEqual(before + 3600_000);
    const got = await until(async () => (await b.n.messages(chatB)).find((x) => x.id === m.id), 'bob receives');
    expect(got.expiresAt).toBeGreaterThanOrEqual(before + 3600_000);
    const xs = [...server.routes.values()].flatMap((r) => r.msgs).filter((x) => x.k === 'app').map((x) => x.x);
    expect(xs).toContain(3600);

    const f = await a.n.sendFile(chatA, new Blob(['a file that goes']), 'note.txt');
    expect(server.blobs.get(f.attachment!.blobId)?.x).toBe(3600);

    // Off again: new messages last as long as the retention.
    await a.n.setDisappearing(chatA, 0);
    const keep = await a.n.sendText(chatA, 'stays');
    expect(keep.expiresAt).toBeUndefined();
    await until(async () => (await b.n.chats())[0]!.disappearAfter === undefined, 'bob sees it off');
  });

  it("deletes the messages and the sender's uploads when the time has come", async () => {
    const { server, a, b, chatA, chatB } = await pair();
    await a.n.setDisappearing(chatA, 300);
    await until(async () => (await b.n.chats())[0]!.disappearAfter === 300, 'bob sees the timer');
    const m = await a.n.sendText(chatA, 'five minutes');
    const f = await a.n.sendFile(chatA, new Blob(['x'.repeat(5000)], { type: 'image/png' }), 'p.png', undefined, new Blob(['thumb'], { type: 'image/jpeg' }));
    await until(async () => (await b.n.messages(chatB)).some((x) => x.id === f.id), 'bob receives');
    const thumbId = [...server.blobs.keys()].find((id) => id !== f.attachment!.blobId && server.blobs.get(id)!.x === 300)!;
    expect(thumbId).toBeDefined();

    const later = Date.now() + 301_000;
    const spy = vi.spyOn(Date, 'now').mockReturnValue(later);
    try {
      expect((await b.n.messages(chatB)).some((x) => x.id === m.id)).toBe(false); // hidden at once
      await expect(b.n.openAttachment(f.id)).rejects.toThrow('attachment-expired'); // and not opened either (audit 2)
      await a.n.purgeExpired();
      await b.n.purgeExpired();
    } finally {
      spy.mockRestore();
    }
    for (const [d, chat] of [[a, chatA], [b, chatB]] as const) {
      const ids = (await d.n.messages(chat)).map((x) => x.id);
      expect(ids).not.toContain(m.id);
      expect(ids).not.toContain(f.id);
      expect(d.events.some((e) => e.type === 'messages-removed' && e.messageIds.includes(m.id))).toBe(true);
    }
    expect(server.blobs.has(f.attachment!.blobId)).toBe(false);
    expect(server.blobs.has(thumbId)).toBe(false);
    await expect(b.n.openAttachment(f.id)).rejects.toThrow();
    // The timer stays.
    expect((await b.n.chats())[0]!.disappearAfter).toBe(300);
  });

  it('ends with the same timer on both sides when both change it', async () => {
    const { a, b, chatA, chatB } = await pair();
    await a.n.setDisappearing(chatA, 300);
    await sleep(5);
    await b.n.setDisappearing(chatB, 86_400);
    await until(async () => (await a.n.chats())[0]!.disappearAfter === 86_400, 'alice takes the newer setting');
    await sleep(300);
    expect((await b.n.chats())[0]!.disappearAfter).toBe(86_400);
  });

  it('refuses malformed timers in received payloads', () => {
    const base = { v: 1, id: 'm1', at: Date.now() } as const;
    const ok = (p: object) => decodePayload(encodePayload(p as never)) !== null;
    expect(ok({ ...base, type: 'text', text: 'hi', expiresAfter: 300 })).toBe(true);
    expect(ok({ ...base, type: 'text', text: 'hi', expiresAfter: 30 })).toBe(false);
    expect(ok({ ...base, type: 'text', text: 'hi', expiresAfter: 300.5 })).toBe(false);
    expect(ok({ ...base, type: 'text', text: 'hi', expiresAfter: '300' })).toBe(false);
    expect(ok({ ...base, type: 'chat-settings', disappearAfter: 0 })).toBe(true);
    expect(ok({ ...base, type: 'chat-settings', disappearAfter: 3600 })).toBe(true);
    expect(ok({ ...base, type: 'chat-settings', disappearAfter: -1 })).toBe(false);
    expect(ok({ ...base, type: 'chat-settings' })).toBe(false);
  });
});

describe('D: voice messages', () => {
  const wave = () => Uint8Array.from({ length: 64 }, (_, i) => (i * 4) & 0xff);

  it('sends a recording with its length and waveform inside the encrypted message', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chatA = await a.n.openDirectChat(t.bId);
    const audio = new Uint8Array(4000).map((_, i) => i & 0xff);
    const sent = await a.n.sendVoice(chatA, new Blob([audio], { type: 'audio/webm;codecs=opus' }), 12_345, wave());
    expect(sent.attachment).toMatchObject({ mime: 'audio/webm', isImage: false, voice: { durationMs: 12_345 } });
    const got = await until(async () => (await b.n.messages(`d:${t.aId}`)).find((m) => m.id === sent.id), 'bob receives');
    expect(got.attachment!.voice!.durationMs).toBe(12_345);
    expect([...got.attachment!.voice!.waveform]).toEqual([...wave()]);
    const opened = await b.n.openAttachment(got.id);
    expect(opened.mime).toBe('audio/webm');
    expect(Buffer.from(await blobUrlBytes(opened.url)).equals(Buffer.from(audio))).toBe(true);
    expect(server.dump()).not.toContain('Voice message');
  });

  it('refuses what is not a short recording', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chatA = await a.n.openDirectChat(t.bId);
    const ok = new Blob([new Uint8Array(100)], { type: 'audio/mp4' });
    await expect(a.n.sendVoice(chatA, new Blob([new Uint8Array(100)], { type: 'text/html' }), 1000, wave())).rejects.toThrow('bad-voice');
    await expect(a.n.sendVoice(chatA, ok, 0, wave())).rejects.toThrow('bad-voice');
    await expect(a.n.sendVoice(chatA, ok, 6 * 60_000, wave())).rejects.toThrow('bad-voice');
    await expect(a.n.sendVoice(chatA, ok, 1000, new Uint8Array(10))).rejects.toThrow('bad-voice');
    await expect(a.n.sendVoice(chatA, new Blob([new Uint8Array(9 << 20)], { type: 'audio/mp4' }), 1000, wave())).rejects.toThrow('bad-voice');
    expect((await a.n.sendVoice(chatA, ok, 1000, wave())).attachment!.mime).toBe('audio/mp4');
  });

  it('drops received voice parts that are malformed', () => {
    const att = { blobId: 'b1', key: new Uint8Array(32), name: 'Voice message', mime: 'audio/webm', size: 10, sha256: new Uint8Array(32) };
    const ok = (voice: unknown, mime = 'audio/webm') => decodePayload(encodePayload({ v: 1, id: 'm1', at: Date.now(), type: 'attachment', attachment: { ...att, mime, voice } } as never)) !== null;
    expect(ok({ durationMs: 1000, waveform: new Uint8Array(64) })).toBe(true);
    expect(ok({ durationMs: 1000, waveform: new Uint8Array(63) })).toBe(false);
    expect(ok({ durationMs: -1, waveform: new Uint8Array(64) })).toBe(false);
    expect(ok({ durationMs: 1.5, waveform: new Uint8Array(64) })).toBe(false);
    expect(ok({ durationMs: 1000 })).toBe(false);
    expect(ok({ durationMs: 1000, waveform: new Uint8Array(64) }, 'image/png')).toBe(false);
  });

  it('drops a received voice message larger than an hour of recording could be (audit 2)', () => {
    const att = { blobId: 'b1', key: new Uint8Array(32), name: 'Voice message', mime: 'audio/webm', sha256: new Uint8Array(32), voice: { durationMs: 1000, waveform: new Uint8Array(64) } };
    const ok = (size: number) => decodePayload(encodePayload({ v: 1, id: 'm1', at: Date.now(), type: 'attachment', attachment: { ...att, size } } as never)) !== null;
    expect(ok(16 << 20)).toBe(true);
    expect(ok((16 << 20) + 1)).toBe(false);
  });
});

describe('C: expiry against a clock set back (audit 2)', () => {
  it("purges by the server's time when the device clock is behind it", async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chatA = await a.n.openDirectChat(t.bId);
    const chatB = `d:${t.aId}`;
    await until(async () => (await b.n.chats()).some((c) => c.id === chatB), 'bob has the chat');
    await a.n.setDisappearing(chatA, 300);
    await until(async () => (await b.n.chats())[0]!.disappearAfter === 300, 'bob sees the timer');
    const m = await a.n.sendText(chatA, 'five minutes');
    await until(async () => (await b.n.messages(chatB)).some((x) => x.id === m.id), 'bob receives');

    // Bob's phone was seized and its clock set back: the server's clock says the time has come.
    server.clockOffsetMs = 301_000;
    server.dropConnections();
    await until(() => b.events.some((e) => e.type === 'messages-removed' && e.messageIds.includes(m.id)), 'bob purges');
    expect((await b.n.messages(chatB)).some((x) => x.id === m.id)).toBe(false);
  });
});
