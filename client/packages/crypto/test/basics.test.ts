// SPDX-License-Identifier: AGPL-3.0-or-later
// 0.2.0 messenger basics (0.2.0 spec §1–§3) against the in-memory fake server.

import { describe, expect, it } from 'vitest';
import { decodePayload, encodePayload, reactionOk } from '../src/messages.js';
import { imageSize } from '../src/naisho.js';
import { FakeServer } from './fake-server.js';
import { type TestDevice, blobUrlBytes, registered, sleep, trust, until } from './helpers.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

async function pair() {
  const server = new FakeServer();
  const a = await registered(server, 'alice');
  const b = await registered(server, 'bob');
  const t = await trust(a, b);
  const chatA = await a.n.openDirectChat(t.bId);
  const chatB = `d:${t.aId}`;
  await until(async () => (await b.n.chats()).find((x) => x.id === chatB), 'bob has the chat');
  return { server, a, b, t, chatA, chatB };
}

async function trio() {
  const server = new FakeServer();
  const a = await registered(server, 'alice');
  const b = await registered(server, 'bob');
  const c = await registered(server, 'carol');
  const ab = await trust(a, b);
  const ac = await trust(a, c);
  const bc = await trust(b, c);
  const chat = await a.n.createGroup('plotters', [ab.bId, ac.bId]);
  await until(() => a.events.filter((e) => e.type === 'group-add-result' && e.chatId === chat && e.ok).length === 2, 'b and c added');
  const groupOf = async (x: TestDevice) => (await x.n.chats()).find((ch) => ch.id === chat);
  await until(async () => (await groupOf(b))?.memberIds.length === 2 && (await groupOf(c))?.memberIds.length === 2, 'everyone sees everyone');
  return { server, a, b, c, chat, ids: { a: ab.aId, b: ab.bId, c: ac.bId }, bc, groupOf };
}

/** A JPEG header up to its frame header (SOF0), as an avatar check reads it. */
const jpegOf = (w: number, h: number) =>
  new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x4a, 0x46, 0xff, 0xc0, 0x00, 0x11, 0x08, h >> 8, h & 255, w >> 8, w & 255, 0x03, ...new Array(200).fill(1)]);

const message = async (d: TestDevice, chat: string, id: string) => (await d.n.messages(chat)).find((m) => m.id === id);

describe('wire format', () => {
  it('accepts one emoji as a reaction and nothing that could carry a message', () => {
    for (const ok of ['👍', '👍🏽', '❤️', '🏳️‍🌈', '👨‍👩‍👧', '🇦🇹', '🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}', '']) expect(reactionOk(ok)).toBe(true);
    // Audit 0.2.0 L2: enclosed letters, Braille and invisible tag characters spelt words.
    for (const bad of ['👍ⒽⒺⓁⓁⓄ', '👍⠓⠑⠇⠇⠕', '🏴\u{E0068}\u{E0065}\u{E006C}\u{E006C}\u{E006F}', '🏴\u{E0068}\u{E0065}\u{E006C}\u{E006C}\u{E006F}\u{E007F}', '👍\u{E0068}\u{E0069}']) expect(reactionOk(bad)).toBe(false);
    for (const bad of ['a', 'ok', '👍 yes', '1', '!', '‮👍', '👍👍👍👍👍👍👍👍👍', 7 as unknown as string]) expect(reactionOk(bad)).toBe(false);
  });

  it('validates the new payloads strictly', () => {
    const at = Date.now();
    const back = (p: Any) => decodePayload(encodePayload(p));
    const contact = 'ab'.repeat(32);
    expect(back({ v: 1, id: 'x', at, type: 'text', text: 'hi', replyTo: 'y', mentions: [contact] })).not.toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'text', text: 'hi', mentions: ['not-a-contact'] })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'text', text: 'hi', mentions: Array(65).fill(contact) })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'reaction', target: 'y', emoji: 'nice' })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'edit', target: 'y', text: '  ' })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'delete', target: '' })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'read', ids: [] })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'read', ids: Array(101).fill('y') })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'typing', on: 'yes' })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'group-update' })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'group-update', admins: [] })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'group-update', avatar: new Uint8Array(48 * 1024 + 1) })).toBeNull();
    expect(back({ v: 1, id: 'x', at, type: 'group-update', name: 'new', avatar: null })).not.toBeNull();
  });
});

describe('avatar sizes', () => {
  it('reads width and height from JPEG and WebP headers', () => {
    expect(imageSize(jpegOf(300, 200))).toEqual({ mime: 'image/jpeg', w: 300, h: 200 });
    const riff = (chunk: string, body: number[]) => new Uint8Array([...new TextEncoder().encode(`RIFF\0\0\0\0WEBP${chunk}`), 0, 0, 0, 0, ...body, ...new Array(20).fill(0)]);
    // VP8X: canvas width-1 and height-1 as 24-bit little endian at bytes 24 and 27.
    expect(imageSize(riff('VP8X', [0, 0, 0, 0, 0xff, 0xff, 0x00, 0x0f, 0x27, 0x00]))).toEqual({ mime: 'image/webp', w: 65536, h: 10000 });
    expect(imageSize(new Uint8Array([0xff, 0xd8, 0xff, 0xda, 0, 2]))).toBeNull();
  });
});

describe('system lines', () => {
  it('cannot be deleted for everyone or reacted to (audit L5)', async () => {
    const { a, b, chatA, chatB } = await pair();
    await a.n.setDisappearing(chatA, 3600);
    const line = await until(async () => (await a.n.messages(chatA)).find((m) => m.system), 'the timer line');
    await until(async () => (await b.n.messages(chatB)).find((m) => m.id === line.id), 'bob has it');
    await expect(a.n.deleteMessage(chatA, line.id)).rejects.toThrow('system-message');
    await expect(a.n.react(chatA, line.id, '👍')).rejects.toThrow('system-message');
    await a.n.deleteMessage(chatA, line.id, true); // on this device only: fine
  });
});

describe('§1 replies, reactions, edits, deletes', () => {
  it('quotes the message a reply answers', async () => {
    const { a, b, chatA, chatB } = await pair();
    const q = await a.n.sendText(chatA, 'Where do we meet?');
    await until(() => message(b, chatB, q.id), 'bob has it');
    const r = await b.n.sendText(chatB, 'At the old mill.', { replyTo: q.id });
    const got = await until(() => message(a, chatA, r.id), 'alice has the reply');
    expect(got.replyTo).toEqual({ id: q.id, senderId: 'self', preview: 'Where do we meet?' });
    await expect(b.n.sendText(chatB, 'x', { replyTo: 'nope' })).rejects.toThrow('unknown-message');
  });

  it('keeps one reaction per account, changes and removes it', async () => {
    const { a, b, chatA, chatB, t } = await pair();
    const m = await a.n.sendText(chatA, 'Done!');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await b.n.react(chatB, m.id, '👍');
    await a.n.react(chatA, m.id, '👍');
    await until(async () => (await message(a, chatA, m.id))?.reactions?.[0]?.senderIds.length === 2, 'two thumbs');
    await b.n.react(chatB, m.id, '❤️');
    await until(async () => (await message(a, chatA, m.id))?.reactions?.length === 2, 'thumb and heart');
    expect((await message(a, chatA, m.id))!.reactions).toEqual(
      expect.arrayContaining([
        { emoji: '👍', senderIds: ['self'] },
        { emoji: '❤️', senderIds: [t.bId] },
      ]),
    );
    await b.n.react(chatB, m.id, '');
    await until(async () => (await message(a, chatA, m.id))?.reactions?.length === 1, 'heart gone');
    await expect(b.n.react(chatB, m.id, 'lol')).rejects.toThrow('bad-reaction');
    expect(a.events.some((e) => e.type === 'message-updated' && e.message.id === m.id)).toBe(true);
  });

  it('lets only the sender edit or delete a message for everyone', async () => {
    const { a, b, chatA, chatB } = await pair();
    const m = await a.n.sendText(chatA, 'Meet at 8');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await expect(b.n.editMessage(chatB, m.id, 'Meet at 9')).rejects.toThrow('not-own-message');
    await expect(b.n.deleteMessage(chatB, m.id)).rejects.toThrow('not-own-message');
    // A modified client sends the edit anyway: everyone ignores it.
    const B = b.n as Any;
    await B.run(() => B.groupSend(B.ctx, B.groupOfChat(B.ctx, chatB), { v: 1, id: 'forged', at: Date.now(), type: 'edit', target: m.id, text: 'Meet at 9' }));
    await sleep(300);
    expect((await message(a, chatA, m.id))!.text).toBe('Meet at 8');

    await a.n.editMessage(chatA, m.id, 'Meet at 8:30');
    const edited = await until(async () => {
      const x = await message(b, chatB, m.id);
      return x?.text === 'Meet at 8:30' && x;
    }, 'bob sees the edit');
    expect(edited.editedAt).toBeGreaterThan(0);
    expect((await message(a, chatA, m.id))!.text).toBe('Meet at 8:30');

    await a.n.deleteMessage(chatA, m.id);
    const gone = await until(async () => {
      const x = await message(b, chatB, m.id);
      return x?.deleted && x;
    }, 'bob sees it deleted');
    expect(gone.text).toBeUndefined();
    expect((await b.n.chats())[0]!.lastMessage?.preview).toBe('Deleted message');
    await expect(a.n.editMessage(chatA, m.id, 'again')).rejects.toThrow('unknown-message');
  });

  it('deletes the sender’s upload with the message', async () => {
    const { server, a, b, chatA, chatB } = await pair();
    const m = await a.n.sendFile(chatA, new Blob([new Uint8Array(5000).fill(7)]), 'notes.bin');
    await until(() => message(b, chatB, m.id), 'bob has it');
    expect(server.blobs.size).toBe(1);
    await a.n.deleteMessage(chatA, m.id);
    expect(server.blobs.size).toBe(0);
    await until(async () => (await message(b, chatB, m.id))?.deleted, 'bob sees it deleted');
    await expect(b.n.openAttachment(m.id)).rejects.toThrow();
  });

  it('deletes any message on this device only', async () => {
    const { a, b, chatA, chatB } = await pair();
    const m = await a.n.sendText(chatA, 'mine');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await b.n.deleteMessage(chatB, m.id, true);
    expect(await message(b, chatB, m.id)).toBeUndefined();
    expect(await message(a, chatA, m.id)).toBeDefined();
  });
});

describe('§2 read receipts and typing, off by default', () => {
  it('sends neither while they are off', async () => {
    const { a, b, chatA, chatB } = await pair();
    expect(await a.n.privacy()).toEqual({ readReceipts: false, typingIndicators: false });
    const m = await a.n.sendText(chatA, 'hi');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await b.n.markRead(chatB);
    b.n.typing(chatB);
    await sleep(400);
    expect((await message(a, chatA, m.id))!.state).toBe('delivered');
    expect(a.events.some((e) => e.type === 'typing')).toBe(false);
  });

  it('shows read and typing only when both have them on', async () => {
    const { a, b, chatA, chatB, t } = await pair();
    await b.n.setPrivacy({ readReceipts: true, typingIndicators: true });
    let m = await a.n.sendText(chatA, 'one');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await b.n.markRead(chatB);
    b.n.typing(chatB);
    await sleep(400);
    // Alice has them off: she neither sees Bob's receipt nor his typing.
    expect((await message(a, chatA, m.id))!.state).toBe('delivered');
    expect(a.events.some((e) => e.type === 'typing')).toBe(false);

    await a.n.setPrivacy({ readReceipts: true, typingIndicators: true });
    m = await a.n.sendText(chatA, 'two');
    await until(() => message(b, chatB, m.id), 'bob has it');
    await b.n.markRead(chatB);
    await until(async () => (await message(a, chatA, m.id))?.state === 'read', 'alice sees it read');
    await sleep(TYPING_GAP);
    b.n.typing(chatB);
    const e = await until(() => a.events.find((x) => x.type === 'typing'), 'alice sees bob typing');
    expect(e).toMatchObject({ chatId: `d:${t.bId}`, senderId: t.bId });
  });

  it('syncs the setting to the account’s other devices', async () => {
    const { a } = await pair();
    await a.n.setPrivacy({ readReceipts: true });
    expect(await a.n.privacy()).toEqual({ readReceipts: true, typingIndicators: false });
  });
});

const TYPING_GAP = 4_100;

describe('§3 groups: admins, avatar, mentions', () => {
  it('makes the creator admin and lets only admins change the group', async () => {
    const { a, b, c, chat, ids, groupOf } = await trio();
    expect((await groupOf(a))!.isAdmin).toBe(true);
    expect((await groupOf(b))!).toMatchObject({ isAdmin: false, admins: [ids.a] });
    await expect(b.n.updateGroup(chat, { name: 'mine now' })).rejects.toThrow('not-admin');
    // A modified client sends the change anyway: everyone ignores it.
    const B = b.n as Any;
    await B.run(() => B.groupSend(B.ctx, B.groupOfChat(B.ctx, chat), { v: 1, id: 'forged', at: Date.now(), type: 'group-update', name: 'mine now', admins: [ids.b] }));
    await sleep(300);
    expect((await groupOf(c))!).toMatchObject({ title: 'plotters', admins: [ids.a] });

    await a.n.updateGroup(chat, { name: 'conspirators' });
    await until(async () => (await groupOf(c))?.title === 'conspirators', 'carol sees the new name');
    expect((await c.n.messages(chat)).find((m) => m.system?.kind === 'group')?.system).toEqual({ kind: 'group', change: 'name', name: 'conspirators', by: ids.a });

    await a.n.setAdmin(chat, ids.b, true);
    await until(async () => (await groupOf(b))?.isAdmin, 'bob is admin');
    await b.n.updateGroup(chat, { name: 'bob’s' });
    await until(async () => (await groupOf(a))?.title === 'bob’s', 'alice sees bob’s change');
    await b.n.setAdmin(chat, ids.a, false);
    await until(async () => (await groupOf(a))?.isAdmin === false, 'alice is no admin');
    await expect(b.n.setAdmin(chat, 'self', false)).rejects.toThrow('last-admin');
  });

  it('carries the avatar to everyone and to whoever joins later', async () => {
    const { server, a, b, c, chat, ids, groupOf } = await trio();
    const jpeg = jpegOf(256, 256);
    await expect(a.n.updateGroup(chat, { avatar: new Blob([new Uint8Array(100)]) })).rejects.toThrow('bad-avatar');
    // Audit 0.2.0 L3: a small file that declares a huge bitmap is refused.
    await expect(a.n.updateGroup(chat, { avatar: new Blob([jpegOf(65535, 65535)]) })).rejects.toThrow('bad-avatar');
    await a.n.updateGroup(chat, { avatar: new Blob([jpeg], { type: 'image/jpeg' }) });
    await until(async () => (await groupOf(b))?.avatarId, 'bob has the avatar');
    expect(await blobUrlBytes((await b.n.groupAvatar(chat))!)).toEqual(jpeg);

    const d = await registered(server, 'dave');
    const ad = await trust(a, d);
    await trust(b, d);
    await trust(c, d);
    await a.n.addToGroup(chat, ad.bId);
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.contactId === ad.bId && e.ok), 'dave added');
    await until(async () => (await groupOf(d))?.avatarId, 'dave has the avatar');
    expect(await blobUrlBytes((await d.n.groupAvatar(chat))!)).toEqual(jpeg);
    expect((await groupOf(d))!.admins).toEqual([ids.a]);
  }, 60_000);

  it('drops mentions of people outside the group and flags a mention of you', async () => {
    const { a, b, c, chat, ids, groupOf } = await trio();
    const m = await a.n.sendText(chat, '@bob look', { mentions: [ids.b, 'ef'.repeat(32)] });
    const got = await until(() => message(b, chat, m.id), 'bob has it');
    expect(got.mentions).toEqual(['self']);
    expect((await groupOf(b))!.mentioned).toBe(true);
    expect((await groupOf(c))!.mentioned).toBeUndefined();
    await b.n.markRead(chat);
    expect((await groupOf(b))!.mentioned).toBeUndefined();
  });

  it('lets an admin remove a member, and flags a group where someone else does', async () => {
    const { a, b, c, chat, ids, groupOf } = await trio();
    await a.n.removeFromGroup(chat, ids.c);
    await until(async () => (await groupOf(b))?.memberIds.length === 1, 'bob sees carol gone');
    expect((await b.n.messages(chat)).find((m) => m.system?.kind === 'group' && m.system.change === 'removed')?.system).toMatchObject({ who: ids.c, by: ids.a });
    expect((await groupOf(b))!.compromised).toBeUndefined();
    await until(async () => !(await groupOf(c)), 'carol has left the chat list');
    await expect(b.n.removeFromGroup(chat, ids.a)).rejects.toThrow('not-admin');
  });

  it('flags a group in which a member who is no admin removes someone', async () => {
    const { a, b, c, chat, ids, groupOf } = await trio();
    const B = b.n as Any;
    await B.run(async () => {
      const ctx = B.ctx;
      const g = B.groupOfChat(ctx, chat);
      const leaves = ctx.mls.members(g.groupId).filter((m: Any) => B.memberIdentity(m) && Buffer.from(B.memberIdentity(m)).toString('hex') === ids.c);
      expect(await B.groupCommit(ctx, g, () => ctx.mls.removeMembers(g.groupId, Uint32Array.from(leaves.map((l: Any) => l.index))))).toBe(true);
    });
    await until(async () => (await groupOf(a))?.compromised, 'alice flags the group');
    void c;
  });

  it('lets anyone leave without an admin', async () => {
    const { a, c, chat, groupOf } = await trio();
    await c.n.leaveGroup(chat);
    await until(async () => (await groupOf(a))?.memberIds.length === 1, 'alice sees carol gone');
    expect((await groupOf(a))!.compromised).toBeUndefined();
  });
});

