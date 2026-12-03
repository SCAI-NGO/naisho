// SPDX-License-Identifier: AGPL-3.0-or-later
// Encrypted backup and moving to a new phone (0.2.0 spec §5) against the in-memory fake server.

import { describe, expect, it } from 'vitest';
import { backupInstance } from '../src/backup.js';
import { FakeServer } from './fake-server.js';
import { type TestDevice, device, linkDevice, registered, trust, until } from './helpers.js';

const bytesOf = async (b: Blob) => new Uint8Array(await b.arrayBuffer());
const texts = async (d: TestDevice, chat: string) => (await d.n.messages(chat)).map((m) => m.text).filter(Boolean);

async function setup() {
  const server = new FakeServer();
  const a = await registered(server, 'alice');
  const b = await registered(server, 'bob');
  const c = await registered(server, 'carol');
  const ab = await trust(a, b);
  const ac = await trust(a, c);
  await trust(b, c);
  const direct = await a.n.openDirectChat(ab.bId);
  await until(async () => (await b.n.chats()).find((x) => x.id === `d:${ab.aId}`), 'bob has the 1:1 chat');
  const group = await a.n.createGroup('plotters', [ab.bId, ac.bId]);
  await until(() => a.events.filter((e) => e.type === 'group-add-result' && e.chatId === group && e.ok).length === 2, 'b and c added');
  await until(async () => (await c.n.chats()).find((x) => x.id === group)?.memberIds.length === 2, 'carol sees everyone');
  return { server, a, b, c, ids: { a: ab.aId, b: ab.bId, c: ac.bId }, direct, group };
}

describe('§5 backup', () => {
  it('restores keys, contacts and history on a new phone, and the chats work again', async () => {
    const { server, a, b, c, ids, direct, group } = await setup();
    const m1 = await a.n.sendText(direct, 'before the backup');
    await until(async () => (await texts(b, `d:${ids.a}`)).includes('before the backup'), 'bob has it');
    await b.n.sendText(group, 'group hello');
    await until(async () => (await texts(a, group)).includes('group hello'), 'alice has the group message');

    const backup = await a.n.createBackup('pw-alice');
    expect(backup.recoveryCode).toMatch(/^naisho-backup:/);
    expect((await a.n.backupInfo())?.deviceId).toBe(backup.info.deviceId);
    expect((await a.n.devices()).find((d) => d.deviceId === backup.info.deviceId)?.backup).toBe(true);
    const file = await bytesOf(backup.file);
    expect(await backupInstance(file, backup.recoveryCode)).toBe(server.baseUrl);

    // Alice loses her phone. The new one restores the backup; the old one is thrown out.
    const phone = device(server);
    const r = await phone.n.restoreBackup(file, backup.recoveryCode, 'login-alice', 'pw-alice');
    expect(r.kind).toBe('ok');
    expect((await phone.n.contacts()).map((x) => x.displayName).sort()).toEqual(['bob', 'carol']);
    expect((await phone.n.messages(direct)).find((m) => m.id === m1.id)?.text).toBe('before the backup');
    expect(await phone.n.backupInfo()).toBeNull(); // the backup's device is now this phone
    expect((await phone.n.devices()).map((d) => d.deviceId)).toEqual([r.kind === 'ok' && r.session.deviceId]);

    // The contacts' apps put the phone into the 1:1 chat and the group again.
    await until(async () => (await phone.n.chats()).some((x) => x.id === direct), 'the 1:1 chat is back');
    await until(async () => (await phone.n.chats()).find((x) => x.id === group)?.memberIds.length === 2, 'the group is back');
    await phone.n.sendText(direct, 'new phone, who dis');
    await until(async () => (await texts(b, `d:${ids.a}`)).includes('new phone, who dis'), 'bob reads the new phone');
    await b.n.sendText(`d:${ids.a}`, 'welcome back');
    await until(async () => (await texts(phone, direct)).includes('welcome back'), 'the phone reads bob');
    await c.n.sendText(group, 'all here?');
    await until(async () => (await texts(phone, group)).includes('all here?'), 'the phone reads the group');
    await phone.n.sendText(group, 'yes');
    await until(async () => (await texts(b, group)).includes('yes') && (await texts(c, group)).includes('yes'), 'the group reads the phone');
    // Alice created the group and is still its admin, for herself and for the others (audit M3: one commit).
    expect((await phone.n.chats()).find((x) => x.id === group)?.isAdmin).toBe(true);
    expect((await b.n.chats()).find((x) => x.id === group)?.admins).toEqual([ids.a]);
    // Nobody flagged anything: the stale devices left by the rules.
    for (const x of [b, c]) expect((await x.n.chats()).some((ch) => ch.compromised)).toBe(false);
    expect(ids.c).toBeTruthy();
  });

  it('needs the code and the password, and only the newest backup works', async () => {
    const { server, a } = await setup();
    const first = await a.n.createBackup('pw-alice');
    const second = await a.n.createBackup('pw-alice');
    expect((await a.n.devices()).filter((d) => d.backup).map((d) => d.deviceId)).toEqual([second.info.deviceId]);
    const phone = device(server);
    const f2 = await bytesOf(second.file);
    await expect(phone.n.restoreBackup(f2, first.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-wrong-code');
    // A damaged file, or no backup at all, looks like a wrong code: the file has no header in the clear.
    await expect(phone.n.restoreBackup(f2.slice(0, 100), second.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-wrong-code');
    await expect(phone.n.restoreBackup(new TextEncoder().encode('%PDF-1.7'), second.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-wrong-code');
    expect(new TextDecoder().decode(f2.slice(0, 64))).not.toMatch(/NAISHO|naisho/);
    expect(second.fileName).toMatch(/^backup-\d{4}-\d{2}-\d{2}\.bin$/);
    await expect(phone.n.restoreBackup(f2, second.recoveryCode, 'login-alice', 'wrong')).rejects.toThrow('login-failed');
    await expect(phone.n.restoreBackup(await bytesOf(first.file), first.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-device-gone');
    await a.n.deleteBackup('pw-alice');
    expect(await a.n.backupInfo()).toBeNull();
    await expect(phone.n.restoreBackup(f2, second.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-device-gone');
  });

  it('makes the restored file useless once the phone is restored, and a new backup replaces the old (audit H1)', async () => {
    const { server, a } = await setup();
    const backup = await a.n.createBackup('pw-alice');
    const file = await bytesOf(backup.file);
    const phone = device(server);
    const r = await phone.n.restoreBackup(file, backup.recoveryCode, 'login-alice', 'pw-alice');
    expect(r.kind === 'ok' && r.session.deviceId).not.toBe(backup.info.deviceId); // a device of its own
    expect(await phone.secure.get('device-id')).not.toEqual(new TextEncoder().encode(backup.info.deviceId));
    const thief = device(server);
    await expect(thief.n.restoreBackup(file, backup.recoveryCode, 'login-alice', 'pw-alice')).rejects.toThrow('backup-device-gone');
    expect(await thief.n.rememberedLogin()).toBeNull(); // a failed restore leaves nothing behind
    const next = await phone.n.createBackup('pw-alice');
    expect((await phone.n.backupInfo())?.deviceId).toBe(next.info.deviceId);
    await phone.n.deleteBackup('pw-alice');
    expect(await phone.n.backupInfo()).toBeNull();
    // (the thief's attempt left a pending device, which expires on its own and can do nothing)
    expect((await phone.n.devices()).filter((d) => !d.pending)).toHaveLength(1);
  });

  it('leaves disappearing messages out of the file (audit M1)', async () => {
    const { server, a, b, ids, direct } = await setup();
    await a.n.sendText(direct, 'kept');
    await a.n.setDisappearing(direct, 3600);
    await a.n.sendText(direct, 'gone in an hour');
    await until(async () => (await texts(b, `d:${ids.a}`)).includes('gone in an hour'), 'bob has it');
    const backup = await a.n.createBackup('pw-alice');
    const phone = device(server);
    await phone.n.restoreBackup(await bytesOf(backup.file), backup.recoveryCode, 'login-alice', 'pw-alice');
    const restored = await texts(phone, direct);
    expect(restored).toContain('kept');
    expect(restored).not.toContain('gone in an hour');
  });

  it('survives a password change', async () => {
    const { server, a } = await setup();
    const backup = await a.n.createBackup('pw-alice');
    await a.n.changePassword('pw-alice', 'pw-new');
    const phone = device(server);
    const r = await phone.n.restoreBackup(await bytesOf(backup.file), backup.recoveryCode, 'login-alice', 'pw-new');
    expect(r.kind).toBe('ok');
  });

  it('runs Jericho for the duress password, as the login does', async () => {
    const { server, a } = await setup();
    await a.n.setDuressPassword('pw-alice', 'pw-duress');
    const backup = await a.n.createBackup('pw-alice');
    const phone = device(server);
    const r = await phone.n.restoreBackup(await bytesOf(backup.file), backup.recoveryCode, 'login-alice', 'pw-duress');
    expect(r.kind).toBe('fresh');
    const again = device(server);
    await expect(again.n.login('login-alice', 'pw-alice')).rejects.toThrow();
  });

  it('restores a backup that is older than the devices the account linked since', async () => {
    const { server, a, b, ids, direct } = await setup();
    const backup = await a.n.createBackup('pw-alice');
    const a2 = await linkDevice(server, a, 'alice'); // a newer device list than the one in the backup
    await until(async () => (await a2.n.chats()).some((x) => x.id === direct), 'the linked device has the chat');
    const phone = device(server);
    await phone.n.restoreBackup(await bytesOf(backup.file), backup.recoveryCode, 'login-alice', 'pw-alice');
    await until(async () => (await phone.n.chats()).some((x) => x.id === direct), 'the 1:1 chat is back');
    await phone.n.sendText(direct, 'still me');
    await until(async () => (await texts(b, `d:${ids.a}`)).includes('still me'), 'bob reads the phone');
    expect((await phone.n.devices()).length).toBe(1); // the linked device went too
  });

  it('keeps linked devices from mistaking the backup for a device of their own', async () => {
    const { server, a } = await setup();
    const a2 = await linkDevice(server, a, 'alice');
    const backup = await a.n.createBackup('pw-alice');
    await until(async () => (await a2.n.backupInfo())?.deviceId === backup.info.deviceId, 'the other device sees the backup');
    expect((await a2.n.devices()).filter((d) => d.backup)).toHaveLength(1);
  });
});
