// SPDX-License-Identifier: AGPL-3.0-or-later
// The v1 additions (additions spec B, C, D) against the in-memory fake server.

import { describe, expect, it } from 'vitest';
import { parseInviteCode } from '../src/codes.js';
import { FakeServer } from './fake-server.js';
import { device, registered, trust, until } from './helpers.js';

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
