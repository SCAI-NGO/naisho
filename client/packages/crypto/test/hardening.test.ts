// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression tests for the security audit of the crypto core (blue team, 2026-12-02). Each test failed before its
// fix. Several use a malicious fake server or a modified client reaching into internals (`Any`).

import { describe, expect, it } from 'vitest';
import { b64url } from '../src/bytes.js';
import { FakeServer } from './fake-server.js';
import { device, registered, trust, until } from './helpers.js';

// biome-ignore lint: tests reach into internals on purpose
type Any = any;

describe('server contract hardening', () => {
  it('registers both OPAQUE slots, so the server cannot tell whether a duress password exists', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const acc = [...server.accounts.values()][0]!;
    expect(acc.records[0]).toBeTruthy();
    expect(acc.records[1]).toBeTruthy();
    const before = acc.records[1];
    await a.n.setDuressPassword('pw-alice', 'duress');
    await a.n.removeDuressPassword('pw-alice');
    expect(acc.records[1]).toBeTruthy();
    expect(acc.records[1]).not.toBe(before);
    expect(await a.n.hasDuressPassword()).toBe(false);
    await a.n.logout();
    await expect(a.n.login('login-alice', 'duress')).rejects.toThrow('login-failed');
    expect((await a.n.login('login-alice', 'pw-alice')).kind).toBe('ok');
  });

  it('pads every login/finish body to the same size, for both slots and for re-authentication', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.logout();
    await a.n.login('login-alice', 'pw-alice');
    await device(server).n.login('login-alice', 'pw-alice'); // a new device: pending
    await a.n.setDuressPassword('pw-alice', 'duress'); // reauth
    await a.n.logout();
    await a.n.login('login-alice', 'duress'); // slot 1
    expect(server.loginFinishSizes.length).toBe(4);
    expect(new Set(server.loginFinishSizes)).toEqual(new Set([1024]));
  });

  it('requires the password for sensitive calls; the duress password there destroys the account', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.setDuressPassword('pw-alice', 'duress');
    await expect(a.n.removeDevice('x'.repeat(22), 'wrong')).rejects.toThrow('wrong-password');
    await expect(a.n.removeDuressPassword('wrong')).rejects.toThrow('wrong-password');
    expect(await a.n.hasDuressPassword()).toBe(true);
    // A stolen session alone cannot destroy anything either.
    const token = (a.n as Any).api.token as string;
    const res = await server.fetch(`${server.baseUrl}/api/v1/account/jericho`, { method: 'POST', headers: { authorization: `Bearer ${token}` } });
    expect(res.status).toBe(403);
    expect(server.accounts.size).toBe(1);
    await expect(a.n.destroyAccount('duress')).rejects.toThrow('wiped');
    expect(server.accounts.size).toBe(0);
    expect(a.secure.map.size).toBe(0);
  });

  it('keeps KeyPackages and welcome routes away from the server (sealed pool entries)', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob joins');
    const dump = server.dump();
    for (const d of [a, b]) {
      const ctx = (d.n as Any).ctx;
      expect(dump).not.toContain(b64url(ctx.device.welcomeRoute));
      expect(dump).not.toContain(Buffer.from(ctx.account.identity.pk).toString('latin1'));
    }
  });

  it('pages a route over HTTP until an empty page', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob joins');
    for (let i = 0; i < 5; i++) await a.n.sendText(chat, `m${i}`);
    const B = b.n as Any;
    server.routePageMessages = 2;
    const last = await B.run(async () => {
      const g = [...B.ctx.groups.values()].find((x: Any) => x.kind === 'direct');
      g.cursor = 0;
      await B.catchUp(B.ctx, g);
      return g.cursor;
    });
    const route = server.routes.get(b64url([...B.ctx.groups.values()].find((x: Any) => x.kind === 'direct').route))!;
    expect(last).toBe(route.msgs.at(-1)!.s);
  });
});
