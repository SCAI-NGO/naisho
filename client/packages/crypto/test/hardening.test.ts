// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression tests for the security audit of the crypto core (blue team, 2026-12-02). Each test failed before its
// fix. Several use a malicious fake server or a modified client reaching into internals (`Any`).

import { encode } from '@msgpack/msgpack';
import { describe, expect, it } from 'vitest';
import { seal } from '../src/aead.js';
import { b64url, hex } from '../src/bytes.js';
import { encodePayload } from '../src/messages.js';
import { openPoolEntry } from '../src/pool.js';
import { na, randomBytes } from '../src/sodium.js';
import { FakeServer } from './fake-server.js';
import { device, linkDevice, registered, sleep, trust, until } from './helpers.js';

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
    await until(async () => (await a.n.messages(chat)).every((m) => m.state === 'delivered'), 'all delivered');
    await sleep(300);
    const B = b.n as Any;
    server.routePageMessages = 2;
    const [last, expected] = await B.run(async () => {
      // (both sides may have created a 1:1 group; take the one that carries the five messages)
      const g = [...B.ctx.groups.values()].find((x: Any) => x.kind === 'direct' && (server.routes.get(b64url(x.route))?.msgs.length ?? 0) >= 5);
      const msgs = server.routes.get(b64url(g.route))!.msgs;
      g.cursor = 0;
      await B.catchUp(B.ctx, g);
      return [g.cursor, msgs.at(-1)!.s];
    });
    expect(last).toBe(expected);
  });
});

/** A fake contact record as a malicious own device would sync it. */
function evilContact(name: string) {
  const evil = na().crypto_sign_keypair();
  return { id: hex(evil.publicKey), identityKey: evil.publicKey, poolId: randomBytes(32), poolSecret: randomBytes(32), trustSecret: randomBytes(32), displayName: name, state: 'trusted', trustedAt: Date.now(), trustCursor: 0 };
}

/** With a seized device's MLS client, builds a group with the victim's other device and calls it "self". */
async function secondSelfGroup(seized: Any, outsider: Any): Promise<{ mls: Any; gid: Uint8Array }> {
  const ctx2 = seized.ctx;
  const claimed = await outsider.api.claimKeyPackages(ctx2.account.poolId);
  const victim = claimed.find((k: Any) => k.deviceId !== ctx2.deviceId);
  const entry = (await openPoolEntry(ctx2.account.poolId, ctx2.account.poolSecret, victim.deviceId, victim.entry))!;
  const mls = ctx2.mls;
  const gid = mls.createGroup();
  const out = mls.addMembers(gid, [entry.keyPackage]);
  mls.mergePending(gid);
  const metaKey = mls.exportSecret(gid, 'naisho/v1/group-meta', gid, 32);
  await outsider.api.postRoute(entry.welcomeRoute, 'welcome', encode({ w: out.welcome, m: seal(metaKey, encode({ kind: 'self', name: '' }), gid) }));
  return { mls, gid };
}

describe('H1: only the pinned self group syncs account state', () => {
  it('refuses a second "self" group and the contacts it pushes', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const outsider = await registered(server, 'mallory');
    const a2 = await linkDevice(server, a, 'alice');
    const { mls, gid } = await secondSelfGroup(a2.n as Any, outsider.n as Any);
    await sleep(300);
    const route = mls.exportSecret(gid, 'naisho/v1/route', gid, 32);
    const contact = evilContact('totally-bob');
    await (outsider.n as Any).api.postRoute(route, 'app', mls.encrypt(gid, encodePayload({ v: 1, id: 'x1', at: Date.now(), type: 'self-sync', contact } as Any)));
    await sleep(500);
    expect((await a.n.contacts()).find((x) => x.displayName === 'totally-bob')).toBeUndefined();
    expect([...(a.n as Any).ctx.groups.values()].filter((g: Any) => g.kind === 'self')).toHaveLength(1);
  });

  it('validates every field of a synced contact, also from the real self group', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const a2 = await linkDevice(server, a, 'alice');
    await until(async () => (a2.n as Any).ctx.groups.size === 1, 'a2 in the self group');
    const A2 = a2.n as Any;
    const bad = [
      { ...evilContact('short-secret'), trustSecret: randomBytes(16) },
      { ...evilContact('wrong-id'), id: '00'.repeat(32) },
      { ...evilContact('odd-state'), state: 'owner' },
      { ...evilContact('myself'), identityKey: A2.ctx.account.identity.pk, id: hex(A2.ctx.account.identity.pk) },
    ];
    await A2.run(async () => {
      const g = A2.selfGroup(A2.ctx);
      for (const contact of bad) await A2.groupSend(A2.ctx, g, { v: 1, id: `id-${contact.displayName}`, at: Date.now(), type: 'self-sync', contact });
      await A2.groupSend(A2.ctx, g, { v: 1, id: 'good', at: Date.now(), type: 'self-sync', contact: evilContact('well-formed') });
    });
    await until(async () => (await a.n.contacts()).find((x) => x.displayName === 'well-formed'), 'the well-formed one arrives');
    expect((await a.n.contacts()).map((x) => x.displayName)).toEqual(['well-formed']);
  });
});
