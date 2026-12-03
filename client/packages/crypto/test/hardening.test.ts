// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression tests for the security audit of the crypto core (blue team, 2026-12-02). Each test failed before its
// fix. Several use a malicious fake server or a modified client reaching into internals (`Any`).

import { encode } from '@msgpack/msgpack';
import { describe, expect, it } from 'vitest';
import { seal } from '../src/aead.js';
import { b64url, equal as equalBytes, fromB64url, hex, utf8 } from '../src/bytes.js';
import { decodeLinkCode, linkCommitment, linkKeys } from '../src/link.js';
import { decodePayload, encodePayload, sanitiseFileName } from '../src/messages.js';
import { openPoolEntry, sealPoolEntry } from '../src/pool.js';
import { timing } from '../src/naisho.js';
import { sskWrapId } from '../src/ssk.js';
import { na, randomBytes } from '../src/sodium.js';
import { FakeServer } from './fake-server.js';
import { device, indexedDbNames, linkDevice, registered, sleep, trust, until } from './helpers.js';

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
    const A = a.n as Any;
    const route = randomBytes(32);
    for (let i = 0; i < 5; i++) server.post(b64url(route), 'app', randomBytes(100));
    server.routePageMessages = 2;
    const g = { groupId: randomBytes(16), kind: 'group', name: '', route, cursor: 0 };
    await A.run(() => A.catchUp(A.ctx, g));
    expect(g.cursor).toBe(server.routes.get(b64url(route))!.seq);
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

describe('H2: removing a device revokes it', () => {
  async function setup() {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob joins');
    const a2 = await linkDevice(server, a, 'alice');
    await until(async () => (await a2.n.chats()).find((x) => x.id === chat), 'a2 in the 1:1');
    const seized = (a2.n as Any).ctx;
    const a2id = seized.deviceId as string;
    await a.n.removeDevice(a2id, 'pw-alice');
    return { server, a, b, a2, t, chat, seized, a2id };
  }

  it('refuses the removed device even when a compelled server lists it again', async () => {
    const { server, a, b, t, seized, a2id } = await setup();
    // The server re-activates the removed device and serves fresh KeyPackages of it from the pool.
    server.devices.set(a2id, { deviceId: a2id, accountId: (a.n as Any).ctx.accountId, publicKey: randomBytes(32), pending: false, createdAt: Date.now() });
    const kp = seized.mls.keyPackages(1, false)[0];
    const entry = await sealPoolEntry(seized.account.poolId, seized.account.poolSecret, a2id, kp, seized.device.welcomeRoute);
    server.pools.get(b64url(seized.account.poolId))!.devices.set(a2id, { entries: [b64url(entry), b64url(entry), b64url(entry)] });
    // Alice's other device and bob both skip it when they claim alice's pool.
    const A = a.n as Any;
    const own = await A.run(() => A.claimFor(A.ctx, A.ctx.account.poolId, A.ctx.account.poolSecret, A.ctx.account.identity.pk, A.ctx.deviceId));
    expect(own.kps).toHaveLength(0);
    const B = b.n as Any;
    const alice = B.ctx.contacts.get(t.aId);
    const theirs = await B.run(() => B.claimFor(B.ctx, alice.poolId, alice.poolSecret, alice.identityKey));
    expect(theirs.kps).toHaveLength(1); // alice's remaining device only
  });

  it('refuses Welcomes from the removed device', async () => {
    const { b, seized } = await setup();
    // The removed device builds a group with bob (it can claim bob's pool through any session) and invites him.
    const B = b.n as Any;
    const bobInSeized = [...seized.contacts.values()][0] as Any;
    const claimed = await B.api.claimKeyPackages(bobInSeized.poolId);
    const e = (await openPoolEntry(bobInSeized.poolId, bobInSeized.poolSecret, claimed[0].deviceId, claimed[0].entry))!;
    const gid = seized.mls.createGroup();
    const out = seized.mls.addMembers(gid, [e.keyPackage]);
    seized.mls.mergePending(gid);
    const metaKey = seized.mls.exportSecret(gid, 'naisho/v1/group-meta', gid, 32);
    await B.api.postRoute(e.welcomeRoute, 'welcome', encode({ w: out.welcome, m: seal(metaKey, encode({ kind: 'group', name: 'trap', lists: [seized.account.deviceList] }), gid) }));
    await sleep(500);
    expect((await b.n.chats()).find((x) => x.title === 'trap')).toBeUndefined();
  });

  it('rotates the SSK and the signal route; history stays readable, the removed device learns neither', async () => {
    const { server, a, b, t, chat, seized } = await setup();
    const A = a.n as Any;
    expect(A.ctx.account.sskSalts).toHaveLength(2);
    expect(seized.account.sskSalts).toHaveLength(1);
    expect(equalBytes(A.ctx.account.signalRoute, seized.account.signalRoute)).toBe(false);
    expect(equalBytes(A.ctx.account.ssk, seized.account.ssk)).toBe(false);
    // Bob learns the new salt over MLS and can read new messages; the old ones stay readable.
    await until(() => (b.n as Any).ctx.contacts.get(t.aId).sskSalts?.length === 2, 'bob has the new salt');
    const m = await a.n.sendText(chat, 'after the removal');
    await until(async () => (await b.n.messages(`d:${t.aId}`)).find((x) => x.id === m.id && x.text === 'after the removal'), 'bob reads it');
    expect((await b.n.messages(`d:${t.aId}`)).every((x) => !x.unreadable)).toBe(true);
    // The removed device knows the trust secret, but finds only the old wrap.
    const bob = [...seized.contacts.values()][0] as Any;
    const oldId = b64url(await sskWrapId(bob.trustSecret, seized.account.identity.pk));
    expect([...server.ssk.keys()].filter((id) => id !== oldId && server.ssk.get(id)!.owner === A.ctx.accountId).length).toBe(1);
    // Its wipe signal on the old route is ignored.
    await (b.n as Any).api.postRoute(seized.account.signalRoute, 'signal', seal(seized.account.signalKey, encode({ t: 'wipe' }), seized.account.signalRoute));
    await sleep(300);
    expect(a.events.find((e) => e.type === 'wiped')).toBeUndefined();
  });
});

describe('M1: a 1:1 chat cannot hide a third person', () => {
  it('flags a direct group into which the peer adds someone else, and stops sending to it', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const c = await registered(server, 'carol');
    const ab = await trust(a, b);
    await trust(a, c);
    const bc = await trust(b, c);
    // The 1:1 chat that trust opens by itself (after a random pause) may race this one into a second MLS group; a
    // clean second group rightly keeps the chat usable, so bob tampers with every direct group he shares with alice.
    const chat = await a.n.openDirectChat(ab.bId);
    await until(async () => (await b.n.chats()).find((x) => x.id === `d:${ab.aId}`), 'bob has the chat');
    await new Promise((r) => setTimeout(r, 300)); // past the automatic chat's pause (50 ms in tests) and its Welcome
    // Bob (modified client) adds carol to the A-B direct groups without any vote.
    const B = b.n as Any;
    await B.run(async () => {
      const ctx = B.ctx;
      const carol = ctx.contacts.get(bc.bId);
      for (const g of [...ctx.groups.values()].filter((x: Any) => x.kind === 'direct' && x.peer === ab.aId)) {
        const { kps, routes } = await B.claimFor(ctx, carol.poolId, carol.poolSecret, carol.identityKey);
        expect(await B.groupCommit(ctx, g, () => ctx.mls.addMembers(g.groupId, kps), routes)).toBe(true);
      }
    });
    await until(async () => (await a.n.chats()).find((x) => x.id === chat)?.compromised, 'alice flags the chat');
    await expect(a.n.sendText(chat, 'only for bob')).rejects.toThrow('chat-not-sendable');
    // Carol's own view: a "1:1" chat with two other accounts is flagged as well.
    await until(() => [...(c.n as Any).ctx.groups.values()].some((g: Any) => g.kind === 'direct' && g.compromised), 'carol flags the 3-account "1:1"');
  });

  it('reports the real MLS members of a direct chat', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    await until(async () => (await b.n.chats()).length === 1, 'bob joins');
    expect((await a.n.chats()).find((x) => x.id === chat)!.memberIds).toEqual([t.bId]);
  });
});

describe('M2: device link codes cannot be ground', () => {
  it('needs the code shown on the new device to approve', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const a2 = device(server);
    await a2.n.login('login-alice', 'pw-alice');
    const offer = a.n.startDeviceLink();
    const join = a2.n.joinDeviceLink();
    const [shownA] = await Promise.all([offer.waitForDevice(), join.useCode(offer.code.text)]);
    const wrong = String((Number(shownA.confirmationCode) + 1) % 1_000_000).padStart(6, '0');
    await expect(offer.approve('pw-alice', wrong)).rejects.toThrow('link-code-mismatch');
    expect([...server.devices.values()].filter((d) => d.pending)).toHaveLength(1);
    // A typo in the code or the password leaves the offer usable: the right code and password still link.
    await expect(offer.approve('not-the-password', shownA.confirmationCode)).rejects.toThrow('wrong-password');
    const [, session] = await Promise.all([offer.approve('pw-alice', shownA.confirmationCode), join.complete()]);
    expect((await a.n.devices()).map((d) => d.deviceId)).toContain(session.deviceId);
    expect([...server.devices.values()].filter((d) => d.pending)).toHaveLength(0);
  });

  it('refuses a reveal that does not match the commitment (a man in the middle who knows the link secret)', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const offer = a.n.startDeviceLink();
    const waiting = offer.waitForDevice();
    // The attacker knows the link secret (e.g. a compelled server that saw the pasted code).
    const secret = decodeLinkCode(offer.code.text);
    const k = await linkKeys(secret);
    const M = (await registered(server, 'mallory')).n as Any;
    const committed = na().crypto_box_keypair();
    const nonce = randomBytes(32);
    const hello = seal(k.key, encode({ pendingDeviceId: 'x'.repeat(22), devicePublicKey: randomBytes(32), commit: await linkCommitment(committed.publicKey, nonce) }), utf8('naisho/v1/link/hello'));
    await M.api.postRoute(k.route, 'signal', hello);
    await until(() => (server.routes.get(b64url(k.route))?.msgs.length ?? 0) >= 2, "alice's answer");
    // Having seen alice's key, the attacker would like to pick its own key to steer the code: the commitment forbids it.
    const other = na().crypto_box_keypair();
    await M.api.postRoute(k.route, 'signal', seal(k.key, encode({ eph: other.publicKey, nonce }), utf8('naisho/v1/link/reveal')));
    await expect(waiting).rejects.toThrow('link-commit-mismatch');
  });
});

describe('M3: trust is settled before anything is shared', () => {
  it('uploads no SSK wrap before the other side confirmed', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const ta = await a.n.startTrustExchange();
    const tb = await b.n.startTrustExchange();
    await ta.acceptTheirCode(tb.myCode.text);
    void ta.confirm(); // bob never confirms
    await sleep(500);
    expect(server.ssk.size).toBe(0);
    expect((await a.n.contacts())[0]!.state).toBe('pending');
  });

  it('detects differing transcripts (swapped ephemeral keys) through key confirmation', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const ta = await a.n.startTrustExchange();
    const tb = await b.n.startTrustExchange();
    const ra = await ta.acceptTheirCode(tb.myCode.text);
    await tb.acceptTheirCode(ta.myCode.text);
    // Bob's view of the exchange differs from alice's (as after a swapped ephemeral key in transit).
    (b.n as Any).ctx.contacts.get(hex((a.n as Any).ctx.account.identity.pk)).transcript = randomBytes(32);
    const results = await Promise.allSettled([ta.confirm(), tb.confirm()]);
    expect(results.map((r) => r.status)).toEqual(['rejected', 'rejected']);
    expect((await a.n.contacts()).find((x) => x.id === ra.contactId)!.state).toBe('pending');
    expect(server.ssk.size).toBe(0);
  });
});

describe('M4: votes stay between voter and proposer', () => {
  async function trio() {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const c = await registered(server, 'carol');
    const d = await registered(server, 'dave');
    const ab = await trust(a, b);
    const ac = await trust(a, c);
    await trust(b, c);
    const ad = await trust(a, d);
    const chatId = await a.n.createGroup('g', [ab.bId, ac.bId]);
    await until(() => a.events.filter((e) => e.type === 'group-add-result' && e.ok).length === 2, 'b and c added');
    await until(async () => (await c.n.chats()).find((x) => x.id === chatId && x.memberIds.length === 2), 'carol sees everyone');
    await until(async () => (await b.n.chats()).find((x) => x.id === chatId && x.memberIds.length === 2), 'bob sees everyone');
    return { server, a, b, c, d, chatId, ids: { b: ab.bId, c: ac.bId, d: ad.bId } };
  }

  /** Records every application payload a device decrypts. */
  function tap(x: { n: unknown }): Any[] {
    const seen: Any[] = [];
    const X = x.n as Any;
    const orig = X.handleApp.bind(X);
    X.handleApp = async (ctx: Any, g: Any, p: Any) => {
      if (p.plaintext) seen.push(decodePayload(p.plaintext));
      return orig(ctx, g, p);
    };
    return seen;
  }

  it('never shows a vote to the other members', async () => {
    const { a, b, chatId, ids } = await trio();
    const seenByBob = tap(b);
    await a.n.addToGroup(chatId, ids.d); // carol does not trust dave
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.contactId === ids.d), 'vote result');
    expect(a.events.find((e) => e.type === 'group-add-result' && e.contactId === ids.d)).toMatchObject({ ok: false });
    // carol's vote went through the group (bob may decrypt it after alice has the result)…
    const votes = await until(() => {
      const v = seenByBob.filter((p) => p?.type === 'add-vote');
      return v.length > 0 ? v : undefined;
    }, 'bob sees a sealed vote');
    for (const v of votes) expect(v).not.toHaveProperty('trust'); // …but bob cannot read it
  });

  it('rate-limits automatic answers per proposer', async () => {
    const { a, chatId } = await trio();
    const A = a.n as Any;
    const seenByAlice = tap(a);
    await A.run(async () => {
      const g = A.ctx.groups.get(chatId.slice(2));
      for (let i = 0; i < 12; i++) {
        await A.groupSend(A.ctx, g, { v: 1, id: `p${i}`, at: Date.now(), type: 'add-proposal', candidateIdentityKey: na().crypto_sign_keypair().publicKey, proposalId: `probe-${i}` });
      }
    });
    await sleep(1500);
    const fromCarol = seenByAlice.filter((p) => p?.type === 'add-vote' && p.proposalId.startsWith('probe-'));
    expect(fromCarol.length).toBeLessThanOrEqual(2 * 5); // bob and carol, five answers each at most
  });
});

describe('M5: no burst of trust-revealing requests at login', () => {
  it('fetches SSK wraps after login, spread out, not in one burst', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    for (const name of ['bob', 'carol', 'dave']) await trust(a, await registered(server, name));
    await a.n.logout();
    const saved = { ...timing };
    timing.sskSpreadMs = 1500;
    try {
      const from = server.requests.length;
      expect((await a.n.login('login-alice', 'pw-alice')).kind).toBe('ok');
      const sskGets = () => server.requests.slice(from).filter((r) => r.method === 'GET' && r.path.startsWith('/api/v1/ssk/'));
      // None on the login path itself: all after the login finished (not checked by time, which a loaded machine
      // stretches: the first spread fetch may start before login() returns).
      const finished = server.requests.slice(from).findIndex((r) => r.method === 'POST' && r.path === '/api/v1/login/finish');
      expect(finished).toBeGreaterThanOrEqual(0);
      expect(server.requests.slice(from, from + finished).filter((r) => r.path.startsWith('/api/v1/ssk/'))).toHaveLength(0);
      await until(() => sskGets().length >= 3, 'all three wraps fetched', 20_000); // generous: a loaded machine is slow, the spread is what counts
      const at = sskGets().map((r) => r.at);
      expect(Math.max(...at) - Math.min(...at)).toBeGreaterThan(0);
    } finally {
      Object.assign(timing, saved);
    }
  });
});

describe('M6: previews go with the SSK', () => {
  it('keeps no plaintext preview after the sender revokes', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    const m = await b.n.sendText(chat, 'SECRET-PREVIEW-TEXT');
    const aChat = `d:${t.bId}`;
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === m.id), 'alice stores it');
    expect((await a.n.chats()).find((x) => x.id === aChat)!.lastMessage!.preview).toBe('SECRET-PREVIEW-TEXT');
    // Nothing outside the SSK-sealed message holds the text.
    expect(JSON.stringify(await (a.n as Any).ctx.store.get('chats'))).not.toContain('SECRET-PREVIEW-TEXT');
    await b.n.revokeTrust(t.aId);
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === m.id)?.unreadable, 'unreadable');
    expect((await a.n.chats()).find((x) => x.id === aChat)!.lastMessage!.preview).toBe('');
  });
});

describe('M7: a lost commit ack does not strand a device', () => {
  it('merges its commit when the server stored it but the ack was lost', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const c = await registered(server, 'carol');
    const ab = await trust(a, b);
    const ac = await trust(a, c);
    await trust(b, c);
    const chatId = await a.n.createGroup('g', [ab.bId]);
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.ok), 'bob added');
    await until(async () => (await b.n.chats()).find((x) => x.id === chatId), 'bob joins');
    server.dropNextAck = 'commit';
    await a.n.addToGroup(chatId, ac.bId);
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.contactId === ac.bId), 'carol add result');
    expect(a.events.find((e) => e.type === 'group-add-result' && e.contactId === ac.bId)).toMatchObject({ ok: true });
    await until(async () => (await c.n.chats()).find((x) => x.id === chatId), 'carol joins');
    const m = await a.n.sendText(chatId, 'still in sync');
    expect(m.state).toBe('sent');
    await until(async () => (await c.n.messages(chatId)).find((x) => x.id === m.id), 'carol reads it');
    await until(async () => (await b.n.messages(chatId)).find((x) => x.id === m.id), 'bob reads it');
  });

  it('gets a stuck device re-added by another own device', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const c = await registered(server, 'carol');
    const ab = await trust(a, b);
    const ac = await trust(a, c);
    await trust(b, c);
    const a2 = await linkDevice(server, a, 'alice');
    const chatId = await a.n.createGroup('g', [ab.bId]);
    await until(() => a.events.find((e) => e.type === 'group-add-result' && e.ok), 'bob added');
    await until(async () => (await a2.n.chats()).find((x) => x.id === chatId), 'a2 joins');
    // a2 misses the next commit of this group (as if it had been lost): it is now stuck on the old epoch.
    const A2 = a2.n as Any;
    const orig = A2.handleGroupMessage.bind(A2);
    let skipped = false;
    A2.handleGroupMessage = async (ctx: Any, g: Any, kind: string, body: Uint8Array) => {
      if (!skipped && kind === 'commit' && hex(g.groupId) === chatId.slice(2)) {
        skipped = true;
        return;
      }
      return orig(ctx, g, kind, body);
    };
    await a.n.addToGroup(chatId, ac.bId);
    await until(() => skipped, 'a2 skipped the commit');
    expect((await a2.n.sendText(chatId, 'hello?')).state).toBe('failed');
    // Alice's first device re-adds a2; a2 can send again and everyone reads it.
    await until(async () => {
      try {
        return (await a2.n.sendText(chatId, 'back in sync')).state === 'sent';
      } catch {
        await sleep(200);
        return false;
      }
    }, 'a2 sends again', 20_000);
    await until(async () => (await c.n.messages(chatId)).find((x) => x.text === 'back in sync'), 'carol reads a2');
  });
});

describe('L1: a hostile server cannot destroy local data', () => {
  async function pair() {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    const m = await b.n.sendText(chat, 'keep me');
    const aChat = `d:${t.bId}`;
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === m.id && x.text === 'keep me'), 'alice has it');
    return { server, a, b, t, chat, aChat, m };
  }

  it('treats a revoked frame as a hint and keeps history while the wrap exists', async () => {
    const { server, a, aChat, m } = await pair();
    const A = a.n as Any;
    for (const w of A.ctx.theirWraps.keys()) for (const sock of server.sockets) if (sock.watched.has(w)) sock.deliver({ t: 'revoked', w: fromB64url(w) });
    await sleep(300);
    expect((await a.n.messages(aChat)).find((x) => x.id === m.id)).toMatchObject({ text: 'keep me' });
  });

  it('keeps the local database when the server claims this device needs linking', async () => {
    const { server, a, aChat, m } = await pair();
    const deviceId = (a.n as Any).ctx.deviceId;
    await a.n.logout();
    server.devices.get(deviceId)!.pending = true;
    expect(await a.n.login('login-alice', 'pw-alice')).toEqual({ kind: 'link-required' });
    expect(await indexedDbNames()).toContain(a.dbName);
    server.devices.get(deviceId)!.pending = false;
    expect((await a.n.login('login-alice', 'pw-alice')).kind).toBe('ok');
    expect((await a.n.messages(aChat)).find((x) => x.id === m.id)?.text).toBe('keep me');
  });

  it('clamps the retention the server announces', async () => {
    const { server, a } = await pair();
    server.settings.messageRetentionDays = 100_000;
    server.settings.attachmentRetentionDays = 0;
    server.dropConnections();
    await until(() => (a.n as Any).ctx.retention.messagesDays === 365, 'clamped high');
    expect((a.n as Any).ctx.retention.attachmentsDays).toBe(1);
  });

  it('does not let one inflated seq skip messages', async () => {
    const { server, b, t, chat, aChat, a } = await pair();
    const A = a.n as Any;
    const g = A.directGroup(A.ctx, t.bId);
    const r = b64url(g.route);
    const head = server.routes.get(r)?.seq ?? 0;
    for (const sock of server.sockets) if (sock.routes.has(r)) sock.deliver({ t: 'msg', r: fromB64url(r), s: head + 1000, k: 'app', b: randomBytes(600), at: Date.now() });
    await sleep(300);
    const next = await b.n.sendText(chat, 'the next one');
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === next.id), 'alice still gets it');
  });

  it('does not let an inflated seq skip messages on a fresh epoch route either (audit 2)', async () => {
    const { server, b, t, chat, aChat, a } = await pair();
    const A = a.n as Any;
    const B = b.n as Any;
    // A new epoch: every member moves to a new route whose cursor starts at 0.
    await B.run(async () => {
      const g = B.directGroup(B.ctx, t.aId);
      expect(await B.groupCommit(B.ctx, g, () => B.ctx.mls.selfUpdate(g.groupId), [])).toBe(true);
    });
    const r = b64url(B.directGroup(B.ctx, t.aId).route);
    await until(() => b64url(A.directGroup(A.ctx, t.bId).route) === r, 'alice follows the commit');
    for (const sock of server.sockets) if (sock.routes.has(r)) sock.deliver({ t: 'msg', r: fromB64url(r), s: 1000, k: 'app', b: randomBytes(600), at: Date.now() });
    await sleep(300);
    const next = await b.n.sendText(chat, 'the first one of the epoch');
    await until(async () => (await a.n.messages(aChat)).find((x) => x.id === next.id), 'alice still gets it');
  });
});

describe('L2: no keys left in memory after logout', () => {
  it('wipes the identity key, SSKs, signal key and per-contact secrets', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    const m = await b.n.sendText(chat, 'x');
    await until(async () => (await a.n.messages(`d:${t.bId}`)).find((x) => x.id === m.id && x.text === 'x'), 'alice reads');
    const ctx = (a.n as Any).ctx;
    const keys: Uint8Array[] = [ctx.mk, ctx.account.identity.sk, ctx.account.ssk, ctx.account.signalKey, ctx.account.poolSecret, ...[...ctx.contacts.values()].flatMap((x: Any) => [x.trustSecret, x.poolSecret]), ...ctx.ssks.values(), ...[...ctx.trustKeys.values()].map((k: Any) => k.key)];
    expect(keys.length).toBeGreaterThan(7);
    expect(keys.every((k) => k.some((x) => x !== 0))).toBe(true);
    await a.n.logout();
    expect(keys.filter((k) => k.some((x) => x !== 0))).toHaveLength(0);
  });

  it('wipes the export key of a pending link on logout', async () => {
    const server = new FakeServer();
    await registered(server, 'alice');
    const a2 = device(server);
    await a2.n.login('login-alice', 'pw-alice');
    const exportKey = (a2.n as Any).pendingLink.exportKey as Uint8Array;
    await a2.n.logout();
    expect(exportKey.every((x) => x === 0)).toBe(true);
  });
});

describe('L3: only the day of a message is in the clear at rest', () => {
  it('stores day buckets and still orders and pages messages exactly', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await a.n.openDirectChat(t.bId);
    const sent = [];
    for (let i = 0; i < 5; i++) {
      sent.push(await a.n.sendText(chat, `n${i}`));
      await sleep(5);
    }
    const rows = await new Promise<Any[]>((resolve, reject) => {
      const r = indexedDB.open(a.dbName);
      r.onsuccess = () => {
        const q = r.result.transaction('msgs').objectStore('msgs').getAll();
        q.onsuccess = () => {
          resolve(q.result);
          r.result.close();
        };
        q.onerror = () => reject(q.error);
      };
      r.onerror = () => reject(r.error);
    });
    expect(rows.length).toBe(5);
    for (const row of rows) expect(row.at % 86_400_000).toBe(0);
    expect((await a.n.messages(chat)).map((m) => m.text)).toEqual(['n0', 'n1', 'n2', 'n3', 'n4']);
    expect((await a.n.messages(chat, sent[3]!.at, 2)).map((m) => m.text)).toEqual(['n1', 'n2']);
  });
});

describe('L4: a duress login looks like a normal one on the network', () => {
  it('makes the same requests after login/finish, with bodies of the same size', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.setDuressPassword('pw-alice', 'duress');
    const pattern = async (password: string) => {
      await a.n.logout();
      const from = server.requests.length;
      await a.n.login('login-alice', password);
      await sleep(300);
      const reqs = server.requests.slice(from);
      const after = reqs.slice(reqs.findIndex((r) => r.path === '/api/v1/login/finish') + 1);
      return after.map((r) => `${r.method} ${r.path.replace(/[A-Za-z0-9_-]{16,}/g, ':')}`).sort();
    };
    const normal = await pattern('pw-alice');
    const sizes = [...server.loginFinishSizes];
    const duress = await pattern('duress');
    expect(normal).toEqual(['POST /api/v1/pools/:/keypackages', 'WS /api/v1/ws']);
    expect(duress).toEqual(normal);
    expect(new Set([...sizes, ...server.loginFinishSizes])).toEqual(new Set([1024]));
  });
});

describe('L5: received file names are sanitised', () => {
  it('strips paths, control and bidi characters and leading dots, and caps the length', () => {
    expect(sanitiseFileName('../../etc/passwd')).toBe('_.._etc_passwd');
    expect(sanitiseFileName('C:\\\\Windows\\\\x.dll')).toBe('C___Windows__x.dll');
    expect(sanitiseFileName('invoice\u202Efdp.exe')).toBe('invoicefdp.exe');
    expect(sanitiseFileName('a\u0000b\nc')).toBe('abc');
    expect(sanitiseFileName('...hidden')).toBe('hidden');
    expect(sanitiseFileName('')).toBe('file');
    expect(new TextEncoder().encode(sanitiseFileName('ä'.repeat(300))).length).toBeLessThanOrEqual(255);
  });

  it('sanitises the name of an attachment from a modified client', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    const b = await registered(server, 'bob');
    const t = await trust(a, b);
    const chat = await b.n.openDirectChat(t.aId);
    await until(async () => (await a.n.chats()).length === 1, 'alice joins');
    const B = b.n as Any;
    const attachment = { blobId: 'x'.repeat(22), key: randomBytes(32), name: '../.ssh/authorized_keys\u202Etxt.sh', mime: 'text/plain', size: 1, sha256: randomBytes(32) };
    await B.run(() => B.groupSend(B.ctx, B.groupOfChat(B.ctx, chat), { v: 1, id: 'evil-file', at: Date.now(), type: 'attachment', attachment }));
    const got = await until(async () => (await a.n.messages(`d:${t.bId}`)).find((x) => x.id === 'evil-file'), 'alice gets it');
    expect(got.attachment!.name).toBe('_.ssh_authorized_keystxt.sh');
  });
});

describe('duress wipe is robust', () => {
  it('still removes every secure-store key when clearing the store keeps failing', async () => {
    const server = new FakeServer();
    const a = await registered(server, 'alice');
    await a.n.setDuressPassword('pw-alice', 'duress');
    a.secure.clear = async () => {
      throw new Error('keystore busy');
    };
    await a.n.logout();
    expect(a.secure.map.size).toBeGreaterThan(0);
    expect(await a.n.login('login-alice', 'duress')).toEqual({ kind: 'fresh' });
    expect([...a.secure.map.keys()]).toEqual([]);
    expect(await indexedDbNames()).not.toContain(a.dbName);
  });
});
