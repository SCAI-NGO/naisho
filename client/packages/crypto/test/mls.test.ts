// SPDX-License-Identifier: AGPL-3.0-or-later
// The WASM bindings of naisho-mls, as the TypeScript layer uses them.

import { describe, expect, it } from 'vitest';
import { utf8 } from '../src/bytes.js';
import { type CommitOut, type MemberInfo, MlsClient, type Processed, type WelcomeInfo } from '../src/mls.js';

function client(name: string): MlsClient {
  const c = MlsClient.generate();
  c.setCredential(utf8(name));
  return c;
}

function join(c: MlsClient, welcome: Uint8Array): Uint8Array {
  const info = c.stageWelcome(welcome) as WelcomeInfo;
  c.acceptWelcome(info.groupId);
  return info.groupId;
}

describe('naisho-mls (wasm)', () => {
  it('creates a group, adds, messages, removes, discards and survives save/load', () => {
    const a = client('alice');
    let b = client('bob');
    const c = client('carol');
    const g = a.createGroup();

    const kpB = a.keyPackageInfo((b.keyPackages(1, false) as Uint8Array[])[0]!) as MemberInfo;
    expect(new TextDecoder().decode(kpB.credential)).toBe('bob');

    const add = a.addMembers(g, b.keyPackages(0, true) as Uint8Array[]) as CommitOut;
    a.mergePending(g);
    const info = b.stageWelcome(add.welcome!) as WelcomeInfo;
    expect(info.members.map((m) => new TextDecoder().decode(m.credential)).sort()).toEqual(['alice', 'bob']);
    b.acceptWelcome(info.groupId);
    expect(a.exportSecret(g, 'naisho/v1/route', g, 32)).toEqual(b.exportSecret(g, 'naisho/v1/route', g, 32));

    b = MlsClient.load(b.save());
    const p = b.processMessage(a.encrypt(g, utf8('hi'))) as Processed;
    expect(p.kind).toBe('app');
    expect(new TextDecoder().decode(p.plaintext!)).toBe('hi');

    // A staged commit adding carol can be discarded; the epoch stays.
    const epoch = b.epoch(g);
    const addC = a.addMembers(g, c.keyPackages(1, false) as Uint8Array[]) as CommitOut;
    a.mergePending(g);
    const staged = b.processMessage(addC.commit) as Processed;
    expect(staged.kind).toBe('commit');
    expect(new TextDecoder().decode(staged.added[0]!.credential)).toBe('carol');
    b.discardStaged(g);
    expect(b.epoch(g)).toBe(epoch);

    join(c, addC.welcome!);
    const bobIndex = (a.members(g) as MemberInfo[]).find((m) => new TextDecoder().decode(m.credential) === 'bob')!.index;
    const rm = a.removeMembers(g, Uint32Array.of(bobIndex)) as CommitOut;
    a.mergePending(g);
    const pc = c.processMessage(rm.commit) as Processed;
    expect(new TextDecoder().decode(pc.removed[0]!.credential)).toBe('bob');
    c.mergeStaged(g);
    expect((c.members(g) as MemberInfo[]).length).toBe(2);
    expect((a.processMessage(a.encrypt(g, utf8('x'))) as Processed).kind).toBe('own');
  });
});
