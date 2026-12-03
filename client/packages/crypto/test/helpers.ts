// SPDX-License-Identifier: AGPL-3.0-or-later

import { resolveObjectURL } from 'node:buffer';
import type { Naisho, NaishoEvent, SecureStore } from '../src/facade.js';
import { createNaisho } from '../src/naisho.js';
import type { FakeServer } from './fake-server.js';

export class MemorySecureStore implements SecureStore {
  readonly map = new Map<string, Uint8Array>();
  async get(key: string) {
    return this.map.get(key)?.slice() ?? null;
  }
  async set(key: string, value: Uint8Array) {
    this.map.set(key, value.slice());
  }
  async remove(key: string) {
    this.map.delete(key);
  }
  async clear() {
    this.map.clear();
  }
}

let dbCounter = 0;

export interface TestDevice {
  n: Naisho;
  secure: MemorySecureStore;
  dbName: string;
  events: NaishoEvent[];
}

export function device(server: FakeServer): TestDevice {
  const secure = new MemorySecureStore();
  const dbName = `naisho-test-${++dbCounter}`;
  const n = createNaisho({ instanceUrl: server.baseUrl, secureStore: secure, dbName, fetch: server.fetch, WebSocket: server.WebSocket });
  const events: NaishoEvent[] = [];
  n.on((e) => events.push(e));
  return { n, secure, dbName, events };
}

export async function until<T>(fn: () => Promise<T | false | undefined | null> | T | false | undefined | null, what = 'condition', timeoutMs = 15_000): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v as T;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

export async function registered(server: FakeServer, name: string, admin = false): Promise<TestDevice> {
  const d = device(server);
  await d.n.register(server.createInvite(admin), `login-${name}`, `pw-${name}`, name);
  return d;
}

/** Runs the in-person trust exchange between two accounts; returns both sides' safety codes. */
export async function trust(a: TestDevice, b: TestDevice): Promise<{ a: string; b: string; aId: string; bId: string }> {
  const ta = await a.n.startTrustExchange();
  const tb = await b.n.startTrustExchange();
  const ra = await ta.acceptTheirCode(tb.myCode.text);
  const rb = await tb.acceptTheirCode(ta.myCode.text);
  await Promise.all([ta.confirm(), tb.confirm()]);
  return { a: ra.safetyCode, b: rb.safetyCode, aId: rb.contactId, bId: ra.contactId };
}

/** Links a second device to `a`'s account (login, code, approval); returns it. */
export async function linkDevice(server: FakeServer, a: TestDevice, name: string): Promise<TestDevice> {
  const a2 = device(server);
  await a2.n.login(`login-${name}`, `pw-${name}`);
  const offer = a.n.startDeviceLink();
  const join = a2.n.joinDeviceLink();
  const [, shown] = await Promise.all([offer.waitForDevice(), join.useCode(offer.code.text)]);
  await Promise.all([offer.approve(`pw-${name}`, shown.confirmationCode), join.complete()]);
  return a2;
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function blobUrlBytes(url: string): Promise<Uint8Array> {
  const blob = resolveObjectURL(url);
  if (!blob) throw new Error('no blob');
  return new Uint8Array(await blob.arrayBuffer());
}

export async function indexedDbNames(): Promise<string[]> {
  return (await indexedDB.databases()).map((d) => d.name!);
}
