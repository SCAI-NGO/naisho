// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Encrypted local database on IndexedDB. Every value is MessagePack, sealed with the local DB key
// (HKDF(MK, "naisho/v1/local-db", deviceId)) and bound to its record key. Message records carry two index fields
// in the clear: a keyed tag of the chat id (so a chat can be listed) and the UTC day of the message (for the
// retention purge and coarse ordering; the exact time is inside the sealed value and messages of a day are ordered
// in memory); message ids are keyed tags as well. So at rest one sees how many messages each (unnamed) chat had per
// day, nothing finer (audit L3).

import { decode, encode } from '@msgpack/msgpack';
import { open, seal } from './aead.js';
import { type Bytes, hex, utf8 } from './bytes.js';
import { hkdf } from './kdf.js';
import { na } from './sodium.js';

const VERSION = 1;
const DAY = 86_400_000;
const day = (at: number): number => Math.floor(at / DAY) * DAY;

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('store: transaction aborted'));
  });
}

interface MessageRow {
  k: string;
  c: string;
  at: number;
  v: Uint8Array;
}

export interface StoredMessage {
  id: string;
  chatId: string;
  at: number;
  [field: string]: unknown;
}

export class Store {
  private constructor(
    private readonly db: IDBDatabase,
    private readonly key: Bytes,
    private readonly tagKey: Bytes,
  ) {}

  static async open(name: string, dbKey: Bytes): Promise<Store> {
    const r = indexedDB.open(name, VERSION);
    r.onupgradeneeded = () => {
      const db = r.result;
      db.createObjectStore('kv');
      const m = db.createObjectStore('msgs', { keyPath: 'k' });
      m.createIndex('chat', ['c', 'at']);
      m.createIndex('at', 'at');
    };
    const db = await req(r);
    return new Store(db, dbKey, await hkdf(dbKey, 'naisho/v1/local-db-tags'));
  }

  /** Deletes the database; true once it is gone (false on an error, or while an open connection blocks it). */
  static async destroy(name: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      try {
        const r = indexedDB.deleteDatabase(name);
        r.onsuccess = () => resolve(true);
        r.onerror = () => resolve(false);
        r.onblocked = () => resolve(false);
      } catch {
        resolve(false);
      }
    });
  }

  close(): void {
    this.db.close();
    this.key.fill(0);
    this.tagKey.fill(0);
  }

  private tag(kind: string, id: string): string {
    return hex(na().crypto_generichash(16, utf8(`${kind}:${id}`), this.tagKey));
  }

  private sealValue(ad: string, value: unknown): Uint8Array {
    return seal(this.key, encode(value, { ignoreUndefined: true }), utf8(ad));
  }

  private openValue<T>(ad: string, v: Uint8Array): T {
    return decode(open(this.key, v, utf8(ad))) as T;
  }

  async get<T>(key: string): Promise<T | undefined> {
    const tx = this.db.transaction('kv', 'readonly');
    const v = (await req(tx.objectStore('kv').get(key))) as Uint8Array | undefined;
    return v === undefined ? undefined : this.openValue<T>(`kv:${key}`, v);
  }

  async put(entries: Record<string, unknown>): Promise<void> {
    const tx = this.db.transaction('kv', 'readwrite');
    const s = tx.objectStore('kv');
    for (const [k, v] of Object.entries(entries)) {
      if (v === undefined) s.delete(k);
      else s.put(this.sealValue(`kv:${k}`, v), k);
    }
    await done(tx);
  }

  async putMessages(msgs: StoredMessage[]): Promise<void> {
    if (!msgs.length) return;
    const tx = this.db.transaction('msgs', 'readwrite');
    const s = tx.objectStore('msgs');
    for (const m of msgs) {
      const k = this.tag('m', m.id);
      s.put({ k, c: this.tag('c', m.chatId), at: day(m.at), v: this.sealValue(`m:${k}`, m) } satisfies MessageRow);
    }
    await done(tx);
  }

  async getMessage(id: string): Promise<StoredMessage | undefined> {
    const k = this.tag('m', id);
    const tx = this.db.transaction('msgs', 'readonly');
    const row = (await req(tx.objectStore('msgs').get(k))) as MessageRow | undefined;
    return row && this.openValue<StoredMessage>(`m:${k}`, row.v);
  }

  /** Newest first, older than `before`. Rows are read day by day (newest day first) and sorted in memory. */
  async listMessages(chatId: string, before = Infinity, limit = 50): Promise<StoredMessage[]> {
    const c = this.tag('c', chatId);
    const tx = this.db.transaction('msgs', 'readonly');
    const range = IDBKeyRange.bound([c, -Infinity], [c, before === Infinity ? Infinity : day(before)]);
    const out: StoredMessage[] = [];
    await new Promise<void>((resolve, reject) => {
      const cur = tx.objectStore('msgs').index('chat').openCursor(range, 'prev');
      let lastDay: number | undefined;
      cur.onerror = () => reject(cur.error);
      cur.onsuccess = () => {
        const c2 = cur.result;
        const row = c2?.value as MessageRow | undefined;
        // Stop once we have enough and have finished the day we were in (a day's rows are unordered).
        if (!c2 || (out.length >= limit && row!.at !== lastDay)) return resolve();
        const m = this.openValue<StoredMessage>(`m:${row!.k}`, row!.v);
        if (m.at < before) {
          out.push(m);
          lastDay = row!.at;
        }
        c2.continue();
      };
    });
    return out.sort((x, y) => y.at - x.at).slice(0, limit);
  }

  async allMessages(): Promise<StoredMessage[]> {
    const tx = this.db.transaction('msgs', 'readonly');
    const rows = (await req(tx.objectStore('msgs').getAll())) as MessageRow[];
    return rows.map((r) => this.openValue<StoredMessage>(`m:${r.k}`, r.v));
  }

  async deleteMessages(ids: string[]): Promise<void> {
    const tx = this.db.transaction('msgs', 'readwrite');
    for (const id of ids) tx.objectStore('msgs').delete(this.tag('m', id));
    await done(tx);
  }

  /** Retention purge: deletes every message older than `at`; returns how many went. */
  async deleteMessagesBefore(at: number): Promise<number> {
    const tx = this.db.transaction('msgs', 'readwrite');
    let n = 0;
    await new Promise<void>((resolve, reject) => {
      // Whole days before `at`'s day go unread; rows of that day itself are opened to compare the exact time.
      const cur = tx.objectStore('msgs').index('at').openCursor(IDBKeyRange.upperBound(day(at)));
      cur.onerror = () => reject(cur.error);
      cur.onsuccess = () => {
        const c = cur.result;
        if (!c) return resolve();
        const row = c.value as MessageRow;
        if (row.at < day(at) || this.openValue<StoredMessage>(`m:${row.k}`, row.v).at < at) {
          c.delete();
          n++;
        }
        c.continue();
      };
    });
    await done(tx);
    return n;
  }

  async countRecords(): Promise<number> {
    const tx = this.db.transaction(['kv', 'msgs'], 'readonly');
    return (await req(tx.objectStore('kv').count())) + (await req(tx.objectStore('msgs').count()));
  }
}
