// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment node
// The browser secure store (additions spec A.3) with fake-indexeddb and Node's WebCrypto.

import { IDBFactory } from 'fake-indexeddb';
import { describe, expect, it } from 'vitest';
import { webSecureStore } from '../secureStore.web';

function rawDump(idb: IDBFactory): Promise<{ key: unknown; values: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const r = idb.open('naisho-secure', 1);
    r.onerror = () => reject(r.error);
    r.onsuccess = () => {
      const db = r.result;
      const tx = db.transaction(['key', 'kv'], 'readonly');
      const k = tx.objectStore('key').get('aes');
      const all = tx.objectStore('kv').getAll();
      const keys = tx.objectStore('kv').getAllKeys();
      tx.oncomplete = () => {
        const values: Record<string, unknown> = {};
        keys.result.forEach((name, i) => (values[String(name)] = all.result[i]));
        db.close();
        resolve({ key: k.result, values });
      };
    };
  });
}

const contains = (hay: Uint8Array, needle: Uint8Array) => Buffer.from(hay).includes(Buffer.from(needle));

describe('browser secure store', () => {
  it('round-trips values sealed under a non-extractable AES-GCM key kept in IndexedDB', async () => {
    const idb = new IDBFactory();
    const store = webSecureStore(idb);
    const secret = crypto.getRandomValues(new Uint8Array(32));
    expect(await store.get('device-secret')).toBeNull();
    await store.set('device-secret', secret);
    await store.set('login', new TextEncoder().encode('{"x":1}'));
    expect(await store.get('device-secret')).toEqual(secret);
    expect(store.hardwareBacked).toBe(false);

    // What lies in the database: a CryptoKey that cannot be exported, and ciphertext only.
    const raw = await rawDump(idb);
    const key = raw.key as CryptoKey;
    expect(key.extractable).toBe(false);
    expect(key.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow();
    const sealed = raw.values['device-secret'] as { iv: Uint8Array; ct: Uint8Array };
    expect(sealed.iv).toHaveLength(12);
    expect(sealed.ct).toHaveLength(32 + 16);
    expect(contains(sealed.ct, secret)).toBe(false);

    // A second instance (a reload) reads the same values with the stored key.
    expect(await webSecureStore(idb).get('device-secret')).toEqual(secret);
  });

  it('binds a value to its name: moved under another name, it does not open', async () => {
    const idb = new IDBFactory();
    const store = webSecureStore(idb);
    await store.set('device-secret', new Uint8Array([1, 2, 3]));
    const raw = await rawDump(idb);
    await new Promise<void>((resolve) => {
      const r = idb.open('naisho-secure', 1);
      r.onsuccess = () => {
        const tx = r.result.transaction('kv', 'readwrite');
        tx.objectStore('kv').put(raw.values['device-secret'], 'device-id');
        tx.oncomplete = () => (r.result.close(), resolve());
      };
    });
    expect(await webSecureStore(idb).get('device-id')).toBeNull();
  });

  it('removes values, and clear takes the wrapping key with them', async () => {
    const idb = new IDBFactory();
    const store = webSecureStore(idb);
    await store.set('a', new Uint8Array([1]));
    await store.set('b', new Uint8Array([2]));
    await store.remove('a');
    expect(await store.get('a')).toBeNull();
    expect(await store.get('b')).toEqual(new Uint8Array([2]));
    const before = (await rawDump(idb)).key;
    await store.clear();
    const raw = await rawDump(idb);
    expect(raw.key).toBeUndefined();
    expect(raw.values).toEqual({});
    expect(await store.get('b')).toBeNull();
    // A new value after the wipe gets a new key.
    await store.set('c', new Uint8Array([3]));
    expect(await store.get('c')).toEqual(new Uint8Array([3]));
    expect((await rawDump(idb)).key).not.toBe(before);
  });
});
