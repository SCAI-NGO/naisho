// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The secure store of the browser (the PWA, additions spec A.3): IndexedDB, every value sealed with AES-256-GCM under
// a non-extractable WebCrypto key that lives in the same database (a structured clone of the CryptoKey, never its
// bytes). Page script can use the key but never read it, so the raw device secret is in no plain storage, export or
// sync. It is weaker than the Android Keystore: a forensic copy of the browser profile holds both the key and the
// values. The README says so.

import type { Bytes } from '@naisho/crypto/facade';
import type { PlatformSecureStore } from './secureStore';

const DB = 'naisho-secure';
const KEYS = 'key';
const VALUES = 'kv';
const KEY_ID = 'aes';
const label = new TextEncoder();

interface Sealed {
  iv: Uint8Array;
  ct: Uint8Array;
}

function request<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('aborted'));
  });
}

export function webSecureStore(idb: IDBFactory = indexedDB, subtle: SubtleCrypto = crypto.subtle): PlatformSecureStore {
  let db: Promise<IDBDatabase> | null = null;
  let key: Promise<CryptoKey> | null = null;

  const open = (): Promise<IDBDatabase> =>
    (db ??= new Promise<IDBDatabase>((resolve, reject) => {
      const r = idb.open(DB, 1);
      r.onupgradeneeded = () => {
        r.result.createObjectStore(KEYS);
        r.result.createObjectStore(VALUES);
      };
      r.onsuccess = () => {
        const d = r.result;
        // Another tab deleting or upgrading the database: let it, and open again next time.
        d.onversionchange = () => {
          d.close();
          db = null;
          key = null;
        };
        resolve(d);
      };
      r.onerror = () => {
        db = null;
        reject(r.error);
      };
    }));

  /** The wrapping key: read, or made once (non-extractable) and stored. Two tabs racing keep the first one stored. */
  const wrappingKey = (): Promise<CryptoKey> =>
    (key ??= (async () => {
      const d = await open();
      const existing = await request(d.transaction(KEYS, 'readonly').objectStore(KEYS).get(KEY_ID));
      if (existing) return existing as CryptoKey;
      const fresh = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const tx = d.transaction(KEYS, 'readwrite');
      const s = tx.objectStore(KEYS);
      const again = await request(s.get(KEY_ID));
      if (again) {
        await done(tx);
        return again as CryptoKey;
      }
      s.put(fresh, KEY_ID);
      await done(tx);
      return fresh;
    })().catch((e) => {
      key = null;
      throw e;
    }));

  // The value is bound to its name, so a stored value cannot be moved under another key.
  const ad = (name: string) => label.encode(`naisho/v1/secure-store/${name}`);

  return {
    hardwareBacked: false,
    async get(name) {
      const d = await open();
      const v = (await request(d.transaction(VALUES, 'readonly').objectStore(VALUES).get(name))) as Sealed | undefined;
      if (!v || !(v.iv instanceof Uint8Array) || !(v.ct instanceof Uint8Array)) return null;
      try {
        const pt = await subtle.decrypt({ name: 'AES-GCM', iv: v.iv as BufferSource, additionalData: ad(name) }, await wrappingKey(), v.ct as BufferSource);
        return new Uint8Array(pt);
      } catch {
        return null; // tampered, or sealed under a key that is gone
      }
    },
    async set(name, value: Bytes) {
      const k = await wrappingKey();
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad(name) }, k, value as BufferSource));
      const d = await open();
      const tx = d.transaction(VALUES, 'readwrite');
      tx.objectStore(VALUES).put({ iv, ct } satisfies Sealed, name);
      await done(tx);
    },
    async remove(name) {
      const d = await open();
      const tx = d.transaction(VALUES, 'readwrite');
      tx.objectStore(VALUES).delete(name);
      await done(tx);
    },
    /** Values and the wrapping key go together (Jericho): nothing sealed under it survives. */
    async clear() {
      const d = await open();
      const tx = d.transaction([VALUES, KEYS], 'readwrite');
      tx.objectStore(VALUES).clear();
      tx.objectStore(KEYS).clear();
      await done(tx);
      key = null;
    },
  };
}

/**
 * Asks the browser not to evict this origin's storage (the device secret lives there). Best effort: browsers may
 * decide without asking, or refuse; an installed PWA usually gets it.
 */
export async function requestPersistence(): Promise<boolean> {
  try {
    return (await navigator.storage?.persist?.()) ?? false;
  } catch {
    return false;
  }
}

export async function createWebSecureStore(): Promise<PlatformSecureStore> {
  void requestPersistence();
  return webSecureStore();
}
