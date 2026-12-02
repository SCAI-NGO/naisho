// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The facade's SecureStore: the device secret and device auth key live here.
// Android: @aparajita/capacitor-secure-storage (values encrypted with a key held in the Android Keystore).
// Browser (development only): IndexedDB, which is NOT hardware-backed — anyone with the browser profile can read it.

import { Capacitor } from '@capacitor/core';
import type { Bytes, SecureStore } from '@naisho/crypto/facade';

export interface PlatformSecureStore extends SecureStore {
  /** false for the browser fallback; the settings screen says so. */
  hardwareBacked: boolean;
}

const PREFIX = 'naisho_';

function toBase64(bytes: Bytes): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(text: string): Bytes {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function nativeStore(): Promise<PlatformSecureStore> {
  const { SecureStorage } = await import('@aparajita/capacitor-secure-storage');
  await SecureStorage.setKeyPrefix(PREFIX);
  return {
    hardwareBacked: true,
    async get(key) {
      const v = await SecureStorage.getItem(key);
      return v === null ? null : fromBase64(v);
    },
    set: (key, value) => SecureStorage.setItem(key, toBase64(value)),
    remove: (key) => SecureStorage.removeItem(key),
    clear: () => SecureStorage.clear(),
  };
}

const DB = 'naisho-secure-weak';
const STORE = 'kv';

function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const req = run(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => {
        resolve(req.result);
        db.close();
      };
      req.onerror = () => {
        reject(req.error);
        db.close();
      };
    };
  });
}

/** Browser fallback, weaker than the Keystore: for development only. */
export function browserStore(): PlatformSecureStore {
  return {
    hardwareBacked: false,
    async get(key) {
      const v = await idb<unknown>('readonly', (s) => s.get(key));
      return v instanceof Uint8Array ? v : v instanceof ArrayBuffer ? new Uint8Array(v) : null;
    },
    set: async (key, value) => void (await idb('readwrite', (s) => s.put(new Uint8Array(value), key))),
    remove: async (key) => void (await idb('readwrite', (s) => s.delete(key))),
    clear: async () => void (await idb('readwrite', (s) => s.clear())),
  };
}

/** In-memory store for tests. */
export function memoryStore(): PlatformSecureStore {
  const m = new Map<string, Bytes>();
  return {
    hardwareBacked: false,
    get: async (k) => m.get(k) ?? null,
    set: async (k, v) => void m.set(k, v),
    remove: async (k) => void m.delete(k),
    clear: async () => m.clear(),
  };
}

export async function createSecureStore(): Promise<PlatformSecureStore> {
  if (Capacitor.isNativePlatform()) return nativeStore();
  if (typeof indexedDB === 'undefined') return memoryStore();
  return browserStore();
}
