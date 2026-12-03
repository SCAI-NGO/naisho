// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The facade's SecureStore: the device secret and device auth key live here. One module per platform:
//   secureStore.android.ts  the Android app: Capacitor secure storage, backed by the Android Keystore
//   secureStore.web.ts      the PWA (and the browser dev build): IndexedDB sealed under a non-extractable WebCrypto
//                           key (additions spec A.3), NOT hardware-backed

import { Capacitor } from '@capacitor/core';
import type { Bytes, SecureStore } from '@naisho/crypto/facade';

export interface PlatformSecureStore extends SecureStore {
  /** false for the browser store; the settings screen says so. */
  hardwareBacked: boolean;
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

/**
 * Wipes must not fail half-way (Jericho, spec §8): `clear` is retried, and if it keeps failing every known key is
 * removed one by one before the failure is reported.
 */
export function withReliableClear(store: PlatformSecureStore, knownKeys: readonly string[] = WIPE_KEYS, pauseMs = 200): PlatformSecureStore {
  return {
    ...store,
    async clear() {
      let last: unknown;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          return await store.clear();
        } catch (e) {
          last = e;
          await new Promise((r) => setTimeout(r, pauseMs));
        }
      }
      await Promise.allSettled(knownKeys.map((k) => store.remove(k)));
      for (const k of knownKeys) if ((await store.get(k).catch(() => null)) !== null) throw last;
    },
  };
}

/** Every key the core keeps in the secure store (client/packages/crypto/src/naisho.ts and push.ts). */
const WIPE_KEYS = ['login', 'device-id', 'device-secret', 'device-auth-sk', 'device-auth-pk', 'push-key', 'push-sub'];

export async function createSecureStore(): Promise<PlatformSecureStore> {
  // The PWA build never contains the Capacitor store (the condition is a build-time constant).
  if (import.meta.env.VITE_NAISHO_PWA === '1') return (await import('./secureStore.web')).createWebSecureStore();
  if (Capacitor.isNativePlatform()) return (await import('./secureStore.android')).createAndroidSecureStore();
  if (typeof indexedDB === 'undefined' || typeof crypto?.subtle === 'undefined') return memoryStore();
  return (await import('./secureStore.web')).createWebSecureStore();
}
