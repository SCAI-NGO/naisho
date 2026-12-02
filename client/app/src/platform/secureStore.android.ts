// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The secure store of the Android app: @aparajita/capacitor-secure-storage (values encrypted with a key held in the
// Android Keystore).

import type { Bytes } from '@naisho/crypto/facade';
import type { PlatformSecureStore } from './secureStore';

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

export async function createAndroidSecureStore(): Promise<PlatformSecureStore> {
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
