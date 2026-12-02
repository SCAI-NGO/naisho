// SPDX-License-Identifier: AGPL-3.0-or-later

import { type Bytes, utf8 } from './bytes.js';

/** HKDF-SHA-256 through WebCrypto. `info` strings start with `naisho/v1/`. */
export async function hkdf(ikm: Bytes, info: string | Bytes, salt: Bytes = new Uint8Array(0), len = 32): Promise<Bytes> {
  const key = await crypto.subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: (typeof info === 'string' ? utf8(info) : info) as BufferSource },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

export async function sha256(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}
