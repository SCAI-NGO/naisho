// SPDX-License-Identifier: AGPL-3.0-or-later

import { type Bytes, concat } from './bytes.js';
import { na } from './sodium.js';

const NONCE = 24;

/** XChaCha20-Poly1305 with a random 24-byte nonce prefixed to the ciphertext. */
export function seal(key: Bytes, pt: Bytes, ad: Bytes = new Uint8Array(0)): Bytes {
  if (key.length !== 32) throw new Error('aead: key must be 32 bytes');
  const s = na();
  const nonce = s.randombytes_buf(NONCE);
  return concat(nonce, s.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, null, nonce, key));
}

export function open(key: Bytes, ct: Bytes, ad: Bytes = new Uint8Array(0)): Bytes {
  if (key.length !== 32) throw new Error('aead: key must be 32 bytes');
  if (ct.length < NONCE + 16) throw new Error('aead: ciphertext too short');
  try {
    return na().crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct.subarray(NONCE), ad, ct.subarray(0, NONCE), key);
  } catch {
    throw new Error('aead: authentication failed');
  }
}
