// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Device link (spec §7): code, keys and the transcript-bound confirmation code.

import { type Bytes, concat, utf8 } from './bytes.js';
import { decodeCode, encodeCode } from './codes.js';
import { hkdf, sha256 } from './kdf.js';
import { na } from './sodium.js';

const VERSION = 1;
export const LINK_TTL_MS = 10 * 60 * 1000;

export function encodeLinkCode(secret: Bytes): string {
  return encodeCode('naisho-link', concat(Uint8Array.of(VERSION), secret));
}

export function decodeLinkCode(text: string): Bytes {
  const b = decodeCode('naisho-link', text);
  if (b.length !== 33 || b[0] !== VERSION) throw new Error('link: unsupported code');
  return b.slice(1);
}

export async function linkKeys(secret: Bytes): Promise<{ route: Bytes; key: Bytes }> {
  return { route: await hkdf(secret, 'naisho/v1/link-route'), key: await hkdf(secret, 'naisho/v1/link-key') };
}

export async function linkChannel(secret: Bytes, myEphSk: Bytes, theirEph: Bytes): Promise<Bytes> {
  const shared = na().crypto_scalarmult(myEphSk, theirEph);
  if (shared.every((b) => b === 0)) throw new Error('link: bad key');
  const key = await hkdf(concat(secret, shared), 'naisho/v1/link-channel');
  shared.fill(0);
  return key;
}

/** The new device's commitment to its ephemeral key, sent in `hello` before it sees the existing device's key. */
export async function linkCommitment(eph: Bytes, nonce: Bytes): Promise<Bytes> {
  return sha256(concat(utf8('naisho/v1/link-commit'), eph, nonce));
}

/** Six digits from the channel key and the transcript (hello, answer and reveal ciphertexts). */
export async function confirmationCode(channelKey: Bytes, hello: Bytes, answer: Bytes, reveal: Bytes): Promise<string> {
  const t = await sha256(concat(hello, answer, reveal));
  const b = await hkdf(channelKey, 'naisho/v1/link-confirm', t, 4);
  return String(new DataView(b.buffer).getUint32(0) % 1_000_000).padStart(6, '0');
}
