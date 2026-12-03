// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copy/paste codes (decision 11): `<prefix>:` + Crockford base32 of `payload ‖ CRC-32(prefix ‖ payload)`, grouped in
// fives. The QR code carries the same text. The checksum only catches typos; integrity comes from the protocols.

import { type Bytes, concat, fromB64url, u32be, utf8 } from './bytes.js';

export type CodePrefix = 'naisho-trust' | 'naisho-link' | 'naisho-backup';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const REV = new Map([...ALPHABET].map((c, i) => [c, i]));

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Bytes): number {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function base32Encode(data: Bytes): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(acc >> bits) & 31];
    }
  }
  if (bits > 0) out += ALPHABET[(acc << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Bytes {
  const out = new Uint8Array(Math.floor((text.length * 5) / 8));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const c of text) {
    const v = REV.get(c);
    if (v === undefined) throw new Error('code: invalid character');
    acc = ((acc << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) throw new Error('code: invalid length');
  return out;
}

/** Crockford normalisation: case-insensitive, I/L read as 1, O as 0; separators and whitespace ignored. */
function normalise(text: string): string {
  return text.toUpperCase().replace(/[\s\-_.]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
}

export function encodeCode(prefix: CodePrefix, payload: Bytes): string {
  const body = base32Encode(concat(payload, u32be(crc32(concat(utf8(prefix), payload)))));
  return `${prefix}:${body.match(/.{1,5}/g)!.join('-')}`;
}

export function decodeCode(prefix: CodePrefix, text: string): Bytes {
  let t = text.trim();
  const colon = t.indexOf(':');
  if (colon >= 0) {
    if (t.slice(0, colon).trim().toLowerCase() !== prefix) throw new Error('code: wrong kind of code');
    t = t.slice(colon + 1);
  }
  const raw = base32Decode(normalise(t));
  if (raw.length < 5) throw new Error('code: too short');
  const payload = raw.subarray(0, raw.length - 4);
  const sum = new DataView(raw.buffer, raw.byteOffset + raw.length - 4, 4).getUint32(0);
  if (sum !== crc32(concat(utf8(prefix), payload))) throw new Error('code: checksum mismatch (typo?)');
  return payload.slice();
}

/**
 * `naisho-invite:<publicUrl>#<secret>` (spec §13), optionally followed by `!<trust>` (additions spec B): the body
 * of the inviter's `naisho-trust:` code, for "invite and trust in one". The secret is 32 bytes base64url; only it goes
 * to the server. A trust part that does not decode (wrong characters, checksum or length) makes the whole code
 * invalid, so a damaged invite never registers without the trust exchange it promised.
 */
export function parseInviteCode(text: string): { instanceUrl: string; secret: string; trust?: string } {
  const t = text.trim();
  const m = /^naisho-invite:(https?:\/\/[^#\s]+)#([A-Za-z0-9_-]+)(?:!([0-9A-Za-z-]+))?$/i.exec(t);
  if (!m) throw new Error('invite: not a Naisho invite code');
  const url = new URL(m[1]!);
  if (url.protocol !== 'https:' && !isLocalHost(url.hostname)) throw new Error('invite: the instance must use https');
  if (url.username || url.password || url.search) throw new Error('invite: unexpected URL parts');
  if (fromB64url(m[2]!).length !== 32) throw new Error('invite: bad secret');
  const out: { instanceUrl: string; secret: string; trust?: string } = { instanceUrl: url.origin + url.pathname.replace(/\/+$/, ''), secret: m[2]! };
  if (m[3] !== undefined) {
    const trust = `naisho-trust:${m[3]}`;
    const payload = decodeCode('naisho-trust', trust);
    if (payload.length !== TRUST_CODE_LEN || payload[0] !== TRUST_CODE_VERSION) throw new Error('invite: bad trust code');
    out.trust = trust;
  }
  return out;
}

/** Trust code v2 (spec §11): version ‖ identityKey ‖ eph ‖ nonce ‖ poolId ‖ poolSecret. trust.ts encodes it. */
export const TRUST_CODE_VERSION = 2;
export const TRUST_CODE_LEN = 1 + 32 + 32 + 16 + 32 + 32;

function isLocalHost(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
}
