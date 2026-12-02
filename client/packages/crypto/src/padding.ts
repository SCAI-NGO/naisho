// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Envelope buckets (spec §10) with ISO/IEC 7816-4 padding (0x80 then zeros), and Padmé for blob sizes.

import type { Bytes } from './bytes.js';

export const BUCKETS = [512, 2048, 8192, 32768, 131072, 262144] as const;
export const MAX_ENVELOPE = BUCKETS[BUCKETS.length - 1];

export function padBucket(data: Bytes): Bytes {
  const size = BUCKETS.find((b) => b >= data.length + 1);
  if (size === undefined) throw new Error('padding: message too large');
  const out = new Uint8Array(size);
  out.set(data);
  out[data.length] = 0x80;
  return out;
}

export function unpadBucket(data: Bytes): Bytes {
  if (!(BUCKETS as readonly number[]).includes(data.length)) throw new Error('padding: not a bucket size');
  let i = data.length - 1;
  while (i >= 0 && data[i] === 0) i--;
  if (i < 0 || data[i] !== 0x80) throw new Error('padding: malformed');
  return data.subarray(0, i);
}

/** Padmé (Nikitin et al., PETS 2019): leaks O(log log L) bits of the length, at most ~12 % overhead. */
export function padme(len: number): number {
  if (!Number.isSafeInteger(len) || len < 0) throw new Error('padme: bad length');
  if (len < 2) return len;
  const e = floorLog2(len);
  const s = floorLog2(e) + 1;
  const step = 2 ** (e - s);
  return Math.ceil(len / step) * step;
}

function floorLog2(n: number): number {
  let e = 0;
  while (2 ** (e + 1) <= n) e++;
  return e;
}
