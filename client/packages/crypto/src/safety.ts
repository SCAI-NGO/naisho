// SPDX-License-Identifier: AGPL-3.0-or-later

import { type Bytes, compare, concat } from './bytes.js';
import { na } from './sodium.js';

/** Safety code (spec §11): 6 groups of 5 digits from SHA-512(sorted identity keys); symmetric by construction. */
export function safetyCode(idA: Bytes, idB: Bytes): string {
  const [x, y] = compare(idA, idB) <= 0 ? [idA, idB] : [idB, idA];
  const h = na().crypto_hash_sha512(concat(x, y));
  const groups: string[] = [];
  for (let g = 0; g < 6; g++) {
    let n = 0;
    for (let i = 0; i < 5; i++) n = n * 256 + h[g * 5 + i]!;
    groups.push(String(n % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}
