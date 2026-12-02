// SPDX-License-Identifier: AGPL-3.0-or-later
//
// MK wraps (spec §3.1, C4): the server stores Outer(exportKey, Inner(deviceSecret, MK)) per device.

import { open, seal } from './aead.js';
import { type Bytes, concat, idBytes } from './bytes.js';
import { hkdf } from './kdf.js';
import { wipe } from './sodium.js';

const ad = (accountId: string, deviceId: string): Bytes => concat(idBytes(accountId), idBytes(deviceId));

export async function wrapMk(mk: Bytes, deviceSecret: Bytes, exportKey: Bytes, accountId: string, deviceId: string): Promise<Bytes> {
  const a = ad(accountId, deviceId);
  const innerKey = await hkdf(deviceSecret, 'naisho/v1/mk-inner');
  const outerKey = await hkdf(exportKey, 'naisho/v1/mk-outer');
  try {
    return seal(outerKey, seal(innerKey, mk, a), a);
  } finally {
    wipe(innerKey);
    wipe(outerKey);
  }
}

export async function unwrapMk(wrapped: Bytes, deviceSecret: Bytes, exportKey: Bytes, accountId: string, deviceId: string): Promise<Bytes> {
  const a = ad(accountId, deviceId);
  const innerKey = await hkdf(deviceSecret, 'naisho/v1/mk-inner');
  const outerKey = await hkdf(exportKey, 'naisho/v1/mk-outer');
  try {
    const mk = open(innerKey, open(outerKey, wrapped, a), a);
    if (mk.length !== 32) throw new Error('wrap: bad master key');
    return mk;
  } finally {
    wipe(innerKey);
    wipe(outerKey);
  }
}

/** Password change: re-encrypt the outer layer only; the inner layer (device secret) is untouched. */
export async function rewrapOuter(outer: Bytes, oldExportKey: Bytes, newExportKey: Bytes, accountId: string, deviceId: string): Promise<Bytes> {
  const a = ad(accountId, deviceId);
  const oldKey = await hkdf(oldExportKey, 'naisho/v1/mk-outer');
  const newKey = await hkdf(newExportKey, 'naisho/v1/mk-outer');
  try {
    return seal(newKey, open(oldKey, outer, a), a);
  } finally {
    wipe(oldKey);
    wipe(newKey);
  }
}
