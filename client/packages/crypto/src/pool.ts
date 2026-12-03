// SPDX-License-Identifier: AGPL-3.0-or-later
//
// KeyPackage pool entries (spec §6.1): each entry is AEAD(poolKey, { keyPackage, welcomeRoute }) with
// poolKey = HKDF(poolSecret, "naisho/v1/pool-key") and ad = poolId ‖ deviceId, so the server never sees a
// KeyPackage, an identity key or a welcome route, and cannot move an entry from one device to another.

import { decode, encode } from '@msgpack/msgpack';
import { open, seal } from './aead.js';
import { type Bytes, concat, idBytes } from './bytes.js';
import { hkdf } from './kdf.js';

const poolKey = (poolSecret: Bytes): Promise<Bytes> => hkdf(poolSecret, 'naisho/v1/pool-key');

export async function sealPoolEntry(poolId: Bytes, poolSecret: Bytes, deviceId: string, keyPackage: Bytes, welcomeRoute: Bytes): Promise<Bytes> {
  return seal(await poolKey(poolSecret), encode({ keyPackage, welcomeRoute }), concat(poolId, idBytes(deviceId)));
}

export async function openPoolEntry(poolId: Bytes, poolSecret: Bytes, deviceId: string, entry: Bytes): Promise<{ keyPackage: Bytes; welcomeRoute: Bytes } | null> {
  try {
    const o = decode(open(await poolKey(poolSecret), entry, concat(poolId, idBytes(deviceId)))) as Record<string, unknown>;
    if (!(o.keyPackage instanceof Uint8Array) || !(o.welcomeRoute instanceof Uint8Array) || o.welcomeRoute.length !== 32) return null;
    return { keyPackage: o.keyPackage, welcomeRoute: o.welcomeRoute };
  } catch {
    return null;
  }
}
