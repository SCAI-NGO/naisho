// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The signed device list of an account (spec §6.5): which devices (deviceId and MLS signature key) currently belong
// to the account, with a version that only ever grows. Signed with the identity key over
// "naisho/v1/device-list" ‖ list. Clients accept a group leaf or a KeyPackage of an account only for a listed device,
// so a removed device cannot be added back by a seized copy of it or by a compelled server.

import { decode, encode } from '@msgpack/msgpack';
import { type Bytes, concat, equal, utf8 } from './bytes.js';
import type { IdentityKeys } from './credential.js';
import { na } from './sodium.js';

export interface DeviceEntry {
  deviceId: string;
  sigKey: Bytes;
}

export interface DeviceList {
  identityKey: Bytes;
  version: number;
  devices: DeviceEntry[];
}

const MAX_DEVICES = 64;
const label = utf8('naisho/v1/device-list');

export function signDeviceList(identity: IdentityKeys, version: number, devices: DeviceEntry[]): Bytes {
  const l = encode({ identityKey: identity.pk, version, devices: devices.map((d) => ({ deviceId: d.deviceId, sigKey: d.sigKey })) });
  return encode({ l, sig: na().crypto_sign_detached(concat(label, l), identity.sk) });
}

/** Verifies and decodes a signed list; with `identityKey`, it must be that account's list. Null if anything fails. */
export function openDeviceList(signed: unknown, identityKey?: Bytes): DeviceList | null {
  try {
    if (!(signed instanceof Uint8Array) || signed.length > 8192) return null;
    const o = decode(signed) as { l?: unknown; sig?: unknown };
    if (!(o.l instanceof Uint8Array) || !(o.sig instanceof Uint8Array) || o.sig.length !== 64) return null;
    const d = decode(o.l) as Record<string, unknown>;
    const idk = d.identityKey;
    if (!(idk instanceof Uint8Array) || idk.length !== 32) return null;
    if (identityKey && !equal(idk, identityKey)) return null;
    if (!na().crypto_sign_verify_detached(o.sig, concat(label, o.l), idk)) return null;
    if (!Number.isSafeInteger(d.version) || (d.version as number) < 1) return null;
    if (!Array.isArray(d.devices) || d.devices.length > MAX_DEVICES) return null;
    const devices: DeviceEntry[] = [];
    for (const e of d.devices as Record<string, unknown>[]) {
      if (!e || typeof e.deviceId !== 'string' || e.deviceId.length === 0 || e.deviceId.length > 64) return null;
      if (!(e.sigKey instanceof Uint8Array) || e.sigKey.length !== 32) return null;
      devices.push({ deviceId: e.deviceId, sigKey: e.sigKey });
    }
    return { identityKey: idk, version: d.version as number, devices };
  } catch {
    return null;
  }
}

export function listed(list: DeviceList | null | undefined, deviceId: string, sigKey: Bytes): boolean {
  return !!list?.devices.some((d) => d.deviceId === deviceId && equal(d.sigKey, sigKey));
}
