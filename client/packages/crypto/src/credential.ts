// SPDX-License-Identifier: AGPL-3.0-or-later
//
// MLS credentials (spec §6): BasicCredential(identity = encode({ v: 1, identityKey, deviceId, deviceSigKey, cert }))
// with cert = Ed25519(identityKey, "naisho/v1/device-cert" ‖ deviceId ‖ deviceSigKey).

import { decode, encode } from '@msgpack/msgpack';
import { type Bytes, concat, equal, idBytes, utf8 } from './bytes.js';
import { na } from './sodium.js';

export interface IdentityKeys {
  pk: Bytes;
  sk: Bytes;
}

export interface DeviceCredential {
  identityKey: Bytes;
  deviceId: string;
  deviceSigKey: Bytes;
}

const certMessage = (deviceId: string, deviceSigKey: Bytes): Bytes => concat(utf8('naisho/v1/device-cert'), idBytes(deviceId), deviceSigKey);

export function makeCredential(identity: IdentityKeys, deviceId: string, deviceSigKey: Bytes): Bytes {
  const cert = na().crypto_sign_detached(certMessage(deviceId, deviceSigKey), identity.sk);
  return encode({ v: 1, identityKey: identity.pk, deviceId, deviceSigKey, cert });
}

/**
 * Decodes and verifies a credential: well-formed, the certificate is valid, and the key it certifies is the leaf's
 * actual signature key (otherwise a credential could be copied onto another key). Returns null if anything fails.
 */
export function verifyCredential(credential: Bytes, leafSigKey: Bytes): DeviceCredential | null {
  try {
    const c = decode(credential) as Record<string, unknown>;
    if (!c || typeof c !== 'object' || c.v !== 1) return null;
    const { identityKey, deviceId, deviceSigKey, cert } = c;
    if (!(identityKey instanceof Uint8Array) || identityKey.length !== 32) return null;
    if (!(deviceSigKey instanceof Uint8Array) || deviceSigKey.length !== 32) return null;
    if (!(cert instanceof Uint8Array) || cert.length !== 64) return null;
    if (typeof deviceId !== 'string' || deviceId.length === 0 || deviceId.length > 64) return null;
    if (!equal(deviceSigKey, leafSigKey)) return null;
    if (!na().crypto_sign_verify_detached(cert, certMessage(deviceId, deviceSigKey), identityKey)) return null;
    return { identityKey, deviceId, deviceSigKey };
  } catch {
    return null;
  }
}
