// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Sender Storage Key (spec §9): received messages are stored under the sender's SSK, which the sender wraps for each
// trusted contact on the server and can revoke at any time by deleting the wrap.

import { open, seal } from './aead.js';
import { type Bytes, concat, utf8 } from './bytes.js';
import { hkdf } from './kdf.js';

export const sskWrapId = (trustSecret: Bytes, ownerIdentityKey: Bytes): Promise<Bytes> =>
  hkdf(trustSecret, concat(utf8('naisho/v1/ssk-wrap-id/'), ownerIdentityKey));

const sskWrapKey = (trustSecret: Bytes, ownerIdentityKey: Bytes): Promise<Bytes> =>
  hkdf(trustSecret, concat(utf8('naisho/v1/ssk-wrap-key/'), ownerIdentityKey));

export async function wrapSsk(trustSecret: Bytes, ownerIdentityKey: Bytes, ssk: Bytes): Promise<{ wrapId: Bytes; wrap: Bytes }> {
  const wrapId = await sskWrapId(trustSecret, ownerIdentityKey);
  return { wrapId, wrap: seal(await sskWrapKey(trustSecret, ownerIdentityKey), ssk, wrapId) };
}

export async function unwrapSsk(trustSecret: Bytes, ownerIdentityKey: Bytes, wrap: Bytes): Promise<Bytes> {
  const wrapId = await sskWrapId(trustSecret, ownerIdentityKey);
  const ssk = open(await sskWrapKey(trustSecret, ownerIdentityKey), wrap, wrapId);
  if (ssk.length !== 32) throw new Error('ssk: bad key');
  return ssk;
}

const messageKey = (ssk: Bytes, messageId: string): Promise<Bytes> => hkdf(ssk, `naisho/v1/msg/${messageId}`);

export async function sealStored(ssk: Bytes, messageId: string, content: Bytes): Promise<Bytes> {
  return seal(await messageKey(ssk, messageId), content, utf8(messageId));
}

export async function openStored(ssk: Bytes, messageId: string, ct: Bytes): Promise<Bytes> {
  return open(await messageKey(ssk, messageId), ct, utf8(messageId));
}
