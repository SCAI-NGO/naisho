// SPDX-License-Identifier: AGPL-3.0-or-later
//
// In-person trust exchange (spec §11).

import { decode, encode } from '@msgpack/msgpack';
import { open, seal } from './aead.js';
import { type Bytes, compare, concat, equal, utf8 } from './bytes.js';
import { TRUST_CODE_LEN, TRUST_CODE_VERSION, decodeCode, encodeCode } from './codes.js';
import type { IdentityKeys } from './credential.js';
import { hkdf, sha256 } from './kdf.js';
import { na } from './sodium.js';

export interface TrustCode {
  identityKey: Bytes; // 32
  eph: Bytes; // X25519 public, 32
  nonce: Bytes; // 16
  poolId: Bytes; // 32
  poolSecret: Bytes; // 32: opens the pool entries (spec §6.1)
}

const VERSION = TRUST_CODE_VERSION;
const LEN = TRUST_CODE_LEN;

export function encodeTrustCode(c: TrustCode): string {
  return encodeCode('naisho-trust', concat(Uint8Array.of(VERSION), c.identityKey, c.eph, c.nonce, c.poolId, c.poolSecret));
}

export function decodeTrustCode(text: string): TrustCode {
  const b = decodeCode('naisho-trust', text);
  if (b.length !== LEN || b[0] !== VERSION) throw new Error('trust: unsupported code');
  return { identityKey: b.slice(1, 33), eph: b.slice(33, 65), nonce: b.slice(65, 81), poolId: b.slice(81, 113), poolSecret: b.slice(113, 145) };
}

export interface TrustKeys {
  trustSecret: Bytes;
  route: Bytes;
  key: Bytes;
}

const sorted = (a: Bytes, b: Bytes): Bytes => (compare(a, b) <= 0 ? concat(a, b) : concat(b, a));

export async function deriveTrust(myEphSk: Bytes, mine: TrustCode, theirs: TrustCode): Promise<TrustKeys> {
  if (equal(mine.identityKey, theirs.identityKey)) throw new Error('trust: that is your own code');
  const shared = na().crypto_scalarmult(myEphSk, theirs.eph);
  if (shared.every((b) => b === 0)) throw new Error('trust: bad key');
  const trustSecret = await hkdf(concat(shared, sorted(mine.nonce, theirs.nonce)), 'naisho/v1/trust', sorted(mine.identityKey, theirs.identityKey));
  shared.fill(0);
  return trustKeysFrom(trustSecret);
}

export async function trustKeysFrom(trustSecret: Bytes): Promise<TrustKeys> {
  return { trustSecret, route: await hkdf(trustSecret, 'naisho/v1/trust-route'), key: await hkdf(trustSecret, 'naisho/v1/trust-key') };
}

export type TrustMessage =
  | { type: 'confirm'; displayName: string; deviceList?: Bytes; sskSalt?: Bytes; kc?: Bytes }
  | { type: 'revoke' }
  // 0.2.0 spec §5: a restored backup's new device list; the contact's apps put the new device into the shared chats.
  | { type: 'rejoin'; deviceList: Bytes };

const codeBytes = (c: TrustCode): Bytes => concat(Uint8Array.of(VERSION), c.identityKey, c.eph, c.nonce, c.poolId, c.poolSecret);

/** Hash of both trust codes (sorted), i.e. everything each side saw, ephemeral keys included. */
export async function trustTranscript(mine: TrustCode, theirs: TrustCode): Promise<Bytes> {
  const a = codeBytes(mine);
  const b = codeBytes(theirs);
  return sha256(concat(utf8('naisho/v1/trust-transcript'), compare(a, b) <= 0 ? concat(a, b) : concat(b, a)));
}

/** Key confirmation sent in `confirm`: proves the same trust secret and the same transcript on both sides. */
export function keyConfirmation(trustSecret: Bytes, transcript: Bytes): Promise<Bytes> {
  return hkdf(trustSecret, 'naisho/v1/trust-confirm', transcript);
}

/** Encrypted under the trust key and signed with the sender's identity key; bound to the route. */
export function sealTrustMessage(keys: TrustKeys, identity: IdentityKeys, msg: TrustMessage): Bytes {
  const m = encode(msg, { ignoreUndefined: true });
  const sig = na().crypto_sign_detached(concat(utf8('naisho/v1/trust-msg'), keys.route, m), identity.sk);
  return seal(keys.key, encode({ from: identity.pk, m, sig }), keys.route);
}

export function openTrustMessage(keys: TrustKeys, body: Bytes): { from: Bytes; msg: TrustMessage } | null {
  try {
    const o = decode(open(keys.key, body, keys.route)) as { from: Bytes; m: Bytes; sig: Bytes };
    if (!(o.from instanceof Uint8Array) || !(o.m instanceof Uint8Array) || !(o.sig instanceof Uint8Array)) return null;
    if (!na().crypto_sign_verify_detached(o.sig, concat(utf8('naisho/v1/trust-msg'), keys.route, o.m), o.from)) return null;
    const msg = decode(o.m) as TrustMessage;
    if (msg.type === 'confirm' && typeof msg.displayName === 'string') {
      const out: TrustMessage = { type: 'confirm', displayName: msg.displayName.slice(0, 200) };
      if (msg.deviceList instanceof Uint8Array && msg.deviceList.length <= 8192) out.deviceList = msg.deviceList;
      if (msg.sskSalt instanceof Uint8Array && msg.sskSalt.length === 32) out.sskSalt = msg.sskSalt;
      if (msg.kc instanceof Uint8Array && msg.kc.length === 32) out.kc = msg.kc;
      return { from: o.from, msg: out };
    }
    if (msg.type === 'revoke') return { from: o.from, msg };
    if (msg.type === 'rejoin' && msg.deviceList instanceof Uint8Array && msg.deviceList.length <= 8192) return { from: o.from, msg: { type: 'rejoin', deviceList: msg.deviceList } };
    return null;
  } catch {
    return null;
  }
}

/**
 * The nonce of an answer to an invite with trust (additions spec B): derived from the inviter's ephemeral key and
 * nonce and the invitee's own fresh ephemeral key, so the inviter's device can tell which pending invite a scanned
 * code answers. It is no secret (anyone with the invite can compute it) and needs none: the trust secret is fresh
 * from the two new ephemeral keys, and the safety code and key confirmation authenticate the exchange as always.
 */
export function inviteAnswerNonce(inviterEph: Bytes, inviterNonce: Bytes, inviteeEph: Bytes): Promise<Bytes> {
  return hkdf(concat(inviterEph, inviterNonce, inviteeEph), 'naisho/v1/invite-answer', new Uint8Array(0), 16);
}

/** The body of a trust code without prefix and separators, as it rides in an invite (`…#secret!<body>`). */
export function trustCodeBody(c: TrustCode): string {
  return encodeTrustCode(c).slice('naisho-trust:'.length).replace(/-/g, '');
}
