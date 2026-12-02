// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Application payloads inside MLS (spec §10): MessagePack `{ v: 1, id, type, at, … }`, padded to buckets.

import { decode, encode } from '@msgpack/msgpack';
import type { Bytes } from './bytes.js';
import { padBucket, unpadBucket } from './padding.js';

export const MAX_TEXT = 64 * 1024;
export const MAX_THUMBNAIL = 4 << 20;

/** Disappearing messages (additions spec C): the timers the app offers, in seconds (0 = off). */
export const DISAPPEAR_OPTIONS = [0, 300, 3600, 86_400, 604_800] as const;
/** A received timer is accepted within these bounds (a newer client may offer others); 60 s is the server's floor. */
export const MIN_EXPIRES_AFTER = 60;
export const MAX_EXPIRES_AFTER = 365 * 86_400;

const expiresAfterOk = (x: unknown): boolean => x === undefined || (Number.isSafeInteger(x) && (x as number) >= MIN_EXPIRES_AFTER && (x as number) <= MAX_EXPIRES_AFTER);

export interface AttachmentRef {
  blobId: string;
  key: Bytes;
  name: string;
  mime: string;
  size: number;
  sha256: Bytes;
  thumbnail?: { blobId: string; key: Bytes; size: number }; // size: of the thumbnail's plaintext
  voice?: VoiceInfo; // a voice message (additions spec D): shown as a player, not as a file
}

/** A recording's length and 64 peak levels (0–255) for the player's waveform. */
export interface VoiceInfo {
  durationMs: number;
  waveform: Bytes;
}

export const VOICE_WAVEFORM = 64;
/** The recorder stops at 5 minutes; a received length is accepted up to an hour (a newer client may allow more). */
export const MAX_VOICE_MS = 5 * 60_000;
const MAX_VOICE_MS_RECEIVED = 3_600_000;
/** A received voice message is played from memory: at most what an hour at 32 kbit/s takes, rounded up (audit 2). */
export const MAX_VOICE_BYTES_RECEIVED = 16 << 20;

/** A contact record as it travels to the account's own devices over the self group. */
export interface SyncedContact {
  id: string;
  identityKey: Bytes;
  poolId: Bytes;
  poolSecret: Bytes;
  trustSecret: Bytes;
  displayName: string;
  state: 'pending' | 'trusted' | 'revoked';
  trustedAt: number;
  trustCursor: number;
  deviceList?: Bytes; // the contact's signed device list (spec §6.5)
  sskSalts?: Bytes[]; // the contact's SSK wrap salts by generation (spec §9); absent = generation 0 only
}

export type Body =
  | { type: 'text'; text: string; expiresAfter?: number } // expiresAfter: seconds, the chat's timer when sent (spec C)
  | { type: 'attachment'; attachment: AttachmentRef; expiresAfter?: number }
  | { type: 'chat-settings'; disappearAfter: number } // seconds, 0 = off
  | { type: 'delivered'; ids: string[] }
  | { type: 'add-proposal'; candidateIdentityKey: Bytes; proposalId: string }
  | { type: 'add-vote'; proposalId: string; sealed: Bytes } // AEAD under HKDF(trustSecret with the proposer, "naisho/v1/vote-key")
  | { type: 'group-meta'; kind: 'self' | 'direct' | 'group'; name?: string }
  | { type: 'profile'; displayName: string }
  | { type: 'device-list'; list: Bytes }
  | { type: 'ssk-rekey'; salt: Bytes }
  | { type: 'wake'; token: Bytes } // the sender device's current wake token (additions spec A.4)
  | {
      type: 'self-sync';
      contact?: SyncedContact;
      displayName?: string;
      hasDuress?: boolean;
      deviceList?: Bytes;
      ssk?: { key: Bytes; salt: Bytes };
      signal?: { route: Bytes; key: Bytes };
    };

export type Payload = { v: 1; id: string; at: number } & Body;

/**
 * A received file name, made safe to show and to save (audit L5): no path separators, control characters or
 * bidirectional overrides (which can disguise "exe.pdf" as "fdp.exe"), no leading dots, at most 255 bytes of UTF-8.
 */
export function sanitiseFileName(name: string): string {
  let n = name
    .normalize('NFC')
    .replace(/[\/\\:]/g, '_')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .trim()
    .replace(/^\.+/, '');
  const enc = new TextEncoder();
  while (enc.encode(n).length > 255) n = Array.from(n).slice(0, -1).join('');
  return n || 'file';
}

export function encodePayload(p: Payload): Bytes {
  return padBucket(encode(p, { ignoreUndefined: true }));
}

const str = (v: unknown, max: number): v is string => typeof v === 'string' && v.length <= max;
const bin = (v: unknown, len?: number): v is Bytes => v instanceof Uint8Array && (len === undefined || v.length === len);

/** Decodes and validates the shape of a payload; anything unexpected yields null. */
export function decodePayload(bytes: Bytes): Payload | null {
  let p: Record<string, unknown>;
  try {
    p = decode(unpadBucket(bytes)) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!p || typeof p !== 'object' || p.v !== 1 || !str(p.id, 64) || typeof p.at !== 'number') return null;
  switch (p.type) {
    case 'text':
      return str(p.text, MAX_TEXT) && expiresAfterOk(p.expiresAfter) ? (p as Payload) : null;
    case 'chat-settings':
      return p.disappearAfter === 0 || (expiresAfterOk(p.disappearAfter) && p.disappearAfter !== undefined) ? (p as Payload) : null;
    case 'attachment': {
      const a = p.attachment as Record<string, unknown> | undefined;
      if (!a || !str(a.blobId, 128) || !bin(a.key, 32) || !str(a.name, 1024) || !str(a.mime, 256) || !Number.isSafeInteger(a.size) || (a.size as number) < 0 || !bin(a.sha256, 32)) return null;
      const t = a.thumbnail as Record<string, unknown> | undefined;
      if (t !== undefined && (!str(t.blobId, 128) || !bin(t.key, 32) || !Number.isSafeInteger(t.size) || (t.size as number) < 0 || (t.size as number) > MAX_THUMBNAIL)) return null;
      const v = a.voice as Record<string, unknown> | undefined;
      if (v !== undefined && (!/^audio\//.test(a.mime) || (a.size as number) > MAX_VOICE_BYTES_RECEIVED ||!Number.isSafeInteger(v.durationMs) || (v.durationMs as number) <= 0 || (v.durationMs as number) > MAX_VOICE_MS_RECEIVED || !bin(v.waveform, VOICE_WAVEFORM))) return null;
      return expiresAfterOk(p.expiresAfter) ? (p as Payload) : null;
    }
    case 'delivered':
      return Array.isArray(p.ids) && p.ids.length <= 1000 && p.ids.every((i) => str(i, 64)) ? (p as Payload) : null;
    case 'add-proposal':
      return bin(p.candidateIdentityKey, 32) && str(p.proposalId, 64) ? (p as Payload) : null;
    case 'add-vote':
      return str(p.proposalId, 64) && bin(p.sealed) && p.sealed.length <= 256 ? (p as Payload) : null;
    case 'group-meta':
      return (p.kind === 'self' || p.kind === 'direct' || p.kind === 'group') && (p.name === undefined || str(p.name, 200)) ? (p as Payload) : null;
    case 'profile':
      return str(p.displayName, 200) ? (p as Payload) : null;
    case 'device-list':
      return bin(p.list) && p.list.length <= 8192 ? (p as Payload) : null;
    case 'ssk-rekey':
      return bin(p.salt, 32) ? (p as Payload) : null;
    case 'wake':
      return bin(p.token, 32) ? (p as Payload) : null;
    case 'self-sync':
      return p as Payload; // only accepted from own devices; validated where used
    default:
      return null;
  }
}
