// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Encrypted backup file (0.2.0 spec §5). Two layers:
//   outer: AEAD under HKDF(recovery code), so the file is unreadable (and unrecognisable) without the code;
//   inner: AEAD under HKDF(MK, salt), so even file and code together reveal nothing without the password: MK comes
//          only from the server, as the MK wrap of the backup's own dormant device (OPAQUE login).
// The outer layer carries the dormant device's credentials, which is what lets a new phone log in as it.

import { decode, encode } from '@msgpack/msgpack';
import { open, seal } from './aead.js';
import { type Bytes, utf8 } from './bytes.js';
import { decodeCode, encodeCode } from './codes.js';
import { hkdf } from './kdf.js';
import { na, ready } from './sodium.js';

const MAGIC = utf8('NAISHO-BACKUP-1\n');
const CODE_LEN = 20; // 160 bits: no key stretching needed
/** Larger files are refused before anything is decrypted (a backup with full history stays far below this). */
export const MAX_BACKUP_BYTES = 512 * 1024 * 1024;

export interface BackupSecrets {
  instance: string;
  accountId: string;
  deviceId: string;
  authSk: Bytes; // Ed25519, 64
  authPk: Bytes; // 32
  deviceSecret: Bytes; // 32
  salt: Bytes; // 32: the inner layer's HKDF salt
}

export function newRecoveryCode(): { text: string; key: Bytes } {
  const key = na().randombytes_buf(CODE_LEN);
  return { text: encodeCode('naisho-backup', key), key };
}

export function decodeRecoveryCode(text: string): Bytes {
  const b = decodeCode('naisho-backup', text);
  if (b.length !== CODE_LEN) throw new Error('backup: not a recovery code');
  return b;
}

const fileKey = (code: Bytes) => hkdf(code, 'naisho/v1/backup-file');
const innerKey = (mk: Bytes, salt: Bytes) => hkdf(mk, 'naisho/v1/backup-inner', salt);

export async function sealInner(mk: Bytes, salt: Bytes, plain: Bytes): Promise<Bytes> {
  return seal(await innerKey(mk, salt), plain, utf8('naisho/v1/backup-inner'));
}

export async function openInner(mk: Bytes, salt: Bytes, sealed: Bytes): Promise<Bytes> {
  return open(await innerKey(mk, salt), sealed, utf8('naisho/v1/backup-inner'));
}

export async function sealBackupFile(code: Bytes, s: BackupSecrets, inner: Bytes): Promise<Bytes> {
  const body = encode({ ...s, inner });
  // No header in the clear: the file is random bytes to anyone without the code (audit 0.2.0 I2). The magic is bound
  // in as associated data instead.
  return seal(await fileKey(code), body, MAGIC);
}

/**
 * Opens the outer layer; throws `backup-wrong-code` (a wrong code, a damaged file or no backup at all: without a
 * header in the clear they look alike) or `backup-bad-file` (opens, but is not a backup this version understands).
 */
export async function openBackupFile(code: Bytes, file: Bytes): Promise<{ secrets: BackupSecrets; inner: Bytes }> {
  if (file.length > MAX_BACKUP_BYTES) throw new Error('backup-bad-file');
  let o: Record<string, unknown>;
  try {
    o = decode(open(await fileKey(code), file, MAGIC)) as Record<string, unknown>;
  } catch {
    throw new Error('backup-wrong-code');
  }
  const bytes = (v: unknown, n?: number): v is Bytes => v instanceof Uint8Array && (n === undefined || v.length === n);
  const str = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 2048;
  if (!str(o.instance) || !str(o.accountId) || !str(o.deviceId) || !bytes(o.authSk, 64) || !bytes(o.authPk, 32) || !bytes(o.deviceSecret, 32) || !bytes(o.salt, 32) || !bytes(o.inner)) {
    throw new Error('backup-bad-file');
  }
  return {
    secrets: { instance: o.instance, accountId: o.accountId, deviceId: o.deviceId, authSk: o.authSk, authPk: o.authPk, deviceSecret: o.deviceSecret, salt: o.salt },
    inner: o.inner,
  };
}

/**
 * Which instance a backup belongs to, before any client exists for it (the restore screen needs the URL first).
 * Throws `backup-wrong-code` or `backup-bad-file`.
 */
export async function backupInstance(file: Blob | Uint8Array, recoveryCode: string): Promise<string> {
  await ready();
  let code: Bytes;
  try {
    code = decodeRecoveryCode(recoveryCode);
  } catch {
    throw new Error('backup-wrong-code');
  }
  const bytes = file instanceof Uint8Array ? file : new Uint8Array(await file.arrayBuffer());
  return (await openBackupFile(code, bytes)).secrets.instance;
}
