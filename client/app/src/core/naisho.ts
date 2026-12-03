// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The one place the app touches the crypto core. Everything else uses the `Naisho` interface through the context.

import { backupInstance, createNaisho, parseInviteCode } from '@naisho/crypto';
import type { Naisho, NaishoOptions } from '@naisho/crypto/facade';

export type Connect = (options: NaishoOptions) => Promise<Naisho>;

export const connect: Connect = async (options) => {
  // Vite replaces the env value at build time, so production builds drop the mock entirely.
  if (import.meta.env.VITE_NAISHO_MOCK === '1') {
    const { createMockNaisho } = await import('./mock');
    return createMockNaisho(options);
  }
  return await createNaisho(options);
};

/** The instance URL inside an invite or setup code, or null if the text is not one. */
export function instanceFromInvite(text: string): string | null {
  try {
    return parseInviteCode(text.trim()).instanceUrl;
  } catch {
    return null;
  }
}

export const isMock = import.meta.env.VITE_NAISHO_MOCK === '1';

/** The instance a backup file belongs to (0.2.0 spec §5); throws `backup-wrong-code` or `backup-bad-file`. */
export async function instanceFromBackup(file: Blob, recoveryCode: string): Promise<string> {
  if (import.meta.env.VITE_NAISHO_MOCK === '1') {
    const { mockBackupInstance } = await import('./mock');
    return mockBackupInstance(file, recoveryCode);
  }
  return backupInstance(file, recoveryCode);
}
