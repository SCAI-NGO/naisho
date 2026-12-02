// SPDX-License-Identifier: AGPL-3.0-or-later

import sodium from 'libsodium-wrappers-sumo';

let isReady = false;

/** Initialises libsodium; every synchronous primitive below requires it. */
export async function ready(): Promise<typeof sodium> {
  if (!isReady) {
    await sodium.ready;
    isReady = true;
  }
  return sodium;
}

export function na(): typeof sodium {
  if (!isReady) throw new Error('libsodium not initialised: await ready() first');
  return sodium;
}

export const randomBytes = (n: number): Uint8Array => na().randombytes_buf(n);

export function wipe(b: Uint8Array | undefined | null): void {
  if (b) b.fill(0);
}
