// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Loading the OpenMLS WASM module and typing what it returns.

import init, { initSync, MlsClient } from '../wasm/naisho_mls.js';

export { MlsClient };

let loaded = false;

/** Synchronous init from the module bytes (tests, Node). */
export function initMls(wasm: BufferSource): void {
  if (loaded) return;
  initSync({ module: wasm });
  loaded = true;
}

/** Browser/app init: the bundler resolves the .wasm next to the generated glue. */
export async function ensureMls(): Promise<void> {
  if (loaded) return;
  await init();
  loaded = true;
}

export interface MemberInfo {
  index: number;
  credential: Uint8Array;
  sigKey: Uint8Array;
}

export interface Processed {
  kind: 'app' | 'commit' | 'proposal' | 'own' | 'ignored';
  groupId: Uint8Array;
  epoch: number;
  sender: MemberInfo | null;
  plaintext: Uint8Array | null;
  added: MemberInfo[];
  removed: MemberInfo[];
  /** Indices of removed leaves that proposed their own removal (they left). */
  left: number[];
  updated: MemberInfo[];
  selfRemoved: boolean;
  staged: boolean;
}

export interface CommitOut {
  commit: Uint8Array;
  welcome: Uint8Array | null;
}

export interface WelcomeInfo {
  groupId: Uint8Array;
  members: MemberInfo[];
  sender: number;
}
