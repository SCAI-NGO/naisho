// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Parses Markdown off the main thread. If a message makes the parser slow, only this worker hangs: the main thread
// kills it after RENDER_TIMEOUT_MS and shows the message as plain text (render.ts).

import { toSafeTree } from './pipeline';

self.onmessage = (e: MessageEvent<{ id: number; text: string }>) => {
  const { id, text } = e.data;
  self.postMessage({ id, tree: toSafeTree(text) });
};
