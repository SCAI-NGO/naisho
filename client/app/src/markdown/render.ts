// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Schedules Markdown parsing in a Web Worker, one message at a time, each with a hard time limit. A message whose
// parsing exceeds the limit is shown as plain text and the worker is replaced. Where there is no Worker (tests),
// parsing runs inline; the input limits in limits.ts still apply.

import type { Root } from 'hast';
import { RENDER_TIMEOUT_MS } from './limits';
import { toSafeTree } from './pipeline';

/** null: show as plain text. */
export type Rendered = Root | null;

const CACHE_SIZE = 300;
const cache = new Map<string, Rendered>();

function remember(text: string, tree: Rendered): Rendered {
  cache.delete(text);
  cache.set(text, tree);
  if (cache.size > CACHE_SIZE) cache.delete(cache.keys().next().value!);
  return tree;
}

let workerBroken = false;
let worker: Worker | null = null;
let nextId = 1;
const queue: { text: string; done: (tree: Rendered) => void }[] = [];
let busy = false;

function workersAvailable(): boolean {
  return typeof Worker !== 'undefined' && !workerBroken;
}

/** The finished tree if this text was rendered before (or can only be rendered inline here), else undefined. */
export function cached(text: string): Rendered | undefined {
  if (cache.has(text)) return cache.get(text);
  if (!workersAvailable()) return remember(text, toSafeTree(text));
  return undefined;
}

function spawn(): Worker {
  return new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
}

function pump(): void {
  if (busy) return;
  const job = queue.shift();
  if (!job) return;
  if (cache.has(job.text)) {
    job.done(cache.get(job.text) ?? null);
    return pump();
  }
  let w: Worker;
  try {
    w = worker ??= spawn();
  } catch {
    // No worker possible: render inline from now on, still within the input limits.
    workerBroken = true;
    job.done(remember(job.text, toSafeTree(job.text)));
    return pump();
  }
  busy = true;
  const id = nextId++;
  const kill = () => {
    w.terminate();
    if (worker === w) worker = null;
  };
  const finish = (tree: Rendered) => {
    clearTimeout(timer);
    w.onmessage = null;
    w.onerror = null;
    busy = false;
    job.done(remember(job.text, tree));
    pump();
  };
  const timer = setTimeout(() => {
    // Too slow: kill the worker (the only way to stop a running parse); the next message gets a fresh one.
    kill();
    finish(null);
  }, RENDER_TIMEOUT_MS);
  w.onmessage = (e: MessageEvent<{ id: number; tree: Rendered }>) => {
    if (e.data.id === id) finish(e.data.tree);
  };
  w.onerror = () => {
    kill();
    finish(null);
  };
  w.postMessage({ id, text: job.text });
}

/** Renders `text` in the worker. Resolves with null if it must be shown as plain text. */
export function renderMarkdown(text: string): Promise<Rendered> {
  const hit = cached(text);
  if (hit !== undefined) return Promise.resolve(hit);
  return new Promise((done) => {
    queue.push({ text, done });
    pump();
  });
}

/** Tests only: forget cached results. */
export function clearRenderCache(): void {
  cache.clear();
}
