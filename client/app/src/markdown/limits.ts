// SPDX-License-Identifier: AGPL-3.0-or-later

/** Messages are at most 64 KiB of Markdown (spec §10); anything longer is cut before parsing. */
export const MAX_INPUT_CHARS = 64 * 1024;
/** A single $…$ or $$…$$ longer than this is shown as source, not rendered. */
export const MAX_MATH_CHARS = 2000;
/** At most this many formulas are rendered per message; the rest are shown as source. */
export const MAX_MATH_EXPRESSIONS = 100;
/** KaTeX: largest user-specified size (em) and macro expansion budget. */
export const KATEX_MAX_SIZE = 10;
export const KATEX_MAX_EXPAND = 300;
/** Code blocks larger than this are shown without highlighting. */
export const MAX_HIGHLIGHT_CHARS = 32 * 1024;

/**
 * Inputs shaped to make the Markdown parser slow or recurse deeply (measured: 20 000 nested brackets take seconds,
 * 5 000 nested quotes overflow the stack, 3 000 list markers on one line block for seconds). Such messages are shown
 * as plain text instead of being parsed.
 */
export const MAX_QUOTE_DEPTH = 32;
export const MAX_INDENT = 128;
export const MAX_BRACKETS = 2000;
export const MAX_EMPHASIS_MARKS = 5000;
/** List and quote containers opened on one line ("- - > 1. x"): each one nests a block in the one before. */
export const MAX_CONTAINER_DEPTH = 16;
/** All container markers of a message together. */
export const MAX_CONTAINER_MARKERS = 5000;
/** The rendered tree: elements in total and nesting depth. Larger trees are shown as plain text. */
export const MAX_TREE_NODES = 20_000;
export const MAX_TREE_DEPTH = 96;
/** Parsing runs in a worker; if it takes longer than this, the worker is killed and the message shown as plain text. */
export const RENDER_TIMEOUT_MS = 1500;

// The containers at the start of a line: block quotes (">", no space needed) and list markers ("-", "*", "+", "1.",
// "1)"), which only open a list when followed by a space or the end of the line.
const CONTAINERS = /^(?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])(?=[ \t]|$)))+/;
const CONTAINER = /(?:>|(?:[-*+]|\d{1,9}[.)])(?=[ \t]|$))/g;

/** Number of list and quote containers opened at the start of `line`. */
export function containerDepth(line: string): number {
  const m = CONTAINERS.exec(line);
  return m ? (m[0].match(CONTAINER)?.length ?? 0) : 0;
}

export function isPathological(text: string): boolean {
  let brackets = 0;
  let marks = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 91 /* [ */) brackets++;
    else if (c === 42 /* * */ || c === 95 /* _ */ || c === 126 /* ~ */) marks++;
  }
  if (brackets > MAX_BRACKETS || marks > MAX_EMPHASIS_MARKS) return true;
  let containers = 0;
  for (const line of text.split('\n')) {
    let depth = 0;
    let indent = 0;
    for (const ch of line) {
      if (ch === '>') depth++;
      else if (ch === ' ' || ch === '\t') indent += ch === '\t' ? 4 : 1;
      else break;
    }
    if (depth > MAX_QUOTE_DEPTH || indent > MAX_INDENT) return true;
    const nested = containerDepth(line);
    if (nested > MAX_CONTAINER_DEPTH) return true;
    containers += nested;
    if (containers > MAX_CONTAINER_MARKERS) return true;
  }
  return false;
}
