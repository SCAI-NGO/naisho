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
 * 5 000 nested quotes overflow the stack). Such messages are shown as plain text instead of being parsed.
 */
export const MAX_QUOTE_DEPTH = 32;
export const MAX_INDENT = 128;
export const MAX_BRACKETS = 2000;
export const MAX_EMPHASIS_MARKS = 5000;

export function isPathological(text: string): boolean {
  let brackets = 0;
  let marks = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 91 /* [ */) brackets++;
    else if (c === 42 /* * */ || c === 95 /* _ */ || c === 126 /* ~ */) marks++;
  }
  if (brackets > MAX_BRACKETS || marks > MAX_EMPHASIS_MARKS) return true;
  for (const line of text.split('\n')) {
    let depth = 0;
    let indent = 0;
    for (const ch of line) {
      if (ch === '>') depth++;
      else if (ch === ' ' || ch === '\t') indent += ch === '\t' ? 4 : 1;
      else break;
    }
    if (depth > MAX_QUOTE_DEPTH || indent > MAX_INDENT) return true;
  }
  return false;
}
