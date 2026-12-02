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
