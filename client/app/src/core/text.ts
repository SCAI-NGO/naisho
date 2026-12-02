// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Text from other people, made safe to show where it must not be able to fake anything: bidirectional controls
// (which reorder what is displayed, "gpj.exe" → "exe.jpg") and invisible characters (which make two different
// strings look the same) are removed.

// Bidi controls (LRM RLM ALM, LRE…RLO, LRI…PDI), zero-width and joiner characters, word joiner and invisible
// operators, the BOM, soft hyphen, Mongolian vowel separator, Hangul fillers, and the tag characters.
const INVISIBLE = /[­؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]|\udb40[\udc00-\udc7f]/g;

export function stripInvisible(text: string): string {
  return text.replace(INVISIBLE, '');
}

/** A display name as shown: invisible and reordering characters removed, whitespace collapsed. */
export function cleanName(name: string): string {
  return stripInvisible(name).replace(/\s+/g, ' ').trim();
}
