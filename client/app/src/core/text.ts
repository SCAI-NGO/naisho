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
  return stripInvisible(name).replace(/\s+/g, ' ').trim() || '?';
}

/** A short, stable tag for a contact: the first four hex digits of its id. */
export function shortTag(id: string): string {
  const hex = id.replace(/[^0-9a-f]/gi, '').toLowerCase();
  return hex.length >= 4 ? hex.slice(0, 4) : id.slice(-4);
}

/**
 * The names to show for a set of contacts. Anyone who chose a name that looks like someone else's (the same after
 * cleaning, Unicode normalisation and case folding) gets a short tag from their id, so two people can never be
 * mistaken for each other in a group.
 */
export function contactLabels(contacts: readonly { id: string; displayName: string }[]): Map<string, string> {
  const key = (name: string) => cleanName(name).normalize('NFKC').toLowerCase();
  const count = new Map<string, number>();
  for (const c of contacts) count.set(key(c.displayName), (count.get(key(c.displayName)) ?? 0) + 1);
  return new Map(contacts.map((c) => [c.id, (count.get(key(c.displayName)) ?? 0) > 1 ? `${cleanName(c.displayName)} · ${shortTag(c.id)}` : cleanName(c.displayName)]));
}
