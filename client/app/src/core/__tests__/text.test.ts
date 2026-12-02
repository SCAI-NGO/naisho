// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Lookalike names in groups (audit finding 14).

import { describe, expect, it } from 'vitest';
import { cleanName, contactLabels, shortTag } from '../text';

describe('display names', () => {
  it('drops bidi, zero-width and other invisible characters', () => {
    expect(cleanName('Ines​')).toBe('Ines');
    expect(cleanName('‮seni')).toBe('seni');
    expect(cleanName('In­es')).toBe('Ines');
    expect(cleanName('  Mara \n Weber ')).toBe('Mara Weber');
    expect(cleanName('​‍')).toBe('?');
  });

  it('tags people whose names look alike with the start of their id', () => {
    const labels = contactLabels([
      { id: 'a1b2c3d4e5f6', displayName: 'Ines' },
      { id: 'f9e8d7c6b5a4', displayName: 'Ines​' },
      { id: '0011223344', displayName: 'ＩＮＥＳ' }, // full-width, the same after NFKC and case folding
      { id: '9999aaaa', displayName: 'Ruth' },
    ]);
    expect(labels.get('a1b2c3d4e5f6')).toBe('Ines · a1b2');
    expect(labels.get('f9e8d7c6b5a4')).toBe('Ines · f9e8');
    expect(labels.get('0011223344')).toBe('ＩＮＥＳ · 0011');
    expect(labels.get('9999aaaa')).toBe('Ruth');
  });

  it('falls back to the end of ids without enough hex digits', () => {
    expect(shortTag('c-ines')).toBe('ines');
    expect(shortTag('8F1C2A7E')).toBe('8f1c');
  });
});
