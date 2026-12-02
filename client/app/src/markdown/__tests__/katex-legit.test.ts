// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The disarmed macros and the style clamp (plugins.ts) must not cost ordinary formulas their rendering.

import { expect, it } from 'vitest';
import { toText } from 'hast-util-to-text';
import { renderMath } from '../plugins';

it('renders ordinary formulas, inline and displayed', () => {
  const bad: string[] = [];
  for (const s of ['\\int_0^\\infty e^{-x^2}dx', '\\sum_{i=1}^{n} i^2', '\\left( \\frac{a}{b} \\right)', '\\begin{pmatrix}1&2\\\\3&4\\end{pmatrix}', '\\begin{cases}a & x>0\\\\ b & x\\le 0\\end{cases}', '\\begin{aligned}a&=b\\\\c&=d\\end{aligned}', '\\sqrt[3]{x}', '\\overbrace{a+b}^{n}', '\\underbrace{a+b}_{n}', '\\xrightarrow{abc}', '\\Big( \\bigg[ x \\bigg] \\Big)', '\\cancel{x}', '\\boxed{x}', '\\hat{x}\\tilde{y}\\vec{z}', '\\binom{n}{k}', '\\lim_{x\\to 0}', '\\color{red}{x}', '\\textbf{bold}', '\\mathbb{R}', '\\quad\\qquad a\\,b\\;c\\!d', '\\begin{array}{cc}1&2\\\\3&4\\\\5&6\\\\7&8\\\\9&10\\end{array}', '\\phantom{x}', '\\stackrel{a}{=}', '\\not= \\neq']) {
    for (const d of [false, true]) {
      const out = renderMath(s, d);
      if (out.length === 1 && out[0]!.type === 'element' && (out[0]!.tagName === 'pre' || out[0]!.tagName === 'code')) bad.push(s + ' ' + d + ' ' + toText(out[0]!));
    }
  }
  expect(bad).toEqual([]);
});
