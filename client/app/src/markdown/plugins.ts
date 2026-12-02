// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Two rehype plugins that run *after* the user's content was sanitised and only add trusted output:
// bounded KaTeX (our rehype-katex: one KaTeX call per formula, with a length and count budget, and source-as-code
// on failure) and a small local syntax highlighter. The result is sanitised once more (schema.ts).

import katex from 'katex';
import { fromHtml } from 'hast-util-from-html'; // parse5, no DOM: this runs in a worker
import { toText } from 'hast-util-to-text';
import { createLowlight } from 'lowlight';
import bash from 'highlight.js/lib/languages/bash';
import c from 'highlight.js/lib/languages/c';
import cpp from 'highlight.js/lib/languages/cpp';
import csharp from 'highlight.js/lib/languages/csharp';
import css from 'highlight.js/lib/languages/css';
import diff from 'highlight.js/lib/languages/diff';
import go from 'highlight.js/lib/languages/go';
import java from 'highlight.js/lib/languages/java';
import javascript from 'highlight.js/lib/languages/javascript';
import json from 'highlight.js/lib/languages/json';
import kotlin from 'highlight.js/lib/languages/kotlin';
import python from 'highlight.js/lib/languages/python';
import rust from 'highlight.js/lib/languages/rust';
import sql from 'highlight.js/lib/languages/sql';
import typescript from 'highlight.js/lib/languages/typescript';
import xml from 'highlight.js/lib/languages/xml';
import yaml from 'highlight.js/lib/languages/yaml';
import type { Element, ElementContent, Root, RootContent } from 'hast';
import { SKIP, visit } from 'unist-util-visit';
import { KATEX_MAX_EXPAND, KATEX_MAX_SIZE, MAX_HIGHLIGHT_CHARS, MAX_MATH_CHARS, MAX_MATH_EXPRESSIONS } from './limits';

function classes(node: Element): string[] {
  const c: unknown = node.properties?.className;
  return Array.isArray(c) ? c.map(String) : typeof c === 'string' ? c.split(/\s+/) : [];
}

function sourceAsCode(source: string, display: boolean): Element {
  const code: Element = { type: 'element', tagName: 'code', properties: { className: ['math-source'] }, children: [{ type: 'text', value: source }] };
  return display ? { type: 'element', tagName: 'pre', properties: {}, children: [code] } : code;
}

// Commands that move or overlap output, or paint boxes, are disarmed: a formula could otherwise draw text outside
// its message (a fake dialog over the app). Spacing commands vanish with their argument; overlap and box commands
// keep only their content. (KaTeX counts a string macro's arguments by the highest #n, so every one is mentioned.)
const DROP = '\\@firstoftwo{}{#1}';
const KEEP_CONTENT = '#1';
export const DISARMED_MACROS: Record<string, string> = {
  '\\kern': DROP,
  '\\mkern': DROP,
  '\\mskip': DROP,
  '\\hskip': DROP,
  '\\hspace': DROP,
  '\\vspace': DROP,
  '\\mathllap': KEEP_CONTENT,
  '\\mathrlap': KEEP_CONTENT,
  '\\mathclap': KEEP_CONTENT,
  '\\llap': KEEP_CONTENT,
  '\\rlap': KEEP_CONTENT,
  '\\clap': KEEP_CONTENT,
  '\\smash': KEEP_CONTENT,
  '\\raisebox': '\\@firstoftwo{#2}{#1}',
  '\\colorbox': '\\@firstoftwo{#2}{#1}',
  '\\fcolorbox': '\\@firstoftwo{#3}{#1#2}',
};

/** Largest offset or extent (em) a KaTeX layout style may have; anything beyond is shown as source. */
export const MAX_MATH_OFFSET_EM = 20;
const MOVING = /^(margin(-[a-z]+)?|top|bottom|left|right|height|vertical-align|padding(-[a-z]+)?|border(-[a-z]+)?-width|min-height|max-height)$/;

/** True if a style moves or stretches the output further than MAX_MATH_OFFSET_EM, or uses a unit we do not expect. */
export function oversizedStyle(style: string): boolean {
  for (const decl of style.split(';')) {
    const colon = decl.indexOf(':');
    if (colon < 0) continue;
    const prop = decl.slice(0, colon).trim().toLowerCase();
    if (!MOVING.test(prop)) continue;
    for (const m of decl.slice(colon + 1).matchAll(/(-?\d*\.?\d+)\s*([a-z%]*)/gi)) {
      const n = Math.abs(parseFloat(m[1]!));
      const unit = m[2]!.toLowerCase();
      if (n === 0) continue;
      if (unit !== 'em' || n > MAX_MATH_OFFSET_EM) return true;
    }
  }
  return false;
}

function hasOversizedStyle(nodes: ElementContent[]): boolean {
  for (const n of nodes) {
    if (n.type !== 'element') continue;
    const style = n.properties?.style;
    if (typeof style === 'string' && oversizedStyle(style)) return true;
    if (hasOversizedStyle(n.children)) return true;
  }
  return false;
}

export function renderMath(source: string, display: boolean): ElementContent[] {
  try {
    const html = katex.renderToString(source, {
      displayMode: display,
      throwOnError: true,
      trust: false,
      strict: 'ignore',
      maxSize: KATEX_MAX_SIZE,
      maxExpand: KATEX_MAX_EXPAND,
      output: 'htmlAndMathml',
      macros: { ...DISARMED_MACROS }, // KaTeX writes \def into this object: a fresh copy per formula
    });
    const nodes = fromHtml(html, { fragment: true }).children as ElementContent[];
    return hasOversizedStyle(nodes) ? [sourceAsCode(source, display)] : nodes;
  } catch {
    return [sourceAsCode(source, display)];
  }
}

export function rehypeBoundedMath() {
  return (tree: Root) => {
    let rendered = 0;
    visit(tree, 'element', (node, index, parent) => {
      if (!parent || index === undefined) return;
      let target: Element | undefined;
      let display = false;
      if (node.tagName === 'pre') {
        const only = node.children.length === 1 ? node.children[0] : undefined;
        if (only?.type === 'element' && only.tagName === 'code' && classes(only).includes('math-display')) {
          target = only;
          display = true;
        }
      } else if (node.tagName === 'code' && classes(node).includes('math-inline')) {
        target = node;
      }
      if (!target) return;
      const source = toText(target);
      const replacement =
        source.length > MAX_MATH_CHARS || rendered >= MAX_MATH_EXPRESSIONS
          ? [sourceAsCode(source, display)]
          : (rendered++, renderMath(source, display));
      const wrapper: Element = {
        type: 'element',
        tagName: display ? 'div' : 'span',
        properties: { className: [display ? 'math-display' : 'math-inline'] },
        children: replacement,
      };
      (parent.children as RootContent[]).splice(index, 1, wrapper);
      return [SKIP, index + 1];
    });
  };
}

const lowlight = createLowlight({ bash, c, cpp, csharp, css, diff, go, java, javascript, json, kotlin, python, rust, sql, typescript, xml, yaml });
const ALIASES: Record<string, string> = { sh: 'bash', shell: 'bash', js: 'javascript', ts: 'typescript', py: 'python', rs: 'rust', cs: 'csharp', html: 'xml', yml: 'yaml', kt: 'kotlin' };

export function rehypeLocalHighlight() {
  return (tree: Root) => {
    visit(tree, 'element', (node, _index, parent) => {
      if (node.tagName !== 'code' || parent?.type !== 'element' || parent.tagName !== 'pre') return;
      const lang = classes(node).find((x) => x.startsWith('language-'))?.slice('language-'.length).toLowerCase();
      const name = lang ? (ALIASES[lang] ?? lang) : undefined;
      if (!name || !lowlight.registered(name)) return;
      const text = toText(node);
      if (text.length > MAX_HIGHLIGHT_CHARS) return;
      node.children = lowlight.highlight(name, text).children as ElementContent[];
      node.properties = { ...node.properties, className: [...classes(node), 'hljs'] };
      return SKIP;
    });
  };
}
