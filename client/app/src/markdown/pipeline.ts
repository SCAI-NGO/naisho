// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Markdown → sanitised hast, without React and without the DOM, so that it can run in a Web Worker (worker.ts).
// The main thread only turns the finished, sanitised tree into React elements (Markdown.tsx).
//
// Order: parse (GFM, math) → hast without raw HTML → sanitise what the sender wrote → bounded KaTeX and local
// highlighting → sanitise again → our own last pass (link targets, images become a neutral "[image]").

import type { Element, ElementContent, Root, RootContent } from 'hast';
import rehypeSanitize from 'rehype-sanitize';
import remarkGfm from 'remark-gfm';
import remarkMath from 'remark-math';
import remarkParse from 'remark-parse';
import remarkRehype from 'remark-rehype';
import { unified } from 'unified';
import { isPathological, MAX_INPUT_CHARS, MAX_TREE_DEPTH, MAX_TREE_NODES } from './limits';
import { rehypeBoundedMath, rehypeLocalHighlight } from './plugins';
import { outputSchema, userSchema } from './schema';

export function truncate(text: string): string {
  return text.length > MAX_INPUT_CHARS ? text.slice(0, MAX_INPUT_CHARS) + '\n\n… (message cut at 64 KiB)' : text;
}

/** Links: only http(s) and mailto survive. Images never load anything, so `src` is always dropped. */
export function safeUrl(url: string, key: string): string {
  const u = url.trim();
  if (key === 'href') return /^(https?:\/\/|mailto:)/i.test(u) ? u : '';
  return '';
}

// Two distinct plugin functions: unified merges repeated uses of the *same* plugin into one, which would silently
// drop the first sanitising pass.
const sanitizeUserContent = () => rehypeSanitize(userSchema);
const sanitizeRendered = () => rehypeSanitize(outputSchema);

const processor = unified()
  .use(remarkParse)
  .use(remarkGfm)
  .use(remarkMath)
  // No allowDangerousHtml: raw HTML in the message never becomes a node.
  .use(remarkRehype)
  .use(sanitizeUserContent)
  .use(rehypeBoundedMath)
  .use(rehypeLocalHighlight)
  .use(sanitizeRendered);

export const IMAGE_PLACEHOLDER = '[image]';

function imagePlaceholder(): Element {
  return { type: 'element', tagName: 'span', properties: { className: ['md-image-placeholder'] }, children: [{ type: 'text', value: IMAGE_PLACEHOLDER }] };
}

/**
 * The last pass: link targets through safeUrl, images replaced by placeholder text, raw nodes dropped, and the
 * tree's size and depth measured. Returns false if the tree is too large or too deep to hand to React.
 */
function finish(root: Root): boolean {
  let nodes = 0;
  const walk = (children: (RootContent | ElementContent)[], depth: number): boolean => {
    if (depth > MAX_TREE_DEPTH) return false;
    for (let i = 0; i < children.length; i++) {
      const node = children[i]!;
      if (node.type === 'raw' || node.type === 'doctype' || node.type === 'comment') {
        children.splice(i--, 1);
        continue;
      }
      if (node.type !== 'element') continue;
      if (++nodes > MAX_TREE_NODES) return false;
      if (node.tagName === 'img') {
        children[i] = imagePlaceholder();
        continue;
      }
      for (const key of ['href', 'src'] as const) {
        if (key in node.properties) {
          const v = safeUrl(String(node.properties[key] ?? ''), key);
          if (v) node.properties[key] = v;
          else delete node.properties[key];
        }
      }
      if (!walk(node.children, depth + 1)) return false;
    }
    return true;
  };
  return walk(root.children, 0);
}

/**
 * The sanitised tree for a message, or null if the message must be shown as plain text (pathological input, a tree
 * too large for the UI, or a parser failure such as a stack overflow).
 */
export function toSafeTree(text: string): Root | null {
  const input = truncate(text);
  if (isPathological(input)) return null;
  try {
    const tree = processor.runSync(processor.parse(input)) as Root;
    return finish(tree) ? tree : null;
  } catch {
    return null;
  }
}
