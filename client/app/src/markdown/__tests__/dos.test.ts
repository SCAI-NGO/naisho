// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Parser denial of service (audit finding: nested containers on one line). Every case must either be refused
// (shown as plain text) or parse quickly; the worker's time limit is only the last line of defence.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { containerDepth, isPathological, MAX_CONTAINER_DEPTH, RENDER_TIMEOUT_MS } from '../limits';
import { toSafeTree } from '../pipeline';

const cases: Record<string, string> = {
  lists3k: '- '.repeat(3000) + 'x',
  lists30k: '- '.repeat(30000) + 'x',
  stars4999: '* '.repeat(4999) + 'x',
  plus30k: '+ '.repeat(30000) + 'x',
  mixedListQuote: '- > '.repeat(15000) + 'x',
  nestedOrdered: '1. '.repeat(2000) + 'x',
  nestedOrderedParen: '1) '.repeat(2000) + 'x',
  manyLinesOfNesting: ('- '.repeat(16) + 'x\n').repeat(1500),
  indentedLists: Array.from({ length: 64 }, (_, i) => ' '.repeat(i * 2) + '- '.repeat(16) + 'x').join('\n'),
  parens: '[a](' + '('.repeat(30000),
  backticks: '`a'.repeat(30000),
  tableWide: '|' + 'a|'.repeat(15000) + '\n|' + '-|'.repeat(15000),
  tableTall: '|a|b|\n|-|-|\n' + '|x|y|\n'.repeat(10000),
  entities: '&amp;'.repeat(12000),
  autolinks: 'www.a.b '.repeat(8000),
  linkRefs: '[a]: http://x\n'.repeat(4000) + '[a] '.repeat(1900),
  quoteLazy: '> a\n'.repeat(10000),
  headings: '# a\n'.repeat(15000),
  hljs: '```xml\n' + '<a b="'.repeat(5000) + '\n```',
};

describe('parser denial of service', () => {
  for (const [name, text] of Object.entries(cases)) {
    it(`${name} is refused or parsed in bounded time`, () => {
      const t0 = performance.now();
      toSafeTree(text);
      // Generous for slow CI machines; in the app, the worker gives up after RENDER_TIMEOUT_MS anyway.
      expect(performance.now() - t0).toBeLessThan(5000);
    }, 20_000);
  }

  it('refuses more than 16 containers opened on one line', () => {
    expect(containerDepth('- - > 1. 2) x')).toBe(5);
    expect(containerDepth('-- not a list')).toBe(0);
    expect(containerDepth('**bold**')).toBe(0);
    expect(containerDepth('--------------------------')).toBe(0);
    expect(isPathological('- '.repeat(MAX_CONTAINER_DEPTH) + 'x')).toBe(false);
    expect(isPathological('- '.repeat(MAX_CONTAINER_DEPTH + 1) + 'x')).toBe(true);
    expect(isPathological('- '.repeat(3000) + 'x')).toBe(true);
    expect(isPathological('> - '.repeat(10) + 'x')).toBe(true);
    expect(toSafeTree('- '.repeat(3000) + 'x')).toBeNull();
  });

  it('refuses too many containers in one message', () => {
    expect(isPathological(('- '.repeat(10) + 'x\n').repeat(600))).toBe(true);
  });

  it('still renders ordinary nested lists and quotes', () => {
    expect(toSafeTree('- a\n  - b\n    - c\n\n> quote\n> > nested\n\n1. one\n2. two')).not.toBeNull();
  });
});

describe('worker time limit', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
    vi.resetModules();
  });

  it('kills a worker that does not answer in time, shows plain text, and uses a fresh worker next', async () => {
    const made: { terminated: boolean; posted: unknown[] }[] = [];
    class HangingWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: (() => void) | null = null;
      state = { terminated: false, posted: [] as unknown[] };
      constructor() {
        made.push(this.state);
      }
      postMessage(m: unknown) {
        this.state.posted.push(m);
      }
      terminate() {
        this.state.terminated = true;
      }
    }
    vi.stubGlobal('Worker', HangingWorker);
    vi.useFakeTimers();
    vi.resetModules();
    const { renderMarkdown } = await import('../render');
    const first = renderMarkdown('slow one');
    const second = renderMarkdown('slow two');
    await vi.advanceTimersByTimeAsync(RENDER_TIMEOUT_MS + 10);
    expect(await first).toBeNull();
    expect(made[0]!.terminated).toBe(true);
    expect(made.length).toBe(2);
    await vi.advanceTimersByTimeAsync(RENDER_TIMEOUT_MS + 10);
    expect(await second).toBeNull();
    expect(made[1]!.terminated).toBe(true);
  });

  it('uses the tree the worker sends back', async () => {
    class EchoWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: (() => void) | null = null;
      postMessage(m: { id: number }) {
        queueMicrotask(() => this.onmessage?.({ data: { id: m.id, tree: { type: 'root', children: [] } } } as MessageEvent));
      }
      terminate() {}
    }
    vi.stubGlobal('Worker', EchoWorker);
    vi.resetModules();
    const { renderMarkdown, cached } = await import('../render');
    expect(cached('fast')).toBeUndefined();
    expect(await renderMarkdown('fast')).toEqual({ type: 'root', children: [] });
    expect(cached('fast')).toEqual({ type: 'root', children: [] });
  });
});
