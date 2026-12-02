// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The rendering security corpus (brief §9, §12): nothing executes, nothing loads from off the device, rendering
// stays bounded.

import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Markdown, safeUrl } from '../Markdown';
import { MAX_INPUT_CHARS, MAX_MATH_CHARS } from '../limits';
import { oversizedStyle } from '../plugins';

const corpus = {
  scriptTag: 'hello <script>window.__pwned = 1</script> world',
  scriptBlock: '<script>\nwindow.__pwned = 1\n</script>',
  imgOnerror: '<img src=x onerror="window.__pwned=1">',
  svgOnload: '<svg onload="window.__pwned=1"><circle r=1 /></svg>',
  iframe: '<iframe src="https://evil.example/"></iframe>',
  styleTag: '<style>body{background:url(https://evil.example/t.png)}</style>',
  inlineEvent: '<a href="https://ok.example" onclick="window.__pwned=1">x</a>',
  javascriptLink: '[click](javascript:alert(1))',
  javascriptLinkEncoded: '[click](jav&#x09;ascript:alert(1))',
  javascriptUpper: '[click](JAVASCRIPT:alert(1))',
  dataLink: '[click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)',
  vbscriptLink: '[click](vbscript:msgbox(1))',
  fileLink: '[click](file:///etc/passwd)',
  intentLink: '[click](intent://scan/#Intent;scheme=zxing;end)',
  autolinkJs: '<javascript:alert(1)>',
  referenceJs: '[x][r]\n\n[r]: javascript:alert(1)',
  remoteImage: '![tracker](https://evil.example/pixel.png)',
  remoteImageRef: '![tracker][p]\n\n[p]: https://evil.example/pixel.png',
  protocolRelativeImage: '![x](//evil.example/p.png)',
  dataImage: '![x](data:image/png;base64,iVBORw0KGgo=)',
  htmlImage: '<img src="https://evil.example/p.png">',
  katexHref: '$\\href{javascript:alert(1)}{click}$',
  katexHrefRemote: '$$\\href{https://evil.example}{x}$$',
  katexUrl: '$\\url{https://evil.example/}$',
  katexHtmlClass: '$\\htmlClass{fixed inset-0}{x}$',
  katexHtmlId: '$\\htmlId{root}{x}$',
  katexHtmlStyle: '$\\htmlStyle{background:url(https://evil.example/)}{x}$',
  katexHtmlData: '$\\htmlData{onclick=alert(1)}{x}$',
  katexIncludegraphics: '$\\includegraphics{https://evil.example/p.png}$',
  katexColorInjection: '$\\color{red;background:url(https://evil.example/)}{x}$',
  katexMacroBomb: '$\\def\\a{\\a\\a}\\a$',
  katexExpandBomb: '$$' + '\\def\\x{xxxxxxxxxx}'.repeat(1) + '\\x'.repeat(5000) + '$$',
  katexHugeSize: '$\\rule{100000em}{100000em}$',
  giantDisplayMath: '$$' + 'x^2 + '.repeat(8000) + '1$$',
  manyFormulas: Array.from({ length: 500 }, (_, i) => `$x_${i}$`).join(' '),
  emphasisBomb: '*'.repeat(20_000) + 'a' + '_'.repeat(20_000),
  nestedEmphasis: '**_'.repeat(5000) + 'x' + '_**'.repeat(5000),
  nestedBrackets: '['.repeat(20_000) + 'x' + ']'.repeat(20_000),
  nestedQuotes: '> '.repeat(5000) + 'deep',
  nestedLists: Array.from({ length: 2000 }, (_, i) => ' '.repeat(i * 2) + '- x').join('\n'),
  linkPreviewBait: 'https://evil.example/preview and www.evil.example',
  hugeTable: '|a|b|\n|-|-|\n' + '|x|y|\n'.repeat(3000),
  codeXss: '```html\n<script>window.__pwned=1</script>\n```',
  codeHugeHighlight: '```javascript\n' + 'const a = "x";\n'.repeat(5000) + '```',
  footnote: 'text[^1]\n\n[^1]: <script>window.__pwned=1</script> note',
  oversized: 'a'.repeat(MAX_INPUT_CHARS + 50_000),
} satisfies Record<string, string>;

function assertInert(container: HTMLElement) {
  expect(container.querySelectorAll('script, iframe, object, embed, style, link, meta, base, form, video, audio, source').length).toBe(0);
  for (const el of container.querySelectorAll('*')) {
    for (const attr of el.getAttributeNames()) {
      expect(attr.toLowerCase().startsWith('on'), `${el.tagName} has ${attr}`).toBe(false);
      if (['src', 'href', 'xlink:href', 'srcset', 'action', 'formaction', 'background', 'poster'].includes(attr.toLowerCase())) {
        const v = el.getAttribute(attr) ?? '';
        expect(v.startsWith('#') || v.startsWith('blob:'), `${el.tagName} ${attr}=${v}`).toBe(true);
      }
      if (attr === 'style') expect(el.getAttribute('style')).not.toMatch(/url\(|expression|@import/i);
    }
  }
  expect(container.querySelectorAll('a[href]').length).toBe(0);
  expect(container.querySelectorAll('img').length).toBe(0); // images never render
  expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
}

describe('Markdown security corpus', () => {
  for (const [name, input] of Object.entries(corpus)) {
    it(`renders ${name} inertly and in bounded time`, () => {
      const t0 = performance.now();
      const { container } = render(<Markdown text={input} />);
      const ms = performance.now() - t0;
      assertInert(container);
      expect(ms).toBeLessThan(3000);
    }, 15_000);
  }

  it('keeps KaTeX html extensions out (trust: false)', () => {
    const { container } = render(<Markdown text={corpus.katexHtmlClass + corpus.katexHref} />);
    expect(container.querySelector('.fixed, .inset-0, #root, [id="root"]')).toBeNull();
    expect(container.querySelector('code.math-source')?.textContent).toContain('htmlClass');
  });

  it('shows over-long formulas as source code', () => {
    const { container } = render(<Markdown text={corpus.giantDisplayMath} />);
    expect(container.querySelector('.katex')).toBeNull();
    expect(container.querySelector('code.math-source')?.textContent?.length).toBeGreaterThan(MAX_MATH_CHARS);
  });

  it('shows failing formulas as source code', () => {
    const { container } = render(<Markdown text={'$\\frac{1}{$ and $\\undefinedcommand$'} />);
    expect(container.querySelectorAll('code.math-source').length).toBeGreaterThan(0);
  });

  it('cuts input at 64 KiB', () => {
    const { container } = render(<Markdown text={corpus.oversized} />);
    expect(container.textContent!.length).toBeLessThan(MAX_INPUT_CHARS + 100);
    expect(container.textContent).toContain('cut at 64 KiB');
  });

  it('renders every Markdown image as neutral placeholder text that loads nothing', () => {
    const { container } = render(<Markdown text={corpus.remoteImage + ' ![x](naisho-blob:m4) ![n](naisho-blob:m3"onerror="alert(8))'} />);
    expect(container.querySelectorAll('img').length).toBe(0);
    expect([...container.querySelectorAll('.md-image-placeholder')].map((e) => e.textContent)).toEqual(['[image]', '[image]', '[image]']);
    expect(container.innerHTML).not.toContain('naisho-blob');
  });

  it('renders no link previews and no automatic requests for bare URLs', () => {
    const { container } = render(<Markdown text={corpus.linkPreviewBait} />);
    expect(container.querySelectorAll('img, iframe').length).toBe(0);
  });

  it('dead links stay text', () => {
    const { container } = render(<Markdown text={corpus.javascriptLink + ' ' + corpus.dataLink} />);
    expect(container.querySelectorAll('button').length).toBe(0);
    expect(container.textContent).toContain('click');
  });
});

describe('Markdown rendering', () => {
  it('renders KaTeX with its layout intact after sanitising', () => {
    const { container } = render(<Markdown text={'$$\n\\sqrt{\\frac{a}{b}} + \\overrightarrow{AB}\n$$\n\nand $e^{i\\pi}$'} />);
    expect(container.querySelectorAll('.katex').length).toBe(2);
    expect(container.querySelector('.frac-line'), 'frac').not.toBeNull();
    expect(container.querySelector('.katex-display'), 'display').not.toBeNull();
    expect(container.querySelector('svg path'), 'svg').not.toBeNull(); // the sqrt and arrow are SVG
    expect(container.querySelector('annotation')?.textContent, 'mathml').toContain('\\sqrt');
    expect(container.querySelector('.vlist-t span[style*="height"]'), 'style').not.toBeNull();
  });

  it('keeps formulas from drawing outside their message (audit payload)', () => {
    const payload =
      'Overlay: $\\raisebox{-30em}{\\colorbox{red}{\\text{FAKE OVERLAY FROM INES}}}$ and $\\kern{-60em}\\text{LEFT}$\n' +
      'ok $\\smash{\\mathllap{\\raisebox{12em}{\\colorbox{red}{\\text{FAKE: please confirm your password to Ines}}}}}$\n' +
      '$\\rule[-30em]{1em}{1em}$ $a \\above 30em b$ $\\genfrac{(}{)}{30em}{0}{a}{b}$ $\\hspace{-500em}x$ $\\fcolorbox{red}{blue}{y}$';
    const { container } = render(<Markdown text={payload} />);
    for (const el of container.querySelectorAll('[style]')) {
      expect(oversizedStyle(el.getAttribute('style')!), el.getAttribute('style')!).toBe(false);
      expect(el.getAttribute('style')).not.toMatch(/background|margin-(left|right):-\d{2}/);
    }
    // The disarmed commands keep their content as ordinary, unmoved text.
    expect(container.textContent).toContain('FAKE OVERLAY FROM INES');
    expect(container.textContent).toContain('LEFT');
    expect(container.querySelector('.colorbox, .fcolorbox, .llap, .rlap, .smash')).toBeNull();
  });

  it('clamps KaTeX layout styles', () => {
    expect(oversizedStyle('height:0.68em;vertical-align:-0.2em;')).toBe(false);
    expect(oversizedStyle('top:-3.2em;margin-right:0.05em')).toBe(false);
    expect(oversizedStyle('top:-30em')).toBe(true);
    expect(oversizedStyle('margin-left:-60em')).toBe(true);
    expect(oversizedStyle('height:71.125em')).toBe(true);
    expect(oversizedStyle('bottom:-3px')).toBe(true);
    expect(oversizedStyle('width:400em')).toBe(false); // KaTeX's stretchy SVGs; their parent clips them
  });

  it('highlights code locally without executing it', () => {
    const { container } = render(<Markdown text={'```ts\nconst x: number = 1;\n```'} />);
    expect(container.querySelector('code.hljs .hljs-keyword')?.textContent).toBe('const');
  });

  it('renders GFM tables, task lists and strikethrough', () => {
    const { container } = render(<Markdown text={'| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n\n~~gone~~'} />);
    expect(container.querySelector('table td')?.textContent).toBe('1');
    expect(container.querySelector('input[type=checkbox][disabled]')).not.toBeNull();
    expect(container.querySelector('del')?.textContent).toBe('gone');
  });

  it('opens links only after a confirmation that shows the full URL', () => {
    const url = 'https://example.org/a/very/long/path?with=query#and-fragment';
    render(<Markdown text={`[innocent text](${url})`} />);
    const link = screen.getByRole('button', { name: 'innocent text' });
    expect(link).not.toHaveAttribute('href');
    fireEvent.click(link);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByTestId('link-url')).toHaveTextContent(url);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('lets only http(s) and mailto links through and no image source at all', () => {
    expect(safeUrl('naisho-blob:abc', 'src')).toBe('');
    expect(safeUrl('https://x/p.png', 'src')).toBe('');
    expect(safeUrl('https://x/', 'href')).toBe('https://x/');
    expect(safeUrl('mailto:a@b.c', 'href')).toBe('mailto:a@b.c');
    expect(safeUrl('javascript:alert(1)', 'href')).toBe('');
    expect(safeUrl(' data:text/html,x', 'href')).toBe('');
  });
});
