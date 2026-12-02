// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Two sanitiser schemas. `userSchema` runs on what the sender wrote (GitHub-style, minus everything that could load
// or link anywhere except http(s)/mailto and in-app blobs). `outputSchema` runs last, after KaTeX and highlighting,
// and additionally allows exactly what those produce: KaTeX's own classes, MathML, its SVG paths and inline layout
// styles (never url(), so CSS cannot fetch), and highlight.js token classes.

import { defaultSchema } from 'rehype-sanitize';
import type { Options as Schema } from 'rehype-sanitize';

type Attributes = NonNullable<Schema['attributes']>;

const base = defaultSchema;

export const userSchema: Schema = {
  ...base,
  attributes: {
    ...base.attributes,
    code: [['className', /^language-[\w+#-]+$/, 'math-inline', 'math-display']],
  } as Attributes,
  protocols: {
    href: ['http', 'https', 'mailto'],
    src: ['naisho-blob'],
    cite: [],
    longDesc: [],
  },
  // Elements whose content must vanish together with them.
  strip: ['script', 'style', 'template', 'iframe', 'object', 'embed', 'noscript'],
};

const KATEX_CLASS =
  /^(katex(-[a-z]+)?|m(bin|close|frac|inner|op|open|ord|over|punct|rel|space|supsub|table|tight|under|ult)|vlist(-[a-z0-9]+)?|reset-size\d{1,2}|size\d{1,2}|delim-size\d|col-align-[lcr]|halfarrow-(left|right)|brace-(left|center|right)|accent|accent-body|accentunder|amsrm|angl|anglpad|arraycolsep|base|boldsymbol|boxpad|cd-arrow-pad|clap|colorbox|fcolorbox|cancel|bcancel|xcancel|cancel-pad|cancel-lap|delimcenter|delimsizing|delimsizinginner|eqn-num|fbox|fix|frac-line|hdashline|hide-tail|hline|inner|large-op|llap|math(bb|bf|cal|frak|it|normal|rm|sf|tt|scr|boldsf|itsf|sfit)|newline|nobreak|allowbreak|nulldelimiter|op-limits|op-symbol|overlay|overline|overline-line|pstrut|rlap|root|rule|sizing|small-op|smash|sout|sqrt|stretchy|strut|svg-align|tag|text|text(bf|it|rm|tt|sf|md|up|boldsf|itsf|sfit)|thinbox|underline|underline-line|vbox|vertical-separator|x-arrow|x-arrow-pad|math-inline|math-display|math-source)$/;
const HLJS_CLASS = /^hljs(-[a-z_]+)*$|^language-[\w+#-]+$|^[a-z_]+_$/;
// KaTeX writes layout styles such as "height:0.68em;vertical-align:-0.2em;". Nothing that could reference a resource.
const SAFE_STYLE = /^(?![\s\S]*(url|image|expression|import|@|\\|attr\(|var\())[a-z0-9\s:;.,%#()+-]*$/i;

const MATHML_TAGS = ['math', 'semantics', 'annotation', 'mrow', 'mi', 'mn', 'mo', 'ms', 'mtext', 'mspace', 'msup', 'msub', 'msubsup', 'mfrac', 'msqrt', 'mroot', 'mover', 'munder', 'munderover', 'mtable', 'mtr', 'mtd', 'mpadded', 'mphantom', 'mstyle', 'menclose', 'mglyph', 'mlabeledtr'];
const MATHML_ATTRS = ['accent', 'accentunder', 'columnalign', 'columnlines', 'columnspacing', 'depth', 'display', 'displaystyle', 'encoding', 'fence', 'height', 'linebreak', 'linethickness', 'lspace', 'mathbackground', 'mathcolor', 'mathsize', 'mathvariant', 'maxsize', 'minsize', 'notation', 'rowlines', 'rowspacing', 'rspace', 'scriptlevel', 'separator', 'stretchy', 'voffset', 'width', 'xmlns'];

export const outputSchema: Schema = {
  ...userSchema,
  tagNames: [...(userSchema.tagNames ?? []), 'span', 'svg', 'path', 'line', ...MATHML_TAGS],
  attributes: {
    ...userSchema.attributes,
    span: [['className', KATEX_CLASS, HLJS_CLASS], ['style', SAFE_STYLE], 'ariaHidden'],
    div: [['className', 'math-display']],
    code: [['className', /^language-[\w+#-]+$/, 'hljs', 'math-source']],
    svg: ['width', 'height', 'viewBox', 'preserveAspectRatio', ['style', SAFE_STYLE], 'xmlns'],
    path: ['d'],
    line: ['x1', 'x2', 'y1', 'y2', 'strokeWidth'],
    ...Object.fromEntries(MATHML_TAGS.map((t) => [t, MATHML_ATTRS])),
  } as Attributes,
};
