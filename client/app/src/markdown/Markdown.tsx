// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Message rendering. No raw HTML, nothing fetched: images resolve only to in-app blobs, links open only after the
// user confirmed the full URL, math and highlighting are bounded. See schema.ts and plugins.ts.

import { Component, createContext, memo, useContext, useEffect, useState, type ReactNode } from 'react';
import ReactMarkdown, { type Components } from 'react-markdown';
import rehypeSanitize from 'rehype-sanitize';
import remarkGfm from 'remark-gfm';
import remarkMath from 'remark-math';
import { ConfirmDialog } from '../components/Dialog';
import { openExternal } from '../platform/native';
import { isPathological, MAX_INPUT_CHARS } from './limits';
import { rehypeBoundedMath, rehypeLocalHighlight } from './plugins';
import { outputSchema, userSchema } from './schema';

export const BLOB_SCHEME = 'naisho-blob:';

/** Resolves `naisho-blob:<ref>` to an object URL the app owns. Absent → images stay placeholders. */
export const BlobResolverContext = createContext<((ref: string) => Promise<string>) | null>(null);

export function safeUrl(url: string, key: string): string {
  const u = url.trim();
  if (key === 'src') return u.startsWith(BLOB_SCHEME) ? u : '';
  if (key === 'href') return /^(https?:\/\/|mailto:)/i.test(u) ? u : '';
  return '';
}

function ExternalLink({ href, children }: { href?: string; children?: ReactNode }) {
  const [asking, setAsking] = useState(false);
  if (!href) return <span className="md-link-dead">{children}</span>;
  return (
    <>
      <button type="button" className="md-link" onClick={() => setAsking(true)}>
        {children}
      </button>
      {asking && (
        <ConfirmDialog
          title="Open this link?"
          confirmLabel="Open in browser"
          onCancel={() => setAsking(false)}
          onConfirm={() => {
            setAsking(false);
            openExternal(href);
          }}
        >
          <p className="text-bone-dim">It opens outside Naisho, in your browser. The site will see your IP address.</p>
          <p className="mt-3 break-all rounded-md bg-oil-3 p-3 font-mono text-sm text-bone" data-testid="link-url">
            {href}
          </p>
        </ConfirmDialog>
      )}
    </>
  );
}

function BlobImage({ src, alt }: { src?: string; alt?: string }) {
  const resolve = useContext(BlobResolverContext);
  const [url, setUrl] = useState<string | null>(null);
  const ref = src?.startsWith(BLOB_SCHEME) ? src.slice(BLOB_SCHEME.length) : null;
  useEffect(() => {
    if (!ref || !resolve) return;
    let live = true;
    let owned: string | null = null;
    resolve(ref).then(
      (u) => {
        owned = u;
        if (live) setUrl(u);
        else if (u.startsWith('blob:')) URL.revokeObjectURL(u);
      },
      () => undefined,
    );
    return () => {
      live = false;
      if (owned?.startsWith('blob:')) URL.revokeObjectURL(owned);
    };
  }, [ref, resolve]);
  if (url) return <img src={url} alt={alt ?? ''} className="md-image" />;
  return (
    <span className="md-image-placeholder" role="img" aria-label={alt ? `Image not loaded: ${alt}` : 'Image not loaded'}>
      {alt ? `Image not loaded: ${alt}` : 'Image not loaded'}
    </span>
  );
}

const components: Components = {
  a: ({ href, children }) => <ExternalLink href={href}>{children}</ExternalLink>,
  img: ({ src, alt }) => <BlobImage src={typeof src === 'string' ? src : undefined} alt={alt} />,
};

// Two distinct plugin functions: unified merges repeated uses of the *same* plugin into one, which would silently
// drop the first sanitising pass.
const sanitizeUserContent = () => rehypeSanitize(userSchema);
const sanitizeRendered = () => rehypeSanitize(outputSchema);

export function truncate(text: string): string {
  return text.length > MAX_INPUT_CHARS ? text.slice(0, MAX_INPUT_CHARS) + '\n\n… (message cut at 64 KiB)' : text;
}

function PlainText({ text }: { text: string }) {
  return <p className="md-plain whitespace-pre-wrap">{text}</p>;
}

/** If rendering fails anyway (e.g. a stack overflow we did not foresee), the message is shown as plain text. */
class PlainOnError extends Component<{ text: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? <PlainText text={this.props.text} /> : this.props.children;
  }
}

export const Markdown = memo(function Markdown({ text }: { text: string }) {
  const input = truncate(text);
  if (isPathological(input))
    return (
      <div className="md">
        <PlainText text={input} />
      </div>
    );
  return (
    <div className="md">
      <PlainOnError text={input}>
        <ReactMarkdown
          remarkPlugins={[remarkGfm, remarkMath]}
          rehypePlugins={[sanitizeUserContent, rehypeBoundedMath, rehypeLocalHighlight, sanitizeRendered]}
          skipHtml
          urlTransform={safeUrl}
          components={components}
        >
          {input}
        </ReactMarkdown>
      </PlainOnError>
    </div>
  );
});
