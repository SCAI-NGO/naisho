// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Message rendering. No raw HTML, nothing fetched: images are a neutral placeholder, links open only after the user
// confirmed the full URL, math and highlighting are bounded. Parsing and sanitising run in a worker with a time
// limit (render.ts, pipeline.ts); this file only turns the finished, sanitised tree into React elements.

import { Component, memo, useEffect, useState, type ReactNode } from 'react';
import { toJsxRuntime, type Components } from 'hast-util-to-jsx-runtime';
import { Fragment, jsx, jsxs } from 'react/jsx-runtime';
import { ConfirmDialog } from '../components/Dialog';
import { openExternal } from '../platform/native';
import { checkLink } from './links';
import { truncate } from './pipeline';
import { cached, renderMarkdown, type Rendered } from './render';

export { safeUrl, truncate } from './pipeline';

function ExternalLink({ href, children }: { href?: string; children?: ReactNode }) {
  const [asking, setAsking] = useState(false);
  const link = href ? checkLink(href) : null;
  if (!link) return <span className="md-link-dead">{children}</span>;
  return (
    <>
      <button type="button" className="md-link" onClick={() => setAsking(true)}>
        {children}
      </button>
      {asking && !link.ok && (
        <ConfirmDialog title="This link is not opened" confirmLabel="OK" onCancel={() => setAsking(false)} onConfirm={() => setAsking(false)}>
          <p className="text-bone-dim" data-testid="link-refused">
            {link.reason}
          </p>
        </ConfirmDialog>
      )}
      {asking && link.ok && (
        <ConfirmDialog
          title="Open this link?"
          confirmLabel={link.scheme === 'mailto' ? 'Open in mail app' : 'Open in browser'}
          onCancel={() => setAsking(false)}
          onConfirm={() => {
            setAsking(false);
            openExternal(link.href);
          }}
        >
          <p className="text-bone-dim">
            {link.scheme === 'mailto' ? 'It opens outside Naisho, in your mail app.' : 'It opens outside Naisho, in your browser. The site will see your IP address.'}
          </p>
          {link.host && (
            <p className="mt-3 break-all font-mono text-lg font-semibold text-bone" data-testid="link-host">
              {link.host}
            </p>
          )}
          {link.idn && <p className="mt-1 text-sm text-flesh">An international address, written in its encoded form. Check it carefully: it may imitate another.</p>}
          {link.scheme === 'http' && <p className="mt-1 text-sm text-flesh">Not encrypted: anyone on the network can read and change what you see there.</p>}
          <p className="mt-3 break-all rounded-md bg-oil-3 p-3 font-mono text-sm text-bone-dim" data-testid="link-url">
            {link.shown}
          </p>
        </ConfirmDialog>
      )}
    </>
  );
}

const components: Partial<Components> = {
  a: ({ href, children }: { href?: string; children?: ReactNode }) => <ExternalLink href={href}>{children}</ExternalLink>,
};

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

function Tree({ tree }: { tree: NonNullable<Rendered> }) {
  return toJsxRuntime(tree, { Fragment, jsx, jsxs, components, ignoreInvalidStyle: true, passKeys: true, passNode: false });
}

export const Markdown = memo(function Markdown({ text }: { text: string }) {
  const input = truncate(text);
  // undefined: still being parsed (shown as plain text meanwhile); null: plain text for good.
  const [state, setState] = useState<{ text: string; tree: Rendered | undefined }>(() => ({ text: input, tree: cached(input) }));
  const tree = state.text === input ? state.tree : cached(input);
  useEffect(() => {
    if (tree !== undefined) return;
    let live = true;
    void renderMarkdown(input).then((t) => live && setState({ text: input, tree: t }));
    return () => {
      live = false;
    };
  }, [input, tree]);
  return (
    <div className="md">
      {tree ? (
        <PlainOnError text={input}>
          <Tree tree={tree} />
        </PlainOnError>
      ) : (
        <PlainText text={input} />
      )}
    </div>
  );
});
