// SPDX-License-Identifier: AGPL-3.0-or-later

import { Link } from 'react-router';
import { useLive } from '../core/useLive';
import { cleanName } from '../core/text';
import { EmptyState, Rivet } from '../components/Ornaments';
import { formatTime, TopBar } from '../components/ui';
import { GroupAvatar } from '../components/Messaging';

export function ChatList() {
  const { data: chats } = useLive((n) => n.chats(), ['chats-changed', 'message', 'message-updated']);
  return (
    <>
      <TopBar
        title="Chats"
        right={
          <Link to="/groups/new" className="rounded-md border border-sinew px-3 py-1.5 text-sm text-bone-dim hover:text-bone">
            New group
          </Link>
        }
      />
      {chats && chats.length === 0 && (
        <EmptyState title="No conversations yet">
          Trust someone in person first: open <Link to="/trust" className="text-verdigris-bright underline">Trust</Link> together and scan each other’s codes.
        </EmptyState>
      )}
      <ul className="divide-y divide-sinew/70">
        {chats?.map((c) => (
          <li key={c.id}>
            <Link to={`/chat/${encodeURIComponent(c.id)}`} className="flex items-center gap-3 px-4 py-3.5 hover:bg-oil-2">
              {c.avatarId ? (
                <GroupAvatar chat={c} />
              ) : (
                <span className="grid h-11 w-11 shrink-0 place-items-center rounded-full border border-sinew bg-oil-2 font-display text-bone-dim">
                  {c.kind === 'group' ? <GroupGlyph /> : cleanName(c.title).slice(0, 1).toUpperCase()}
                </span>
              )}
              <span className="min-w-0 flex-1">
                <span className="flex items-baseline gap-2">
                  <span className="truncate font-medium text-bone">{cleanName(c.title)}</span>
                  {c.compromised && <span className="shrink-0 rounded-sm bg-signal/15 px-1.5 text-[0.7rem] uppercase tracking-wider text-signal">warning</span>}
                  <span className="ml-auto shrink-0 text-xs text-bone-faint">{c.lastMessage ? formatTime(c.lastMessage.at) : ''}</span>
                </span>
                <span className="mt-0.5 flex items-center gap-2">
                  <span className="truncate text-sm text-bone-dim">
                    {c.lastMessage ? (c.lastMessage.fromSelf ? 'You: ' : '') + c.lastMessage.preview : 'No messages yet'}
                  </span>
                  {c.mentioned && (
                    <span className="ml-auto grid h-5 min-w-5 shrink-0 place-items-center rounded-full bg-flesh px-1 text-xs font-semibold text-oil" aria-label="You were mentioned">
                      @
                    </span>
                  )}
                  {c.unread > 0 && (
                    <span className={`${c.mentioned ? '' : 'ml-auto '}grid h-5 min-w-5 shrink-0 place-items-center rounded-full bg-verdigris px-1.5 text-xs font-semibold text-oil`} aria-label={`${c.unread} unread`}>
                      {c.unread}
                    </span>
                  )}
                </span>
              </span>
            </Link>
          </li>
        ))}
      </ul>
      {chats && chats.length > 0 && (
        <div className="flex justify-center gap-6 py-8 text-sinew">
          <Rivet className="h-2.5 w-2.5" />
          <Rivet className="h-2.5 w-2.5" />
          <Rivet className="h-2.5 w-2.5" />
        </div>
      )}
    </>
  );
}

function GroupGlyph() {
  return (
    <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <circle cx="8" cy="9" r="3" />
      <circle cx="16" cy="9" r="3" />
      <path d="M3 19c1-3 3-4.5 5-4.5s4 1.5 5 4.5M11 19c1-3 3-4.5 5-4.5s4 1.5 5 4.5" />
    </svg>
  );
}
