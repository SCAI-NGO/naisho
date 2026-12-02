// SPDX-License-Identifier: AGPL-3.0-or-later

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { NavLink, Outlet } from 'react-router';
import { useNaisho } from '../core/app';
import { contactLabels } from '../core/text';

type Toast = { id: number; text: string; tone: 'normal' | 'alert' };
const ToastContext = createContext<(text: string, tone?: Toast['tone']) => void>(() => undefined);
export const useToast = () => useContext(ToastContext);

/** The neutral notice for a failed group add. Never names who declined (brief §4.5). */
export const NOT_EVERYONE_TRUSTS = 'Not everyone in this group trusts this person.';

export function ToastHost({ children }: { children: ReactNode }) {
  const naisho = useNaisho();
  const [toasts, setToasts] = useState<Toast[]>([]);
  const show = useCallback((text: string, tone: Toast['tone'] = 'normal') => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }, []);

  useEffect(
    () =>
      naisho.on((e) => {
        if (e.type === 'group-add-result') {
          if (e.ok) {
            void naisho.contacts().then((cs) => show(`${contactLabels(cs).get(e.contactId) ?? 'They'} joined the group.`));
          } else show(NOT_EVERYONE_TRUSTS);
        }
      }),
    [naisho, show],
  );

  return (
    <ToastContext.Provider value={show}>
      {children}
      <div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-20 z-40 flex flex-col items-center gap-2 px-4">
        {toasts.map((t) => (
          <div key={t.id} role="status" className={`frame pointer-events-auto max-w-sm bg-oil-3 px-4 py-3 text-sm text-bone ${t.tone === 'alert' ? 'frame-danger' : ''}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

const tabs = [
  { to: '/', label: 'Chats', icon: 'M4 6h16v10H9l-5 4z' },
  { to: '/contacts', label: 'Contacts', icon: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 20c1.5-4 4.5-6 8-6s6.5 2 8 6' },
  { to: '/trust', label: 'Trust', icon: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 18h2v2h-2zM14 18h2M18 14h2' },
  { to: '/settings', label: 'Settings', icon: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2' },
];

export function TabLayout() {
  return (
    <div className="flex min-h-dvh flex-col">
      <div className="flex-1 pb-20">
        <Outlet />
      </div>
      <nav className="fixed inset-x-0 bottom-0 z-30 border-t border-sinew bg-oil/95 pb-[env(safe-area-inset-bottom)] backdrop-blur" aria-label="Main">
        <ul className="mx-auto flex max-w-xl">
          {tabs.map((t) => (
            <li key={t.to} className="flex-1">
              <NavLink
                to={t.to}
                end={t.to === '/'}
                className={({ isActive }) =>
                  `flex h-16 flex-col items-center justify-center gap-1 text-[0.7rem] uppercase tracking-[0.14em] ${isActive ? 'text-verdigris-bright' : 'text-bone-faint hover:text-bone-dim'}`
                }
              >
                <svg viewBox="0 0 24 24" className="h-5 w-5" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round">
                  <path d={t.icon} />
                </svg>
                {t.label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
    </div>
  );
}
