// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef } from 'react';
import { MemoryRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router';
import { useApp, useNaisho } from './core/app';
import { TabLayout, ToastHost } from './components/Layout';
import { Spinner } from './components/ui';
import { onBackButton, onResume } from './platform/native';
import { Admin } from './screens/Admin';
import { Chat } from './screens/Chat';
import { ChatList } from './screens/ChatList';
import { Contacts, NewGroup } from './screens/Contacts';
import { Jericho } from './screens/Jericho';
import { InviteAnswer, InviteeFinish } from './screens/InviteTrust';
import { FirstRun, LinkThisDevice, Login } from './screens/Onboarding';
import { LinkDevice, Settings } from './screens/Settings';
import { Trust } from './screens/Trust';

function AndroidBack() {
  const navigate = useNavigate();
  const location = useLocation();
  useEffect(
    () =>
      onBackButton(() => {
        if (location.pathname === '/') void import('@capacitor/app').then(({ App }) => App.minimizeApp());
        else navigate(-1);
      }),
    [navigate, location.pathname],
  );
  return null;
}

/** After joining with an invite that carried trust: "Show this to finish" first (once per start of the app). */
function InviteeGate() {
  const naisho = useNaisho();
  const navigate = useNavigate();
  const checked = useRef(false);
  useEffect(() => {
    if (checked.current) return;
    checked.current = true;
    naisho.pendingInviteeTrust().then(
      (t) => t && navigate('/welcome'),
      () => undefined,
    );
  }, [naisho, navigate]);
  return null;
}

/** Disappearing messages: what has gone is deleted when the app comes back (the core also purges every minute). */
function PurgeOnResume() {
  const naisho = useNaisho();
  useEffect(() => {
    const purge = () => void naisho.purgeExpired().catch(() => undefined);
    const visible = () => document.visibilityState === 'visible' && purge();
    document.addEventListener('visibilitychange', visible);
    const off = onResume(purge);
    return () => {
      document.removeEventListener('visibilitychange', visible);
      off();
    };
  }, [naisho]);
  return null;
}

function Ready({ initialPath }: { initialPath: string }) {
  // A memory router: no URLs in any history, nothing that survives the app.
  return (
    <MemoryRouter initialEntries={[initialPath]}>
      <AndroidBack />
      <InviteeGate />
      <PurgeOnResume />
      <ToastHost>
        <Routes>
          <Route element={<TabLayout />}>
            <Route index element={<ChatList />} />
            <Route path="contacts" element={<Contacts />} />
            <Route path="trust" element={<Trust />} />
            <Route path="settings" element={<Settings />} />
          </Route>
          <Route path="chat/:id" element={<Chat />} />
          <Route path="groups/new" element={<NewGroup />} />
          <Route path="trust/invite/:inviteId" element={<InviteAnswer />} />
          <Route path="welcome" element={<InviteeFinish />} />
          <Route path="settings/link" element={<LinkDevice />} />
          <Route path="settings/jericho" element={<Jericho />} />
          <Route path="admin" element={<Admin />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </ToastHost>
    </MemoryRouter>
  );
}

export function App({ initialPath = '/' }: { initialPath?: string }) {
  const { phase } = useApp();
  switch (phase.kind) {
    case 'boot':
      return (
        <main className="grid min-h-dvh place-items-center">
          <Spinner />
        </main>
      );
    case 'first-run':
      return <FirstRun />;
    case 'login':
      return <Login loginName={phase.loginName} />;
    case 'link':
      return <LinkThisDevice />;
    case 'ready':
      return <Ready initialPath={initialPath} />;
  }
}
