// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect } from 'react';
import { MemoryRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router';
import { useApp } from './core/app';
import { TabLayout, ToastHost } from './components/Layout';
import { Spinner } from './components/ui';
import { onBackButton } from './platform/native';
import { Admin } from './screens/Admin';
import { Chat } from './screens/Chat';
import { ChatList } from './screens/ChatList';
import { Contacts, NewGroup } from './screens/Contacts';
import { Jericho } from './screens/Jericho';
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

function Ready({ initialPath }: { initialPath: string }) {
  // A memory router: no URLs in any history, nothing that survives the app.
  return (
    <MemoryRouter initialEntries={[initialPath]}>
      <AndroidBack />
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
