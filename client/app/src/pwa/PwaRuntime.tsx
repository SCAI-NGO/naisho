// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Rendered once beside the app in the PWA build: registers the service worker, shows the update banner, clears the
// wake notification whenever the app is in view, keeps the push registration in step with the browser's
// subscription after a login, and drops the subscription when the device logs out or becomes fresh (Jericho).

import { useEffect, useRef, useState } from 'react';
import { useApp } from '../core/app';
import { UpdateBanner } from '../components/UpdateBanner';
import { clearWakeNotifications, currentSubscription, persistStorage, registerServiceWorker, unsubscribe } from './client';

const UPDATE_CHECK_MS = 3_600_000;

export function PwaRuntime() {
  const { phase, naisho } = useApp();
  const [registration, setRegistration] = useState<ServiceWorkerRegistration | null>(null);
  const previous = useRef(phase.kind);

  useEffect(() => {
    let live = true;
    registerServiceWorker()
      .then((r) => live && setRegistration(r))
      .catch(() => undefined); // no worker (private mode, unsupported): the app still runs, just not offline
    return () => {
      live = false;
    };
  }, []);

  // In view: no stale "New message" in the tray, and now and then a look for a new version.
  useEffect(() => {
    if (!registration) return;
    let lastCheck = Date.now();
    const onVisible = () => {
      if (document.visibilityState !== 'visible') return;
      void clearWakeNotifications(registration);
      if (Date.now() - lastCheck > UPDATE_CHECK_MS) {
        lastCheck = Date.now();
        void registration.update().catch(() => undefined);
      }
    };
    onVisible();
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [registration]);

  useEffect(() => {
    const was = previous.current;
    previous.current = phase.kind;
    if (phase.kind === 'ready' && naisho) {
      // Keys and history live in this origin's storage: ask the browser not to evict it.
      void persistStorage();
      // The browser may have renewed its subscription meanwhile: the core renews or rotates as needed.
      void currentSubscription()
        .then((sub) => sub && naisho.enableNotifications(sub))
        .catch(() => undefined);
    } else if (phase.kind === 'first-run' || (was === 'ready' && phase.kind === 'login')) {
      // Logged out, or wiped: the core forgot its push key; the browser's endpoint goes too.
      void unsubscribe();
    }
  }, [phase.kind, naisho]);

  return <UpdateBanner registration={registration} />;
}
