// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Settings → Notifications (additions spec A.4): on or off. Permission is asked only when the user turns it on. A
// notification only ever says "New message"; the browser's push service sees that a wake reached this device.

import { useEffect, useState } from 'react';
import { useNaisho } from '../core/app';
import { currentSubscription, isPwa, pushSupport, subscribe, unsubscribe, type PushSupport } from '../pwa/client';
import { Button, ErrorLine, Section } from './ui';

export function NotificationsSettings({ pwa = isPwa, support = pushSupport }: { pwa?: boolean; support?: () => PushSupport }) {
  const naisho = useNaisho();
  const [state, setState] = useState<'loading' | 'on' | 'off'>('loading');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const supported = pwa ? support() : 'unsupported';

  useEffect(() => {
    if (supported !== 'supported') return;
    let live = true;
    currentSubscription()
      .then((s) => live && setState(s ? 'on' : 'off'))
      .catch(() => live && setState('off'));
    return () => {
      live = false;
    };
  }, [supported]);

  // The Android app has no notifications yet (UnifiedPush comes with the native plugin).
  if (!pwa) return null;

  return (
    <Section title="Notifications">
      {supported === 'needs-install' && (
        <p className="text-sm leading-relaxed text-bone-dim">
          On iPhone and iPad, notifications work once Naisho is on your home screen: open the Share menu, choose “Add to Home Screen”, then open Naisho from there and turn them on here.
        </p>
      )}
      {supported === 'unsupported' && <p className="text-sm leading-relaxed text-bone-dim">This browser cannot show notifications for Naisho.</p>}
      {supported === 'supported' && (
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-3">
            <span className="text-bone">{state === 'on' ? 'On' : state === 'off' ? 'Off' : '…'}</span>
            <Button
              variant={state === 'on' ? 'ghost' : 'primary'}
              disabled={busy || state === 'loading'}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  if (state === 'on') {
                    await naisho.disableNotifications();
                    await unsubscribe();
                    setState('off');
                  } else {
                    const sub = await subscribe(await naisho.vapidPublicKey());
                    await naisho.enableNotifications(sub);
                    setState('on');
                  }
                } catch (e) {
                  setError(
                    e instanceof Error && e.message === 'denied'
                      ? 'Notifications are blocked for this site. Allow them in the browser’s site settings, then try again.'
                      : 'That did not work. Check the connection and try again.',
                  );
                } finally {
                  setBusy(false);
                }
              }}
            >
              {state === 'on' ? 'Turn off' : 'Turn on'}
            </Button>
          </div>
          {error && <ErrorLine>{error}</ErrorLine>}
          <p className="text-xs leading-relaxed text-bone-faint">
            A notification only ever says “New message”: no sender, no chat, no content. Your browser’s push service (Google, Mozilla or Apple) sees that something woke this device, and when — nothing more.
          </p>
        </div>
      )}
    </Section>
  );
}
