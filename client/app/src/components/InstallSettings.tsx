// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Settings → Install (PWA only): how to put Naisho on the home screen, until it is there. Installed, iOS keeps the
// app's storage and allows notifications; in a browser tab it does neither reliably.

import { useEffect, useState } from 'react';
import { installWay, isPwa, onInstallChange, promptInstall, type InstallWay } from '../pwa/client';
import { Button, Section } from './ui';

export function InstallSettings({ pwa = isPwa, way = installWay }: { pwa?: boolean; way?: () => InstallWay }) {
  const [current, setCurrent] = useState<InstallWay>(() => (pwa ? way() : 'installed'));
  useEffect(() => (pwa ? onInstallChange(() => setCurrent(way())) : undefined), [pwa, way]);
  if (!pwa || current === 'installed') return null;
  return (
    <Section title="Install">
      {current === 'prompt' && (
        <div className="flex flex-col gap-2">
          <p className="text-sm leading-relaxed text-bone-dim">Put Naisho on your home screen: it opens like an app, works offline and can notify you.</p>
          <Button onClick={() => void promptInstall().then(() => setCurrent(way()))}>Install Naisho</Button>
        </div>
      )}
      {current === 'ios-share' && (
        <ol className="list-decimal space-y-1 pl-5 text-sm leading-relaxed text-bone-dim">
          <li>Tap the Share button in Safari’s toolbar.</li>
          <li>Choose “Add to Home Screen”, then “Add”.</li>
          <li>Open Naisho from the home screen and log in there.</li>
        </ol>
      )}
      {current === 'browser-menu' && <p className="text-sm leading-relaxed text-bone-dim">Use your browser’s menu to install this page as an app.</p>}
      {current === 'ios-share' && (
        <p className="mt-2 text-xs leading-relaxed text-bone-faint">
          On iPhone and iPad this matters: Safari may clear a website’s data after some weeks without a visit, which would take this device’s keys with it.
          From the home screen, Naisho keeps its data and can show notifications.
        </p>
      )}
    </Section>
  );
}
