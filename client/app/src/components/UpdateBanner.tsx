// SPDX-License-Identifier: AGPL-3.0-or-later
//
// "Update available": a new version of the PWA has installed and waits. It takes over only when the user taps
// (additions spec A.2), so code never changes under a running session by itself.

import { useEffect, useState } from 'react';
import { applyUpdate, watchUpdates, workerVersion } from '../pwa/client';

export function UpdateBanner({ registration, container }: { registration: ServiceWorkerRegistration | null; container?: ServiceWorkerContainer }) {
  const [waiting, setWaiting] = useState<{ worker: ServiceWorker; version?: string } | null>(null);
  const [applying, setApplying] = useState(false);

  useEffect(() => {
    const sw = container ?? navigator.serviceWorker;
    if (!registration || !sw) return;
    let live = true;
    const off = watchUpdates(registration, sw, (worker) => {
      setWaiting({ worker });
      void workerVersion(worker).then((version) => live && setWaiting((w) => (w?.worker === worker ? { worker, version } : w)));
    });
    return () => {
      live = false;
      off();
    };
  }, [registration, container]);

  if (!waiting) return null;
  return (
    <div role="status" className="fixed inset-x-0 bottom-0 z-50 flex justify-center p-3 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
      <div className="frame flex w-full max-w-xl items-center gap-3 bg-oil-3 px-4 py-3 shadow-lg">
        <p className="flex-1 text-sm text-bone">{waiting.version ? `Update available (version ${waiting.version})` : 'Update available'}</p>
        <button
          type="button"
          disabled={applying}
          className="min-h-10 rounded-md bg-verdigris px-4 text-sm font-medium text-oil disabled:opacity-60"
          onClick={() => {
            setApplying(true);
            applyUpdate(waiting.worker, container ?? navigator.serviceWorker);
          }}
        >
          {applying ? 'Updating…' : 'Update'}
        </button>
      </div>
    </div>
  );
}
