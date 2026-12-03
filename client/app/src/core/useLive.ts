// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from 'react';
import type { Naisho, NaishoEvent } from '@naisho/crypto/facade';
import { useNaisho } from './app';

/** Loads data from the client and reloads it whenever one of the given events arrives. */
export function useLive<T>(load: (n: Naisho) => Promise<T>, events: NaishoEvent['type'][], key = '') {
  const naisho = useNaisho();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState(false);
  const loadRef = useRef(load);
  loadRef.current = load;
  const eventKey = events.join(',');

  const reload = useCallback(() => {
    loadRef.current(naisho).then(
      (d) => {
        setData(d);
        setError(false);
      },
      () => setError(true),
    );
  }, [naisho]);

  useEffect(() => {
    reload();
    const types = new Set(eventKey.split(','));
    return naisho.on((e) => {
      if (types.has(e.type)) reload();
    });
  }, [naisho, reload, eventKey, key]);

  return { data, error, reload };
}
