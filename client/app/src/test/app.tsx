// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Rendering the whole app against the mock client, for flow tests.

import { fireEvent, render, screen } from '@testing-library/react';
import type { Naisho } from '@naisho/crypto/facade';
import { App } from '../App';
import { AppProvider } from '../core/app';
import { createMockNaisho } from '../core/mock';
import { memoryStore, type PlatformSecureStore } from '../platform/secureStore';

export const INSTANCE = 'https://naisho.example.org';
export const INVITE = `naisho-invite:${INSTANCE}#kFAgGBpHhirHMm2BuT7tDVtAVPxR847f9wLSu3YSHyE`;

export type Patch = (n: Naisho, store: PlatformSecureStore) => void;

export function renderApp({ path = '/', instance = false, delayMs = 0, patch }: { path?: string; instance?: boolean; delayMs?: number; patch?: Patch } = {}) {
  const store = memoryStore();
  if (instance) void store.set('login', new TextEncoder().encode(JSON.stringify({ instanceUrl: INSTANCE, loginName: '' })));
  const clients: Naisho[] = [];
  const utils = render(
    <AppProvider
      connect={async (o) => {
        const n = createMockNaisho(o, { delayMs });
        patch?.(n, store);
        clients.push(n);
        return n;
      }}
      secureStore={async () => store}
    >
      <App initialPath={path} />
    </AppProvider>,
  );
  return { ...utils, store, clients };
}

export const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
export const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));

export async function loginAs(loginName: string, password = 'correct horse battery') {
  await screen.findByLabelText('Password');
  type('Login name', loginName);
  type('Password', password);
  click('Log in');
}

export async function readyAs(loginName = 'mara', path = '/', patch?: Patch) {
  const utils = renderApp({ instance: true, path, patch });
  await loginAs(loginName);
  return utils;
}
