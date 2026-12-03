// SPDX-License-Identifier: AGPL-3.0-or-later
// The update banner and the notification setting of the PWA.

import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const naisho = {
  vapidPublicKey: vi.fn(async () => new Uint8Array(65).fill(4)),
  enableNotifications: vi.fn(async () => undefined),
  disableNotifications: vi.fn(async () => undefined),
};
vi.mock('../../core/app', () => ({ useNaisho: () => naisho }));

const pushClient = vi.hoisted(() => ({
  subscribe: vi.fn(),
  unsubscribe: vi.fn(async () => undefined),
  currentSubscription: vi.fn(async () => null as unknown),
}));
vi.mock('../../pwa/client', async (orig) => ({ ...(await orig<typeof import('../../pwa/client')>()), ...pushClient }));

import { NotificationsSettings } from '../NotificationsSettings';
import { UpdateBanner } from '../UpdateBanner';

class FakeWorker extends EventTarget {
  state = 'installed';
  posted: unknown[] = [];
  postMessage(m: unknown, ports?: MessagePort[]) {
    this.posted.push(m);
    if ((m as { type: string }).type === 'version') ports?.[0]?.postMessage({ version: '0.2.0' });
  }
}

function fakeRegistration(waiting: FakeWorker | null) {
  const reg = new EventTarget() as EventTarget & { waiting: unknown; installing: unknown };
  reg.waiting = waiting;
  reg.installing = null;
  return reg as unknown as ServiceWorkerRegistration;
}

describe('update banner', () => {
  it('stays hidden on the first install (nothing to update yet)', () => {
    const container = Object.assign(new EventTarget(), { controller: null }) as unknown as ServiceWorkerContainer;
    render(<UpdateBanner registration={fakeRegistration(new FakeWorker())} container={container} />);
    expect(screen.queryByText(/Update available/)).toBeNull();
  });

  it('shows a waiting update with its version and activates it only on a tap', async () => {
    const worker = new FakeWorker();
    const container = Object.assign(new EventTarget(), { controller: {} }) as unknown as ServiceWorkerContainer;
    render(<UpdateBanner registration={fakeRegistration(worker)} container={container} />);
    expect(await screen.findByText('Update available (version 0.2.0)')).toBeInTheDocument();
    expect(worker.posted).toEqual([{ type: 'version' }]);
    await userEvent.click(screen.getByRole('button', { name: 'Update' }));
    expect(worker.posted).toEqual([{ type: 'version' }, { type: 'skip-waiting' }]);
  });

  it('notices an update that finishes installing while the app runs', async () => {
    const container = Object.assign(new EventTarget(), { controller: {} }) as unknown as ServiceWorkerContainer;
    const reg = fakeRegistration(null) as unknown as EventTarget & { waiting: unknown; installing: unknown };
    render(<UpdateBanner registration={reg as unknown as ServiceWorkerRegistration} container={container} />);
    const worker = new FakeWorker();
    worker.state = 'installing';
    reg.installing = worker;
    act(() => void reg.dispatchEvent(new Event('updatefound')));
    expect(screen.queryByText(/Update available/)).toBeNull();
    worker.state = 'installed';
    reg.waiting = worker;
    act(() => void worker.dispatchEvent(new Event('statechange')));
    expect(await screen.findByText(/Update available/)).toBeInTheDocument();
  });
});

describe('notification setting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    pushClient.currentSubscription.mockResolvedValue(null);
  });

  it('is absent outside the PWA', () => {
    const { container } = render(<NotificationsSettings pwa={false} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('tells iPhone users to add the app to the home screen first, and asks nothing', () => {
    render(<NotificationsSettings pwa support={() => 'needs-install'} />);
    expect(screen.getByText(/Add to Home Screen/)).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
    expect(pushClient.subscribe).not.toHaveBeenCalled();
  });

  it('asks for permission only on a tap, then registers with the instance', async () => {
    const sub = { kind: 'webpush', endpoint: 'https://push.example.org/x' };
    pushClient.subscribe.mockResolvedValue(sub);
    render(<NotificationsSettings pwa support={() => 'supported'} />);
    const on = await screen.findByRole('button', { name: 'Turn on' });
    expect(pushClient.subscribe).not.toHaveBeenCalled();
    await userEvent.click(on);
    await waitFor(() => expect(naisho.enableNotifications).toHaveBeenCalledWith(sub));
    expect(pushClient.subscribe).toHaveBeenCalledWith(new Uint8Array(65).fill(4));
    expect(screen.getByText('On')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(pushClient.unsubscribe).toHaveBeenCalled());
    expect(naisho.disableNotifications).toHaveBeenCalled();
    expect(screen.getByText('Off')).toBeInTheDocument();
  });

  it('explains a refused permission', async () => {
    pushClient.subscribe.mockRejectedValue(new Error('denied'));
    render(<NotificationsSettings pwa support={() => 'supported'} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/blocked for this site/);
    expect(naisho.enableNotifications).not.toHaveBeenCalled();
  });
});
