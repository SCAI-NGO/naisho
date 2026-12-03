// SPDX-License-Identifier: AGPL-3.0-or-later

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { InstallSettings } from '../InstallSettings';
import { persistStorage } from '../../pwa/client';

describe('install hint', () => {
  it('shows nothing outside the PWA or once installed', () => {
    const { container, rerender } = render(<InstallSettings pwa={false} way={() => 'ios-share'} />);
    expect(container.textContent).toBe('');
    rerender(<InstallSettings pwa way={() => 'installed'} />);
    expect(container.textContent).toBe('');
  });

  it('explains the Share menu on iOS and offers a button where the browser can install', () => {
    const { unmount } = render(<InstallSettings pwa way={() => 'ios-share'} />);
    expect(screen.getByText(/Add to Home Screen/)).toBeTruthy();
    unmount();
    render(<InstallSettings pwa way={() => 'prompt'} />);
    expect(screen.getByRole('button', { name: 'Install Naisho' })).toBeTruthy();
  });

  it('asks for persistent storage only when not granted yet', async () => {
    let asked = 0;
    const nav = (persisted: boolean) => ({ storage: { persisted: async () => persisted, persist: async () => (asked++, true) } }) as unknown as Navigator;
    expect(await persistStorage(nav(true))).toBe(true);
    expect(asked).toBe(0);
    expect(await persistStorage(nav(false))).toBe(true);
    expect(asked).toBe(1);
    expect(await persistStorage({} as Navigator)).toBe(false);
  });
});
