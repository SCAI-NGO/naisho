// SPDX-License-Identifier: AGPL-3.0-or-later
//
// App-wide state: which instance, which phase (first run, login, device link, ready) and the Naisho client.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Naisho, Session } from '@naisho/crypto/facade';
import { connect as defaultConnect, instanceFromInvite, type Connect } from './naisho';
import { createSecureStore, type PlatformSecureStore } from '../platform/secureStore';
import { forgetEverything, rememberInstance, storedInstance } from '../platform/prefs';
import { onResume, purgeOpenedFiles } from '../platform/native';

export type Phase =
  | { kind: 'boot' }
  | { kind: 'first-run' }
  | { kind: 'login'; loginName: string }
  | { kind: 'link' }
  | { kind: 'ready'; session: Session };

interface AppValue {
  phase: Phase;
  instanceUrl: string | null;
  naisho: Naisho | null;
  hardwareBackedStore: boolean;
  register(inviteCode: string, loginName: string, password: string, displayName: string): Promise<void>;
  /** Resolves when the outcome is known; the phase changes accordingly. Rejects only for a failed login. */
  login(loginName: string, password: string, instanceUrl?: string): Promise<void>;
  linked(session: Session): void;
  logout(): Promise<void>;
  /** After Jericho, here or elsewhere: forget everything and show the first run, exactly like a new install. */
  becomeFresh(): void;
}

const AppContext = createContext<AppValue | null>(null);

export function useApp(): AppValue {
  const v = useContext(AppContext);
  if (!v) throw new Error('useApp outside AppProvider');
  return v;
}

/** The client of a logged-in session. Screens below the ready gate use this. */
export function useNaisho(): Naisho {
  const { naisho } = useApp();
  if (!naisho) throw new Error('no client');
  return naisho;
}

export function useSession(): Session {
  const { phase } = useApp();
  if (phase.kind !== 'ready') throw new Error('not ready');
  return phase.session;
}

export function AppProvider({
  children,
  connect = defaultConnect,
  secureStore,
}: {
  children: ReactNode;
  connect?: Connect;
  secureStore?: () => Promise<PlatformSecureStore>;
}) {
  const [phase, setPhase] = useState<Phase>({ kind: 'boot' });
  const [instanceUrl, setInstanceUrl] = useState<string | null>(null);
  const [naisho, setNaisho] = useState<Naisho | null>(null);
  const [hardwareBackedStore, setHardwareBacked] = useState(true);
  const client = useRef<{ url: string; naisho: Naisho } | null>(null);
  const store = useRef<PlatformSecureStore | null>(null);

  const clientFor = useCallback(
    async (url: string) => {
      if (client.current?.url === url) return client.current.naisho;
      store.current ??= await (secureStore ?? createSecureStore)();
      setHardwareBacked(store.current.hardwareBacked);
      const n = await connect({ instanceUrl: url, secureStore: store.current });
      client.current = { url, naisho: n };
      setNaisho(n);
      setInstanceUrl(url);
      return n;
    },
    [connect, secureStore],
  );

  const becomeFresh = useCallback(() => {
    forgetEverything();
    client.current = null;
    setNaisho(null);
    setInstanceUrl(null);
    setPhase({ kind: 'first-run' });
  }, []);

  useEffect(() => {
    void purgeOpenedFiles();
    const off = onResume(() => void purgeOpenedFiles());
    (async () => {
      const url = storedInstance();
      if (!url) return setPhase({ kind: 'first-run' });
      try {
        const n = await clientFor(url);
        const remembered = await n.rememberedLogin();
        setPhase({ kind: 'login', loginName: remembered?.loginName ?? '' });
      } catch {
        setPhase({ kind: 'login', loginName: '' });
      }
    })();
    return off;
  }, [clientFor]);

  useEffect(() => {
    if (!naisho) return;
    return naisho.on((e) => {
      if (e.type === 'wiped') becomeFresh();
    });
  }, [naisho, becomeFresh]);

  const value = useMemo<AppValue>(
    () => ({
      phase,
      instanceUrl,
      naisho,
      hardwareBackedStore,
      async register(inviteCode, loginName, password, displayName) {
        const url = instanceFromInvite(inviteCode);
        if (!url) throw new Error('not an invite code');
        const n = await clientFor(url);
        const session = await n.register(inviteCode.trim(), loginName, password, displayName);
        rememberInstance(url);
        setPhase({ kind: 'ready', session });
      },
      async login(loginName, password, url) {
        const target = url ?? instanceUrl;
        if (!target) throw new Error('no instance');
        const n = await clientFor(target);
        const result = await n.login(loginName, password);
        if (result.kind === 'fresh') return becomeFresh();
        rememberInstance(target);
        if (result.kind === 'link-required') return setPhase({ kind: 'link' });
        setPhase({ kind: 'ready', session: result.session });
      },
      linked(session) {
        setPhase({ kind: 'ready', session });
      },
      async logout() {
        if (naisho) await naisho.logout().catch(() => undefined);
        const remembered = await naisho?.rememberedLogin().catch(() => null);
        setPhase({ kind: 'login', loginName: remembered?.loginName ?? '' });
      },
      becomeFresh,
    }),
    [phase, instanceUrl, naisho, hardwareBackedStore, clientFor, becomeFresh],
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}
