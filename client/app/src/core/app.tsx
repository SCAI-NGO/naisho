// SPDX-License-Identifier: AGPL-3.0-or-later
//
// App-wide state: which instance, which phase (first run, login, device link, ready) and the Naisho client.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Naisho, Session } from '@naisho/crypto/facade';
import { connect as defaultConnect, instanceFromBackup, instanceFromInvite, type Connect } from './naisho';
import { createSecureStore, withReliableClear, type PlatformSecureStore } from '../platform/secureStore';
import { connectionsLocked, lockConnectionsTo } from '../platform/csp';
import { codedError } from './errors';
import { onResume, purgeOpenedFiles, wipeWebViewData } from '../platform/native';

// rememberedLogin() reads only the secure store, so any client can answer it; this one never connects anywhere.
const PROBE_INSTANCE = 'https://naisho.invalid';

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
  /** Restores a backup on this device (0.2.0 spec §5); rejects with the core's error code. */
  restore(file: Blob, recoveryCode: string, loginName: string, password: string): Promise<void>;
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
      store.current ??= withReliableClear(await (secureStore ?? createSecureStore)());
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
    // Best effort and in the background: the first run is shown at once, whatever these leave behind.
    const wipes = Promise.allSettled([purgeOpenedFiles(), wipeWebViewData()]);
    // The connection lock (csp.ts) cannot be lifted: start the app afresh, which also drops everything in memory.
    if (connectionsLocked() && import.meta.env.MODE !== 'test') void wipes.then(() => location.reload());
    client.current = null;
    setNaisho(null);
    setInstanceUrl(null);
    setPhase({ kind: 'first-run' });
  }, []);

  useEffect(() => {
    void purgeOpenedFiles();
    const off = onResume(() => void purgeOpenedFiles());
    (async () => {
      // The instance is remembered only by the core, in the secure store (never in plain web storage).
      let remembered: { instanceUrl: string; loginName: string } | null = null;
      try {
        store.current ??= withReliableClear(await (secureStore ?? createSecureStore)());
        const probe = await connect({ instanceUrl: PROBE_INSTANCE, secureStore: store.current });
        remembered = await probe.rememberedLogin();
      } catch {
        remembered = null;
      }
      if (!remembered) return setPhase({ kind: 'first-run' });
      try {
        await clientFor(remembered.instanceUrl);
        setPhase({ kind: 'login', loginName: remembered.loginName });
      } catch {
        // Offline or the like: still a login screen; logging in tries to connect again.
        setInstanceUrl(remembered.instanceUrl);
        setPhase({ kind: 'login', loginName: remembered.loginName });
      }
    })();
    return off;
  }, [clientFor, connect, secureStore]);

  // With a session open, connections are narrowed to this instance (a second CSP, csp.ts).
  useEffect(() => {
    if (phase.kind === 'ready' && instanceUrl) lockConnectionsTo(instanceUrl);
  }, [phase.kind, instanceUrl]);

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
        setPhase({ kind: 'ready', session });
      },
      async login(loginName, password, url) {
        const target = url ?? instanceUrl;
        if (!target) throw new Error('no instance');
        const n = await clientFor(target);
        const before = await n.rememberedLogin().catch(() => null);
        let result;
        try {
          result = await n.login(loginName, password);
        } catch (e) {
          // A duress login whose local wipe failed part-way must not look different from a wrong password, nor
          // leave the device half-wiped: if the remembered login vanished during the attempt, the wipe ran, so
          // finish it and show the first run. Otherwise the caller shows the same generic error as always.
          const after = await n.rememberedLogin().catch(() => null);
          if (before && !after) {
            await store.current?.clear().catch(() => undefined);
            return becomeFresh();
          }
          throw e;
        }
        if (result.kind === 'fresh') return becomeFresh();
        if (result.kind === 'link-required') return setPhase({ kind: 'link' });
        setPhase({ kind: 'ready', session: result.session });
      },
      async restore(file, recoveryCode, loginName, password) {
        let url: string;
        try {
          url = await instanceFromBackup(file, recoveryCode);
        } catch (e) {
          throw codedError(e instanceof Error && e.message === 'backup-bad-file' ? 'backup-bad-file' : 'backup-wrong-code');
        }
        const n = await clientFor(url);
        const result = await n.restoreBackup(file, recoveryCode, loginName, password);
        if (result.kind === 'fresh') return becomeFresh();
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
