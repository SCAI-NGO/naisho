// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The page's side of the PWA (additions spec A.2, A.4): registering the service worker, noticing a waiting update and
// activating it only when the user asks, clearing the wake notification, and the browser's push subscription.

import type { PushSubscriptionInfo } from '@naisho/crypto/facade';

export const isPwa = import.meta.env.VITE_NAISHO_PWA === '1';

const scope = (): string => import.meta.env.BASE_URL;

/**
 * Whether the app is shown inside a frame (audit 2). GitHub Pages cannot send `frame-ancestors` or
 * `X-Frame-Options`, and a `<meta>` CSP ignores `frame-ancestors`, so another site could frame the official PWA to
 * trick someone into typing a password or tapping through a dialog. The app then refuses to start.
 */
export function isFramed(w: Window = window): boolean {
  return w.top !== w.self;
}

export async function registerServiceWorker(sw: ServiceWorkerContainer | undefined = navigator.serviceWorker): Promise<ServiceWorkerRegistration | null> {
  if (!sw) return null;
  // updateViaCache 'none': the browser checks sw.js itself on every navigation, past any HTTP cache.
  return sw.register(`${scope()}sw.js`, { scope: scope(), updateViaCache: 'none' });
}

/**
 * Calls `onWaiting` whenever a new worker has installed and waits while an old one still controls the page (an
 * update). The very first install controls nothing yet and is no update.
 */
export function watchUpdates(reg: ServiceWorkerRegistration, sw: ServiceWorkerContainer, onWaiting: (w: ServiceWorker) => void): () => void {
  const check = () => {
    if (reg.waiting && sw.controller) onWaiting(reg.waiting);
  };
  const onFound = () => {
    const w = reg.installing;
    w?.addEventListener('statechange', () => {
      if (w.state === 'installed') check();
    });
  };
  check();
  reg.addEventListener('updatefound', onFound);
  return () => reg.removeEventListener('updatefound', onFound);
}

/** The app version of a waiting worker (it answers over a message channel), or undefined. */
export function workerVersion(w: ServiceWorker, timeoutMs = 1_000): Promise<string | undefined> {
  return new Promise((resolve) => {
    const ch = new MessageChannel();
    const t = setTimeout(() => resolve(undefined), timeoutMs);
    ch.port1.onmessage = (e) => {
      clearTimeout(t);
      const v = (e.data as { version?: unknown } | null)?.version;
      resolve(typeof v === 'string' && /^[0-9A-Za-z.+-]{1,32}$/.test(v) ? v : undefined);
    };
    w.postMessage({ type: 'version' }, [ch.port2]);
  });
}

/** The user tapped "Update": the waiting worker takes over and the page reloads under it. */
export function applyUpdate(w: ServiceWorker, sw: ServiceWorkerContainer = navigator.serviceWorker, reload: () => void = () => location.reload()): void {
  sw.addEventListener('controllerchange', () => reload(), { once: true });
  w.postMessage({ type: 'skip-waiting' });
}

/** Closes the wake notification (the app is open, so it has served its purpose). */
export async function clearWakeNotifications(reg: ServiceWorkerRegistration | null | undefined): Promise<void> {
  try {
    for (const n of (await reg?.getNotifications({ tag: 'naisho' })) ?? []) n.close();
  } catch {
    // not supported here
  }
}

// ---- push ----

export type PushSupport = 'supported' | 'needs-install' | 'unsupported';

const isIos = (nav: Navigator): boolean => /iPhone|iPad|iPod/.test(nav.userAgent) || (/Macintosh/.test(nav.userAgent) && nav.maxTouchPoints > 1);

export function isStandalone(w: Window = window): boolean {
  return w.matchMedia?.('(display-mode: standalone)').matches || (w.navigator as Navigator & { standalone?: boolean }).standalone === true;
}

/** iOS offers Web Push only to a PWA on the home screen; elsewhere `PushManager` is simply missing. */
export function pushSupport(w: Window = window): PushSupport {
  const ok = 'PushManager' in w && 'serviceWorker' in w.navigator && 'Notification' in w;
  if (ok) return 'supported';
  if (isIos(w.navigator) && !isStandalone(w)) return 'needs-install';
  return 'unsupported';
}

const toInfo = (s: PushSubscription): PushSubscriptionInfo => {
  const key = (n: PushEncryptionKeyName) => {
    const k = s.getKey(n);
    return k ? new Uint8Array(k) : undefined;
  };
  return { kind: 'webpush', endpoint: s.endpoint, p256dh: key('p256dh'), auth: key('auth') };
};

const sameKey = (a: ArrayBuffer | null, b: Uint8Array): boolean => !!a && a.byteLength === b.length && new Uint8Array(a).every((x, i) => x === b[i]);

/**
 * Asks for permission (call it from a tap only) and subscribes with the instance's VAPID key. A subscription made for
 * another key (another instance) is replaced. Throws 'denied' when the user or the browser says no.
 */
export async function subscribe(vapidKey: Uint8Array): Promise<PushSubscriptionInfo> {
  const permission = await Notification.requestPermission();
  if (permission !== 'granted') throw new Error('denied');
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  if (sub && !sameKey(sub.options.applicationServerKey, vapidKey)) {
    await sub.unsubscribe();
    sub = null;
  }
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: vapidKey as BufferSource });
  return toInfo(sub);
}

/** The current subscription, if notifications are allowed and subscribed. */
export async function currentSubscription(): Promise<PushSubscriptionInfo | null> {
  if (pushSupport() !== 'supported' || Notification.permission !== 'granted') return null;
  const reg = await navigator.serviceWorker.getRegistration(scope());
  const sub = await reg?.pushManager.getSubscription();
  return sub ? toInfo(sub) : null;
}

/** Drops the browser's subscription (its endpoint dies, so the push service answers any later wake with 410). */
export async function unsubscribe(): Promise<void> {
  try {
    if (!('serviceWorker' in navigator)) return;
    const reg = await navigator.serviceWorker.getRegistration(scope());
    await (await reg?.pushManager?.getSubscription())?.unsubscribe();
    await clearWakeNotifications(reg);
  } catch {
    // nothing subscribed, or not supported
  }
}
