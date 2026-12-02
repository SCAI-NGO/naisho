// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Everything that differs between the Android app and the browser dev build. Kept small on purpose.

import { App } from '@capacitor/app';
import { Capacitor, registerPlugin } from '@capacitor/core';

export const isNative = (): boolean => Capacitor.isNativePlatform();

/** Our own small native plugin (android/…/NaishoNativePlugin.java). */
interface NaishoNativePlugin {
  wipeWebData(): Promise<void>;
  copySensitive(options: { text: string }): Promise<void>;
}
const NaishoNative = registerPlugin<NaishoNativePlugin>('NaishoNative');

// ---------------------------------------------------------------------------------------------------------------
// Forgetting: after Jericho the device must look like a fresh install. The core has already destroyed its database
// and the secure store; this removes what the WebView keeps on its own (web storage, cache, cookies, the network
// service's list of hosts and their HSTS state).

export async function wipeWebViewData(): Promise<void> {
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // Storage unavailable: nothing to forget.
  }
  if (isNative()) await NaishoNative.wipeWebData();
}

// ---------------------------------------------------------------------------------------------------------------
// Opening decrypted files with another app. The plaintext copy goes to the cache directory and is deleted as soon
// as the user comes back to Naisho (and at every start).

const OPEN_DIR = 'naisho-open';

async function blobToBase64(blob: Blob): Promise<string> {
  const buf = new Uint8Array(await blob.arrayBuffer());
  let s = '';
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(s);
}

function safeName(name: string): string {
  const cleaned = name.replace(/[^\p{L}\p{N}._ -]/gu, '_').replace(/^\.+/, '').slice(0, 120);
  return cleaned || 'file';
}

export async function purgeOpenedFiles(): Promise<void> {
  if (!isNative()) return;
  const { Filesystem, Directory } = await import('@capacitor/filesystem');
  try {
    await Filesystem.rmdir({ path: OPEN_DIR, directory: Directory.Cache, recursive: true });
  } catch {
    // Nothing there.
  }
}

export async function openWithOs(url: string, name: string, mime: string): Promise<void> {
  if (!isNative()) {
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.rel = 'noopener';
    a.click();
    return;
  }
  const { Filesystem, Directory } = await import('@capacitor/filesystem');
  const { Share } = await import('@capacitor/share');
  const blob = await (await fetch(url)).blob();
  const path = `${OPEN_DIR}/${crypto.randomUUID()}/${safeName(name)}`;
  const written = await Filesystem.writeFile({
    path,
    directory: Directory.Cache,
    data: await blobToBase64(blob.type ? blob : new Blob([blob], { type: mime })),
    recursive: true,
  });
  await Share.share({ files: [written.uri], dialogTitle: 'Open with…' });
}

export function onResume(run: () => void): () => void {
  if (!isNative()) return () => undefined;
  const h = App.addListener('resume', run);
  return () => void h.then((x) => x.remove());
}

export function onBackButton(run: () => void): () => void {
  if (!isNative()) return () => undefined;
  const h = App.addListener('backButton', run);
  return () => void h.then((x) => x.remove());
}

// ---------------------------------------------------------------------------------------------------------------
// Links from messages, opened only after the user confirmed the full URL: in the OS browser, never in the WebView.

export function openExternal(url: string): void {
  if (isNative()) {
    // Capacitor hands navigation to foreign hosts to the OS (ACTION_VIEW) instead of loading it in the WebView.
    window.location.href = url;
  } else {
    window.open(url, '_blank', 'noopener,noreferrer');
  }
}

/** A copied code is removed from the clipboard after this long. */
export const CLIPBOARD_TTL_MS = 60_000;

/**
 * Copies a code. On Android it is marked sensitive (not shown in clipboard previews or keyboard suggestions) and
 * removed after a minute by the native side. In the browser the clipboard is emptied after a minute if it still
 * holds the code (best effort: reading it back may be refused). It is not cleared when the app goes to the
 * background, because the code is copied precisely to be pasted into another app.
 */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (isNative()) {
      await NaishoNative.copySensitive({ text });
      return true;
    }
    await navigator.clipboard.writeText(text);
    setTimeout(() => {
      void (async () => {
        try {
          if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
        } catch {
          // Not allowed to read or write now: nothing more we can do.
        }
      })();
    }, CLIPBOARD_TTL_MS);
    return true;
  } catch {
    return false;
  }
}
