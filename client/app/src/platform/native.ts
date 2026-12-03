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
  /** `path` relative to the app's cache directory, inside naisho-open/. */
  openWith(options: { path: string; mime: string }): Promise<void>;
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
  // The PWA: drop the browser's push subscription, so a wiped device is never woken again (its endpoint dies).
  if (import.meta.env.VITE_NAISHO_PWA === '1') await (await import('../pwa/client')).unsubscribe();
}

// ---------------------------------------------------------------------------------------------------------------
// Opening decrypted files with another app. The plaintext copy goes to the cache directory and is deleted as soon
// as the user comes back to Naisho (and at every start).

const OPEN_DIR = 'naisho-open';
/** Written in pieces, so a large file never exists as one base64 string in memory. A multiple of 3 bytes. */
const WRITE_CHUNK = 3 * 256 * 1024;

function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function safeName(name: string): string {
  const cleaned = name.replace(/[^\p{L}\p{N}._ -]/gu, '_').replace(/^\.+/, '').slice(0, 120);
  return cleaned || 'file';
}

// Types another app could run or render as active content (a web page, a script, an installer). Such files are
// handed over as opaque .bin data, never under their own type.
const ACTIVE_EXTENSION =
  /\.(html?|xhtml|xht|shtml|mht|mhtml|svgz?|xml|xsl|xslt|js|mjs|cjs|jsx|ts|wasm|jar|apk|apks|aab|xapk|dex|so|exe|com|scr|msi|msix|dll|bat|cmd|ps1|psm1|vbs|vbe|wsf|wsh|hta|lnk|reg|sh|bash|zsh|csh|ksh|command|py|pyc|pl|rb|php|cgi|app|dmg|pkg|deb|rpm|appimage|desktop|url|webloc|swf|jnlp|chm|inf|scf|cpl|gadget|crx|xpi|appx|ipa)$/i;

/** The name a file is opened under: safe characters only, and active types renamed to .bin. */
export function openableName(name: string): { name: string; renamed: boolean } {
  const safe = safeName(name.trim().replace(/[.\s]+$/, ''));
  return ACTIVE_EXTENSION.test(safe) ? { name: `${safe}.bin`, renamed: true } : { name: safe, renamed: false };
}

const MIME = /^[a-z]+\/[a-z0-9.+-]{1,100}$/i;

export async function purgeOpenedFiles(): Promise<void> {
  if (!isNative()) return;
  const { Filesystem, Directory } = await import('@capacitor/filesystem');
  try {
    await Filesystem.rmdir({ path: OPEN_DIR, directory: Directory.Cache, recursive: true });
  } catch {
    // Nothing there.
  }
}

/**
 * Hands a decrypted file to another app ("Open with", ACTION_VIEW with a read-only grant for that one file), or
 * downloads it in the browser. Active types go out as application/octet-stream under a .bin name.
 */
export async function openWithOs(url: string, name: string, mime: string): Promise<void> {
  const target = openableName(name);
  const type = target.renamed || !MIME.test(mime) ? 'application/octet-stream' : mime.toLowerCase();
  if (!isNative()) {
    const a = document.createElement('a');
    a.href = url;
    a.download = target.name;
    a.rel = 'noopener';
    a.click();
    return;
  }
  const { Filesystem, Directory } = await import('@capacitor/filesystem');
  const blob = await (await fetch(url)).blob();
  const path = `${OPEN_DIR}/${crypto.randomUUID()}/${target.name}`;
  for (let at = 0; at < blob.size || at === 0; at += WRITE_CHUNK) {
    const data = toBase64(new Uint8Array(await blob.slice(at, at + WRITE_CHUNK).arrayBuffer()));
    if (at === 0) await Filesystem.writeFile({ path, directory: Directory.Cache, data, recursive: true });
    else await Filesystem.appendFile({ path, directory: Directory.Cache, data });
    if (blob.size === 0) break;
  }
  await NaishoNative.openWith({ path, mime: type });
}

/**
 * Saves a file the user keeps (a backup, 0.2.0 spec §5): a download in the browser; in the Android app, the public
 * Documents/Naisho folder. Returns where it went in the app, or null for a browser download.
 */
export async function saveFile(blob: Blob, name: string): Promise<string | null> {
  const safe = safeName(name);
  if (!isNative()) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = safe;
    a.rel = 'noopener';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    return null;
  }
  const { Filesystem, Directory } = await import('@capacitor/filesystem');
  const path = `Naisho/${safe}`;
  for (let at = 0; at < blob.size || at === 0; at += WRITE_CHUNK) {
    const data = toBase64(new Uint8Array(await blob.slice(at, at + WRITE_CHUNK).arrayBuffer()));
    if (at === 0) await Filesystem.writeFile({ path, directory: Directory.Documents, data, recursive: true });
    else await Filesystem.appendFile({ path, directory: Directory.Documents, data });
    if (blob.size === 0) break;
  }
  return `Documents/${path}`;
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
