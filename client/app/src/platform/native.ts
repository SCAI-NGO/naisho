// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Everything that differs between the Android app and the browser dev build. Kept small on purpose.

import { App } from '@capacitor/app';
import { Capacitor } from '@capacitor/core';

export const isNative = (): boolean => Capacitor.isNativePlatform();

// ---------------------------------------------------------------------------------------------------------------
// QR scanning. On Android we use ML Kit's bundled model through startScan (no Google Play module download, works on
// phones without Google services); the camera preview sits behind the WebView, so the page turns transparent.

export async function scanQrNative(signal: AbortSignal): Promise<string | null> {
  const { BarcodeScanner, BarcodeFormat } = await import('@capacitor-mlkit/barcode-scanning');
  const { camera } = await BarcodeScanner.requestPermissions();
  if (camera !== 'granted' && camera !== 'limited') return null;
  document.documentElement.classList.add('scanning');
  try {
    return await new Promise<string | null>((resolve) => {
      let done = false;
      const finish = (v: string | null) => {
        if (done) return;
        done = true;
        void handle.then((h) => h.remove());
        void BarcodeScanner.stopScan();
        resolve(v);
      };
      const handle = BarcodeScanner.addListener('barcodesScanned', (e) => {
        const value = e.barcodes.find((b) => b.rawValue)?.rawValue;
        if (value) finish(value);
      });
      signal.addEventListener('abort', () => finish(null));
      void BarcodeScanner.startScan({ formats: [BarcodeFormat.QrCode] });
    });
  } finally {
    document.documentElement.classList.remove('scanning');
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Camera: a photo straight from the camera, never saved to the gallery.

export async function takePhoto(): Promise<File | null> {
  const { Camera, CameraResultType, CameraSource } = await import('@capacitor/camera');
  const photo = await Camera.getPhoto({
    source: CameraSource.Camera,
    resultType: CameraResultType.Uri,
    saveToGallery: false,
    correctOrientation: true,
    quality: 90,
  });
  if (!photo.webPath) return null;
  const blob = await (await fetch(photo.webPath)).blob();
  return new File([blob], `photo.${photo.format || 'jpg'}`, { type: blob.type || 'image/jpeg' });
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

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
