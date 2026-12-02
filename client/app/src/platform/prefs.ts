// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The one thing the app itself remembers: the instance URL (from the invite code). Login name and keys are the
// crypto core's business. After Jericho this is forgotten too, so the app looks like a fresh install.

const KEY = 'naisho.instance';

export function storedInstance(): string | null {
  try {
    return localStorage.getItem(KEY);
  } catch {
    return null;
  }
}

export function rememberInstance(url: string): void {
  localStorage.setItem(KEY, url);
}

export function forgetEverything(): void {
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // Storage unavailable: nothing to forget.
  }
}
