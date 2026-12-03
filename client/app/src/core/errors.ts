// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The crypto core rejects with errors that carry a `code` (NaishoError). The screens decide on codes only, never on
// message texts.

export function errorCode(e: unknown): string | undefined {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : undefined;
}

/** An error the way the core makes it (used by the mock and tests). */
export function codedError(code: string): Error & { code: string } {
  return Object.assign(new Error(code), { code });
}

export const WRONG_PASSWORD = 'That password is not right.';
