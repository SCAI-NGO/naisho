// SPDX-License-Identifier: AGPL-3.0-or-later
//
// OPAQUE client (spec §4) over @serenity-kit/opaque with its default cipher suite. Every login runs both slots
// (C3): slot 0 is the real password record, slot 1 the duress record; the server answers both, with a dummy record
// where a slot does not exist. At most one slot finishes.

import * as opaque from '@serenity-kit/opaque';
import { type Bytes, fromB64url } from './bytes.js';

export async function opaqueReady(): Promise<void> {
  await opaque.ready;
}

export interface RegistrationStart {
  registrationRequest: string;
  finish(registrationResponse: string): { registrationRecord: string; exportKey: Bytes };
}

export function opaqueRegister(password: string): RegistrationStart {
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
  return {
    registrationRequest,
    finish(registrationResponse) {
      const r = opaque.client.finishRegistration({ clientRegistrationState, registrationResponse, password });
      return { registrationRecord: r.registrationRecord, exportKey: fromB64url(r.exportKey) };
    },
  };
}

export interface LoginStart {
  startLoginRequests: [string, string];
  /** Tries both slots (always both, so timing does not depend on which one matches). */
  finish(loginResponses: [string, string]): { slot: 0 | 1; finishLoginRequest: string; exportKey: Bytes } | null;
}

export function opaqueLogin(password: string): LoginStart {
  const s0 = opaque.client.startLogin({ password });
  const s1 = opaque.client.startLogin({ password });
  return {
    startLoginRequests: [s0.startLoginRequest, s1.startLoginRequest],
    finish([r0, r1]) {
      const f0 = tryFinish(s0.clientLoginState, r0, password);
      const f1 = tryFinish(s1.clientLoginState, r1, password);
      const hit = f0 ? { slot: 0 as const, f: f0 } : f1 ? { slot: 1 as const, f: f1 } : null;
      if (!hit) return null;
      return { slot: hit.slot, finishLoginRequest: hit.f.finishLoginRequest, exportKey: fromB64url(hit.f.exportKey) };
    },
  };
}

function tryFinish(clientLoginState: string, loginResponse: string, password: string) {
  try {
    return opaque.client.finishLogin({ clientLoginState, loginResponse, password }) ?? null;
  } catch {
    return null;
  }
}
