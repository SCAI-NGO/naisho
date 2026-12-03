// SPDX-License-Identifier: AGPL-3.0-or-later
// Interop: @serenity-kit/opaque (the client library the app uses) against our Rust server role, driven through
// the test binary `naisho-opaque-test` (JSON lines on stdin/stdout).
//
//   cargo build --release --locked --manifest-path crypto/naisho-opaque/Cargo.toml
//   cd crypto/naisho-opaque/tests && pnpm install --frozen-lockfile --ignore-workspace && node interop.mjs
//
// NAISHO_OPAQUE_TEST_BIN overrides the binary's path.

import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import * as opaque from '@serenity-kit/opaque';

const bin =
  process.env.NAISHO_OPAQUE_TEST_BIN ??
  fileURLToPath(new URL('../target/release/naisho-opaque-test', import.meta.url));

const child = spawn(bin, [], { stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();

async function server(request) {
  child.stdin.write(JSON.stringify(request) + '\n');
  const { value, done } = await lines.next();
  if (done) throw new Error('server exited');
  const answer = JSON.parse(value);
  if (answer.error) throw new Error(`server error: ${answer.error}`);
  return answer;
}

async function register(setup, userIdentifier, password) {
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
  const { registrationResponse } = await server({ op: 'registrationResponse', setup, userIdentifier, registrationRequest });
  const { registrationRecord, exportKey } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse,
    password,
  });
  assert.equal((await server({ op: 'recordCheck', record: registrationRecord })).valid, true);
  return { registrationRecord, exportKey };
}

async function login(setup, record, userIdentifier, password) {
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
  const { loginResponse, state } = await server({ op: 'loginStart', setup, record, userIdentifier, startLoginRequest });
  const finished = opaque.client.finishLogin({ clientLoginState, loginResponse, password });
  if (!finished) return null;
  const { ok, sessionKey } = await server({ op: 'loginFinish', state, finishLoginRequest: finished.finishLoginRequest });
  assert.equal(ok, true);
  assert.equal(sessionKey, finished.sessionKey, 'both sides agree on the session key');
  return finished;
}

await opaque.ready;
const { setup } = await server({ op: 'createSetup' });
const user = 'AAECAwQFBgcICQoLDA0ODw'; // base64url(accountId), as the server uses it

const { registrationRecord, exportKey } = await register(setup, user, 'correct horse battery staple');
const ok = await login(setup, registrationRecord, user, 'correct horse battery staple');
assert.ok(ok, 'login with the right password succeeds');
assert.equal(ok.exportKey, exportKey, 'the export key is the one from registration');
console.log('ok - register and log in');

assert.equal(await login(setup, registrationRecord, user, 'wrong password'), null);
console.log('ok - a wrong password fails on the client');

assert.equal(await login(setup, null, user, 'correct horse battery staple'), null);
console.log('ok - a dummy record (no record) fails on the client, without a server error');

assert.equal(await login(setup, registrationRecord, 'b3RoZXI', 'correct horse battery staple'), null);
console.log('ok - another user identifier fails');

// A forged finish message must not be accepted by the server.
{
  const { startLoginRequest } = opaque.client.startLogin({ password: 'x' });
  const { state } = await server({ op: 'loginStart', setup, record: registrationRecord, userIdentifier: user, startLoginRequest });
  const forged = Buffer.alloc(64).toString('base64url');
  assert.equal((await server({ op: 'loginFinish', state, finishLoginRequest: forged })).ok, false);
  console.log('ok - a forged finish request fails on the server');
}

child.stdin.end();
