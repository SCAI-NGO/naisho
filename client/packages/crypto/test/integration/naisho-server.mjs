// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Starts the real Naisho server (the built Release dll) against a fresh pair of MongoDB databases and a temporary
// data directory, and reads the setup code from its stdout; `stop` drops both databases again. Used by the integration tests and, from the command
// line, to run a throwaway instance for the browser check:
//
//   node test/integration/naisho-server.mjs [port] [extra CORS origin]

import { spawn, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('../../../../../', import.meta.url));
const project = join(repo, 'server/src/Naisho.Server');
const dll = join(project, 'bin/Release/net10.0/Naisho.Server.dll');
const opaqueLib = process.env.NAISHO_OPAQUE_LIB || join(repo, 'crypto/naisho-opaque/target/release/libnaisho_opaque.so');
export const mongoUrl = process.env.NAISHO_TEST_MONGO || 'mongodb://localhost:27017/?directConnection=true';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

/** Builds what the server needs unless told not to (CI builds both before). */
export function buildServer() {
  if (process.env.NAISHO_SKIP_BUILD === 'true') return;
  if (!existsSync(opaqueLib)) {
    execFileSync('cargo', ['build', '--release', '--locked', '--manifest-path', join(repo, 'crypto/naisho-opaque/Cargo.toml')], { stdio: 'inherit' });
  }
  execFileSync('dotnet', ['build', project, '--configuration', 'Release', '--nologo', '-v', 'q'], { stdio: 'inherit' });
}

/**
 * @param {{ port?: number, corsOrigins?: string[], build?: boolean }} [options]
 * @returns {Promise<{ url: string, setupCode: string, database: string, keysDatabase: string, dataPath: string, output: () => string, stop: () => Promise<void> }>}
 */
export async function startServer(options = {}) {
  if (options.build !== false) buildServer();
  if (!existsSync(dll)) throw new Error(`server not built: ${dll}`);
  const port = options.port ?? (await freePort());
  const url = `http://localhost:${port}`;
  const suffix = randomBytes(6).toString('hex');
  const database = `naisho-it-${suffix}`;
  const keysDatabase = `naisho-keys-it-${suffix}`;
  const dataPath = mkdtempSync(join(tmpdir(), 'naisho-it-'));
  const env = {
    ...process.env,
    NAISHO_OPAQUE_LIB: opaqueLib,
    ASPNETCORE_URLS: url,
    ASPNETCORE_ENVIRONMENT: 'Production',
    DOTNET_NOLOGO: '1',
    Naisho__PublicUrl: url,
    Naisho__DataPath: dataPath,
    Naisho__Mongo__ConnectionString: mongoUrl,
    Naisho__Mongo__Database: database,
    Naisho__Mongo__KeysDatabase: keysDatabase,
  };
  (options.corsOrigins ?? []).forEach((o, i) => (env[`Naisho__Cors__Origins__${i}`] = o));

  const child = spawn('dotnet', [dll], { cwd: project, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d) => (out += d));
  child.stderr.on('data', (d) => (out += d));
  const exited = new Promise((resolve) => child.once('exit', resolve));

  const deadline = Date.now() + 60_000;
  let setupCode;
  for (;;) {
    setupCode = out.match(/^naisho-invite:\S+#[A-Za-z0-9_-]{43}$/m)?.[0];
    if (setupCode) {
      try {
        if ((await fetch(`${url}/healthz`)).ok) break;
      } catch {
        // not listening yet
      }
    }
    if (child.exitCode !== null) throw new Error(`server exited:\n${out}`);
    if (Date.now() > deadline) {
      child.kill('SIGKILL');
      throw new Error(`server did not start:\n${out}`);
    }
    await new Promise((r) => setTimeout(r, 100));
  }

  return {
    url,
    setupCode,
    database,
    keysDatabase,
    dataPath,
    output: () => out,
    async stop() {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await Promise.race([exited, new Promise((r) => setTimeout(r, 10_000))]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
      rmSync(dataPath, { recursive: true, force: true });
      const { MongoClient } = await import('mongodb');
      const mongo = await MongoClient.connect(mongoUrl);
      await mongo.db(database).dropDatabase();
      await mongo.db(keysDatabase).dropDatabase();
      await mongo.close();
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = process.argv[2] ? Number(process.argv[2]) : undefined;
  const server = await startServer({ port, corsOrigins: process.argv.slice(3) });
  console.log(JSON.stringify({ url: server.url, setupCode: server.setupCode, database: server.database, keysDatabase: server.keysDatabase, dataPath: server.dataPath }));
  const stop = async () => {
    await server.stop();
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
