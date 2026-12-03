// SPDX-License-Identifier: AGPL-3.0-or-later
export declare const mongoUrl: string;
export declare function buildServer(): void;
export declare function startServer(options?: { port?: number; corsOrigins?: string[]; build?: boolean }): Promise<{
  url: string;
  setupCode: string;
  database: string;
  keysDatabase: string;
  dataPath: string;
  output: () => string;
  stop: () => Promise<void>;
}>;
