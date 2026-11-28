#!/usr/bin/env node
/**
 * @nhiascode/mcp-server entrypoint.
 * Starts the zero-dependency stdio JSON-RPC 2.0 MCP server when executed directly
 * (including via npm `.bin` symlinks resolved with `fs.realpathSync`).
 */

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { startStdioServer } from './server.ts';

export * from './server.ts';

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(entry);
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  startStdioServer();
}
