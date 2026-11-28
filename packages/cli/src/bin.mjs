#!/usr/bin/env node
/**
 * Zero-dependency executable bin wrapper for `nhi-audit` (`@nhiascode/cli`).
 * Requires Node.js >= 22 (native TypeScript type stripping).
 */

import { runCli } from './cli.ts';

const exitCode = await runCli(process.argv.slice(2));
process.exitCode = exitCode;
