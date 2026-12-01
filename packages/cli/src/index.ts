/**
 * @nhiascode/cli — Public library exports and direct TypeScript CLI entrypoint.
 *
 * Runnable directly via:
 *   node --experimental-strip-types packages/cli/src/index.ts demo
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runCli } from './cli.ts';

export * from './cli.ts';
export * from './formatters.ts';
export * from './digest-uploader.ts';
export * from './demo-data.ts';
export * from './detonation-runner.ts';
export * from './providers/index.ts';

function isDirectEntrypoint(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    const thisFile = fileURLToPath(import.meta.url);
    return path.resolve(argv1) === path.resolve(thisFile);
  } catch {
    return false;
  }
}

if (isDirectEntrypoint()) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    () => {
      process.exitCode = 1;
    },
  );
}
