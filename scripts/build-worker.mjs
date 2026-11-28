#!/usr/bin/env node
/**
 * Zero-dependency build, dependency-invariant (INV-1), static containment (INV-7),
 * TypeScript module verification, Wrangler config check, and optional dry-run validator.
 *
 * Usage:
 *   node --experimental-strip-types scripts/build-worker.mjs
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { tokenizeJsTs } from './js-lexer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

const FORBIDDEN_DEP_SECTIONS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
];

let totalFailures = 0;

function fail(message) {
  totalFailures += 1;
  console.error(`[FAIL] ${message}`);
  process.exitCode = 1;
}

function pass(message) {
  console.log(`[PASS] ${message}`);
}

function walkSourceFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkSourceFiles(full, out);
    } else if (entry.isFile() && /\.(?:ts|mts|js|mjs)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const GLOBAL_RECEIVERS = new Set(['globalThis', 'global', 'window', 'self']);

function isAllowedImportSpecifier(spec) {
  return (
    spec.startsWith('node:') ||
    spec.startsWith('./') ||
    spec.startsWith('../') ||
    spec.startsWith('@nhi-as-code/') ||
    spec.startsWith('@nhiascode/')
  );
}

/**
 * Lexer-driven static invariant analyzer (SEC-16).
 * Uses `tokenizeJsTs()` so regex literals with quotes (`/[\s:="']/`) never desync,
 * comments and static string/template text are ignored, and executable `${...}` template
 * expressions are fully inspected.
 *
 * Returns an array of violation messages (empty array = clean).
 */
export function analyzeSourceInvariants(content, rel, opts = {}) {
  const isTest = Boolean(opts.isTest);
  const isScript = Boolean(opts.isScript);
  const isSelfChecker = Boolean(opts.isSelfChecker);
  const violations = [];

  const tokens = tokenizeJsTs(content).filter((t) => t.type !== 'comment');
  const len = tokens.length;

  const checkSpecifier = (spec, line) => {
    if (!isAllowedImportSpecifier(spec)) {
      violations.push(`INV-1 violation in ${rel}:${line}: external package import "${spec}" is forbidden`);
    }
    if (!isTest && !isSelfChecker && (spec === 'node:child_process' || spec === 'child_process')) {
      violations.push(`INV-7 violation in ${rel}:${line}: shell execution module "${spec}" is forbidden`);
    }
  };

  for (let i = 0; i < len; i++) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    const next = i + 1 < len ? tokens[i + 1] : null;
    const prev2 = i > 1 ? tokens[i - 2] : null;

    // 1. Static & dynamic `import` / `export ... from` extraction (arbitrary whitespace/newlines/comments)
    if (tok.type === 'identifier' && !tok.isPropertyName && tok.value === 'import') {
      // Dynamic import(...)
      if (next && next.type === 'punctuator' && next.raw === '(') {
        const argTok = i + 2 < len ? tokens[i + 2] : null;
        const afterArg = i + 3 < len ? tokens[i + 3] : null;
        const isLiteralSpec =
          argTok &&
          argTok.type === 'string' &&
          afterArg &&
          afterArg.type === 'punctuator' &&
          (afterArg.raw === ')' || afterArg.raw === ',');
        if (isLiteralSpec) {
          checkSpecifier(argTok.stringValue, argTok.line);
        } else if (!isTest && !isSelfChecker) {
          violations.push(`INV-1/INV-7 violation in ${rel}:${tok.line}: non-literal dynamic import(...) is forbidden`);
        }
        continue;
      }

      // Skip `import.meta`
      if (next && next.type === 'punctuator' && next.raw === '.') {
        continue;
      }

      // Side-effect `import 'spec'`
      if (next && next.type === 'string') {
        checkSpecifier(next.stringValue, next.line);
        continue;
      }

      // `import ... from 'spec'` (supports `import*as x from'pkg'`, `import x from\n'pkg'`, `import type { ... } from 'pkg'`)
      let j = i + 1;
      let braceDepth = 0;
      while (j < len) {
        const cur = tokens[j];
        if (cur.type === 'punctuator') {
          if (cur.raw === '{') braceDepth += 1;
          else if (cur.raw === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (braceDepth === 0 && (cur.raw === ';' || cur.raw === '=' || cur.raw === '(')) break;
        } else if (
          braceDepth === 0 &&
          cur.type === 'identifier' &&
          !cur.isPropertyName &&
          cur.value === 'from' &&
          j + 1 < len &&
          tokens[j + 1].type === 'string'
        ) {
          checkSpecifier(tokens[j + 1].stringValue, tokens[j + 1].line);
          break;
        }
        j += 1;
      }
      continue;
    }

    if (tok.type === 'identifier' && !tok.isPropertyName && tok.value === 'export') {
      // Only re-exports (`export * ... from 'spec'` or `export [type] { ... } from 'spec'`)
      let startIdx = i + 1;
      if (
        startIdx < len &&
        tokens[startIdx].type === 'identifier' &&
        !tokens[startIdx].isPropertyName &&
        tokens[startIdx].value === 'type'
      ) {
        startIdx += 1;
      }
      const firstClause = startIdx < len ? tokens[startIdx] : null;
      if (firstClause && firstClause.type === 'punctuator' && (firstClause.raw === '*' || firstClause.raw === '{')) {
        let j = startIdx;
        let braceDepth = 0;
        while (j < len) {
          const cur = tokens[j];
          if (cur.type === 'punctuator') {
            if (cur.raw === '{') braceDepth += 1;
            else if (cur.raw === '}') braceDepth = Math.max(0, braceDepth - 1);
            else if (braceDepth === 0 && (cur.raw === ';' || cur.raw === '=' || cur.raw === '(')) break;
          } else if (
            braceDepth === 0 &&
            cur.type === 'identifier' &&
            !cur.isPropertyName &&
            cur.value === 'from' &&
            j + 1 < len &&
            tokens[j + 1].type === 'string'
          ) {
            checkSpecifier(tokens[j + 1].stringValue, tokens[j + 1].line);
            break;
          }
          j += 1;
        }
      }
      continue;
    }

    // 2. Forbidden runtime APIs (non-test, non-self-checker files)
    if (isTest || isSelfChecker) continue;

    // `process.getBuiltinModule` (member access, destructuring, or bracket access `['getBuiltinModule']`)
    if (tok.type === 'identifier' && tok.value === 'getBuiltinModule') {
      violations.push(`INV-1/INV-7 violation in ${rel}:${tok.line}: process.getBuiltinModule is forbidden`);
      continue;
    }
    if (
      (tok.type === 'string' || (tok.type === 'template' && tok.isNoSubstitution)) &&
      tok.stringValue === 'getBuiltinModule' &&
      prev &&
      prev.type === 'punctuator' &&
      prev.raw === '['
    ) {
      violations.push(`INV-1/INV-7 violation in ${rel}:${tok.line}: process.getBuiltinModule is forbidden`);
      continue;
    }

    const isDirectOrGlobalIdent =
      tok.type === 'identifier' &&
      (!tok.isPropertyName ||
        (prev &&
          prev.type === 'punctuator' &&
          (prev.raw === '.' || prev.raw === '?.') &&
          prev2 &&
          prev2.type === 'identifier' &&
          GLOBAL_RECEIVERS.has(prev2.value)));

    if (isDirectOrGlobalIdent && tok.value === 'eval') {
      const isDirectCall = next && next.type === 'punctuator' && next.raw === '(';
      const isIndirectCall =
        next &&
        next.type === 'punctuator' &&
        next.raw === ')' &&
        i + 2 < len &&
        tokens[i + 2].type === 'punctuator' &&
        tokens[i + 2].raw === '(';
      if (isDirectCall || isIndirectCall) {
        violations.push(`INV-7 violation in ${rel}:${tok.line}: eval() is forbidden`);
        continue;
      }
    }

    if (
      isDirectOrGlobalIdent &&
      tok.value === 'Function' &&
      next &&
      next.type === 'punctuator' &&
      next.raw === '('
    ) {
      violations.push(`INV-7 violation in ${rel}:${tok.line}: Function() constructor is forbidden`);
      continue;
    }

    if (!isScript && tok.type === 'identifier' && (tok.value === 'require' || tok.value === 'createRequire')) {
      const isCall = next && next.type === 'punctuator' && next.raw === '(';
      if (
        isCall &&
        (!tok.isPropertyName ||
          (prev2 && prev2.type === 'identifier' && (GLOBAL_RECEIVERS.has(prev2.value) || prev2.value === 'module' || prev2.value === 'Module')))
      ) {
        violations.push(`INV-1/INV-7 violation in ${rel}:${tok.line}: CommonJS require/createRequire is forbidden`);
        continue;
      }
    }
  }

  return violations;
}

function verifyZeroExternalDependencies() {
  const before = totalFailures;
  const pkgFiles = [path.join(ROOT_DIR, 'package.json')];
  const packagesDir = path.join(ROOT_DIR, 'packages');
  if (fs.existsSync(packagesDir)) {
    for (const entry of fs.readdirSync(packagesDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const pkgPath = path.join(packagesDir, entry.name, 'package.json');
      if (fs.existsSync(pkgPath)) {
        pkgFiles.push(pkgPath);
      }
    }
  }

  let checked = 0;
  for (const pkgPath of pkgFiles) {
    const rel = path.relative(ROOT_DIR, pkgPath);
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    checked += 1;

    for (const section of FORBIDDEN_DEP_SECTIONS) {
      const value = pkg[section];
      if (value !== undefined && (typeof value !== 'object' || value === null || Object.keys(value).length > 0)) {
        fail(`INV-1 violation in ${rel}: "${section}" must be empty ({}), found ${JSON.stringify(value)}`);
      }
    }
  }

  if (totalFailures === before) {
    pass(`INV-1 zero external dependencies verified across ${checked} package.json file(s)`);
  }
}

function verifyStaticSourceInvariants() {
  const before = totalFailures;
  const files = [
    ...walkSourceFiles(path.join(ROOT_DIR, 'packages')),
    ...walkSourceFiles(path.join(ROOT_DIR, 'scripts')),
  ];

  let checkedFiles = 0;
  let checkedDistFiles = 0;
  for (const file of files) {
    const rel = path.relative(ROOT_DIR, file);
    const isTest = rel.includes(`${path.sep}test${path.sep}`) || rel.endsWith('.test.ts');
    const isScript = rel.startsWith(`scripts${path.sep}`);
    const isSelfChecker = rel === path.join('scripts', 'build-worker.mjs');
    const isDist = rel.includes(`${path.sep}dist${path.sep}`);
    const content = fs.readFileSync(file, 'utf8');
    checkedFiles += 1;
    if (isDist) checkedDistFiles += 1;

    const violations = analyzeSourceInvariants(content, rel, { isTest, isScript, isSelfChecker });
    for (const v of violations) {
      fail(v);
    }
  }

  if (totalFailures === before) {
    pass(
      `Static import & INV-7 containment checks verified across ${checkedFiles} source, dist (${checkedDistFiles}) & script file(s)`,
    );
  }
}

async function verifyModuleImports() {
  const before = totalFailures;
  const candidates = [
    'packages/core/src/index.ts',
    'packages/cli/src/index.ts',
    'packages/worker/src/index.ts',
    'packages/mcp/src/index.ts',
    'packages/action/src/index.ts',
    'packages/cli/dist/index.mjs',
    'packages/mcp/dist/server.mjs',
    'packages/action/dist/index.mjs',
  ];

  let loaded = 0;
  for (const rel of candidates) {
    const full = path.join(ROOT_DIR, rel);
    if (!fs.existsSync(full)) {
      console.log(`[SKIP] ${rel} (not present yet)`);
      continue;
    }
    try {
      await import(pathToFileURL(full).href);
      loaded += 1;
      pass(`Module verified: ${rel}`);
    } catch (err) {
      fail(`Failed to load ${rel}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (loaded === 0) {
    fail('No workspace entrypoints were verified');
  } else if (totalFailures === before) {
    pass(`All ${loaded} workspace entrypoints loaded cleanly`);
  }
}

function findWranglerBinary() {
  const pathDirs = (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const bin = path.join(dir, process.platform === 'win32' ? 'wrangler.cmd' : 'wrangler');
    try {
      fs.accessSync(bin, fs.constants.X_OK);
      return bin;
    } catch {
      continue;
    }
  }
  return null;
}

function verifyWranglerConfig() {
  const before = totalFailures;
  const wranglerPath = path.join(ROOT_DIR, 'wrangler.toml');
  if (!fs.existsSync(wranglerPath)) {
    fail('Missing wrangler.toml at repository root');
    return;
  }
  const toml = fs.readFileSync(wranglerPath, 'utf8');
  if (!/main\s*=\s*"packages\/worker\/src\/index\.ts"/.test(toml)) {
    fail('wrangler.toml must point main = "packages/worker/src/index.ts"');
  }
  if (!/\[\[d1_databases\]\][\s\S]*?binding\s*=\s*"DB"/.test(toml)) {
    fail('wrangler.toml missing [[d1_databases]] binding = "DB"');
  }
  if (!/\[\[r2_buckets\]\][\s\S]*?binding\s*=\s*"ARTIFACTS"/.test(toml)) {
    fail('wrangler.toml missing [[r2_buckets]] binding = "ARTIFACTS"');
  }

  const activeToml = toml
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
  if (activeToml.includes('00000000-0000-0000-0000-000000000000')) {
    console.log('[INFO] wrangler.toml still has placeholder D1 database_id (deploy.sh blocks production deploy until replaced)');
  }
  if (/https:\/\/buy\.polar\.sh\/(?:placeholder-|replace-with-)/.test(activeToml)) {
    console.log('[INFO] wrangler.toml still has placeholder Polar checkout URLs (deploy.sh blocks production deploy until replaced)');
  }

  if (totalFailures === before) {
    pass('wrangler.toml entrypoint & D1/R2 bindings verified');
  }

  const wranglerBin = findWranglerBinary();
  if (!wranglerBin) {
    console.log('[SKIP] wrangler binary not installed locally — skipping wrangler deploy --dry-run.');
    return;
  }

  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-wrangler-dryrun-'));
  try {
    execFileSync(wranglerBin, ['deploy', '--dry-run', '--outdir', tmpOut], {
      cwd: ROOT_DIR,
      stdio: 'pipe',
      timeout: 30_000,
    });
    const bundleFiles = fs.readdirSync(tmpOut);
    for (const bf of bundleFiles) {
      if (bf.endsWith('.js') || bf.endsWith('.mjs')) {
        const content = fs.readFileSync(path.join(tmpOut, bf), 'utf8');
        if (content.includes('node:sqlite') || content.includes('node-sqlite-adapter')) {
          fail(`Wrangler bundle ${bf} leaked node:sqlite / node-sqlite-adapter!`);
        }
      }
    }
    if (totalFailures === before) {
      pass('wrangler deploy --dry-run succeeded with zero node:sqlite leaks');
    }
  } catch (err) {
    fail(`wrangler deploy --dry-run failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
}

async function main() {
  console.log('==> NHI-as-Code zero-dependency build & invariant check');
  verifyZeroExternalDependencies();
  verifyStaticSourceInvariants();
  await verifyModuleImports();
  verifyWranglerConfig();

  if (totalFailures > 0 || (process.exitCode && process.exitCode !== 0)) {
    console.error(`==> Build verification FAILED (${totalFailures} error(s)).`);
    process.exit(1);
  }
  console.log('==> Build verification PASSED (zero external dependencies, dist & Worker verified).');
}

function isDirectExecution() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(entry);
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  main().catch((err) => {
    console.error('Build check crashed:', err);
    process.exit(1);
  });
}
