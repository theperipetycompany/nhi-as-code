#!/usr/bin/env node
/**
 * Zero-dependency pure-ESM (.mjs) distribution builder for publishable NHI-as-Code packages.
 *
 * Uses Node.js 22+'s built-in `node:module` `stripTypeScriptTypes()` to compile
 * `packages/core/src/*.ts` and each publishable package (`cli`, `mcp`, `action`)
 * into self-contained pure `.mjs` under `<package>/dist/` with vendored `dist/core/*.mjs`.
 *
 * The resulting `dist/*.mjs` files:
 * - Contain ZERO TypeScript syntax (run inside `node_modules/` on Node >= 22.0.0 & Node 24
 *   without `--experimental-strip-types`).
 * - Contain ZERO external dependencies (`dependencies: {}`).
 * - Have executable (`0o755`) permissions on CLI / MCP / Action entrypoints.
 *
 * Usage:
 *   node scripts/build-dist.mjs
 */

import fs from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { tokenizeJsTs } from './js-lexer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CORE_SRC_DIR = path.join(ROOT_DIR, 'packages', 'core', 'src');

const TARGET_PACKAGES = [
  {
    name: 'cli',
    srcDir: path.join(ROOT_DIR, 'packages', 'cli', 'src'),
    distDir: path.join(ROOT_DIR, 'packages', 'cli', 'dist'),
    executables: ['bin.mjs'],
  },
  {
    name: 'mcp',
    srcDir: path.join(ROOT_DIR, 'packages', 'mcp', 'src'),
    distDir: path.join(ROOT_DIR, 'packages', 'mcp', 'dist'),
    executables: ['index.mjs'],
  },
  {
    name: 'action',
    srcDir: path.join(ROOT_DIR, 'packages', 'action', 'src'),
    distDir: path.join(ROOT_DIR, 'packages', 'action', 'dist'),
    executables: ['index.mjs'],
  },
];

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'dist') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile() && /\.(?:ts|mjs)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

export function rewriteSpecifier(specifier, depthFromPkgSrc, isCoreFile) {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
    return specifier;
  }

  let updated = specifier;
  if (!isCoreFile) {
    // Rewrite `../../core/src/...` (at depth 0) or `../../../core/src/...` (at depth 1), etc.
    const expectedCorePrefix = `${'../'.repeat(depthFromPkgSrc + 2)}core/src/`;
    if (updated.startsWith(expectedCorePrefix)) {
      const rest = updated.slice(expectedCorePrefix.length);
      const localCorePrefix = depthFromPkgSrc === 0 ? './core/' : `${'../'.repeat(depthFromPkgSrc)}core/`;
      updated = `${localCorePrefix}${rest}`;
    }
  }

  if (updated.endsWith('.ts')) {
    updated = `${updated.slice(0, -3)}.mjs`;
  }
  return updated;
}

const NON_IMPORT_EXPORT_CLAUSE_KEYWORDS = new Set([
  'function',
  'class',
  'const',
  'let',
  'var',
  'default',
  'async',
  'interface',
  'enum',
  'namespace',
  'declare',
  'abstract',
]);

/**
 * Lexer-aware relative import/export/dynamic-import specifier rewriter (SEC-45).
 * Skips comments, regex literals, template chunks, and ordinary string literals so
 * non-module text such as `"from './foo.ts'"` or `/from '\.\/foo\.ts'/` is NEVER corrupted.
 */
export function rewriteImportsInJs(jsCode, depthFromPkgSrc, isCoreFile) {
  const tokens = tokenizeJsTs(jsCode).filter((t) => t.type !== 'comment');
  const len = tokens.length;
  const edits = [];

  const maybeQueueEdit = (strTok) => {
    if (!strTok || strTok.type !== 'string') return;
    const rawInner = strTok.raw.slice(1, -1);
    const rewritten = rewriteSpecifier(rawInner, depthFromPkgSrc, isCoreFile);
    if (rewritten !== rawInner) {
      edits.push({
        start: strTok.start,
        end: strTok.end,
        text: `${strTok.quote}${rewritten}${strTok.quote}`,
      });
    }
  };

  for (let i = 0; i < len; i++) {
    const tok = tokens[i];
    if (tok.type !== 'identifier' || tok.isPropertyName) continue;
    const next = i + 1 < len ? tokens[i + 1] : null;

    if (tok.value === 'import') {
      // Dynamic import('...')
      if (next && next.type === 'punctuator' && next.raw === '(') {
        const argTok = i + 2 < len ? tokens[i + 2] : null;
        const afterArg = i + 3 < len ? tokens[i + 3] : null;
        if (
          argTok &&
          argTok.type === 'string' &&
          afterArg &&
          afterArg.type === 'punctuator' &&
          (afterArg.raw === ')' || afterArg.raw === ',')
        ) {
          maybeQueueEdit(argTok);
        }
        continue;
      }

      // Skip `import.meta`
      if (next && next.type === 'punctuator' && next.raw === '.') {
        continue;
      }

      // Side-effect `import '...'`
      if (next && next.type === 'string') {
        maybeQueueEdit(next);
        continue;
      }

      // Static `import ... from '...'`
      let j = i + 1;
      let braceDepth = 0;
      while (j < len) {
        const cur = tokens[j];
        if (cur.type === 'punctuator') {
          if (cur.raw === '{') braceDepth += 1;
          else if (cur.raw === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (braceDepth === 0 && (cur.raw === ';' || cur.raw === '=' || cur.raw === '(')) break;
        } else if (braceDepth === 0 && cur.type === 'identifier' && !cur.isPropertyName) {
          if (cur.value === 'from' && j + 1 < len && tokens[j + 1].type === 'string') {
            maybeQueueEdit(tokens[j + 1]);
            break;
          }
          if (NON_IMPORT_EXPORT_CLAUSE_KEYWORDS.has(cur.value)) break;
        }
        j += 1;
      }
      continue;
    }

    if (tok.value === 'export') {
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
      if (!firstClause || firstClause.type !== 'punctuator' || (firstClause.raw !== '*' && firstClause.raw !== '{')) {
        continue;
      }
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
          maybeQueueEdit(tokens[j + 1]);
          break;
        }
        j += 1;
      }
    }
  }

  if (edits.length === 0) return jsCode;
  edits.sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    out += jsCode.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
  }
  out += jsCode.slice(cursor);
  return out;
}

function transpileFileToMjs(filePath, depthFromPkgSrc, isCoreFile) {
  const raw = fs.readFileSync(filePath, 'utf8');
  let shebang = '';
  let body = raw;
  if (raw.startsWith('#!')) {
    const nlIdx = raw.indexOf('\n');
    if (nlIdx !== -1) {
      shebang = raw.slice(0, nlIdx + 1);
      body = raw.slice(nlIdx + 1);
    }
  }

  let jsBody;
  if (filePath.endsWith('.ts')) {
    jsBody = stripTypeScriptTypes(body, { mode: 'strip' });
  } else {
    jsBody = body;
  }

  const rewritten = rewriteImportsInJs(jsBody, depthFromPkgSrc, isCoreFile);
  return `${shebang}${rewritten}`;
}

function buildCoreModules() {
  if (!fs.existsSync(CORE_SRC_DIR)) {
    throw new Error(`Core source directory not found: ${CORE_SRC_DIR}`);
  }
  const coreFiles = walkFiles(CORE_SRC_DIR).filter((f) => f.endsWith('.ts'));
  const compiled = [];
  for (const file of coreFiles) {
    const rel = path.relative(CORE_SRC_DIR, file);
    const outRel = rel.replace(/\.ts$/, '.mjs');
    const code = transpileFileToMjs(file, 0, true);
    compiled.push({ outRel, code });
  }
  return compiled;
}

function buildPackage(pkg, compiledCore) {
  if (!fs.existsSync(pkg.srcDir)) {
    console.log(`[SKIP] packages/${pkg.name}/src not found`);
    return 0;
  }

  fs.rmSync(pkg.distDir, { recursive: true, force: true });
  fs.mkdirSync(pkg.distDir, { recursive: true });

  // 1. Vendor compiled core/*.mjs inside dist/core/
  const vendoredCoreDir = path.join(pkg.distDir, 'core');
  fs.mkdirSync(vendoredCoreDir, { recursive: true });
  let count = 0;
  for (const coreMod of compiledCore) {
    const dest = path.join(vendoredCoreDir, coreMod.outRel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, coreMod.code, 'utf8');
    count += 1;
  }

  // 2. Compile package src/**/*.ts and copy/rewrite src/**/*.mjs
  const srcFiles = walkFiles(pkg.srcDir);
  for (const file of srcFiles) {
    const rel = path.relative(pkg.srcDir, file);
    const depth = rel.split(path.sep).length - 1;
    const outRel = rel.replace(/\.ts$/, '.mjs');
    const dest = path.join(pkg.distDir, outRel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const code = transpileFileToMjs(file, depth, false);
    fs.writeFileSync(dest, code, 'utf8');
    count += 1;
  }

  // 3. Ensure executable bits on configured entrypoints
  for (const execRel of pkg.executables) {
    const execPath = path.join(pkg.distDir, execRel);
    if (fs.existsSync(execPath)) {
      const content = fs.readFileSync(execPath, 'utf8');
      if (!content.startsWith('#!/usr/bin/env node\n')) {
        fs.writeFileSync(execPath, `#!/usr/bin/env node\n${content}`, 'utf8');
      }
      fs.chmodSync(execPath, 0o755);
    }
  }

  // 4. Verify zero .ts files landed in dist/
  const emitted = walkFiles(pkg.distDir);
  const strayTs = emitted.filter((f) => f.endsWith('.ts'));
  if (strayTs.length > 0) {
    throw new Error(`Stray .ts files found in ${pkg.distDir}: ${strayTs.join(', ')}`);
  }

  console.log(`[PASS] Built packages/${pkg.name}/dist (${count} pure .mjs modules, vendored core)`);
  return count;
}

function main() {
  if (typeof stripTypeScriptTypes !== 'function') {
    throw new Error('Node.js >= 22.13 with module.stripTypeScriptTypes() is required to run build-dist.mjs');
  }
  console.log('==> Building self-contained zero-dependency .mjs distributions...');
  const compiledCore = buildCoreModules();
  let total = 0;
  for (const pkg of TARGET_PACKAGES) {
    total += buildPackage(pkg, compiledCore);
  }
  console.log(`==> build-dist complete (${total} .mjs files emitted across ${TARGET_PACKAGES.length} packages).`);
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
  main();
}
