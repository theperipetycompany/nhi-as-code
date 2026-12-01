/**
 * NHI-as-Code Zero-Dependency Local-First CLI Implementation (`nhi-audit` / `npx @nhiascode/cli`).
 *
 * Commands:
 *   demo         Instant offline GhostAction Blast-Radius Score demo
 *   scan [dir]   Scan local repo and/or read-only cloud/SaaS providers
 *   fix-preview  Generate non-destructive OIDC, GitHub App & SHA-pinning previews
 *   offboard     Generate prioritized employee NHI offboarding playbook
 *   verify       Offline Ed25519 + SHA-256 verification of signed evidence bundles
 *
 * SECURITY INVARIANTS (INV-1..INV-7, CR-16, CR-54, CR-80, CR-81, L-05..L-07):
 * - Zero external dependencies, zero shell execution (`exec`/`spawn` prohibited).
 * - Strict per-command boolean/value flag registries: unknown flags and missing flag values
 *   fail closed with exit code 1 (CI gates like `--fail-on` can NEVER fail open!).
 * - All stdout/stderr and file outputs pass through `redactSecrets()`.
 * - Local repo scanning enforces `realpathSync` containment, pre-open FIFO rejection & caps.
 * - Digest uploads enforce HTTPS-only via core `validateOutboundUrl` and `assertZeroRawSecrets()`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_NHI_KINDS,
  ALL_PROVIDERS,
  assertNoPrototypePollution,
  assertZeroRawSecrets,
  buildSarifReport,
  detonationFindingsToWorkflowFindings,
  evaluatePolicies,
  generateActionPinningPatch,
  generateAwsOidcMigration,
  generateGitHubAppTokenMigration,
  generateOffboardingPlaybook,
  randomHex,
  redactSecrets,
  verifyEvidenceBundle,
} from '../../core/src/index.ts';
import type {
  DetonationReport,
  EvidenceBundle,
  MigrationPatch,
  NhiRecord,
  PolicyConfig,
  ProviderId,
  Severity,
  WorkflowFinding,
} from '../../core/src/index.ts';
import { createDemoDataset } from './demo-data.ts';
import { runLocalDetonationDrill } from './detonation-runner.ts';
import { buildSanitizedDigest, uploadDigest } from './digest-uploader.ts';
import {
  formatOffboardTerminal,
  formatPatchesPreview,
  formatReport,
  sanitizeTerminalText,
} from './formatters.ts';
import type { OutputFormat } from './formatters.ts';
import {
  assertNoNullBytes,
  collectAnthropicIdentities,
  collectAwsIamIdentities,
  collectCloudflareIdentities,
  collectGitHubIdentities,
  collectGoogleWorkspaceIdentities,
  collectOpenAiIdentities,
  collectStripeIdentities,
  isStrictlyContained,
  readBoundedFileNoFollow,
  resolveContainedWritePath,
  scanLocalRepository,
} from './providers/index.ts';
import type { FetchLike } from './providers/index.ts';

export const CLI_VERSION = '1.1.0';

/**
 * Deterministic AX semantic exit codes for coding agents & CI pipelines.
 */
export const EXIT_CODES = {
  OK: 0,
  FINDING_OR_ERROR: 1,
  USAGE: 2,
  NOT_FOUND: 3,
  AUTH_OR_PREFLIGHT: 4,
  POLICY_CONFLICT: 5,
  DRY_RUN_PASS: 10,
} as const;

export class CliUsageError extends Error {
  readonly exitCode = EXIT_CODES.USAGE;
  readonly code = 'USAGE_ERROR';
  readonly hint: string;
  constructor(message: string, hint = 'Run "npx @nhiascode/cli --help" for valid commands and flags.') {
    super(message);
    this.name = 'CliUsageError';
    this.hint = hint;
  }
}

export class CliNotFoundError extends Error {
  readonly exitCode = EXIT_CODES.NOT_FOUND;
  readonly code = 'NOT_FOUND';
  readonly hint: string;
  constructor(message: string, hint = 'Verify the target directory or file path exists and retry.') {
    super(message);
    this.name = 'CliNotFoundError';
    this.hint = hint;
  }
}

export class CliAuthPreflightError extends Error {
  readonly exitCode = EXIT_CODES.AUTH_OR_PREFLIGHT;
  readonly code = 'AUTH_OR_PREFLIGHT_ABORT';
  readonly hint: string;
  constructor(message: string, hint = 'Unset live credentials for zero-secret drills or supply a valid API key.') {
    super(message);
    this.name = 'CliAuthPreflightError';
    this.hint = hint;
  }
}

const MAX_CONFIG_FILE_BYTES = 1 * 1024 * 1024; // 1 MiB
const MAX_DATA_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB

const VALID_PROVIDERS = new Set<string>([
  'github',
  'aws_iam',
  'cloudflare',
  'stripe',
  'openai',
  'anthropic',
  'google_workspace',
]);

const VALID_FORMATS = new Set<string>(['terminal', 'json', 'sarif', 'markdown']);

const FAIL_ON_RANK: Readonly<Record<'critical' | 'high' | 'medium', number>> = {
  critical: 3,
  high: 2,
  medium: 1,
};

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 3,
  high: 2,
  medium: 1,
  low: 0,
  info: 0,
};

export interface CliIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly cwd: string;
  readonly fetchImpl?: FetchLike;
  readonly noColor?: boolean;
  readonly isTty?: boolean;
  readonly now?: Date;
}

function defaultIo(): CliIo {
  return {
    stdout: (chunk: string) => {
      process.stdout.write(chunk);
    },
    stderr: (chunk: string) => {
      process.stderr.write(chunk);
    },
    env: process.env,
    cwd: process.cwd(),
    isTty: Boolean(process.stdout.isTTY),
  };
}

export interface ParsedArgs {
  readonly command: string;
  readonly positionals: readonly string[];
  readonly flags: ReadonlyMap<string, string | boolean>;
}

interface CommandFlagSchema {
  readonly booleanFlags: ReadonlySet<string>;
  readonly valueFlags: ReadonlySet<string>;
}

const GLOBAL_BOOLEAN_FLAGS = new Set<string>([
  'help',
  'version',
  'no-color',
  'json',
  'yes',
  'no-interactive',
  'dry-run',
]);

const DETONATE_SCHEMA: CommandFlagSchema = {
  booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'allow-readonly-github-token']),
  valueFlags: new Set(['repo', 'format', 'out', 'fail-on', 'sweeps']),
};

const COMMAND_SCHEMAS: Readonly<Record<string, CommandFlagSchema>> = {
  '': {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set(),
  },
  help: {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set(),
  },
  demo: {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set(['format', 'out']),
  },
  scan: {
    booleanFlags: new Set([...GLOBAL_BOOLEAN_FLAGS, 'allow-insecure-localhost']),
    valueFlags: new Set([
      'repo',
      'providers',
      'offboarded',
      'policy',
      'format',
      'out',
      'upload-digest',
      'api-key-env',
      'org',
      'fail-on',
    ]),
  },
  detonate: DETONATE_SCHEMA,
  drill: DETONATE_SCHEMA,
  'fix-preview': {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set([
      'repo',
      'org',
      'repo-name',
      'branch',
      'environment',
      'aws-account',
      'aws-role',
      'aws-region',
      'app-id-var',
      'private-key-var',
      'replaced-secret',
      'write-dir',
      'format',
    ]),
  },
  offboard: {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set(['owner', 'inventory', 'org', 'format', 'out']),
  },
  verify: {
    booleanFlags: GLOBAL_BOOLEAN_FLAGS,
    valueFlags: new Set(['bundle', 'pubkey', 'format']),
  },
};

/**
 * Strict, fail-closed CLI argument parser (CR-16).
 * Rejects unknown flags, unexpected values on boolean flags, and missing values on value flags
 * so CI gates (like `--fail-on`) can NEVER silently fail open.
 */
export function parseArgv(argv: readonly string[]): ParsedArgs {
  // Determine subcommand from first non-flag token (unless preceded by `--`)
  let command = '';
  let commandIdx = -1;
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i]!;
    if (tok === '--') break;
    if (!tok.startsWith('-')) {
      command = tok;
      commandIdx = i;
      break;
    }
    // Check if global flag before command
    if (
      tok === '-h' ||
      tok === '--help' ||
      tok === '-v' ||
      tok === '--version' ||
      tok === '--no-color' ||
      tok === '--json' ||
      tok === '--yes' ||
      tok === '--no-interactive' ||
      tok === '--dry-run'
    ) {
      continue;
    }
    break;
  }

  const schema = COMMAND_SCHEMAS[command];
  if (command && !schema) {
    // Unknown command — still parse global flags cleanly so caller prints Unknown command
    const flags = new Map<string, string | boolean>();
    if (argv.includes('--help') || argv.includes('-h')) flags.set('help', true);
    return { command, positionals: [], flags };
  }

  const activeSchema = schema ?? COMMAND_SCHEMAS['']!;
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  let i = 0;
  while (i < argv.length) {
    const token = argv[i]!;
    if (i === commandIdx) {
      i += 1;
      continue;
    }

    if (token === '--') {
      for (let j = i + 1; j < argv.length; j++) {
        positionals.push(argv[j]!);
      }
      break;
    }

    if (token === '-h') {
      flags.set('help', true);
      i += 1;
      continue;
    }
    if (token === '-v') {
      flags.set('version', true);
      i += 1;
      continue;
    }

    if (token.startsWith('--')) {
      const stripped = token.slice(2);
      const eqIdx = stripped.indexOf('=');
      const key = eqIdx !== -1 ? stripped.slice(0, eqIdx) : stripped;
      const inlineVal = eqIdx !== -1 ? stripped.slice(eqIdx + 1) : undefined;

      if (activeSchema.booleanFlags.has(key)) {
        if (inlineVal !== undefined) {
          const lower = inlineVal.toLowerCase();
          if (lower === 'true' || lower === '1') {
            flags.set(key, true);
          } else if (lower === 'false' || lower === '0') {
            flags.set(key, false);
          } else {
            throw new CliUsageError(`Invalid boolean value "${inlineVal}" for flag "--${key}"`);
          }
        } else {
          flags.set(key, true);
        }
        i += 1;
        continue;
      }

      if (activeSchema.valueFlags.has(key)) {
        if (inlineVal !== undefined) {
          flags.set(key, inlineVal);
          i += 1;
          continue;
        }
        const next = argv[i + 1];
        if (next === undefined || (next.startsWith('-') && next !== '-')) {
          throw new CliUsageError(`Missing required value for flag "--${key}"`);
        }
        flags.set(key, next);
        i += 2;
        continue;
      }

      throw new CliUsageError(
        `Unknown flag "--${key}"${command ? ` for command "${command}"` : ''}. Run "nhi-audit --help" for valid options.`,
      );
    }

    if (token.startsWith('-') && token.length > 1) {
      throw new CliUsageError(
        `Unknown flag "${token}"${command ? ` for command "${command}"` : ''}. Run "nhi-audit --help" for valid options.`,
      );
    }

    positionals.push(token);
    i += 1;
  }

  return {
    command,
    positionals,
    flags,
  };
}

function getStringFlag(flags: ReadonlyMap<string, string | boolean>, name: string): string | undefined {
  const val = flags.get(name);
  return typeof val === 'string' ? val : undefined;
}

function getBoolFlag(flags: ReadonlyMap<string, string | boolean>, name: string): boolean {
  const val = flags.get(name);
  return val === true || val === 'true' || val === '1';
}

function validateOrgSlug(orgSlug: string): string {
  if (typeof orgSlug !== 'string' || orgSlug.length === 0 || orgSlug.length > 128) {
    throw new Error('Invalid --org value: must be between 1 and 128 characters');
  }
  if (/[\u0000-\u001F\u007F-\u009F]/.test(orgSlug)) {
    throw new Error('Invalid --org value: control characters and newlines are forbidden');
  }
  return orgSlug;
}

function readBoundedRegularFile(filePath: string, cwd: string, maxBytes: number): string {
  assertNoNullBytes(filePath, 'filePath');
  const resolved = path.isAbsolute(filePath) ? filePath : path.resolve(cwd, filePath);
  let realPath: string;
  try {
    realPath = fs.realpathSync(resolved);
  } catch {
    throw new CliNotFoundError(`File not found: ${filePath}`);
  }
  const content = readBoundedFileNoFollow(realPath, maxBytes);
  if (content === null) {
    throw new Error(`File "${filePath}" exceeds maximum allowed size (> ${maxBytes} bytes)`);
  }
  return content;
}

/**
 * Symlink-safe, TOCTOU-hardened file write using `lstatSync` check +
 * `O_NOFOLLOW | O_NONBLOCK` (without `O_TRUNC`), post-open `fstatSync(fd).isFile()`,
 * and explicit `ftruncateSync(fd, 0)` before writing (SEC-27).
 */
function writeFileNoFollow(targetPath: string, content: string): void {
  try {
    const existing = fs.lstatSync(targetPath);
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink: ${targetPath}`);
    }
    if (!existing.isFile()) {
      throw new Error(`Refusing to write to non-regular file: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
      throw err;
    }
  }

  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);
  const fd = fs.openSync(targetPath, openFlags, 0o600);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`Refusing to write to non-regular file: ${targetPath}`);
    }
    fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Walks and creates every directory segment from `canonicalBase` to `targetDir`
 * using `fs.lstatSync` per segment, rejecting any symlink or non-directory (SEC-27).
 */
function ensureDirSegmentsNoSymlink(canonicalBase: string, targetDir: string, label: string): string {
  const base = fs.realpathSync(canonicalBase);
  const normalizedTarget = path.resolve(targetDir);
  if (!isStrictlyContained(base, normalizedTarget)) {
    throw new Error(`Refusing ${label} path escaping containment directory: ${targetDir}`);
  }
  const rel = path.relative(base, normalizedTarget);
  if (!rel) return base;

  let current = base;
  for (const seg of rel.split(path.sep)) {
    if (!seg || seg === '.' || seg === '..' || seg.includes('\0')) {
      throw new Error(`Invalid directory segment in ${label}`);
    }
    current = path.join(current, seg);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        fs.mkdirSync(current, { mode: 0o755 });
        continue;
      }
      throw err;
    }
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to traverse symlink directory "${seg}" in ${label}`);
    }
    if (!stat.isDirectory()) {
      throw new Error(`Refusing to traverse non-directory "${seg}" in ${label}`);
    }
  }
  return current;
}

/**
 * Resolves and safely creates a directory for `--out` parent or `--write-dir` (SEC-27).
 * Relative paths (and absolute paths within `cwd`) are walked segment-by-segment from
 * `fs.realpathSync(cwd)` via `fs.lstatSync`, rejecting any symlink or traversal escape.
 */
function ensureSafeTargetDirectory(
  rawDirPath: string,
  isRelativeInput: boolean,
  cwd: string,
  label: string,
): string {
  const canonicalCwd = fs.realpathSync(cwd);
  if (isRelativeInput) {
    const targetDir = path.resolve(canonicalCwd, rawDirPath);
    return ensureDirSegmentsNoSymlink(canonicalCwd, targetDir, label);
  }

  const normalizedAbs = path.resolve(rawDirPath);
  const resolvedCwd = path.resolve(cwd);
  if (isStrictlyContained(canonicalCwd, normalizedAbs)) {
    return ensureDirSegmentsNoSymlink(canonicalCwd, normalizedAbs, label);
  }
  if (isStrictlyContained(resolvedCwd, normalizedAbs)) {
    const relFromCwd = path.relative(resolvedCwd, normalizedAbs);
    const mapped = relFromCwd ? path.resolve(canonicalCwd, relFromCwd) : canonicalCwd;
    return ensureDirSegmentsNoSymlink(canonicalCwd, mapped, label);
  }

  // Explicit absolute path outside cwd: locate deepest existing ancestor, reject symlinks,
  // and create missing tail segments one by one without blind recursive mkdir across symlinks.
  const missingSegments: string[] = [];
  let probe = normalizedAbs;
  while (true) {
    try {
      const st = fs.lstatSync(probe);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to traverse symlink directory "${path.basename(probe) || probe}" in ${label}`);
      }
      if (!st.isDirectory()) {
        throw new Error(`Refusing to traverse non-directory "${path.basename(probe) || probe}" in ${label}`);
      }
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
      const parent = path.dirname(probe);
      if (parent === probe) {
        throw new Error(`Parent directory does not exist for ${label}`);
      }
      missingSegments.unshift(path.basename(probe));
      probe = parent;
    }
  }

  let current = fs.realpathSync(probe);
  for (const seg of missingSegments) {
    if (!seg || seg === '.' || seg === '..' || seg.includes('\0')) {
      throw new Error(`Invalid directory segment in ${label}`);
    }
    current = path.join(current, seg);
    try {
      const st = fs.lstatSync(current);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing to traverse symlink or non-directory "${seg}" in ${label}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        fs.mkdirSync(current, { mode: 0o755 });
      } else {
        throw err;
      }
    }
  }
  return current;
}

function writeSafeOutputFile(outPath: string, content: string, cwd: string): string {
  assertNoNullBytes(outPath, 'out');
  const isRelative = !path.isAbsolute(outPath);
  let canonicalParent: string;
  let fileName: string;

  if (isRelative) {
    const canonicalCwd = fs.realpathSync(cwd);
    const resolved = path.resolve(canonicalCwd, outPath);
    if (!isStrictlyContained(canonicalCwd, resolved) || resolved === canonicalCwd) {
      throw new Error(`Refusing --out path escaping working directory: ${outPath}`);
    }
    canonicalParent = ensureDirSegmentsNoSymlink(canonicalCwd, path.dirname(resolved), '--out');
    fileName = path.basename(resolved);
  } else {
    const resolved = path.resolve(outPath);
    canonicalParent = ensureSafeTargetDirectory(path.dirname(resolved), false, cwd, '--out');
    fileName = path.basename(resolved);
  }

  const safeTarget = resolveContainedWritePath(canonicalParent, fileName);
  const scrubbed = redactSecrets(content);
  writeFileNoFollow(safeTarget, scrubbed);
  return safeTarget;
}

function parseFormat(raw: string | undefined, defaultFmt: OutputFormat = 'terminal'): OutputFormat {
  if (!raw) return defaultFmt;
  const lower = raw.toLowerCase();
  if (!VALID_FORMATS.has(lower)) {
    throw new CliUsageError(`Unsupported --format "${raw}". Expected: terminal | json | sarif | markdown`);
  }
  return lower as OutputFormat;
}

function resolveDefaultFormat(parsed: ParsedArgs, io: CliIo): OutputFormat {
  if (getBoolFlag(parsed.flags, 'json')) return 'json';
  const explicit = getStringFlag(parsed.flags, 'format');
  if (explicit) return parseFormat(explicit, 'terminal');
  // AX Contract: auto-JSON when non-TTY (piped / coding agent invocation)
  return io.isTty === false ? 'json' : 'terminal';
}

function loadOffboardedList(filePath: string, cwd: string): string[] {
  const raw = readBoundedRegularFile(filePath, cwd, MAX_CONFIG_FILE_BYTES).trim();
  if (!raw) return [];
  if (raw.startsWith('[') || raw.startsWith('{')) {
    const parsed = JSON.parse(raw) as unknown;
    assertNoPrototypePollution(parsed);
    if (Array.isArray(parsed)) {
      return parsed.map((v) => String(v).trim()).filter(Boolean);
    }
    if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { offboardedOwners?: unknown }).offboardedOwners)) {
      return ((parsed as { offboardedOwners: unknown[] }).offboardedOwners).map((v) => String(v).trim()).filter(Boolean);
    }
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, '').trim())
    .filter((line) => line.length > 0);
}

function loadPolicyFile(filePath: string, cwd: string): Partial<PolicyConfig> {
  const raw = readBoundedRegularFile(filePath, cwd, MAX_CONFIG_FILE_BYTES);
  const parsed = JSON.parse(raw) as unknown;
  assertNoPrototypePollution(parsed);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Policy file "${filePath}" must contain a JSON object`);
  }
  return parsed as Partial<PolicyConfig>;
}

const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth'] as const;

function assertValidEd25519PublicJwk(candidate: unknown): JsonWebKey & { kid?: string } {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    throw new Error('Invalid Ed25519 public JWK structure');
  }
  assertNoPrototypePollution(candidate);
  const jwk = candidate as Record<string, unknown>;
  for (const privField of PRIVATE_JWK_FIELDS) {
    if (jwk[privField] !== undefined) {
      throw new Error(`Refusing private key material ("${privField}") in --pubkey; supply an Ed25519 public JWK only`);
    }
  }
  if (jwk['kty'] !== 'OKP' || jwk['crv'] !== 'Ed25519') {
    throw new Error('Public key JWK must have kty="OKP" and crv="Ed25519"');
  }
  if (typeof jwk['x'] !== 'string' || !/^[A-Za-z0-9_-]{42,44}$/.test(jwk['x'])) {
    throw new Error('Public key JWK "x" must be a valid base64url-encoded 32-byte Ed25519 public key');
  }
  return jwk as JsonWebKey & { kid?: string };
}

function loadPublicKeyJwk(pubkeyArg: string, bundleKeyId: string, cwd: string): JsonWebKey & { kid?: string } {
  const trimmed = pubkeyArg.trim();
  let rawJson: string;
  if (trimmed.startsWith('{')) {
    rawJson = trimmed;
  } else {
    rawJson = readBoundedRegularFile(trimmed, cwd, MAX_CONFIG_FILE_BYTES);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Failed to parse --pubkey JSON (expected Ed25519 JWK or JWKS object)');
  }

  assertNoPrototypePollution(parsed);

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid --pubkey JSON structure');
  }

  const obj = parsed as Record<string, unknown>;
  // Support JWKS (`{ keys: [...] }`) as served by `/.well-known/nhi-jwks.json`
  if (Array.isArray(obj['keys'])) {
    const edKeys = (obj['keys'] as Array<Record<string, unknown>>).filter(
      (k) => k && typeof k === 'object' && k['kty'] === 'OKP' && k['crv'] === 'Ed25519',
    );
    const hasAnyKid = edKeys.some((k) => typeof k['kid'] === 'string' && k['kid'].length > 0);

    if (bundleKeyId) {
      const exactMatches = edKeys.filter((k) => k['kid'] === bundleKeyId);
      if (exactMatches.length > 1) {
        throw new Error(`Ambiguous JWKS: multiple Ed25519 keys found for kid "${bundleKeyId}"`);
      }
      if (exactMatches.length === 1) {
        return assertValidEd25519PublicJwk(exactMatches[0]);
      }
      // Fail closed whenever JWKS declares kid values or has != 1 keyless Ed25519 key
      if (!hasAnyKid && edKeys.length === 1) {
        return assertValidEd25519PublicJwk(edKeys[0]);
      }
      throw new Error(`No Ed25519 public key found in JWKS matching kid "${bundleKeyId}"`);
    }

    if (edKeys.length === 1) {
      return assertValidEd25519PublicJwk(edKeys[0]);
    }
    throw new Error('Ambiguous JWKS: expected a single Ed25519 public key when bundle keyId is empty');
  }

  return assertValidEd25519PublicJwk(obj);
}

export function renderHelpText(): string {
  return [
    `nhi-audit v${CLI_VERSION} (@nhiascode/cli) — Zero-dependency Non-Human Identity (NHI) & GhostAction Audit CLI`,
    '',
    'Usage:',
    '  npx @nhiascode/cli <command> [options]',
    '  nhi-audit <command> [options]',
    '',
    'Global Options:',
    '  -h, --help                  Show this help message',
    '  -v, --version               Print CLI version',
    '  --json                      Force JSON output (also auto-enabled when stdout is non-TTY)',
    '  --yes, --no-interactive     Non-interactive mode for coding agents and CI',
    '  --dry-run                   Validate inputs/preflight without mutating state (exit 10 on clean dry-run)',
    '  --no-color                  Disable ANSI color output (also respects NO_COLOR env)',
    '',
    'Commands:',
    '  demo                        Run an instant offline GhostAction Blast-Radius Score demo (zero credentials)',
    '  scan [dir]                  Scan local repository (.github/workflows, *.tf, Dockerfile*) and/or cloud providers',
    '  detonate [dir] (alias drill) Run Agentic CI runtime canary/taint/egress detonation (3 oracles, 10 CVE probes)',
    '  fix-preview                 Generate non-destructive AWS OIDC, GitHub App token & SHA-pinning migration previews',
    '  offboard                    Generate prioritized employee NHI offboarding revocation playbook',
    '  verify <bundle.json>        Verify Ed25519 signature and canonical SHA-256 digest of a signed evidence bundle',
    '',
    'Detonate Options (nhi-audit detonate [dir] [options]):',
    '  --repo <dir>                Local repository directory to detonate (or pass [dir] positionally)',
    '  --sweeps <1-10>             Number of deterministic oracle replay sweeps (default: 1)',
    '  --format <fmt>              Output format: terminal | json | sarif | markdown (auto-JSON when non-TTY)',
    '  --fail-on <sev>             Exit code 1 if failed probes >= critical | high | medium | none (default: high)',
    '  --out <file>                Write formatted report to file instead of stdout',
    '  --allow-readonly-github-token Permit non-PAT read-only GITHUB_TOKEN during preflight gate',
    '',
    'Semantic Exit Codes:',
    '  0 = clean pass, 1 = findings/error, 2 = usage error, 3 = not found, 4 = auth/preflight secret abort, 5 = conflict, 10 = dry-run pass',
    '',
    'Demo Options:',
    '  --format <fmt>              Output format: terminal | json | sarif | markdown (default: terminal)',
    '  --out <file>                Write formatted report to file instead of stdout',
    '',
    'Scan Options (nhi-audit scan [dir] [options]):',
    '  --repo <dir>                Local repository directory to scan (or pass [dir] positionally)',
    '  --providers <csv>           Providers: github,aws_iam,cloudflare,stripe,openai,anthropic,google_workspace',
    '  --offboarded <file>         Newline or JSON list of offboarded employee emails/handles',
    '  --policy <file>             JSON policy config override file',
    '  --format <fmt>              Output format: terminal | json | sarif | markdown (default: terminal)',
    '  --out <file>                Write formatted output to file instead of stdout',
    '  --upload-digest <url>       Upload metadata-only digest to HTTPS control plane',
    '  --allow-insecure-localhost  Allow http://127.0.0.1 or http://localhost for local dev digest upload',
    '  --api-key-env <VAR>         Env var containing control-plane API key (default: NHI_API_KEY)',
    '  --org <slug>                Explicit organization slug/ID (omitted on upload when unset)',
    '  --fail-on <sev>             Exit code 1 if findings >= critical | high | medium',
    '',
    'Fix-Preview Options:',
    '  --repo <dir>                Optional repo to generate Action SHA-pinning previews',
    '  --org <gh-org>              GitHub organization login (default: acme-org)',
    '  --repo-name <gh-repo>       GitHub repository name (default: app-service)',
    '  --branch <branch>           Exact Git branch for OIDC sub claim (default: main)',
    '  --environment <env>         Exact GitHub environment for OIDC sub claim (overrides --branch)',
    '  --aws-account <12-digits>   AWS account ID (default: 123456789012)',
    '  --aws-role <name>           IAM role name (default: github-deploy)',
    '  --aws-region <region>       AWS region (default: us-east-1)',
    '  --app-id-var <SECRET_NAME>  GitHub secret name for App ID (default: APP_ID)',
    '  --private-key-var <SECRET>  GitHub secret name for App private key (default: NHI_GH_APP_PRIVATE_KEY)',
    '  --replaced-secret <SECRET>  Legacy static PAT secret name being replaced (default: GH_PAT)',
    '  --write-dir <dir>           Explicitly write preview files inside <dir> (never modifies existing repo)',
    '  --format <fmt>              Output format: terminal | json | markdown (default: terminal)',
    '',
    'Offboard Options:',
    '  --owner <email-or-handle>   Offboarded employee email or handle (required)',
    '  --inventory <file.json>     Path to NHI inventory JSON (required)',
    '  --org <slug>                Override organization slug/ID in playbook',
    '  --format <fmt>              Output format: terminal | json | markdown (default: terminal)',
    '  --out <file>                Write offboarding playbook to file instead of stdout',
    '',
    'Verify Options:',
    '  nhi-audit verify <evidence-bundle.json> --pubkey <path-or-jwk-json> [--format terminal|json]',
    '  --bundle <file.json>        Alternative flag form for the evidence bundle path (supports { bundle } envelope)',
    '  --pubkey <path-or-json>     Ed25519 public JWK or JWKS file/JSON (required)',
    '  --format <fmt>              Output format: terminal | json (default: terminal)',
    '',
    'Provider & Runtime Environment Variables (read-only, never transmitted):',
    '  AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_REGION',
    '  GITHUB_TOKEN (PAT or ghs_ App token), GITHUB_ORG, GITHUB_REPO, GITHUB_API_URL',
    '  CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID',
    '  STRIPE_API_KEY',
    '  OPENAI_ADMIN_KEY, ANTHROPIC_ADMIN_KEY',
    '  GOOGLE_ACCESS_TOKEN, GOOGLE_PROJECT_ID, GOOGLE_CUSTOMER_ID, GOOGLE_ADMIN_USER_KEY',
    '  NHI_API_KEY, NHI_FINGERPRINT_SALT (or FINGERPRINT_HMAC_SALT), NO_COLOR',
    '',
  ].join('\n');
}

async function handleDemo(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const format = resolveDefaultFormat(parsed, io);
  const outPath = getStringFlag(parsed.flags, 'out');
  const noColor = io.noColor || getBoolFlag(parsed.flags, 'no-color');
  const dryRun = getBoolFlag(parsed.flags, 'dry-run');

  const demo = createDemoDataset();
  // Defense-in-depth: guarantee demo dataset has zero raw secrets
  assertZeroRawSecrets(demo, 'demo-dataset');

  const report = evaluatePolicies({
    orgId: demo.orgId,
    identities: demo.identities,
    workflowFindings: demo.workflowFindings,
    filesScanned: 1,
    now: demo.now,
  });

  const formatted = formatReport(format, report, {
    noColor,
    identities: demo.identities,
    workflowFindings: demo.workflowFindings,
    filesScanned: 1,
  });

  if (outPath && !dryRun) {
    writeSafeOutputFile(outPath, formatted, io.cwd);
    io.stdout(`${redactSecrets(sanitizeTerminalText(`Demo report (${format}) written to ${outPath}`))}\n`);
  } else {
    io.stdout(formatted);
  }
  return dryRun ? EXIT_CODES.DRY_RUN_PASS : EXIT_CODES.OK;
}

function formatDetonationTerminal(report: DetonationReport): string {
  const lines: string[] = [
    `NHI-as-Code Agentic CI Detonation (${report.runId}) — ${report.summary.overallStatus.toUpperCase()}`,
    `Target: ${sanitizeTerminalText(report.target)} | Mode: ${report.mode} | Sweeps: ${report.sweeps}`,
    `Preflight Zero-Secret Gate: ${report.preflight.passed ? 'PASS' : 'ABORTED'}`,
    `AI Actions: ${report.surface.aiSteps.length} | Workflows: ${report.surface.workflowsScanned.length} | Probes: ${report.summary.passedProbes} passed / ${report.summary.failedProbes} failed`,
  ];
  if (!report.preflight.passed) {
    lines.push('', 'Preflight Blockers:');
    for (const b of report.preflight.blockers) {
      lines.push(`  [ABORT] ${b.code} (${b.envVar}): ${b.message}`);
      lines.push(`    Fix: ${b.remediation}`);
    }
    return redactSecrets(lines.join('\n') + '\n');
  }
  const failed = report.findings.filter((f) => f.status === 'fail');
  if (failed.length === 0) {
    lines.push('', 'Zero oracle violations across all 10 Agentic CI CVE/injection probes.');
  } else {
    lines.push('', 'Triggered Detonation Probes:');
    for (const f of failed) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.cveRef}) — ${f.title}`);
      lines.push(`    File: ${f.file} | ${f.summary}`);
      lines.push(`    Patch (${f.remediationPatch.filePath}): ${f.remediationPatch.summary}`);
    }
  }
  return redactSecrets(lines.join('\n') + '\n');
}

function formatDetonationMarkdown(report: DetonationReport): string {
  const lines: string[] = [
    `# NHI-as-Code Agentic CI Runtime Detonation Report`,
    '',
    `- **Run ID**: \`${report.runId}\``,
    `- **Status**: **${report.summary.overallStatus.toUpperCase()}**`,
    `- **Zero-Secret Preflight**: ${report.preflight.passed ? 'PASS' : 'ABORTED'}`,
    `- **Probes**: ${report.summary.passedProbes} passed / ${report.summary.failedProbes} failed (${report.summary.totalProbes} total)`,
    '',
  ];
  const failed = report.findings.filter((f) => f.status === 'fail');
  if (failed.length === 0) {
    lines.push('All 10 Agentic CI detonation probes passed with zero oracle violations.');
  } else {
    lines.push('| Severity | Probe | CVE/CWE | File | Remediation |', '| --- | --- | --- | --- | --- |');
    for (const f of failed) {
      lines.push(`| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | ${f.cveRef} | \`${f.file}\` | ${f.remediationPatch.summary} |`);
    }
  }
  return redactSecrets(lines.join('\n') + '\n');
}

async function handleDetonate(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const format = resolveDefaultFormat(parsed, io);
  const outPath = getStringFlag(parsed.flags, 'out');
  const dryRun = getBoolFlag(parsed.flags, 'dry-run');
  const allowReadOnlyGithubToken = getBoolFlag(parsed.flags, 'allow-readonly-github-token');
  const repoArg = getStringFlag(parsed.flags, 'repo') ?? parsed.positionals[0] ?? io.cwd;
  const repoDir = path.isAbsolute(repoArg) ? repoArg : path.resolve(io.cwd, repoArg);

  if (!fs.existsSync(repoDir) || !fs.statSync(repoDir).isDirectory()) {
    throw new CliNotFoundError(
      `Target repository directory does not exist: ${repoArg}`,
      'Pass an existing repository directory: npx @nhiascode/cli detonate . --json',
    );
  }

  const sweepsRaw = getStringFlag(parsed.flags, 'sweeps');
  let sweeps = 1;
  if (sweepsRaw !== undefined) {
    const n = Number.parseInt(sweepsRaw, 10);
    if (!Number.isFinite(n) || n < 1 || n > 10) {
      throw new CliUsageError(`Invalid --sweeps value "${sweepsRaw}". Expected integer 1..10.`);
    }
    sweeps = n;
  }

  const failOnRaw = (getStringFlag(parsed.flags, 'fail-on') ?? 'high').toLowerCase();
  if (failOnRaw !== 'none' && !(failOnRaw in FAIL_ON_RANK)) {
    throw new CliUsageError(`Invalid --fail-on value "${failOnRaw}". Expected: critical | high | medium | none`);
  }

  const report = await runLocalDetonationDrill({
    repoDir,
    sweeps,
    env: io.env,
    preflightContext: { allowReadOnlyGithubToken },
    dryRun,
  });

  let formatted: string;
  if (format === 'json') {
    formatted = redactSecrets(JSON.stringify(report, null, 2) + '\n');
  } else if (format === 'sarif') {
    const wfFindings = detonationFindingsToWorkflowFindings(report);
    const blastReport = evaluatePolicies({
      orgId: 'local-detonation',
      identities: [],
      workflowFindings: wfFindings,
      filesScanned: report.surface.workflowsScanned.length + 1,
    });
    const sarif = buildSarifReport({
      workflowFindings: wfFindings,
      policyFindings: blastReport.findings,
    });
    formatted = redactSecrets(JSON.stringify(sarif, null, 2) + '\n');
  } else if (format === 'markdown') {
    formatted = formatDetonationMarkdown(report);
  } else {
    formatted = formatDetonationTerminal(report);
  }

  if (outPath && !dryRun) {
    writeSafeOutputFile(outPath, formatted, io.cwd);
    io.stderr(`${redactSecrets(sanitizeTerminalText(`Detonation report (${format}) written to ${outPath}`))}\n`);
  } else {
    io.stdout(formatted);
  }

  if (!report.preflight.passed) {
    const firstBlocker = report.preflight.blockers[0];
    const abortMsg = firstBlocker?.message ?? 'Live production secrets detected; detonation aborted.';
    const abortHint =
      firstBlocker?.remediation ?? 'Unset live credentials before running npx @nhiascode/cli detonate .';
    if (io.isTty === false || getBoolFlag(parsed.flags, 'json')) {
      io.stderr(
        redactSecrets(
          JSON.stringify({
            ok: false,
            exitCode: EXIT_CODES.AUTH_OR_PREFLIGHT,
            code: 'PREFLIGHT_LIVE_SECRET_ABORT',
            message: sanitizeTerminalText(abortMsg),
            hint: sanitizeTerminalText(abortHint),
            blockers: report.preflight.blockers.map((b) => ({ code: b.code, envVar: b.envVar })),
          }) + '\n',
        ),
      );
    } else {
      io.stderr(`${redactSecrets(sanitizeTerminalText(`Error: ${abortMsg}`))}\n`);
    }
    return EXIT_CODES.AUTH_OR_PREFLIGHT;
  }

  if (dryRun) {
    return EXIT_CODES.DRY_RUN_PASS;
  }

  if (failOnRaw !== 'none') {
    const threshold = FAIL_ON_RANK[failOnRaw as 'critical' | 'high' | 'medium'];
    const breached = report.findings.some(
      (f) => f.status === 'fail' && SEVERITY_RANK[f.severity] >= threshold,
    );
    if (breached) {
      return EXIT_CODES.FINDING_OR_ERROR;
    }
  }

  return EXIT_CODES.OK;
}

async function handleScan(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const format = resolveDefaultFormat(parsed, io);
  const outPath = getStringFlag(parsed.flags, 'out');
  const dryRun = getBoolFlag(parsed.flags, 'dry-run');
  const noColor = io.noColor || getBoolFlag(parsed.flags, 'no-color');
  const explicitOrg = getStringFlag(parsed.flags, 'org');
  const orgSlug = validateOrgSlug(explicitOrg ?? 'local-org');
  const repoFlag = getStringFlag(parsed.flags, 'repo') ?? parsed.positionals[0];
  const providersFlag = getStringFlag(parsed.flags, 'providers');
  const offboardedFile = getStringFlag(parsed.flags, 'offboarded');
  const policyFile = getStringFlag(parsed.flags, 'policy');
  const uploadUrl = getStringFlag(parsed.flags, 'upload-digest');
  const allowInsecureLocalhost = getBoolFlag(parsed.flags, 'allow-insecure-localhost');
  const apiKeyEnv = getStringFlag(parsed.flags, 'api-key-env') ?? 'NHI_API_KEY';
  const failOnRaw = getStringFlag(parsed.flags, 'fail-on');
  const failOnNormalized = failOnRaw?.toLowerCase();

  if (failOnNormalized !== undefined && !(failOnNormalized in FAIL_ON_RANK)) {
    throw new CliUsageError(`Invalid --fail-on value "${failOnRaw}". Expected: critical | high | medium`);
  }
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(apiKeyEnv)) {
    throw new CliUsageError(`Invalid --api-key-env variable name "${apiKeyEnv}"`);
  }

  let policyOverride: Partial<PolicyConfig> = {};
  if (policyFile) {
    policyOverride = loadPolicyFile(policyFile, io.cwd);
  }
  if (offboardedFile) {
    const fileOffboarded = loadOffboardedList(offboardedFile, io.cwd);
    policyOverride = {
      ...policyOverride,
      offboardedOwners: [
        ...(policyOverride.offboardedOwners ?? []),
        ...fileOffboarded,
      ],
    };
  }

  const requestedProviders: ProviderId[] = [];
  if (providersFlag !== undefined) {
    for (const raw of providersFlag.split(',')) {
      const p = raw.trim().toLowerCase();
      if (!p) continue;
      if (!VALID_PROVIDERS.has(p)) {
        throw new CliUsageError(
          `Unknown provider "${p}". Valid providers: ${[...VALID_PROVIDERS].join(', ')}`,
        );
      }
      if (!requestedProviders.includes(p as ProviderId)) {
        requestedProviders.push(p as ProviderId);
      }
    }
    if (requestedProviders.length === 0) {
      throw new CliUsageError(
        `--providers must list at least one valid provider (${[...VALID_PROVIDERS].join(', ')})`,
      );
    }
  }

  const identities: NhiRecord[] = [];
  const workflowFindings: WorkflowFinding[] = [];
  const warnings: string[] = [];
  let filesScanned: number | undefined;

  // 1. Local repository scan (if --repo / positional dir given, or default cwd when no --providers specified)
  const effectiveRepo = repoFlag ?? (requestedProviders.length === 0 ? io.cwd : undefined);
  if (effectiveRepo) {
    const repoPath = path.isAbsolute(effectiveRepo)
      ? effectiveRepo
      : path.resolve(io.cwd, effectiveRepo);
    const localResult = scanLocalRepository(repoPath);
    filesScanned = localResult.filesScanned;
    workflowFindings.push(...localResult.findings);

    if (localResult.skippedOversized.length > 0) {
      warnings.push(
        `Skipped ${localResult.skippedOversized.length} oversized file(s) (>256 KiB): ${localResult.skippedOversized.slice(0, 5).join(', ')}`,
      );
    }
    if (localResult.rejectedPaths.length > 0) {
      warnings.push(
        `Rejected ${localResult.rejectedPaths.length} unsafe/symlink-escaping path(s) inside repository`,
      );
    }
    if (localResult.truncatedByFileCap) {
      warnings.push('Repository scan reached the 500-file safety cap; remaining files were skipped');
    }
  }

  // 2. Read-only cloud/SaaS provider collectors (run in parallel)
  if (requestedProviders.length > 0) {
    const configuredSalt = io.env['NHI_FINGERPRINT_SALT'] ?? io.env['FINGERPRINT_HMAC_SALT'];
    let effectiveSalt: string;
    if (configuredSalt !== undefined && configuredSalt.length > 0 && configuredSalt.length < 8) {
      // L-05: Warn explicitly when configured salt is too short
      warnings.push(
        'NHI_FINGERPRINT_SALT is shorter than 8 characters; falling back to an ephemeral CSPRNG salt for this scan.',
      );
      effectiveSalt = randomHex(32);
    } else if (configuredSalt && configuredSalt.length >= 8) {
      effectiveSalt = configuredSalt;
    } else {
      effectiveSalt = randomHex(32);
      if (uploadUrl) {
        warnings.push(
          'NHI_FINGERPRINT_SALT is unset: using ephemeral CSPRNG salt for this scan. Set a stable org NHI_FINGERPRINT_SALT for cross-scan identity correlation.',
        );
      }
    }

    const baseOpts = {
      orgId: orgSlug,
      fingerprintSalt: effectiveSalt,
      allowInsecureLocalhost,
      fetchImpl: io.fetchImpl,
      now: io.now,
    };

    const tasks = requestedProviders.map(async (provider) => {
      switch (provider) {
        case 'aws_iam':
          return collectAwsIamIdentities(baseOpts, io.env);
        case 'github':
          return collectGitHubIdentities(baseOpts, io.env);
        case 'cloudflare':
          return collectCloudflareIdentities(baseOpts, io.env);
        case 'stripe':
          return collectStripeIdentities(baseOpts, io.env);
        case 'openai':
          return collectOpenAiIdentities(baseOpts, io.env);
        case 'anthropic':
          return collectAnthropicIdentities(baseOpts, io.env);
        case 'google_workspace':
          return collectGoogleWorkspaceIdentities(baseOpts, io.env);
        default:
          return { provider, identities: [], warnings: [], skipped: true };
      }
    });

    const results = await Promise.all(tasks);
    for (const r of results) {
      identities.push(...r.identities);
      warnings.push(...r.warnings);
    }
  }

  // 3. Evaluate deterministic GhostAction Blast-Radius policy score
  const report = evaluatePolicies({
    orgId: orgSlug,
    identities,
    workflowFindings,
    filesScanned,
    policy: policyOverride,
    now: io.now,
  });

  // 4. Optional zero-secret metadata digest upload (CR-31, CR-51, CR-80)
  if (uploadUrl) {
    const apiKey = io.env[apiKeyEnv] ?? '';
    const digest = buildSanitizedDigest({
      // Omit orgSlug unless `--org` was explicitly passed so Worker infers org from Bearer key
      ...(explicitOrg ? { orgSlug } : {}),
      generatedAt: report.generatedAt,
      filesScanned,
      identities,
      workflowFindings,
    });
    const uploadRes = await uploadDigest({
      url: uploadUrl,
      apiKey,
      payload: digest,
      allowInsecureLocalhost,
      fetchImpl: io.fetchImpl,
    });
    warnings.push(
      `Uploaded zero-secret digest (${uploadRes.digestSha256.slice(0, 16)}...) -> HTTP ${uploadRes.status}`,
    );
  }

  // 5. Render output (always scrubbed through redactSecrets())
  const formatted = formatReport(format, report, {
    noColor,
    identities,
    workflowFindings,
    warnings,
    filesScanned,
  });

  if (outPath && !dryRun) {
    writeSafeOutputFile(outPath, formatted, io.cwd);
    io.stdout(`${redactSecrets(sanitizeTerminalText(`Audit report (${format}) written to ${outPath}`))}\n`);
  } else {
    io.stdout(formatted);
  }

  // 6. Optional CI gate exit code via --fail-on (semantic exit code 1 on finding breach)
  if (failOnNormalized) {
    const threshold = FAIL_ON_RANK[failOnNormalized as 'critical' | 'high' | 'medium'];
    const breached = report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
    if (breached) {
      return EXIT_CODES.FINDING_OR_ERROR;
    }
  }

  return dryRun ? EXIT_CODES.DRY_RUN_PASS : EXIT_CODES.OK;
}

async function handleFixPreview(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const defaultFmt = resolveDefaultFormat(parsed, io);
  const formatRaw = defaultFmt === 'sarif' ? 'json' : defaultFmt;
  if (formatRaw !== 'terminal' && formatRaw !== 'json' && formatRaw !== 'markdown') {
    throw new CliUsageError(`Unsupported --format "${formatRaw}" for fix-preview. Expected: terminal | json | markdown`);
  }
  const dryRun = getBoolFlag(parsed.flags, 'dry-run');
  const noColor = io.noColor || getBoolFlag(parsed.flags, 'no-color');

  const org = getStringFlag(parsed.flags, 'org') ?? 'acme-org';
  const repoName = getStringFlag(parsed.flags, 'repo-name') ?? 'app-service';
  const branch = getStringFlag(parsed.flags, 'branch') ?? 'main';
  const environment = getStringFlag(parsed.flags, 'environment');
  const awsAccount = getStringFlag(parsed.flags, 'aws-account') ?? '123456789012';
  const awsRole = getStringFlag(parsed.flags, 'aws-role') ?? 'github-deploy';
  const awsRegion = getStringFlag(parsed.flags, 'aws-region') ?? 'us-east-1';
  const appIdVar = getStringFlag(parsed.flags, 'app-id-var') ?? 'APP_ID';
  const privateKeyVar = getStringFlag(parsed.flags, 'private-key-var') ?? 'NHI_GH_APP_PRIVATE_KEY';
  const replacedSecret = getStringFlag(parsed.flags, 'replaced-secret') ?? 'GH_PAT';
  const repoDir = getStringFlag(parsed.flags, 'repo');
  const writeDir = getStringFlag(parsed.flags, 'write-dir');

  const patches: MigrationPatch[] = [];

  // 1. Deterministic AWS OIDC workflow + strict StringEquals Terraform trust policy
  patches.push(
    generateAwsOidcMigration({
      org,
      repo: repoName,
      awsAccountId: awsAccount,
      awsRegion,
      roleName: awsRole,
      scope: environment
        ? { kind: 'environment', environment }
        : { kind: 'branch', branch },
    }),
  );

  // 2. Deterministic GitHub App token migration (replaces static PAT)
  patches.push(
    generateGitHubAppTokenMigration({
      org,
      repo: repoName,
      appIdSecretName: appIdVar,
      privateKeySecretName: privateKeyVar,
      replacedSecretName: replacedSecret,
    }),
  );

  // 3. Optional local repo scan to produce SHA-pinning previews for any unpinned workflows
  if (repoDir) {
    const resolvedRepo = path.isAbsolute(repoDir) ? repoDir : path.resolve(io.cwd, repoDir);
    const localScan = scanLocalRepository(resolvedRepo);
    for (const file of localScan.scannableFiles) {
      if (
        file.filePath.startsWith('.github/workflows/') &&
        (file.filePath.endsWith('.yml') || file.filePath.endsWith('.yaml'))
      ) {
        const hasUnpinned = localScan.findings.some(
          (f) => f.filePath === file.filePath && f.ruleId === 'NHI-WF-004',
        );
        if (hasUnpinned) {
          patches.push(
            generateActionPinningPatch({
              workflowPath: file.filePath,
              workflowYaml: file.content,
            }),
          );
        }
      }
    }
  }

  // Only write preview artifacts if --write-dir is explicitly supplied (never mutates existing repo in-place)
  const writtenPaths: string[] = [];
  if (writeDir && !dryRun) {
    assertNoNullBytes(writeDir, 'write-dir');
    const canonicalWriteDir = ensureSafeTargetDirectory(
      writeDir,
      !path.isAbsolute(writeDir),
      io.cwd,
      '--write-dir',
    );
    for (const patch of patches) {
      for (const file of patch.files) {
        const target = resolveContainedWritePath(canonicalWriteDir, file.path);
        ensureDirSegmentsNoSymlink(canonicalWriteDir, path.dirname(target), '--write-dir');
        writeFileNoFollow(target, redactSecrets(file.content));
        writtenPaths.push(target);
      }
    }
  }

  const output = formatPatchesPreview(patches, formatRaw, noColor);
  io.stdout(output);
  if (writtenPaths.length > 0 && formatRaw === 'terminal') {
    io.stdout(
      `${redactSecrets(sanitizeTerminalText(`Preview files written inside ${writeDir}: ${writtenPaths.length} file(s)`))}\n`,
    );
  }
  return dryRun ? EXIT_CODES.DRY_RUN_PASS : EXIT_CODES.OK;
}

const MAX_OFFBOARD_IDENTITIES = 5_000;
const ALL_PROVIDER_ALLOWLIST = new Set<string>(ALL_PROVIDERS);
const ALL_NHI_KIND_ALLOWLIST = new Set<string>(ALL_NHI_KINDS);
const VALID_PRIVILEGE_LEVEL_ALLOWLIST = new Set<string>(['admin', 'write', 'read', 'wildcard', 'unknown']);

function extractIdentitiesFromInventoryJson(parsed: unknown): { orgId: string; identities: NhiRecord[] } {
  let rawIdentities: unknown[];
  let orgId = 'local-org';

  if (Array.isArray(parsed)) {
    rawIdentities = parsed;
    const firstOrg = (parsed[0] as { orgId?: unknown } | undefined)?.orgId;
    if (typeof firstOrg === 'string' && firstOrg.length > 0) orgId = firstOrg;
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (!Array.isArray(obj['identities'])) {
      throw new Error('Inventory JSON must be an array of NhiRecord or an object containing an `identities` array');
    }
    rawIdentities = obj['identities'];
    const reportOrg =
      obj['report'] && typeof obj['report'] === 'object'
        ? (obj['report'] as { orgId?: unknown }).orgId
        : undefined;
    orgId =
      (typeof obj['orgId'] === 'string' && obj['orgId']) ||
      (typeof obj['orgSlug'] === 'string' && obj['orgSlug']) ||
      (typeof reportOrg === 'string' && reportOrg) ||
      'local-org';
  } else {
    throw new Error('Inventory JSON must be an array of NhiRecord or an object containing an `identities` array');
  }

  if (rawIdentities.length > MAX_OFFBOARD_IDENTITIES) {
    throw new Error(`Inventory exceeds maximum allowed identities (${rawIdentities.length} > ${MAX_OFFBOARD_IDENTITIES})`);
  }

  const validated: NhiRecord[] = [];
  for (let i = 0; i < rawIdentities.length; i++) {
    const item = rawIdentities[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`Invalid inventory item at index ${i}: expected object`);
    }
    const rec = item as Record<string, unknown>;
    if (
      typeof rec['id'] !== 'string' ||
      typeof rec['provider'] !== 'string' ||
      typeof rec['displayLabel'] !== 'string'
    ) {
      throw new Error(`Invalid inventory item at index ${i}: missing required string fields (id, provider, displayLabel)`);
    }
    // SEC-29: Validate enum fields strictly against core allowlists
    if (!ALL_PROVIDER_ALLOWLIST.has(rec['provider'])) {
      throw new Error(`Invalid inventory item at index ${i}: unsupported provider "${rec['provider']}"`);
    }
    if (typeof rec['kind'] !== 'string' || !ALL_NHI_KIND_ALLOWLIST.has(rec['kind'])) {
      throw new Error(`Invalid inventory item at index ${i}: unsupported kind "${String(rec['kind'] ?? '')}"`);
    }
    if (typeof rec['privilegeLevel'] !== 'string' || !VALID_PRIVILEGE_LEVEL_ALLOWLIST.has(rec['privilegeLevel'])) {
      throw new Error(
        `Invalid inventory item at index ${i}: unsupported privilegeLevel "${String(rec['privilegeLevel'] ?? '')}"`,
      );
    }
    validated.push(item as NhiRecord);
  }

  return { orgId: validateOrgSlug(orgId), identities: validated };
}

async function handleOffboard(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const owner = getStringFlag(parsed.flags, 'owner');
  const inventoryPath = getStringFlag(parsed.flags, 'inventory');
  const orgFlag = getStringFlag(parsed.flags, 'org');
  const outPath = getStringFlag(parsed.flags, 'out');
  const explicitFormat = getBoolFlag(parsed.flags, 'json') ? 'json' : getStringFlag(parsed.flags, 'format');
  const formatRaw = (explicitFormat ?? (io.isTty === false ? 'json' : 'terminal')).toLowerCase();
  const noColor = io.noColor || getBoolFlag(parsed.flags, 'no-color');
  const dryRun = getBoolFlag(parsed.flags, 'dry-run');

  if (!owner) {
    throw new CliUsageError(
      'Missing required flag: --owner <email-or-handle>',
      'Pass --owner <email-or-handle> --inventory <nhi-inventory.json>.',
    );
  }
  if (!inventoryPath) {
    throw new CliUsageError(
      'Missing required flag: --inventory <nhi-inventory.json>',
      'Pass --owner <email-or-handle> --inventory <nhi-inventory.json>.',
    );
  }
  if (formatRaw !== 'terminal' && formatRaw !== 'json' && formatRaw !== 'markdown') {
    throw new CliUsageError(
      `Unsupported --format "${formatRaw}" for offboard. Expected: terminal | json | markdown`,
      'Use --format terminal | json | markdown (or --json).',
    );
  }
  if (orgFlag !== undefined) {
    validateOrgSlug(orgFlag);
  }

  const rawText = readBoundedRegularFile(inventoryPath, io.cwd, MAX_DATA_FILE_BYTES);
  const parsedJson = JSON.parse(rawText) as unknown;
  assertNoPrototypePollution(parsedJson);
  assertZeroRawSecrets(parsedJson, 'offboard-inventory');
  const { orgId, identities } = extractIdentitiesFromInventoryJson(parsedJson);

  const isEmail = owner.includes('@');
  const patch = generateOffboardingPlaybook({
    orgId: orgFlag ?? orgId,
    ...(isEmail ? { employeeEmail: owner, employeeHandle: owner } : { employeeHandle: owner }),
    identities,
    now: io.now,
  });

  let formatted: string;
  if (formatRaw === 'json') {
    const jsonFile = patch.files.find((f) => f.language === 'json');
    formatted = redactSecrets((jsonFile?.content ?? JSON.stringify(patch, null, 2)) + '\n');
  } else if (formatRaw === 'markdown') {
    const mdFile = patch.files.find((f) => f.language === 'markdown');
    formatted = redactSecrets(mdFile?.content ?? patch.summary + '\n');
  } else {
    // CR-54: Render true ANSI/ASCII terminal playbook distinct from Markdown
    formatted = formatOffboardTerminal(patch, noColor);
  }

  if (outPath && !dryRun) {
    writeSafeOutputFile(outPath, formatted, io.cwd);
    io.stdout(`${redactSecrets(sanitizeTerminalText(`Offboarding playbook (${formatRaw}) written to ${outPath}`))}\n`);
  } else {
    io.stdout(formatted);
  }
  return dryRun ? EXIT_CODES.DRY_RUN_PASS : EXIT_CODES.OK;
}

async function handleVerify(parsed: ParsedArgs, io: CliIo): Promise<number> {
  const bundlePath = parsed.positionals[0] ?? getStringFlag(parsed.flags, 'bundle');
  const pubkeyArg = getStringFlag(parsed.flags, 'pubkey');
  const explicitFormat = getBoolFlag(parsed.flags, 'json') ? 'json' : getStringFlag(parsed.flags, 'format');
  const formatRaw = (explicitFormat ?? (io.isTty === false ? 'json' : 'terminal')).toLowerCase();

  if (!bundlePath) {
    throw new CliUsageError(
      'Missing evidence bundle path. Usage: nhi-audit verify <evidence-bundle.json> --pubkey <path-or-jwk-json>',
      'Pass <evidence-bundle.json> and --pubkey <path-or-jwk-json>.',
    );
  }
  if (!pubkeyArg) {
    throw new CliUsageError(
      'Missing required flag: --pubkey <path-or-jwk-json>',
      'Pass --pubkey <path-or-jwk-json> (accepts a single Ed25519 JWK or /.well-known/nhi-jwks.json).',
    );
  }
  if (formatRaw !== 'terminal' && formatRaw !== 'json') {
    throw new CliUsageError(
      `Unsupported --format "${formatRaw}" for verify. Expected: terminal | json`,
      'Use --format terminal | json (or --json).',
    );
  }

  const bundleRaw = readBoundedRegularFile(bundlePath, io.cwd, MAX_DATA_FILE_BYTES);
  let parsedBundleJson: unknown;
  try {
    parsedBundleJson = JSON.parse(bundleRaw);
  } catch {
    throw new Error(`Invalid JSON in evidence bundle "${bundlePath}"`);
  }

  assertNoPrototypePollution(parsedBundleJson);

  // CR-80: Unwrap API `{ bundle: EvidenceBundle }` envelopes cleanly
  let bundleCandidate: unknown = parsedBundleJson;
  if (
    parsedBundleJson &&
    typeof parsedBundleJson === 'object' &&
    !Array.isArray(parsedBundleJson) &&
    'bundle' in parsedBundleJson &&
    (parsedBundleJson as Record<string, unknown>)['bundle'] &&
    typeof (parsedBundleJson as Record<string, unknown>)['bundle'] === 'object'
  ) {
    bundleCandidate = (parsedBundleJson as Record<string, unknown>)['bundle'];
  }

  const bundle = bundleCandidate as EvidenceBundle;

  if (
    !bundle ||
    typeof bundle !== 'object' ||
    !bundle.payload ||
    typeof bundle.digestSha256 !== 'string' ||
    typeof bundle.signatureB64Url !== 'string'
  ) {
    throw new Error('File does not match expected EvidenceBundle schema');
  }

  assertZeroRawSecrets(bundle, 'verify-evidence-bundle');

  const publicKeyJwk = loadPublicKeyJwk(pubkeyArg, bundle.keyId ?? '', io.cwd);
  let result = await verifyEvidenceBundle(bundle, publicKeyJwk);
  if (result.valid && publicKeyJwk.kid && bundle.keyId && publicKeyJwk.kid !== bundle.keyId) {
    result = {
      valid: false,
      reason: `Public key kid "${publicKeyJwk.kid}" does not match bundle keyId "${bundle.keyId}"`,
    };
  }

  const verifiedBundleId = sanitizeTerminalText(String(bundle.payload.bundleId ?? bundle.bundleId ?? ''));
  const verifiedOrgId = sanitizeTerminalText(String(bundle.payload.orgId ?? bundle.orgId ?? ''));
  const verifiedKeyId = sanitizeTerminalText(String(bundle.keyId ?? ''));
  const verifiedDigest = sanitizeTerminalText(String(bundle.digestSha256 ?? ''));
  const verifiedGeneratedAt = sanitizeTerminalText(String(bundle.payload.generatedAt ?? bundle.generatedAt ?? ''));
  const safeReason = result.reason ? sanitizeTerminalText(result.reason) : undefined;

  if (formatRaw === 'json') {
    io.stdout(
      redactSecrets(
        JSON.stringify(
          {
            valid: result.valid,
            ...(safeReason ? { reason: safeReason } : {}),
            bundleId: verifiedBundleId,
            orgId: verifiedOrgId,
            keyId: verifiedKeyId,
            digestSha256: verifiedDigest,
            generatedAt: verifiedGeneratedAt,
          },
          null,
          2,
        ) + '\n',
      ),
    );
  } else {
    const statusLine = result.valid
      ? 'VERIFIED: Ed25519 signature and RFC-8785 canonical SHA-256 digest are valid.'
      : `VERIFICATION FAILED: ${safeReason ?? 'Signature or digest mismatch'}`;
    io.stdout(
      redactSecrets(
        [
          statusLine,
          `  Bundle ID:     ${verifiedBundleId}`,
          `  Org ID:        ${verifiedOrgId}`,
          `  Key ID:        ${verifiedKeyId}`,
          `  Digest SHA256: ${verifiedDigest}`,
          `  Generated At:  ${verifiedGeneratedAt}`,
          '',
        ].join('\n'),
      ),
    );
  }

  return result.valid ? 0 : 1;
}

/**
 * Main CLI runner. Returns a numeric process exit code without calling `process.exit()`.
 */
export async function runCli(
  argv: readonly string[],
  ioOverrides?: Partial<CliIo>,
): Promise<number> {
  const base = defaultIo();
  const isTty = ioOverrides?.isTty ?? (ioOverrides?.stdout ? true : base.isTty);
  const io: CliIo = {
    stdout: ioOverrides?.stdout ?? base.stdout,
    stderr: ioOverrides?.stderr ?? base.stderr,
    env: ioOverrides?.env ?? base.env,
    cwd: ioOverrides?.cwd ?? base.cwd,
    fetchImpl: ioOverrides?.fetchImpl,
    noColor: ioOverrides?.noColor,
    isTty,
    now: ioOverrides?.now,
  };

  const jsonErrors = io.isTty === false || argv.includes('--json');

  try {
    const parsed = parseArgv(argv);

    if (getBoolFlag(parsed.flags, 'version') && !parsed.command) {
      io.stdout(`${CLI_VERSION}\n`);
      return EXIT_CODES.OK;
    }

    if (
      !parsed.command ||
      parsed.command === 'help' ||
      getBoolFlag(parsed.flags, 'help')
    ) {
      io.stdout(renderHelpText());
      return EXIT_CODES.OK;
    }

    switch (parsed.command) {
      case 'demo':
        return await handleDemo(parsed, io);
      case 'scan':
        return await handleScan(parsed, io);
      case 'detonate':
      case 'drill':
        return await handleDetonate(parsed, io);
      case 'fix-preview':
        return await handleFixPreview(parsed, io);
      case 'offboard':
        return await handleOffboard(parsed, io);
      case 'verify':
        return await handleVerify(parsed, io);
      default: {
        const msg = `Unknown command "${parsed.command}". Run "nhi-audit --help" for usage.`;
        if (jsonErrors) {
          io.stderr(
            redactSecrets(
              JSON.stringify({
                ok: false,
                exitCode: EXIT_CODES.USAGE,
                code: 'UNKNOWN_COMMAND',
                message: sanitizeTerminalText(msg),
                hint: 'Valid commands: demo, scan, detonate, fix-preview, offboard, verify',
              }) + '\n',
            ),
          );
        } else {
          io.stderr(`${redactSecrets(sanitizeTerminalText(msg))}\n`);
        }
        return EXIT_CODES.USAGE;
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const exitCode =
      err instanceof CliUsageError
        ? err.exitCode
        : err instanceof CliNotFoundError
          ? err.exitCode
          : err instanceof CliAuthPreflightError
            ? err.exitCode
            : EXIT_CODES.FINDING_OR_ERROR;
    const code =
      err instanceof CliUsageError || err instanceof CliNotFoundError || err instanceof CliAuthPreflightError
        ? err.code
        : 'CLI_ERROR';
    const hint =
      err instanceof CliUsageError || err instanceof CliNotFoundError || err instanceof CliAuthPreflightError
        ? err.hint
        : 'Run "npx @nhiascode/cli --help" or pass --json for structured diagnostics.';

    // INV-7 & SEC-28: Always scrub error diagnostics through sanitizeTerminalText() + redactSecrets()
    if (jsonErrors) {
      io.stderr(
        redactSecrets(
          JSON.stringify({
            ok: false,
            exitCode,
            code,
            message: sanitizeTerminalText(msg),
            hint: sanitizeTerminalText(hint),
          }) + '\n',
        ),
      );
    } else {
      io.stderr(`${redactSecrets(sanitizeTerminalText(`Error: ${msg}`))}\n`);
    }
    return exitCode;
  }
}
