#!/usr/bin/env node
/**
 * @nhiascode/action — Zero-dependency GitHub Action for NHI-as-Code (`node24` native JS action).
 *
 * SECURITY INVARIANTS (docs/THREAT_MODEL.md INV-1..INV-7):
 * - Zero external dependencies; Node built-ins + shared `@nhi-as-code/core` only.
 * - Zero shell execution or dynamic code evaluation.
 * - Strict path-traversal & symlink containment via segment-by-segment `lstatSync`
 *   and `fs.realpathSync` against the canonical `GITHUB_WORKSPACE` root.
 * - FD-level `O_NOFOLLOW` + `fstatSync` + bounded reads/writes eliminating TOCTOU
 *   and dangling-symlink file-write escapes.
 * - SARIF 2.1.0 generated via shared `buildSarifReport` with workspace-relative URIs.
 * - Writes `GITHUB_OUTPUT` using a cryptographically random `EOF_<hex>` delimiter
 *   per key and neutralizes workflow-command injection in all logs/errors.
 * - Enforces strictly HTTPS-only digest upload by default (`allowInsecureLocalhost = false`)
 *   via shared `validateOutboundUrl` + `redirect: 'error'` + `assertZeroRawSecrets()` before upload.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertNoPrototypePollution,
  assertZeroRawSecrets,
  buildSarifReport,
  detonationFindingsToWorkflowFindings,
  evaluatePolicies,
  isAgenticScannablePath,
  MAX_WORKFLOW_FILE_BYTES,
  redactObjectSecrets,
  redactSecrets,
  runDeterministicDetonation,
  scanRepositoryFiles,
  SCHEMA_VERSIONS,
  validateOutboundUrl,
} from '../../core/src/index.ts';
import type {
  BlastRadiusReport,
  DetonationReport,
  ScannableFile,
  WorkflowFinding,
} from '../../core/src/index.ts';

export type FailOnThreshold = 'critical' | 'high' | 'medium' | 'none';

export interface ActionOptions {
  readonly workspaceDir: string;
  readonly repoPath?: string;
  readonly failOn?: string;
  readonly sarifOutput?: string;
  readonly uploadDigestUrl?: string;
  readonly orgSlug?: string;
  readonly apiKey?: string;
  readonly githubOutputPath?: string;
  readonly repository?: string;
  readonly commitSha?: string;
  /** Toggle Agentic CI Supply-Chain Runtime Detonation (3 oracles + 10 CVE/injection probes). */
  readonly detonate?: boolean;
  /** Programmatic-only local testing opt-in; NEVER enabled in GitHub Actions runs (SEC-17). */
  readonly allowInsecureLocalhost?: boolean;
  readonly logger?: (line: string) => void;
}

export interface ActionResult {
  readonly report: BlastRadiusReport;
  readonly workflowFindings: readonly WorkflowFinding[];
  readonly detonationReport?: DetonationReport;
  readonly filesScanned: number;
  readonly skippedOversized: readonly string[];
  readonly skippedOutsideRoot: readonly string[];
  readonly sarifPath: string;
  readonly sarifAbsolutePath: string;
  readonly digestUploaded: boolean;
  readonly shouldFail: boolean;
  readonly outputs: Readonly<Record<string, string>>;
}

const VALID_FAIL_ON = new Set<FailOnThreshold>(['critical', 'high', 'medium', 'none']);
const IGNORED_DIRS = new Set<string>(['.git', 'node_modules', '.next', 'dist', 'build', 'coverage']);
const MAX_WALK_DEPTH = 16;
const MAX_DISCOVERED_FILES = 2_000;
const O_NOFOLLOW_FLAG = typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
const O_NONBLOCK_FLAG = typeof fs.constants.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0;

function isWithinRoot(canonicalRoot: string, candidateCanonical: string): boolean {
  if (candidateCanonical === canonicalRoot) return true;
  const prefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return candidateCanonical.startsWith(prefix);
}

/**
 * Neutralizes secrets, explicit API keys, newlines, ASCII control characters,
 * and GitHub Actions workflow-command directives (`::...::`) from log/error lines.
 */
export function sanitizeLogLine(raw: string, extraSecrets: readonly string[] = []): string {
  let out = redactSecrets(String(raw));
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join('[REDACTED:api_key]');
    }
  }
  out = out
    .replace(/[\r\n]+/g, ' ')
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/::/g, ': :')
    .trim();
  return `[nhi-as-code] ${out}`;
}

function assertNoControlChars(value: string, fieldName: string): void {
  if (/[\u0000-\u001F\u007F]/.test(value)) {
    throw new Error(`Parameter "${fieldName}" must not contain newlines or control characters`);
  }
}

/**
 * Resolves `targetPath` relative to `canonicalRoot` and walks EVERY path component
 * with `fs.lstatSync` (never `fs.existsSync`) to defeat lexical traversal, live symlink
 * escapes, AND dangling symlink write escapes.
 */
export function resolveContainedPath(
  canonicalRoot: string,
  targetPath: string,
  options?: { readonly allowMissingLeaf?: boolean; readonly forbidSymlinks?: boolean },
): string {
  if (typeof targetPath !== 'string' || targetPath.trim().length === 0) {
    throw new Error('Path must be a non-empty string');
  }
  if (targetPath.includes('\0')) {
    throw new Error('Path must not contain NUL bytes');
  }
  assertNoControlChars(targetPath, 'path');

  const root = fs.realpathSync(canonicalRoot);
  const candidateAbs = path.resolve(root, targetPath);

  if (!isWithinRoot(root, candidateAbs)) {
    throw new Error(`Path "${targetPath}" escapes workspace containment root`);
  }

  const forbidSymlinks = Boolean(options?.forbidSymlinks || options?.allowMissingLeaf);
  const relFromRoot = path.relative(root, candidateAbs);
  if (relFromRoot === '') {
    return root;
  }

  const segments = relFromRoot.split(path.sep);
  let current = root;

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    const isLast = i === segments.length - 1;
    if (seg === '' || seg === '.' || seg === '..' || seg.includes('\0')) {
      throw new Error(`Invalid path segment in "${targetPath}"`);
    }
    const next = path.join(current, seg);

    let lstat: fs.Stats | null = null;
    try {
      lstat = fs.lstatSync(next);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        if (!options?.allowMissingLeaf) {
          throw new Error(`Path "${targetPath}" does not exist within workspace`);
        }
        for (let j = i; j < segments.length; j++) {
          const s = segments[j]!;
          if (s === '' || s === '.' || s === '..' || s.includes('\0')) {
            throw new Error(`Invalid path segment in "${targetPath}"`);
          }
          current = path.join(current, s);
        }
        if (!isWithinRoot(root, current)) {
          throw new Error(`Output path "${targetPath}" resolves outside workspace root`);
        }
        return current;
      }
      throw err;
    }

    if (lstat.isSymbolicLink()) {
      if (forbidSymlinks) {
        throw new Error(`Symlink "${seg}" is forbidden in output path "${targetPath}"`);
      }
      let resolvedTarget: string;
      try {
        resolvedTarget = fs.realpathSync(next);
      } catch {
        throw new Error(`Dangling symlink encountered in path "${targetPath}"`);
      }
      if (!isWithinRoot(root, resolvedTarget)) {
        throw new Error(`Path "${targetPath}" resolves via symlink outside workspace root`);
      }
      current = resolvedTarget;
      continue;
    }

    if (isLast && options?.allowMissingLeaf && !lstat.isFile()) {
      throw new Error(`Output path "${targetPath}" must not target a directory or special file`);
    }
    if (!isLast && !lstat.isDirectory()) {
      throw new Error(`Intermediate path component "${seg}" in "${targetPath}" is not a directory`);
    }

    current = next;
  }

  if (!isWithinRoot(root, current)) {
    throw new Error(`Path "${targetPath}" escapes workspace containment root`);
  }
  return current;
}

function ensureContainedParentDirs(canonicalRoot: string, targetFileAbs: string): void {
  const root = fs.realpathSync(canonicalRoot);
  const parentDir = path.dirname(targetFileAbs);
  if (!isWithinRoot(root, parentDir)) {
    throw new Error('Parent directory escapes workspace root');
  }
  const rel = path.relative(root, parentDir);
  if (!rel) return;

  let current = root;
  for (const seg of rel.split(path.sep)) {
    if (!seg || seg === '.' || seg === '..' || seg.includes('\0')) {
      throw new Error('Invalid directory segment');
    }
    current = path.join(current, seg);
    let stat: fs.Stats | null = null;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        fs.mkdirSync(current, { mode: 0o755 });
        continue;
      }
      throw err;
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`Refusing to traverse symlink or non-directory "${seg}" for SARIF output`);
    }
  }
}

function writeContainedFileNoFollow(canonicalRoot: string, targetFileAbs: string, content: string): void {
  ensureContainedParentDirs(canonicalRoot, targetFileAbs);
  // SEC-44: Open without O_TRUNC and with O_NOFOLLOW | O_NONBLOCK so FIFOs/non-regular files
  // cannot hang or be truncated before fstatSync(fd).isFile() succeeds.
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    O_NOFOLLOW_FLAG |
    O_NONBLOCK_FLAG;
  const fd = fs.openSync(targetFileAbs, flags, 0o600);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('Refusing to write SARIF output to non-regular file');
    }
    fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function readRegularFileBounded(
  filePath: string,
  maxBytes: number,
): { readonly ok: true; readonly content: string } | { readonly ok: false; readonly reason: 'oversized' | 'unreadable' } {
  // SEC-44: Pre-open lstatSync + O_NONBLOCK prevents FIFO hangs and symlink races.
  try {
    const preStat = fs.lstatSync(filePath);
    if (!preStat.isFile() || preStat.isSymbolicLink()) {
      return { ok: false, reason: 'unreadable' };
    }
    if (preStat.size > maxBytes) {
      return { ok: false, reason: 'oversized' };
    }
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
  let fd: number;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      return { ok: false, reason: 'unreadable' };
    }
    if (stat.size > maxBytes) {
      return { ok: false, reason: 'oversized' };
    }
    const buf = Buffer.allocUnsafe(maxBytes + 1);
    let totalRead = 0;
    while (totalRead <= maxBytes) {
      const n = fs.readSync(fd, buf, totalRead, buf.length - totalRead, null);
      if (n === 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        return { ok: false, reason: 'oversized' };
      }
    }
    return { ok: true, content: buf.subarray(0, totalRead).toString('utf8') };
  } catch {
    return { ok: false, reason: 'unreadable' };
  } finally {
    fs.closeSync(fd);
  }
}

function isTargetScannableFile(relPosixPath: string, includeAgentic = false): boolean {
  const lower = relPosixPath.toLowerCase();
  const baseName = lower.split('/').pop() ?? '';
  if (
    (lower.startsWith('.github/workflows/') || lower.includes('/.github/workflows/')) &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    return true;
  }
  if (lower.endsWith('.tf')) return true;
  if (baseName === 'dockerfile' || baseName.endsWith('.dockerfile') || baseName.startsWith('dockerfile.')) {
    return true;
  }
  if (includeAgentic && isAgenticScannablePath(relPosixPath)) {
    return true;
  }
  return false;
}

export interface DiscoveryResult {
  readonly files: readonly ScannableFile[];
  readonly skippedOversized: readonly string[];
  readonly skippedOutsideRoot: readonly string[];
}

/**
 * Safely discovers scannable workflow, Terraform, and Dockerfile files strictly
 * inside `scanDirCanonical` (contained within `canonicalRoot`), rejecting symlink
 * escapes, special device files/FIFOs, and oversized files (> 256 KiB).
 * Emits `filePath` relative to `canonicalRoot` (`GITHUB_WORKSPACE`) so SARIF URIs
 * always map cleanly to repository paths even when `repo-path` is a subdirectory (CR-76).
 */
export function discoverScannableFiles(
  canonicalRoot: string,
  scanDirCanonical: string,
  includeAgentic = false,
): DiscoveryResult {
  const files: ScannableFile[] = [];
  const skippedOversized: string[] = [];
  const skippedOutsideRoot: string[] = [];
  const visitedDirs = new Set<string>();

  function walk(dirPath: string, depth: number): void {
    if (depth > MAX_WALK_DEPTH || files.length >= MAX_DISCOVERED_FILES) return;

    let realDir: string;
    try {
      realDir = fs.realpathSync(dirPath);
    } catch {
      return;
    }
    if (!isWithinRoot(canonicalRoot, realDir) || !isWithinRoot(scanDirCanonical, realDir)) {
      skippedOutsideRoot.push(path.relative(canonicalRoot, dirPath));
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(realDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (files.length >= MAX_DISCOVERED_FILES) return;
      if (entry.name.includes('\0')) continue;
      if (IGNORED_DIRS.has(entry.name)) continue;

      const fullPath = path.join(realDir, entry.name);
      let lstat: fs.Stats;
      try {
        lstat = fs.lstatSync(fullPath);
      } catch {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        let targetReal: string;
        try {
          targetReal = fs.realpathSync(fullPath);
        } catch {
          skippedOutsideRoot.push(path.relative(canonicalRoot, fullPath));
          continue;
        }
        // Symlink MUST remain inside BOTH workspace root and scanDirCanonical
        if (!isWithinRoot(canonicalRoot, targetReal) || !isWithinRoot(scanDirCanonical, targetReal)) {
          skippedOutsideRoot.push(path.relative(canonicalRoot, fullPath));
          continue;
        }
        // SEC-44: Skip in-workspace symlinks pointing to or inside ignored directories (.git, node_modules, etc.)
        const relTargetFromRoot = path.relative(canonicalRoot, targetReal);
        const targetSegments = relTargetFromRoot ? relTargetFromRoot.split(path.sep) : [];
        if (
          (relTargetFromRoot.length > 0 && IGNORED_DIRS.has(path.basename(targetReal))) ||
          targetSegments.some((seg) => IGNORED_DIRS.has(seg))
        ) {
          continue;
        }
        let targetStat: fs.Stats;
        try {
          targetStat = fs.statSync(targetReal);
        } catch {
          continue;
        }
        if (targetStat.isDirectory()) {
          walk(targetReal, depth + 1);
          continue;
        }
        if (!targetStat.isFile()) continue;

        const relFromScan = path.relative(scanDirCanonical, fullPath).split(path.sep).join('/');
        const relFromWorkspace = path.relative(canonicalRoot, fullPath).split(path.sep).join('/');
        if (
          !relFromScan ||
          relFromScan.startsWith('..') ||
          path.isAbsolute(relFromScan) ||
          !relFromWorkspace ||
          relFromWorkspace.startsWith('..') ||
          path.isAbsolute(relFromWorkspace)
        ) {
          skippedOutsideRoot.push(relFromWorkspace || entry.name);
          continue;
        }
        if (!isTargetScannableFile(relFromScan, includeAgentic)) continue;

        const readRes = readRegularFileBounded(targetReal, MAX_WORKFLOW_FILE_BYTES);
        if (!readRes.ok) {
          if (readRes.reason === 'oversized') skippedOversized.push(relFromWorkspace);
          continue;
        }
        files.push({ filePath: relFromWorkspace, content: readRes.content });
        continue;
      }

      if (lstat.isDirectory()) {
        walk(fullPath, depth + 1);
        continue;
      }

      if (!lstat.isFile()) continue;

      const relFromScan = path.relative(scanDirCanonical, fullPath).split(path.sep).join('/');
      const relFromWorkspace = path.relative(canonicalRoot, fullPath).split(path.sep).join('/');
      if (
        !relFromScan ||
        relFromScan.startsWith('..') ||
        path.isAbsolute(relFromScan) ||
        !relFromWorkspace ||
        relFromWorkspace.startsWith('..') ||
        path.isAbsolute(relFromWorkspace)
      ) {
        skippedOutsideRoot.push(relFromWorkspace || entry.name);
        continue;
      }
      if (!isTargetScannableFile(relFromScan)) continue;

      const readRes = readRegularFileBounded(fullPath, MAX_WORKFLOW_FILE_BYTES);
      if (!readRes.ok) {
        if (readRes.reason === 'oversized') skippedOversized.push(relFromWorkspace);
        continue;
      }
      files.push({ filePath: relFromWorkspace, content: readRes.content });
    }
  }

  walk(scanDirCanonical, 0);
  return { files, skippedOversized, skippedOutsideRoot };
}

/**
 * Delegates SARIF 2.1.0 construction to shared `@nhi-as-code/core` `buildSarifReport` (CR-81).
 */
export function buildSarifLog(
  workflowFindings: readonly WorkflowFinding[],
  report: BlastRadiusReport,
): Record<string, unknown> {
  return buildSarifReport(report, { workflowFindings, toolVersion: '1.0.0' });
}

/**
 * Formats key/value pairs for GitHub Actions `GITHUB_OUTPUT` using a unique
 * cryptographically random `EOF_<randomHex>` delimiter per key (prevents multiline injection).
 */
export function formatGitHubOutput(outputs: Readonly<Record<string, string>>): string {
  const lines: string[] = [];
  for (const [key, rawVal] of Object.entries(outputs)) {
    if (!/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(key)) {
      throw new Error(`Invalid GITHUB_OUTPUT key "${key}"`);
    }
    const safeVal = redactSecrets(String(rawVal));
    let delimiter = `EOF_${crypto.randomBytes(16).toString('hex')}`;
    while (safeVal.includes(delimiter)) {
      delimiter = `EOF_${crypto.randomBytes(16).toString('hex')}`;
    }
    lines.push(`${key}<<${delimiter}`);
    lines.push(safeVal);
    lines.push(delimiter);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Validates digest upload URL via shared `@nhi-as-code/core` `validateOutboundUrl` (CR-81, SEC-17):
 * - Strictly `https:` by default (`allowInsecureLocalhost = false`); never enabled by default in Action runs.
 * - Blocks trailing-dot DNS bypasses, RFC 1918, CGNAT, cloud metadata, IPv4-mapped/tunneled IPv6,
 *   single-label internal hostnames, non-standard ports, and embedded credentials.
 */
export function validateUploadUrl(rawUrl: string, allowInsecureLocalhost = false): URL {
  return validateOutboundUrl(rawUrl, { allowInsecureLocalhost });
}

/**
 * Uploads a strictly metadata-only NHI posture digest after running `assertZeroRawSecrets()`.
 */
export async function uploadMetadataDigest(params: {
  readonly uploadUrl: string;
  readonly orgSlug: string;
  readonly apiKey?: string;
  readonly repository?: string;
  readonly commitSha?: string;
  readonly report: BlastRadiusReport;
  readonly workflowFindings: readonly WorkflowFinding[];
  readonly allowInsecureLocalhost?: boolean;
}): Promise<{ readonly ok: boolean; readonly status: number }> {
  const validatedUrl = validateUploadUrl(params.uploadUrl, params.allowInsecureLocalhost ?? false);

  let cleanApiKey: string | undefined;
  if (params.apiKey !== undefined && params.apiKey.length > 0) {
    const trimmed = params.apiKey.trim();
    if (trimmed.length > 0) {
      if (/[\s\u0000-\u001F\u007F]/.test(trimmed)) {
        throw new Error('Invalid api-key: must not contain whitespace or control characters');
      }
      cleanApiKey = trimmed;
    }
  }

  const sanitizedWorkflowFindings = redactObjectSecrets(
    params.workflowFindings.map((wf) => ({
      id: wf.id,
      ruleId: wf.ruleId,
      severity: wf.severity,
      provider: wf.provider,
      filePath: wf.filePath,
      line: wf.line,
      title: redactSecrets(wf.title),
      description: redactSecrets(wf.description),
      evidenceSnippet: redactSecrets(wf.evidenceSnippet),
      remediationHint: redactSecrets(wf.remediationHint),
      remediationType: wf.remediationType,
      ...(wf.actionRef ? { actionRef: wf.actionRef } : {}),
      ...(wf.secretRefName ? { secretRefName: wf.secretRefName } : {}),
    })),
  );

  const digestPayload = {
    schemaVersion: SCHEMA_VERSIONS.inventorySnapshot,
    orgSlug: params.orgSlug,
    source: 'github_action',
    filesScanned: params.report.filesScanned,
    ...(params.repository ? { repository: params.repository } : {}),
    ...(params.commitSha ? { commitSha: params.commitSha } : {}),
    generatedAt: params.report.generatedAt,
    identities: [],
    workflowFindings: sanitizedWorkflowFindings,
    summary: {
      blastRadiusScore: params.report.blastRadiusScore,
      postureScore: params.report.postureScore,
      grade: params.report.grade,
      zeroStaticKeys: params.report.zeroStaticKeys,
      unpinnedActionCount: params.report.unpinnedActionCount,
      ghostActionChainDetected: params.report.ghostActionChainDetected,
    },
  };

  assertNoPrototypePollution(digestPayload);
  // INV-2: Hard client-side firewall before any bytes leave the runner
  assertZeroRawSecrets(digestPayload, 'nhi-action-digest-upload');

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'nhi-as-code-action/1.0.0',
  };
  if (cleanApiKey) {
    headers['Authorization'] = `Bearer ${cleanApiKey}`;
  }

  let res: Response;
  try {
    res = await fetch(validatedUrl.toString(), {
      method: 'POST',
      headers,
      body: JSON.stringify(digestPayload),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    // SEC-17: Always scrub cleanApiKey and recognized secrets from thrown fetch errors
    const rawMsg = err instanceof Error ? err.message : String(err);
    let scrubbed = redactSecrets(rawMsg);
    if (cleanApiKey && cleanApiKey.length >= 4) {
      scrubbed = scrubbed.split(cleanApiKey).join('[REDACTED:api_key]');
      const encodedKey = encodeURIComponent(cleanApiKey);
      if (encodedKey !== cleanApiKey) {
        scrubbed = scrubbed.split(encodedKey).join('[REDACTED:api_key]');
      }
    }
    throw new Error(`Metadata digest upload failed: ${scrubbed}`);
  }

  try {
    if (!res.ok) {
      throw new Error(`Metadata digest upload failed with HTTP ${res.status}`);
    }
    return { ok: true, status: res.status };
  } finally {
    await res.body?.cancel().catch(() => {});
  }
}

function shouldFailRun(report: BlastRadiusReport, failOn: FailOnThreshold): boolean {
  if (failOn === 'none') return false;
  if (failOn === 'critical') return report.severityCounts.critical > 0;
  if (failOn === 'high') {
    return report.severityCounts.critical > 0 || report.severityCounts.high > 0;
  }
  return (
    report.severityCounts.critical > 0 ||
    report.severityCounts.high > 0 ||
    report.severityCounts.medium > 0
  );
}

/**
 * Main programmatic entrypoint for the NHI-as-Code GitHub Action.
 */
export async function runAction(options: ActionOptions): Promise<ActionResult> {
  const extraSecrets = options.apiKey ? [options.apiKey.trim()] : [];
  const log = (msg: string): void => {
    const safe = sanitizeLogLine(msg, extraSecrets);
    if (options.logger) {
      options.logger(safe);
    } else {
      console.log(safe);
    }
  };

  const failOnInput = options.failOn ?? 'high';
  assertNoControlChars(failOnInput, 'fail-on');
  const failOnRaw = failOnInput.trim().toLowerCase() as FailOnThreshold;
  if (!VALID_FAIL_ON.has(failOnRaw)) {
    throw new Error(`Invalid fail-on value "${sanitizeLogLine(failOnInput, extraSecrets)}": expected critical | high | medium | none`);
  }

  const workspaceRoot = fs.realpathSync(options.workspaceDir);
  const repoPathInput = options.repoPath ?? '.';
  assertNoControlChars(repoPathInput, 'repo-path');
  const scanTarget = resolveContainedPath(workspaceRoot, repoPathInput);
  const scanStat = fs.statSync(scanTarget);
  if (!scanStat.isDirectory()) {
    throw new Error('repo-path must be a directory inside workspace');
  }

  const sarifOutputInput = (options.sarifOutput ?? 'nhi-as-code.sarif.json').trim() || 'nhi-as-code.sarif.json';
  assertNoControlChars(sarifOutputInput, 'sarif-output');
  const sarifAbsolutePath = resolveContainedPath(workspaceRoot, sarifOutputInput, {
    allowMissingLeaf: true,
    forbidSymlinks: true,
  });
  const sarifRelPath = path.relative(workspaceRoot, sarifAbsolutePath).split(path.sep).join('/');

  const rawOrgSlug =
    (options.orgSlug && options.orgSlug.trim()) ||
    (options.repository ? options.repository.split('/')[0] : undefined) ||
    'local-repo';
  assertNoControlChars(rawOrgSlug, 'org-slug');
  const orgSlug = rawOrgSlug;

  const detonateEnabled = options.detonate === true;
  const discovery = discoverScannableFiles(workspaceRoot, scanTarget, detonateEnabled);
  const scanResult = scanRepositoryFiles(discovery.files);

  let detonationReport: DetonationReport | undefined;
  const combinedFindings: WorkflowFinding[] = [...scanResult.findings];
  if (detonateEnabled) {
    detonationReport = runDeterministicDetonation(discovery.files, {
      repoPath: repoPathInput,
      sweeps: 1,
      env: {},
    });
    combinedFindings.push(...detonationFindingsToWorkflowFindings(detonationReport));
  }

  const report = evaluatePolicies({
    orgId: orgSlug,
    identities: [],
    workflowFindings: combinedFindings,
    filesScanned: scanResult.filesScanned,
  });

  // Build SARIF 2.1.0 via shared core generator (enforces redactObjectSecrets + assertZeroRawSecrets)
  const sarifLog = buildSarifLog(combinedFindings, report);
  writeContainedFileNoFollow(workspaceRoot, sarifAbsolutePath, `${JSON.stringify(sarifLog, null, 2)}\n`);

  let digestUploaded = false;
  if (options.uploadDigestUrl && options.uploadDigestUrl.trim().length > 0) {
    await uploadMetadataDigest({
      uploadUrl: options.uploadDigestUrl.trim(),
      orgSlug,
      apiKey: options.apiKey,
      repository: options.repository,
      commitSha: options.commitSha,
      report,
      workflowFindings: combinedFindings,
      allowInsecureLocalhost: options.allowInsecureLocalhost ?? false,
    });
    digestUploaded = true;
    log(`uploaded zero-secret metadata digest for org "${orgSlug}".`);
  }

  const outputs: Record<string, string> = {
    'blast-radius-score': String(report.blastRadiusScore),
    'posture-score': String(report.postureScore),
    grade: report.grade,
    'finding-count': String(report.findings.length),
    'critical-count': String(report.severityCounts.critical),
    'high-count': String(report.severityCounts.high),
    'zero-static-keys': String(report.zeroStaticKeys),
    'sarif-path': sarifRelPath,
    'digest-uploaded': String(digestUploaded),
    'detonation-failed-probes': String(detonationReport?.summary.failedProbes ?? 0),
    'detonation-oracles-triggered': (detonationReport?.summary.oraclesTriggered ?? []).join(','),
  };

  if (options.githubOutputPath && options.githubOutputPath.trim().length > 0) {
    assertNoControlChars(options.githubOutputPath, 'GITHUB_OUTPUT');
    fs.appendFileSync(options.githubOutputPath, formatGitHubOutput(outputs), 'utf8');
  }

  log(
    `scan complete: files=${scanResult.filesScanned} findings=${report.findings.length} ` +
      `blastRadius=${report.blastRadiusScore}/100 posture=${report.postureScore}/100 grade=${report.grade.toUpperCase()} ` +
      `sarif=${sarifRelPath}` +
      (detonationReport ? ` detonationFailed=${detonationReport.summary.failedProbes}/${detonationReport.summary.totalProbes}` : ''),
  );

  const shouldFail = shouldFailRun(report, failOnRaw);
  return {
    report,
    workflowFindings: combinedFindings,
    ...(detonationReport ? { detonationReport } : {}),
    filesScanned: scanResult.filesScanned,
    skippedOversized: [...discovery.skippedOversized, ...scanResult.skippedOversized],
    skippedOutsideRoot: discovery.skippedOutsideRoot,
    sarifPath: sarifRelPath,
    sarifAbsolutePath,
    digestUploaded,
    shouldFail,
    outputs,
  };
}

/**
 * Reads a GitHub Actions input from `process.env`, supporting BOTH native JS Action
 * hyphenated names (`INPUT_REPO-PATH`) and legacy underscored names (`INPUT_REPO_PATH`).
 */
function readActionInput(name: string, fallback = ''): string {
  const upper = name.toUpperCase();
  const hyphenKey = `INPUT_${upper}`;
  const underscoreKey = `INPUT_${upper.replace(/-/g, '_')}`;
  const val = process.env[hyphenKey] ?? process.env[underscoreKey];
  return val !== undefined && val !== '' ? val : fallback;
}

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
  const rawApiKey = readActionInput('api-key', '');
  const envSecrets = rawApiKey ? [rawApiKey.trim()] : [];
  const failOnSetting = readActionInput('fail-on', 'high');

  runAction({
    workspaceDir: process.env.GITHUB_WORKSPACE || process.cwd(),
    repoPath: readActionInput('repo-path', '.'),
    failOn: failOnSetting,
    sarifOutput: readActionInput('sarif-output', 'nhi-as-code.sarif.json'),
    uploadDigestUrl: readActionInput('upload-digest-url', ''),
    orgSlug: readActionInput('org-slug', process.env.GITHUB_REPOSITORY_OWNER || ''),
    apiKey: rawApiKey,
    githubOutputPath: process.env.GITHUB_OUTPUT || '',
    repository: process.env.GITHUB_REPOSITORY || '',
    commitSha: process.env.GITHUB_SHA || '',
    detonate: readActionInput('detonate', 'false').trim().toLowerCase() === 'true',
  })
    .then((result) => {
      if (result.shouldFail) {
        console.error(
          sanitizeLogLine(
            `failed gate (fail-on=${failOnSetting}): ` +
              `${result.report.severityCounts.critical} critical, ${result.report.severityCounts.high} high, ` +
              `${result.report.severityCounts.medium} medium findings.`,
            envSecrets,
          ),
        );
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error(
        sanitizeLogLine(
          `action error: ${err instanceof Error ? err.message : String(err)}`,
          envSecrets,
        ),
      );
      process.exitCode = 1;
    });
}
