/**
 * Local repository static scanner for `.github/workflows/*.{yml,yaml}`, `*.tf`, and `Dockerfile*`.
 *
 * CRITICAL SECURITY INVARIANT (INV-7: Path-Traversal & Symlink Containment):
 * 1. Rejects NUL bytes (`\0`) in any path.
 * 2. Resolves repository root via `fs.realpathSync` and verifies it is a directory.
 * 3. Every visited directory and opened file is verified via `fs.realpathSync` to resolve
 *    STRICTLY inside the canonical repository root (`real === root || real.startsWith(root + path.sep)`).
 * 4. Symlinks escaping the repository root (or dangling/broken symlinks) are REJECTED and NEVER read.
 * 5. Special files (FIFOs, sockets, device nodes) are REJECTED.
 * 6. Skips `.git`, `node_modules`, and vendor/build directories.
 * 7. Enforces `MAX_WORKFLOW_FILE_BYTES` (256 KiB) BEFORE reading file content and enforces
 *    a hard cap of 500 scanned files (`MAX_SCANNED_FILES = 500`).
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_WORKFLOW_FILE_BYTES,
  scanRepositoryFiles,
} from '../../../core/src/index.ts';
import type { ScannableFile, WorkflowFinding } from '../../../core/src/index.ts';

export const MAX_SCANNED_FILES = 500;
const MAX_DIR_DEPTH = 24;

const SKIPPED_DIR_NAMES = new Set<string>([
  '.git',
  'node_modules',
  '.terraform',
  '.next',
  'dist',
  'build',
  'vendor',
  '.venv',
  '__pycache__',
]);

export class PathContainmentError extends Error {
  readonly code: string;

  constructor(message: string, code = 'PATH_CONTAINMENT_VIOLATION') {
    super(message);
    this.name = 'PathContainmentError';
    this.code = code;
  }
}

export interface RejectedPathRecord {
  readonly relativePath: string;
  readonly reason: 'symlink_escape' | 'broken_symlink' | 'special_file' | 'traversal_rejected' | 'read_error';
}

export interface LocalRepoScanOptions {
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
}

export interface LocalRepoScanResult {
  readonly repoRoot: string;
  readonly filesScanned: number;
  readonly scannableFiles: readonly ScannableFile[];
  readonly skippedOversized: readonly string[];
  readonly rejectedPaths: readonly RejectedPathRecord[];
  readonly truncatedByFileCap: boolean;
  readonly findings: readonly WorkflowFinding[];
}

export function assertNoNullBytes(p: string, label = 'path'): void {
  if (typeof p !== 'string' || p.length === 0 || p.includes('\0')) {
    throw new PathContainmentError(`Invalid ${label}: empty or contains NUL byte`, 'INVALID_PATH');
  }
}

export function isStrictlyContained(canonicalRoot: string, canonicalTarget: string): boolean {
  if (canonicalTarget === canonicalRoot) return true;
  const rootPrefix = canonicalRoot.endsWith(path.sep) ? canonicalRoot : `${canonicalRoot}${path.sep}`;
  return canonicalTarget.startsWith(rootPrefix);
}

/**
 * Resolves `targetPath` relative to `rootDir`, canonicalizing via `fs.realpathSync`
 * and throwing `PathContainmentError` if it escapes `rootDir` or uses symlinks to escape.
 */
export function resolveContainedExistingPath(rootDir: string, targetPath: string): string {
  assertNoNullBytes(rootDir, 'rootDir');
  assertNoNullBytes(targetPath, 'targetPath');

  const canonicalRoot = fs.realpathSync(rootDir);
  const candidate = path.isAbsolute(targetPath) ? targetPath : path.resolve(canonicalRoot, targetPath);

  // Check lexical containment before touching realpath
  const normalizedCandidate = path.normalize(candidate);
  if (!isStrictlyContained(canonicalRoot, normalizedCandidate)) {
    throw new PathContainmentError(`Path "${targetPath}" escapes repository root`, 'TRAVERSAL_ESCAPE');
  }

  let canonicalTarget: string;
  try {
    canonicalTarget = fs.realpathSync(normalizedCandidate);
  } catch {
    throw new PathContainmentError(`Path "${targetPath}" does not exist or is a broken symlink`, 'BROKEN_PATH');
  }

  if (!isStrictlyContained(canonicalRoot, canonicalTarget)) {
    throw new PathContainmentError(
      `Symlink target for "${targetPath}" escapes repository root`,
      'SYMLINK_ESCAPE',
    );
  }

  return canonicalTarget;
}

/**
 * Resolves a destination path intended for writing under `rootDir` (where the target file
 * or intermediate subdirectories may not exist yet).
 * Inspects EVERY path segment from `canonicalRoot` to `resolvedDest` via `fs.lstatSync`
 * (never `existsSync`, which returns false on dangling symlinks!) and rejects any symlink
 * (live or dangling) or non-regular file at the leaf.
 */
export function resolveContainedWritePath(rootDir: string, relativeDestPath: string): string {
  assertNoNullBytes(rootDir, 'rootDir');
  assertNoNullBytes(relativeDestPath, 'destinationPath');

  if (path.isAbsolute(relativeDestPath)) {
    throw new PathContainmentError('Write destination must be relative to output directory', 'ABSOLUTE_DEST');
  }

  const canonicalRoot = fs.realpathSync(rootDir);
  const resolvedDest = path.resolve(canonicalRoot, relativeDestPath);
  if (!isStrictlyContained(canonicalRoot, resolvedDest) || resolvedDest === canonicalRoot) {
    throw new PathContainmentError(`Destination "${relativeDestPath}" escapes output directory`, 'TRAVERSAL_ESCAPE');
  }

  const relFromRoot = path.relative(canonicalRoot, resolvedDest);
  const segments = relFromRoot.split(path.sep).filter(Boolean);
  let cursor = canonicalRoot;

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    const isLeaf = i === segments.length - 1;
    cursor = path.join(cursor, seg);

    let st: fs.Stats;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') {
        // Component does not exist yet (and is NOT a dangling symlink, which lstatSync WOULD return!)
        break;
      }
      throw new PathContainmentError(`Cannot inspect write destination segment "${seg}"`, 'STAT_ERROR');
    }

    if (st.isSymbolicLink()) {
      throw new PathContainmentError(
        `Refusing write through symlink "${relativeDestPath}" (live or dangling symlinks forbidden)`,
        'SYMLINK_ESCAPE',
      );
    }

    if (isLeaf && !st.isFile()) {
      throw new PathContainmentError(
        `Write destination "${relativeDestPath}" exists and is not a regular file`,
        'NOT_REGULAR_FILE',
      );
    }
    if (!isLeaf && !st.isDirectory()) {
      throw new PathContainmentError(
        `Intermediate path segment "${seg}" is not a directory`,
        'NOT_DIRECTORY',
      );
    }
  }

  return resolvedDest;
}

/**
 * TOCTOU-safe bounded file reader using pre-open `lstatSync` (rejecting symlinks and
 * FIFOs/special files BEFORE `openSync` so named pipes can never block — L-06) plus
 * `O_NOFOLLOW | O_NONBLOCK` + `fstatSync` + capped `readSync` loop.
 * Returns `null` if file exceeds `maxBytes`.
 */
export function readBoundedFileNoFollow(filePath: string, maxBytes: number): string | null {
  const preStat = fs.lstatSync(filePath);
  if (preStat.isSymbolicLink()) {
    throw new PathContainmentError('Refusing to open symlink', 'SYMLINK_ESCAPE');
  }
  if (!preStat.isFile()) {
    throw new PathContainmentError('Target is not a regular file', 'SPECIAL_FILE');
  }

  const flags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new PathContainmentError('Target is not a regular file', 'SPECIAL_FILE');
    }
    if (stat.size > maxBytes) {
      return null;
    }

    const chunks: Buffer[] = [];
    let total = 0;
    const bufSize = Math.min(65_536, maxBytes + 1);
    const scratch = Buffer.allocUnsafe(bufSize);

    while (true) {
      const remainingCap = maxBytes + 1 - total;
      const toRead = Math.min(scratch.length, remainingCap);
      const bytesRead = fs.readSync(fd, scratch, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        return null;
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function isTargetScannableRelPath(relPosixPath: string): boolean {
  const lower = relPosixPath.toLowerCase();
  const baseName = lower.split('/').pop() ?? '';

  // GitHub Actions workflows
  if (
    (lower.startsWith('.github/workflows/') || lower.includes('/.github/workflows/')) &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    return true;
  }

  // Terraform files
  if (lower.endsWith('.tf')) {
    return true;
  }

  // Dockerfiles
  if (baseName === 'dockerfile' || baseName.startsWith('dockerfile.') || baseName.endsWith('.dockerfile')) {
    return true;
  }

  return false;
}

/**
 * Recursively scans a local repository for GitHub Actions workflows, Terraform files,
 * and Dockerfiles with strict INV-7 containment, size bounds, and file-count caps.
 */
export function scanLocalRepository(
  repoDir: string,
  options?: LocalRepoScanOptions,
): LocalRepoScanResult {
  assertNoNullBytes(repoDir, 'repoDir');

  let canonicalRoot: string;
  try {
    canonicalRoot = fs.realpathSync(repoDir);
  } catch {
    throw new PathContainmentError(`Repository directory does not exist: ${repoDir}`, 'ROOT_NOT_FOUND');
  }

  const rootStat = fs.statSync(canonicalRoot);
  if (!rootStat.isDirectory()) {
    throw new PathContainmentError(`Repository path is not a directory: ${repoDir}`, 'ROOT_NOT_DIR');
  }

  const maxFiles = Math.max(1, Math.min(options?.maxFiles ?? MAX_SCANNED_FILES, MAX_SCANNED_FILES));
  const maxFileBytes = Math.max(1, Math.min(options?.maxFileBytes ?? MAX_WORKFLOW_FILE_BYTES, MAX_WORKFLOW_FILE_BYTES));

  const scannableFiles: ScannableFile[] = [];
  const skippedOversized: string[] = [];
  const rejectedPaths: RejectedPathRecord[] = [];
  const visitedRealDirs = new Set<string>([canonicalRoot]);
  let truncatedByFileCap = false;

  function walkDir(currentDir: string, depth: number): void {
    if (depth > MAX_DIR_DEPTH) return;
    if (truncatedByFileCap) return;

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    // Sort deterministically
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (truncatedByFileCap) return;

      if (entry.name.includes('\0')) {
        rejectedPaths.push({ relativePath: '<null-byte>', reason: 'traversal_rejected' });
        continue;
      }

      const fullPath = path.join(currentDir, entry.name);
      const relPosix = path.relative(canonicalRoot, fullPath).split(path.sep).join('/');

      let lstat: fs.Stats;
      try {
        lstat = fs.lstatSync(fullPath);
      } catch {
        rejectedPaths.push({ relativePath: relPosix, reason: 'read_error' });
        continue;
      }

      // Skip excluded directories immediately before following anything
      if (lstat.isDirectory() && SKIPPED_DIR_NAMES.has(entry.name)) {
        continue;
      }

      // Resolve realpath for EVERY entry (especially symlinks) and enforce strict root containment
      let realEntryPath: string;
      try {
        realEntryPath = fs.realpathSync(fullPath);
      } catch {
        rejectedPaths.push({
          relativePath: relPosix,
          reason: lstat.isSymbolicLink() ? 'broken_symlink' : 'read_error',
        });
        continue;
      }

      if (!isStrictlyContained(canonicalRoot, realEntryPath)) {
        rejectedPaths.push({
          relativePath: relPosix,
          reason: lstat.isSymbolicLink() ? 'symlink_escape' : 'traversal_rejected',
        });
        continue;
      }

      let realStat: fs.Stats;
      try {
        realStat = fs.statSync(realEntryPath);
      } catch {
        rejectedPaths.push({ relativePath: relPosix, reason: 'read_error' });
        continue;
      }

      if (realStat.isDirectory()) {
        if (SKIPPED_DIR_NAMES.has(entry.name) || SKIPPED_DIR_NAMES.has(path.basename(realEntryPath))) {
          continue;
        }
        if (visitedRealDirs.has(realEntryPath)) {
          continue; // Prevent symlink directory loops
        }
        visitedRealDirs.add(realEntryPath);
        walkDir(realEntryPath, depth + 1);
        continue;
      }

      if (!realStat.isFile()) {
        // Reject FIFOs, sockets, block/character devices
        rejectedPaths.push({ relativePath: relPosix, reason: 'special_file' });
        continue;
      }

      if (!isTargetScannableRelPath(relPosix)) {
        continue;
      }

      // L-08: Only set truncatedByFileCap when an additional scannable file actually exceeds maxFiles!
      if (scannableFiles.length >= maxFiles) {
        truncatedByFileCap = true;
        return;
      }

      // Enforce MAX_WORKFLOW_FILE_BYTES before loading file into memory
      if (realStat.size > maxFileBytes) {
        skippedOversized.push(relPosix);
        continue;
      }

      try {
        const content = readBoundedFileNoFollow(realEntryPath, maxFileBytes);
        if (content === null) {
          skippedOversized.push(relPosix);
          continue;
        }
        scannableFiles.push({ filePath: relPosix, content });
      } catch {
        rejectedPaths.push({ relativePath: relPosix, reason: 'read_error' });
      }
    }
  }

  walkDir(canonicalRoot, 0);

  const scanResult = scanRepositoryFiles(scannableFiles, { maxFileBytes });
  const combinedSkipped = [...new Set([...skippedOversized, ...scanResult.skippedOversized])];

  return {
    repoRoot: canonicalRoot,
    filesScanned: scanResult.filesScanned,
    scannableFiles,
    skippedOversized: combinedSkipped,
    rejectedPaths,
    truncatedByFileCap,
    findings: scanResult.findings,
  };
}
