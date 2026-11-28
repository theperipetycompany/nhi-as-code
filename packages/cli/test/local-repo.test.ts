import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { MAX_WORKFLOW_FILE_BYTES } from '../../core/src/index.ts';
import {
  PathContainmentError,
  resolveContainedExistingPath,
  resolveContainedWritePath,
  scanLocalRepository,
} from '../src/providers/local-repo.ts';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('local-repo scans workflows, Terraform, and Dockerfiles while skipping .git and node_modules', () => {
  const repo = makeTempDir('nhi-repo-clean-');
  try {
    fs.mkdirSync(path.join(repo, '.github', 'workflows'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'infra'), { recursive: true });
    fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'node_modules', 'pkg'), { recursive: true });

    fs.writeFileSync(
      path.join(repo, '.github', 'workflows', 'deploy.yml'),
      `name: Deploy\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}\n`,
    );
    fs.writeFileSync(
      path.join(repo, 'infra', 'oidc.tf'),
      `variable "sub" { default = "repo:acme/*" }\n`,
    );
    fs.writeFileSync(
      path.join(repo, 'Dockerfile.prod'),
      `FROM node:22-alpine\nENV AWS_SECRET_ACCESS_KEY=placeholder\n`,
    );
    // Files inside .git and node_modules must be ignored
    fs.writeFileSync(path.join(repo, '.git', 'bad.tf'), `resource "aws_iam_access_key" "x" {}\n`);
    fs.writeFileSync(path.join(repo, 'node_modules', 'pkg', 'Dockerfile'), `ENV GH_PAT=x\n`);

    const result = scanLocalRepository(repo);
    assert.equal(result.filesScanned, 3);
    assert.ok(result.findings.some((f) => f.ruleId === 'NHI-WF-004'));
    assert.ok(result.findings.some((f) => f.ruleId === 'NHI-WF-001'));
    assert.ok(result.findings.some((f) => f.ruleId === 'NHI-TF-001'));
    assert.ok(result.findings.some((f) => f.ruleId === 'NHI-DF-001'));
    assert.equal(result.scannableFiles.some((f) => f.filePath.includes('.git/')), false);
    assert.equal(result.scannableFiles.some((f) => f.filePath.includes('node_modules/')), false);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('INV-7: local-repo blocks symlink file escape, symlink dir escape, and symlink cycles', () => {
  const repo = makeTempDir('nhi-repo-escape-');
  const outside = makeTempDir('nhi-outside-');
  try {
    const outsideFile = path.join(outside, 'secret.tf');
    fs.writeFileSync(outsideFile, 'resource "aws_iam_access_key" "leaked_outside" {}\n');
    fs.mkdirSync(path.join(repo, '.github', 'workflows'), { recursive: true });

    // 1. Symlink file inside .github/workflows pointing outside repo
    fs.symlinkSync(outsideFile, path.join(repo, '.github', 'workflows', 'escape.yml'));
    // 2. Symlink directory pointing outside repo
    fs.symlinkSync(outside, path.join(repo, 'escaped-dir'));
    // 3. Broken symlink
    fs.symlinkSync(path.join(outside, 'nonexistent.tf'), path.join(repo, 'broken.tf'));
    // 4. Symlink directory cycle pointing back to repo root
    fs.symlinkSync(repo, path.join(repo, 'loop-dir'));

    const result = scanLocalRepository(repo);
    assert.equal(result.filesScanned, 0);
    assert.equal(result.findings.length, 0);
    assert.ok(result.rejectedPaths.some((r) => r.relativePath === '.github/workflows/escape.yml' && r.reason === 'symlink_escape'));
    assert.ok(result.rejectedPaths.some((r) => r.relativePath === 'escaped-dir' && r.reason === 'symlink_escape'));
    assert.ok(result.rejectedPaths.some((r) => r.relativePath === 'broken.tf' && r.reason === 'broken_symlink'));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('INV-7: path containment helpers reject ../ traversal, symlink escapes, and NUL bytes', () => {
  const repo = makeTempDir('nhi-contain-');
  const outside = makeTempDir('nhi-contain-out-');
  try {
    const outsideTarget = path.join(outside, 'passwd');
    fs.writeFileSync(outsideTarget, 'root:x:0:0');
    fs.symlinkSync(outsideTarget, path.join(repo, 'link-out'));
    fs.symlinkSync(outside, path.join(repo, 'dir-out'));

    assert.throws(
      () => resolveContainedExistingPath(repo, '../../etc/passwd'),
      PathContainmentError,
    );
    assert.throws(
      () => resolveContainedExistingPath(repo, 'link-out'),
      PathContainmentError,
    );
    assert.throws(
      () => resolveContainedExistingPath(repo, 'safe\0.yml'),
      PathContainmentError,
    );
    assert.throws(
      () => resolveContainedWritePath(repo, '../escape.txt'),
      PathContainmentError,
    );
    assert.throws(
      () => resolveContainedWritePath(repo, 'dir-out/pwn.txt'),
      PathContainmentError,
    );

    // HIGH-1 (sec-appsec): Dangling leaf symlink & dangling directory symlink MUST be rejected!
    fs.symlinkSync(path.join(outside, 'brand-new-outside.yml'), path.join(repo, 'dangling-leaf.yml'));
    fs.symlinkSync(path.join(outside, 'nonexistent-outside-dir'), path.join(repo, 'dangling-dir'));
    assert.throws(
      () => resolveContainedWritePath(repo, 'dangling-leaf.yml'),
      (err: unknown) => err instanceof PathContainmentError && err.code === 'SYMLINK_ESCAPE',
    );
    assert.throws(
      () => resolveContainedWritePath(repo, 'dangling-dir/pwn.yml'),
      (err: unknown) => err instanceof PathContainmentError && err.code === 'SYMLINK_ESCAPE',
    );
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('INV-7 & L-08: local-repo skips oversized files (>256 KiB) and sets truncatedByFileCap accurately', () => {
  const repo = makeTempDir('nhi-bounds-');
  try {
    fs.writeFileSync(path.join(repo, 'huge.tf'), '#'.repeat(MAX_WORKFLOW_FILE_BYTES + 1024));
    for (let i = 0; i < 4; i++) {
      fs.writeFileSync(path.join(repo, `mod-${i}.tf`), `locals { v = ${i} }\n`);
    }
    // Exact count == maxFiles MUST NOT set truncatedByFileCap (L-08)
    const exact = scanLocalRepository(repo, { maxFiles: 4 });
    assert.ok(exact.skippedOversized.includes('huge.tf'));
    assert.equal(exact.filesScanned, 4);
    assert.equal(exact.truncatedByFileCap, false);

    // One more scannable file beyond maxFiles MUST set truncatedByFileCap = true
    fs.writeFileSync(path.join(repo, 'mod-4.tf'), `locals { v = 4 }\n`);
    const over = scanLocalRepository(repo, { maxFiles: 4 });
    assert.equal(over.filesScanned, 4);
    assert.equal(over.truncatedByFileCap, true);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
