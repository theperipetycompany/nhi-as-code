import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  discoverScannableFiles,
  formatGitHubOutput,
  resolveContainedPath,
  runAction,
  sanitizeLogLine,
  uploadMetadataDigest,
  validateUploadUrl,
} from '../src/index.ts';
import { evaluatePolicies } from '../../core/src/index.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('@nhiascode/action scanning, SARIF 2.1.0 & fail-on gates', () => {
  it('scans workflows/terraform/Dockerfile, writes SARIF 2.1.0, and evaluates fail-on thresholds', async () => {
    const ws = makeTempDir('nhi-action-ws-');
    const ghOutput = path.join(ws, 'github_output.txt');
    try {
      const wfDir = path.join(ws, '.github', 'workflows');
      fs.mkdirSync(wfDir, { recursive: true });
      fs.writeFileSync(
        path.join(wfDir, 'deploy.yml'),
        [
          'name: Deploy',
          'on: push',
          'permissions: write-all',
          'jobs:',
          '  ship:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - uses: actions/checkout@v4',
          '      - uses: aws-actions/configure-aws-credentials@v4',
          '        with:',
          '          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}',
          '          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}',
        ].join('\n'),
        'utf8',
      );

      fs.writeFileSync(
        path.join(ws, 'oidc.tf'),
        'variable "sub" { default = "repo:acme/*" }\n',
        'utf8',
      );

      const logs: string[] = [];
      const res = await runAction({
        workspaceDir: ws,
        repoPath: '.',
        failOn: 'high',
        sarifOutput: 'reports/nhi.sarif.json',
        githubOutputPath: ghOutput,
        repository: 'acme-saas/api',
        logger: (l) => logs.push(l),
      });

      assert.equal(res.filesScanned, 2);
      assert.equal(res.shouldFail, true);
      assert.ok(res.report.blastRadiusScore >= 50);
      assert.equal(res.sarifPath, 'reports/nhi.sarif.json');

      const sarif = JSON.parse(fs.readFileSync(res.sarifAbsolutePath, 'utf8'));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].tool.driver.name, 'NHI-as-Code');
      assert.ok(sarif.runs[0].results.length >= 3);
      assert.ok(sarif.runs[0].tool.driver.rules.length >= 3);

      const outContent = fs.readFileSync(ghOutput, 'utf8');
      assert.match(outContent, /blast-radius-score<<EOF_[0-9a-f]{32}\n/);
      assert.match(outContent, /sarif-path<<EOF_[0-9a-f]{32}\nreports\/nhi\.sarif\.json\nEOF_/);

      // Verify fail-on: none passes
      const passRes = await runAction({
        workspaceDir: ws,
        repoPath: '.',
        failOn: 'none',
        sarifOutput: 'reports/nhi2.sarif.json',
        logger: () => {},
      });
      assert.equal(passRes.shouldFail, false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('emits SARIF artifactLocation.uri relative to GITHUB_WORKSPACE when repo-path is a subdirectory (CR-76)', async () => {
    const ws = makeTempDir('nhi-action-sub-');
    try {
      const subWfDir = path.join(ws, 'services', 'api', '.github', 'workflows');
      fs.mkdirSync(subWfDir, { recursive: true });
      fs.writeFileSync(
        path.join(subWfDir, 'ci.yml'),
        'name: API CI\non: push\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
        'utf8',
      );

      const res = await runAction({
        workspaceDir: ws,
        repoPath: 'services/api',
        failOn: 'none',
        sarifOutput: 'nhi-sub.sarif.json',
        logger: () => {},
      });

      assert.equal(res.filesScanned, 1);
      const sarif = JSON.parse(fs.readFileSync(res.sarifAbsolutePath, 'utf8')) as {
        runs: Array<{ results: Array<{ locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }> }>;
      };
      const uris = sarif.runs[0]!.results.map((r) => r.locations[0]!.physicalLocation.artifactLocation.uri);
      assert.ok(uris.length >= 1);
      for (const uri of uris) {
        assert.equal(uri, 'services/api/.github/workflows/ci.yml');
      }
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('executes cleanly when invoked directly via a symlinked entrypoint (CR-03)', () => {
    const ws = makeTempDir('nhi-action-symrun-');
    try {
      const linkPath = path.join(ws, 'action-symlink.ts');
      fs.symlinkSync(path.resolve(__dirname, '../src/index.ts'), linkPath);
      const out = execFileSync(process.execPath, ['--experimental-strip-types', linkPath], {
        env: {
          ...process.env,
          GITHUB_WORKSPACE: ws,
          'INPUT_REPO-PATH': '.',
          'INPUT_FAIL-ON': 'none',
          'INPUT_SARIF-OUTPUT': 'sym.sarif.json',
        },
        encoding: 'utf8',
        timeout: 5_000,
      });
      assert.ok(out.includes('scan complete:'), `Expected scan log via symlink, got: ${out}`);
      assert.ok(fs.existsSync(path.join(ws, 'sym.sarif.json')), 'SARIF file must be created when invoked via symlink');
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});

describe('@nhiascode/action security containment (INV-2, INV-7, CR-81)', () => {
  it('blocks path traversal, NUL bytes, live/dangling symlinks, and sibling symlink escapes', async () => {
    const ws = makeTempDir('nhi-action-contain-');
    const outside = makeTempDir('nhi-action-outside-');
    try {
      const secretFile = path.join(outside, 'secret.yml');
      fs.writeFileSync(secretFile, 'name: outside\npermissions: write-all\n', 'utf8');

      assert.throws(() => resolveContainedPath(ws, '../../etc/passwd'), /escapes workspace/);
      assert.throws(() => resolveContainedPath(ws, 'foo\0bar'), /NUL/);
      assert.throws(
        () => resolveContainedPath(ws, '../escape.sarif.json', { allowMissingLeaf: true }),
        /escapes workspace/,
      );

      // Symlink inside .github/workflows pointing outside workspace must be skipped
      const wfDir = path.join(ws, '.github', 'workflows');
      fs.mkdirSync(wfDir, { recursive: true });
      fs.symlinkSync(secretFile, path.join(wfDir, 'escape-link.yml'));

      const res = await runAction({
        workspaceDir: ws,
        repoPath: '.',
        failOn: 'none',
        logger: () => {},
      });
      assert.equal(res.filesScanned, 0);
      assert.equal(res.skippedOutsideRoot.length, 1);

      // Dangling symlink at SARIF leaf pointing outside workspace MUST be blocked
      const outsideNewFile = path.join(outside, 'pwned-new.sarif.json');
      fs.symlinkSync(outsideNewFile, path.join(ws, 'dangling.sarif.json'));
      await assert.rejects(
        () =>
          runAction({
            workspaceDir: ws,
            repoPath: '.',
            failOn: 'none',
            sarifOutput: 'dangling.sarif.json',
            logger: () => {},
          }),
        /Symlink/,
      );
      assert.equal(fs.existsSync(outsideNewFile), false, 'Dangling symlink must NEVER create file outside workspace');

      // Dangling parent directory symlink MUST be blocked
      const outsideNewDir = path.join(outside, 'new-dir');
      fs.symlinkSync(outsideNewDir, path.join(ws, 'dangling-dir'));
      await assert.rejects(
        () =>
          runAction({
            workspaceDir: ws,
            repoPath: '.',
            failOn: 'none',
            sarifOutput: 'dangling-dir/out.sarif.json',
            logger: () => {},
          }),
        /Symlink/,
      );

      // Sibling symlink escaping repo-path subdir must be skipped
      const subDir = path.join(ws, 'subrepo');
      const siblingDir = path.join(ws, 'sibling');
      fs.mkdirSync(path.join(subDir, '.github', 'workflows'), { recursive: true });
      fs.mkdirSync(siblingDir, { recursive: true });
      const siblingFile = path.join(siblingDir, 'other.yml');
      fs.writeFileSync(siblingFile, 'name: sibling\npermissions: write-all\n', 'utf8');
      fs.symlinkSync(siblingFile, path.join(subDir, '.github', 'workflows', 'sib.yml'));
      const subRes = await runAction({
        workspaceDir: ws,
        repoPath: 'subrepo',
        failOn: 'none',
        sarifOutput: 'subrepo/out.sarif.json',
        logger: () => {},
      });
      assert.equal(subRes.filesScanned, 0);
      assert.equal(subRes.skippedOutsideRoot.length, 1);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('neutralizes GitHub Actions workflow-command injection & scrubs explicit API keys', async () => {
    const line = sanitizeLogLine('bad\n::add-mask::secret\r\n::stop-commands::end token=my_custom_key_123456', [
      'my_custom_key_123456',
    ]);
    assert.ok(!line.includes('\n') && !line.includes('\r'));
    assert.ok(!line.includes('::'));
    assert.ok(!line.includes('my_custom_key_123456'));
    assert.ok(line.startsWith('[nhi-as-code] '));

    const ws = makeTempDir('nhi-action-cmd-');
    try {
      await assert.rejects(
        () =>
          runAction({
            workspaceDir: ws,
            repoPath: '.',
            failOn: 'high\n::stop-commands::abc',
            logger: () => {},
          }),
        /control characters/,
      );
      await assert.rejects(
        () =>
          runAction({
            workspaceDir: ws,
            repoPath: '.',
            failOn: 'none',
            orgSlug: 'acme\n::error::pwn',
            logger: () => {},
          }),
        /control characters/,
      );
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('blocks cloud metadata, trailing-dot DNS, RFC 1918, link-local, localhost HTTP by default (SEC-17), IPv4-mapped/tunneled IPv6 & internal SSRF URLs via shared core validator (CR-81)', () => {
    const blocked = [
      'https://169.254.169.254/latest/meta-data',
      'https://[::ffff:169.254.169.254]/latest/meta-data',
      'https://[fd00:ec2::254]/latest/meta-data',
      'https://[fe80::1]/ingest',
      'https://0.0.0.0/ingest',
      'https://[::]/ingest',
      'https://metadata.google.internal/computeMetadata/v1/',
      'https://metadata.google.internal./computeMetadata/v1/',
      'https://service.local./ingest',
      'https://10.0.0.1/ingest',
      'https://192.168.1.1/ingest',
      'https://2852039166/ingest',
      'https://kubernetes/api',
      'http://evil.example.com/ingest',
      'http://127.0.0.1:2375/containers/json',
      'http://127.0.0.1:8788/api/v1/ingests/digest',
      'http://localhost:8788/api/v1/ingests/digest',
      'http://[::1]:8788/api/v1/ingests/digest',
      'file:///etc/passwd',
      'https://user:pass@nhiascode.dev/api',
    ];
    for (const url of blocked) {
      assert.throws(() => validateUploadUrl(url), /SSRF|blocked|forbidden|https/i, `Should block ${url}`);
    }
    assert.equal(validateUploadUrl('https://nhiascode.dev/api/v1/ingests/digest').protocol, 'https:');
    assert.equal(validateUploadUrl('http://127.0.0.1:8788/api/v1/ingests/digest', true).hostname, '127.0.0.1');
  });

  it('SEC-17: scrubs opaque apiKey from thrown fetch() errors in programmatic uploadMetadataDigest calls', async () => {
    const report = evaluatePolicies({ orgId: 'acme-saas', identities: [], workflowFindings: [], filesScanned: 1 });
    const opaqueKey = 'opaque_tenant_bearer_token_do_not_leak_987654';
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new Error(`connect ECONNREFUSED opaque=${opaqueKey} ghp_1234567890abcdef1234567890abcdef1234`);
    }) as typeof fetch;

    try {
      await assert.rejects(
        () =>
          uploadMetadataDigest({
            uploadUrl: 'https://nhiascode.dev/api/v1/ingests/digest',
            orgSlug: 'acme-saas',
            apiKey: opaqueKey,
            report,
            workflowFindings: [],
          }),
        (err: unknown) => {
          const msg = err instanceof Error ? err.message : String(err);
          assert.ok(!msg.includes(opaqueKey), `Opaque API key leaked in fetch error: ${msg}`);
          assert.ok(!msg.includes('ghp_1234567890abcdef1234567890abcdef1234'), `Raw secret leaked in fetch error: ${msg}`);
          assert.ok(msg.includes('[REDACTED:api_key]'), `Expected [REDACTED:api_key] marker in: ${msg}`);
          return true;
        },
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('SEC-44: skips in-workspace symlinks into .git/node_modules, avoids FIFO hangs, and truncates overwritten SARIF cleanly', async () => {
    const ws = makeTempDir('nhi-action-sec44-');
    try {
      // 1. Symlinks pointing directly to or inside .git / node_modules must be skipped
      const gitDir = path.join(ws, '.git');
      const nmDir = path.join(ws, 'node_modules', 'evil-pkg');
      fs.mkdirSync(gitDir, { recursive: true });
      fs.mkdirSync(nmDir, { recursive: true });
      fs.writeFileSync(path.join(gitDir, 'leak.tf'), 'variable "sub" { default = "repo:acme/*" }\n', 'utf8');
      fs.writeFileSync(path.join(nmDir, 'dep.tf'), 'variable "sub" { default = "repo:acme/*" }\n', 'utf8');
      fs.symlinkSync(gitDir, path.join(ws, 'linked-git'));
      fs.symlinkSync(nmDir, path.join(ws, 'linked-nm'));
      fs.symlinkSync(path.join(nmDir, 'dep.tf'), path.join(ws, 'linked-dep.tf'));

      const rootCanon = fs.realpathSync(ws);
      const disc = discoverScannableFiles(rootCanon, rootCanon);
      assert.equal(disc.files.length, 0, `Expected 0 files via .git/node_modules symlinks, got ${disc.files.map((f) => f.filePath).join(', ')}`);

      // 2. Overwriting a longer pre-existing SARIF file must ftruncate cleanly (no trailing garbage)
      const sarifPath = path.join(ws, 'nhi.sarif.json');
      fs.writeFileSync(sarifPath, 'X'.repeat(50_000), 'utf8');
      const res = await runAction({
        workspaceDir: ws,
        repoPath: '.',
        failOn: 'none',
        sarifOutput: 'nhi.sarif.json',
        logger: () => {},
      });
      const parsedSarif = JSON.parse(fs.readFileSync(res.sarifAbsolutePath, 'utf8'));
      assert.equal(parsedSarif.version, '2.1.0');

      // 3. FIFO placed in scannable path must not hang readRegularFileBounded or writeContainedFileNoFollow (POSIX)
      if (process.platform !== 'win32') {
        const wfDir = path.join(ws, '.github', 'workflows');
        fs.mkdirSync(wfDir, { recursive: true });
        const fifoIn = path.join(wfDir, 'pipe.yml');
        const fifoOut = path.join(ws, 'out-pipe.sarif.json');
        execFileSync('mkfifo', [fifoIn]);
        execFileSync('mkfifo', [fifoOut]);

        const discWithFifo = discoverScannableFiles(rootCanon, rootCanon);
        assert.equal(discWithFifo.files.length, 0, 'FIFO workflow file must be skipped without blocking');

        await assert.rejects(
          () =>
            runAction({
              workspaceDir: ws,
              repoPath: '.',
              failOn: 'none',
              sarifOutput: 'out-pipe.sarif.json',
              logger: () => {},
            }),
          /directory or special file|non-regular file/i,
        );
      }
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('prevents GITHUB_OUTPUT multiline injection via random EOF_<hex> delimiters', () => {
    const malicious = 'safe\nEOF\ninjected-key=pwned';
    const formatted = formatGitHubOutput({ 'sarif-path': malicious });
    const match = /^sarif-path<<(EOF_[0-9a-f]{32})\n/m.exec(formatted);
    assert.ok(match, 'Must use random 32-hex EOF delimiter');
    const delim = match[1]!;
    assert.ok(formatted.endsWith(`\n${delim}\n`));
  });

  it('uploads strictly metadata-only digest, redacts raw secrets, and never logs api-key', async () => {
    const ws = makeTempDir('nhi-action-upload-');
    const fakeSecret = 'ghp_1234567890abcdef1234567890abcdef1234';
    const fakeApiKey = 'nhi_live_super_secret_tenant_key_999999999';
    let capturedBody = '';
    let capturedAuth = '';

    const server = http.createServer((req, res) => {
      capturedAuth = req.headers.authorization ?? '';
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        capturedBody = Buffer.concat(chunks).toString('utf8');
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as { port: number };

    try {
      const wfDir = path.join(ws, '.github', 'workflows');
      fs.mkdirSync(wfDir, { recursive: true });
      fs.writeFileSync(
        path.join(wfDir, 'ci.yml'),
        `name: CI\non: push\nenv:\n  LEAK: ${fakeSecret}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n`,
        'utf8',
      );

      const logs: string[] = [];
      // SEC-17: Default runAction rejects plaintext localhost HTTP unless explicitly opted in
      await assert.rejects(
        () =>
          runAction({
            workspaceDir: ws,
            repoPath: '.',
            failOn: 'none',
            uploadDigestUrl: `http://127.0.0.1:${addr.port}/api/v1/ingests/digest`,
            orgSlug: 'acme-saas',
            apiKey: fakeApiKey,
            logger: () => {},
          }),
        /SSRF|blocked|forbidden|https/i,
      );

      const res = await runAction({
        workspaceDir: ws,
        repoPath: '.',
        failOn: 'none',
        uploadDigestUrl: `http://127.0.0.1:${addr.port}/api/v1/ingests/digest`,
        orgSlug: 'acme-saas',
        apiKey: fakeApiKey,
        allowInsecureLocalhost: true,
        logger: (l) => logs.push(l),
      });

      assert.equal(res.digestUploaded, true);
      assert.equal(capturedAuth, `Bearer ${fakeApiKey}`);
      assert.ok(!capturedBody.includes(fakeSecret), 'Uploaded digest must NEVER contain raw secrets');
      assert.ok(!capturedBody.includes(fakeApiKey), 'Uploaded digest must NEVER contain API key');

      const sarifRaw = fs.readFileSync(res.sarifAbsolutePath, 'utf8');
      assert.ok(!sarifRaw.includes(fakeSecret), 'SARIF output must redact raw secrets');
      assert.ok(!sarifRaw.includes(fakeApiKey), 'SARIF output must never contain API key');
      assert.ok(!logs.join('\n').includes(fakeSecret), 'Logs must redact raw secrets');
      assert.ok(!logs.join('\n').includes(fakeApiKey), 'Logs must NEVER echo api-key');
    } finally {
      server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('uses zero shell execution/eval in packages/action/src and native node24 JS Action in action.yml (CR-03)', () => {
    const src = fs.readFileSync(path.resolve(__dirname, '../src/index.ts'), 'utf8');
    assert.ok(!src.includes('child_process'));
    assert.ok(!/\beval\s*\(/.test(src));
    assert.ok(!/new\s+Function\s*\(/.test(src));

    const actionYml = fs.readFileSync(path.resolve(__dirname, '../action.yml'), 'utf8');
    assert.match(actionYml, /using:\s*['"]node24['"]/);
    assert.match(actionYml, /main:\s*['"]dist\/index\.mjs['"]/);
    assert.ok(!actionYml.includes('using: \'composite\''), 'Must be native node24 JS Action, not composite');
  });
});
