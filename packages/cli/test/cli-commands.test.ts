import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  assertZeroRawSecrets,
  evaluatePolicies,
  generateEd25519KeyPair,
  generateEvidenceBundle,
} from '../../core/src/index.ts';
import { runCli } from '../src/cli.ts';
import { createDemoDataset } from '../src/demo-data.ts';

function createBufferIo(overrides?: { cwd?: string; env?: Record<string, string | undefined> }) {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      stdout: (chunk: string) => {
        stdout += chunk;
      },
      stderr: (chunk: string) => {
        stderr += chunk;
      },
      cwd: overrides?.cwd ?? process.cwd(),
      env: overrides?.env ?? {},
      noColor: true,
    },
    getStdout: () => stdout,
    getStderr: () => stderr,
  };
}

test('demo command outputs GhostAction blast-radius report in terminal, json, sarif, and markdown with zero secrets', async () => {
  // Terminal
  const t = createBufferIo();
  assert.equal(await runCli(['demo'], t.io), 0);
  assert.ok(t.getStdout().includes('GHOSTACTION CHAIN DETECTED'));
  assert.ok(t.getStdout().includes('Blast-Radius Score:'));
  assertZeroRawSecrets(t.getStdout(), 'demo-terminal');

  // SARIF 2.1.0 schema verification
  const s = createBufferIo();
  assert.equal(await runCli(['demo', '--format', 'sarif'], s.io), 0);
  const sarif = JSON.parse(s.getStdout()) as {
    $schema: string;
    version: string;
    runs: Array<{
      tool: { driver: { name: string; rules: Array<{ id: string }> } };
      results: Array<{
        ruleId: string;
        level: string;
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
        partialFingerprints: { primaryLocationLineHash: string };
      }>;
    }>;
  };
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.runs[0]?.tool.driver.name, 'NHI-as-Code');
  assert.ok((sarif.runs[0]?.tool.driver.rules.length ?? 0) >= 5);
  assert.ok((sarif.runs[0]?.results.length ?? 0) >= 5);
  assert.ok(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri);
  assert.ok(sarif.runs[0]?.results[0]?.partialFingerprints.primaryLocationLineHash);
  assertZeroRawSecrets(sarif, 'demo-sarif');

  // Markdown (L-08: includes Low and Info counts)
  const m = createBufferIo();
  assert.equal(await runCli(['demo', '--format', 'markdown'], m.io), 0);
  assert.ok(m.getStdout().includes('# NHI-as-Code Audit Report'));
  assert.ok(m.getStdout().includes('| Severity | Rule | Provider |'));
  assert.ok(m.getStdout().includes('| Low Findings |'));
  assert.ok(m.getStdout().includes('| Info Findings |'));

  // CR-50: SARIF tool.driver.rules[] must use static generic descriptions (not polluted with resource names)
  const polRule = sarif.runs[0]?.tool.driver.rules.find((r) => r.id === 'NHI-POL-001') as
    | { shortDescription?: { text?: string } }
    | undefined;
  assert.ok(polRule);
  assert.equal(polRule.shortDescription?.text?.includes('ci-deployer-prod'), false);
});

test('CR-16, CR-54, L-05, L-07: strict parseArgv fails closed on unknown/missing flags, help lists env vars, and offboard terminal differs from markdown', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-flags-'));
  try {
    // Missing value on --fail-on MUST fail closed with exit 2 (AX semantic usage exit code — NEVER silently pass CI with exit 0!)
    const f1 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', dir, '--fail-on'], f1.io), 2);
    assert.ok(f1.getStderr().includes('Missing required value for flag "--fail-on"'));

    // --fail-on followed by another flag MUST fail closed with exit 2
    const f2 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', dir, '--fail-on', '--format', 'json'], f2.io), 2);
    assert.ok(f2.getStderr().includes('Missing required value for flag "--fail-on"'));

    // Unknown typo flag --failon MUST fail closed with exit 2
    const f3 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', dir, '--failon', 'critical'], f3.io), 2);
    assert.ok(f3.getStderr().includes('Unknown flag "--failon"'));

    // Empty --providers "" MUST fail closed with exit 2 (L-07)
    const f4 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', '--providers', ''], f4.io), 2);
    assert.ok(f4.getStderr().includes('--providers must list at least one valid provider'));

    // Short NHI_FINGERPRINT_SALT (< 8 chars) emits warning (L-05)
    const f5 = createBufferIo({ cwd: dir, env: { NHI_FINGERPRINT_SALT: 'short' } });
    assert.equal(await runCli(['scan', '--providers', 'cloudflare', '--format', 'json'], f5.io), 0);
    const parsed5 = JSON.parse(f5.getStdout()) as { warnings?: string[] };
    assert.ok(parsed5.warnings?.some((w) => w.includes('shorter than 8 characters')));

    // CR-54: --help lists global flags, subcommand flags, and provider env vars
    const h = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['--help'], h.io), 0);
    assert.ok(h.getStdout().includes('--private-key-var'));
    assert.ok(h.getStdout().includes('GOOGLE_ADMIN_USER_KEY'));
    assert.ok(h.getStdout().includes('NHI_FINGERPRINT_SALT'));
    assert.ok(h.getStdout().includes('npx @nhiascode/cli'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scan command scans local repo, honors --policy, --offboarded, --out, and --fail-on exit codes', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-scan-cmd-'));
  try {
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, '.github', 'workflows', 'ci.yml'),
      `name: CI\non: [push]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}\n`,
    );
    fs.writeFileSync(path.join(dir, 'offboarded.txt'), '# departed staff\nalex@acme.example\n');
    fs.writeFileSync(path.join(dir, 'policy.json'), JSON.stringify({ maxKeyAgeDays: 45 }));

    const outFile = path.join(dir, 'out', 'report.json');
    const c = createBufferIo({ cwd: dir });
    const code = await runCli(
      [
        'scan',
        '--repo',
        dir,
        '--offboarded',
        'offboarded.txt',
        '--policy',
        'policy.json',
        '--org',
        'acme-ci',
        '--format',
        'json',
        '--out',
        outFile,
        '--fail-on',
        'critical',
      ],
      c.io,
    );
    assert.equal(code, 1); // Critical findings trigger fail-on exit code 1 (AX semantic exit code)
    assert.ok(fs.existsSync(outFile));

    const parsed = JSON.parse(fs.readFileSync(outFile, 'utf8')) as {
      report: { orgId: string; ghostActionChainDetected: boolean; appliedPolicy: { maxKeyAgeDays: number; offboardedOwners: string[] } };
    };
    assert.equal(parsed.report.orgId, 'acme-ci');
    assert.equal(parsed.report.ghostActionChainDetected, true);
    assert.equal(parsed.report.appliedPolicy.maxKeyAgeDays, 45);
    assert.ok(parsed.report.appliedPolicy.offboardedOwners.includes('alex@acme.example'));

    // Round 2 fix: positional `nhi-audit scan <dir>` scans <dir> instead of io.cwd
    const emptyCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-empty-cwd-'));
    try {
      const pos = createBufferIo({ cwd: emptyCwd });
      const posCode = await runCli(['scan', dir, '--format', 'json'], pos.io);
      assert.equal(posCode, 0);
      const posParsed = JSON.parse(pos.getStdout()) as {
        filesScanned: number;
        report: { ghostActionChainDetected: boolean };
      };
      assert.equal(posParsed.filesScanned, 1);
      assert.equal(posParsed.report.ghostActionChainDetected, true);
    } finally {
      fs.rmSync(emptyCwd, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('fix-preview generates strict OIDC + GitHub App + SHA-pinning previews without mutating repo and blocks injection', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-fix-cmd-'));
  const previewOut = path.join(dir, 'previews');
  try {
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    const wfPath = path.join(dir, '.github', 'workflows', 'deploy.yml');
    const originalYaml = `name: Deploy\non: [push]\npermissions:\n  contents: read\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n`;
    fs.writeFileSync(wfPath, originalYaml);

    const c = createBufferIo({ cwd: dir });
    const code = await runCli(
      [
        'fix-preview',
        '--repo',
        dir,
        '--org',
        'acme-corp',
        '--repo-name',
        'payments',
        '--branch',
        'main',
        '--aws-account',
        '123456789012',
        '--aws-role',
        'github-deploy',
        '--aws-region',
        'us-east-1',
        '--app-id-var',
        'APP_ID',
        '--write-dir',
        previewOut,
        '--format',
        'json',
      ],
      c.io,
    );
    assert.equal(code, 0);

    // Original repo file MUST NOT be modified
    assert.equal(fs.readFileSync(wfPath, 'utf8'), originalYaml);

    const { patches } = JSON.parse(c.getStdout()) as {
      patches: Array<{ kind: string; files: Array<{ path: string; content: string }> }>;
    };
    const oidc = patches.find((p) => p.kind === 'aws_oidc');
    assert.ok(oidc);
    const tfFile = oidc.files.find((f) => f.path.endsWith('.tf'));
    assert.ok(tfFile);
    assert.ok(tfFile.content.includes('test     = "StringEquals"'));
    assert.ok(tfFile.content.includes('repo:acme-corp/payments:ref:refs/heads/main'));
    assert.equal(tfFile.content.includes('StringLike'), false);

    const appPatch = patches.find((p) => p.kind === 'github_app_token');
    assert.ok(appPatch);
    assert.ok(appPatch.files[0]?.content.includes('secrets.APP_ID'));
    assert.match(appPatch.files[0]?.content ?? '', /@[0-9a-f]{40}\b/);

    // Preview files written only inside --write-dir
    assert.ok(fs.existsSync(path.join(previewOut, 'infra', 'terraform', 'nhi-aws-oidc-payments.tf')));

    // INV-4: HCL/YAML injection attempt must fail closed with exit code 1
    const inj = createBufferIo({ cwd: dir });
    const injCode = await runCli(
      ['fix-preview', '--org', 'acme/*', '--branch', 'main"\n}\nresource "aws_iam_user" "pwn" {}'],
      inj.io,
    );
    assert.equal(injCode, 1);
    assert.ok(inj.getStderr().includes('Error:'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('offboard command generates prioritized revocation playbook from inventory JSON', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-offboard-cmd-'));
  try {
    const demo = createDemoDataset();
    const invPath = path.join(dir, 'nhi-inventory.json');
    fs.writeFileSync(invPath, JSON.stringify({ orgId: demo.orgId, identities: demo.identities }));

    const j = createBufferIo({ cwd: dir });
    const code = await runCli(
      ['offboard', '--owner', 'alex@acme-saas.example', '--inventory', invPath, '--format', 'json'],
      j.io,
    );
    assert.equal(code, 0);
    const playbook = JSON.parse(j.getStdout()) as {
      autoDeleteEnabled: boolean;
      affectedCount: number;
      items: Array<{ priority: string; provider: string }>;
    };
    assert.equal(playbook.autoDeleteEnabled, false);
    assert.equal(playbook.affectedCount, 3);
    assert.equal(playbook.items[0]?.priority, 'P0-CRITICAL');

    const md = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['offboard', '--owner', 'alex-former-sre', '--inventory', invPath, '--format', 'markdown'], md.io),
      0,
    );
    assert.ok(md.getStdout().includes('# NHI Offboarding Revocation Playbook'));
    assert.ok(md.getStdout().includes('[P0-CRITICAL]'));

    // CR-54: offboard --format terminal renders terminal layout (distinct from Markdown)
    const term = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['offboard', '--owner', 'alex-former-sre', '--inventory', invPath, '--format', 'terminal'], term.io),
      0,
    );
    assert.ok(term.getStdout().includes('Offboarding Revocation Playbook (Human-Reviewed)'));
    assert.equal(term.getStdout().startsWith('# '), false);

    // MEDIUM-2 (sec-crypto-sc): offboard MUST reject inventory containing raw secrets
    const dirtyInvPath = path.join(dir, 'dirty-inventory.json');
    fs.writeFileSync(
      dirtyInvPath,
      JSON.stringify({
        orgId: 'acme',
        identities: [{ ...demo.identities[0], displayLabel: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234' }],
      }),
    );
    const dirty = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['offboard', '--owner', 'alex-former-sre', '--inventory', dirtyInvPath], dirty.io),
      1,
    );
    assert.ok(dirty.getStderr().includes('Raw secret material detected'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('MEDIUM-1 & MEDIUM-2 (sec-appsec): ANSI/OSC stripping, Markdown escaping, --org control-char rejection, and policy proto-pollution block', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-appsec-'));
  try {
    // Reject --org containing ANSI/control chars
    const badOrg = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', '--repo', dir, '--org', 'acme\x1b[31mFAKE'], badOrg.io), 1);
    assert.ok(badOrg.getStderr().includes('control characters'));

    // Reject prototype pollution in --policy file
    const protoPolicy = path.join(dir, 'proto-policy.json');
    fs.writeFileSync(protoPolicy, '{"__proto__":{"polluted":true},"maxKeyAgeDays":30}');
    const badPol = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['scan', '--repo', dir, '--policy', protoPolicy], badPol.io), 1);
    assert.ok(badPol.getStderr().includes('Forbidden key "__proto__"'));

    // Terminal ANSI/OSC stripping + Markdown backtick/HTML escaping
    const { formatMarkdownReport, formatTerminalReport } = await import('../src/formatters.ts');
    const demo = createDemoDataset();
    const report = evaluatePolicies({
      orgId: 'org`<b>xss</b>\x1b[31mSPOOF\x1b]0;title\x07',
      identities: demo.identities,
      workflowFindings: demo.workflowFindings,
      now: demo.now,
    });
    const termOut = formatTerminalReport(report, {
      noColor: true,
      warnings: ['file \x1b[2J\x1b[H spoofed.yml'],
    });
    assert.equal(termOut.includes('\x1b'), false);
    assert.equal(termOut.includes('\x07'), false);

    const mdOut = formatMarkdownReport(report);
    assert.equal(mdOut.includes('<b>xss</b>'), false);
    assert.equal(mdOut.includes('<b'), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('verify command verifies valid Ed25519 evidence bundle (JWK + JWKS) and rejects tampered bundles', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-verify-cmd-'));
  try {
    const keyPair = await generateEd25519KeyPair('test-ed25519');
    const demo = createDemoDataset();
    const report = evaluatePolicies({
      orgId: demo.orgId,
      identities: demo.identities,
      workflowFindings: demo.workflowFindings,
      now: demo.now,
    });
    const bundle = await generateEvidenceBundle({
      bundleId: 'ev-bundle-001',
      orgId: demo.orgId,
      orgName: 'Acme SaaS',
      periodStart: '2026-10-01T00:00:00.000Z',
      periodEnd: '2026-11-27T00:00:00.000Z',
      report,
      privateKeyJwk: keyPair.privateKeyJwk,
      keyId: keyPair.keyId,
    });

    const bundlePath = path.join(dir, 'evidence.json');
    const jwkPath = path.join(dir, 'pubkey.jwk.json');
    const jwksPath = path.join(dir, 'jwks.json');
    fs.writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));
    fs.writeFileSync(jwkPath, JSON.stringify(keyPair.publicKeyJwk));
    fs.writeFileSync(jwksPath, JSON.stringify({ keys: [{ ...keyPair.publicKeyJwk, kid: keyPair.keyId }] }));

    // Verify with JWK file
    const v1 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', bundlePath, '--pubkey', jwkPath], v1.io), 0);
    assert.ok(v1.getStdout().includes('VERIFIED:'));

    // Verify with inline JWK JSON
    const v2 = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['verify', bundlePath, '--pubkey', JSON.stringify(keyPair.publicKeyJwk), '--format', 'json'], v2.io),
      0,
    );
    assert.equal((JSON.parse(v2.getStdout()) as { valid: boolean }).valid, true);

    // Verify with JWKS file
    const v3 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', bundlePath, '--pubkey', jwksPath], v3.io), 0);

    // CR-80: Verify unwrapped API `{ bundle }` envelope file
    const wrappedPath = path.join(dir, 'wrapped-evidence.json');
    fs.writeFileSync(wrappedPath, JSON.stringify({ bundle }));
    const vWrap = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', wrappedPath, '--pubkey', jwksPath], vWrap.io), 0);
    assert.ok(vWrap.getStdout().includes('VERIFIED:'));

    // Tamper 1 field in bundle payload -> MUST fail verification (exit code 1)
    const tampered = structuredClone(bundle) as unknown as { payload: { orgName: string } };
    tampered.payload.orgName = 'Acme SaaS (Tampered)';
    const tamperedPath = path.join(dir, 'tampered.json');
    fs.writeFileSync(tamperedPath, JSON.stringify(tampered));

    const v4 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', tamperedPath, '--pubkey', jwkPath, '--format', 'json'], v4.io), 1);
    assert.equal((JSON.parse(v4.getStdout()) as { valid: boolean }).valid, false);

    // Passing private JWK to --pubkey MUST be rejected
    const v5 = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['verify', bundlePath, '--pubkey', JSON.stringify(keyPair.privateKeyJwk)], v5.io),
      1,
    );
    assert.ok(v5.getStderr().includes('Refusing private key material'));

    // HIGH-2 (sec-crypto-sc): JWKS kid fallback bypass MUST fail closed!
    const otherKey = await generateEd25519KeyPair('other');
    const mixedJwksPath = path.join(dir, 'mixed-jwks.json');
    fs.writeFileSync(
      mixedJwksPath,
      JSON.stringify({
        keys: [
          { ...keyPair.publicKeyJwk }, // no kid
          { ...otherKey.publicKeyJwk, kid: 'key-v2' },
        ],
      }),
    );
    const v6 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', bundlePath, '--pubkey', mixedJwksPath], v6.io), 1);
    assert.ok(v6.getStderr().includes('No Ed25519 public key found in JWKS matching kid'));

    // Prototype pollution in --pubkey MUST be rejected
    const v7 = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(
        ['verify', bundlePath, '--pubkey', `{"__proto__":{"isAdmin":true},"kty":"OKP","crv":"Ed25519","x":"${keyPair.publicKeyJwk.x}"}`],
        v7.io,
      ),
      1,
    );
    assert.ok(v7.getStderr().includes('Forbidden key "__proto__"'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('INV-1 & INV-7 static check: zero external deps and zero child_process/eval/Function in packages/cli', () => {
  const cliRoot = path.resolve(import.meta.dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(cliRoot, 'package.json'), 'utf8')) as Record<string, unknown>;
  assert.deepEqual(pkg['dependencies'], {});
  assert.deepEqual(pkg['devDependencies'], {});
  assert.equal(pkg['optionalDependencies'], undefined);
  assert.equal(pkg['peerDependencies'], undefined);

  const srcDir = path.join(cliRoot, 'src');
  const filesToInspect: string[] = [];
  function walk(d: string): void {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else filesToInspect.push(full);
    }
  }
  walk(srcDir);

  const forbiddenPatterns = [
    /\bchild_process\b/,
    /\bexecSync\b/,
    /\bexecFile\b/,
    /\bspawnSync\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];

  for (const file of filesToInspect) {
    const content = fs.readFileSync(file, 'utf8');
    for (const re of forbiddenPatterns) {
      assert.equal(
        re.test(content),
        false,
        `Forbidden pattern ${re} found in ${path.relative(cliRoot, file)}`,
      );
    }
  }
});
