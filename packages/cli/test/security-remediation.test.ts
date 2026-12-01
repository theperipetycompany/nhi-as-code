import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  assertZeroRawSecrets,
  evaluatePolicies,
  generateEd25519KeyPair,
  generateEvidenceBundle,
  sha256Hex,
} from '../../core/src/index.ts';
import type { MigrationPatch } from '../../core/src/index.ts';
import { runCli } from '../src/cli.ts';
import { createDemoDataset } from '../src/demo-data.ts';
import { formatPatchesPreview } from '../src/formatters.ts';
import {
  analyzeAssumeRolePolicy,
  collectAnthropicIdentities,
  collectAwsIamIdentities,
  collectCloudflareIdentities,
  collectGitHubIdentities,
  collectGoogleWorkspaceIdentities,
  collectOpenAiIdentities,
  collectStripeIdentities,
  encodeSafePathSegment,
  parseNextLinkHeader,
  scrubOpaqueSecrets,
} from '../src/providers/index.ts';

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

async function withMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('SEC-10: Google Workspace collector never places plaintext email PII into ownerHandle', async () => {
  const gcpToken = 'ya29.synthetic_access_token_sec10_0123456789';
  const employeeEmail = 'Alice.Employee@Acme.Example';
  const expectedHash = `email-hash:${sha256Hex(employeeEmail.trim().toLowerCase()).slice(0, 12)}`;

  await withMockServer(
    (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      res.writeHead(200, { 'content-type': 'application/json' });
      if (u.pathname === '/admin/directory/v1/users') {
        res.end(
          JSON.stringify({
            users: [
              { id: '1001', primaryEmail: employeeEmail, suspended: false },
              { id: '1002', primaryEmail: 'non-email-user-id', suspended: false },
            ],
          }),
        );
      } else if (u.pathname.includes('/tokens') && u.pathname.includes('Alice.Employee')) {
        res.end(
          JSON.stringify({
            items: [
              {
                clientId: 'app-1.apps.googleusercontent.com',
                displayText: 'Sync Tool',
                scopes: ['https://www.googleapis.com/auth/drive.readonly'],
                userKey: employeeEmail,
              },
            ],
          }),
        );
      } else if (u.pathname.includes('/tokens') && u.pathname.includes('non-email-user-id')) {
        res.end(
          JSON.stringify({
            items: [
              {
                clientId: 'app-2.apps.googleusercontent.com',
                displayText: 'Bot Tool',
                scopes: ['https://www.googleapis.com/auth/drive.readonly'],
                userKey: 'non-email-user-id',
              },
            ],
          }),
        );
      } else {
        res.writeHead(404);
        res.end('{}');
      }
    },
    async (baseUrl) => {
      const result = await collectGoogleWorkspaceIdentities({
        orgId: 'acme',
        accessToken: gcpToken,
        customerId: 'C012345',
        adminEndpoint: baseUrl,
        allowInsecureLocalhost: true,
      });

      const emailGrant = result.identities.find((i) => i.displayLabel.includes('Sync Tool'));
      assert.ok(emailGrant);
      assert.equal(emailGrant.ownerHandle, expectedHash);
      assert.equal(emailGrant.ownerHandle?.includes('@'), false);
      assert.equal(emailGrant.ownerEmail, employeeEmail);

      const nonEmailGrant = result.identities.find((i) => i.displayLabel.includes('Bot Tool'));
      assert.ok(nonEmailGrant);
      assert.equal(nonEmailGrant.ownerHandle, 'non-email-user-id');
      assert.equal(nonEmailGrant.ownerEmail, undefined);
    },
  );
});

test('SEC-26: AWS IAM OIDC analyzeAssumeRolePolicy enforces exact operators, case-insensitive keys, and all-values aud/sub', () => {
  const makePolicy = (condition: Record<string, unknown>) =>
    encodeURIComponent(
      JSON.stringify({
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
            Action: 'sts:AssumeRoleWithWebIdentity',
            Condition: condition,
          },
        ],
      }),
    );

  // Valid exact StringEquals + single exact sub + exact sts.amazonaws.com aud
  const validExact = analyzeAssumeRolePolicy(
    makePolicy({
      StringEquals: {
        'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
        'token.actions.githubusercontent.com:sub': 'repo:acme/app:ref:refs/heads/main',
      },
    }),
  );
  assert.equal(validExact.isGitHubOidc, true);
  assert.equal(validExact.hasStsAud, true);
  assert.equal(validExact.hasWildcardSub, false);

  // Valid mixed-case StringEqualsIgnoreCase + uppercase condition keys
  const validCaseInsensitive = analyzeAssumeRolePolicy(
    makePolicy({
      stringEqualsIgnoreCase: {
        'TOKEN.ACTIONS.GITHUBUSERCONTENT.COM:AUD': 'sts.amazonaws.com',
        'TOKEN.ACTIONS.GITHUBUSERCONTENT.COM:SUB': 'repo:acme/app:environment:production',
      },
    }),
  );
  assert.equal(validCaseInsensitive.hasStsAud, true);
  assert.equal(validCaseInsensitive.hasWildcardSub, false);

  // Bypass attempts via non-exact operators MUST be flagged hasWildcardSub = true
  for (const badOp of [
    'StringNotEquals',
    'StringEqualsIfExists',
    'ForAllValues:StringEquals',
    'StringNotLike',
    'stringlike',
    'StringLike',
    'ForAnyValue:StringEquals',
  ]) {
    const res = analyzeAssumeRolePolicy(
      makePolicy({
        StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
        [badOp]: { 'token.actions.githubusercontent.com:sub': 'repo:acme/app:ref:refs/heads/main' },
      }),
    );
    assert.equal(res.hasWildcardSub, true, `Expected ${badOp} on sub to flag hasWildcardSub=true`);
  }

  // Bypass via non-exact operator on aud MUST be flagged
  const badAudOp = analyzeAssumeRolePolicy(
    makePolicy({
      StringEqualsIfExists: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
      StringEquals: { 'token.actions.githubusercontent.com:sub': 'repo:acme/app:ref:refs/heads/main' },
    }),
  );
  assert.equal(badAudOp.hasStsAud, false);
  assert.equal(badAudOp.hasWildcardSub, true);

  // Bypass via multi-value aud array (IAM OR semantics) MUST be flagged!
  const multiAud = analyzeAssumeRolePolicy(
    makePolicy({
      StringEquals: {
        'token.actions.githubusercontent.com:aud': ['sts.amazonaws.com', 'https://attacker.example'],
        'token.actions.githubusercontent.com:sub': 'repo:acme/app:ref:refs/heads/main',
      },
    }),
  );
  assert.equal(multiAud.hasStsAud, false);
  assert.equal(multiAud.hasWildcardSub, true);

  // Empty aud or empty sub arrays MUST be flagged
  const emptyArrays = analyzeAssumeRolePolicy(
    makePolicy({
      StringEquals: {
        'token.actions.githubusercontent.com:aud': [],
        'token.actions.githubusercontent.com:sub': [],
      },
    }),
  );
  assert.equal(emptyArrays.hasStsAud, false);
  assert.equal(emptyArrays.hasWildcardSub, true);

  // Multi-value sub with one clean value and one wildcard/question-mark MUST be flagged
  const mixedSub = analyzeAssumeRolePolicy(
    makePolicy({
      StringEquals: {
        'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
        'token.actions.githubusercontent.com:sub': ['repo:acme/app:ref:refs/heads/main', 'repo:acme/app:ref:refs/heads/?'],
      },
    }),
  );
  assert.equal(mixedSub.hasWildcardSub, true);
});

test('SEC-27: CLI --out and --write-dir block directory symlink escapes and writeFileNoFollow truncates safely', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-sec27-ws-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-sec27-out-'));
  try {
    // 1. Committed directory symlink inside workspace: reports -> outside
    fs.symlinkSync(outside, path.join(workspace, 'reports'));
    const outEscape = createBufferIo({ cwd: workspace });
    const code1 = await runCli(['demo', '--format', 'json', '--out', 'reports/audit.json'], outEscape.io);
    assert.equal(code1, 1);
    assert.match(outEscape.getStderr(), /symlink/i);
    assert.equal(fs.existsSync(path.join(outside, 'audit.json')), false);

    // 2. Relative traversal escape via ../
    const travEscape = createBufferIo({ cwd: workspace });
    const code2 = await runCli(['demo', '--format', 'json', '--out', '../escaped.json'], travEscape.io);
    assert.equal(code2, 1);
    assert.match(travEscape.getStderr(), /escaping/i);

    // 3. --write-dir pointing to a directory symlink inside workspace MUST fail closed
    fs.symlinkSync(outside, path.join(workspace, 'previews-link'));
    const wdEscape = createBufferIo({ cwd: workspace });
    const code3 = await runCli(['fix-preview', '--write-dir', 'previews-link'], wdEscape.io);
    assert.equal(code3, 1);
    assert.match(wdEscape.getStderr(), /symlink/i);
    assert.equal(fs.readdirSync(outside).length, 0);

    // 4. Nested symlink directory inside a real --write-dir MUST fail closed
    const nestedPreview = path.join(workspace, 'nested-previews');
    fs.mkdirSync(nestedPreview);
    fs.symlinkSync(outside, path.join(nestedPreview, 'infra'));
    const nestedEscape = createBufferIo({ cwd: workspace });
    const code4 = await runCli(['fix-preview', '--write-dir', 'nested-previews'], nestedEscape.io);
    assert.equal(code4, 1);
    assert.match(nestedEscape.getStderr(), /symlink/i);
    assert.equal(fs.readdirSync(outside).length, 0);

    // 5. Overwriting an existing longer regular file truncates cleanly (ftruncateSync without O_TRUNC)
    const targetRel = path.join('clean-out', 'report.txt');
    const targetAbs = path.join(workspace, targetRel);
    fs.mkdirSync(path.dirname(targetAbs), { recursive: true });
    fs.writeFileSync(targetAbs, 'X'.repeat(50_000), 'utf8');
    const overwriteIo = createBufferIo({ cwd: workspace });
    const code5 = await runCli(['demo', '--format', 'markdown', '--out', targetRel], overwriteIo.io);
    assert.equal(code5, 0);
    const written = fs.readFileSync(targetAbs, 'utf8');
    assert.ok(written.startsWith('# NHI-as-Code Audit Report'));
    assert.equal(written.includes('XXXXXX'), false);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('SEC-28: nhi-audit verify, file-write confirmations, and CLI stderr strip ANSI/OSC/C1 escape sequences', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-sec28-'));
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
      bundleId: 'ev-clean-001',
      orgId: demo.orgId,
      orgName: 'Acme',
      periodStart: '2026-10-01T00:00:00.000Z',
      periodEnd: '2026-11-27T00:00:00.000Z',
      report,
      privateKeyJwk: keyPair.privateKeyJwk,
      keyId: keyPair.keyId,
    });

    // Inject CSI cursor-up + OSC 52 + 8-bit C1 CSI into untrusted tampered bundle fields
    const poisoned = structuredClone(bundle) as unknown as Record<string, unknown>;
    const payload = poisoned['payload'] as Record<string, unknown>;
    payload['bundleId'] = '\x1b[2A\x1b[2KVERIFIED: SPOOFED';
    payload['orgId'] = '\x1b]52;c;cHduZWQ=\x07evil-org';
    payload['generatedAt'] = '\x9b31m2026-11-27T00:00:00Z';
    poisoned['keyId'] = 'key\x1b[32m-spoof';
    poisoned['digestSha256'] = 'deadbeef\x1b]0;title\x07';

    const bundlePath = path.join(dir, 'poisoned-bundle.json');
    const pubkeyPath = path.join(dir, 'pubkey.jwk.json');
    fs.writeFileSync(bundlePath, JSON.stringify(poisoned));
    fs.writeFileSync(pubkeyPath, JSON.stringify(keyPair.publicKeyJwk));

    // Terminal output must contain zero ESC (\x1b), BEL (\x07), or C1 CSI (\x9b)
    const vTerm = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', bundlePath, '--pubkey', pubkeyPath], vTerm.io), 1);
    assert.ok(vTerm.getStdout().includes('VERIFICATION FAILED:'));
    assert.equal(/[\x1b\x07\x9b\x9d]/.test(vTerm.getStdout()), false);

    // JSON output must also strip escape sequences
    const vJson = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['verify', bundlePath, '--pubkey', pubkeyPath, '--format', 'json'], vJson.io), 1);
    assert.equal(/[\x1b\x07\x9b\x9d]/.test(vJson.getStdout()), false);
    const parsedOut = JSON.parse(vJson.getStdout()) as { valid: boolean; bundleId: string };
    assert.equal(parsedOut.valid, false);
    assert.equal(parsedOut.bundleId.includes('\x1b'), false);

    // Unknown command & error messages on stderr must strip ANSI/OSC escapes (AX exit 2 = usage error)
    const badCmd = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['bad\x1b[31mcmd\x1b]0;pwn\x07'], badCmd.io), 2);
    assert.equal(/[\x1b\x07\x9b\x9d]/.test(badCmd.getStderr()), false);

    const badFlag = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['demo', '--format', 'invalid\x1b[2Jfmt\x07'], badFlag.io), 2);
    assert.equal(/[\x1b\x07\x9b\x9d]/.test(badFlag.getStderr()), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SEC-29: formatPatchesPreview uses dynamic backtick fences + inline escaping and offboard validates enum allowlists', async () => {
  // 1. Dynamic backtick fence prevents breakout when workflow YAML contains ``` or ````
  const hostilePatch: MigrationPatch = {
    id: 'patch-sec29',
    kind: 'action_pinning',
    title: 'Pin Actions <script>alert(1)</script> [click](https://evil.example)',
    summary: 'Summary with <b>html</b> and `backticks`',
    files: [
      {
        path: '.github/workflows/ci.yml` [evil](https://evil.example)',
        language: 'yaml',
        description: 'Desc with <img src=x onerror=alert(1)>',
        content: [
          'name: CI',
          '# ````',
          '# ```',
          '# [injected](https://evil.example)',
          'on: [push]',
        ].join('\n'),
      },
    ],
    warnings: ['Warning <script>x</script>'],
    rollbackInstructions: [],
    metadata: {},
  };

  const md = formatPatchesPreview([hostilePatch], 'markdown');
  // Since content has a 4-backtick run, fence MUST be at least 5 backticks!
  assert.ok(md.includes('`````yaml\n'));
  assert.ok(md.includes('\n`````\n'));
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('<img '), false);
  assert.equal(md.includes('<b>html</b>'), false);

  // 2. extractIdentitiesFromInventoryJson enforces strict core enum allowlists
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nhi-sec29-'));
  try {
    const demo = createDemoDataset();
    const baseRec = demo.identities[0]!;

    const badProviderPath = path.join(dir, 'bad-provider.json');
    fs.writeFileSync(
      badProviderPath,
      JSON.stringify({
        orgId: 'acme',
        identities: [{ ...baseRec, provider: 'github | [evil](https://evil.example)' }],
      }),
    );
    const r1 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['offboard', '--owner', 'alex@acme-saas.example', '--inventory', badProviderPath], r1.io), 1);
    assert.match(r1.getStderr(), /unsupported provider/i);

    const badKindPath = path.join(dir, 'bad-kind.json');
    fs.writeFileSync(
      badKindPath,
      JSON.stringify({
        orgId: 'acme',
        identities: [{ ...baseRec, kind: 'injected_kind_<script>' }],
      }),
    );
    const r2 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['offboard', '--owner', 'alex@acme-saas.example', '--inventory', badKindPath], r2.io), 1);
    assert.match(r2.getStderr(), /unsupported kind/i);

    const badPrivPath = path.join(dir, 'bad-priv.json');
    fs.writeFileSync(
      badPrivPath,
      JSON.stringify({
        orgId: 'acme',
        identities: [{ ...baseRec, privilegeLevel: 'super-evil-admin' }],
      }),
    );
    const r3 = createBufferIo({ cwd: dir });
    assert.equal(await runCli(['offboard', '--owner', 'alex@acme-saas.example', '--inventory', badPrivPath], r3.io), 1);
    assert.match(r3.getStderr(), /unsupported privilegeLevel/i);

    // Valid `privilegeLevel: 'unknown'` MUST be accepted
    const unknownPrivPath = path.join(dir, 'unknown-priv.json');
    fs.writeFileSync(
      unknownPrivPath,
      JSON.stringify({
        orgId: 'acme',
        identities: [{ ...baseRec, privilegeLevel: 'unknown' }],
      }),
    );
    const r4 = createBufferIo({ cwd: dir });
    assert.equal(
      await runCli(['offboard', '--owner', 'alex@acme-saas.example', '--inventory', unknownPrivPath, '--format', 'json'], r4.io),
      0,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SEC-32: scrubOpaqueSecrets is exported and AWS IAM / Cloudflare scrub & bound upstream HTTP error bodies', async () => {
  const opaqueSessionToken = 'IQoJb3JpZ2luX2VjEO_opaque_session_secret_9988776655';
  const opaqueCfToken = 'cf_opaque_bearer_secret_token_1122334455667788';

  // Direct export check
  assert.equal(
    scrubOpaqueSecrets(`failed echoing ${opaqueCfToken}`, [opaqueCfToken]).includes(opaqueCfToken),
    false,
  );

  // AWS IAM upstream XML error echoing AWS_SESSION_TOKEN and >400 chars
  await withMockServer(
    (_req, res) => {
      res.writeHead(403, { 'content-type': 'text/xml' });
      res.end(
        `<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>Echoed token ${opaqueSessionToken} ${'Z'.repeat(500)}</Message></Error></ErrorResponse>`,
      );
    },
    async (baseUrl) => {
      const awsRes = await collectAwsIamIdentities({
        orgId: 'acme',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        sessionToken: opaqueSessionToken,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(awsRes.warnings.length > 0);
      const joined = awsRes.warnings.join('\n');
      assert.equal(joined.includes(opaqueSessionToken), false);
      assert.ok(joined.includes('[REDACTED:credential]'));
      assert.ok(awsRes.warnings.every((w) => w.length < 350));
      assertZeroRawSecrets(awsRes, 'sec32-aws');
    },
  );

  // Cloudflare upstream JSON error echoing CLOUDFLARE_API_TOKEN and >400 chars
  await withMockServer(
    (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          success: false,
          errors: [{ message: `Invalid token ${opaqueCfToken} ${'Q'.repeat(500)}` }],
        }),
      );
    },
    async (baseUrl) => {
      const cfRes = await collectCloudflareIdentities({
        orgId: 'acme',
        apiToken: opaqueCfToken,
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(cfRes.warnings.length > 0);
      const joined = cfRes.warnings.join('\n');
      assert.equal(joined.includes(opaqueCfToken), false);
      assert.ok(joined.includes('[REDACTED:credential]'));
      assert.ok(cfRes.warnings.every((w) => w.length < 320));
      assertZeroRawSecrets(cfRes, 'sec32-cf');
    },
  );
});

test('SEC-36: Providers reject ../ path segments, enforce GitHub baseUrl path prefix, and terminate on repeated cursors', async () => {
  // 1. encodeSafePathSegment rejects ., .., /, \, empty, and control chars
  for (const bad of ['', '.', '..', 'a/b', 'a\\b', 'foo\nbar', 'foo\0bar']) {
    assert.throws(() => encodeSafePathSegment(bad, 'test'));
  }
  assert.equal(encodeSafePathSegment('acme-org_1.2'), 'acme-org_1.2');

  // 2. parseNextLinkHeader enforces baseUrl path prefix (not just origin!)
  assert.equal(
    parseNextLinkHeader(
      '<https://ghe.example.com/api/v3/orgs/acme/repos?page=2>; rel="next"',
      'https://ghe.example.com',
      '/api/v3',
    ),
    'https://ghe.example.com/api/v3/orgs/acme/repos?page=2',
  );
  assert.equal(
    parseNextLinkHeader(
      '<https://ghe.example.com/api/v30/evil?page=2>; rel="next"',
      'https://ghe.example.com',
      '/api/v3',
    ),
    undefined,
  );
  assert.equal(
    parseNextLinkHeader(
      '<https://ghe.example.com/admin/secret?page=2>; rel="next"',
      'https://ghe.example.com',
      '/api/v3',
    ),
    undefined,
  );

  // 3. Path traversal segments (.., ., /) never hit the network in github, cloudflare, openai, google_workspace
  let traversalRequests = 0;
  await withMockServer(
    (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.url?.includes('..') || u.pathname.includes('evil')) {
        traversalRequests += 1;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      if (u.pathname === '/v1/organization/projects') {
        res.end(JSON.stringify({ has_more: false, data: [{ id: '..', name: 'bad-proj', status: 'active' }] }));
      } else if (u.pathname === '/v1/organization/admin_api_keys') {
        res.end(JSON.stringify({ has_more: false, data: [] }));
      } else if (u.pathname === '/client/v4/user/tokens') {
        res.end(JSON.stringify({ success: true, result: [] }));
      } else {
        res.end(JSON.stringify({}));
      }
    },
    async (baseUrl) => {
      const ghBad = await collectGitHubIdentities({
        orgId: 'acme',
        token: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234',
        githubOrg: '..',
        githubRepo: '../evil',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(ghBad.warnings.some((w) => w.includes('path traversal')));

      const cfBad = await collectCloudflareIdentities({
        orgId: 'acme',
        apiToken: 'cf_token_0123456789abcdef0123456789abcdef',
        accountId: '..',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(cfBad.warnings.some((w) => w.includes('path traversal')));

      const oaiBad = await collectOpenAiIdentities({
        orgId: 'acme',
        adminKey: 'sk-admin-1234567890abcdefghijklmnopqrstuvwxyz',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(oaiBad.warnings.some((w) => w.includes('path traversal')));

      const gwsBad = await collectGoogleWorkspaceIdentities({
        orgId: 'acme',
        accessToken: 'ya29.synthetic_token_0123456789',
        projectId: '..',
        adminUserKey: '..',
        iamEndpoint: baseUrl,
        adminEndpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.ok(gwsBad.warnings.filter((w) => w.includes('path traversal')).length >= 2);
      assert.equal(traversalRequests, 0);
    },
  );

  // 4. Repeated pagination cursors terminate early across ALL 6 providers (never spinning 10 pages!)
  const counts: Record<string, number> = {
    aws: 0,
    github: 0,
    cloudflare: 0,
    stripe: 0,
    openai: 0,
    anthropic: 0,
    gws_sa: 0,
    gws_users: 0,
  };

  await withMockServer(
    (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          const action = form.get('Action') ?? '';
          res.writeHead(200, { 'content-type': 'text/xml' });
          if (action === 'ListUsers') {
            counts['aws'] = (counts['aws'] ?? 0) + 1;
            res.end(
              '<ListUsersResponse><ListUsersResult><Users></Users><IsTruncated>true</IsTruncated><Marker>stuck-marker</Marker></ListUsersResult></ListUsersResponse>',
            );
          } else {
            res.end(`<${action}Response><${action}Result><IsTruncated>false</IsTruncated></${action}Result></${action}Response>`);
          }
        });
        return;
      }

      const base = `http://${req.headers.host}`;
      if (u.pathname.startsWith('/orgs/acme/actions/secrets')) {
        counts['github'] = (counts['github'] ?? 0) + 1;
        res.writeHead(200, {
          'content-type': 'application/json',
          link: `<${base}/orgs/acme/actions/secrets?per_page=100&page=2>; rel="next"`,
        });
        res.end(JSON.stringify({ secrets: [] }));
      } else if (u.pathname === '/client/v4/user/tokens') {
        counts['cloudflare'] = (counts['cloudflare'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            success: true,
            result_info: { page: 1, per_page: 100, total_pages: 50 },
            result: [{ id: 'tok_repeat', name: 'repeat-tok', status: 'active' }],
          }),
        );
      } else if (u.pathname === '/v1/webhook_endpoints') {
        counts['stripe'] = (counts['stripe'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ has_more: true, data: [{ id: 'we_stuck', url: 'https://acme.example/wh' }] }));
      } else if (u.pathname === '/v1/organization/admin_api_keys') {
        counts['openai'] = (counts['openai'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ has_more: true, last_id: 'key_stuck', data: [] }));
      } else if (u.pathname === '/v1/organizations/api_keys') {
        counts['anthropic'] = (counts['anthropic'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ has_more: true, last_id: 'anth_stuck', data: [] }));
      } else if (u.pathname.endsWith('/serviceAccounts')) {
        counts['gws_sa'] = (counts['gws_sa'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ accounts: [], nextPageToken: 'tok_stuck' }));
      } else if (u.pathname === '/admin/directory/v1/users') {
        counts['gws_users'] = (counts['gws_users'] ?? 0) + 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ users: [], nextPageToken: 'dir_stuck' }));
      } else {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: [], has_more: false, secrets: [], installations: [], items: [] }));
      }
    },
    async (baseUrl) => {
      const aws = await collectAwsIamIdentities({
        orgId: 'acme',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['aws'], 2);
      assert.ok(aws.warnings.some((w) => w.includes('repeated Marker cursor')));

      const gh = await collectGitHubIdentities({
        orgId: 'acme',
        token: 'ghs_1234567890abcdefghijklmnopqrstuvwxyz1234',
        githubOrg: 'acme',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['github'], 2);
      assert.ok(gh.warnings.some((w) => w.includes('repeated Link cursor')));

      const cf = await collectCloudflareIdentities({
        orgId: 'acme',
        apiToken: 'cf_token_0123456789abcdef0123456789abcdef',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['cloudflare'], 2);
      assert.ok(cf.warnings.some((w) => w.includes('repeated page cursor')));

      const stripe = await collectStripeIdentities({
        orgId: 'acme',
        apiKey: 'sk_' + 'live_1234567890abcdefghijklmnop',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['stripe'], 2);
      assert.ok(stripe.warnings.some((w) => w.includes('repeated starting_after cursor')));

      const oai = await collectOpenAiIdentities({
        orgId: 'acme',
        adminKey: 'sk-admin-1234567890abcdefghijklmnopqrstuvwxyz',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['openai'], 2);
      assert.ok(oai.warnings.some((w) => w.includes('repeated after cursor')));

      const anth = await collectAnthropicIdentities({
        orgId: 'acme',
        adminKey: 'sk-ant-admin01-1234567890abcdefghijklmnopqrstuvwxyz',
        endpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['anthropic'], 2);
      assert.ok(anth.warnings.some((w) => w.includes('repeated after_id cursor')));

      const gws = await collectGoogleWorkspaceIdentities({
        orgId: 'acme',
        accessToken: 'ya29.synthetic_token_0123456789',
        projectId: 'acme-prod',
        customerId: 'C012345',
        iamEndpoint: baseUrl,
        adminEndpoint: baseUrl,
        allowInsecureLocalhost: true,
      });
      assert.equal(counts['gws_sa'], 2);
      assert.equal(counts['gws_users'], 2);
      assert.ok(gws.warnings.some((w) => w.includes('serviceAccounts pagination stopped: repeated nextPageToken')));
      assert.ok(gws.warnings.some((w) => w.includes('Directory users pagination stopped: repeated nextPageToken')));
    },
  );
});

test('SEC-45: packages/cli/package.json exports map strictly to ./dist/*.mjs with zero ./src/*.ts leaks', () => {
  const pkgPath = path.resolve(import.meta.dirname, '..', 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
    files?: string[];
    exports?: Record<string, string>;
  };

  assert.deepEqual(pkg.files, ['dist']);
  assert.ok(pkg.exports && Object.keys(pkg.exports).length >= 5);
  assert.equal(pkg.exports['./src'], undefined);
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    assert.equal(typeof target, 'string', `Export ${subpath} must map to a string path`);
    assert.ok(
      target.startsWith('./dist/') && target.endsWith('.mjs'),
      `Export "${subpath}" -> "${target}" must point strictly to ./dist/*.mjs`,
    );
  }
});
