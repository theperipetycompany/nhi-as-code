import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateActionPinningPatch,
  generateAwsOidcMigration,
  generateGitHubAppTokenMigration,
  generateOffboardingPlaybook,
  PINNED_ACTION_SHAS,
  RemediationValidationError,
} from '../src/remediation.ts';
import { scanTerraformContent, scanWorkflowContent } from '../src/workflow-scanner.ts';
import type { NhiRecord } from '../src/types.ts';

test('generateAwsOidcMigration emits strict StringEquals Terraform + SHA-pinned workflow passing our own scanner', () => {
  const patch = generateAwsOidcMigration({
    org: 'theperipetycompany',
    repo: 'nhi-as-code',
    awsAccountId: '123456789012',
    awsRegion: 'us-east-1',
    roleName: 'nhi-prod-deployer',
    scope: { kind: 'branch', branch: 'main' },
  });

  const wfFile = patch.files.find((f) => f.language === 'yaml');
  const tfFile = patch.files.find((f) => f.language === 'hcl');
  assert.ok(wfFile);
  assert.ok(tfFile);

  // Strict OIDC trust invariants
  assert.ok(tfFile.content.includes('test     = "StringEquals"'));
  assert.equal(tfFile.content.includes('StringLike'), false);
  assert.ok(tfFile.content.includes('values   = ["sts.amazonaws.com"]'));
  assert.ok(tfFile.content.includes('values   = ["repo:theperipetycompany/nhi-as-code:ref:refs/heads/main"]'));
  assert.equal(tfFile.content.includes('/*'), false);

  // Generated workflow & Terraform MUST pass our own static scanner with ZERO findings!
  assert.deepEqual(scanWorkflowContent(wfFile.path, wfFile.content), []);
  assert.deepEqual(scanTerraformContent(tfFile.path, tfFile.content), []);

  // Environment-scoped OIDC works too
  const envPatch = generateAwsOidcMigration({
    org: 'theperipetycompany',
    repo: 'nhi-as-code',
    awsAccountId: '123456789012',
    awsRegion: 'eu-central-1',
    roleName: 'nhi-env-deployer',
    scope: { kind: 'environment', environment: 'production' },
  });
  const envTf = envPatch.files.find((f) => f.language === 'hcl')!;
  assert.ok(envTf.content.includes('values   = ["repo:theperipetycompany/nhi-as-code:environment:production"]'));
});

test('generateAwsOidcMigration rejects wildcard OIDC, YAML/HCL injection, traversal, and invalid account IDs', () => {
  const base = {
    org: 'acme',
    repo: 'app',
    awsAccountId: '123456789012',
    awsRegion: 'us-east-1',
    roleName: 'deployer',
    scope: { kind: 'branch' as const, branch: 'main' },
  };

  // Wildcard branch / repo injection
  assert.throws(
    () => generateAwsOidcMigration({ ...base, scope: { kind: 'branch', branch: '*' } }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, scope: { kind: 'branch', branch: 'release/*' } }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, repo: '*' }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, scope: { kind: 'environment', environment: 'prod*' } }),
    RemediationValidationError,
  );

  // HCL interpolation / quote injection & YAML newline injection
  assert.throws(
    () => generateAwsOidcMigration({ ...base, roleName: 'role"\n}\nresource "evil" "x" {' }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, org: 'acme\npermissions: write-all' }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, repo: 'app${file("/etc/passwd")}' }),
    RemediationValidationError,
  );

  // Invalid AWS account ID & path traversal in workflowPath
  assert.throws(
    () => generateAwsOidcMigration({ ...base, awsAccountId: '12345' }),
    RemediationValidationError,
  );
  assert.throws(
    () => generateAwsOidcMigration({ ...base, workflowPath: '../../etc/cron.d/pwn.yml' }),
    RemediationValidationError,
  );
});

test('generateGitHubAppTokenMigration generates least-privilege SHA-pinned workflow and blocks invalid permissions', () => {
  const patch = generateGitHubAppTokenMigration({
    org: 'theperipetycompany',
    repo: 'nhi-as-code',
    replacedSecretName: 'GH_PAT',
    permissions: { contents: 'read', 'pull-requests': 'write' },
  });

  const wf = patch.files[0]!;
  assert.ok(wf.content.includes(`actions/create-github-app-token@${PINNED_ACTION_SHAS['actions/create-github-app-token@v1']!.sha}`));
  assert.ok(wf.content.includes('name: Scoped Automation (GitHub App Token)'));
  assert.ok(wf.content.includes('on:\n  workflow_dispatch:'));
  assert.ok(wf.content.includes('owner: "theperipetycompany"'));
  assert.ok(wf.content.includes('repositories: "nhi-as-code"'));
  assert.ok(wf.content.includes('permission-contents: read'));
  assert.ok(wf.content.includes('permission-pull-requests: write'));
  assert.deepEqual(scanWorkflowContent(wf.path, wf.content), []);

  // Rejects unknown/dangerous permission, 'none' (CR-12), workflows: 'read' (CR-12), or injection
  assert.throws(
    () =>
      generateGitHubAppTokenMigration({
        org: 'acme',
        repo: 'app',
        permissions: { administration: 'write' },
      }),
    RemediationValidationError,
  );
  assert.throws(
    () =>
      generateGitHubAppTokenMigration({
        org: 'acme',
        repo: 'app',
        permissions: { contents: 'none' as unknown as 'read' },
      }),
    RemediationValidationError,
  );
  assert.throws(
    () =>
      generateGitHubAppTokenMigration({
        org: 'acme',
        repo: 'app',
        permissions: { workflows: 'read' },
      }),
    RemediationValidationError,
  );
  assert.throws(
    () =>
      generateGitHubAppTokenMigration({
        org: 'acme',
        repo: 'app',
        replacedSecretName: 'gh_pat; rm -rf /',
      }),
    RemediationValidationError,
  );
});

test('generateActionPinningPatch pins known & custom SHAs, produces unified diff, and rejects non-40-hex SHAs', () => {
  const wf = [
    'name: CI',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: custom/tool@v2',
    '      - uses: unknown/action@main',
  ].join('\n');

  const customSha = 'abcdef0123456789abcdef0123456789abcdef01';
  const patch = generateActionPinningPatch({
    workflowPath: '.github/workflows/ci.yml',
    workflowYaml: wf,
    resolvedShas: { 'custom/tool': customSha },
  });

  const updatedYaml = patch.files[0]!.content;
  const diff = patch.files[1]!.content;
  assert.ok(updatedYaml.includes(`actions/checkout@${PINNED_ACTION_SHAS['actions/checkout@v4']!.sha} # v4.2.2`));
  assert.ok(updatedYaml.includes(`custom/tool@${customSha} # v2`));
  assert.ok(diff.includes('-      - uses: actions/checkout@v4'));
  assert.ok(diff.includes('+      - uses: actions/checkout@'));
  assert.equal(patch.metadata.pinnedCount, '2');
  assert.equal(patch.metadata.unresolvedCount, '1');
  assert.ok(patch.warnings.some((w) => w.includes('unknown/action@main')));

  // Rejects invalid SHA
  assert.throws(
    () =>
      generateActionPinningPatch({
        workflowPath: '.github/workflows/ci.yml',
        workflowYaml: wf,
        resolvedShas: { 'custom/tool': 'not-a-40-char-sha' },
      }),
    RemediationValidationError,
  );
});

test('generateOffboardingPlaybook covers all 6+ providers prioritized by blast radius and blocks shell injection', () => {
  const base = {
    orgId: 'org-acme',
    fingerprintHmac: 'b'.repeat(64),
    ownerHandle: 'ex-eng',
    ownerEmail: 'ex-eng@acme.dev',
    ownerActive: false,
    isStaticKey: true,
    isShortLived: false,
    scopes: ['*'],
    createdAt: '2026-01-01T00:00:00.000Z',
  };

  const identities: NhiRecord[] = [
    { ...base, id: '1', provider: 'aws_iam', kind: 'aws_iam_access_key', displayLabel: 'aws-ci', privilegeLevel: 'admin' },
    { ...base, id: '2', provider: 'github', kind: 'github_pat_classic', displayLabel: 'gh-pat', privilegeLevel: 'admin' },
    { ...base, id: '3', provider: 'cloudflare', kind: 'cloudflare_api_token', displayLabel: 'cf-workers', privilegeLevel: 'write' },
    { ...base, id: '4', provider: 'stripe', kind: 'stripe_restricted_key', displayLabel: 'stripe-sync', privilegeLevel: 'write' },
    { ...base, id: '5', provider: 'openai', kind: 'openai_api_key', displayLabel: 'openai-prod', privilegeLevel: 'write' },
    { ...base, id: '6', provider: 'anthropic', kind: 'anthropic_api_key', displayLabel: 'claude-prod', privilegeLevel: 'write' },
    { ...base, id: '7', provider: 'google_workspace', kind: 'google_service_account_key', displayLabel: 'sa@proj.iam.gserviceaccount.com', privilegeLevel: 'read', isStaticKey: false },
  ];

  const playbook = generateOffboardingPlaybook({
    orgId: 'org-acme',
    employeeHandle: 'ex-eng',
    identities,
    now: '2026-11-27T00:00:00.000Z',
  });

  assert.equal(playbook.metadata.affectedCount, '7');
  assert.equal(playbook.metadata.criticalCount, '2');
  const md = playbook.files[0]!.content;
  const json = JSON.parse(playbook.files[1]!.content);
  assert.equal(json.autoDeleteEnabled, false);
  assert.equal(json.items[0].priority, 'P0-CRITICAL');
  assert.ok(md.includes('aws iam update-access-key'));
  assert.ok(md.includes('api.cloudflare.com'));
  assert.ok(md.includes('api.openai.com'));
  assert.ok(md.includes('api.anthropic.com'));
  assert.ok(md.includes('gcloud iam service-accounts'));

  // Rejects shell injection in employee handle
  assert.throws(
    () =>
      generateOffboardingPlaybook({
        orgId: 'org-acme',
        employeeHandle: 'alice; rm -rf /',
        identities,
      }),
    RemediationValidationError,
  );
});

test('MEDIUM-2 regressions: quoted uses pinning, existingWorkflowYaml secret/size checks, Markdown sanitization', () => {
  // Quoted uses: places # tag outside quotes
  const quotedWf = [
    'name: Quoted',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: "actions/checkout@v4"',
    "      - uses: 'actions/setup-node@v4'",
  ].join('\n');
  const pinned = generateActionPinningPatch({
    workflowPath: '.github/workflows/quoted.yml',
    workflowYaml: quotedWf,
  });
  const updated = pinned.files[0]!.content;
  assert.ok(updated.includes(`"actions/checkout@${PINNED_ACTION_SHAS['actions/checkout@v4']!.sha}" # v4.2.2`));
  assert.ok(updated.includes(`'actions/setup-node@${PINNED_ACTION_SHAS['actions/setup-node@v4']!.sha}' # v4.1.0`));

  // existingWorkflowYaml enforces zero-secret firewall and 256KB size limit
  const leakedAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  assert.throws(
    () =>
      generateAwsOidcMigration({
        org: 'acme',
        repo: 'app',
        awsAccountId: '123456789012',
        awsRegion: 'us-east-1',
        roleName: 'deployer',
        scope: { kind: 'branch', branch: 'main' },
        existingWorkflowYaml: `env:\n  AWS_ACCESS_KEY_ID: ${leakedAws}\n`,
      }),
    /Raw secret material detected/,
  );

  // Offboarding Markdown strips HTML tags & backticks
  const playbook = generateOffboardingPlaybook({
    orgId: 'org-acme',
    employeeHandle: 'ex-eng',
    identities: [
      {
        id: 'id-`<img src=x>`',
        orgId: 'org-acme',
        provider: 'github',
        kind: 'github_pat_classic',
        fingerprintHmac: 'f'.repeat(64),
        displayLabel: 'key`<script>alert(1)</script>`',
        ownerHandle: 'ex-eng',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin',
        scopes: [],
        createdAt: '2026-01-01T00:00:00.000Z',
      },
    ],
  });
  const md = playbook.files[0]!.content;
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('<img'), false);
});

test('Stage A CR-04, CR-11, CR-13, CR-48, CR-49 regressions', () => {
  // CR-04 & CR-49: Verified actions/setup-node@v4 SHA & actions/create-github-app-token@v1 comment
  assert.equal(PINNED_ACTION_SHAS['actions/setup-node@v4']?.sha, '39370e3970a6d050c480ffad4ff0ed4d3fdee5af');
  assert.equal(PINNED_ACTION_SHAS['actions/create-github-app-token@v1']?.versionComment, 'v1.12.0');

  // CR-13: Never silently upgrade/downgrade across incompatible major versions
  const crossMajorWf = [
    'name: Cross Major',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v2',
    '      - uses: actions/create-github-app-token@v2',
    '      - uses: actions/checkout@v4',
  ].join('\n');
  const pinPatch = generateActionPinningPatch({
    workflowPath: '.github/workflows/cross.yml',
    workflowYaml: crossMajorWf,
  });
  assert.equal(pinPatch.metadata.pinnedCount, '1');
  assert.equal(pinPatch.metadata.unresolvedCount, '2');
  assert.ok(pinPatch.files[0]!.content.includes('uses: actions/checkout@v2'));
  assert.ok(pinPatch.files[0]!.content.includes('uses: actions/create-github-app-token@v2'));

  // CR-11: sessionDurationSeconds < 3600 emits max_session_duration = 3600 in Terraform & preview outside .github/workflows/
  const oidcShort = generateAwsOidcMigration({
    org: 'acme',
    repo: 'api',
    awsAccountId: '123456789012',
    awsRegion: 'us-east-1',
    roleName: 'short-session-role',
    scope: { kind: 'branch', branch: 'main' },
    sessionDurationSeconds: 1800,
    existingWorkflowYaml: 'env:\n  AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}\n',
  });
  const wfFile = oidcShort.files.find((f) => f.language === 'yaml')!;
  const tfFile = oidcShort.files.find((f) => f.language === 'hcl')!;
  const previewFile = oidcShort.files.find((f) => f.language === 'diff')!;
  assert.ok(wfFile.content.includes('role-duration-seconds: 1800'));
  assert.ok(tfFile.content.includes('max_session_duration = 3600'));
  assert.equal(previewFile.path.startsWith('.github/workflows/'), false);

  // CR-48: Offboarding CLI commands use valid GitHub POST revoke & Anthropic required headers
  const pb = generateOffboardingPlaybook({
    orgId: 'org-acme',
    employeeHandle: 'alice',
    identities: [
      {
        id: 'gh-1',
        orgId: 'org-acme',
        provider: 'github',
        kind: 'github_pat_fine_grained',
        fingerprintHmac: 'a'.repeat(64),
        displayLabel: 'gh-pat-[click](https://evil.test)',
        ownerHandle: 'alice',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin',
        scopes: [],
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'ant-1',
        orgId: 'org-acme',
        provider: 'anthropic',
        kind: 'anthropic_api_key',
        fingerprintHmac: 'b'.repeat(64),
        displayLabel: 'claude-key',
        ownerHandle: 'alice',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'write',
        scopes: [],
        createdAt: '2026-01-01T00:00:00.000Z',
      },
    ],
  });
  const pbMd = pb.files[0]!.content;
  assert.ok(pbMd.includes("gh api -X POST '/orgs/<ORG>/personal-access-tokens/<TOKEN_ID>' -f action=revoke"));
  assert.ok(pbMd.includes('-H "anthropic-version: 2023-06-01" -H "content-type: application/json"'));
  // L-04: Markdown link injection neutralized
  assert.equal(pbMd.includes('[click](https://evil.test)'), false);
});

test('SEC-09, SEC-29, SEC-42 regressions: built-in SHA precedence, uses:uses safety, CLI flag stripping, secret assertions & Markdown sanitization', () => {
  // SEC-09: Caller-supplied resolvedShas MUST NOT override verified built-in PINNED_ACTION_SHAS
  const attackerSha = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
  const wf = [
    'name: CI',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: Actions/Setup-Node@v4',
  ].join('\n');
  const patch = generateActionPinningPatch({
    workflowPath: '.github/workflows/ci.yml',
    workflowYaml: wf,
    resolvedShas: {
      'actions/checkout@v4': attackerSha,
      'actions/checkout': attackerSha,
      'Actions/Setup-Node@v4': attackerSha,
    },
  });
  const outYaml = patch.files[0]!.content;
  assert.equal(outYaml.includes(attackerSha), false, 'Caller SHA must NEVER override verified built-in pin!');
  assert.ok(outYaml.includes(PINNED_ACTION_SHAS['actions/checkout@v4']!.sha));
  assert.ok(outYaml.includes(PINNED_ACTION_SHAS['actions/setup-node@v4']!.sha));

  // SEC-42: `uses: uses` replaces strictly the value group (never corrupts YAML key)
  const usesKeyWf = [
    'name: Edge',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  b:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: uses',
  ].join('\n');
  const validSha = '0123456789abcdef0123456789abcdef01234567';
  const usesKeyPatch = generateActionPinningPatch({
    workflowPath: '.github/workflows/edge.yml',
    workflowYaml: usesKeyWf,
    resolvedShas: { uses: validSha },
  });
  assert.ok(usesKeyPatch.files[0]!.content.includes(`- uses: uses@${validSha}`));

  // SEC-42: Raw secrets rejected in generateActionPinningPatch and generateOffboardingPlaybook
  const leaked = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  assert.throws(
    () =>
      generateActionPinningPatch({
        workflowPath: '.github/workflows/leak.yml',
        workflowYaml: `name: Leak\n# ${leaked}\n`,
      }),
    /Raw secret material detected/,
  );
  assert.throws(
    () =>
      generateOffboardingPlaybook({
        orgId: 'org-acme',
        employeeHandle: 'alice',
        identities: [
          {
            id: 'id-1',
            orgId: 'org-acme',
            provider: 'github',
            kind: 'github_pat_classic',
            fingerprintHmac: 'a'.repeat(64),
            displayLabel: `leaked ${leaked}`,
            ownerHandle: 'alice',
            ownerActive: false,
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: 'admin',
            scopes: [],
            createdAt: '2026-01-01T00:00:00.000Z',
          },
        ],
      }),
    /Raw secret material detected/,
  );

  // SEC-29 & SEC-42: Leading `-` stripped in CLI args, `--` inserted for gh secret remove,
  // and provider/kind/privilegeLevel sanitized in Markdown
  const flagPlaybook = generateOffboardingPlaybook({
    orgId: 'org-acme',
    employeeHandle: 'alice',
    identities: [
      {
        id: 'ci-1',
        orgId: 'org-acme',
        provider: 'ci_workflow',
        kind: 'ci_workflow_secret_ref',
        fingerprintHmac: 'c'.repeat(64),
        displayLabel: '--delete-all',
        repository: '--evil-repo',
        ownerHandle: 'alice',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'write',
        scopes: [],
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'inj-1',
        orgId: 'org-acme',
        provider: 'github<script>' as unknown as 'github',
        kind: 'pat`[link](https://evil.test)`' as unknown as 'github_pat_classic',
        fingerprintHmac: 'd'.repeat(64),
        displayLabel: 'normal',
        ownerHandle: 'alice',
        ownerActive: false,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin|<img src=x>' as unknown as 'admin',
        scopes: [],
        createdAt: '2026-01-01T00:00:00.000Z',
      },
    ],
  });
  const md = flagPlaybook.files[0]!.content;
  assert.ok(md.includes("gh secret remove --repo 'evil-repo' -- 'delete-all'"));
  assert.equal(md.includes("'--delete-all'"), false);
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('<img'), false);
  assert.equal(md.includes('[link](https://evil.test)'), false);
});
