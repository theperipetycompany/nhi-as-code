import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_WORKFLOW_FILE_BYTES,
  scanDockerfileContent,
  scanRepositoryFiles,
  scanTerraformContent,
  scanWorkflowContent,
  WorkflowFileTooLargeError,
} from '../src/workflow-scanner.ts';

const SYNTH_GHP = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';

test('scanWorkflowContent detects all critical NHI & GhostAction risks without leaking raw secrets', () => {
  const vulnerableWorkflow = [
    'name: Vulnerable Deploy',
    'on:',
    '  pull_request_target:',
    'permissions: write-all',
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    '    env:',
    '      AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}',
    '      AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}',
    '      STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}',
    '      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '          token: ${{ secrets.GH_PAT }}',
    '      - uses: aws-actions/configure-aws-credentials@v4',
    '        with:',
    '          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}',
    '          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}',
    '      - name: Risky script',
    '        run: echo "${{ github.event.pull_request.title }}"',
    `      # accidental leaked token ${SYNTH_GHP}`,
  ].join('\n');

  const findings = scanWorkflowContent('.github/workflows/deploy.yml', vulnerableWorkflow);
  const rules = new Set(findings.map((f) => f.ruleId));

  assert.ok(rules.has('NHI-WF-001'), 'Expected static AWS keys detection');
  assert.ok(rules.has('NHI-WF-002A'), 'Expected permissions: write-all detection');
  assert.ok(rules.has('NHI-WF-003'), 'Expected static GH_PAT detection');
  assert.ok(rules.has('NHI-WF-004'), 'Expected unpinned GitHub Action detection');
  assert.ok(rules.has('NHI-WF-005'), 'Expected dangerous pull_request_target detection');
  assert.ok(rules.has('NHI-WF-006'), 'Expected unprotected static SaaS/AI secrets detection');
  assert.ok(rules.has('NHI-WF-007'), 'Expected hardcoded raw credential literal detection');
  assert.ok(rules.has('NHI-WF-008'), 'Expected untrusted github.event.* script injection detection');

  // Verify raw secret NEVER appears in any evidenceSnippet
  for (const f of findings) {
    assert.equal(f.evidenceSnippet.includes(SYNTH_GHP), false, 'evidenceSnippet leaked raw secret!');
  }
});

test('scanWorkflowContent produces zero findings on hardened OIDC + SHA-pinned workflow', () => {
  const hardenedWorkflow = [
    'name: Hardened Deploy',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  id-token: write',
    '  contents: read',
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    '    environment: production',
    '    env:',
    '      STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}',
    '    steps:',
    '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2',
    '        with:',
    '          persist-credentials: false',
    '      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2',
    '        with:',
    '          role-to-assume: arn:aws:iam::123456789012:role/prod-deployer',
    '          aws-region: us-east-1',
    '      - uses: ./local-action',
  ].join('\n');

  const findings = scanWorkflowContent('.github/workflows/deploy.yml', hardenedWorkflow);
  assert.equal(findings.length, 0, `Expected 0 findings, got: ${findings.map((f) => f.ruleId).join(', ')}`);
});

test('scanWorkflowContent detects missing top-level permissions and enforces 256KB file size limit', () => {
  const noPerms = [
    'name: No Perms',
    'on: push',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
  ].join('\n');
  const findings = scanWorkflowContent('.github/workflows/ci.yml', noPerms);
  assert.ok(findings.some((f) => f.ruleId === 'NHI-WF-002B'));

  const oversized = 'a'.repeat(MAX_WORKFLOW_FILE_BYTES + 10);
  assert.throws(
    () => scanWorkflowContent('.github/workflows/huge.yml', oversized),
    WorkflowFileTooLargeError,
  );
});

test('scanTerraformContent detects wildcard OIDC sub, missing aud, and static IAM access keys', () => {
  const badTf = [
    'data "aws_iam_policy_document" "bad_oidc" {',
    '  statement {',
    '    condition {',
    '      test     = "StringLike"',
    '      variable = "token.actions.githubusercontent.com:sub"',
    '      values   = ["repo:acme-corp/*"]',
    '    }',
    '  }',
    '}',
    'resource "aws_iam_access_key" "ci_bot" {',
    '  user = "ci-bot"',
    '}',
  ].join('\n');

  const findings = scanTerraformContent('infra/oidc.tf', badTf);
  const rules = new Set(findings.map((f) => f.ruleId));
  assert.ok(rules.has('NHI-TF-001'));
  assert.ok(rules.has('NHI-TF-002'));
  assert.ok(rules.has('NHI-TF-003'));
});

test('scanDockerfileContent detects static secret ENV/ARG and scanRepositoryFiles dispatches safely', () => {
  const badDockerfile = [
    'FROM node:22-alpine',
    'ARG OPENAI_API_KEY',
    'ENV AWS_SECRET_ACCESS_KEY=placeholder',
  ].join('\n');

  const dfFindings = scanDockerfileContent('Dockerfile', badDockerfile);
  assert.equal(dfFindings.length, 2);
  assert.equal(dfFindings[0]?.ruleId, 'NHI-DF-001');

  const repoResult = scanRepositoryFiles([
    { filePath: '.github/workflows/big.yml', content: 'x'.repeat(MAX_WORKFLOW_FILE_BYTES + 1) },
    { filePath: 'Dockerfile', content: badDockerfile },
    { filePath: 'README.md', content: '# ignored' },
  ]);
  assert.equal(repoResult.filesScanned, 1);
  assert.deepEqual(repoResult.skippedOversized, ['.github/workflows/big.yml']);
  assert.equal(repoResult.findings.length, 2);
});

test('HIGH-4 regressions: Terraform repo:org/app:* wildcards, commented aud, 4-space YAML, wrapped expressions, max lines', () => {
  // 1. Terraform repo:acme/app:* and repo:acme/app:ref:refs/heads/* + commented sts.amazonaws.com
  const sneakyTf = [
    'data "aws_iam_policy_document" "oidc" {',
    '  statement {',
    '    # sts.amazonaws.com (commented out - must NOT satisfy aud check!)',
    '    condition {',
    '      test     = "StringLike"',
    '      variable = "token.actions.githubusercontent.com:sub"',
    '      values   = ["repo:acme/app:ref:refs/heads/*", "repo:acme/app:*"]',
    '    }',
    '  }',
    '}',
  ].join('\n');
  const tfFindings = scanTerraformContent('infra/sneaky.tf', sneakyTf);
  assert.ok(tfFindings.some((f) => f.ruleId === 'NHI-TF-001'), 'Must detect repo:org/app:ref:refs/heads/*');
  assert.ok(tfFindings.some((f) => f.ruleId === 'NHI-TF-002'), 'Commented sts.amazonaws.com must NOT suppress aud check');

  // 2. 4-space YAML indentation + quoted write-all + flow on:[...] + run:|+ + toJSON(...) + sibling step exiting run block
  const sneakyYaml = [
    'name: Sneaky',
    'on:',
    '  [push, pull_request_target]',
    'permissions: "write-all"',
    'jobs:',
    '    deploy:',
    '        runs-on: ubuntu-latest',
    '        steps:',
    '            - name: Inject',
    '              run: |+',
    '                echo "${{ toJSON(github.event.issue.title) }}"',
    '            - uses: actions/checkout@v4',
    '              env:',
    '                STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}',
  ].join('\n');
  const wfFindings = scanWorkflowContent('.github/workflows/sneaky.yml', sneakyYaml);
  const rules = new Set(wfFindings.map((f) => f.ruleId));
  assert.ok(rules.has('NHI-WF-002A'), 'Must detect quoted permissions: "write-all"');
  assert.ok(rules.has('NHI-WF-004'), 'Sibling `- uses:` must exit run:|+ block and detect unpinned checkout');
  assert.ok(rules.has('NHI-WF-005'), 'Must detect flow-array pull_request_target + secrets in 4-space job');
  assert.ok(rules.has('NHI-WF-006'), 'Must detect unprotected STRIPE_SECRET_KEY in 4-space job');
  assert.ok(rules.has('NHI-WF-008'), 'Must detect toJSON(github.event.issue.title) in run: |+');

  // 3. 4-space job WITH environment: protection suppresses NHI-WF-006
  const protected4Space = [
    'name: Protected',
    'on: push',
    'permissions:',
    '  contents: read',
    'jobs:',
    '    deploy:',
    '        runs-on: ubuntu-latest',
    '        environment: production',
    '        steps:',
    '            - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    '              env:',
    '                OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}',
  ].join('\n');
  assert.deepEqual(scanWorkflowContent('.github/workflows/protected.yml', protected4Space), []);

  // 4. Exceeding MAX_LINES fails closed instead of truncating (L-03: reports options.maxLines)
  const tooManyLines = '\n'.repeat(8_005);
  assert.throws(
    () => scanWorkflowContent('.github/workflows/long.yml', tooManyLines),
    WorkflowFileTooLargeError,
  );
  assert.throws(
    () => scanWorkflowContent('.github/workflows/custom.yml', 'a\nb\nc\nd\n', { maxLines: 2 }),
    /2 max lines/,
  );
});

test('Stage A CR-46, CR-47, L-02 regressions: YAML/Terraform/Dockerfile edge cases', () => {
  // CR-46: quoted "permissions": "write-all", `- run: |` followed by `env:`, prefixed PROD_AWS_ACCESS_KEY_ID,
  // format('{"t":"{0}"}', github.event.issue.title), workflow-level env secrets with pull_request_target
  const edgeYaml = [
    'name: Edge',
    'on: pull_request_target',
    '"permissions": "write-all"',
    'env:',
    '  TOP_SECRET: ${{ secrets.TOP_SECRET }}',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: |',
    '          echo "${{ format(\'{"t":"{0}"}\', github.event.issue.title) }}"',
    '        env:',
    '          PROD_AWS_ACCESS_KEY_ID: ${{ secrets.PROD_AWS_ACCESS_KEY_ID }}',
  ].join('\n');
  const edgeFindings = scanWorkflowContent('.github/workflows/edge.yml', edgeYaml);
  const edgeRules = new Set(edgeFindings.map((f) => f.ruleId));
  assert.ok(edgeRules.has('NHI-WF-002A'), 'Quoted "permissions": "write-all" must be caught');
  assert.ok(edgeRules.has('NHI-WF-001'), 'Prefixed PROD_AWS_ACCESS_KEY_ID after `- run: |` must be caught');
  assert.ok(edgeRules.has('NHI-WF-008'), 'format with JSON braces around github.event.issue.title must be caught');
  assert.ok(edgeRules.has('NHI-WF-005'), 'Workflow-level env secret with pull_request_target must be caught');

  // CR-46 false positives fixed: `environment:` after `steps:`, `with:` before `uses:`, `github.head_ref` in `if:`
  const fpFreeYaml = [
    'name: Reordered',
    'on: pull_request_target',
    'permissions:',
    '  id-token: write',
    '  contents: read',
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - if: github.head_ref == \'main\'',
    '        with:',
    '          role-to-assume: arn:aws:iam::123456789012:role/deploy',
    '          aws-region: us-east-1',
    '        uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502',
    '      - env:',
    '          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}',
    '        run: echo ok',
    '    environment: production',
  ].join('\n');
  const fpFindings = scanWorkflowContent('.github/workflows/reordered.yml', fpFreeYaml);
  assert.equal(fpFindings.some((f) => f.ruleId === 'NHI-WF-001'), false, 'with: before uses: must not FP NHI-WF-001');
  assert.equal(fpFindings.some((f) => f.ruleId === 'NHI-WF-006'), false, 'environment: after steps: must not FP NHI-WF-006');

  // CR-47: Standalone OIDC provider data source must NOT FP NHI-TF-002; block comment /* sts.amazonaws.com */ must NOT hide NHI-TF-002;
  // jsonencode StringLike={}, trailing comma resets; variable before test="StringLike" + ${var.org}/* caught
  const standaloneProviderTf = [
    'data "aws_iam_openid_connect_provider" "github" {',
    '  url = "https://token.actions.githubusercontent.com"',
    '}',
  ].join('\n');
  assert.deepEqual(scanTerraformContent('infra/provider.tf', standaloneProviderTf), []);

  const multiRoleTf = [
    'data "aws_iam_policy_document" "good" {',
    '  statement {',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    condition {',
    '      test     = "StringEquals"',
    '      variable = "token.actions.githubusercontent.com:aud"',
    '      values   = ["sts.amazonaws.com"]',
    '    }',
    '    condition {',
    '      test     = "StringEquals"',
    '      variable = "token.actions.githubusercontent.com:sub"',
    '      values   = ["repo:acme/api:ref:refs/heads/main"]',
    '    }',
    '  }',
    '}',
    'data "aws_iam_policy_document" "bad" {',
    '  statement {',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    /* sts.amazonaws.com inside block comment */',
    '    condition {',
    '      variable = "token.actions.githubusercontent.com:sub"',
    '      test     = "StringLike"',
    '      values   = ["repo:${var.org}/*"]',
    '    }',
    '  }',
    '}',
  ].join('\n');
  const multiTfFindings = scanTerraformContent('infra/roles.tf', multiRoleTf);
  assert.ok(multiTfFindings.some((f) => f.ruleId === 'NHI-TF-001'), 'Must detect ${var.org}/* and variable-before-StringLike');
  assert.ok(multiTfFindings.some((f) => f.ruleId === 'NHI-TF-002'), 'Must detect missing aud on 2nd role despite 1st good role and block comment');

  // L-02: Dockerfile multi-variable ENV + backslash line continuation + accurate provider attribution
  const multiDf = [
    'FROM node:22-alpine',
    'ENV FOO=bar \\',
    '    OPENAI_API_KEY=placeholder \\',
    '    STRIPE_SECRET_KEY=placeholder',
  ].join('\n');
  const dfFindings = scanDockerfileContent('Dockerfile', multiDf);
  assert.equal(dfFindings.length, 2);
  assert.deepEqual(
    dfFindings.map((f) => f.provider).sort(),
    ['openai', 'stripe'],
  );
});

test('SEC-05 & SEC-08 regressions: O(N) snippet caching, missing TF sub, run:# bypass, case-insensitive actions, flow YAML, Dockerfile quotes', () => {
  // SEC-05 part 2: 100 KB line with repeated unclosed lowercase PEM headers + secret refs completes fast (< 250ms)
  const bigLine =
    '      # ' +
    '-----BEGIN aPRIVATE KEY----- '.repeat(3500) +
    '${{ secrets.GH_PAT }}';
  const bigWf = `name: Perf\non: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n${bigLine}\n`;
  const t0 = performance.now();
  const perfFindings = scanWorkflowContent('.github/workflows/perf.yml', bigWf);
  const dt = performance.now() - t0;
  assert.ok(perfFindings.some((f) => f.ruleId === 'NHI-WF-007'));
  assert.ok(dt < 250, `Expected scanWorkflowContent < 250ms on 100KB adversarial line, took ${dt.toFixed(1)}ms`);

  // SEC-08 #1: Terraform OIDC trust policy with aud=sts.amazonaws.com and NO sub condition MUST emit critical NHI-TF-001
  const noSubTf = [
    'data "aws_iam_policy_document" "world_assumable" {',
    '  statement {',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    condition {',
    '      test     = "StringEquals"',
    '      variable = "token.actions.githubusercontent.com:aud"',
    '      values   = ["sts.amazonaws.com"]',
    '    }',
    '  }',
    '}',
  ].join('\n');
  const noSubFindings = scanTerraformContent('infra/world.tf', noSubTf);
  assert.ok(
    noSubFindings.some((f) => f.ruleId === 'NHI-TF-001' && f.severity === 'critical'),
    'Must emit critical NHI-TF-001 when OIDC trust policy omits sub condition',
  );

  // SEC-08 #2, #3, #4: `#` inside `run: |`, uppercase action names, flow `on: {pull_request_target: {}}`,
  // flow step `- { uses: owner/action@v1 }`, and quoted `- "run": |`
  const bypassWf = [
    'name: Bypass',
    'on: {pull_request_target: {}}',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  exploit:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: Actions/Checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - uses: AWS-Actions/Configure-AWS-Credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502',
    '      - { uses: owner/flow-action@v1 }',
    '      - "run": |',
    '          # ${{ github.event.issue.title }}',
    '          echo ok # ${{ secrets.GH_PAT }}',
    '        uses: actions/setup-node@v4',
  ].join('\n');
  const bypassFindings = scanWorkflowContent('.github/workflows/bypass.yml', bypassWf);
  const bypassRules = new Set(bypassFindings.map((f) => f.ruleId));
  assert.ok(bypassRules.has('NHI-WF-005'), 'Must catch flow on:{pull_request_target:{}} + Actions/Checkout PR head');
  assert.ok(bypassRules.has('NHI-WF-001'), 'Must catch mixed-case AWS-Actions/Configure-AWS-Credentials without role-to-assume');
  assert.ok(bypassRules.has('NHI-WF-008'), 'Must catch # ${{ github.event.issue.title }} inside run: |');
  assert.ok(bypassRules.has('NHI-WF-003'), 'Must catch # ${{ secrets.GH_PAT }} inside run: |');
  const unpinnedRefs = bypassFindings.filter((f) => f.ruleId === 'NHI-WF-004').map((f) => f.actionRef);
  assert.ok(unpinnedRefs.includes('owner/flow-action@v1'), 'Must catch flow-style - { uses: owner/flow-action@v1 }');
  assert.ok(unpinnedRefs.includes('actions/setup-node@v4'), 'Quoted - "run": | must not swallow sibling uses:');

  // SEC-08 #5: Dockerfile quoted variable names & consecutive space-separated ENV tokens
  const trickyDf = [
    'FROM node:22-alpine',
    'ENV "AWS_SECRET_ACCESS_KEY"=x',
    'ENV FOO=a BAR OPENAI_API_KEY=y',
  ].join('\n');
  const trickyDfFindings = scanDockerfileContent('Dockerfile', trickyDf);
  const dfVars = trickyDfFindings.map((f) => f.secretRefName).sort();
  assert.deepEqual(dfVars, ['AWS_SECRET_ACCESS_KEY', 'OPENAI_API_KEY']);
});
