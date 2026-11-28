import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluatePolicies } from '../src/scoring.ts';
import { scanWorkflowContent } from '../src/workflow-scanner.ts';
import type { NhiRecord } from '../src/types.ts';

const FIXED_NOW = '2026-11-27T00:00:00.000Z';

function makeIdentity(overrides: Partial<NhiRecord> = {}): NhiRecord {
  return {
    id: 'nhi-1',
    orgId: 'org-acme',
    provider: 'aws_iam',
    kind: 'aws_oidc_role',
    fingerprintHmac: 'a'.repeat(64),
    displayLabel: 'prod-oidc-deploy',
    ownerHandle: 'alice',
    ownerEmail: 'alice@acme.dev',
    ownerActive: true,
    isStaticKey: false,
    isShortLived: true,
    privilegeLevel: 'write',
    scopes: ['s3:PutObject'],
    createdAt: '2026-10-01T00:00:00.000Z',
    lastUsedAt: '2026-11-26T00:00:00.000Z',
    ...overrides,
  };
}

test('clean short-lived OIDC inventory yields 0 blast radius, 100 posture, low grade, zeroStaticKeys', () => {
  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities: [makeIdentity()],
    workflowFindings: [],
    now: FIXED_NOW,
  });

  assert.equal(report.blastRadiusScore, 0);
  assert.equal(report.postureScore, 100);
  assert.equal(report.grade, 'low');
  assert.equal(report.zeroStaticKeys, true);
  assert.equal(report.findings.length, 0);
  assert.equal(report.ghostActionChainDetected, false);
});

test('GhostAction chain + orphaned static admin keys yields critical grade and deterministic findings', () => {
  const identities: NhiRecord[] = [
    makeIdentity({
      id: 'nhi-aws-static',
      provider: 'aws_iam',
      kind: 'aws_iam_access_key',
      displayLabel: 'ci-legacy-admin',
      ownerHandle: 'bob-former',
      ownerActive: false,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'admin',
      createdAt: '2025-01-01T00:00:00.000Z',
      lastUsedAt: '2026-01-01T00:00:00.000Z',
    }),
    makeIdentity({
      id: 'nhi-gh-pat',
      provider: 'github',
      kind: 'github_pat_classic',
      displayLabel: 'release-pat',
      ownerHandle: 'carol',
      ownerActive: true,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'wildcard',
      createdAt: '2026-01-01T00:00:00.000Z',
      lastUsedAt: '2026-11-25T00:00:00.000Z',
    }),
  ];

  const wfFindings = scanWorkflowContent(
    '.github/workflows/release.yml',
    [
      'name: Release',
      'on: push',
      'jobs:',
      '  release:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          token: ${{ secrets.GH_PAT }}',
    ].join('\n'),
  );

  const reportA = evaluatePolicies({
    orgId: 'org-acme',
    identities,
    workflowFindings: wfFindings,
    now: FIXED_NOW,
  });
  const reportB = evaluatePolicies({
    orgId: 'org-acme',
    identities: [...identities].reverse(),
    workflowFindings: [...wfFindings].reverse(),
    now: FIXED_NOW,
  });

  assert.equal(reportA.grade, 'critical');
  assert.ok(reportA.blastRadiusScore >= 75);
  assert.equal(reportA.postureScore, 100 - reportA.blastRadiusScore);
  assert.equal(reportA.zeroStaticKeys, false);
  assert.equal(reportA.ghostActionChainDetected, true);
  assert.ok(reportA.findings.some((f) => f.ruleId === 'NHI-POL-GHOSTACTION'));
  assert.ok(reportA.findings.some((f) => f.ruleId === 'NHI-POL-002'));
  assert.ok(reportA.findings.some((f) => f.ruleId === 'NHI-POL-004'));
  assert.ok(reportA.findings.some((f) => f.ruleId === 'NHI-POL-005'));

  // Order independence / determinism
  assert.equal(reportA.blastRadiusScore, reportB.blastRadiusScore);
  assert.deepEqual(
    reportA.findings.map((f) => f.id),
    reportB.findings.map((f) => f.id),
  );
});

test('custom PolicyConfig overrides (offboardedOwners, maxKeyAgeDays, exemptRuleIds, requireRotationProof)', () => {
  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities: [
      makeIdentity({
        id: 'nhi-cf',
        provider: 'cloudflare',
        kind: 'cloudflare_api_token',
        displayLabel: 'cf-dns-token',
        ownerHandle: 'dave',
        ownerActive: true,
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'write',
        createdAt: '2026-10-01T00:00:00.000Z',
        lastUsedAt: '2026-11-26T00:00:00.000Z',
        expiresAt: '2027-01-01T00:00:00.000Z',
      }),
    ],
    policy: {
      maxKeyAgeDays: 30,
      offboardedOwners: ['dave'],
      requireRotationProof: true,
      exemptRuleIds: ['NHI-POL-001'],
    },
    now: FIXED_NOW,
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('NHI-POL-001'), false, 'Exempt rule must be suppressed');
  assert.ok(ruleIds.has('NHI-POL-002'), 'offboardedOwners should flag dave');
  assert.ok(ruleIds.has('NHI-POL-004'), '30d age policy should flag 57d key');
  assert.ok(ruleIds.has('NHI-POL-007'), 'requireRotationProof should flag missing proof');
});

test('Stage A CR-21, CR-27, CR-45, CR-82 regressions', () => {
  // CR-21: Disabled/expired/archived credentials do NOT incur active static-key or orphaned-owner critical penalties
  const disabledReport = evaluatePolicies({
    orgId: 'org-acme',
    identities: [
      makeIdentity({
        id: 'nhi-disabled-aws',
        provider: 'aws_iam',
        kind: 'aws_iam_access_key',
        displayLabel: 'disabled-key',
        ownerActive: false,
        credentialStatus: 'disabled',
        isStaticKey: true,
        isShortLived: false,
        privilegeLevel: 'admin',
        createdAt: '2024-01-01T00:00:00.000Z',
      }),
    ],
    now: FIXED_NOW,
  });
  assert.equal(disabledReport.staticKeyCount, 0);
  assert.equal(disabledReport.orphanedCount, 0);
  assert.equal(disabledReport.findings.length, 0);
  assert.equal(disabledReport.grade, 'low');

  // CR-45: Single critical hardcoded secret enforces minimum 'high' grade floor
  const leakedPat = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  const critWf = scanWorkflowContent(
    '.github/workflows/leak.yml',
    `name: Leak\non: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${leakedPat}\n`,
  );
  const critReport = evaluatePolicies({
    orgId: 'org-acme',
    identities: [],
    workflowFindings: critWf,
    filesScanned: 1,
    now: FIXED_NOW,
  });
  assert.equal(critReport.severityCounts.critical, 1);
  assert.equal(critReport.grade, 'high');
  assert.equal(critReport.zeroStaticKeys, false);

  // CR-27 & CR-45: Empty scan (0 identities, 0 filesScanned) MUST NOT earn zeroStaticKeys: true
  const emptyReport = evaluatePolicies({
    orgId: 'org-acme',
    identities: [],
    filesScanned: 0,
    now: FIXED_NOW,
  });
  assert.equal(emptyReport.zeroStaticKeys, false);

  // CR-45: NaN/Infinity policy overrides fall back safely to defaults (never break canonicalJson)
  const nanPolicyReport = evaluatePolicies({
    orgId: 'org-acme',
    identities: [makeIdentity()],
    policy: { maxKeyAgeDays: Number.NaN, maxUnusedDays: Number.POSITIVE_INFINITY, maxAdminStaticKeys: Number.NaN },
    now: FIXED_NOW,
  });
  assert.equal(nanPolicyReport.appliedPolicy.maxKeyAgeDays, 90);
  assert.equal(nanPolicyReport.appliedPolicy.maxUnusedDays, 60);
  assert.equal(nanPolicyReport.appliedPolicy.maxAdminStaticKeys, 0);

  // CR-82: No nonexistent `nhi-as-code rotate-proof` command in NHI-POL-007 hint
  const rotReport = evaluatePolicies({
    orgId: 'org-acme',
    identities: [
      makeIdentity({
        id: 'nhi-stripe',
        provider: 'stripe',
        kind: 'stripe_restricted_key',
        isStaticKey: true,
        isShortLived: false,
      }),
    ],
    policy: { requireRotationProof: true },
    now: FIXED_NOW,
  });
  const pol7 = rotReport.findings.find((f) => f.ruleId === 'NHI-POL-007');
  assert.ok(pol7);
  assert.equal(pol7.remediationHint.includes('rotate-proof'), false);
});
