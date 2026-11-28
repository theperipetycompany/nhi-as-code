/**
 * Offline realistic multi-provider sample metadata for `nhi-audit demo`.
 *
 * SECURITY INVARIANT (INV-2):
 * Strictly metadata-only. Contains ZERO raw secrets (uses deterministic SHA-256
 * synthetic fingerprints and safe masked prefixes like `AKIA****`, `ghp_****`).
 */

import { scanWorkflowContent, sha256Hex } from '../../core/src/index.ts';
import type { NhiRecord, WorkflowFinding } from '../../core/src/index.ts';

export interface DemoDataset {
  readonly orgId: string;
  readonly now: string;
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings: readonly WorkflowFinding[];
}

function demoFingerprint(seed: string): string {
  return sha256Hex(`nhi-as-code-demo:${seed}`);
}

const DEMO_WORKFLOW_YAML = `name: Production Deploy
on:
  push:
    branches: [main]

permissions: write-all

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: \${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
      - name: Release via legacy PAT
        env:
          GH_TOKEN: \${{ secrets.GH_PAT }}
          STRIPE_SECRET_KEY: \${{ secrets.STRIPE_LIVE_KEY }}
        run: echo "Deploying release"
`;

export function createDemoDataset(): DemoDataset {
  const orgId = 'acme-saas-demo';
  const now = '2026-11-27T16:00:00.000Z';

  const identities: NhiRecord[] = [
    {
      id: 'demo-aws-key-01',
      orgId,
      provider: 'aws_iam',
      kind: 'aws_iam_access_key',
      fingerprintHmac: demoFingerprint('aws:ci-deployer:key1'),
      displayLabel: 'iam-user/ci-deployer-prod/key-9f3a12bc',
      keyPrefix: 'AKIA****',
      repository: 'acme-saas/core-api',
      environment: 'production',
      ownerHandle: 'alex-former-sre',
      ownerEmail: 'alex@acme-saas.example',
      ownerActive: false,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'admin',
      scopes: ['AdministratorAccess'],
      createdAt: '2025-04-12T10:00:00.000Z',
      lastUsedAt: '2026-11-26T22:14:00.000Z',
    },
    {
      id: 'demo-aws-oidc-02',
      orgId,
      provider: 'aws_iam',
      kind: 'aws_oidc_role',
      fingerprintHmac: demoFingerprint('aws:oidc-billing-deploy'),
      displayLabel: 'iam-role/gha-billing-oidc-deploy',
      repository: 'acme-saas/billing-service',
      environment: 'production',
      ownerHandle: 'maya-platform',
      ownerEmail: 'maya@acme-saas.example',
      ownerActive: true,
      isStaticKey: false,
      isShortLived: true,
      privilegeLevel: 'write',
      scopes: ['sts:AssumeRoleWithWebIdentity', 'sub:repo:acme-saas/billing-service:environment:production'],
      createdAt: '2026-09-01T12:00:00.000Z',
      lastUsedAt: '2026-11-27T14:30:00.000Z',
    },
    {
      id: 'demo-gh-pat-03',
      orgId,
      provider: 'github',
      kind: 'github_pat_classic',
      fingerprintHmac: demoFingerprint('github:pat:release-bot'),
      displayLabel: 'github-pat/alex-former-sre/release-automation',
      keyPrefix: 'ghp_****',
      repository: 'acme-saas/core-api',
      ownerHandle: 'alex-former-sre',
      ownerEmail: 'alex@acme-saas.example',
      ownerActive: false,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'admin',
      scopes: ['repo', 'workflow', 'admin:org'],
      createdAt: '2025-01-18T08:30:00.000Z',
      lastUsedAt: '2026-11-25T19:00:00.000Z',
    },
    {
      id: 'demo-cf-token-04',
      orgId,
      provider: 'cloudflare',
      kind: 'cloudflare_api_token',
      fingerprintHmac: demoFingerprint('cloudflare:workers-global-token'),
      displayLabel: 'cloudflare-token/edge-workers-deploy',
      environment: 'production',
      ownerHandle: 'maya-platform',
      ownerEmail: 'maya@acme-saas.example',
      ownerActive: true,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'wildcard',
      scopes: ['Workers Scripts:Edit', 'Account API Tokens:Edit'],
      createdAt: '2026-02-10T11:00:00.000Z',
      lastUsedAt: '2026-11-27T11:20:00.000Z',
    },
    {
      id: 'demo-stripe-key-05',
      orgId,
      provider: 'stripe',
      kind: 'stripe_api_key',
      fingerprintHmac: demoFingerprint('stripe:live-secret'),
      displayLabel: 'stripe-live-secret-key-4c11a8e0',
      keyPrefix: 'sk_live_****',
      environment: 'production',
      ownerHandle: 'priya-payments',
      ownerEmail: 'priya@acme-saas.example',
      ownerActive: true,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'admin',
      scopes: ['stripe:full-live-access'],
      createdAt: '2025-08-05T15:00:00.000Z',
      lastUsedAt: '2026-11-27T15:45:00.000Z',
    },
    {
      id: 'demo-openai-key-06',
      orgId,
      provider: 'openai',
      kind: 'openai_api_key',
      fingerprintHmac: demoFingerprint('openai:prod-agent-key'),
      displayLabel: 'openai-admin-key/support-triage-prod',
      keyPrefix: 'sk-admin-****',
      ownerHandle: 'alex-former-sre',
      ownerEmail: 'alex@acme-saas.example',
      ownerActive: false,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'admin',
      scopes: ['organization:admin'],
      createdAt: '2026-03-20T09:00:00.000Z',
      lastUsedAt: '2026-07-10T18:00:00.000Z',
    },
    {
      id: 'demo-anthropic-key-07',
      orgId,
      provider: 'anthropic',
      kind: 'anthropic_api_key',
      fingerprintHmac: demoFingerprint('anthropic:ws-prod-key'),
      displayLabel: 'anthropic-key/code-review-bot',
      keyPrefix: 'sk-ant-****',
      ownerHandle: 'maya-platform',
      ownerEmail: 'maya@acme-saas.example',
      ownerActive: true,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'write',
      scopes: ['workspace:ws_prod_01'],
      createdAt: '2026-10-01T14:00:00.000Z',
      lastUsedAt: '2026-11-27T12:00:00.000Z',
      expiresAt: '2026-12-30T00:00:00.000Z',
    },
    {
      id: 'demo-gcp-sakey-08',
      orgId,
      provider: 'google_workspace',
      kind: 'google_service_account_key',
      fingerprintHmac: demoFingerprint('gcp:bigquery-exporter-key'),
      displayLabel: 'gcp-sa-key/bq-export@acme-prod.iam.gserviceaccount.com/88ab12',
      ownerHandle: 'data-eng',
      ownerEmail: 'data-eng@acme-saas.example',
      ownerActive: true,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: 'write',
      scopes: ['project:acme-prod', 'keyType:USER_MANAGED'],
      createdAt: '2025-11-01T00:00:00.000Z',
      lastUsedAt: '2026-06-01T00:00:00.000Z',
    },
  ];

  const workflowFindings: WorkflowFinding[] = scanWorkflowContent(
    '.github/workflows/deploy.yml',
    DEMO_WORKFLOW_YAML,
  );

  return {
    orgId,
    now,
    identities,
    workflowFindings,
  };
}
