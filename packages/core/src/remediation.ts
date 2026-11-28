/**
 * Action-First Deterministic PR & Migration Generator.
 *
 * SECURITY INVARIANTS (ZERO INJECTION):
 * 1. EVERY identifier (`org`, `repo`, `branch`, `environment`, `roleName`,
 *    `awsAccountId`, `awsRegion`, `workflowPath`, `secretName`, `commitSha`,
 *    `ownerHandle`) is validated against strict allowlist regexes BEFORE any
 *    YAML, HCL, Markdown, or CLI snippet interpolation.
 * 2. AWS OIDC IAM trust policies ALWAYS enforce `StringEquals` (NEVER `StringLike`!)
 *    on BOTH `token.actions.githubusercontent.com:aud = "sts.amazonaws.com"` AND
 *    exact `token.actions.githubusercontent.com:sub` (`repo:<org>/<repo>:ref:refs/heads/<branch>`
 *    or `repo:<org>/<repo>:environment:<env>`). Wildcards (`*`, `?`) are HARD-REJECTED.
 * 3. Every generated GitHub Actions workflow uses verified full 40-char commit SHAs,
 *    valid top-level `name:` + `on:` + least-privilege `permissions:`, and NEVER
 *    substitutes across incompatible major versions (`CR-04`, `CR-12`, `CR-13`, `CR-49`).
 * 4. Offboarding playbooks NEVER auto-delete credentials blindly; they output
 *    blast-radius-ranked, human-reviewed CLI revocation commands with pre-checks.
 */

import { assertZeroRawSecrets } from './secret-guard.ts';
import { sanitizeMarkdownInline } from './security-utils.ts';
import {
  MAX_WORKFLOW_FILE_BYTES,
  scanWorkflowContent,
  WorkflowFileTooLargeError,
} from './workflow-scanner.ts';
import type { MigrationPatch, NhiRecord, PatchFile, ProviderId } from './types.ts';

export class RemediationValidationError extends Error {
  readonly field: string;

  constructor(field: string, message: string) {
    super(`Invalid remediation parameter "${field}": ${message}`);
    this.name = 'RemediationValidationError';
    this.field = field;
  }
}

export interface PinnedActionEntry {
  readonly sha: string;
  readonly versionComment: string;
}

/**
 * Verified full 40-char commit SHAs keyed strictly by major ref (`owner/repo@vN`)
 * so `generateActionPinningPatch` NEVER silently upgrades or downgrades across
 * incompatible major versions (CR-04, CR-13, CR-49).
 */
export const PINNED_ACTION_SHAS: Readonly<Record<string, PinnedActionEntry>> = {
  'actions/checkout@v4': {
    sha: '11bd71901bbe5b1630ceea73d27597364c9af683',
    versionComment: 'v4.2.2',
  },
  'aws-actions/configure-aws-credentials@v4': {
    sha: 'e3dd6a429d7300a6a4c196c26e071d42e0343502',
    versionComment: 'v4.0.2',
  },
  'actions/create-github-app-token@v1': {
    sha: 'd72941d797fd3113feb6b93fd0dec494b13a2547',
    versionComment: 'v1.12.0',
  },
  'actions/setup-node@v4': {
    sha: '39370e3970a6d050c480ffad4ff0ed4d3fdee5af',
    versionComment: 'v4.1.0',
  },
} as const;

// ---------------------------------------------------------------------------
// Strict Allowlist Validators (Zero YAML / HCL / Shell Injection)
// ---------------------------------------------------------------------------

const GITHUB_ORG_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const GIT_BRANCH_RE = /^[A-Za-z0-9._/-]{1,120}$/;
const ENV_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const AWS_ACCOUNT_ID_RE = /^[0-9]{12}$/;
const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/;
const IAM_ROLE_NAME_RE = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const WORKFLOW_PATH_RE = /^\.github\/workflows\/[A-Za-z0-9._-]{1,100}\.ya?ml$/;
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;
const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const OWNER_HANDLE_RE = /^[A-Za-z0-9._@+-]{1,128}$/;

export function validateGitHubOrg(org: string): string {
  if (typeof org !== 'string' || !GITHUB_ORG_RE.test(org)) {
    throw new RemediationValidationError('org', 'must be a valid GitHub organization/user login (alphanumeric and hyphens only)');
  }
  return org;
}

export function validateGitHubRepo(repo: string): string {
  if (
    typeof repo !== 'string' ||
    !GITHUB_REPO_RE.test(repo) ||
    repo === '.' ||
    repo === '..' ||
    repo.includes('..')
  ) {
    throw new RemediationValidationError('repo', 'must be a valid GitHub repository name (no path traversal or wildcards)');
  }
  return repo;
}

export function validateGitBranch(branch: string): string {
  if (
    typeof branch !== 'string' ||
    !GIT_BRANCH_RE.test(branch) ||
    branch.includes('..') ||
    branch.includes('//') ||
    branch.startsWith('/') ||
    branch.endsWith('/') ||
    branch.startsWith('-') ||
    branch.endsWith('.lock') ||
    branch.includes('*')
  ) {
    throw new RemediationValidationError('branch', 'must be a concrete Git branch name (wildcards, traversal, and metacharacters forbidden)');
  }
  return branch;
}

export function validateEnvironmentName(env: string): string {
  if (typeof env !== 'string' || !ENV_NAME_RE.test(env) || env === '.' || env === '..' || env.includes('..')) {
    throw new RemediationValidationError('environment', 'must be a concrete GitHub environment name (alphanumeric, ., _, - only)');
  }
  return env;
}

export function validateAwsAccountId(accountId: string): string {
  if (typeof accountId !== 'string' || !AWS_ACCOUNT_ID_RE.test(accountId)) {
    throw new RemediationValidationError('awsAccountId', 'must be an exact 12-digit AWS account ID');
  }
  return accountId;
}

export function validateAwsRegion(region: string): string {
  if (typeof region !== 'string' || !AWS_REGION_RE.test(region)) {
    throw new RemediationValidationError('awsRegion', 'must be a valid AWS region identifier (e.g. us-east-1)');
  }
  return region;
}

export function validateIamRoleName(roleName: string): string {
  if (typeof roleName !== 'string' || !IAM_ROLE_NAME_RE.test(roleName) || roleName.includes('..')) {
    throw new RemediationValidationError('roleName', 'must match AWS IAM role name rules (1-64 safe chars, no spaces/quotes/wildcards)');
  }
  return roleName;
}

export function validateWorkflowPath(path: string): string {
  if (typeof path !== 'string' || !WORKFLOW_PATH_RE.test(path) || path.includes('..')) {
    throw new RemediationValidationError('workflowPath', 'must be a relative path under `.github/workflows/*.yml|yaml`');
  }
  return path;
}

export function validateCommitSha(sha: string, field = 'commitSha'): string {
  if (typeof sha !== 'string' || !COMMIT_SHA_RE.test(sha)) {
    throw new RemediationValidationError(field, 'must be a full 40-character lowercase hexadecimal Git commit SHA');
  }
  return sha;
}

export function validateSecretName(secretName: string, field = 'secretName'): string {
  if (typeof secretName !== 'string' || !SECRET_NAME_RE.test(secretName)) {
    throw new RemediationValidationError(field, 'must match uppercase GitHub secret name format (`^[A-Z][A-Z0-9_]{1,63}$`)');
  }
  return secretName;
}

export function validateOwnerIdentifier(owner: string, field = 'owner'): string {
  if (typeof owner !== 'string' || !OWNER_HANDLE_RE.test(owner) || owner.includes('..')) {
    throw new RemediationValidationError(field, 'must contain only safe handle/email characters (no whitespace or shell metacharacters)');
  }
  return owner;
}

function safeSlug(input: string): string {
  return input.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'default';
}

function safeTfIdentifier(input: string): string {
  const cleaned = input.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 48);
  return /^[a-z]/.test(cleaned) ? cleaned : `nhi_${cleaned || 'role'}`;
}

// ---------------------------------------------------------------------------
// 1. AWS OIDC Migration Generator (Workflow + Strict Terraform IAM Trust)
// ---------------------------------------------------------------------------

export type AwsOidcScope =
  | { readonly kind: 'branch'; readonly branch: string }
  | { readonly kind: 'environment'; readonly environment: string };

export interface AwsOidcMigrationInput {
  readonly org: string;
  readonly repo: string;
  readonly awsAccountId: string;
  readonly awsRegion: string;
  readonly roleName: string;
  readonly scope: AwsOidcScope;
  readonly workflowPath?: string;
  readonly existingWorkflowYaml?: string;
  readonly sessionDurationSeconds?: number;
}

export function generateAwsOidcMigration(input: AwsOidcMigrationInput): MigrationPatch {
  const org = validateGitHubOrg(input.org);
  const repo = validateGitHubRepo(input.repo);
  const awsAccountId = validateAwsAccountId(input.awsAccountId);
  const awsRegion = validateAwsRegion(input.awsRegion);
  const roleName = validateIamRoleName(input.roleName);
  const workflowPath = validateWorkflowPath(input.workflowPath ?? '.github/workflows/deploy.yml');

  const sessionDuration = input.sessionDurationSeconds ?? 3600;
  if (!Number.isInteger(sessionDuration) || sessionDuration < 900 || sessionDuration > 43_200) {
    throw new RemediationValidationError('sessionDurationSeconds', 'must be an integer between 900 and 43200 seconds');
  }
  // AWS IAM requires `max_session_duration >= 3600` (1h–12h); workflow STS duration can be shorter (900..3600s) (CR-11)
  const terraformMaxSessionDuration = Math.max(3600, sessionDuration);

  let exactSub: string;
  let scopeDescription: string;
  if (input.scope.kind === 'branch') {
    const branch = validateGitBranch(input.scope.branch);
    exactSub = `repo:${org}/${repo}:ref:refs/heads/${branch}`;
    scopeDescription = `branch "${branch}"`;
  } else if (input.scope.kind === 'environment') {
    const envName = validateEnvironmentName(input.scope.environment);
    exactSub = `repo:${org}/${repo}:environment:${envName}`;
    scopeDescription = `environment "${envName}"`;
  } else {
    throw new RemediationValidationError('scope', 'must be either kind "branch" or "environment"');
  }

  if (exactSub.includes('*') || exactSub.includes('?') || exactSub.includes('\n') || exactSub.includes('"')) {
    throw new RemediationValidationError('scope', 'OIDC subject claim must never contain wildcards or control characters');
  }

  const checkoutPin = PINNED_ACTION_SHAS['actions/checkout@v4']!;
  const awsPin = PINNED_ACTION_SHAS['aws-actions/configure-aws-credentials@v4']!;
  const roleArn = `arn:aws:iam::${awsAccountId}:role/${roleName}`;
  const tfIdent = safeTfIdentifier(`${repo}_${roleName}`);
  const tfFilePath = `infra/terraform/nhi-aws-oidc-${safeSlug(repo)}.tf`;

  const envLine = input.scope.kind === 'environment' ? `    environment: "${input.scope.environment}"\n` : '';
  const triggerBranchLine =
    input.scope.kind === 'branch' ? `  push:\n    branches:\n      - "${input.scope.branch}"\n` : '  workflow_dispatch:\n';

  const workflowSnippet = [
    `# Generated by NHI-as-Code: AWS OIDC migration for ${org}/${repo} (${scopeDescription})`,
    '# Static AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY have been removed.',
    'name: Deploy (AWS OIDC)',
    '',
    'on:',
    triggerBranchLine.trimEnd(),
    '',
    'permissions:',
    '  id-token: write',
    '  contents: read',
    '',
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    ...(envLine ? [envLine.trimEnd()] : []),
    '    steps:',
    '      - name: Checkout repository',
    `        uses: actions/checkout@${checkoutPin.sha} # ${checkoutPin.versionComment}`,
    '        with:',
    '          persist-credentials: false',
    '',
    '      - name: Configure AWS credentials via GitHub OIDC',
    `        uses: aws-actions/configure-aws-credentials@${awsPin.sha} # ${awsPin.versionComment}`,
    '        with:',
    `          role-to-assume: "${roleArn}"`,
    `          aws-region: "${awsRegion}"`,
    `          role-duration-seconds: ${sessionDuration}`,
    `          role-session-name: "gha-${safeSlug(repo)}"`,
    '',
    '      - name: Verify federated caller identity',
    '        run: aws sts get-caller-identity',
    '',
  ].join('\n');

  const terraformHcl = [
    `# Generated by NHI-as-Code: Least-Privilege GitHub Actions OIDC IAM Role`,
    `# Target Repository: ${org}/${repo} (${scopeDescription})`,
    `# Confused-Deputy Hardening: Strict StringEquals on BOTH aud and exact sub (zero wildcards).`,
    '',
    `data "aws_iam_openid_connect_provider" "github_actions_${tfIdent}" {`,
    '  url = "https://token.actions.githubusercontent.com"',
    '}',
    '',
    `data "aws_iam_policy_document" "trust_${tfIdent}" {`,
    '  statement {',
    '    sid     = "GitHubActionsOidcExactSubTrust"',
    '    effect  = "Allow"',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '',
    '    principals {',
    '      type        = "Federated"',
    `      identifiers = [data.aws_iam_openid_connect_provider.github_actions_${tfIdent}.arn]`,
    '    }',
    '',
    '    condition {',
    '      test     = "StringEquals"',
    '      variable = "token.actions.githubusercontent.com:aud"',
    '      values   = ["sts.amazonaws.com"]',
    '    }',
    '',
    '    condition {',
    '      test     = "StringEquals"',
    '      variable = "token.actions.githubusercontent.com:sub"',
    `      values   = ["${exactSub}"]`,
    '    }',
    '  }',
    '}',
    '',
    `resource "aws_iam_role" "${tfIdent}" {`,
    `  name                 = "${roleName}"`,
    `  assume_role_policy   = data.aws_iam_policy_document.trust_${tfIdent}.json`,
    `  max_session_duration = ${terraformMaxSessionDuration}`,
    '',
    '  tags = {',
    '    ManagedBy   = "nhi-as-code"',
    `    GitHubRepo  = "${org}/${repo}"`,
    '    AuthMethod  = "github-oidc"',
    '  }',
    '}',
    '',
  ].join('\n');

  const files: PatchFile[] = [
    {
      path: workflowPath,
      language: 'yaml',
      content: workflowSnippet,
      description: 'SHA-pinned GitHub Actions workflow using AWS OIDC role assumption instead of static IAM keys.',
    },
    {
      path: tfFilePath,
      language: 'hcl',
      content: terraformHcl,
      description: 'Terraform AWS IAM role with strict StringEquals OIDC trust policy (aud + exact sub, zero wildcards).',
    },
  ];

  // Place side-by-side reference outside `.github/workflows/` so GitHub Actions never executes it as a duplicate live workflow (CR-11)
  if (input.existingWorkflowYaml) {
    const byteLength = new TextEncoder().encode(input.existingWorkflowYaml).byteLength;
    if (byteLength > MAX_WORKFLOW_FILE_BYTES) {
      throw new WorkflowFileTooLargeError(workflowPath, byteLength, MAX_WORKFLOW_FILE_BYTES);
    }
    assertZeroRawSecrets(input.existingWorkflowYaml, 'generateAwsOidcMigration.existingWorkflowYaml');
    const origLines = input.existingWorkflowYaml.split(/\r?\n/);
    const diffLines: string[] = [`--- a/${workflowPath}`, `+++ b/${workflowPath}`];
    for (let idx = 0; idx < origLines.length; idx++) {
      const line = origLines[idx] ?? '';
      if (/^\s*(?:[A-Z0-9_]*AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)|aws-access-key-id|aws-secret-access-key):/.test(line)) {
        diffLines.push(`@@ -${idx + 1},1 +${idx + 1},0 @@`);
        diffLines.push(`-${line}`);
      }
    }
    const wfBaseName = safeSlug(workflowPath.split('/').pop() ?? 'workflow');
    files.push({
      path: `nhi-as-code-previews/${wfBaseName}.static-keys-removed.diff`,
      language: 'diff',
      content: diffLines.join('\n') + '\n',
      description: 'Side-by-side diff of static AWS key lines removed from existing workflow (stored outside .github/workflows/).',
    });
  }

  return {
    id: `patch-aws-oidc-${safeSlug(org)}-${safeSlug(repo)}`,
    kind: 'aws_oidc',
    title: `Migrate ${org}/${repo} from static AWS keys to GitHub OIDC (${roleName})`,
    summary: `Replaces long-lived AWS IAM access keys with SHA-pinned OIDC role assumption locked via StringEquals to \`${exactSub}\`.`,
    files,
    warnings: [
      'Attach only the minimal task-specific IAM permission policies to the new role before merging.',
      'After verifying a successful OIDC workflow run, delete `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` from GitHub Secrets and deactivate/delete the legacy IAM Access Key.',
    ],
    rollbackInstructions: [
      `Revert commit modifying \`${workflowPath}\` if deployment fails.`,
      'Do not delete the legacy IAM Access Key until at least one OIDC production deployment succeeds.',
    ],
    metadata: {
      org,
      repo,
      awsAccountId,
      awsRegion,
      roleName,
      roleArn,
      oidcSub: exactSub,
      oidcAud: 'sts.amazonaws.com',
      terraformMaxSessionDuration: String(terraformMaxSessionDuration),
    },
  };
}

// ---------------------------------------------------------------------------
// 2. GitHub App Token Migration Generator (Replaces Static Human PATs)
// ---------------------------------------------------------------------------

const ALLOWED_GH_PERMISSION_KEYS = new Set<string>([
  'actions',
  'checks',
  'contents',
  'deployments',
  'issues',
  'metadata',
  'packages',
  'pages',
  'pull-requests',
  'statuses',
  'workflows',
]);

/** GitHub REST `/app/installations/{id}/access_tokens` accepts only `'read'` or `'write'` (CR-12). */
export type GitHubPermissionLevel = 'read' | 'write';

export interface GitHubAppTokenMigrationInput {
  readonly org: string;
  readonly repo: string;
  readonly workflowPath?: string;
  readonly appIdSecretName?: string;
  readonly privateKeySecretName?: string;
  readonly replacedSecretName?: string;
  readonly permissions?: Readonly<Record<string, GitHubPermissionLevel>>;
}

export function generateGitHubAppTokenMigration(
  input: GitHubAppTokenMigrationInput,
): MigrationPatch {
  const org = validateGitHubOrg(input.org);
  const repo = validateGitHubRepo(input.repo);
  const workflowPath = validateWorkflowPath(input.workflowPath ?? '.github/workflows/ci.yml');
  const appIdSecret = validateSecretName(input.appIdSecretName ?? 'NHI_GH_APP_ID', 'appIdSecretName');
  const privateKeySecret = validateSecretName(
    input.privateKeySecretName ?? 'NHI_GH_APP_PRIVATE_KEY',
    'privateKeySecretName',
  );
  const replacedSecret = validateSecretName(input.replacedSecretName ?? 'GH_PAT', 'replacedSecretName');

  const requestedPerms = input.permissions ?? { contents: 'read', 'pull-requests': 'write' };
  const validatedPerms: Array<[string, GitHubPermissionLevel]> = [];

  for (const [key, level] of Object.entries(requestedPerms)) {
    if (!ALLOWED_GH_PERMISSION_KEYS.has(key)) {
      throw new RemediationValidationError('permissions', `unsupported or overly broad GitHub App permission "${key}"`);
    }
    if (level !== 'read' && level !== 'write') {
      throw new RemediationValidationError(
        'permissions',
        `invalid permission level "${String(level)}" for "${key}" (GitHub App installation tokens accept only "read" or "write")`,
      );
    }
    if (key === 'workflows' && level !== 'write') {
      throw new RemediationValidationError(
        'permissions',
        'GitHub App permission "workflows" only supports level "write"',
      );
    }
    validatedPerms.push([key, level]);
  }
  validatedPerms.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const appTokenPin = PINNED_ACTION_SHAS['actions/create-github-app-token@v1']!;
  const checkoutPin = PINNED_ACTION_SHAS['actions/checkout@v4']!;

  const permissionLines = validatedPerms.map(([k, v]) => `          permission-${k}: ${v}`);

  // Includes valid top-level `name:` and `on:` trigger block (CR-12)
  const workflowSnippet = [
    `# Generated by NHI-as-Code: Replace static secrets.${replacedSecret} with short-lived GitHub App token`,
    'name: Scoped Automation (GitHub App Token)',
    '',
    'on:',
    '  workflow_dispatch:',
    '',
    'permissions:',
    '  contents: read',
    '',
    'jobs:',
    '  scoped-automation:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Mint short-lived GitHub App installation token',
    '        id: app-token',
    `        uses: actions/create-github-app-token@${appTokenPin.sha} # ${appTokenPin.versionComment}`,
    '        with:',
    `          app-id: \${{ secrets.${appIdSecret} }}`,
    `          private-key: \${{ secrets.${privateKeySecret} }}`,
    `          owner: "${org}"`,
    `          repositories: "${repo}"`,
    ...permissionLines,
    '',
    '      - name: Checkout repository with short-lived token',
    `        uses: actions/checkout@${checkoutPin.sha} # ${checkoutPin.versionComment}`,
    '        with:',
    '          token: ${{ steps.app-token.outputs.token }}',
    '          persist-credentials: false',
    '',
  ].join('\n');

  return {
    id: `patch-gh-app-token-${safeSlug(org)}-${safeSlug(repo)}`,
    kind: 'github_app_token',
    title: `Replace static secrets.${replacedSecret} with scoped GitHub App token in ${org}/${repo}`,
    summary: `Eliminates long-lived human PAT \`secrets.${replacedSecret}\` using SHA-pinned \`actions/create-github-app-token\` scoped exclusively to \`${org}/${repo}\`.`,
    files: [
      {
        path: workflowPath,
        language: 'yaml',
        content: workflowSnippet,
        description: 'Valid SHA-pinned GitHub App token minting workflow scoped to a single repository and minimal permissions.',
      },
    ],
    warnings: [
      `Install the dedicated GitHub App on "${org}/${repo}" with only the required permissions before merging.`,
      `After rollout, remove \`secrets.${replacedSecret}\` from GitHub Secrets and revoke the old PAT in GitHub Settings.`,
    ],
    rollbackInstructions: [
      `Revert changes to \`${workflowPath}\` if the GitHub App installation lacks an expected permission.`,
    ],
    metadata: {
      org,
      repo,
      workflowPath,
      replacedSecret,
      appIdSecret,
      privateKeySecret,
    },
  };
}

// ---------------------------------------------------------------------------
// 3. GitHub Action SHA-Pinning Patch Generator (Version-Safe, CR-13)
// ---------------------------------------------------------------------------

export interface ActionPinningInput {
  readonly workflowPath: string;
  readonly workflowYaml: string;
  /** Optional map of exact ref ("actions/checkout@v4") OR action repo ("custom/tool") to 40-char commit SHA. */
  readonly resolvedShas?: Readonly<Record<string, string>>;
}

function resolveMajorRefKey(actionBase: string, origTag: string): string | null {
  const m = /^v(\d+)(?:\.[0-9A-Za-z._-]+)?$/.exec(origTag);
  if (!m) return null;
  return `${actionBase}@v${m[1]}`;
}

export function generateActionPinningPatch(input: ActionPinningInput): MigrationPatch {
  const workflowPath = validateWorkflowPath(input.workflowPath);
  assertZeroRawSecrets(
    {
      workflowPath,
      workflowYaml: input.workflowYaml,
      resolvedShas: input.resolvedShas,
    },
    'generateActionPinningPatch',
  );
  const findings = scanWorkflowContent(workflowPath, input.workflowYaml).filter(
    (f) => f.ruleId === 'NHI-WF-004' && typeof f.actionRef === 'string',
  );

  // Strictly validate all caller-provided SHAs before touching YAML
  const validatedShas = new Map<string, string>();
  if (input.resolvedShas) {
    for (const [actionKey, sha] of Object.entries(input.resolvedShas)) {
      if (!/^[A-Za-z0-9._/-]+(?:@[A-Za-z0-9._/-]+)?$/.test(actionKey)) {
        throw new RemediationValidationError('resolvedShas', `invalid action key "${actionKey}"`);
      }
      validatedShas.set(actionKey, validateCommitSha(sha, `resolvedShas[${actionKey}]`));
    }
  }

  const lines = input.workflowYaml.split(/\r?\n/);
  const updatedLines = [...lines];
  const diffLines: string[] = [`--- a/${workflowPath}`, `+++ b/${workflowPath}`];
  const unresolved: string[] = [];
  let pinnedCount = 0;

  for (const finding of findings) {
    const actionRef = finding.actionRef!;
    const atIdx = actionRef.lastIndexOf('@');
    const actionBase = atIdx >= 0 ? actionRef.slice(0, atIdx) : actionRef;
    const origTag = atIdx >= 0 ? actionRef.slice(atIdx + 1) : '';

    // Never silently cross major versions (CR-13) AND never let callers override verified built-in SHAs (SEC-09)
    const majorKey = resolveMajorRefKey(actionBase.toLowerCase(), origTag);
    const builtInPin = majorKey ? PINNED_ACTION_SHAS[majorKey] : undefined;
    const callerExactSha = validatedShas.get(actionRef);
    const callerBaseSha = validatedShas.get(actionBase);
    const resolvedSha = builtInPin?.sha ?? callerExactSha ?? callerBaseSha;

    const lineIdx = finding.line - 1;
    const origLine = updatedLines[lineIdx];
    if (origLine === undefined) continue;

    if (!resolvedSha) {
      unresolved.push(actionRef);
      continue;
    }

    const commentTag = builtInPin
      ? builtInPin.versionComment
      : origTag.replace(/[^A-Za-z0-9._-]/g, '');

    const pinnedRef = `${actionBase}@${resolvedSha}`;
    // Replace strictly inside the value group after `uses:` so `uses: uses` never corrupts the YAML key (SEC-42)
    const usesKeyMatch = /^(.*["']?uses["']?:[ \t]*)(.*)$/.exec(origLine);
    let replacedLine = origLine;
    if (usesKeyMatch) {
      const linePrefix = usesKeyMatch[1] ?? '';
      const valuePart = usesKeyMatch[2] ?? '';
      const isFlowMapping = /}[ \t]*$/.test(valuePart);
      const quotedDouble = `"${actionRef}"`;
      const quotedSingle = `'${actionRef}'`;
      let replacedValue: string;
      if (isFlowMapping) {
        if (valuePart.includes(quotedDouble)) {
          replacedValue = `${valuePart.replace(quotedDouble, `"${pinnedRef}"`)}${commentTag ? ` # ${commentTag}` : ''}`;
        } else if (valuePart.includes(quotedSingle)) {
          replacedValue = `${valuePart.replace(quotedSingle, `'${pinnedRef}'`)}${commentTag ? ` # ${commentTag}` : ''}`;
        } else {
          replacedValue = `${valuePart.replace(actionRef, pinnedRef)}${commentTag ? ` # ${commentTag}` : ''}`;
        }
      } else if (valuePart.includes(quotedDouble)) {
        replacedValue = valuePart.replace(
          quotedDouble,
          `"${pinnedRef}"${commentTag ? ` # ${commentTag}` : ''}`,
        );
      } else if (valuePart.includes(quotedSingle)) {
        replacedValue = valuePart.replace(
          quotedSingle,
          `'${pinnedRef}'${commentTag ? ` # ${commentTag}` : ''}`,
        );
      } else {
        replacedValue = valuePart.replace(
          actionRef,
          `${pinnedRef}${commentTag ? ` # ${commentTag}` : ''}`,
        );
      }
      replacedLine = `${linePrefix}${replacedValue}`;
    }

    if (replacedLine !== origLine) {
      updatedLines[lineIdx] = replacedLine;
      diffLines.push(`@@ -${finding.line},1 +${finding.line},1 @@`);
      diffLines.push(`-${origLine}`);
      diffLines.push(`+${replacedLine}`);
      pinnedCount += 1;
    }
  }

  const warnings: string[] = [];
  if (unresolved.length > 0) {
    warnings.push(
      `Unresolved action SHAs require lookup before pinning: ${[...new Set(unresolved)].join(', ')}. Never invent unverified commit SHAs or silently cross major versions.`,
    );
  }

  const files: PatchFile[] = [
    {
      path: workflowPath,
      language: 'yaml',
      content: updatedLines.join('\n'),
      description: `Workflow file with ${pinnedCount} GitHub Action reference(s) pinned to full 40-char commit SHAs.`,
    },
    {
      path: `${workflowPath}.pinning.diff`,
      language: 'diff',
      content: diffLines.join('\n') + '\n',
      description: 'Unified diff of commit-SHA pinning changes.',
    },
  ];

  return {
    id: `patch-pin-actions-${safeSlug(workflowPath)}`,
    kind: 'action_pinning',
    title: `Pin ${pinnedCount} GitHub Action(s) to immutable commit SHAs in ${workflowPath}`,
    summary: `Mitigates upstream tag-hijacking attacks (e.g. tj-actions/changed-files CVE-2025-30066) across ${findings.length} unpinned action reference(s) (${pinnedCount} pinned, ${unresolved.length} awaiting SHA lookup).`,
    files,
    warnings,
    rollbackInstructions: [`Revert the pinning commit on \`${workflowPath}\` if an action version behaves unexpectedly.`],
    metadata: {
      workflowPath,
      unpinnedDetected: String(findings.length),
      pinnedCount: String(pinnedCount),
      unresolvedCount: String(unresolved.length),
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Employee Offboarding Playbook Generator (Human-Reviewed, Multi-Provider)
// ---------------------------------------------------------------------------

export interface OffboardingPlaybookInput {
  readonly orgId: string;
  readonly employeeHandle?: string;
  readonly employeeEmail?: string;
  readonly identities: readonly NhiRecord[];
  readonly now?: Date | string;
}

interface PlaybookActionItem {
  readonly priority: 'P0-CRITICAL' | 'P1-HIGH' | 'P2-MEDIUM';
  readonly provider: ProviderId;
  readonly identityId: string;
  readonly displayLabel: string;
  readonly kind: string;
  readonly privilegeLevel: string;
  readonly isStaticKey: boolean;
  readonly preCheckStep: string;
  readonly cliRevocationCommand: string;
}

function sanitizeCliArg(value: string): string {
  // Strip leading `-` to prevent CLI flag injection (SEC-42)
  const cleaned = value
    .replace(/[^A-Za-z0-9._/:@-]/g, '_')
    .replace(/^-+/, '')
    .slice(0, 120);
  return cleaned || 'unknown';
}

function buildRevocationCommand(identity: NhiRecord): { preCheck: string; command: string } {
  const safeLabel = sanitizeCliArg(identity.displayLabel);
  const safeId = sanitizeCliArg(identity.id);
  const safeRepo = sanitizeCliArg(identity.repository ?? '<org>/<repo>');

  switch (identity.provider) {
    case 'aws_iam':
      return {
        preCheck: `Check CloudTrail last usage: aws iam get-access-key-last-used --access-key-id '<ACCESS_KEY_ID_FOR_${safeId}>'`,
        command: `aws iam update-access-key --user-name '${safeLabel}' --access-key-id '<ACCESS_KEY_ID>' --status Inactive  # Verify zero breakages, then delete-access-key`,
      };
    case 'github':
      return {
        preCheck: `Audit recent token/key events in GitHub Org Audit Log for '${safeLabel}'`,
        // GitHub REST API revokes org fine-grained PATs via POST + action=revoke (requires GitHub App auth) (CR-48)
        command: `gh api -X POST '/orgs/<ORG>/personal-access-tokens/<TOKEN_ID>' -f action=revoke  # Requires GitHub App auth for fine-grained PATs; or revoke deploy key on '${safeRepo}'`,
      };
    case 'cloudflare':
      return {
        preCheck: `Verify active Workers/DNS jobs referencing Cloudflare token '${safeLabel}'`,
        command: `curl -sS -X DELETE "https://api.cloudflare.com/client/v4/user/tokens/<TOKEN_ID_FOR_${safeId}>" -H "Authorization: Bearer $CF_ADMIN_TOKEN"`,
      };
    case 'stripe':
      return {
        preCheck: `Check Stripe Dashboard -> Developers -> Logs for recent requests from '${safeLabel}'`,
        command: `# Roll & expire restricted key '${safeLabel}' via Stripe Dashboard (API keys cannot be deleted via standard REST without rolling first)`,
      };
    case 'openai':
      return {
        preCheck: `Check OpenAI Usage API / Project audit logs for service account or key '${safeLabel}'`,
        command: `curl -sS -X DELETE "https://api.openai.com/v1/organization/projects/<PROJECT_ID>/api_keys/<KEY_ID_FOR_${safeId}>" -H "Authorization: Bearer $OPENAI_ADMIN_KEY"`,
      };
    case 'anthropic':
      return {
        preCheck: `Verify Anthropic Console Workspace usage logs for '${safeLabel}'`,
        // Includes required anthropic-version & content-type headers (CR-48)
        command: `curl -sS -X POST "https://api.anthropic.com/v1/organizations/api_keys/<KEY_ID_FOR_${safeId}>" -H "x-api-key: $ANTHROPIC_ADMIN_KEY" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -d '{"status":"inactive"}'`,
      };
    case 'google_workspace':
      return {
        preCheck: `Check Cloud Audit Logs for service account '${safeLabel}'`,
        command: `gcloud iam service-accounts keys disable '<KEY_ID>' --iam-account='${safeLabel}'  # Verify, then delete`,
      };
    case 'ci_workflow':
      return {
        preCheck: `Search workflow references in '${safeRepo}' for '${safeLabel}'`,
        command: `gh secret remove --repo '${safeRepo}' -- '${safeLabel}'  # Only after replacing with OIDC/App token`,
      };
    default:
      return {
        preCheck: `Audit recent activity and dependencies for '${safeLabel}'`,
        command: `# Review and revoke credential '${safeLabel}' (ID: ${safeId}) via provider admin console`,
      };
  }
}

export function generateOffboardingPlaybook(
  input: OffboardingPlaybookInput,
): MigrationPatch {
  if (!input.employeeHandle && !input.employeeEmail) {
    throw new RemediationValidationError('employeeHandle', 'must provide employeeHandle or employeeEmail');
  }
  assertZeroRawSecrets(
    {
      orgId: input.orgId,
      employeeHandle: input.employeeHandle,
      employeeEmail: input.employeeEmail,
      identities: input.identities,
    },
    'generateOffboardingPlaybook',
  );
  const safeHandle = input.employeeHandle ? validateOwnerIdentifier(input.employeeHandle, 'employeeHandle') : undefined;
  const safeEmail = input.employeeEmail ? validateOwnerIdentifier(input.employeeEmail, 'employeeEmail') : undefined;
  const subjectLabel = safeHandle ?? safeEmail ?? 'unknown';
  const generatedAt = (input.now instanceof Date ? input.now : input.now ? new Date(input.now) : new Date()).toISOString();

  const targetHandleLower = safeHandle?.toLowerCase();
  const targetEmailLower = safeEmail?.toLowerCase();

  const matched = input.identities.filter((id) => {
    const h = id.ownerHandle?.toLowerCase();
    const e = id.ownerEmail?.toLowerCase();
    return Boolean(
      (targetHandleLower && h && h === targetHandleLower) ||
      (targetEmailLower && e && e === targetEmailLower),
    );
  });

  const items: PlaybookActionItem[] = matched.map((identity) => {
    const isCritical =
      (identity.isStaticKey && (identity.privilegeLevel === 'admin' || identity.privilegeLevel === 'wildcard')) ||
      identity.kind === 'aws_iam_access_key' ||
      identity.kind === 'github_pat_classic';
    const priority: PlaybookActionItem['priority'] = isCritical
      ? 'P0-CRITICAL'
      : identity.isStaticKey || identity.privilegeLevel === 'write'
        ? 'P1-HIGH'
        : 'P2-MEDIUM';

    const { preCheck, command } = buildRevocationCommand(identity);
    return {
      priority,
      provider: identity.provider,
      identityId: identity.id,
      displayLabel: identity.displayLabel,
      kind: identity.kind,
      privilegeLevel: identity.privilegeLevel,
      isStaticKey: identity.isStaticKey,
      preCheckStep: preCheck,
      cliRevocationCommand: command,
    };
  });

  const priorityRank: Readonly<Record<PlaybookActionItem['priority'], number>> = {
    'P0-CRITICAL': 0,
    'P1-HIGH': 1,
    'P2-MEDIUM': 2,
  };
  items.sort(
    (a, b) =>
      priorityRank[a.priority] - priorityRank[b.priority] ||
      (a.provider < b.provider ? -1 : a.provider > b.provider ? 1 : 0) ||
      (a.identityId < b.identityId ? -1 : a.identityId > b.identityId ? 1 : 0),
  );

  const affectedProviders = [...new Set(items.map((item) => item.provider))];
  const safeAffectedProvidersMd = affectedProviders.map((p) => sanitizeMarkdownInline(String(p)));
  const slug = safeSlug(subjectLabel);

  const mdLines: string[] = [
    `# NHI Offboarding Revocation Playbook — \`${sanitizeMarkdownInline(subjectLabel)}\``,
    '',
    `- **Organization**: \`${sanitizeCliArg(input.orgId)}\``,
    `- **Generated At**: \`${generatedAt}\``,
    `- **Affected Identities**: ${items.length}`,
    `- **Affected Providers**: ${safeAffectedProvidersMd.length > 0 ? safeAffectedProvidersMd.join(', ') : 'none'}`,
    '- **Safety Policy**: Human-in-the-loop required. Never auto-delete credentials without completing pre-check dependency verification.',
    '',
  ];

  if (items.length === 0) {
    mdLines.push('No Non-Human Identities matched this employee handle/email in the current inventory snapshot.');
  } else {
    mdLines.push('## Prioritized Revocation Queue', '');
    for (let i = 0; i < items.length; i++) {
      const item = items[i]!;
      const safeLabelMd = sanitizeMarkdownInline(item.displayLabel);
      const safeIdMd = sanitizeMarkdownInline(item.identityId);
      const safePreCheckMd = sanitizeMarkdownInline(item.preCheckStep);
      const safeProviderMd = sanitizeMarkdownInline(String(item.provider));
      const safeKindMd = sanitizeMarkdownInline(String(item.kind));
      const safePrivMd = sanitizeMarkdownInline(String(item.privilegeLevel));
      mdLines.push(`### ${i + 1}. [${item.priority}] ${safeProviderMd} — \`${safeLabelMd}\``);
      mdLines.push(`- **Identity ID**: \`${safeIdMd}\``);
      mdLines.push(`- **Kind / Privilege**: \`${safeKindMd}\` / \`${safePrivMd}\` (static: ${item.isStaticKey ? 'yes' : 'no'})`);
      mdLines.push(`- **1. Pre-Check**: ${safePreCheckMd}`);
      mdLines.push('- **2. Revocation Command (review before executing)**:');
      mdLines.push('```bash');
      mdLines.push(item.cliRevocationCommand);
      mdLines.push('```');
      mdLines.push('');
    }
  }

  const jsonPayload = JSON.stringify(
    {
      orgId: input.orgId,
      subject: subjectLabel,
      generatedAt,
      autoDeleteEnabled: false,
      affectedCount: items.length,
      affectedProviders,
      items,
    },
    null,
    2,
  );

  return {
    id: `playbook-offboard-${slug}`,
    kind: 'offboarding_playbook',
    title: `Offboarding NHI revocation playbook for ${subjectLabel} (${items.length} identities)`,
    summary: `Identified ${items.length} Non-Human Identity record(s) across ${affectedProviders.length} provider(s) requiring reviewed rotation/revocation.`,
    files: [
      {
        path: `docs/offboarding/playbook-${slug}.md`,
        language: 'markdown',
        content: mdLines.join('\n') + '\n',
        description: 'Human-reviewed, blast-radius-prioritized offboarding revocation playbook.',
      },
      {
        path: `docs/offboarding/playbook-${slug}.json`,
        language: 'json',
        content: jsonPayload + '\n',
        description: 'Structured JSON offboarding playbook for ticketing/SOAR ingestion.',
      },
    ],
    warnings: [
      'Disable/deactivate credentials first and monitor telemetry before permanent deletion.',
      'Reassign ownership of shared production service accounts to an active team/OIDC role rather than deleting live workloads.',
    ],
    rollbackInstructions: [
      'If a disabled AWS IAM key or GCP service account key breaks a live workload, re-enable it temporarily while completing OIDC migration.',
    ],
    metadata: {
      orgId: input.orgId,
      subject: subjectLabel,
      affectedCount: String(items.length),
      criticalCount: String(items.filter((i) => i.priority === 'P0-CRITICAL').length),
    },
  };
}
