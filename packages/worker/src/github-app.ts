/**
 * Pure WebCrypto RS256 GitHub App Client & Safe Auto-OIDC / PAT Remediation PR Creator.
 *
 * SECURITY & RELIABILITY INVARIANTS (INV-4, INV-5, INV-6, CR-06, CR-32, CR-67, L-17):
 * - Zero external dependencies; pure WebCrypto RSASSA-PKCS1-v1_5 SHA-256 (PKCS#8 & PKCS#1 RSA PEMs).
 * - NEVER touches repositories outside an active, opted-in `github_installations` record for `orgId` + `owner`.
 * - Scopes installation access tokens strictly to `{ repositories: [repo], permissions: { contents: 'write', pull_requests: 'write' } }`.
 * - Fetches existing blob `sha` before `PUT /contents/{path}` (CR-06) and cleans up branch ref on failure.
 * - Persists `drafted` PR record BEFORE calling GitHub API, then updates to `opened` or `failed` (CR-67).
 * - Typed `PatchPolicyError` (`422`) for unresolved action SHAs or unsafe generated manifests (CR-32).
 */

import {
  assertZeroRawSecrets,
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToUtf8,
  canonicalJson,
  randomHex,
  sha256Hex,
  utf8ToBytes,
} from '../../core/src/crypto.ts';
import {
  validateGitBranch,
  validateGitHubOrg,
  validateGitHubRepo,
} from '../../core/src/remediation.ts';
import { redactSecrets } from '../../core/src/secret-guard.ts';
import type { MigrationPatch } from '../../core/src/types.ts';
import { scanTerraformContent, scanWorkflowContent } from '../../core/src/workflow-scanner.ts';
import { readBoundedResponseJson, safeFetch } from './ssrf.ts';
import { appendAuditLog, getActiveGitHubInstallation } from './storage.ts';
import type { GitHubInstallationRow, WorkerEnv } from './types.ts';

const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_OAUTH_BASE = 'https://github.com';
const SAFE_PATCH_PATH_RE = /^[A-Za-z0-9._/-]{1,180}$/;

function encodeGitRefPath(branch: string): string {
  return branch
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

export class InstallationRequiredError extends Error {
  readonly statusCode = 403;
  readonly code = 'INSTALLATION_REQUIRED';

  constructor(message: string) {
    super(message);
    this.name = 'InstallationRequiredError';
  }
}

export class PlanQuotaExceededError extends Error {
  readonly statusCode = 403;
  readonly code = 'PLAN_LIMIT_EXCEEDED';
  readonly details: Readonly<Record<string, unknown>>;

  constructor(message: string, details: Readonly<Record<string, unknown>> = {}) {
    super(message);
    this.name = 'PlanQuotaExceededError';
    this.details = details;
  }
}

export class PatchPolicyError extends Error {
  readonly statusCode = 422;
  readonly code: string;
  readonly details: Readonly<Record<string, unknown>>;

  constructor(
    message: string,
    details: Readonly<Record<string, unknown>> = {},
    code = 'UNRESOLVED_REMEDIATION',
  ) {
    super(message);
    this.name = 'PatchPolicyError';
    this.code = code;
    this.details = details;
  }
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 0x80) {
    return new Uint8Array([len]);
  }
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Wraps a PKCS#1 RSAPrivateKey DER blob into a PKCS#8 PrivateKeyInfo DER envelope
 * so WebCrypto `crypto.subtle.importKey('pkcs8', ...)` accepts standard GitHub App PEMs.
 */
export function wrapPkcs1ToPkcs8Der(pkcs1Der: Uint8Array): Uint8Array<ArrayBuffer> {
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const algId = new Uint8Array([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  const octetHeader = concatBytes([new Uint8Array([0x04]), encodeDerLength(pkcs1Der.byteLength)]);
  const privateKeyOctet = concatBytes([octetHeader, pkcs1Der]);
  const inner = concatBytes([version, algId, privateKeyOctet]);
  const seqHeader = concatBytes([new Uint8Array([0x30]), encodeDerLength(inner.byteLength)]);
  return concatBytes([seqHeader, inner]);
}

function pemToPkcs8DerBytes(pem: string): Uint8Array<ArrayBuffer> {
  // Handle single-line `\n`-escaped PEMs gracefully if passed via secret env vars
  const normalized = pem.trim().replace(/\\n/g, '\n');
  const isPkcs8 =
    /^-----BEGIN PRIVATE KEY-----[\s\S]+-----END PRIVATE KEY-----$/.test(normalized);
  const isPkcs1 =
    /^-----BEGIN RSA PRIVATE KEY-----[\s\S]+-----END RSA PRIVATE KEY-----$/.test(normalized);

  if (!isPkcs8 && !isPkcs1) {
    throw new TypeError('GITHUB_PRIVATE_KEY_PEM must be a valid PKCS#8 or PKCS#1 RSA private key PEM');
  }

  const cleaned = normalized
    .replace(/-----BEGIN (?:RSA )?PRIVATE KEY-----/g, '')
    .replace(/-----END (?:RSA )?PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');
  const decoded = base64ToBytes(cleaned);
  if (isPkcs1) {
    return wrapPkcs1ToPkcs8Der(decoded);
  }
  const copy = new Uint8Array(new ArrayBuffer(decoded.byteLength));
  copy.set(decoded);
  return copy;
}

/**
 * Generates an RS256-signed GitHub App JWT (valid for 9 minutes) using pure WebCrypto.
 * Accepts both numeric App IDs and GitHub App Client IDs (`Iv23li...`, L-17).
 */
export async function createGitHubAppJwt(
  appId: string,
  privateKeyPem: string,
  nowEpochSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const cleanId = appId.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(cleanId)) {
    throw new TypeError('GITHUB_APP_ID must be a valid numeric App ID or Client ID');
  }
  const der = pemToPkcs8DerBytes(privateKeyPem);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    der,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );

  const headerB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const payloadB64 = bytesToBase64Url(
    utf8ToBytes(
      JSON.stringify({
        iat: nowEpochSeconds - 60,
        exp: nowEpochSeconds + 540,
        iss: cleanId,
      }),
    ),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = await globalThis.crypto.subtle.sign('RSASSA-PKCS1-v1_5', cryptoKey, utf8ToBytes(signingInput));
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

export async function mintInstallationAccessToken(
  appId: string,
  privateKeyPem: string,
  externalInstallationId: string,
  repoName?: string,
  permissions: Readonly<Record<string, 'read' | 'write'>> = {
    contents: 'write',
    pull_requests: 'write',
  },
): Promise<string> {
  if (!/^[0-9]+$/.test(externalInstallationId)) {
    throw new TypeError('Invalid GitHub installation ID');
  }
  const jwt = await createGitHubAppJwt(appId, privateKeyPem);
  const requestBody: Record<string, unknown> = {
    permissions,
  };
  if (repoName) {
    requestBody.repositories = [validateGitHubRepo(repoName)];
  }

  const res = await safeFetch(
    `${GITHUB_API_BASE}/app/installations/${externalInstallationId}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'nhi-as-code-control-plane/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      body: JSON.stringify(requestBody),
    },
    { allowedHosts: ['api.github.com'] },
  );

  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`GitHub installation token exchange failed (${res.status})`);
  }
  const data = await readBoundedResponseJson<{ token?: string }>(res, 65_536);
  if (!data.token) {
    throw new Error('GitHub installation token response missing token');
  }
  return data.token;
}

/**
 * Fetches GitHub App installation metadata (`account.login`, `account.type`, `repository_selection`)
 * using the App JWT so `/api/v1/github/setup-callback` can verify an installation ID authentically.
 */
export async function fetchGitHubInstallationMetadata(
  appId: string,
  privateKeyPem: string,
  externalInstallationId: string,
): Promise<{
  readonly accountLogin: string;
  readonly accountType: 'Organization' | 'User';
  readonly repositorySelection: 'all' | 'selected';
  readonly permissions: Record<string, unknown>;
}> {
  if (!/^[0-9]+$/.test(externalInstallationId)) {
    throw new TypeError('Invalid GitHub installation ID');
  }
  const jwt = await createGitHubAppJwt(appId, privateKeyPem);
  const res = await safeFetch(
    `${GITHUB_API_BASE}/app/installations/${externalInstallationId}`,
    {
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'nhi-as-code-control-plane/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    },
    { allowedHosts: ['api.github.com'] },
  );
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`Failed to verify GitHub installation (${res.status})`);
  }
  const data = await readBoundedResponseJson<{
    account?: { login?: string; type?: string };
    repository_selection?: string;
    permissions?: Record<string, unknown>;
  }>(res, 131_072);
  const accountLogin = typeof data.account?.login === 'string' ? data.account.login : '';
  if (!accountLogin) {
    throw new Error('GitHub installation metadata missing account.login');
  }
  return {
    accountLogin,
    accountType: data.account?.type === 'User' ? 'User' : 'Organization',
    repositorySelection: data.repository_selection === 'all' ? 'all' : 'selected',
    permissions: data.permissions && typeof data.permissions === 'object' ? data.permissions : {},
  };
}

/**
 * Exchanges a GitHub User-to-Server OAuth `code` for a user access token (SEC-01).
 */
export async function exchangeGitHubOAuthCode(
  clientId: string,
  clientSecret: string,
  code: string,
): Promise<string> {
  const res = await safeFetch(
    `${GITHUB_OAUTH_BASE}/login/oauth/access_token`,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'nhi-as-code-control-plane/1.0',
      },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        code,
      }),
    },
    { allowedHosts: ['github.com'] },
  );
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`GitHub OAuth token exchange failed (${res.status})`);
  }
  const data = await readBoundedResponseJson<{
    access_token?: string;
    error?: string;
    error_description?: string;
  }>(res, 65_536);
  if (typeof data.access_token !== 'string' || data.access_token.trim().length < 8) {
    throw new Error(
      data.error
        ? `GitHub OAuth code rejected (${data.error})`
        : 'GitHub OAuth token response missing access_token',
    );
  }
  return data.access_token.trim();
}

export interface GitHubUserInstallationOwnershipResult {
  readonly authorized: boolean;
  readonly reason?: string;
  readonly accountLogin?: string;
  readonly accountType?: 'Organization' | 'User';
  readonly repositorySelection?: 'all' | 'selected';
  readonly permissions?: Record<string, unknown>;
}

/**
 * Verifies via `GET /user/installations` (and `GET /user/memberships/orgs/{org}` for Organization
 * installations) that the OAuth-authenticated GitHub user owns/administers `externalInstallationId` (SEC-01).
 */
export async function verifyGitHubUserOwnsInstallation(
  userAccessToken: string,
  externalInstallationId: string,
): Promise<GitHubUserInstallationOwnershipResult> {
  if (!/^[0-9]+$/.test(externalInstallationId)) {
    return { authorized: false, reason: 'Invalid GitHub installation ID' };
  }

  const userHeaders = {
    Authorization: `Bearer ${userAccessToken}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'nhi-as-code-control-plane/1.0',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  type RawInstallation = {
    id?: number | string;
    account?: { login?: string; type?: string };
    repository_selection?: string;
    permissions?: Record<string, unknown>;
  };

  let matched: RawInstallation | null = null;
  for (let page = 1; page <= 10; page++) {
    const res = await safeFetch(
      `${GITHUB_API_BASE}/user/installations?per_page=100&page=${page}`,
      { headers: userHeaders },
      { allowedHosts: ['api.github.com'] },
    );
    if (!res.ok) {
      await res.body?.cancel();
      return {
        authorized: false,
        reason: `Failed to list authenticated user installations (${res.status})`,
      };
    }
    const data = await readBoundedResponseJson<{
      total_count?: number;
      installations?: RawInstallation[];
    }>(res, 524_288);
    const list = Array.isArray(data.installations) ? data.installations : [];
    for (const inst of list) {
      if (inst && inst.id !== undefined && String(inst.id) === externalInstallationId) {
        matched = inst;
        break;
      }
    }
    if (matched || list.length < 100) {
      break;
    }
  }

  if (!matched) {
    return {
      authorized: false,
      reason: 'Authenticated GitHub user is not authorized for this installation',
    };
  }

  const accountLogin = typeof matched.account?.login === 'string' ? matched.account.login.trim() : '';
  if (!accountLogin) {
    return { authorized: false, reason: 'Matched installation missing account.login' };
  }
  const accountType: 'Organization' | 'User' =
    matched.account?.type === 'User' ? 'User' : 'Organization';

  if (accountType === 'Organization') {
    const membershipRes = await safeFetch(
      `${GITHUB_API_BASE}/user/memberships/orgs/${encodeURIComponent(accountLogin)}`,
      { headers: userHeaders },
      { allowedHosts: ['api.github.com'] },
    );
    if (!membershipRes.ok) {
      await membershipRes.body?.cancel();
      return {
        authorized: false,
        reason: `Authenticated GitHub user lacks verified admin membership in organization "${accountLogin}"`,
      };
    }
    const membership = await readBoundedResponseJson<{ state?: string; role?: string }>(
      membershipRes,
      65_536,
    );
    if (membership.state !== 'active' || membership.role !== 'admin') {
      return {
        authorized: false,
        reason: `Organization admin role is required to bind GitHub App installation for "${accountLogin}"`,
      };
    }
  } else {
    // SEC-01: For personal (`User`) installations, `GET /user/installations` can include accounts where
    // the caller is only a repo collaborator. Verify authenticated `/user` login matches `accountLogin`.
    const userRes = await safeFetch(
      `${GITHUB_API_BASE}/user`,
      { headers: userHeaders },
      { allowedHosts: ['api.github.com'] },
    );
    if (!userRes.ok) {
      await userRes.body?.cancel();
      return {
        authorized: false,
        reason: `Failed to verify authenticated GitHub user identity (${userRes.status})`,
      };
    }
    const user = await readBoundedResponseJson<{ login?: string }>(userRes, 65_536);
    const authedLogin = typeof user.login === 'string' ? user.login.trim() : '';
    if (!authedLogin || authedLogin.toLowerCase() !== accountLogin.toLowerCase()) {
      return {
        authorized: false,
        reason: `Authenticated GitHub user does not own personal account "${accountLogin}"`,
      };
    }
  }

  return {
    authorized: true,
    accountLogin,
    accountType,
    repositorySelection: matched.repository_selection === 'all' ? 'all' : 'selected',
    permissions:
      matched.permissions && typeof matched.permissions === 'object' ? matched.permissions : {},
  };
}

/**
 * Fetches an existing workflow/file from GitHub via the installation's read-only token
 * so live `action_pinning` remediation patches operate strictly on real repository content (SEC-09).
 */
export async function fetchGitHubRepositoryFile(
  env: WorkerEnv,
  installation: GitHubInstallationRow,
  repoOwner: string,
  repoName: string,
  filePath: string,
  ref: string,
): Promise<string> {
  if (!env.GITHUB_APP_ID || !env.GITHUB_PRIVATE_KEY_PEM) {
    throw new Error('GitHub App credentials are not configured');
  }
  const owner = validateGitHubOrg(repoOwner);
  const repo = validateGitHubRepo(repoName);
  const branch = validateGitBranch(ref);
  const cleanPath = validatePatchFilePath(filePath);

  const token = await mintInstallationAccessToken(
    env.GITHUB_APP_ID,
    env.GITHUB_PRIVATE_KEY_PEM,
    installation.external_installation_id,
    repo,
    { contents: 'read' },
  );

  const encodedPath = cleanPath
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');

  const res = await safeFetch(
    `${GITHUB_API_BASE}/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`,
    {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'nhi-as-code-control-plane/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    },
    { allowedHosts: ['api.github.com'] },
  );
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`Failed to fetch repository file "${cleanPath}" at ref "${branch}" (${res.status})`);
  }
  const data = await readBoundedResponseJson<{
    type?: string;
    encoding?: string;
    content?: string;
    size?: number;
  }>(res, 262_144);
  if (data.type !== undefined && data.type !== 'file') {
    throw new PatchPolicyError(`Target path "${cleanPath}" is not a regular file`, { filePath: cleanPath });
  }
  if (typeof data.content !== 'string' || data.encoding !== 'base64') {
    throw new Error(`Repository file "${cleanPath}" missing base64 content`);
  }
  const decoded = base64ToBytes(data.content.replace(/\s+/g, ''));
  if (decoded.byteLength > 131_072) {
    throw new PatchPolicyError(`Repository file "${cleanPath}" exceeds 128 KiB workflow limit`, {
      filePath: cleanPath,
    });
  }
  return bytesToUtf8(decoded);
}

function validatePatchFilePath(filePath: string): string {
  if (
    !SAFE_PATCH_PATH_RE.test(filePath) ||
    filePath.startsWith('/') ||
    filePath.includes('..') ||
    filePath.includes('//')
  ) {
    throw new PatchPolicyError(`Unsafe remediation patch path rejected: "${filePath}"`, { filePath });
  }
  return filePath;
}

const STRICT_WORKFLOW_PATCH_RULES = new Set<string>([
  'NHI-WF-001',
  'NHI-WF-002A',
  'NHI-WF-004',
  'NHI-WF-007',
  'NHI-WF-008',
]);
const INCREMENTAL_PINNING_RULES = new Set<string>(['NHI-WF-004', 'NHI-WF-007']);
const BLOCKED_TERRAFORM_PATCH_RULES = new Set<string>(['NHI-TF-001', 'NHI-TF-002', 'NHI-TF-003']);

function countWorkflowRules(findings: readonly { readonly ruleId: string }[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const f of findings) {
    if (f.ruleId.startsWith('NHI-WF-')) {
      counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) + 1);
    }
  }
  return counts;
}

/**
 * Enforces INV-2, INV-4, and INV-5 on every file in a MigrationPatch before opening a PR (CR-32, SEC-09).
 * - Rejects `action_pinning` with `pinnedCount === 0` (`422 NO_ACTIONS_PINNED`) or unresolved SHAs.
 * - For `action_pinning` with a fetched `baseWorkflowContent`, ensures zero `NHI-WF-004`/`NHI-WF-007`
 *   AND zero newly introduced `NHI-WF-*` findings compared to the base workflow.
 * - Without a trusted fetched `baseWorkflowContent` (or for all other patch kinds), enforces all
 *   `STRICT_WORKFLOW_PATCH_RULES` (`NHI-WF-001`, `002A`, `004`, `007`, `008`).
 */
export function assertPatchSafetyGate(patch: MigrationPatch, baseWorkflowContent?: string): void {
  assertZeroRawSecrets(patch, 'remediationPatch');

  if (patch.kind === 'action_pinning') {
    const unresolvedCount = Number.parseInt(patch.metadata.unresolvedCount ?? '0', 10) || 0;
    if (unresolvedCount > 0) {
      throw new PatchPolicyError(
        `Action pinning patch has ${unresolvedCount} unresolved action SHA(s); supply resolvedShas before opening a PR.`,
        {
          unresolvedCount,
          warnings: patch.warnings,
        },
        'UNRESOLVED_REMEDIATION',
      );
    }
    const pinnedCount = Number.parseInt(patch.metadata.pinnedCount ?? '0', 10) || 0;
    if (pinnedCount === 0) {
      throw new PatchPolicyError(
        'Action pinning patch pinned 0 actions; refusing to open a no-op remediation PR.',
        { pinnedCount: 0 },
        'NO_ACTIONS_PINNED',
      );
    }
  }

  const useDeltaCheck = patch.kind === 'action_pinning' && typeof baseWorkflowContent === 'string';
  const workflowRuleBlocklist = useDeltaCheck ? INCREMENTAL_PINNING_RULES : STRICT_WORKFLOW_PATCH_RULES;

  for (const file of patch.files) {
    validatePatchFilePath(file.path);
    if (file.language === 'yaml' && file.path.startsWith('.github/workflows/')) {
      const findings = scanWorkflowContent(file.path, file.content);
      const blocked = findings.filter((f) => workflowRuleBlocklist.has(f.ruleId));
      if (blocked.length > 0) {
        throw new PatchPolicyError(
          `Refusing to open remediation PR with unsafe workflow findings (${blocked.map((b) => b.ruleId).join(',')}) in ${file.path}`,
          {
            filePath: file.path,
            ruleIds: [...new Set(blocked.map((b) => b.ruleId))],
            unresolvedActions: blocked
              .map((b) => b.actionRef)
              .filter((ref): ref is string => typeof ref === 'string'),
          },
        );
      }

      if (useDeltaCheck && baseWorkflowContent !== undefined) {
        const baseCounts = countWorkflowRules(scanWorkflowContent(file.path, baseWorkflowContent));
        const nextCounts = countWorkflowRules(findings);
        const introduced: string[] = [];
        for (const [ruleId, nextCount] of nextCounts.entries()) {
          if (nextCount > (baseCounts.get(ruleId) ?? 0)) {
            introduced.push(ruleId);
          }
        }
        if (introduced.length > 0) {
          throw new PatchPolicyError(
            `Refusing action_pinning PR that introduces new workflow security findings (${introduced.join(',')}) in ${file.path}`,
            { filePath: file.path, introducedRuleIds: introduced },
            'REMEDIATION_REGRESSION_BLOCKED',
          );
        }
      }
    } else if (file.language === 'hcl' || file.path.toLowerCase().endsWith('.tf')) {
      const tfFindings = scanTerraformContent(file.path, file.content);
      const blockedTf = tfFindings.filter((f) => BLOCKED_TERRAFORM_PATCH_RULES.has(f.ruleId));
      if (blockedTf.length > 0) {
        throw new PatchPolicyError(
          `Refusing to open remediation PR with unsafe Terraform OIDC findings (${blockedTf.map((b) => b.ruleId).join(',')}) in ${file.path}`,
          {
            filePath: file.path,
            ruleIds: [...new Set(blockedTf.map((b) => b.ruleId))],
          },
        );
      }
    }
  }
}

export interface CreateRemediationPrInput {
  readonly orgId: string;
  readonly findingId?: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly baseBranch?: string;
  readonly patch: MigrationPatch;
  readonly baseWorkflowContent?: string;
  readonly maxRemediationPrsPerMonth?: number;
  readonly planTier?: string;
  readonly actorType: 'api_key' | 'admin' | 'github_app';
  readonly actorId: string;
}

export interface CreateRemediationPrResult {
  readonly id: string;
  readonly status: 'drafted' | 'opened' | 'failed';
  readonly repository: string;
  readonly baseBranch: string;
  readonly headBranch: string;
  readonly patchDigestSha256: string;
  readonly prNumber: number | null;
  readonly prUrl: string | null;
  readonly installation: GitHubInstallationRow;
}

/**
 * Opens (or drafts if GitHub App private key is not configured in local dev) a verified,
 * SHA-pinned remediation PR ONLY for an active opted-in GitHub App installation owned by `orgId` + `repoOwner`.
 */
export async function createSafeRemediationPr(
  env: WorkerEnv,
  input: CreateRemediationPrInput,
): Promise<CreateRemediationPrResult> {
  const owner = validateGitHubOrg(input.repoOwner);
  const repo = validateGitHubRepo(input.repoName);
  const baseBranch = validateGitBranch(input.baseBranch ?? 'main');

  // Strict opt-in installation lookup scoped to BOTH orgId AND account_login (CR-67)
  const installation = await getActiveGitHubInstallation(env.DB, input.orgId, owner);
  if (!installation) {
    throw new InstallationRequiredError(
      `No active opted-in GitHub App installation found for organization account "${owner}"`,
    );
  }

  assertPatchSafetyGate(input.patch, input.baseWorkflowContent);

  const prRecordId = `pr_${randomHex(10)}`;
  const headBranch = validateGitBranch(
    `nhi-as-code/${input.patch.kind.replace(/_/g, '-')}-${randomHex(4)}`,
  );
  const patchDigestSha256 = sha256Hex(canonicalJson(input.patch));
  const repository = `${owner}/${repo}`;
  const nowDate = new Date();
  const nowIso = nowDate.toISOString();

  // Atomically enforce monthly remediation PR quota in SQL BEFORE any R2 or GitHub API call (SEC-25)
  const maxMonthly = input.maxRemediationPrsPerMonth;
  if (maxMonthly === 0) {
    throw new PlanQuotaExceededError(
      `Automated remediation Pull Requests require the Team plan or higher (current: ${input.planTier ?? 'free'}).`,
      { planTier: input.planTier ?? 'free', maxRemediationPrsPerMonth: 0 },
    );
  }
  if (typeof maxMonthly === 'number' && maxMonthly > 0) {
    const monthStart = new Date(
      Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1),
    ).toISOString();
    const quotaInsert = await env.DB.prepare(
      `INSERT INTO remediation_prs (
         id, org_id, finding_id, installation_id, repository, base_branch, head_branch,
         migration_type, pr_number, pr_url, patch_digest_sha256, status, created_at, updated_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, 'drafted', ?, ?
       WHERE (
         SELECT COUNT(*) FROM remediation_prs
         WHERE org_id = ? AND created_at >= ? AND status != 'failed'
       ) < ?`,
    )
      .bind(
        prRecordId,
        input.orgId,
        input.findingId ?? null,
        installation.id,
        repository,
        baseBranch,
        headBranch,
        input.patch.kind,
        patchDigestSha256,
        nowIso,
        nowIso,
        input.orgId,
        monthStart,
        maxMonthly,
      )
      .run();

    if (Number(quotaInsert.meta?.changes ?? 0) !== 1) {
      throw new PlanQuotaExceededError(
        `Monthly remediation PR quota (${maxMonthly}) exceeded for ${input.planTier ?? 'current'} plan.`,
        {
          planTier: input.planTier ?? 'unknown',
          maxRemediationPrsPerMonth: maxMonthly,
        },
      );
    }
  } else {
    await env.DB.prepare(
      `INSERT INTO remediation_prs (
         id, org_id, finding_id, installation_id, repository, base_branch, head_branch,
         migration_type, pr_number, pr_url, patch_digest_sha256, status, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, 'drafted', ?, ?)`,
    )
      .bind(
        prRecordId,
        input.orgId,
        input.findingId ?? null,
        installation.id,
        repository,
        baseBranch,
        headBranch,
        input.patch.kind,
        patchDigestSha256,
        nowIso,
        nowIso,
      )
      .run();
  }

  // Persist patch artifact AFTER atomic quota reservation and BEFORE calling GitHub API (CR-67, SEC-25)
  try {
    await env.ARTIFACTS.put(
      `orgs/${input.orgId}/remediations/${prRecordId}.json`,
      JSON.stringify(input.patch),
      { httpMetadata: { contentType: 'application/json; charset=utf-8' } },
    );
  } catch (err) {
    await env.DB.prepare(
      `UPDATE remediation_prs SET status = 'failed', updated_at = ?
       WHERE id = ? AND org_id = ?`,
    )
      .bind(new Date().toISOString(), prRecordId, input.orgId)
      .run()
      .catch(() => undefined);
    throw err;
  }

  let status: 'drafted' | 'opened' | 'failed' = 'drafted';
  let prNumber: number | null = null;
  let prUrl: string | null = null;

  const canCallGitHub =
    Boolean(env.GITHUB_APP_ID && env.GITHUB_PRIVATE_KEY_PEM) &&
    !env.GITHUB_PRIVATE_KEY_PEM?.includes('replace-with');

  if (canCallGitHub && env.GITHUB_APP_ID && env.GITHUB_PRIVATE_KEY_PEM) {
    let branchCreated = false;
    let ghHeaders: Record<string, string> | null = null;

    try {
      // Mint repo- and permission-scoped installation token (CR-67)
      const token = await mintInstallationAccessToken(
        env.GITHUB_APP_ID,
        env.GITHUB_PRIVATE_KEY_PEM,
        installation.external_installation_id,
        repo,
      );

      ghHeaders = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'nhi-as-code-control-plane/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json',
      };

      // 1. Resolve base branch HEAD SHA (segment-by-segment encoding supports slash branches — SEC-31)
      const refRes = await safeFetch(
        `${GITHUB_API_BASE}/repos/${owner}/${repo}/git/ref/heads/${encodeGitRefPath(baseBranch)}`,
        { headers: ghHeaders },
        { allowedHosts: ['api.github.com'] },
      );
      if (!refRes.ok) {
        await refRes.body?.cancel();
        throw new Error(`Failed to resolve base branch "${baseBranch}" (${refRes.status})`);
      }
      const refData = await readBoundedResponseJson<{ object?: { sha?: string } }>(refRes, 131_072);
      const baseSha = refData.object?.sha;
      if (!baseSha || !/^[0-9a-f]{40}$/.test(baseSha)) {
        throw new Error('Base branch ref did not return a valid 40-char commit SHA');
      }

      // 2. Create remediation branch
      const createBranchRes = await safeFetch(
        `${GITHUB_API_BASE}/repos/${owner}/${repo}/git/refs`,
        {
          method: 'POST',
          headers: ghHeaders,
          body: JSON.stringify({ ref: `refs/heads/${headBranch}`, sha: baseSha }),
        },
        { allowedHosts: ['api.github.com'] },
      );
      await createBranchRes.body?.cancel();
      if (!createBranchRes.ok) {
        throw new Error(`Failed to create remediation branch (${createBranchRes.status})`);
      }
      branchCreated = true;

      // 3. Commit each validated patch file via Contents API, supplying existing `sha` on update (CR-06)
      for (const file of input.patch.files) {
        if (file.language === 'diff') continue;
        const encodedPath = file.path
          .split('/')
          .map((seg) => encodeURIComponent(seg))
          .join('/');

        let existingBlobSha: string | undefined;
        const existingRes = await safeFetch(
          `${GITHUB_API_BASE}/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(headBranch)}`,
          { headers: ghHeaders },
          { allowedHosts: ['api.github.com'] },
        );
        if (existingRes.ok) {
          const existingData = await readBoundedResponseJson<{ sha?: string }>(existingRes, 262_144);
          if (typeof existingData.sha === 'string' && /^[0-9a-f]{40}$/.test(existingData.sha)) {
            existingBlobSha = existingData.sha;
          }
        } else {
          await existingRes.body?.cancel();
          if (existingRes.status !== 404) {
            throw new Error(
              `Failed to inspect existing file "${file.path}" (${existingRes.status})`,
            );
          }
        }

        const putBody: Record<string, string> = {
          message: `security(nhi): ${input.patch.title}`,
          content: bytesToBase64(utf8ToBytes(file.content)),
          branch: headBranch,
        };
        if (existingBlobSha) {
          putBody.sha = existingBlobSha;
        }

        const putRes = await safeFetch(
          `${GITHUB_API_BASE}/repos/${owner}/${repo}/contents/${encodedPath}`,
          {
            method: 'PUT',
            headers: ghHeaders,
            body: JSON.stringify(putBody),
          },
          { allowedHosts: ['api.github.com'] },
        );
        await putRes.body?.cancel();
        if (!putRes.ok) {
          throw new Error(`Failed to commit patch file "${file.path}" (${putRes.status})`);
        }
      }

      // 4. Open Pull Request
      const prBody = [
        `## NHI-as-Code Automated Security Remediation`,
        '',
        input.patch.summary,
        '',
        `- **Migration Type**: \`${input.patch.kind}\``,
        `- **Patch SHA-256 Digest**: \`${patchDigestSha256}\``,
        '- **Zero-Secret Guarantee**: All generated manifests contain zero credentials and use 40-char SHA-pinned actions.',
        '',
        '### Review Checklist',
        ...input.patch.warnings.map((w) => `- [ ] ${w}`),
        '',
        '### Rollback',
        ...input.patch.rollbackInstructions.map((r) => `- ${r}`),
      ].join('\n');

      const prRes = await safeFetch(
        `${GITHUB_API_BASE}/repos/${owner}/${repo}/pulls`,
        {
          method: 'POST',
          headers: ghHeaders,
          body: JSON.stringify({
            title: `[NHI-as-Code] ${input.patch.title}`,
            head: headBranch,
            base: baseBranch,
            body: prBody,
          }),
        },
        { allowedHosts: ['api.github.com'] },
      );
      if (!prRes.ok) {
        await prRes.body?.cancel();
        throw new Error(`Failed to open Pull Request (${prRes.status})`);
      }
      const prData = await readBoundedResponseJson<{ number?: number; html_url?: string }>(
        prRes,
        262_144,
      );
      prNumber = typeof prData.number === 'number' ? prData.number : null;
      prUrl = typeof prData.html_url === 'string' ? prData.html_url : null;
      status = 'opened';

      await env.DB.prepare(
        `UPDATE remediation_prs SET status = 'opened', pr_number = ?, pr_url = ?, updated_at = ?
         WHERE id = ? AND org_id = ?`,
      )
        .bind(prNumber, prUrl, new Date().toISOString(), prRecordId, input.orgId)
        .run();
    } catch (err) {
      // Best-effort delete orphaned branch ref if branch was created before failure (CR-06, SEC-31)
      if (branchCreated && ghHeaders) {
        try {
          const delRes = await safeFetch(
            `${GITHUB_API_BASE}/repos/${owner}/${repo}/git/refs/heads/${encodeGitRefPath(headBranch)}`,
            { method: 'DELETE', headers: ghHeaders },
            { allowedHosts: ['api.github.com'] },
          );
          await delRes.body?.cancel();
          if (!delRes.ok) {
            console.warn(
              JSON.stringify({
                level: 'warn',
                event: 'github_branch_rollback_failed',
                repository,
                headBranch,
                status: delRes.status,
                timestamp: new Date().toISOString(),
              }),
            );
          }
        } catch (rollbackErr) {
          console.warn(
            JSON.stringify({
              level: 'warn',
              event: 'github_branch_rollback_error',
              repository,
              headBranch,
              message: redactSecrets(
                rollbackErr instanceof Error ? rollbackErr.message : 'Rollback request failed',
              ).slice(0, 200),
              timestamp: new Date().toISOString(),
            }),
          );
        }
      }
      await env.DB.prepare(
        `UPDATE remediation_prs SET status = 'failed', updated_at = ?
         WHERE id = ? AND org_id = ?`,
      )
        .bind(new Date().toISOString(), prRecordId, input.orgId)
        .run()
        .catch(() => undefined);
      throw err;
    }
  }

  await appendAuditLog(env.DB, {
    orgId: input.orgId,
    actorType: input.actorType,
    actorId: input.actorId,
    action: status === 'opened' ? 'remediation.pr_opened' : 'remediation.pr_drafted',
    resourceType: 'remediation_pr',
    resourceId: prRecordId,
    details: {
      repository,
      baseBranch,
      headBranch,
      migrationType: input.patch.kind,
      patchDigestSha256,
      prNumber,
    },
  });

  return {
    id: prRecordId,
    status,
    repository,
    baseBranch,
    headBranch,
    patchDigestSha256,
    prNumber,
    prUrl,
    installation,
  };
}
