/**
 * Public, Authenticated Tenant-Isolated, GitHub App Setup Callback, and Optional x402 API Endpoints.
 *
 * SECURITY & RELIABILITY INVARIANTS:
 * - Zero-Secret Firewall (INV-2): `assertZeroRawSecrets` runs BEFORE scanning/persisting -> HTTP 422.
 * - Tenant Isolation (INV-6): Strict org match -> HTTP 403; cross-tenant findingId -> HTTP 404.
 * - Plan Enforcement (CR-30): Enforces maxIdentities, maxProviders, maxRepositories,
 *   signedEvidenceBundles, vantaDrataExport, offboardingPlaybooks, and maxRemediationPrsPerMonth.
 * - Zero Plaintext PII (CR-23): Emails hashed via salted HMAC-SHA256 before any persistence.
 * - Bounded Streaming Bodies (INV-6, CR-31, CR-63): `readBoundedJsonObject` + `resolveDigestMaxBytes(env)`.
 */

import {
  assertZeroRawSecrets,
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToUtf8,
  canonicalJson,
  fingerprintIdentifier,
  randomHex,
  RawSecretDetectedError,
  redactObjectSecrets,
  sha256Hex,
  utf8ToBytes,
} from '../../core/src/crypto.ts';
import { renderTrustBadgeSvg } from '../../core/src/evidence.ts';
import {
  generateActionPinningPatch,
  generateAwsOidcMigration,
  generateGitHubAppTokenMigration,
  generateOffboardingPlaybook,
  RemediationValidationError,
} from '../../core/src/remediation.ts';
import { evaluatePolicies } from '../../core/src/scoring.ts';
import { SecretScanLimitError } from '../../core/src/secret-guard.ts';
import { ALL_NHI_KINDS, ALL_PROVIDERS, PLAN_LIMITS } from '../../core/src/types.ts';
import type {
  CredentialStatus,
  MigrationPatch,
  NhiKind,
  NhiRecord,
  PrivilegeLevel,
  ProviderId,
  RemediationType,
  Severity,
  WorkflowFinding,
} from '../../core/src/types.ts';
import {
  scanDockerfileContent,
  scanTerraformContent,
  scanWorkflowContent,
  WorkflowFileTooLargeError,
} from '../../core/src/workflow-scanner.ts';
import {
  BODY_LIMITS,
  InvalidBodyError,
  PayloadTooLargeError,
  readBoundedJsonObject,
  readBoundedText,
  resolveDigestMaxBytes,
} from './body.ts';
import {
  createSafeRemediationPr,
  exchangeGitHubOAuthCode,
  fetchGitHubInstallationMetadata,
  fetchGitHubRepositoryFile,
  InstallationRequiredError,
  PatchPolicyError,
  PlanQuotaExceededError,
  verifyGitHubUserOwnsInstallation,
} from './github-app.ts';
import {
  buildClientRateLimitKey,
  buildRateLimitHeaders,
  checkRateLimit,
  resolveRouteRateLimit,
} from './rate-limit.ts';
import { errorResponse, jsonResponse, safeUrl, svgResponse, textResponse } from './security.ts';
import { assertSafeOutboundUrl, readBoundedResponseJson, safeFetch, SsrfBlockedError } from './ssrf.ts';
import {
  appendAuditLog,
  authenticateBearerKey,
  buildSignedOrgEvidence,
  claimWebhookDelivery,
  consumeGitHubSetupState,
  createGitHubSetupState,
  deleteWebhookDelivery,
  EvidenceIntegrityError,
  getActiveGitHubInstallation,
  getLatestCanaryRun,
  getLatestSnapshotForOrg,
  getOrgById,
  getOrgBySlug,
  getOrgFindingsForSnapshot,
  getOrgIdentitiesForSnapshot,
  hasWebhookDelivery,
  loadSnapshotPayloadFromR2,
  persistInventorySnapshot,
  resolveFingerprintSalt,
  resolveSigningKeys,
  verifyPersistedTrustAttestation,
} from './storage.ts';
import type { AuthenticatedKeyContext, ExecutionContextLike, WorkerEnv } from './types.ts';
import {
  arePolarProductsConfigured,
  createPolarOrgBindingToken,
  resolvePolarCheckoutSigningSecret,
} from './webhooks.ts';

const VALID_PROVIDERS = new Set<string>(ALL_PROVIDERS);
const VALID_KINDS = new Set<string>(ALL_NHI_KINDS);
const VALID_PRIVILEGES = new Set<string>(['read', 'write', 'admin', 'wildcard']);
const VALID_CREDENTIAL_STATUSES = new Set<string>(['active', 'disabled', 'expired', 'archived']);
const VALID_SEVERITIES = new Set<string>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_REMEDIATION_TYPES = new Set<string>([
  'aws_oidc',
  'github_app_token',
  'action_pinning',
  'offboarding_playbook',
  'manual_rotation',
]);
const BURN_ADDRESSES = new Set<string>([
  '0x0000000000000000000000000000000000000000',
  '0x000000000000000000000000000000000000dead',
]);
const USDC_BASE_ADDRESS = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const X402_PRICE_ATOMIC = '10000';

const DEFAULT_SECURITY_TXT_EXPIRES = '2027-11-01T00:00:00Z';

function assertTenantMatch(auth: AuthenticatedKeyContext, requestedOrg: string): boolean {
  const normalized = requestedOrg.trim().toLowerCase();
  return normalized === auth.orgSlug.toLowerCase() || requestedOrg.trim() === auth.orgId;
}

function hasAnyScope(auth: AuthenticatedKeyContext, required: readonly string[]): boolean {
  return required.some((s) => auth.scopes.includes(s));
}

/**
 * Enforces per-IP pre-authentication rate limiting BEFORE querying `api_keys` (SEC-23).
 */
async function enforcePreAuthRateLimit(
  request: Request,
  env: WorkerEnv,
  scope: string,
  routeDefault = 120,
): Promise<Response | null> {
  const rlKey = await buildClientRateLimitKey(request, env, `preauth_${scope}`);
  const rl = await checkRateLimit(env.DB, rlKey, {
    limit: resolveRouteRateLimit(env, routeDefault),
  });
  if (!rl.allowed) {
    return errorResponse(
      429,
      'RATE_LIMITED',
      'Too many API requests from this client IP',
      undefined,
      buildRateLimitHeaders(rl),
    );
  }
  return null;
}

export function resolveSecurityContactEmail(env: WorkerEnv): string {
  return env.OWNER_ALERT_EMAIL && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(env.OWNER_ALERT_EMAIL.trim())
    ? env.OWNER_ALERT_EMAIL.trim()
    : 'security@nhiascode.dev';
}

function parseOptionalIsoTimestamp(
  raw: unknown,
  fieldLabel: string,
): { readonly ok: true; readonly value: string | undefined } | { readonly ok: false; readonly reason: string } {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== 'string' || raw.length > 64) {
    return { ok: false, reason: `${fieldLabel} must be an ISO-8601 timestamp string (<= 64 chars)` };
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    return { ok: false, reason: `${fieldLabel} is not a valid ISO-8601 timestamp` };
  }
  return { ok: true, value: new Date(ms).toISOString() };
}

// ---------------------------------------------------------------------------
// 1. Health, JWKS, and RFC 9116 security.txt (CR-70, CR-72)
// ---------------------------------------------------------------------------

export async function handleHealth(env: WorkerEnv): Promise<Response> {
  let dbOk = false;
  try {
    const row = await env.DB.prepare('SELECT 1 AS ok').first<{ ok: number }>();
    dbOk = Number(row?.ok) === 1;
  } catch {
    dbOk = false;
  }

  const signing = resolveSigningKeys(env);
  let latestCanary = null;
  if (dbOk) {
    try {
      latestCanary = await getLatestCanaryRun(env.DB);
    } catch {
      latestCanary = null;
    }
  }

  // Return 503 whenever DB is down OR Ed25519 signing key is unconfigured (CR-70)
  const healthy = dbOk && Boolean(signing);
  return jsonResponse(
    {
      ok: healthy,
      service: 'nhi-as-code',
      version: '1.0.0',
      timestamp: new Date().toISOString(),
      checks: {
        database: dbOk ? 'ok' : 'error',
        signingKey: signing ? 'ready' : 'unconfigured',
        keyId: signing?.keyId ?? null,
      },
      latestCanary: latestCanary
        ? {
            id: latestCanary.id,
            ok: latestCanary.ok === 1,
            checksPassed: latestCanary.checks_passed,
            checksFailed: latestCanary.checks_failed,
            finishedAt: latestCanary.finished_at,
          }
        : null,
    },
    healthy ? 200 : 503,
  );
}

export function handleJwks(env: WorkerEnv): Response {
  const signing = resolveSigningKeys(env);
  if (!signing) {
    return errorResponse(503, 'SIGNING_KEY_UNAVAILABLE', 'Ed25519 public signing key is not configured');
  }

  return jsonResponse(
    {
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          x: signing.publicKeyJwk.x,
          kid: signing.keyId,
          use: 'sig',
          alg: 'EdDSA',
        },
      ],
    },
    200,
    undefined,
    'public, max-age=300',
  );
}

export function handleSecurityTxt(env: WorkerEnv): Response {
  const baseUrl = (env.APP_BASE_URL || 'https://nhiascode.dev').replace(/\/+$/, '');
  const contactEmail = resolveSecurityContactEmail(env);
  // RFC 9116 §2.5.5: Pin static/configurable ISO expiry date rather than dynamic rolling Date.now() (SEC-38)
  const rawConfiguredExpires = (env.SECURITY_TXT_EXPIRES ?? '').trim();
  const parsedExpiresMs = rawConfiguredExpires ? Date.parse(rawConfiguredExpires) : Number.NaN;
  const expiresIso =
    Number.isFinite(parsedExpiresMs) && rawConfiguredExpires.length <= 40
      ? new Date(parsedExpiresMs).toISOString()
      : DEFAULT_SECURITY_TXT_EXPIRES;
  const body = [
    `Contact: mailto:${contactEmail}`,
    `Expires: ${expiresIso}`,
    'Preferred-Languages: en',
    `Canonical: ${baseUrl}/.well-known/security.txt`,
    `Policy: ${baseUrl}/legal/security`,
    '',
  ].join('\n');
  return textResponse(body, 200, 'text/plain; charset=utf-8', 'public, max-age=3600');
}

// ---------------------------------------------------------------------------
// 2. Public Stateless Workflow Scanner + OIDC/Terraform Preview
// ---------------------------------------------------------------------------

interface ScanWorkflowBody {
  readonly yaml?: string;
  readonly content?: string;
  readonly workflow?: string;
  readonly filePath?: string;
  readonly filename?: string;
  readonly org?: string;
  readonly repo?: string;
  readonly branch?: string;
  readonly awsAccountId?: string;
  readonly awsRegion?: string;
  readonly roleName?: string;
}

export async function handleScanWorkflow(request: Request, env: WorkerEnv): Promise<Response> {
  const rlKey = await buildClientRateLimitKey(request, env, 'scan_workflow');
  const limit = resolveRouteRateLimit(env, 60);
  const rl = await checkRateLimit(env.DB, rlKey, { limit });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(
      429,
      'RATE_LIMITED',
      'Too many workflow scan requests. Please retry after the rate-limit window resets.',
      undefined,
      rlHeaders,
    );
  }

  let body: ScanWorkflowBody;
  const contentType = (request.headers.get('content-type') || '').toLowerCase();
  try {
    if (contentType.includes('application/json') || contentType === '') {
      body = await readBoundedJsonObject<ScanWorkflowBody>(request, BODY_LIMITS.workflowScanBytes);
    } else {
      const rawText = await readBoundedText(request, BODY_LIMITS.workflowScanBytes);
      body = { yaml: rawText };
    }
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    if (err instanceof InvalidBodyError) {
      return errorResponse(400, err.code, err.message, undefined, rlHeaders);
    }
    return errorResponse(400, 'INVALID_BODY', 'Failed to parse request body', undefined, rlHeaders);
  }

  // INV-2: Refuse accidentally pasted raw live credentials immediately with HTTP 422!
  try {
    assertZeroRawSecrets(body, 'scan.workflow');
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(
        422,
        err.code,
        'Raw credential material detected in workflow input. Remove live secrets before scanning.',
        {
          detections: err.detections.map((d) => ({
            ruleId: d.ruleId,
            provider: d.provider,
            path: d.path,
            preview: d.preview,
          })),
        },
        rlHeaders,
      );
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    throw err;
  }

  const content = body.yaml ?? body.content ?? body.workflow ?? '';
  if (typeof content !== 'string' || content.trim().length === 0) {
    return errorResponse(
      400,
      'MISSING_WORKFLOW_CONTENT',
      'Provide workflow YAML/Terraform content in `yaml` or `content`.',
      undefined,
      rlHeaders,
    );
  }

  const filePath = (body.filePath ?? body.filename ?? '.github/workflows/deploy.yml').trim();
  const lower = filePath.toLowerCase();
  const baseName = lower.split('/').pop() ?? '';

  let findings: WorkflowFinding[];
  try {
    if (lower.endsWith('.tf')) {
      findings = scanTerraformContent(filePath, content);
    } else if (baseName === 'dockerfile' || baseName.endsWith('.dockerfile')) {
      findings = scanDockerfileContent(filePath, content);
    } else {
      findings = scanWorkflowContent(filePath, content);
    }
  } catch (err) {
    if (err instanceof WorkflowFileTooLargeError) {
      return errorResponse(413, 'PAYLOAD_TOO_LARGE', err.message, undefined, rlHeaders);
    }
    return errorResponse(400, 'SCAN_FAILED', 'Unable to scan workflow content', undefined, rlHeaders);
  }

  const report = evaluatePolicies({
    orgId: 'public-preview',
    identities: [],
    workflowFindings: findings,
    filesScanned: 1,
  });

  const safeOrg =
    body.org && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(body.org)
      ? body.org
      : 'acme-corp';
  const safeRepo =
    body.repo && /^[A-Za-z0-9._-]{1,100}$/.test(body.repo) && !body.repo.includes('..')
      ? body.repo
      : 'production-api';
  const safeBranch =
    body.branch && /^[A-Za-z0-9._/-]{1,80}$/.test(body.branch) && !body.branch.includes('..')
      ? body.branch
      : 'main';
  const safeAccount =
    body.awsAccountId && /^[0-9]{12}$/.test(body.awsAccountId) ? body.awsAccountId : '123456789012';
  const safeRegion =
    body.awsRegion && /^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/.test(body.awsRegion)
      ? body.awsRegion
      : 'us-east-1';
  const safeRole =
    body.roleName && /^[A-Za-z0-9+=,.@_-]{1,64}$/.test(body.roleName)
      ? body.roleName
      : 'github-actions-deploy-oidc';

  const hasAwsFinding = findings.some(
    (f) => f.remediationType === 'aws_oidc' || f.provider === 'aws_iam',
  );
  const hasPatFinding = findings.some((f) => f.remediationType === 'github_app_token');
  const hasUnpinned = findings.some((f) => f.ruleId === 'NHI-WF-004');

  let awsOidc: MigrationPatch | null = null;
  let githubApp: MigrationPatch | null = null;
  let actionPinning: MigrationPatch | null = null;

  try {
    if (hasAwsFinding) {
      awsOidc = generateAwsOidcMigration({
        org: safeOrg,
        repo: safeRepo,
        awsAccountId: safeAccount,
        awsRegion: safeRegion,
        roleName: safeRole,
        scope: { kind: 'branch', branch: safeBranch },
        workflowPath: filePath.startsWith('.github/workflows/')
          ? filePath
          : '.github/workflows/deploy.yml',
      });
    }
    if (hasPatFinding) {
      githubApp = generateGitHubAppTokenMigration({
        org: safeOrg,
        repo: safeRepo,
        workflowPath: filePath.startsWith('.github/workflows/')
          ? filePath
          : '.github/workflows/deploy.yml',
      });
    }
    if (hasUnpinned && filePath.startsWith('.github/workflows/')) {
      actionPinning = generateActionPinningPatch({
        workflowPath: filePath,
        workflowYaml: content,
      });
    }
  } catch {
    // Keep scan response resilient even if optional preview params fail validation
  }

  const terraformHcl = awsOidc?.files.find((f) => f.language === 'hcl')?.content ?? null;
  const oidcWorkflowYaml = awsOidc?.files.find((f) => f.language === 'yaml')?.content ?? null;

  return jsonResponse(
    {
      ok: true,
      filePath,
      findings,
      report,
      remediation: {
        awsOidc,
        githubApp,
        actionPinning,
      },
      oidcPatch: awsOidc,
      terraformHcl,
      oidcWorkflowYaml,
    },
    200,
    rlHeaders,
  );
}

// ---------------------------------------------------------------------------
// 3. Authenticated Metadata-Only Digest Ingestion (`POST /api/v1/ingests/digest`)
// ---------------------------------------------------------------------------

interface IngestDigestBody {
  readonly orgId?: string;
  readonly orgSlug?: string;
  readonly org?: string;
  readonly source?: 'cli' | 'github_action' | 'github_app' | 'mcp' | 'api';
  readonly filesScanned?: number;
  readonly identities?: unknown;
  readonly workflowFindings?: unknown;
}

function validateMetadataIdentities(
  rawList: unknown[],
  orgId: string,
): { readonly ok: true; readonly records: NhiRecord[] } | { readonly ok: false; readonly reason: string } {
  if (rawList.length > 10_000) {
    return { ok: false, reason: 'Maximum 10000 identities per snapshot batch' };
  }
  const nowIso = new Date().toISOString();
  const records: NhiRecord[] = [];
  const seenIds = new Set<string>();
  const seenFingerprints = new Set<string>();
  const seenCompositeKeys = new Set<string>();

  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, reason: `identities[${i}] must be an object` };
    }
    const r = item as Record<string, unknown>;
    const provider = String(r.provider ?? '');
    const kind = String(r.kind ?? '');
    const privilegeLevel = String(r.privilegeLevel ?? 'read');
    const credentialStatusRaw = r.credentialStatus === undefined ? 'active' : String(r.credentialStatus);
    const displayLabel = typeof r.displayLabel === 'string' ? r.displayLabel.trim() : '';

    if (!VALID_PROVIDERS.has(provider)) {
      return { ok: false, reason: `identities[${i}].provider "${provider}" is invalid` };
    }
    if (!VALID_KINDS.has(kind)) {
      return { ok: false, reason: `identities[${i}].kind "${kind}" is invalid` };
    }
    if (!VALID_PRIVILEGES.has(privilegeLevel)) {
      return { ok: false, reason: `identities[${i}].privilegeLevel "${privilegeLevel}" is invalid` };
    }
    if (!VALID_CREDENTIAL_STATUSES.has(credentialStatusRaw)) {
      return { ok: false, reason: `identities[${i}].credentialStatus "${credentialStatusRaw}" is invalid` };
    }
    if (displayLabel.length < 1 || displayLabel.length > 200) {
      return { ok: false, reason: `identities[${i}].displayLabel must be 1-200 chars` };
    }

    const id = typeof r.id === 'string' && r.id.trim().length >= 2 ? r.id.trim().slice(0, 100) : `ident_${i + 1}`;
    if (seenIds.has(id)) {
      return { ok: false, reason: `Duplicate identity id "${id}" at identities[${i}]` };
    }
    seenIds.add(id);

    const rawFingerprint = typeof r.fingerprintHmac === 'string' ? r.fingerprintHmac.trim() : '';
    if (rawFingerprint.length > 0 && /^[0-9a-f]{64}$/i.test(rawFingerprint)) {
      const normFp = rawFingerprint.toLowerCase();
      if (seenFingerprints.has(normFp)) {
        return { ok: false, reason: `Duplicate fingerprintHmac at identities[${i}]` };
      }
      seenFingerprints.add(normFp);
    } else {
      const compositeKey = `${provider}:${kind}:${id}`;
      if (seenCompositeKeys.has(compositeKey)) {
        return { ok: false, reason: `Duplicate identity "${compositeKey}" at identities[${i}]` };
      }
      seenCompositeKeys.add(compositeKey);
    }

    const createdTs = parseOptionalIsoTimestamp(r.createdAt, `identities[${i}].createdAt`);
    if (!createdTs.ok) return createdTs;
    const lastUsedTs = parseOptionalIsoTimestamp(r.lastUsedAt, `identities[${i}].lastUsedAt`);
    if (!lastUsedTs.ok) return lastUsedTs;
    const lastRotatedTs = parseOptionalIsoTimestamp(r.lastRotatedAt, `identities[${i}].lastRotatedAt`);
    if (!lastRotatedTs.ok) return lastRotatedTs;
    const expiresTs = parseOptionalIsoTimestamp(r.expiresAt, `identities[${i}].expiresAt`);
    if (!expiresTs.ok) return expiresTs;

    const scopes: string[] = [];
    if (r.scopes !== undefined) {
      if (!Array.isArray(r.scopes)) {
        return { ok: false, reason: `identities[${i}].scopes must be an array of strings` };
      }
      for (const s of r.scopes.slice(0, 50)) {
        if (typeof s === 'string' && s.length <= 128) {
          scopes.push(s);
        }
      }
    }

    records.push({
      id,
      orgId,
      provider: provider as ProviderId,
      kind: kind as NhiKind,
      fingerprintHmac: rawFingerprint,
      displayLabel,
      keyPrefix: typeof r.keyPrefix === 'string' ? r.keyPrefix.slice(0, 16) : undefined,
      repository: typeof r.repository === 'string' ? r.repository.trim().slice(0, 160) : undefined,
      environment: typeof r.environment === 'string' ? r.environment.trim().slice(0, 64) : undefined,
      ownerHandle: typeof r.ownerHandle === 'string' ? r.ownerHandle.trim().slice(0, 128) : undefined,
      ownerEmail: typeof r.ownerEmail === 'string' ? r.ownerEmail.trim().slice(0, 128) : undefined,
      ownerActive: r.ownerActive !== false,
      credentialStatus: credentialStatusRaw as CredentialStatus,
      isStaticKey: Boolean(r.isStaticKey),
      isShortLived: Boolean(r.isShortLived),
      privilegeLevel: privilegeLevel as PrivilegeLevel,
      scopes,
      createdAt: createdTs.value ?? nowIso,
      lastUsedAt: lastUsedTs.value,
      lastRotatedAt: lastRotatedTs.value,
      expiresAt: expiresTs.value,
      rotationProofHash: typeof r.rotationProofHash === 'string' ? r.rotationProofHash : undefined,
    });
  }
  return { ok: true, records };
}

function validateWorkflowFindings(
  rawList: unknown[],
): { readonly ok: true; readonly findings: WorkflowFinding[] } | { readonly ok: false; readonly reason: string } {
  if (rawList.length > 500) {
    return { ok: false, reason: 'Maximum 500 workflow findings per snapshot' };
  }
  const findings: WorkflowFinding[] = [];
  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, reason: `workflowFindings[${i}] must be an object` };
    }
    const f = item as Record<string, unknown>;
    const id = typeof f.id === 'string' && f.id.trim().length > 0 ? f.id.trim().slice(0, 128) : '';
    const ruleId =
      typeof f.ruleId === 'string' && /^[A-Z0-9_-]{3,64}$/i.test(f.ruleId.trim()) ? f.ruleId.trim() : '';
    const severity = typeof f.severity === 'string' ? f.severity : '';
    const provider = typeof f.provider === 'string' ? f.provider : '';
    const filePath =
      typeof f.filePath === 'string' && f.filePath.trim().length > 0 ? f.filePath.trim().slice(0, 260) : '';
    const line =
      typeof f.line === 'number' && Number.isInteger(f.line) && f.line >= 1 && f.line <= 100_000
        ? f.line
        : 0;
    const title =
      typeof f.title === 'string' && f.title.trim().length > 0 ? f.title.trim().slice(0, 240) : '';
    const description = typeof f.description === 'string' ? f.description.slice(0, 1000) : '';
    const evidenceSnippet = typeof f.evidenceSnippet === 'string' ? f.evidenceSnippet.slice(0, 240) : '';
    const remediationHint = typeof f.remediationHint === 'string' ? f.remediationHint.slice(0, 500) : '';
    const remediationType = typeof f.remediationType === 'string' ? f.remediationType : '';

    if (!id || !ruleId || !filePath || line < 1 || !title) {
      return {
        ok: false,
        reason: `workflowFindings[${i}] is missing required fields (id, ruleId, filePath, line, title)`,
      };
    }
    if (!VALID_SEVERITIES.has(severity)) {
      return { ok: false, reason: `workflowFindings[${i}].severity "${severity}" is invalid` };
    }
    if (!VALID_PROVIDERS.has(provider)) {
      return { ok: false, reason: `workflowFindings[${i}].provider "${provider}" is invalid` };
    }
    if (!VALID_REMEDIATION_TYPES.has(remediationType)) {
      return { ok: false, reason: `workflowFindings[${i}].remediationType "${remediationType}" is invalid` };
    }

    findings.push({
      id,
      ruleId,
      severity: severity as Severity,
      provider: provider as ProviderId,
      filePath,
      line,
      title,
      description,
      evidenceSnippet,
      remediationHint,
      remediationType: remediationType as RemediationType,
      actionRef: typeof f.actionRef === 'string' ? f.actionRef.slice(0, 200) : undefined,
      secretRefName: typeof f.secretRefName === 'string' ? f.secretRefName.slice(0, 100) : undefined,
    });
  }
  return { ok: true, findings };
}

export async function handleIngestDigest(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'ingest', 120);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!hasAnyScope(auth, ['ingest:write'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: ingest:write');
  }

  // Enforce org-wide ingest bucket so IP rotation cannot bypass the 60/min tenant ingest cap (SEC-23)
  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:ingest`, {
    limit: resolveRouteRateLimit(env, 60),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for digest ingestion', undefined, rlHeaders);
  }

  let body: IngestDigestBody;
  try {
    body = await readBoundedJsonObject<IngestDigestBody>(request, resolveDigestMaxBytes(env));
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    if (err instanceof InvalidBodyError) {
      return errorResponse(400, err.code, err.message, undefined, rlHeaders);
    }
    return errorResponse(400, 'INVALID_BODY', 'Failed to parse JSON body', undefined, rlHeaders);
  }

  // Cross-tenant IDOR check BEFORE anything else
  const requestedOrg = body.orgSlug ?? body.orgId ?? body.org;
  if (typeof requestedOrg === 'string' && requestedOrg.trim().length > 0) {
    if (!assertTenantMatch(auth, requestedOrg)) {
      return errorResponse(
        403,
        'CROSS_TENANT_FORBIDDEN',
        'Authenticated API key does not have access to the requested organization',
        undefined,
        rlHeaders,
      );
    }
  }

  // INV-2: Mandatory Raw-Secret Rejection Firewall BEFORE any DB/R2/audit write!
  try {
    assertZeroRawSecrets(body, 'ingests.digest');
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(
        422,
        err.code,
        'Raw secret material detected and rejected by Zero-Secret Firewall. Never transmit raw credentials.',
        {
          detections: err.detections.map((d) => ({
            ruleId: d.ruleId,
            provider: d.provider,
            path: d.path,
            preview: d.preview,
          })),
        },
        rlHeaders,
      );
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    throw err;
  }

  // CR-64: Strictly require explicit array types (never coerce malformed strings/objects to [])
  if (body.identities === undefined && body.workflowFindings === undefined) {
    return errorResponse(
      400,
      'INVALID_BODY',
      'Payload must include an `identities` array or `workflowFindings` array',
      undefined,
      rlHeaders,
    );
  }
  if (body.identities !== undefined && !Array.isArray(body.identities)) {
    return errorResponse(400, 'INVALID_BODY', '`identities` must be an array', undefined, rlHeaders);
  }
  if (body.workflowFindings !== undefined && !Array.isArray(body.workflowFindings)) {
    return errorResponse(400, 'INVALID_BODY', '`workflowFindings` must be an array', undefined, rlHeaders);
  }

  const rawIdentities = body.identities ?? [];
  const validated = validateMetadataIdentities(rawIdentities, auth.orgId);
  if (!validated.ok) {
    return errorResponse(400, 'INVALID_IDENTITIES', validated.reason, undefined, rlHeaders);
  }

  const rawWfList = body.workflowFindings ?? [];
  const validatedWf = validateWorkflowFindings(rawWfList);
  if (!validatedWf.ok) {
    return errorResponse(400, 'INVALID_WORKFLOW_FINDINGS', validatedWf.reason, undefined, rlHeaders);
  }

  let filesScanned: number | undefined;
  if (body.filesScanned !== undefined) {
    if (
      typeof body.filesScanned !== 'number' ||
      !Number.isInteger(body.filesScanned) ||
      body.filesScanned < 0 ||
      body.filesScanned > 100_000
    ) {
      return errorResponse(
        400,
        'INVALID_BODY',
        '`filesScanned` must be an integer between 0 and 100000',
        undefined,
        rlHeaders,
      );
    }
    filesScanned = body.filesScanned;
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // CR-30: Enforce ALL ingest PLAN_LIMITS quotas (`maxIdentities`, `maxProviders`, `maxRepositories`)
  const planLimit = PLAN_LIMITS[org.plan_tier];
  if (planLimit.maxIdentities >= 0 && validated.records.length > planLimit.maxIdentities) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Identity count (${validated.records.length}) exceeds the ${org.plan_tier} plan limit of ${planLimit.maxIdentities} identities.`,
      {
        planTier: org.plan_tier,
        limit: 'maxIdentities',
        maxIdentities: planLimit.maxIdentities,
        received: validated.records.length,
      },
      rlHeaders,
    );
  }

  const distinctProviders = new Set<string>([
    ...validated.records.map((r) => r.provider),
    ...validatedWf.findings.map((f) => f.provider),
  ]);
  if (planLimit.maxProviders >= 0 && distinctProviders.size > planLimit.maxProviders) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Provider count (${distinctProviders.size}) exceeds the ${org.plan_tier} plan limit of ${planLimit.maxProviders} providers.`,
      {
        planTier: org.plan_tier,
        limit: 'maxProviders',
        maxProviders: planLimit.maxProviders,
        received: distinctProviders.size,
      },
      rlHeaders,
    );
  }

  const distinctRepos = new Set<string>(
    validated.records
      .map((r) => r.repository?.trim().toLowerCase())
      .filter((repo): repo is string => Boolean(repo)),
  );
  if (planLimit.maxRepositories >= 0 && distinctRepos.size > planLimit.maxRepositories) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Repository count (${distinctRepos.size}) exceeds the ${org.plan_tier} plan limit of ${planLimit.maxRepositories} repositories.`,
      {
        planTier: org.plan_tier,
        limit: 'maxRepositories',
        maxRepositories: planLimit.maxRepositories,
        received: distinctRepos.size,
      },
      rlHeaders,
    );
  }

  const allowedSources = new Set(['cli', 'github_action', 'github_app', 'mcp', 'api']);
  const source = body.source && allowedSources.has(body.source) ? body.source : 'api';

  const result = await persistInventorySnapshot(env, {
    org,
    source,
    identities: validated.records,
    workflowFindings: validatedWf.findings,
    filesScanned,
    actorType: 'api_key',
    actorId: auth.apiKeyId,
  });

  return jsonResponse(
    {
      ok: true,
      snapshotId: result.snapshotId,
      orgId: org.id,
      orgSlug: org.slug,
      digestSha256: result.digestSha256,
      signatureB64Url: result.signatureB64Url,
      keyId: result.keyId,
      createdAt: result.createdAt,
      report: result.report,
    },
    200,
    rlHeaders,
  );
}

// ---------------------------------------------------------------------------
// 4. Tenant-Isolated Org Routes (`/api/v1/orgs/:org/...`)
// ---------------------------------------------------------------------------

export async function handleOrgInventory(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'inventory', 180);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  // Least-privilege scope enforcement: write-only `ingest:write` keys cannot read inventory (SEC-24)
  if (!hasAnyScope(auth, ['inventory:read', 'evidence:read'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required read scope: inventory:read or evidence:read');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:inventory`, {
    limit: resolveRouteRateLimit(env, 120),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for inventory reads', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  const latest = await getLatestSnapshotForOrg(env.DB, org.id);
  if (!latest) {
    return jsonResponse(
      {
        ok: true,
        org: { id: org.id, slug: org.slug, name: org.name, planTier: org.plan_tier },
        snapshot: null,
        identities: [],
        findings: [],
      },
      200,
      rlHeaders,
    );
  }

  const [identities, findings] = await Promise.all([
    getOrgIdentitiesForSnapshot(env.DB, org.id, latest.id),
    getOrgFindingsForSnapshot(env.DB, org.id, latest.id),
  ]);

  return jsonResponse(
    {
      ok: true,
      org: {
        id: org.id,
        slug: org.slug,
        name: org.name,
        planTier: org.plan_tier,
        trustBadgePublic: org.trust_badge_public === 1,
      },
      snapshot: {
        id: latest.id,
        source: latest.source,
        identityCount: latest.identity_count,
        staticKeyCount: latest.static_key_count,
        orphanedCount: latest.orphaned_count,
        findingCount: latest.finding_count,
        filesScanned: latest.files_scanned,
        zeroStaticKeys: latest.zero_static_keys === 1,
        blastRadiusScore: latest.blast_radius_score,
        postureScore: latest.posture_score,
        grade: latest.grade,
        digestSha256: latest.digest_sha256,
        signatureB64Url: latest.ed25519_signature,
        keyId: latest.key_id,
        createdAt: latest.created_at,
      },
      identities,
      findings,
    },
    200,
    rlHeaders,
  );
}

export async function handleOrgEvidence(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'evidence', 120);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  if (!hasAnyScope(auth, ['evidence:read'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: evidence:read');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:evidence`, {
    limit: resolveRouteRateLimit(env, 60),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for evidence exports', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // CR-30: Enforce signedEvidenceBundles & vantaDrataExport plan entitlements
  const planLimit = PLAN_LIMITS[org.plan_tier];
  if (!planLimit.signedEvidenceBundles) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Ed25519-signed SOC 2 / ISO 27001 evidence bundles require the Starter plan or higher (current: ${org.plan_tier}).`,
      { planTier: org.plan_tier, feature: 'signedEvidenceBundles' },
      rlHeaders,
    );
  }

  const latest = await getLatestSnapshotForOrg(env.DB, org.id);
  if (!latest) {
    return errorResponse(404, 'NO_SNAPSHOT', 'No inventory snapshot exists yet for this organization', undefined, rlHeaders);
  }

  let evidence: Awaited<ReturnType<typeof buildSignedOrgEvidence>>;
  try {
    evidence = await buildSignedOrgEvidence(env, org, latest, ctx);
  } catch (err) {
    if (err instanceof EvidenceIntegrityError) {
      return errorResponse(503, err.code, err.message, undefined, rlHeaders);
    }
    throw err;
  }

  await appendAuditLog(env.DB, {
    orgId: org.id,
    actorType: 'api_key',
    actorId: auth.apiKeyId,
    action: 'evidence.exported',
    resourceType: 'evidence_bundle',
    resourceId: evidence.bundle.bundleId,
    details: {
      snapshotId: latest.id,
      digestSha256: evidence.bundle.digestSha256,
      vantaDrataIncluded: planLimit.vantaDrataExport,
    },
  });

  return jsonResponse(
    {
      ok: true,
      ...evidence.bundle,
      bundle: evidence.bundle,
      vanta: planLimit.vantaDrataExport ? evidence.vanta : null,
      drata: planLimit.vantaDrataExport ? evidence.drata : null,
      markdown: evidence.markdown,
    },
    200,
    rlHeaders,
  );
}

interface RemediateBody {
  readonly kind?: 'aws_oidc' | 'github_app_token' | 'action_pinning';
  readonly findingId?: string;
  readonly repoOwner?: string;
  readonly repoName?: string;
  readonly baseBranch?: string;
  readonly branch?: string;
  readonly environment?: string;
  readonly awsAccountId?: string;
  readonly awsRegion?: string;
  readonly roleName?: string;
  readonly workflowPath?: string;
  readonly workflowYaml?: string;
  readonly resolvedShas?: Record<string, string>;
  readonly replacedSecretName?: string;
}

export async function handleOrgRemediate(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'remediate', 60);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  if (!hasAnyScope(auth, ['remediate:write'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: remediate:write');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:remediate`, {
    limit: resolveRouteRateLimit(env, 30),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for remediation PRs', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // CR-30 & SEC-25: Fast-path reject free tier (`maxRemediationPrsPerMonth === 0`);
  // positive monthly caps are enforced atomically in SQL inside `createSafeRemediationPr`.
  const planLimit = PLAN_LIMITS[org.plan_tier];
  if (planLimit.maxRemediationPrsPerMonth === 0) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Automated remediation Pull Requests require the Starter plan or higher (current: ${org.plan_tier}).`,
      { planTier: org.plan_tier, maxRemediationPrsPerMonth: 0 },
      rlHeaders,
    );
  }

  let body: RemediateBody;
  try {
    body = await readBoundedJsonObject<RemediateBody>(request, BODY_LIMITS.apiActionBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message, undefined, rlHeaders);
    return errorResponse(400, 'INVALID_BODY', 'Malformed JSON body', undefined, rlHeaders);
  }

  try {
    assertZeroRawSecrets(body, 'orgs.remediate');
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(422, err.code, 'Raw secret material rejected in remediation request', undefined, rlHeaders);
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    throw err;
  }

  // Tenant-scope optional `findingId` BEFORE touching `remediation_prs`
  let verifiedFindingId: string | undefined;
  if (body.findingId !== undefined && body.findingId !== '') {
    if (typeof body.findingId !== 'string' || body.findingId.length > 128) {
      return errorResponse(400, 'INVALID_FINDING_ID', 'findingId must be a valid string', undefined, rlHeaders);
    }
    const ownedFinding = await env.DB.prepare(
      'SELECT id FROM findings WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(body.findingId, auth.orgId)
      .first<{ id: string }>();
    if (!ownedFinding) {
      return errorResponse(404, 'FINDING_NOT_FOUND', 'Finding not found in organization', undefined, rlHeaders);
    }
    verifiedFindingId = ownedFinding.id;
  }

  const kind = body.kind ?? 'aws_oidc';
  const repoOwner = body.repoOwner ?? '';
  const repoName = body.repoName ?? '';
  const baseBranch = body.baseBranch ?? 'main';

  const canCallGitHub =
    Boolean(env.GITHUB_APP_ID && env.GITHUB_PRIVATE_KEY_PEM) &&
    !env.GITHUB_PRIVATE_KEY_PEM?.includes('replace-with');

  let patch: MigrationPatch;
  let fetchedBaseWorkflowYaml: string | undefined;
  try {
    if (kind === 'aws_oidc') {
      const scope = body.environment
        ? ({ kind: 'environment', environment: body.environment } as const)
        : ({ kind: 'branch', branch: body.branch ?? baseBranch } as const);
      patch = generateAwsOidcMigration({
        org: repoOwner,
        repo: repoName,
        awsAccountId: body.awsAccountId ?? '',
        awsRegion: body.awsRegion ?? 'us-east-1',
        roleName: body.roleName ?? 'github-actions-oidc',
        scope,
        workflowPath: body.workflowPath,
      });
    } else if (kind === 'github_app_token') {
      patch = generateGitHubAppTokenMigration({
        org: repoOwner,
        repo: repoName,
        workflowPath: body.workflowPath,
        replacedSecretName: body.replacedSecretName,
      });
    } else if (kind === 'action_pinning') {
      if (!body.workflowPath) {
        return errorResponse(400, 'MISSING_WORKFLOW', 'workflowPath is required for action_pinning', undefined, rlHeaders);
      }
      if (
        body.resolvedShas !== undefined &&
        (typeof body.resolvedShas !== 'object' ||
          body.resolvedShas === null ||
          Array.isArray(body.resolvedShas))
      ) {
        return errorResponse(400, 'VALIDATION_ERROR', 'resolvedShas must be a string map of action -> 40-char SHA', undefined, rlHeaders);
      }

      let sourceWorkflowYaml: string;
      if (canCallGitHub) {
        // SEC-09: In live mode, ALWAYS fetch the real workflow from GitHub — NEVER trust caller `workflowYaml`!
        const installation = await getActiveGitHubInstallation(env.DB, auth.orgId, repoOwner);
        if (!installation) {
          return errorResponse(
            403,
            'INSTALLATION_REQUIRED',
            `No active opted-in GitHub App installation found for organization account "${repoOwner}"`,
            undefined,
            rlHeaders,
          );
        }
        try {
          sourceWorkflowYaml = await fetchGitHubRepositoryFile(
            env,
            installation,
            repoOwner,
            repoName,
            body.workflowPath,
            baseBranch,
          );
        } catch (fetchErr) {
          if (fetchErr instanceof PatchPolicyError) {
            return errorResponse(422, fetchErr.code, fetchErr.message, fetchErr.details, rlHeaders);
          }
          if (fetchErr instanceof RemediationValidationError) {
            return errorResponse(400, 'VALIDATION_ERROR', fetchErr.message, undefined, rlHeaders);
          }
          return errorResponse(
            502,
            'WORKFLOW_FETCH_FAILED',
            'Failed to fetch existing workflow file from GitHub repository',
            undefined,
            rlHeaders,
          );
        }
        fetchedBaseWorkflowYaml = sourceWorkflowYaml;
      } else {
        if (!body.workflowYaml) {
          return errorResponse(400, 'MISSING_WORKFLOW', 'workflowPath and workflowYaml are required in draft mode', undefined, rlHeaders);
        }
        sourceWorkflowYaml = body.workflowYaml;
      }

      patch = generateActionPinningPatch({
        workflowPath: body.workflowPath,
        workflowYaml: sourceWorkflowYaml,
        resolvedShas: body.resolvedShas,
      });
    } else {
      return errorResponse(400, 'INVALID_KIND', 'Unsupported remediation kind', undefined, rlHeaders);
    }
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(422, err.code, 'Raw secret material rejected in remediation workflow', undefined, rlHeaders);
    }
    if (err instanceof RemediationValidationError) {
      return errorResponse(400, 'VALIDATION_ERROR', err.message, undefined, rlHeaders);
    }
    return errorResponse(400, 'REMEDIATION_ERROR', 'Failed to generate remediation patch', undefined, rlHeaders);
  }

  try {
    const result = await createSafeRemediationPr(env, {
      orgId: auth.orgId,
      findingId: verifiedFindingId,
      repoOwner,
      repoName,
      baseBranch,
      patch,
      baseWorkflowContent: fetchedBaseWorkflowYaml,
      maxRemediationPrsPerMonth: planLimit.maxRemediationPrsPerMonth,
      planTier: org.plan_tier,
      actorType: 'api_key',
      actorId: auth.apiKeyId,
    });

    return jsonResponse(
      {
        ok: true,
        remediation: {
          id: result.id,
          status: result.status,
          repository: result.repository,
          baseBranch: result.baseBranch,
          headBranch: result.headBranch,
          patchDigestSha256: result.patchDigestSha256,
          prNumber: result.prNumber,
          prUrl: result.prUrl,
        },
        patch,
      },
      200,
      rlHeaders,
    );
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(422, err.code, 'Raw secret material rejected in generated remediation patch', undefined, rlHeaders);
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    if (err instanceof PatchPolicyError) {
      return errorResponse(422, err.code, err.message, err.details, rlHeaders);
    }
    if (err instanceof PlanQuotaExceededError) {
      return errorResponse(403, err.code, err.message, err.details, rlHeaders);
    }
    if (err instanceof InstallationRequiredError) {
      return errorResponse(403, err.code, err.message, undefined, rlHeaders);
    }
    if (err instanceof RemediationValidationError) {
      return errorResponse(400, 'VALIDATION_ERROR', err.message, undefined, rlHeaders);
    }
    return errorResponse(500, 'REMEDIATION_PR_FAILED', 'Failed to create remediation Pull Request', undefined, rlHeaders);
  }
}

interface OffboardBody {
  readonly employeeHandle?: string;
  readonly employeeEmail?: string;
}

export async function handleOrgOffboard(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'offboard', 60);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  if (!hasAnyScope(auth, ['offboard:write', 'remediate:write'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: offboard:write or remediate:write');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:offboard`, {
    limit: resolveRouteRateLimit(env, 30),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for offboarding playbooks', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // CR-30: Enforce offboardingPlaybooks plan entitlement
  if (!PLAN_LIMITS[org.plan_tier].offboardingPlaybooks) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `Employee offboarding revocation playbooks require the Team plan or higher (current: ${org.plan_tier}).`,
      { planTier: org.plan_tier, feature: 'offboardingPlaybooks' },
      rlHeaders,
    );
  }

  let body: OffboardBody;
  try {
    body = await readBoundedJsonObject<OffboardBody>(request, BODY_LIMITS.apiActionBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message, undefined, rlHeaders);
    return errorResponse(400, 'INVALID_BODY', 'Malformed JSON body', undefined, rlHeaders);
  }

  try {
    assertZeroRawSecrets(body, 'orgs.offboard');
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(422, err.code, 'Raw secret material rejected in offboarding request', undefined, rlHeaders);
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    }
    throw err;
  }

  const latest = await getLatestSnapshotForOrg(env.DB, auth.orgId);
  const r2Data = latest ? await loadSnapshotPayloadFromR2(env, auth.orgId, latest) : null;
  if (latest && !r2Data) {
    return errorResponse(
      503,
      'EVIDENCE_SOURCE_UNAVAILABLE',
      'Snapshot artifact is unavailable or failed canonical SHA-256 integrity verification against D1',
      undefined,
      rlHeaders,
    );
  }

  // CR-23 & SEC-10: STRICT ZERO-PLAINTEXT-PII! Detect emails in BOTH `employeeEmail` AND `employeeHandle`,
  // hash in memory, match against stored `ownerEmailHash`, and NEVER persist plaintext email into D1/R2/audit!
  const salt = resolveFingerprintSalt(env);
  const rawHandle = typeof body.employeeHandle === 'string' && body.employeeHandle.trim().length > 0
    ? body.employeeHandle.trim()
    : undefined;
  const rawEmail = typeof body.employeeEmail === 'string' && body.employeeEmail.trim().length > 0
    ? body.employeeEmail.trim().toLowerCase()
    : undefined;

  if (!rawHandle && !rawEmail) {
    return errorResponse(400, 'VALIDATION_ERROR', 'Provide employeeHandle or employeeEmail', undefined, rlHeaders);
  }

  const handleLooksLikeEmail = Boolean(rawHandle && /@/.test(rawHandle));
  const resolvedEmailInput = rawEmail ?? (handleLooksLikeEmail ? rawHandle!.toLowerCase() : undefined);
  const subjectEmailHash = await fingerprintIdentifier(salt, resolvedEmailInput ?? rawHandle!.toLowerCase());
  const nonPiiSubjectHandle = (
    rawHandle && !handleLooksLikeEmail ? rawHandle : `email-hash:${subjectEmailHash.slice(0, 12)}`
  ).slice(0, 128);
  // Core `validateOwnerIdentifier` forbids `:`, so pass hyphenated non-PII token to playbook generator
  const playbookSubjectHandle = (
    rawHandle && !handleLooksLikeEmail ? rawHandle : `email-hash-${subjectEmailHash.slice(0, 12)}`
  ).slice(0, 128);

  // Match identities in memory using handle OR salted ownerEmailHash (without putting raw email into persisted output)
  const identities = (r2Data?.identities ?? []).map((ident) => {
    const storedEmailHash =
      typeof ident.metadata?.ownerEmailHash === 'string'
        ? ident.metadata.ownerEmailHash.toLowerCase()
        : undefined;
    if (resolvedEmailInput && storedEmailHash && storedEmailHash === subjectEmailHash) {
      return { ...ident, ownerHandle: playbookSubjectHandle };
    }
    return ident;
  });

  let playbook: MigrationPatch;
  try {
    playbook = generateOffboardingPlaybook({
      orgId: auth.orgId,
      employeeHandle: playbookSubjectHandle,
      identities,
    });
  } catch (err) {
    if (err instanceof RemediationValidationError) {
      return errorResponse(400, 'VALIDATION_ERROR', err.message, undefined, rlHeaders);
    }
    return errorResponse(400, 'OFFBOARDING_ERROR', 'Unable to generate offboarding playbook', undefined, rlHeaders);
  }

  const eventId = `off_${randomHex(10)}`;
  const nowIso = new Date().toISOString();
  const affectedCount = Number.parseInt(playbook.metadata.affectedCount ?? '0', 10) || 0;
  const criticalCount = Number.parseInt(playbook.metadata.criticalCount ?? '0', 10) || 0;
  const r2Key = `orgs/${auth.orgId}/offboarding/${eventId}.json`;

  await env.ARTIFACTS.put(r2Key, JSON.stringify(playbook), {
    httpMetadata: { contentType: 'application/json; charset=utf-8' },
  });

  await env.DB.prepare(
    `INSERT INTO offboarding_events (
       id, org_id, subject_handle, subject_email_hash, affected_nhi_count,
       critical_nhi_count, playbook_r2_key, status, triggered_by, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_review', ?, ?)`,
  )
    .bind(
      eventId,
      auth.orgId,
      nonPiiSubjectHandle,
      subjectEmailHash,
      affectedCount,
      criticalCount,
      r2Key,
      auth.apiKeyId,
      nowIso,
    )
    .run();

  await appendAuditLog(env.DB, {
    orgId: auth.orgId,
    actorType: 'api_key',
    actorId: auth.apiKeyId,
    action: 'offboarding.playbook_created',
    resourceType: 'offboarding_event',
    resourceId: eventId,
    details: {
      subjectHandle: nonPiiSubjectHandle,
      subjectEmailHashPrefix: subjectEmailHash.slice(0, 16),
      affectedNhiCount: affectedCount,
      criticalNhiCount: criticalCount,
    },
  });

  return jsonResponse(
    {
      ok: true,
      offboardingEvent: {
        id: eventId,
        subjectHandle: nonPiiSubjectHandle,
        affectedNhiCount: affectedCount,
        criticalNhiCount: criticalCount,
        status: 'pending_review',
        createdAt: nowIso,
      },
      playbook,
    },
    200,
    rlHeaders,
  );
}

// ---------------------------------------------------------------------------
// 5. Authenticated GitHub App Setup State & Callback Flow (CR-26, SEC-01)
// ---------------------------------------------------------------------------

function isConfiguredSecretValue(raw: string | undefined): boolean {
  const trimmed = (raw ?? '').trim();
  return trimmed.length > 0 && !trimmed.toLowerCase().includes('replace-with');
}

export async function handleCreateGitHubSetupState(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'gh_setup', 40);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  if (!hasAnyScope(auth, ['remediate:write'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: remediate:write');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:gh_setup`, {
    limit: resolveRouteRateLimit(env, 20),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for GitHub setup state creation', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // SEC-01: Plan-gate GitHub App installation setup (Team+ plans with automated remediation PR entitlement)
  if (PLAN_LIMITS[org.plan_tier].maxRemediationPrsPerMonth === 0) {
    return errorResponse(
      403,
      'PLAN_LIMIT_EXCEEDED',
      `GitHub App installation binding requires the Starter plan or higher (current: ${org.plan_tier}).`,
      { planTier: org.plan_tier, feature: 'githubAppRemediation' },
      rlHeaders,
    );
  }

  const { stateToken, expiresAt } = await createGitHubSetupState(env.DB, auth.orgId, 900);
  const installBase = (env.GITHUB_APP_INSTALL_URL || 'https://github.com/apps/nhi-as-code/installations/new').trim();
  const sep = installBase.includes('?') ? '&' : '?';
  const installUrl = `${installBase}${sep}state=${encodeURIComponent(stateToken)}`;

  await appendAuditLog(env.DB, {
    orgId: auth.orgId,
    actorType: 'api_key',
    actorId: auth.apiKeyId,
    action: 'github_app.setup_state_issued',
    resourceType: 'github_setup_state',
    resourceId: auth.orgId,
    details: { expiresAt },
  });

  return jsonResponse({ ok: true, state: stateToken, expiresAt, installUrl }, 200, rlHeaders);
}

export async function handleGitHubSetupCallback(
  request: Request,
  env: WorkerEnv,
): Promise<Response> {
  const rlKey = await buildClientRateLimitKey(request, env, 'gh_setup_callback');
  const rl = await checkRateLimit(env.DB, rlKey, { limit: resolveRouteRateLimit(env, 30) });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Too many GitHub setup callback requests', undefined, rlHeaders);
  }

  // SEC-01: Fail CLOSED (503) whenever GitHub App or OAuth client credentials are missing/placeholder!
  if (
    !isConfiguredSecretValue(env.GITHUB_APP_ID) ||
    !isConfiguredSecretValue(env.GITHUB_PRIVATE_KEY_PEM) ||
    !isConfiguredSecretValue(env.GITHUB_OAUTH_CLIENT_ID) ||
    !isConfiguredSecretValue(env.GITHUB_OAUTH_CLIENT_SECRET)
  ) {
    return errorResponse(
      503,
      'GITHUB_APP_NOT_CONFIGURED',
      'GitHub App and OAuth client credentials must be configured before binding installations',
      undefined,
      rlHeaders,
    );
  }

  const url = new URL(request.url);
  const installationId = url.searchParams.get('installation_id')?.trim() ?? '';
  const stateToken = url.searchParams.get('state')?.trim() ?? '';
  const oauthCode = url.searchParams.get('code')?.trim() ?? '';

  if (!/^[0-9]{1,20}$/.test(installationId)) {
    return errorResponse(400, 'INVALID_INSTALLATION_ID', 'Valid numeric installation_id query parameter is required', undefined, rlHeaders);
  }
  if (!stateToken || stateToken.length < 16) {
    return errorResponse(400, 'INVALID_STATE', 'Missing or invalid GitHub setup state parameter', undefined, rlHeaders);
  }
  if (!oauthCode || oauthCode.length < 4 || oauthCode.length > 256) {
    return errorResponse(
      400,
      'INVALID_OAUTH_CODE',
      'GitHub OAuth authorization code query parameter (`code`) is required',
      undefined,
      rlHeaders,
    );
  }

  const consumed = await consumeGitHubSetupState(env.DB, stateToken);
  if (!consumed) {
    return errorResponse(403, 'INVALID_OR_EXPIRED_STATE', 'GitHub App setup state token is invalid, expired, or already used', undefined, rlHeaders);
  }

  const org = await getOrgById(env.DB, consumed.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  // SEC-01: Exchange OAuth `code` and verify authenticated user owns/administers `installationId`!
  let userAccessToken: string;
  try {
    userAccessToken = await exchangeGitHubOAuthCode(
      env.GITHUB_OAUTH_CLIENT_ID!,
      env.GITHUB_OAUTH_CLIENT_SECRET!,
      oauthCode,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('rejected')) {
      return errorResponse(
        403,
        'OAUTH_CODE_INVALID',
        'GitHub OAuth authorization code was rejected',
        undefined,
        rlHeaders,
      );
    }
    return errorResponse(
      502,
      'GITHUB_OAUTH_FAILED',
      'Unable to exchange GitHub OAuth authorization code',
      undefined,
      rlHeaders,
    );
  }

  let ownership: Awaited<ReturnType<typeof verifyGitHubUserOwnsInstallation>>;
  try {
    ownership = await verifyGitHubUserOwnsInstallation(userAccessToken, installationId);
  } catch {
    return errorResponse(
      502,
      'GITHUB_VERIFICATION_FAILED',
      'Unable to verify user ownership of GitHub App installation',
      undefined,
      rlHeaders,
    );
  }
  if (!ownership.authorized || !ownership.accountLogin) {
    return errorResponse(
      403,
      'INSTALLATION_OWNERSHIP_DENIED',
      ownership.reason ?? 'Authenticated GitHub user is not authorized to bind this installation',
      undefined,
      rlHeaders,
    );
  }

  const existingInst = await env.DB.prepare(
    'SELECT org_id FROM github_installations WHERE external_installation_id = ? LIMIT 1',
  )
    .bind(installationId)
    .first<{ org_id: string }>();

  if (existingInst && existingInst.org_id !== org.id) {
    return errorResponse(
      409,
      'CROSS_ORG_OWNERSHIP_CONFLICT',
      'GitHub installation ID is already bound to a different organization',
      undefined,
      rlHeaders,
    );
  }

  // Fetch authoritative App installation metadata (NEVER trust `?account_login=`!)
  let meta: Awaited<ReturnType<typeof fetchGitHubInstallationMetadata>>;
  try {
    meta = await fetchGitHubInstallationMetadata(
      env.GITHUB_APP_ID!,
      env.GITHUB_PRIVATE_KEY_PEM!,
      installationId,
    );
  } catch {
    return errorResponse(
      502,
      'GITHUB_VERIFICATION_FAILED',
      'Unable to verify GitHub App installation with GitHub API',
      undefined,
      rlHeaders,
    );
  }

  if (meta.accountLogin.toLowerCase() !== ownership.accountLogin.toLowerCase()) {
    return errorResponse(
      403,
      'INSTALLATION_OWNERSHIP_DENIED',
      'GitHub installation account mismatch during ownership verification',
      undefined,
      rlHeaders,
    );
  }

  const accountLogin = meta.accountLogin;
  const accountType = meta.accountType;
  const repoSelection = meta.repositorySelection;
  const permissions = meta.permissions;

  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(accountLogin)) {
    return errorResponse(400, 'INVALID_ACCOUNT_LOGIN', 'Invalid GitHub account login', undefined, rlHeaders);
  }

  const nowIso = new Date().toISOString();
  const id = `ghi_${randomHex(10)}`;
  const permissionsJson = JSON.stringify(redactObjectSecrets(permissions));

  const upsertRes = await env.DB.prepare(
    `INSERT INTO github_installations (
       id, org_id, external_installation_id, account_login, account_type,
       repository_selection, permissions_json, suspended_at, active, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)
     ON CONFLICT(external_installation_id) DO UPDATE SET
       account_login = excluded.account_login,
       account_type = excluded.account_type,
       repository_selection = excluded.repository_selection,
       permissions_json = excluded.permissions_json,
       suspended_at = NULL,
       active = 1,
       updated_at = excluded.updated_at
     WHERE github_installations.org_id = excluded.org_id`,
  )
    .bind(id, org.id, installationId, accountLogin, accountType, repoSelection, permissionsJson, nowIso, nowIso)
    .run();

  // SEC-01: Verify exact row update/insert count so concurrent cross-org races never log false success
  if (Number(upsertRes.meta?.changes ?? 0) !== 1) {
    return errorResponse(
      409,
      'CROSS_ORG_OWNERSHIP_CONFLICT',
      'GitHub installation ID is already bound to a different organization',
      undefined,
      rlHeaders,
    );
  }

  await appendAuditLog(env.DB, {
    orgId: org.id,
    actorType: 'github_app',
    actorId: `setup_callback:${installationId}`,
    action: 'github_app.installation_bound',
    resourceType: 'github_installation',
    resourceId: installationId,
    details: { accountLogin, accountType, repositorySelection: repoSelection },
  });

  return jsonResponse(
    {
      ok: true,
      orgSlug: org.slug,
      installationId,
      accountLogin,
      repositorySelection: repoSelection,
    },
    200,
    rlHeaders,
  );
}

// ---------------------------------------------------------------------------
// 5b. Authenticated Polar Billing Checkout Session / Signed Binding (SEC-02)
// ---------------------------------------------------------------------------

interface BillingCheckoutBody {
  readonly planTier?: string;
  readonly successUrl?: string;
}

export async function handleCreateBillingCheckout(
  request: Request,
  env: WorkerEnv,
  orgParam: string,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const preAuthDenied = await enforcePreAuthRateLimit(request, env, 'billing_checkout', 40);
  if (preAuthDenied) return preAuthDenied;

  const auth = await authenticateBearerKey(request, env.DB, env.API_KEY_PEPPER, ctx);
  if (!auth) {
    return errorResponse(401, 'UNAUTHORIZED', 'Valid Bearer API key required');
  }
  if (!assertTenantMatch(auth, orgParam)) {
    return errorResponse(403, 'CROSS_TENANT_FORBIDDEN', 'Cross-tenant access denied');
  }
  if (!hasAnyScope(auth, ['billing:write', 'remediate:write'])) {
    return errorResponse(403, 'INSUFFICIENT_SCOPE', 'API key lacks required scope: billing:write or remediate:write');
  }

  const rl = await checkRateLimit(env.DB, `org:${auth.orgId}:billing_checkout`, {
    limit: resolveRouteRateLimit(env, 20),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for billing checkout creation', undefined, rlHeaders);
  }

  if (!arePolarProductsConfigured(env)) {
    return errorResponse(
      503,
      'POLAR_PRODUCTS_UNCONFIGURED',
      'Polar product IDs must be configured before initiating billing checkout',
      undefined,
      rlHeaders,
    );
  }
  if (!resolvePolarCheckoutSigningSecret(env)) {
    return errorResponse(
      503,
      'BILLING_NOT_CONFIGURED',
      'Polar checkout signing secret is not configured',
      undefined,
      rlHeaders,
    );
  }

  let body: BillingCheckoutBody;
  try {
    body = await readBoundedJsonObject<BillingCheckoutBody>(request, BODY_LIMITS.apiActionBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message, undefined, rlHeaders);
    if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message, undefined, rlHeaders);
    return errorResponse(400, 'INVALID_BODY', 'Malformed JSON body', undefined, rlHeaders);
  }

  const planTier = typeof body.planTier === 'string' ? body.planTier.trim().toLowerCase() : '';
  if (planTier !== 'starter' && planTier !== 'team' && planTier !== 'growth' && planTier !== 'scale') {
    return errorResponse(
      400,
      'INVALID_PLAN_TIER',
      'planTier must be one of: starter, team, growth, scale',
      undefined,
      rlHeaders,
    );
  }

  if (planTier === 'starter' && (!env.POLAR_STARTER_PRODUCT_ID || env.POLAR_STARTER_PRODUCT_ID.trim().length < 2)) {
    return errorResponse(
      503,
      'POLAR_PRODUCTS_UNCONFIGURED',
      'POLAR_STARTER_PRODUCT_ID must be configured before initiating Starter billing checkout',
      undefined,
      rlHeaders,
    );
  }

  const org = await getOrgById(env.DB, auth.orgId);
  if (!org) {
    return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found', undefined, rlHeaders);
  }

  const productId =
    planTier === 'scale'
      ? env.POLAR_SCALE_PRODUCT_ID!.trim()
      : planTier === 'growth'
        ? env.POLAR_GROWTH_PRODUCT_ID!.trim()
        : planTier === 'team'
          ? env.POLAR_TEAM_PRODUCT_ID!.trim()
          : env.POLAR_STARTER_PRODUCT_ID!.trim();

  const { token: orgBindingToken, expiresAt } = await createPolarOrgBindingToken(env, org.id, 3600);
  let checkoutUrl: string | null = null;

  if (isConfiguredSecretValue(env.POLAR_API_TOKEN)) {
    try {
      const apiRes = await safeFetch(
        'https://api.polar.sh/v1/checkouts/',
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${env.POLAR_API_TOKEN!.trim()}`,
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify({
            product_id: productId,
            metadata: {
              org_id: org.id,
              org_slug: org.slug,
              org_binding_token: orgBindingToken,
            },
            ...(typeof body.successUrl === 'string' && safeUrl(body.successUrl, '') !== ''
              ? { success_url: safeUrl(body.successUrl, '') }
              : {}),
          }),
        },
        { allowedHosts: ['api.polar.sh'] },
      );
      if (!apiRes.ok) {
        await apiRes.body?.cancel();
        return errorResponse(502, 'POLAR_CHECKOUT_FAILED', 'Polar checkout session creation failed', undefined, rlHeaders);
      }
      const apiData = await readBoundedResponseJson<{ url?: string }>(apiRes, 65_536);
      if (typeof apiData.url === 'string') {
        checkoutUrl = safeUrl(apiData.url, '') || null;
      }
    } catch {
      return errorResponse(502, 'POLAR_CHECKOUT_FAILED', 'Unable to reach Polar checkout API', undefined, rlHeaders);
    }
  } else {
    const rawStaticUrl =
      planTier === 'scale'
        ? env.POLAR_SCALE_CHECKOUT_URL
        : planTier === 'growth'
          ? env.POLAR_GROWTH_CHECKOUT_URL
          : planTier === 'team'
            ? env.POLAR_TEAM_CHECKOUT_URL
            : env.POLAR_STARTER_CHECKOUT_URL;
    if (rawStaticUrl && !rawStaticUrl.toLowerCase().includes('placeholder-')) {
      const cleanBase = safeUrl(rawStaticUrl, '');
      if (cleanBase) {
        const u = new URL(cleanBase);
        u.searchParams.set('metadata[org_id]', org.id);
        u.searchParams.set('metadata[org_slug]', org.slug);
        u.searchParams.set('metadata[org_binding_token]', orgBindingToken);
        checkoutUrl = u.toString();
      }
    }
  }

  await appendAuditLog(env.DB, {
    orgId: org.id,
    actorType: 'api_key',
    actorId: auth.apiKeyId,
    action: 'billing.checkout_created',
    resourceType: 'billing_checkout',
    resourceId: productId,
    details: { planTier, productId, expiresAt },
  });

  return jsonResponse(
    {
      ok: true,
      orgId: org.id,
      orgSlug: org.slug,
      planTier,
      productId,
      orgBindingToken,
      expiresAt,
      checkoutUrl,
    },
    200,
    rlHeaders,
  );
}

// ---------------------------------------------------------------------------
// 6. Public SVG Trust Badge (`/badge/:org.svg`) — Opt-In & Truthful `zero_static_keys` (CR-27)
// ---------------------------------------------------------------------------

export async function handlePublicBadgeSvg(
  env: WorkerEnv,
  orgSlug: string,
): Promise<Response> {
  const org = await getOrgBySlug(env.DB, orgSlug);
  if (!org || org.trust_badge_public !== 1) {
    return svgResponse(
      renderTrustBadgeSvg({
        grade: 'unmonitored',
        leftLabel: 'NHI-as-Code',
        rightLabel: 'Private / Unverified',
      }),
      404,
      'no-store',
    );
  }

  const latest = await getLatestSnapshotForOrg(env.DB, org.id);
  if (!latest) {
    return svgResponse(
      renderTrustBadgeSvg({
        grade: 'unmonitored',
        leftLabel: 'NHI-as-Code',
        rightLabel: 'Awaiting Scan',
      }),
      200,
    );
  }

  const svg = renderTrustBadgeSvg({
    postureScore: latest.posture_score,
    grade: latest.grade,
    zeroStaticKeys: latest.zero_static_keys === 1,
  });
  return svgResponse(svg, 200);
}

/**
 * Canonicalizes a decoded x402 payment header into a deterministic SHA-256 hash so Base64
 * padding/whitespace variants or JSON key reordering cannot bypass replay protection (SEC-11).
 */
function canonicalizeX402PaymentHash(paymentHeader: string): string {
  const trimmed = paymentHeader.trim();
  const tryDecodeJson = (raw: string): Record<string, unknown> | null => {
    const candidates: Uint8Array[] = [];
    const compact = raw.replace(/\s+/g, '');
    try {
      candidates.push(base64UrlToBytes(compact.replace(/=+$/, '')));
    } catch {
      // ignore
    }
    try {
      candidates.push(base64ToBytes(compact));
    } catch {
      // ignore
    }
    for (const bytes of candidates) {
      try {
        const parsed = JSON.parse(bytesToUtf8(bytes), (k, v) => {
          if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
            throw new Error('Forbidden key');
          }
          return v;
        }) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Record<string, unknown>;
        }
      } catch {
        continue;
      }
    }
    return null;
  };

  const decoded = tryDecodeJson(trimmed);
  if (decoded) {
    const payloadObj =
      decoded.payload && typeof decoded.payload === 'object' && !Array.isArray(decoded.payload)
        ? (decoded.payload as Record<string, unknown>)
        : decoded;
    const authObj =
      payloadObj.authorization &&
      typeof payloadObj.authorization === 'object' &&
      !Array.isArray(payloadObj.authorization)
        ? (payloadObj.authorization as Record<string, unknown>)
        : payloadObj;
    const rawPayer =
      typeof authObj.from === 'string'
        ? authObj.from
        : typeof authObj.payer === 'string'
          ? authObj.payer
          : typeof decoded.payer === 'string'
            ? decoded.payer
            : '';
    const rawNonce =
      typeof authObj.nonce === 'string' || typeof authObj.nonce === 'number'
        ? String(authObj.nonce)
        : typeof decoded.nonce === 'string' || typeof decoded.nonce === 'number'
          ? String(decoded.nonce)
          : '';
    if (rawPayer.trim().length > 0 && rawNonce.trim().length > 0) {
      return sha256Hex(
        canonicalJson({
          payer: rawPayer.trim().toLowerCase(),
          nonce: rawNonce.trim().toLowerCase(),
        }),
      );
    }
    return sha256Hex(canonicalJson(decoded));
  }
  return sha256Hex(trimmed);
}

// ---------------------------------------------------------------------------
// 7. Optional x402 M2M Attestation Endpoint (CR-27, CR-28, SEC-04, SEC-11)
// ---------------------------------------------------------------------------

export async function handleX402Attest(
  request: Request,
  env: WorkerEnv,
  orgSlug: string,
): Promise<Response> {
  if (env.ENABLE_X402 !== 'true') {
    return errorResponse(404, 'X402_DISABLED', 'x402 attestation rail is not enabled on this deployment');
  }

  const rlKey = await buildClientRateLimitKey(request, env, 'x402_attest');
  const rl = await checkRateLimit(env.DB, rlKey, {
    limit: resolveRouteRateLimit(env, 30),
  });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Rate limit exceeded for x402 attestations', undefined, rlHeaders);
  }

  // CR-28: Verify signing key readiness BEFORE accepting or settling any payment!
  const signing = resolveSigningKeys(env);
  if (!signing) {
    return errorResponse(503, 'SIGNING_KEY_UNAVAILABLE', 'Ed25519 signing key is not configured', undefined, rlHeaders);
  }

  const payTo = (env.X402_PAY_TO_ADDRESS ?? '').trim();
  const facilitatorRaw = (env.X402_FACILITATOR_URL ?? '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(payTo) || BURN_ADDRESSES.has(payTo.toLowerCase()) || !facilitatorRaw) {
    return errorResponse(
      503,
      'X402_NOT_CONFIGURED',
      'x402 requires a valid non-burn X402_PAY_TO_ADDRESS and HTTPS X402_FACILITATOR_URL',
      undefined,
      rlHeaders,
    );
  }

  let facilitatorBaseUrl: string;
  try {
    facilitatorBaseUrl = assertSafeOutboundUrl(facilitatorRaw).toString().replace(/\/+$/, '');
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      return errorResponse(503, 'X402_NOT_CONFIGURED', 'X402_FACILITATOR_URL failed SSRF safety policy', undefined, rlHeaders);
    }
    return errorResponse(503, 'X402_NOT_CONFIGURED', 'Invalid X402_FACILITATOR_URL', undefined, rlHeaders);
  }

  const org = await getOrgBySlug(env.DB, orgSlug);
  if (!org || org.trust_badge_public !== 1) {
    return errorResponse(404, 'ORG_NOT_PUBLIC', 'Organization trust attestation is not publicly enabled', undefined, rlHeaders);
  }

  // SEC-11 & SEC-04: Require existing snapshot & verify ingest-signed `trust_attestation_json`
  // BEFORE asking for payment or calling `/verify` / `/settle`!
  const latest = await getLatestSnapshotForOrg(env.DB, org.id);
  if (!latest) {
    return errorResponse(404, 'NO_SNAPSHOT', 'No verified inventory snapshot exists yet for this organization', undefined, rlHeaders);
  }
  const verifiedAttestation = await verifyPersistedTrustAttestation(org, latest, signing);
  if (!verifiedAttestation) {
    return errorResponse(
      503,
      'ATTESTATION_INTEGRITY_FAILED',
      'Persisted signed trust attestation is unavailable or failed cryptographic verification',
      undefined,
      rlHeaders,
    );
  }

  const resource = `${(env.APP_BASE_URL || 'https://nhiascode.dev').replace(/\/+$/, '')}/api/v1/x402/attest/${org.slug}`;
  const paymentRequirements = {
    scheme: 'exact',
    network: 'base',
    maxAmountRequired: X402_PRICE_ATOMIC,
    resource,
    description: `Ed25519-signed NHI zero-static-key posture attestation for ${org.slug}`,
    mimeType: 'application/json',
    payTo,
    maxTimeoutSeconds: 60,
    asset: USDC_BASE_ADDRESS,
    extra: { name: 'USD Coin', version: '2' },
  };

  const paymentHeader =
    request.headers.get('x-payment')?.trim() ??
    request.headers.get('payment-signature')?.trim() ??
    '';

  if (!paymentHeader || paymentHeader.length < 16 || paymentHeader.length > 4096) {
    const challengeBody = {
      x402Version: 1,
      accepts: [paymentRequirements],
      error: 'X-PAYMENT header is required',
    };
    return jsonResponse(challengeBody, 402, {
      ...rlHeaders,
      'X-Payment-Required': bytesToBase64(utf8ToBytes(JSON.stringify(challengeBody))),
    });
  }

  // SEC-11: Canonicalize decoded (payer, nonce) proof hash and pre-check replay BEFORE calling facilitator
  const proofHash = canonicalizeX402PaymentHash(paymentHeader);
  const pendingKey = `x402pay:${proofHash.slice(0, 64)}`;
  if (await hasWebhookDelivery(env.DB, 'custom', pendingKey)) {
    return errorResponse(409, 'PAYMENT_PROOF_REPLAYED', 'x402 payment proof has already been redeemed', undefined, rlHeaders);
  }

  // Real x402 v1 facilitator flow: POST /verify -> { isValid, invalidReason, payer }, then atomic lock -> POST /settle
  const verifyEndpoint = facilitatorBaseUrl.endsWith('/verify')
    ? facilitatorBaseUrl
    : `${facilitatorBaseUrl}/verify`;
  const settleEndpoint = facilitatorBaseUrl.endsWith('/settle')
    ? facilitatorBaseUrl
    : `${facilitatorBaseUrl.replace(/\/verify$/, '')}/settle`;

  let verifyResp: Response;
  try {
    verifyResp = await safeFetch(verifyEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        x402Version: 1,
        paymentHeader,
        paymentRequirements,
      }),
    });
  } catch {
    return errorResponse(502, 'X402_FACILITATOR_ERROR', 'Unable to verify x402 payment with facilitator', undefined, rlHeaders);
  }

  if (!verifyResp.ok) {
    await verifyResp.body?.cancel();
    return errorResponse(402, 'PAYMENT_INVALID', 'x402 facilitator rejected payment proof', undefined, rlHeaders);
  }

  let verifyData: { isValid?: boolean; invalidReason?: string; payer?: string };
  try {
    verifyData = await readBoundedResponseJson(verifyResp, 65_536);
  } catch {
    return errorResponse(502, 'X402_FACILITATOR_ERROR', 'Malformed facilitator verify response', undefined, rlHeaders);
  }

  if (verifyData.isValid !== true) {
    return errorResponse(
      402,
      'PAYMENT_INVALID',
      verifyData.invalidReason ? `x402 verification failed: ${verifyData.invalidReason}` : 'x402 payment proof invalid',
      undefined,
      rlHeaders,
    );
  }

  // SEC-11: Atomically claim `x402pay:<hash>` BEFORE calling `/settle` to block concurrent TOCTOU double-spend!
  const pendingClaimed = await claimWebhookDelivery(env.DB, 'custom', pendingKey, proofHash);
  if (!pendingClaimed) {
    return errorResponse(409, 'PAYMENT_PROOF_REPLAYED', 'x402 payment proof is already pending or redeemed', undefined, rlHeaders);
  }

  let settleResp: Response;
  try {
    settleResp = await safeFetch(settleEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        x402Version: 1,
        paymentHeader,
        paymentRequirements,
      }),
    });
  } catch {
    // Keep pending claim on ambiguous transport error to prevent double-spend replay
    return errorResponse(502, 'X402_FACILITATOR_ERROR', 'Unable to settle x402 payment with facilitator', undefined, rlHeaders);
  }

  if (!settleResp.ok) {
    const status = settleResp.status;
    await settleResp.body?.cancel();
    // Delete pending claim ONLY on definitive 4xx facilitator rejection (SEC-11)
    if (status >= 400 && status < 500) {
      await deleteWebhookDelivery(env.DB, 'custom', pendingKey).catch(() => undefined);
      return errorResponse(402, 'PAYMENT_SETTLEMENT_FAILED', 'x402 facilitator rejected payment settlement', undefined, rlHeaders);
    }
    return errorResponse(502, 'X402_FACILITATOR_ERROR', 'x402 facilitator returned server error during settlement', undefined, rlHeaders);
  }

  let settleData: { success?: boolean; transaction?: string; network?: string; payer?: string };
  try {
    settleData = await readBoundedResponseJson(settleResp, 65_536);
  } catch {
    return errorResponse(502, 'X402_FACILITATOR_ERROR', 'Malformed facilitator settle response', undefined, rlHeaders);
  }

  if (settleData.success !== true) {
    await deleteWebhookDelivery(env.DB, 'custom', pendingKey).catch(() => undefined);
    return errorResponse(402, 'PAYMENT_SETTLEMENT_FAILED', 'x402 payment settlement did not succeed', undefined, rlHeaders);
  }

  // SEC-11: Strictly validate settled network, 66-char 0x transaction hash, and payer match
  const settledNetwork = typeof settleData.network === 'string' ? settleData.network.trim().toLowerCase() : '';
  const settledTx = typeof settleData.transaction === 'string' ? settleData.transaction.trim() : '';
  const settledPayer = typeof settleData.payer === 'string' ? settleData.payer.trim() : '';
  const verifiedPayer = typeof verifyData.payer === 'string' ? verifyData.payer.trim() : '';

  if (
    settledNetwork !== 'base' ||
    !/^0x[0-9a-fA-F]{64}$/.test(settledTx) ||
    !settledPayer ||
    (verifiedPayer && settledPayer.toLowerCase() !== verifiedPayer.toLowerCase())
  ) {
    return errorResponse(
      502,
      'X402_INVALID_SETTLEMENT',
      'x402 facilitator settlement response failed network, transaction, or payer validation',
      undefined,
      rlHeaders,
    );
  }

  // SEC-11: Permanently claim the settled on-chain transaction hash (`x402tx:<txHash>`)
  const txLower = settledTx.toLowerCase();
  const txClaimed = await claimWebhookDelivery(
    env.DB,
    'custom',
    `x402tx:${txLower}`,
    sha256Hex(txLower),
  );
  if (!txClaimed) {
    return errorResponse(409, 'PAYMENT_TX_REPLAYED', 'x402 settlement transaction hash has already been redeemed', undefined, rlHeaders);
  }

  const paymentReceiptHeader = bytesToBase64(
    utf8ToBytes(
      JSON.stringify({
        success: true,
        transaction: settledTx,
        network: settledNetwork,
        payer: settledPayer,
      }),
    ),
  );

  // SEC-04: Serve the persisted ingest-signed `nhi.trust-attestation.v1` (ZERO on-demand re-signing!)
  return jsonResponse(
    {
      ok: true,
      attestation: verifiedAttestation.payload,
      canonicalPayload: verifiedAttestation.canonicalPayload,
      keyId: verifiedAttestation.keyId,
      digestSha256: verifiedAttestation.digestSha256,
      signatureB64Url: verifiedAttestation.signatureB64Url,
    },
    200,
    { ...rlHeaders, 'X-Payment-Response': paymentReceiptHeader },
  );
}
