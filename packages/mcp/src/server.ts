/**
 * @nhiascode/mcp-server — Zero-dependency stdio JSON-RPC 2.0 MCP Server.
 *
 * SECURITY INVARIANTS (docs/THREAT_MODEL.md INV-1..INV-7):
 * - Zero external dependencies (`dependencies: {}`, `devDependencies: {}`).
 * - ZERO shell execution or dynamic code evaluation.
 * - ZERO arbitrary filesystem reads or network egress — operates purely on
 *   bounded, strictly validated JSON-RPC tool inputs in memory.
 * - Rejects raw secrets (`assertZeroRawSecrets`) before processing workflows,
 *   evidence bundles, migration inputs, or inventory payloads.
 * - Rejects prototype-polluting keys via shared `assertNoPrototypePollution`.
 * - Redacts EVERY outgoing JSON-RPC payload via `redactSecrets()` prior to write.
 */

import {
  ALL_NHI_KINDS,
  ALL_PROVIDERS,
  assertNoPrototypePollution,
  assertZeroRawSecrets,
  evaluatePolicies,
  generateAwsOidcMigration,
  generateGitHubAppTokenMigration,
  generateOffboardingPlaybook,
  MAX_WORKFLOW_FILE_BYTES,
  PrototypePollutionError,
  RawSecretDetectedError,
  redactSecrets,
  RemediationValidationError,
  scanDockerfileContent,
  scanTerraformContent,
  scanWorkflowContent,
  SecretScanLimitError,
  verifyEvidenceBundle,
  WorkflowFileTooLargeError,
} from '../../core/src/index.ts';
import type {
  CredentialStatus,
  EvidenceBundle,
  GitHubPermissionLevel,
  NhiKind,
  NhiRecord,
  PrivilegeLevel,
  ProviderId,
} from '../../core/src/index.ts';

export const SUPPORTED_PROTOCOL_VERSIONS = [
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
] as const;
export const MCP_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1]!;
export const MCP_SERVER_NAME = 'nhi-as-code-mcp';
export const MCP_SERVER_VERSION = '1.1.0';
export const MAX_RPC_MESSAGE_BYTES = 524_288; // 512 KiB per JSON-RPC frame
const MAX_IDENTITIES_PER_CALL = 5_000;
const MAX_OBJECT_DEPTH = 32;
const MAX_HEADER_BYTES = 4_096;
const MAX_PENDING_FRAMES = 64;

const VALID_PROVIDERS = new Set<string>(ALL_PROVIDERS);
const VALID_PRIVILEGE_LEVELS = new Set<string>(['read', 'write', 'admin', 'wildcard']);
const VALID_NHI_KINDS = new Set<string>(ALL_NHI_KINDS);
const VALID_CREDENTIAL_STATUSES = new Set<string>(['active', 'disabled', 'expired', 'archived']);
const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth'] as const;

export interface JsonRpcRequest {
  readonly jsonrpc?: unknown;
  readonly id?: string | number | null;
  readonly method?: unknown;
  readonly params?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<{ readonly type: 'text'; readonly text: string }>;
  readonly isError?: boolean;
}

class ToolInputError extends Error {
  readonly code: string;

  constructor(message: string, code = 'INVALID_TOOL_INPUT') {
    super(message);
    this.name = 'ToolInputError';
    this.code = code;
  }
}

const PUBLIC_JWK_SCHEMA = {
  type: 'object',
  additionalProperties: true,
  required: ['kty', 'crv', 'x'],
  properties: {
    kty: { type: 'string', enum: ['OKP'] },
    crv: { type: 'string', enum: ['Ed25519'] },
    x: { type: 'string', description: 'Base64URL-encoded 32-byte Ed25519 public key.' },
    kid: { type: 'string', description: 'Optional signing key identifier.' },
    use: { type: 'string', enum: ['sig'] },
    alg: { type: 'string', enum: ['EdDSA'] },
  },
} as const;

const JWKS_SCHEMA = {
  type: 'object',
  additionalProperties: true,
  required: ['keys'],
  properties: {
    keys: {
      type: 'array',
      minItems: 1,
      items: PUBLIC_JWK_SCHEMA,
    },
  },
} as const;

const EVIDENCE_BUNDLE_SCHEMA = {
  type: 'object',
  additionalProperties: true,
  required: ['schemaVersion', 'bundleId', 'orgId', 'orgName', 'keyId', 'digestSha256', 'signatureB64Url', 'payload'],
  properties: {
    schemaVersion: { type: 'string', enum: ['nhi.evidence.v1'] },
    bundleId: { type: 'string' },
    orgId: { type: 'string' },
    orgName: { type: 'string' },
    generatedAt: { type: 'string' },
    periodStart: { type: 'string' },
    periodEnd: { type: 'string' },
    keyId: { type: 'string' },
    digestSha256: { type: 'string', description: '64-character lowercase hex SHA-256 digest of RFC-8785 canonical payload.' },
    signatureB64Url: { type: 'string', description: '86-character unpadded Base64URL Ed25519 signature.' },
    payload: {
      type: 'object',
      required: ['schemaVersion', 'bundleId', 'orgId', 'orgName', 'keyId', 'report', 'controls'],
      properties: {
        schemaVersion: { type: 'string', enum: ['nhi.evidence.v1'] },
        bundleId: { type: 'string' },
        orgId: { type: 'string' },
        orgName: { type: 'string' },
        keyId: { type: 'string' },
        generatedAt: { type: 'string' },
        periodStart: { type: 'string' },
        periodEnd: { type: 'string' },
        report: { type: 'object' },
        controls: { type: 'array', items: { type: 'object' } },
      },
    },
  },
} as const;

const NHI_RECORD_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'id',
    'orgId',
    'provider',
    'kind',
    'fingerprintHmac',
    'displayLabel',
    'ownerActive',
    'isStaticKey',
    'isShortLived',
    'privilegeLevel',
    'scopes',
    'createdAt',
  ],
  properties: {
    id: { type: 'string' },
    orgId: { type: 'string' },
    provider: { type: 'string', enum: [...ALL_PROVIDERS] },
    kind: { type: 'string', enum: [...ALL_NHI_KINDS] },
    fingerprintHmac: { type: 'string', description: 'Salted HMAC-SHA256 hex digest of provider resource ID.' },
    displayLabel: { type: 'string' },
    keyPrefix: { type: 'string' },
    repository: { type: 'string' },
    environment: { type: 'string' },
    ownerHandle: { type: 'string' },
    ownerEmail: { type: 'string' },
    ownerActive: { type: 'boolean' },
    credentialStatus: { type: 'string', enum: ['active', 'disabled', 'expired', 'archived'] },
    isStaticKey: { type: 'boolean' },
    isShortLived: { type: 'boolean' },
    privilegeLevel: { type: 'string', enum: ['read', 'write', 'admin', 'wildcard'] },
    scopes: { type: 'array', items: { type: 'string' }, maxItems: 200 },
    createdAt: { type: 'string' },
    lastUsedAt: { type: 'string' },
    lastRotatedAt: { type: 'string' },
    expiresAt: { type: 'string' },
    rotationProofHash: { type: 'string' },
  },
} as const;

export const MCP_TOOLS: readonly McpToolDefinition[] = Object.freeze([
  {
    name: 'nhi_scan_workflow',
    description:
      'Scan provided GitHub Actions YAML (or Terraform/Dockerfile) text for CI supply-chain blast-radius risks and static credentials. Rejects raw secrets (RAW_SECRET_REJECTED) and enforces a 256 KiB cap.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['workflowYaml'],
      properties: {
        workflowYaml: {
          type: 'string',
          minLength: 1,
          description: 'Raw workflow YAML (or Terraform/Dockerfile) content to scan (max 256 KiB, zero raw secrets allowed).',
        },
        filePath: {
          type: 'string',
          description: 'Optional virtual file path for finding labels (default: .github/workflows/ci.yml).',
        },
        fileType: {
          type: 'string',
          enum: ['workflow', 'terraform', 'dockerfile'],
          description: 'Optional content type override (default: workflow).',
        },
      },
    },
  },
  {
    name: 'nhi_generate_oidc_migration',
    description:
      'Generate a strict zero-wildcard Terraform AWS IAM OIDC trust policy (StringEquals on aud + exact sub) and a 40-char SHA-pinned GitHub Actions workflow snippet.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['org', 'repo', 'awsAccountId', 'awsRegion', 'roleName'],
      properties: {
        org: { type: 'string', description: 'GitHub organization or owner login.' },
        repo: { type: 'string', description: 'GitHub repository name.' },
        branch: { type: 'string', description: 'Concrete Git branch name (mutually exclusive with environment).' },
        environment: { type: 'string', description: 'Concrete GitHub environment name (mutually exclusive with branch).' },
        awsAccountId: { type: 'string', pattern: '^[0-9]{12}$', description: 'Exact 12-digit AWS Account ID.' },
        awsRegion: { type: 'string', description: 'AWS region identifier (e.g. us-east-1).' },
        roleName: { type: 'string', description: 'AWS IAM Role name (1-64 safe chars, no wildcards).' },
        workflowPath: { type: 'string', description: 'Optional target workflow path under .github/workflows/*.yml.' },
        sessionDurationSeconds: {
          type: 'integer',
          minimum: 900,
          maximum: 43200,
          description: 'Optional STS session duration in seconds (900-43200, default 3600).',
        },
      },
    },
  },
  {
    name: 'nhi_generate_app_token_migration',
    description:
      'Generate a 40-char SHA-pinned actions/create-github-app-token workflow replacement for static GitHub Personal Access Tokens (PATs).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['org', 'repo'],
      properties: {
        org: { type: 'string', description: 'GitHub organization or owner login.' },
        repo: { type: 'string', description: 'GitHub repository name.' },
        workflowPath: { type: 'string', description: 'Optional workflow path under .github/workflows/*.yml.' },
        appIdSecretName: { type: 'string', description: 'Optional uppercase secret name for GitHub App ID.' },
        privateKeySecretName: { type: 'string', description: 'Optional uppercase secret name for GitHub App private key.' },
        replacedSecretName: { type: 'string', description: 'Optional uppercase name of the static PAT secret being replaced.' },
        permissions: {
          type: 'object',
          description: 'Optional least-privilege GitHub App permissions map (values: read | write).',
          additionalProperties: { type: 'string', enum: ['read', 'write'] },
        },
      },
    },
  },
  {
    name: 'nhi_verify_evidence',
    description:
      'Cryptographically verify an Ed25519-signed SOC 2 Type II / ISO 27001:2022 NHI evidence bundle (or { bundle } API wrapper) against a supplied public Ed25519 JWK or JWKS ({ keys: [...] }).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['bundle', 'publicKeyJwk'],
      properties: {
        bundle: {
          description: 'Signed NHI-as-Code EvidenceBundle JSON object (or API wrapper { bundle: EvidenceBundle }).',
          oneOf: [
            EVIDENCE_BUNDLE_SCHEMA,
            {
              type: 'object',
              required: ['bundle'],
              properties: { bundle: EVIDENCE_BUNDLE_SCHEMA },
            },
          ],
        },
        publicKeyJwk: {
          description: 'Public Ed25519 JWK or /.well-known/nhi-jwks.json JWKS ({ keys: [...] }). Private key fields are rejected.',
          oneOf: [PUBLIC_JWK_SCHEMA, JWKS_SCHEMA],
        },
      },
    },
  },
  {
    name: 'nhi_offboarding_playbook',
    description:
      'Generate a blast-radius-prioritized, human-reviewed multi-provider revocation playbook from a metadata-only NHI inventory JSON and an offboarded owner handle or email.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['orgId', 'identities'],
      properties: {
        orgId: { type: 'string', description: 'Organization identifier.' },
        employeeHandle: { type: 'string', description: 'Offboarded employee handle (e.g. alice-dev).' },
        employeeEmail: { type: 'string', description: 'Offboarded employee email (e.g. alice@acme.example).' },
        identities: {
          type: 'array',
          maxItems: MAX_IDENTITIES_PER_CALL,
          description: 'Metadata-only NhiRecord array (zero raw credentials allowed).',
          items: NHI_RECORD_SCHEMA,
        },
      },
    },
  },
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, toolName: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new ToolInputError(`Unexpected parameter "${key}" for tool "${toolName}"`);
    }
  }
}

function requireString(obj: Record<string, unknown>, key: string, maxLen = 4096): string {
  const val = obj[key];
  if (typeof val !== 'string' || val.length === 0) {
    throw new ToolInputError(`Parameter "${key}" must be a non-empty string`);
  }
  if (val.includes('\0')) {
    throw new ToolInputError(`Parameter "${key}" must not contain NUL bytes`);
  }
  if (val.length > maxLen) {
    throw new ToolInputError(`Parameter "${key}" exceeds maximum length of ${maxLen} characters`);
  }
  return val;
}

function optionalString(obj: Record<string, unknown>, key: string, maxLen = 512): string | undefined {
  const val = obj[key];
  if (val === undefined) return undefined;
  if (typeof val !== 'string') {
    throw new ToolInputError(`Parameter "${key}" must be a string when provided`);
  }
  if (val.includes('\0')) {
    throw new ToolInputError(`Parameter "${key}" must not contain NUL bytes`);
  }
  if (val.length > maxLen) {
    throw new ToolInputError(`Parameter "${key}" exceeds maximum length of ${maxLen} characters`);
  }
  return val;
}

function validateSafeVirtualPath(filePath: string): string {
  const trimmed = filePath.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 200 ||
    trimmed.includes('\0') ||
    trimmed.includes('..') ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\') ||
    !/^[A-Za-z0-9._/-]+$/.test(trimmed)
  ) {
    throw new ToolInputError(
      'Parameter "filePath" must be a safe relative path (alphanumeric, ., _, /, - only; no traversal or absolute paths)',
    );
  }
  return trimmed;
}

function validateNhiRecord(raw: unknown, index: number): NhiRecord {
  if (!isPlainRecord(raw)) {
    throw new ToolInputError(`identities[${index}] must be an object`);
  }
  const id = requireString(raw, 'id', 200);
  const orgId = requireString(raw, 'orgId', 200);
  const provider = requireString(raw, 'provider', 64);
  if (!VALID_PROVIDERS.has(provider)) {
    throw new ToolInputError(`identities[${index}].provider "${provider}" is not a supported provider`);
  }
  const kind = requireString(raw, 'kind', 64);
  if (!VALID_NHI_KINDS.has(kind)) {
    throw new ToolInputError(`identities[${index}].kind "${kind}" is not a supported NHI kind`);
  }
  const fingerprintHmac = requireString(raw, 'fingerprintHmac', 128);
  const displayLabel = requireString(raw, 'displayLabel', 200);
  const privilegeLevel = requireString(raw, 'privilegeLevel', 32);
  if (!VALID_PRIVILEGE_LEVELS.has(privilegeLevel)) {
    throw new ToolInputError(`identities[${index}].privilegeLevel must be read | write | admin | wildcard`);
  }
  if (typeof raw.ownerActive !== 'boolean') {
    throw new ToolInputError(`identities[${index}].ownerActive must be a boolean`);
  }
  if (typeof raw.isStaticKey !== 'boolean') {
    throw new ToolInputError(`identities[${index}].isStaticKey must be a boolean`);
  }
  if (typeof raw.isShortLived !== 'boolean') {
    throw new ToolInputError(`identities[${index}].isShortLived must be a boolean`);
  }
  if (
    !Array.isArray(raw.scopes) ||
    raw.scopes.length > 200 ||
    !raw.scopes.every((s) => typeof s === 'string' && s.length <= 200 && !s.includes('\0'))
  ) {
    throw new ToolInputError(`identities[${index}].scopes must be an array of safe strings (max 200, no NUL bytes)`);
  }
  const createdAt = requireString(raw, 'createdAt', 64);

  const credentialStatusRaw = optionalString(raw, 'credentialStatus', 32);
  if (credentialStatusRaw !== undefined && !VALID_CREDENTIAL_STATUSES.has(credentialStatusRaw)) {
    throw new ToolInputError(`identities[${index}].credentialStatus must be active | disabled | expired | archived`);
  }

  const keyPrefix = optionalString(raw, 'keyPrefix', 32);
  const repository = optionalString(raw, 'repository', 200);
  const environment = optionalString(raw, 'environment', 128);
  const ownerHandle = optionalString(raw, 'ownerHandle', 128);
  const ownerEmail = optionalString(raw, 'ownerEmail', 128);
  const lastUsedAt = optionalString(raw, 'lastUsedAt', 64);
  const lastRotatedAt = optionalString(raw, 'lastRotatedAt', 64);
  const expiresAt = optionalString(raw, 'expiresAt', 64);
  const rotationProofHash = optionalString(raw, 'rotationProofHash', 128);

  return {
    id,
    orgId,
    provider: provider as ProviderId,
    kind: kind as NhiKind,
    fingerprintHmac,
    displayLabel,
    ...(keyPrefix !== undefined ? { keyPrefix } : {}),
    ...(repository !== undefined ? { repository } : {}),
    ...(environment !== undefined ? { environment } : {}),
    ...(ownerHandle !== undefined ? { ownerHandle } : {}),
    ...(ownerEmail !== undefined ? { ownerEmail } : {}),
    ownerActive: raw.ownerActive,
    ...(credentialStatusRaw !== undefined ? { credentialStatus: credentialStatusRaw as CredentialStatus } : {}),
    isStaticKey: raw.isStaticKey,
    isShortLived: raw.isShortLived,
    privilegeLevel: privilegeLevel as PrivilegeLevel,
    scopes: raw.scopes as string[],
    createdAt,
    ...(lastUsedAt !== undefined ? { lastUsedAt } : {}),
    ...(lastRotatedAt !== undefined ? { lastRotatedAt } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(rotationProofHash !== undefined ? { rotationProofHash } : {}),
  };
}

function assertSinglePublicEd25519Jwk(candidate: unknown, label: string): {
  readonly x: string;
  readonly kid?: string;
} {
  if (!isPlainRecord(candidate)) {
    throw new ToolInputError(`${label} must be a JWK object`);
  }
  for (const privField of PRIVATE_JWK_FIELDS) {
    if (privField in candidate && candidate[privField] !== undefined) {
      throw new ToolInputError(
        `Private key material ("${privField}") must NEVER be supplied to nhi_verify_evidence; pass only the public Ed25519 JWK.`,
        'PRIVATE_KEY_REJECTED',
      );
    }
  }
  if (
    candidate.kty !== 'OKP' ||
    candidate.crv !== 'Ed25519' ||
    typeof candidate.x !== 'string' ||
    !/^[A-Za-z0-9_-]{42,44}$/.test(candidate.x)
  ) {
    throw new ToolInputError(
      `${label} must be a valid Ed25519 public JWK (kty="OKP", crv="Ed25519", base64url x)`,
    );
  }
  const kid = typeof candidate.kid === 'string' && candidate.kid.length > 0 ? candidate.kid : undefined;
  return { x: candidate.x, ...(kid !== undefined ? { kid } : {}) };
}

function resolvePublicJwkFromInput(
  keyInput: Record<string, unknown>,
  bundleKeyId?: string,
): { readonly ok: true; readonly x: string; readonly kid?: string } | { readonly ok: false; readonly reason: string } {
  // Support JWKS `{ keys: [...] }` from `/.well-known/nhi-jwks.json`
  if ('keys' in keyInput) {
    if (!Array.isArray(keyInput.keys) || keyInput.keys.length === 0 || keyInput.keys.length > 64) {
      throw new ToolInputError('JWKS "keys" must be a non-empty array (max 64 keys)');
    }
    const parsedKeys: Array<{ readonly x: string; readonly kid?: string }> = [];
    for (let i = 0; i < keyInput.keys.length; i++) {
      const entry = keyInput.keys[i];
      if (!isPlainRecord(entry)) {
        throw new ToolInputError(`publicKeyJwk.keys[${i}] must be a JWK object`);
      }
      // Reject private material on ANY entry in the JWKS before filtering
      for (const privField of PRIVATE_JWK_FIELDS) {
        if (privField in entry && entry[privField] !== undefined) {
          throw new ToolInputError(
            `Private key material ("${privField}") must NEVER be supplied to nhi_verify_evidence; pass only public JWKs.`,
            'PRIVATE_KEY_REJECTED',
          );
        }
      }
      if (entry.kty === 'OKP' && entry.crv === 'Ed25519') {
        parsedKeys.push(assertSinglePublicEd25519Jwk(entry, `publicKeyJwk.keys[${i}]`));
      }
    }
    if (parsedKeys.length === 0) {
      throw new ToolInputError('JWKS contains no valid Ed25519 public keys');
    }

    const hasAnyKid = parsedKeys.some((k) => k.kid !== undefined);
    if (bundleKeyId && hasAnyKid) {
      const matches = parsedKeys.filter((k) => k.kid === bundleKeyId);
      if (matches.length === 0) {
        return {
          ok: false,
          reason: `Signing key ID mismatch: no Ed25519 key in JWKS matches bundle.keyId "${bundleKeyId}"`,
        };
      }
      if (matches.length > 1) {
        return {
          ok: false,
          reason: `Ambiguous JWKS: multiple Ed25519 keys share kid "${bundleKeyId}"`,
        };
      }
      return { ok: true, x: matches[0]!.x, kid: matches[0]!.kid };
    }

    if (parsedKeys.length === 1 && !hasAnyKid) {
      return { ok: true, x: parsedKeys[0]!.x };
    }

    return {
      ok: false,
      reason: 'Unable to uniquely select an Ed25519 public key from JWKS without a matching kid',
    };
  }

  // Single public Ed25519 JWK
  const single = assertSinglePublicEd25519Jwk(keyInput, 'Parameter "publicKeyJwk"');
  if (single.kid && bundleKeyId && single.kid !== bundleKeyId) {
    return {
      ok: false,
      reason: 'Signing key ID mismatch between bundle.keyId and publicKeyJwk.kid',
    };
  }
  return { ok: true, x: single.x, ...(single.kid !== undefined ? { kid: single.kid } : {}) };
}

function makeToolResult(payload: unknown, isError = false): McpToolCallResult {
  const serialized = JSON.stringify(payload, null, 2);
  const safeText = redactSecrets(serialized);
  return {
    content: [{ type: 'text', text: safeText }],
    ...(isError ? { isError: true } : {}),
  };
}

async function executeTool(name: string, rawArgs: unknown): Promise<McpToolCallResult> {
  if (!isPlainRecord(rawArgs)) {
    throw new ToolInputError('Tool arguments must be a JSON object');
  }
  assertNoPrototypePollution(rawArgs, { maxDepth: MAX_OBJECT_DEPTH });

  switch (name) {
    case 'nhi_scan_workflow': {
      assertAllowedKeys(rawArgs, new Set(['workflowYaml', 'filePath', 'fileType']), name);
      const workflowYaml = rawArgs.workflowYaml;
      if (typeof workflowYaml !== 'string' || workflowYaml.length === 0) {
        throw new ToolInputError('Parameter "workflowYaml" must be a non-empty string');
      }
      if (workflowYaml.includes('\0')) {
        throw new ToolInputError('Parameter "workflowYaml" must not contain NUL bytes');
      }

      const fileType = optionalString(rawArgs, 'fileType', 32) ?? 'workflow';
      if (fileType !== 'workflow' && fileType !== 'terraform' && fileType !== 'dockerfile') {
        throw new ToolInputError('Parameter "fileType" must be one of: workflow, terraform, dockerfile');
      }
      const defaultPath =
        fileType === 'terraform'
          ? 'infra/main.tf'
          : fileType === 'dockerfile'
            ? 'Dockerfile'
            : '.github/workflows/ci.yml';
      const filePath = rawArgs.filePath !== undefined
        ? validateSafeVirtualPath(requireString(rawArgs, 'filePath', 200))
        : defaultPath;

      const byteLength = Buffer.byteLength(workflowYaml, 'utf8');
      if (byteLength > MAX_WORKFLOW_FILE_BYTES) {
        throw new WorkflowFileTooLargeError(filePath, byteLength, MAX_WORKFLOW_FILE_BYTES);
      }

      // INV-2: Hard-reject raw credentials before scanning or echoing anything
      assertZeroRawSecrets(workflowYaml, 'nhi_scan_workflow');

      const workflowFindings =
        fileType === 'terraform'
          ? scanTerraformContent(filePath, workflowYaml)
          : fileType === 'dockerfile'
            ? scanDockerfileContent(filePath, workflowYaml)
            : scanWorkflowContent(filePath, workflowYaml);

      const report = evaluatePolicies({
        orgId: 'local-mcp-scan',
        identities: [],
        workflowFindings,
        filesScanned: 1,
      });

      return makeToolResult({
        filePath,
        fileType,
        blastRadiusScore: report.blastRadiusScore,
        postureScore: report.postureScore,
        grade: report.grade,
        zeroStaticKeys: report.zeroStaticKeys,
        unpinnedActionCount: report.unpinnedActionCount,
        ghostActionChainDetected: report.ghostActionChainDetected,
        severityCounts: report.severityCounts,
        findingCount: workflowFindings.length,
        findings: workflowFindings,
        policyFindings: report.findings,
      });
    }

    case 'nhi_generate_oidc_migration': {
      assertAllowedKeys(
        rawArgs,
        new Set([
          'org',
          'repo',
          'branch',
          'environment',
          'awsAccountId',
          'awsRegion',
          'roleName',
          'workflowPath',
          'sessionDurationSeconds',
        ]),
        name,
      );
      assertZeroRawSecrets(rawArgs, name);

      const org = requireString(rawArgs, 'org', 100);
      const repo = requireString(rawArgs, 'repo', 100);
      const awsAccountId = requireString(rawArgs, 'awsAccountId', 32);
      const awsRegion = requireString(rawArgs, 'awsRegion', 64);
      const roleName = requireString(rawArgs, 'roleName', 64);
      const branch = optionalString(rawArgs, 'branch', 120);
      const environment = optionalString(rawArgs, 'environment', 64);
      const workflowPath = optionalString(rawArgs, 'workflowPath', 200);

      if ((branch && environment) || (!branch && !environment)) {
        throw new ToolInputError(
          'Provide exactly one of "branch" or "environment" to enforce an exact OIDC sub claim (zero wildcards).',
        );
      }

      let sessionDurationSeconds: number | undefined;
      if (rawArgs.sessionDurationSeconds !== undefined) {
        if (typeof rawArgs.sessionDurationSeconds !== 'number' || !Number.isInteger(rawArgs.sessionDurationSeconds)) {
          throw new ToolInputError('Parameter "sessionDurationSeconds" must be an integer');
        }
        sessionDurationSeconds = rawArgs.sessionDurationSeconds;
      }

      const patch = generateAwsOidcMigration({
        org,
        repo,
        awsAccountId,
        awsRegion,
        roleName,
        scope: branch ? { kind: 'branch', branch } : { kind: 'environment', environment: environment! },
        ...(workflowPath !== undefined ? { workflowPath } : {}),
        ...(sessionDurationSeconds !== undefined ? { sessionDurationSeconds } : {}),
      });

      return makeToolResult(patch);
    }

    case 'nhi_generate_app_token_migration': {
      assertAllowedKeys(
        rawArgs,
        new Set([
          'org',
          'repo',
          'workflowPath',
          'appIdSecretName',
          'privateKeySecretName',
          'replacedSecretName',
          'permissions',
        ]),
        name,
      );
      assertZeroRawSecrets(rawArgs, name);

      const org = requireString(rawArgs, 'org', 100);
      const repo = requireString(rawArgs, 'repo', 100);
      const workflowPath = optionalString(rawArgs, 'workflowPath', 200);
      const appIdSecretName = optionalString(rawArgs, 'appIdSecretName', 64);
      const privateKeySecretName = optionalString(rawArgs, 'privateKeySecretName', 64);
      const replacedSecretName = optionalString(rawArgs, 'replacedSecretName', 64);

      let permissions: Record<string, GitHubPermissionLevel> | undefined;
      if (rawArgs.permissions !== undefined) {
        if (!isPlainRecord(rawArgs.permissions)) {
          throw new ToolInputError('Parameter "permissions" must be a key/value object');
        }
        const permEntries = Object.entries(rawArgs.permissions);
        if (permEntries.length > 20) {
          throw new ToolInputError('Parameter "permissions" has too many entries');
        }
        permissions = Object.create(null) as Record<string, GitHubPermissionLevel>;
        for (const [k, v] of permEntries) {
          if (v !== 'read' && v !== 'write') {
            throw new ToolInputError(`Permission "${k}" must be "read" or "write"`);
          }
          permissions[k] = v;
        }
      }

      const patch = generateGitHubAppTokenMigration({
        org,
        repo,
        ...(workflowPath !== undefined ? { workflowPath } : {}),
        ...(appIdSecretName !== undefined ? { appIdSecretName } : {}),
        ...(privateKeySecretName !== undefined ? { privateKeySecretName } : {}),
        ...(replacedSecretName !== undefined ? { replacedSecretName } : {}),
        ...(permissions !== undefined ? { permissions } : {}),
      });

      return makeToolResult(patch);
    }

    case 'nhi_verify_evidence': {
      assertAllowedKeys(rawArgs, new Set(['bundle', 'publicKeyJwk']), name);
      const rawBundleArg = rawArgs.bundle;
      const publicKeyJwk = rawArgs.publicKeyJwk;

      if (!isPlainRecord(rawBundleArg)) {
        throw new ToolInputError('Parameter "bundle" must be an EvidenceBundle object');
      }
      if (!isPlainRecord(publicKeyJwk)) {
        throw new ToolInputError('Parameter "publicKeyJwk" must be a JWK or JWKS object');
      }

      // Unwrap `{ bundle: EvidenceBundle }` API envelope when provided (CR-80)
      const bundle =
        !('payload' in rawBundleArg) && isPlainRecord(rawBundleArg.bundle)
          ? rawBundleArg.bundle
          : rawBundleArg;

      // INV-2: Enforce zero raw secrets inside the evidence bundle before verifying or echoing
      assertZeroRawSecrets(bundle, 'nhi_verify_evidence');

      if (
        !isPlainRecord(bundle.payload) ||
        typeof bundle.digestSha256 !== 'string' ||
        typeof bundle.signatureB64Url !== 'string'
      ) {
        throw new ToolInputError('Parameter "bundle" must include payload, digestSha256, and signatureB64Url');
      }

      const bundleKeyId = typeof bundle.keyId === 'string' && bundle.keyId.length > 0 ? bundle.keyId : undefined;
      const payloadKeyId =
        typeof bundle.payload.keyId === 'string' && bundle.payload.keyId.length > 0
          ? bundle.payload.keyId
          : undefined;

      const resolvedKey = resolvePublicJwkFromInput(publicKeyJwk, bundleKeyId ?? payloadKeyId);
      if (!resolvedKey.ok) {
        return makeToolResult({
          valid: false,
          reason: resolvedKey.reason,
          bundleId: typeof bundle.payload.bundleId === 'string' ? bundle.payload.bundleId : undefined,
          orgId: typeof bundle.payload.orgId === 'string' ? bundle.payload.orgId : undefined,
          keyId: payloadKeyId ?? bundleKeyId,
          digestSha256: bundle.digestSha256,
          controlCount: Array.isArray(bundle.payload.controls) ? bundle.payload.controls.length : 0,
        });
      }

      if (payloadKeyId && bundleKeyId && payloadKeyId !== bundleKeyId) {
        return makeToolResult({
          valid: false,
          reason: 'Envelope keyId does not match signed payload.keyId',
          bundleId: typeof bundle.payload.bundleId === 'string' ? bundle.payload.bundleId : undefined,
          orgId: typeof bundle.payload.orgId === 'string' ? bundle.payload.orgId : undefined,
          keyId: payloadKeyId,
          digestSha256: bundle.digestSha256,
          controlCount: Array.isArray(bundle.payload.controls) ? bundle.payload.controls.length : 0,
        });
      }

      const verification = await verifyEvidenceBundle(
        bundle as unknown as EvidenceBundle,
        { kty: 'OKP', crv: 'Ed25519', x: resolvedKey.x },
      );

      const controls = Array.isArray(bundle.payload.controls) ? bundle.payload.controls : [];
      return makeToolResult({
        valid: verification.valid,
        ...(verification.reason ? { reason: verification.reason } : {}),
        bundleId: typeof bundle.payload.bundleId === 'string' ? bundle.payload.bundleId : undefined,
        orgId: typeof bundle.payload.orgId === 'string' ? bundle.payload.orgId : undefined,
        keyId: payloadKeyId ?? bundleKeyId,
        digestSha256: bundle.digestSha256,
        controlCount: controls.length,
      });
    }

    case 'nhi_offboarding_playbook': {
      assertAllowedKeys(rawArgs, new Set(['orgId', 'employeeHandle', 'employeeEmail', 'identities']), name);
      // INV-2: Hard-reject raw secrets in inventory JSON before processing
      assertZeroRawSecrets(rawArgs, 'nhi_offboarding_playbook');

      const orgId = requireString(rawArgs, 'orgId', 128);
      const employeeHandle = optionalString(rawArgs, 'employeeHandle', 128);
      const employeeEmail = optionalString(rawArgs, 'employeeEmail', 128);
      if (!employeeHandle && !employeeEmail) {
        throw new ToolInputError('Provide at least one of "employeeHandle" or "employeeEmail"');
      }

      if (!Array.isArray(rawArgs.identities)) {
        throw new ToolInputError('Parameter "identities" must be an array of metadata-only NhiRecord objects');
      }
      if (rawArgs.identities.length > MAX_IDENTITIES_PER_CALL) {
        throw new ToolInputError(`Parameter "identities" exceeds maximum of ${MAX_IDENTITIES_PER_CALL} records`);
      }

      const validatedIdentities = rawArgs.identities.map((item, idx) => validateNhiRecord(item, idx));
      const playbook = generateOffboardingPlaybook({
        orgId,
        ...(employeeHandle !== undefined ? { employeeHandle } : {}),
        ...(employeeEmail !== undefined ? { employeeEmail } : {}),
        identities: validatedIdentities,
      });

      return makeToolResult(playbook);
    }

    default:
      throw new ToolInputError(`Unknown tool "${name}"`, 'UNKNOWN_TOOL');
  }
}

function makeErrorResponse(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message: redactSecrets(message),
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function negotiateProtocolVersion(params: unknown): string {
  if (isPlainRecord(params) && typeof params.protocolVersion === 'string') {
    const requested = params.protocolVersion;
    if ((SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)) {
      return requested;
    }
  }
  return MCP_PROTOCOL_VERSION;
}

/**
 * Processes a single parsed JSON-RPC 2.0 request object and returns either a
 * JSON-RPC 2.0 response or `null` for notifications.
 */
export async function handleJsonRpcMessage(message: unknown): Promise<JsonRpcResponse | null> {
  if (!isPlainRecord(message)) {
    return makeErrorResponse(null, -32600, 'Invalid Request: expected JSON object');
  }

  try {
    assertNoPrototypePollution(message, { maxDepth: MAX_OBJECT_DEPTH });
  } catch (err) {
    const id = typeof message.id === 'string' || typeof message.id === 'number' ? message.id : null;
    return makeErrorResponse(id, -32600, err instanceof Error ? err.message : 'Invalid Request');
  }

  const req = message as JsonRpcRequest;
  const hasId = 'id' in message && req.id !== undefined;

  let id: string | number | null = null;
  if (hasId) {
    const rawId = req.id;
    const validId =
      rawId === null ||
      (typeof rawId === 'number' && Number.isFinite(rawId)) ||
      (typeof rawId === 'string' && rawId.length <= 256 && !rawId.includes('\0'));
    if (!validId) {
      return makeErrorResponse(
        null,
        -32600,
        'Invalid Request: "id" must be a finite number, string (<=256 chars, no NUL), or null',
      );
    }
    id = rawId;
  }

  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return makeErrorResponse(id, -32600, 'Invalid Request: jsonrpc must be "2.0" and method must be a string');
  }

  // JSON-RPC 2.0 §4.1: any request without `id` is a notification and MUST NOT produce a response
  if (!hasId) {
    return null;
  }

  // Notification-only methods MUST NOT include an `id` (CR-73)
  if (req.method === 'notifications/initialized' || req.method.startsWith('notifications/')) {
    return makeErrorResponse(id, -32600, `Invalid Request: notification "${req.method}" must not include an id`);
  }

  switch (req.method) {
    case 'initialize': {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiateProtocolVersion(req.params),
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: MCP_SERVER_NAME,
            version: MCP_SERVER_VERSION,
          },
          instructions:
            'Zero-secret NHI governance MCP server. Never pass raw credentials to any tool; raw secrets are automatically rejected with RAW_SECRET_REJECTED.',
        },
      };
    }

    case 'ping': {
      return {
        jsonrpc: '2.0',
        id,
        result: {},
      };
    }

    case 'tools/list': {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOLS,
        },
      };
    }

    case 'tools/call': {
      if (!isPlainRecord(req.params)) {
        return makeErrorResponse(id, -32602, 'Invalid params: expected object with "name" and "arguments"');
      }
      const toolName = req.params.name;
      if (typeof toolName !== 'string' || toolName.length === 0) {
        return makeErrorResponse(id, -32602, 'Invalid params: "name" must be a non-empty string');
      }
      const toolArgs = req.params.arguments ?? {};

      try {
        const result = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result,
        };
      } catch (err) {
        if (err instanceof RawSecretDetectedError) {
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: err.code,
                statusCode: err.statusCode,
                message: 'Raw secret material detected and rejected. Remove all raw credentials and pass metadata or ${{ secrets.* }} references only.',
                detections: err.detections.map((d) => ({
                  ruleId: d.ruleId,
                  provider: d.provider,
                  path: d.path,
                  preview: d.preview,
                })),
              },
              true,
            ),
          };
        }
        if (err instanceof SecretScanLimitError) {
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: err.code,
                statusCode: err.statusCode,
                message: err.message,
              },
              true,
            ),
          };
        }
        if (err instanceof PrototypePollutionError) {
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: err.code,
                message: err.message,
              },
              true,
            ),
          };
        }
        if (err instanceof WorkflowFileTooLargeError) {
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: 'PAYLOAD_TOO_LARGE',
                message: err.message,
                maxBytes: err.maxBytes,
              },
              true,
            ),
          };
        }
        if (err instanceof RemediationValidationError) {
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: 'VALIDATION_ERROR',
                field: err.field,
                message: err.message,
              },
              true,
            ),
          };
        }
        if (err instanceof ToolInputError) {
          if (err.code === 'UNKNOWN_TOOL') {
            return makeErrorResponse(id, -32602, err.message);
          }
          return {
            jsonrpc: '2.0',
            id,
            result: makeToolResult(
              {
                error: err.code,
                message: err.message,
              },
              true,
            ),
          };
        }
        const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Internal tool error');
        return {
          jsonrpc: '2.0',
          id,
          result: makeToolResult({ error: 'INTERNAL_ERROR', message: safeMsg }, true),
        };
      }
    }

    default: {
      return makeErrorResponse(id, -32601, `Method not found: ${req.method}`);
    }
  }
}

/**
 * Parses a raw JSON-RPC payload string (enforcing MAX_RPC_MESSAGE_BYTES)
 * and returns a redacted JSON string ready for stdout, or `null` for notifications.
 */
export async function handleRawJsonRpcLine(rawText: string): Promise<string | null> {
  const bytes = Buffer.byteLength(rawText, 'utf8');
  if (bytes > MAX_RPC_MESSAGE_BYTES) {
    const errRes = makeErrorResponse(
      null,
      -32600,
      `JSON-RPC message exceeds maximum size (${bytes} > ${MAX_RPC_MESSAGE_BYTES} bytes)`,
    );
    return redactSecrets(JSON.stringify(errRes));
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    const errRes = makeErrorResponse(null, -32700, 'Parse error: invalid JSON');
    return redactSecrets(JSON.stringify(errRes));
  }

  const response = await handleJsonRpcMessage(parsed);
  if (!response) return null;
  // INV-7 defense-in-depth: guarantee every serialized response passes redactSecrets()
  return redactSecrets(JSON.stringify(response));
}

export interface StdioTransportStreams {
  readonly input: NodeJS.ReadableStream;
  readonly output: NodeJS.WritableStream;
}

function parseContentLengthHeaders(headerStr: string): number | null {
  const lines = headerStr.split('\r\n');
  let contentLength: number | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) return null;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();

    if (key === 'content-length') {
      if (!/^\d{1,10}$/.test(val)) return null;
      const parsed = Number.parseInt(val, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 0) return null;
      if (contentLength !== null && contentLength !== parsed) {
        return null; // Conflicting duplicate Content-Length headers
      }
      contentLength = parsed;
    } else if (key === 'content-type') {
      continue;
    } else {
      return null;
    }
  }
  return contentLength;
}

export interface StdioServerHandle {
  /** Resolves once all queued frames received prior to input EOF have finished writing. */
  readonly done: Promise<void>;
}

/**
 * Starts the stdio JSON-RPC 2.0 MCP server loop.
 * Supports newline-delimited JSON-RPC (MCP standard stdio) as well as
 * Content-Length framed messages while draining complete frames before applying
 * residual buffer caps, flushing trailing EOF lines, and handling stream errors safely.
 */
export function startStdioServer(
  streams: StdioTransportStreams = { input: process.stdin, output: process.stdout },
): StdioServerHandle {
  let buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  let bufferOffset = 0;
  let processing = Promise.resolve();
  let pendingFrames = 0;
  let busyErrorEmitted = false;
  let inputEnded = false;
  let doneFinalized = false;
  let outputClosed = false;
  let resolveDone!: () => void;
  const done = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });

  streams.input.on('error', () => {
    // Gracefully ignore transport read errors without crashing process
  });
  streams.output.on('error', () => {
    outputClosed = true;
  });

  const writeResponse = (jsonLine: string, useContentLength: boolean): void => {
    if (outputClosed) return;
    const safeLine = redactSecrets(jsonLine);
    try {
      if (useContentLength) {
        const len = Buffer.byteLength(safeLine, 'utf8');
        streams.output.write(`Content-Length: ${len}\r\n\r\n${safeLine}`);
      } else {
        streams.output.write(`${safeLine}\n`);
      }
    } catch {
      outputClosed = true;
    }
  };

  const enqueueError = (code: number, message: string, useContentLength: boolean): void => {
    processing = processing.then(() => {
      const errRes = makeErrorResponse(null, code, message);
      writeResponse(JSON.stringify(errRes), useContentLength);
    });
  };

  const resetBuffer = (): void => {
    buffer = Buffer.alloc(0);
    bufferOffset = 0;
  };

  const maybeFinalizeEof = (): void => {
    if (!inputEnded || doneFinalized) return;
    if (pendingFrames >= MAX_PENDING_FRAMES) return;

    if (buffer.byteLength > bufferOffset) {
      drainBuffer();
      if (pendingFrames >= MAX_PENDING_FRAMES) return;
    }

    if (buffer.byteLength > bufferOffset) {
      const remBytes = buffer.byteLength - bufferOffset;
      if (remBytes > MAX_RPC_MESSAGE_BYTES) {
        resetBuffer();
        enqueueError(-32600, 'JSON-RPC line exceeded maximum frame size', false);
      } else {
        const remaining = buffer.subarray(bufferOffset).toString('utf8').trim();
        resetBuffer();
        if (remaining.length > 0) {
          if (/^(?:Content-Length|Content-Type):/i.test(remaining)) {
            enqueueError(-32600, 'Truncated Content-Length frame at EOF', true);
          } else {
            enqueueFrame(remaining, false);
          }
        }
      }
    }

    if (pendingFrames === 0 && buffer.byteLength === bufferOffset) {
      doneFinalized = true;
      void processing.finally(() => resolveDone());
    }
  };

  const enqueueFrame = (rawFrame: string, useContentLength: boolean): void => {
    pendingFrames += 1;
    if (pendingFrames >= MAX_PENDING_FRAMES && typeof streams.input.pause === 'function') {
      streams.input.pause();
    }
    processing = processing
      .then(async () => {
        const reply = await handleRawJsonRpcLine(rawFrame);
        if (reply !== null) {
          writeResponse(reply, useContentLength);
        }
      })
      .catch(() => {
        const errRes = makeErrorResponse(null, -32603, 'Internal error');
        writeResponse(JSON.stringify(errRes), useContentLength);
      })
      .finally(() => {
        pendingFrames = Math.max(0, pendingFrames - 1);
        const lowWater = Math.floor(MAX_PENDING_FRAMES / 2);
        if (pendingFrames <= lowWater) {
          if (buffer.byteLength > bufferOffset) {
            drainBuffer();
          }
          if (buffer.byteLength === bufferOffset && pendingFrames <= lowWater) {
            busyErrorEmitted = false;
            if (!inputEnded && typeof streams.input.resume === 'function') {
              streams.input.resume();
            }
          }
        }
        maybeFinalizeEof();
      });
  };

  const drainBuffer = (): void => {
    let offset = bufferOffset;
    const totalLength = buffer.byteLength;

    while (offset < totalLength) {
      // SEC-15: Stop draining immediately under backpressure; emit at most ONE coalesced busy error per burst.
      if (pendingFrames >= MAX_PENDING_FRAMES) {
        if (typeof streams.input.pause === 'function') {
          streams.input.pause();
        }
        if (!busyErrorEmitted) {
          busyErrorEmitted = true;
          const peek = buffer.subarray(offset, offset + Math.min(32, totalLength - offset)).toString('ascii');
          const isCl = /^(?:Content-Length|Content-Type):/i.test(peek);
          enqueueError(-32000, 'Server busy: too many pending JSON-RPC requests', isCl);
        }
        break;
      }

      const remaining = totalLength - offset;
      const headerPeek = buffer.subarray(offset, offset + Math.min(32, remaining)).toString('ascii');
      if (/^(?:Content-Length|Content-Type):/i.test(headerPeek)) {
        const sepIdx = buffer.indexOf('\r\n\r\n', offset);
        if (sepIdx === -1) {
          if (remaining > MAX_HEADER_BYTES) {
            offset = totalLength;
            enqueueError(-32600, 'Header block exceeded maximum allowed size', true);
          }
          break;
        }
        const headerBytes = sepIdx - offset;
        if (headerBytes > MAX_HEADER_BYTES) {
          offset = totalLength;
          enqueueError(-32600, 'Header block exceeded maximum allowed size', true);
          break;
        }
        const headerStr = buffer.subarray(offset, sepIdx).toString('ascii');
        const contentLen = parseContentLengthHeaders(headerStr);
        if (contentLen === null || contentLen > MAX_RPC_MESSAGE_BYTES) {
          offset = totalLength;
          enqueueError(-32600, 'Invalid or oversized Content-Length header', true);
          break;
        }
        const totalEnd = sepIdx + 4 + contentLen;
        if (totalLength < totalEnd) break;
        const body = buffer.subarray(sepIdx + 4, totalEnd).toString('utf8');
        offset = totalEnd;
        enqueueFrame(body, true);
        continue;
      }

      const nlIdx = buffer.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        if (remaining > MAX_RPC_MESSAGE_BYTES) {
          offset = totalLength;
          enqueueError(-32600, 'JSON-RPC line exceeded maximum frame size', false);
        }
        break;
      }

      // SEC-15: Enforce MAX_RPC_MESSAGE_BYTES BEFORE UTF-8 decoding to close the complete-line cap bypass.
      const lineEnd = nlIdx > offset && buffer[nlIdx - 1] === 0x0d ? nlIdx - 1 : nlIdx;
      const lineBytes = lineEnd - offset;
      if (lineBytes > MAX_RPC_MESSAGE_BYTES) {
        offset = nlIdx + 1;
        enqueueError(-32600, 'JSON-RPC line exceeded maximum frame size', false);
        continue;
      }

      const line = buffer.subarray(offset, lineEnd).toString('utf8').trim();
      offset = nlIdx + 1;
      if (line.length > 0) {
        enqueueFrame(line, false);
      }
    }

    // SEC-15: Slice buffer ONCE after loop (or advance cursor amortized O(N) while paused under backpressure).
    if (offset >= totalLength) {
      resetBuffer();
    } else if (offset > 0 && (pendingFrames < MAX_PENDING_FRAMES || offset * 2 >= totalLength)) {
      buffer = Buffer.from(buffer.subarray(offset));
      bufferOffset = 0;
    } else {
      bufferOffset = offset;
    }
  };

  // Hard chunk-level guard against single giant hostile writes (> 4 MiB)
  const MAX_SINGLE_CHUNK_BYTES = MAX_RPC_MESSAGE_BYTES * 8;

  streams.input.on('data', (chunk: Buffer | string) => {
    const incoming = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;

    if (incoming.byteLength > MAX_SINGLE_CHUNK_BYTES) {
      resetBuffer();
      enqueueError(-32600, 'Input chunk exceeded maximum allowed size', false);
      return;
    }

    // Drain any already-complete frames BEFORE appending new bytes (CR-75)
    drainBuffer();

    const unreadBytes = buffer.byteLength - bufferOffset;
    if (unreadBytes + incoming.byteLength > MAX_SINGLE_CHUNK_BYTES) {
      resetBuffer();
      enqueueError(-32600, 'Input buffer exceeded maximum allowed size', false);
      return;
    }

    if (unreadBytes === 0) {
      buffer = Buffer.from(incoming);
      bufferOffset = 0;
    } else {
      const live = bufferOffset > 0 ? buffer.subarray(bufferOffset) : buffer;
      buffer = Buffer.concat([live, incoming]);
      bufferOffset = 0;
    }
    drainBuffer();

    // Enforce residual incomplete-frame buffer cap only AFTER draining all complete frames
    if (pendingFrames < MAX_PENDING_FRAMES && buffer.byteLength - bufferOffset > MAX_RPC_MESSAGE_BYTES * 2) {
      resetBuffer();
      enqueueError(-32600, 'Incomplete JSON-RPC frame exceeded maximum allowed buffer size', false);
    }
  });

  // Flush trailing non-empty newline-delimited frame on EOF (CR-73)
  streams.input.on('end', () => {
    inputEnded = true;
    maybeFinalizeEof();
  });

  return { done };
}
