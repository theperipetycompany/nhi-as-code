/**
 * Zero-Secret Metadata Digest Uploader (TB-1 -> TB-2 -> TB-3).
 *
 * SECURITY INVARIANTS (INV-2, INV-7, CR-31, CR-51, CR-80, CR-81):
 * 1. Strips all identities and findings to strictly metadata-only schema fields and omits
 *    the redundant `report` object so large paid plans fit comfortably within body caps.
 * 2. Executes `assertZeroRawSecrets()` BEFORE dispatching ANY network request;
 *    throws `RawSecretDetectedError` (422) if any raw credential pattern appears anywhere.
 * 3. Delegates SSRF / HTTPS / trailing-dot / IPv4 / IPv6 / userinfo validation to shared
 *    `validateOutboundUrl()` from `@nhi-as-code/core`.
 * 4. Disables HTTP redirects (`redirect: 'error'`) so `Authorization` headers cannot leak.
 * 5. Sends `payload.digestSha256` consistently in `x-nhi-digest-sha256` and upload result.
 * 6. Omits `orgSlug` when not explicitly supplied so the Worker resolves org from Bearer key.
 */

import {
  assertZeroRawSecrets,
  canonicalJson,
  redactSecrets,
  SCHEMA_VERSIONS,
  sha256Hex,
  SsrfBlockedError,
  validateOutboundUrl,
} from '../../core/src/index.ts';
import type { NhiRecord, WorkflowFinding } from '../../core/src/index.ts';
import {
  CLI_USER_AGENT,
  DEFAULT_HTTP_TIMEOUT_MS,
  readBoundedText,
} from './providers/http.ts';
import type { FetchLike } from './providers/http.ts';

export class DigestUploadSecurityError extends Error {
  readonly code: string;

  constructor(message: string, code: string) {
    super(redactSecrets(message));
    this.name = 'DigestUploadSecurityError';
    this.code = code;
  }
}

export interface ValidateUploadUrlOptions {
  readonly allowInsecureLocalhost?: boolean;
}

export function validateUploadUrl(
  rawUrl: string,
  options?: ValidateUploadUrlOptions,
): URL {
  try {
    return validateOutboundUrl(rawUrl, {
      allowInsecureLocalhost: options?.allowInsecureLocalhost,
    });
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      const msg = err.message;
      if (msg.includes('userinfo')) {
        throw new DigestUploadSecurityError(msg, 'URL_CREDENTIALS_FORBIDDEN');
      }
      if (msg.includes('scheme "http:"')) {
        throw new DigestUploadSecurityError(
          `${msg}. Use HTTPS (or pass --allow-insecure-localhost for 127.0.0.1/localhost only).`,
          'INSECURE_HTTP_FORBIDDEN',
        );
      }
      if (msg.includes('scheme "') || msg.includes('explicit https://')) {
        throw new DigestUploadSecurityError(msg, 'UNSUPPORTED_SCHEME');
      }
      if (msg.includes('Malformed') || msg.includes('non-empty')) {
        throw new DigestUploadSecurityError(msg, 'INVALID_URL');
      }
      throw new DigestUploadSecurityError(msg, 'SSRF_HOST_BLOCKED');
    }
    throw new DigestUploadSecurityError(
      err instanceof Error ? err.message : 'Invalid upload URL',
      'INVALID_URL',
    );
  }
}

/**
 * Strips an `NhiRecord` strictly to the canonical metadata-only fields defined in `@nhi-as-code/core`.
 */
export function stripIdentityToMetadataOnly(record: NhiRecord): NhiRecord {
  return {
    id: record.id,
    orgId: record.orgId,
    provider: record.provider,
    kind: record.kind,
    fingerprintHmac: record.fingerprintHmac,
    displayLabel: record.displayLabel,
    ...(record.keyPrefix !== undefined ? { keyPrefix: record.keyPrefix } : {}),
    ...(record.repository !== undefined ? { repository: record.repository } : {}),
    ...(record.environment !== undefined ? { environment: record.environment } : {}),
    ...(record.ownerHandle !== undefined ? { ownerHandle: record.ownerHandle } : {}),
    ...(record.ownerEmail !== undefined ? { ownerEmail: record.ownerEmail } : {}),
    ownerActive: record.ownerActive,
    ...(record.credentialStatus !== undefined ? { credentialStatus: record.credentialStatus } : {}),
    isStaticKey: record.isStaticKey,
    isShortLived: record.isShortLived,
    privilegeLevel: record.privilegeLevel,
    scopes: [...record.scopes],
    createdAt: record.createdAt,
    ...(record.lastUsedAt !== undefined ? { lastUsedAt: record.lastUsedAt } : {}),
    ...(record.lastRotatedAt !== undefined ? { lastRotatedAt: record.lastRotatedAt } : {}),
    ...(record.expiresAt !== undefined ? { expiresAt: record.expiresAt } : {}),
    ...(record.rotationProofHash !== undefined ? { rotationProofHash: record.rotationProofHash } : {}),
    ...(record.metadata !== undefined ? { metadata: { ...record.metadata } } : {}),
  };
}

export interface SanitizedDigestPayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.inventorySnapshot;
  readonly orgSlug?: string;
  readonly generatedAt: string;
  readonly source: 'cli';
  readonly cliVersion: '1.0.0';
  readonly filesScanned?: number;
  readonly digestSha256: string;
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings: readonly WorkflowFinding[];
}

export interface BuildDigestInput {
  /** Omit when `--org` was not explicitly passed so Worker infers org from Bearer API key (CR-80). */
  readonly orgSlug?: string;
  readonly generatedAt?: string;
  readonly filesScanned?: number;
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings: readonly WorkflowFinding[];
}

/**
 * Constructs a strictly metadata-only snapshot digest (without redundant `report` payload, CR-31)
 * and enforces `assertZeroRawSecrets()`.
 * Throws `RawSecretDetectedError` if any raw secret appears anywhere in the payload.
 */
export function buildSanitizedDigest(input: BuildDigestInput): SanitizedDigestPayload {
  // First verify raw input before even stripping, so bugs/injections fail loudly instead of silently masking
  assertZeroRawSecrets(input, 'digest-upload-input');

  const strippedIdentities = input.identities.map(stripIdentityToMetadataOnly);
  const bodyWithoutDigest = {
    schemaVersion: SCHEMA_VERSIONS.inventorySnapshot,
    ...(input.orgSlug ? { orgSlug: input.orgSlug } : {}),
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    source: 'cli' as const,
    cliVersion: '1.0.0' as const,
    ...(input.filesScanned !== undefined ? { filesScanned: input.filesScanned } : {}),
    identities: strippedIdentities,
    workflowFindings: input.workflowFindings,
  };

  assertZeroRawSecrets(bodyWithoutDigest, 'digest-upload-payload');

  const digestSha256 = sha256Hex(canonicalJson(bodyWithoutDigest));
  return {
    ...bodyWithoutDigest,
    digestSha256,
  };
}

export interface UploadDigestOptions {
  readonly url: string;
  readonly apiKey: string;
  readonly payload: unknown;
  readonly allowInsecureLocalhost?: boolean;
  readonly timeoutMs?: number;
  readonly fetchImpl?: FetchLike;
}

export interface UploadDigestResult {
  readonly status: number;
  readonly ok: boolean;
  readonly bodyText: string;
  readonly digestSha256: string;
}

function scrubOpaqueKey(text: string, rawKey: string): string {
  const scrubbed = redactSecrets(text);
  if (!rawKey || rawKey.length < 4) return scrubbed;
  return scrubbed.split(rawKey).join('[REDACTED:api_key]');
}

function extractEmbeddedDigestSha256(payload: unknown): string | undefined {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return undefined;
  }
  const candidate = (payload as Record<string, unknown>)['digestSha256'];
  if (typeof candidate === 'string' && /^[0-9a-f]{64}$/.test(candidate)) {
    return candidate;
  }
  return undefined;
}

/**
 * Uploads a verified zero-secret metadata digest over HTTPS with Bearer auth and `redirect: 'error'`.
 */
export async function uploadDigest(options: UploadDigestOptions): Promise<UploadDigestResult> {
  const validatedUrl = validateUploadUrl(options.url, {
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  if (typeof options.apiKey !== 'string' || options.apiKey.trim().length === 0) {
    throw new DigestUploadSecurityError(
      'Missing API key for digest upload (set NHI_API_KEY or --api-key-env)',
      'MISSING_API_KEY',
    );
  }
  const trimmedApiKey = options.apiKey.trim();
  if (/[\r\n\0\s]/.test(trimmedApiKey)) {
    throw new DigestUploadSecurityError(
      'API key contains forbidden whitespace or control characters',
      'INVALID_API_KEY',
    );
  }

  // INV-2: Hard client-side zero-secret firewall BEFORE any bytes cross the wire
  assertZeroRawSecrets(options.payload, 'digest-upload');

  const serialized = canonicalJson(options.payload);
  assertZeroRawSecrets(serialized, 'digest-upload-serialized');

  // CR-51: Send payload.digestSha256 consistently so header, notice, and payload match
  const digestSha256 = extractEmbeddedDigestSha256(options.payload) ?? sha256Hex(serialized);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;

  let response: Response;
  try {
    response = await fetchFn(validatedUrl.toString(), {
      method: 'POST',
      headers: {
        'content-type': 'application/json; charset=utf-8',
        authorization: `Bearer ${trimmedApiKey}`,
        'user-agent': CLI_USER_AGENT,
        'x-nhi-digest-sha256': digestSha256,
      },
      body: serialized,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new DigestUploadSecurityError(
      scrubOpaqueKey(`Digest upload failed (network/redirect/timeout error): ${rawMsg}`, trimmedApiKey),
      'UPLOAD_NETWORK_ERROR',
    );
  }

  const bodyText = scrubOpaqueKey(await readBoundedText(response, 65_536), trimmedApiKey);
  if (!response.ok) {
    throw new DigestUploadSecurityError(
      scrubOpaqueKey(`Digest upload rejected with HTTP ${response.status}: ${bodyText.slice(0, 240)}`, trimmedApiKey),
      `UPLOAD_HTTP_${response.status}`,
    );
  }

  return {
    status: response.status,
    ok: true,
    bodyText,
    digestSha256,
  };
}
