/**
 * Shared read-only HTTP fetch utilities, bounded response readers,
 * URL safety guards, and metadata fingerprinting helpers for provider collectors.
 *
 * SECURITY INVARIANTS (INV-1, INV-2, INV-7, CR-81, L-05):
 * - Delegates SSRF URL validation, prototype-pollution guards, and streaming byte caps
 *   to shared primitives in `@nhi-as-code/core`.
 * - Enforces strict request timeouts (`AbortSignal.timeout`) and `redirect: 'error'`.
 * - Scrubs all error diagnostics through `redactSecrets()` AND explicitly strips opaque
 *   auth header secrets (`authorization`, `x-api-key`) from network/timeout errors.
 */

import {
  assertNoPrototypePollution,
  fingerprintIdentifier,
  randomHex,
  readBoundedStream,
  redactSecrets,
  validateOutboundUrl,
} from '../../../core/src/index.ts';
import type { NhiRecord, ProviderId } from '../../../core/src/index.ts';

export { assertNoPrototypePollution };

export const DEFAULT_HTTP_TIMEOUT_MS = 15_000;
export const MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB per response
export const MAX_PAGINATION_PAGES = 10;
export const CLI_USER_AGENT = 'nhi-as-code-cli/1.0.0';

export type FetchLike = typeof globalThis.fetch;

export interface ProviderCollectorBaseOptions {
  readonly orgId: string;
  readonly fingerprintSalt?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly allowInsecureLocalhost?: boolean;
  readonly fetchImpl?: FetchLike;
  readonly now?: Date;
}

export interface ProviderCollectionResult {
  readonly provider: ProviderId;
  readonly identities: readonly NhiRecord[];
  readonly warnings: readonly string[];
  readonly skipped: boolean;
}

export class ProviderHttpError extends Error {
  readonly status: number;
  readonly provider: string;

  constructor(provider: string, status: number, message: string) {
    super(redactSecrets(`[${provider}] HTTP ${status}: ${message}`));
    this.name = 'ProviderHttpError';
    this.status = status;
    this.provider = provider;
  }
}

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.+$/, '');
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '[::1]' || lower === '::1';
}

export function validateProviderEndpointUrl(
  rawUrl: string,
  allowInsecureLocalhost = false,
): URL {
  return validateOutboundUrl(rawUrl, { allowInsecureLocalhost });
}

/**
 * Reads a Fetch `Response` body with a hard streaming byte cap using core `readBoundedStream`.
 */
export async function readBoundedText(
  response: Response,
  maxBytes: number = MAX_PROVIDER_RESPONSE_BYTES,
): Promise<string> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await response.body?.cancel();
      } catch {
        // ignore cancel error
      }
      throw new Error(`Upstream response exceeded maximum size (${declared} > ${maxBytes} bytes)`);
    }
  }

  if (!response.body) {
    const text = await response.text();
    const bytes = new TextEncoder().encode(text).byteLength;
    if (bytes > maxBytes) {
      throw new Error(`Upstream response exceeded maximum size (${bytes} > ${maxBytes} bytes)`);
    }
    return text;
  }

  const bytes = await readBoundedStream(response.body, maxBytes);
  return new TextDecoder().decode(bytes);
}

export interface SafeFetchRequest {
  readonly provider: string;
  readonly url: string;
  readonly method?: 'GET' | 'POST';
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly allowInsecureLocalhost?: boolean;
  readonly fetchImpl?: FetchLike;
  /** Optional opaque secrets to scrub explicitly from network errors (L-05). */
  readonly secretValuesToScrub?: readonly string[];
}

export interface SafeFetchResult {
  readonly status: number;
  readonly ok: boolean;
  readonly text: string;
  readonly headers: Headers;
}

export function scrubOpaqueSecrets(text: string, secrets: readonly string[]): string {
  let out = redactSecrets(text);
  for (const raw of secrets) {
    if (!raw || raw.length < 6) continue;
    if (out.includes(raw)) {
      out = out.split(raw).join('[REDACTED:credential]');
    }
  }
  return out;
}

/**
 * Encodes a single REST API path segment safely, rejecting empty strings,
 * `.`, `..`, path separators (`/` or `\`), and control/NUL characters (SEC-36).
 */
export function encodeSafePathSegment(segment: string, label = 'path segment'): string {
  const trimmed = typeof segment === 'string' ? segment.trim() : '';
  if (
    trimmed.length === 0 ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    /[\u0000-\u001F\u007F]/.test(trimmed)
  ) {
    throw new Error(`Invalid ${label}: path traversal or forbidden segment characters rejected`);
  }
  return encodeURIComponent(trimmed);
}

function collectSecretsToScrub(
  headers: Readonly<Record<string, string>>,
  explicit?: readonly string[],
): string[] {
  const list: string[] = [];
  if (explicit) {
    for (const s of explicit) {
      if (s && s.length >= 6) list.push(s);
    }
  }
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === 'authorization' || lower === 'x-api-key' || lower === 'x-amz-security-token') {
      const trimmed = v.trim();
      if (trimmed.length >= 6) list.push(trimmed);
      const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmed);
      if (bearerMatch?.[1] && bearerMatch[1].length >= 6) {
        list.push(bearerMatch[1]);
      }
    }
  }
  return list;
}

/**
 * Performs a bounded, timeout-enforced, redirect-blocking read-only HTTP request.
 * Never logs or exposes credentials (including opaque tokens) in error diagnostics.
 */
export async function safeProviderFetch(req: SafeFetchRequest): Promise<SafeFetchResult> {
  const validated = validateProviderEndpointUrl(req.url, req.allowInsecureLocalhost ?? false);
  const timeoutMs = req.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const maxBytes = req.maxResponseBytes ?? MAX_PROVIDER_RESPONSE_BYTES;
  const fetchFn = req.fetchImpl ?? globalThis.fetch;

  const mergedHeaders: Record<string, string> = {
    'user-agent': CLI_USER_AGENT,
    ...(req.headers ?? {}),
  };

  for (const [hdrKey, hdrVal] of Object.entries(mergedHeaders)) {
    if (/[\r\n\0]/.test(hdrKey) || /[\r\n\0]/.test(hdrVal)) {
      throw new TypeError(
        `[${req.provider}] Refusing outbound request: header "${hdrKey.replace(/[\r\n\0]/g, '')}" contains forbidden control characters`,
      );
    }
  }

  const secretsToScrub = collectSecretsToScrub(mergedHeaders, req.secretValuesToScrub);

  let response: Response;
  try {
    response = await fetchFn(validated.toString(), {
      method: req.method ?? 'GET',
      headers: mergedHeaders,
      body: req.body,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(scrubOpaqueSecrets(`[${req.provider}] Request failed: ${rawMsg}`, secretsToScrub));
  }

  const text = await readBoundedText(response, maxBytes);
  return {
    status: response.status,
    ok: response.ok,
    text,
    headers: response.headers,
  };
}

export function resolveFingerprintSalt(_orgId: string, explicitSalt?: string): string {
  if (explicitSalt && explicitSalt.length >= 8) {
    return explicitSalt;
  }
  // Never fall back to a predictable public constant; use CSPRNG ephemeral salt
  return randomHex(32);
}

export async function makeResourceFingerprint(
  orgId: string,
  provider: ProviderId,
  nativeResourceId: string,
  explicitSalt?: string,
): Promise<string> {
  const salt = resolveFingerprintSalt(orgId, explicitSalt);
  return fingerprintIdentifier(salt, `${provider}:${nativeResourceId}`);
}

export function safeIsoTimestamp(value: unknown, fallbackIso: string): string {
  if (typeof value === 'number' && Number.isFinite(value)) {
    // Handle Unix seconds vs milliseconds
    const ms = value < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    return Number.isFinite(d.getTime()) ? d.toISOString() : fallbackIso;
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return fallbackIso;
}

export function optionalIsoTimestamp(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    return Number.isFinite(d.getTime()) ? d.toISOString() : undefined;
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return undefined;
}

export function sanitizeDisplayText(text: string, maxLen = 96): string {
  const cleaned = redactSecrets(text).replace(/[\u0000-\u001F\u007F]/g, ' ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

export function parseJsonSafe<T>(text: string, provider: string): T {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`[${provider}] Invalid JSON response from upstream API`);
  }
  assertNoPrototypePollution(parsed);
  return parsed as T;
}
