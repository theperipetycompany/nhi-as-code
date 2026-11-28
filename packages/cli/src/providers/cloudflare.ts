/**
 * Read-only, zero-dependency Cloudflare API Token metadata collector.
 *
 * Calls `/client/v4/user/tokens` and optionally `/client/v4/accounts/:id/tokens`
 * with bounded pagination (`per_page=100&page=...`, max 10 pages).
 *
 * Fixes (CR-17, CR-21, CR-52):
 * - Paginates using `per_page=100` & `page` and warns if safety cap truncates results.
 * - Recursively inspects nested `resources` maps AND detects account-wide `*` grants
 *   (`com.cloudflare.api.account.<id>: "*"`, `com.cloudflare.api.account.*: "*"`, nested zone wildcards).
 * - Maps token lifecycle (`active | disabled | expired`) to `credentialStatus` separately from `ownerActive`.
 * - Stops mapping `modified_on` (metadata edit) to `lastRotatedAt`.
 */

import { redactSecrets } from '../../../core/src/index.ts';
import type { CredentialStatus, NhiRecord, PrivilegeLevel } from '../../../core/src/index.ts';
import {
  encodeSafePathSegment,
  makeResourceFingerprint,
  MAX_PAGINATION_PAGES,
  optionalIsoTimestamp,
  parseJsonSafe,
  safeIsoTimestamp,
  safeProviderFetch,
  sanitizeDisplayText,
  scrubOpaqueSecrets,
} from './http.ts';
import type { ProviderCollectionResult, ProviderCollectorBaseOptions } from './http.ts';

export interface CloudflareCollectorOptions extends ProviderCollectorBaseOptions {
  readonly apiToken?: string;
  readonly accountId?: string;
  readonly endpoint?: string;
}

const DEFAULT_CLOUDFLARE_API = 'https://api.cloudflare.com';

interface CfPermissionGroup {
  readonly id?: string;
  readonly name?: string;
}

interface CfPolicy {
  readonly effect?: string;
  readonly resources?: Readonly<Record<string, unknown>>;
  readonly permission_groups?: readonly CfPermissionGroup[];
}

interface CfTokenItem {
  readonly id?: string;
  readonly name?: string;
  readonly status?: string;
  readonly issued_on?: string;
  readonly modified_on?: string;
  readonly expires_on?: string | null;
  readonly last_used_on?: string | null;
  readonly policies?: readonly CfPolicy[];
}

interface CfApiResponse {
  readonly success?: boolean;
  readonly result?: readonly CfTokenItem[];
  readonly result_info?: {
    readonly page?: number;
    readonly per_page?: number;
    readonly total_pages?: number;
    readonly total_count?: number;
  };
  readonly errors?: ReadonlyArray<{ readonly message?: string }>;
}

function hasWildcardResource(resources: unknown, depth = 0): boolean {
  if (depth > 8 || !resources || typeof resources !== 'object' || Array.isArray(resources)) {
    return false;
  }
  for (const [resKey, resVal] of Object.entries(resources as Record<string, unknown>)) {
    if (resVal === '*') {
      if (
        resKey === '*' ||
        resKey.endsWith('.*') ||
        resKey.includes(':*') ||
        /^com\.cloudflare\.api\.account\.[^.]+$/.test(resKey)
      ) {
        return true;
      }
    } else if (resVal && typeof resVal === 'object' && !Array.isArray(resVal)) {
      if (hasWildcardResource(resVal, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

function classifyCloudflarePolicies(policies?: readonly CfPolicy[]): {
  privilege: PrivilegeLevel;
  scopes: string[];
} {
  const scopes: string[] = [];
  let hasWildcard = false;
  let hasAdmin = false;
  let hasWrite = false;

  if (Array.isArray(policies)) {
    for (const policy of policies) {
      if (policy.effect && policy.effect.toLowerCase() !== 'allow') continue;

      if (hasWildcardResource(policy.resources)) {
        hasWildcard = true;
      }

      if (Array.isArray(policy.permission_groups)) {
        for (const pg of policy.permission_groups) {
          const name = pg.name ?? pg.id;
          if (!name) continue;
          scopes.push(sanitizeDisplayText(name, 48));
          const lower = name.toLowerCase();
          if (lower.includes('admin') || lower.includes('token') || lower.includes('members')) {
            hasAdmin = true;
          } else if (lower.includes('edit') || lower.includes('write')) {
            hasWrite = true;
          }
        }
      }
    }
  }

  let privilege: PrivilegeLevel = 'read';
  if (hasWildcard && (hasAdmin || hasWrite)) privilege = 'wildcard';
  else if (hasAdmin) privilege = 'admin';
  else if (hasWrite) privilege = 'write';

  return { privilege, scopes: [...new Set(scopes)].slice(0, 16) };
}

function mapCloudflareCredentialStatus(status: string): CredentialStatus {
  const lower = status.toLowerCase();
  if (lower === 'active') return 'active';
  if (lower === 'expired') return 'expired';
  return 'disabled';
}

export async function collectCloudflareIdentities(
  options: CloudflareCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const apiToken = options.apiToken ?? env['CLOUDFLARE_API_TOKEN'];
  if (!apiToken) {
    return {
      provider: 'cloudflare',
      identities: [],
      warnings: ['cloudflare skipped: CLOUDFLARE_API_TOKEN not set in environment'],
      skipped: true,
    };
  }

  const baseUrl = (options.endpoint ?? DEFAULT_CLOUDFLARE_API).replace(/\/+$/, '');
  const accountId = options.accountId ?? env['CLOUDFLARE_ACCOUNT_ID'];
  const nowIso = (options.now ?? new Date()).toISOString();

  const identities: NhiRecord[] = [];
  const warnings: string[] = [];
  const seenIds = new Set<string>();

  const paths: string[] = [];
  if (accountId) {
    try {
      const encAccount = encodeSafePathSegment(accountId, 'Cloudflare accountId');
      paths.push(`/client/v4/accounts/${encAccount}/tokens`);
    } catch (err) {
      warnings.push(
        sanitizeDisplayText(
          scrubOpaqueSecrets(
            `cloudflare invalid accountId: ${err instanceof Error ? err.message : String(err)}`,
            [apiToken],
          ),
          240,
        ),
      );
    }
  }
  paths.push('/client/v4/user/tokens');

  for (const apiPath of paths) {
    try {
      let truncated = false;
      const seenCursors = new Set<string>();
      for (let page = 1; page <= MAX_PAGINATION_PAGES; page++) {
        const pageCursor = `${apiPath}:page=${page}`;
        if (seenCursors.has(pageCursor)) {
          break;
        }
        seenCursors.add(pageCursor);

        const res = await safeProviderFetch({
          provider: 'cloudflare',
          url: `${baseUrl}${apiPath}?per_page=100&page=${page}`,
          method: 'GET',
          headers: {
            authorization: `Bearer ${apiToken}`,
            accept: 'application/json',
          },
          timeoutMs: options.timeoutMs,
          maxResponseBytes: options.maxResponseBytes,
          allowInsecureLocalhost: options.allowInsecureLocalhost,
          fetchImpl: options.fetchImpl,
          secretValuesToScrub: [apiToken],
        });

        if (!res.ok) {
          warnings.push(`cloudflare ${apiPath} returned HTTP ${res.status}`);
          break;
        }

        const payload = parseJsonSafe<CfApiResponse>(res.text, 'cloudflare');
        if (!payload.success || !Array.isArray(payload.result)) {
          const rawErrMsg = payload.errors?.[0]?.message ?? 'unsuccessful API response';
          // SEC-32: Scrub opaque API token and bound upstream error message length
          const safeErrMsg = sanitizeDisplayText(scrubOpaqueSecrets(rawErrMsg, [apiToken]), 240);
          warnings.push(`cloudflare ${apiPath} warning: ${safeErrMsg}`);
          break;
        }

        const reportedPage = payload.result_info?.page;
        if (typeof reportedPage === 'number' && Number.isFinite(reportedPage)) {
          const reportedCursor = `reported:${reportedPage}`;
          if (seenCursors.has(reportedCursor)) {
            warnings.push(`cloudflare ${apiPath} pagination stopped: repeated page cursor (${reportedPage})`);
            break;
          }
          seenCursors.add(reportedCursor);
        }

        for (const token of payload.result.slice(0, 500)) {
          if (!token.id || seenIds.has(token.id)) continue;
          seenIds.add(token.id);

          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'cloudflare',
            `token:${token.id}`,
            options.fingerprintSalt,
          );
          const { privilege, scopes } = classifyCloudflarePolicies(token.policies);
          const status = (token.status ?? 'active').toLowerCase();
          const credentialStatus = mapCloudflareCredentialStatus(status);
          const displayName = sanitizeDisplayText(token.name ?? `cf-token-${fingerprintHmac.slice(0, 8)}`, 64);
          const modifiedOn = optionalIsoTimestamp(token.modified_on);

          // CR-52: Do NOT map modified_on (renaming/filter edit) to lastRotatedAt!
          identities.push({
            id: `cf-token-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'cloudflare',
            kind: 'cloudflare_api_token',
            fingerprintHmac,
            displayLabel: `cloudflare-token/${displayName}`,
            ownerActive: true,
            credentialStatus,
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: privilege,
            scopes: scopes.length > 0 ? scopes : ['cloudflare:token'],
            createdAt: safeIsoTimestamp(token.issued_on, nowIso),
            ...(optionalIsoTimestamp(token.last_used_on) ? { lastUsedAt: optionalIsoTimestamp(token.last_used_on) } : {}),
            ...(optionalIsoTimestamp(token.expires_on) ? { expiresAt: optionalIsoTimestamp(token.expires_on) } : {}),
            metadata: {
              status,
              policyCount: Array.isArray(token.policies) ? token.policies.length : 0,
              scopeSource: apiPath.includes('/accounts/') ? 'account' : 'user',
              ...(modifiedOn ? { modifiedOn } : {}),
            },
          });
        }

        if (payload.result.length === 0) {
          break;
        }
        const totalPages = payload.result_info?.total_pages;
        const hasMore =
          typeof totalPages === 'number'
            ? page < totalPages
            : payload.result.length >= 100;
        if (!hasMore) {
          break;
        }
        if (page === MAX_PAGINATION_PAGES) {
          truncated = true;
        }
      }

      if (truncated) {
        warnings.push(`cloudflare ${apiPath} truncated at safety cap (${MAX_PAGINATION_PAGES} pages)`);
      }
    } catch (err) {
      warnings.push(
        sanitizeDisplayText(
          scrubOpaqueSecrets(
            `cloudflare ${apiPath} error: ${err instanceof Error ? err.message : String(err)}`,
            [apiToken],
          ),
          240,
        ),
      );
    }
  }

  return {
    provider: 'cloudflare',
    identities,
    warnings,
    skipped: false,
  };
}
