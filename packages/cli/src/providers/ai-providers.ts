/**
 * Read-only, zero-dependency AI Provider NHI collectors (OpenAI & Anthropic Admin APIs).
 *
 * Fixes (CR-17, CR-20, CR-21):
 * - Bounded cursor pagination (`has_more`/`after` for OpenAI; `has_more`/`after_id` for Anthropic)
 *   with explicit truncation warnings.
 * - OpenAI deduplicates `/service_accounts` against seen `owner.service_account.id` from
 *   `/projects/{id}/api_keys`, checks `owner.user.role === 'owner'`, and parses `expires_at`.
 * - Anthropic queries `?status=active&limit=100`, maps non-active statuses to `credentialStatus`
 *   (`archived` | `disabled`) with `ownerActive: true`, and parses `scope.workspace_id` & `expires_at`.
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
} from './http.ts';
import type { ProviderCollectionResult, ProviderCollectorBaseOptions } from './http.ts';

export interface OpenAiCollectorOptions extends ProviderCollectorBaseOptions {
  readonly adminKey?: string;
  readonly endpoint?: string;
  readonly maxProjects?: number;
}

export interface AnthropicCollectorOptions extends ProviderCollectorBaseOptions {
  readonly adminKey?: string;
  readonly endpoint?: string;
}

const DEFAULT_OPENAI_API = 'https://api.openai.com';
const DEFAULT_ANTHROPIC_API = 'https://api.anthropic.com';
const DEFAULT_MAX_OPENAI_PROJECTS = 50;

interface OpenAiListResponse<T> {
  readonly data?: readonly T[];
  readonly has_more?: boolean;
  readonly last_id?: string;
}

interface OpenAiAdminKey {
  readonly id?: string;
  readonly name?: string;
  readonly created_at?: number;
  readonly last_used_at?: number | null;
  readonly expires_at?: number | string | null;
  readonly owner?: {
    readonly id?: string;
    readonly name?: string;
    readonly email?: string;
    readonly role?: string;
  };
}

interface OpenAiProject {
  readonly id?: string;
  readonly name?: string;
  readonly status?: string;
  readonly created_at?: number;
}

interface OpenAiProjectKey {
  readonly id?: string;
  readonly name?: string;
  readonly created_at?: number;
  readonly last_used_at?: number | null;
  readonly expires_at?: number | string | null;
  readonly owner?: {
    readonly type?: string;
    readonly user?: {
      readonly id?: string;
      readonly name?: string;
      readonly email?: string;
      readonly role?: string;
    };
    readonly service_account?: {
      readonly id?: string;
      readonly name?: string;
      readonly role?: string;
    };
  };
}

interface OpenAiServiceAccount {
  readonly id?: string;
  readonly name?: string;
  readonly role?: string;
  readonly created_at?: number;
}

function computeStatusFromExpiry(expiresAt: string | undefined, nowMs: number): CredentialStatus {
  if (!expiresAt) return 'active';
  const expMs = Date.parse(expiresAt);
  if (Number.isFinite(expMs) && expMs <= nowMs) {
    return 'expired';
  }
  return 'active';
}

export async function collectOpenAiIdentities(
  options: OpenAiCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const adminKey = options.adminKey ?? env['OPENAI_ADMIN_KEY'];
  if (!adminKey) {
    return {
      provider: 'openai',
      identities: [],
      warnings: ['openai skipped: OPENAI_ADMIN_KEY not set in environment'],
      skipped: true,
    };
  }

  const baseUrl = (options.endpoint ?? DEFAULT_OPENAI_API).replace(/\/+$/, '');
  const nowDate = options.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const maxProjects = Math.max(1, Math.min(options.maxProjects ?? DEFAULT_MAX_OPENAI_PROJECTS, 200));

  const identities: NhiRecord[] = [];
  const warnings: string[] = [];

  async function openaiPaginate<T extends { readonly id?: string }>(
    basePath: string,
    label: string,
    limitPerPage = 100,
    maxItems = 500,
  ): Promise<{ ok: boolean; status: number; items: T[] }> {
    const items: T[] = [];
    const seenCursors = new Set<string>();
    let after: string | undefined;
    let truncated = false;
    let lastStatus = 200;

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      const qs = new URLSearchParams({ limit: String(limitPerPage) });
      if (after) qs.set('after', after);

      const res = await safeProviderFetch({
        provider: 'openai',
        url: `${baseUrl}${basePath}?${qs.toString()}`,
        method: 'GET',
        headers: {
          authorization: `Bearer ${adminKey}`,
          accept: 'application/json',
        },
        timeoutMs: options.timeoutMs,
        maxResponseBytes: options.maxResponseBytes,
        allowInsecureLocalhost: options.allowInsecureLocalhost,
        fetchImpl: options.fetchImpl,
        secretValuesToScrub: [adminKey!],
      });

      lastStatus = res.status;
      if (!res.ok) {
        return { ok: page > 0, status: res.status, items };
      }

      const parsed = parseJsonSafe<OpenAiListResponse<T>>(res.text, 'openai');
      const pageData = Array.isArray(parsed.data) ? parsed.data : [];
      for (const item of pageData) {
        if (items.length >= maxItems) {
          truncated = true;
          break;
        }
        items.push(item);
      }

      const nextCursor = parsed.last_id ?? pageData[pageData.length - 1]?.id;
      if (truncated) break;
      if (!parsed.has_more || !nextCursor) break;
      if (seenCursors.has(nextCursor)) {
        warnings.push(`openai ${label} pagination stopped: repeated after cursor`);
        break;
      }
      seenCursors.add(nextCursor);
      if (page === MAX_PAGINATION_PAGES - 1) {
        truncated = true;
        break;
      }
      after = nextCursor;
    }

    if (truncated) {
      warnings.push(`openai ${label} truncated at safety cap (${items.length} items / ${MAX_PAGINATION_PAGES} pages)`);
    }
    return { ok: true, status: lastStatus, items };
  }

  // 1. Organization Admin API Keys (paginated)
  try {
    const res = await openaiPaginate<OpenAiAdminKey>('/v1/organization/admin_api_keys', 'admin_api_keys');
    if (res.ok) {
      for (const k of res.items) {
        if (!k.id) continue;
        const fp = await makeResourceFingerprint(
          options.orgId,
          'openai',
          `admin_key:${k.id}`,
          options.fingerprintSalt,
        );
        const label = sanitizeDisplayText(k.name ?? `admin-key-${fp.slice(0, 8)}`, 64);
        const expiresAt = optionalIsoTimestamp(k.expires_at);
        identities.push({
          id: `openai-admin-${fp.slice(0, 16)}`,
          orgId: options.orgId,
          provider: 'openai',
          kind: 'openai_api_key',
          fingerprintHmac: fp,
          displayLabel: `openai-admin-key/${label}`,
          keyPrefix: 'sk-admin-****',
          ...(k.owner?.name ? { ownerHandle: sanitizeDisplayText(k.owner.name, 48) } : {}),
          ...(k.owner?.email ? { ownerEmail: sanitizeDisplayText(k.owner.email, 80) } : {}),
          ownerActive: true,
          credentialStatus: computeStatusFromExpiry(expiresAt, nowMs),
          isStaticKey: true,
          isShortLived: false,
          privilegeLevel: 'admin',
          scopes: ['organization:admin'],
          createdAt: safeIsoTimestamp(k.created_at, nowIso),
          ...(optionalIsoTimestamp(k.last_used_at) ? { lastUsedAt: optionalIsoTimestamp(k.last_used_at) } : {}),
          ...(expiresAt ? { expiresAt } : {}),
          metadata: {
            keyScope: 'organization_admin',
          },
        });
      }
    } else {
      warnings.push(`openai /v1/organization/admin_api_keys returned HTTP ${res.status}`);
    }
  } catch (err) {
    warnings.push(redactSecrets(`openai admin_api_keys error: ${err instanceof Error ? err.message : String(err)}`));
  }

  // 2. Organization Projects -> Project API Keys & Deduplicated Service Accounts (paginated)
  try {
    const projRes = await openaiPaginate<OpenAiProject>(
      '/v1/organization/projects',
      'projects',
      50,
      maxProjects,
    );
    if (projRes.ok) {
      const projects = projRes.items.filter((p) => p.id && p.status !== 'archived').slice(0, maxProjects);
      for (const proj of projects) {
        let encProj: string;
        try {
          encProj = encodeSafePathSegment(proj.id!, 'OpenAI project id');
        } catch (err) {
          warnings.push(
            redactSecrets(`openai skipped unsafe project id: ${err instanceof Error ? err.message : String(err)}`),
          );
          continue;
        }
        const projName = sanitizeDisplayText(proj.name ?? proj.id!, 48);
        const seenServiceAccountIds = new Set<string>();

        // Project API keys
        try {
          const pkRes = await openaiPaginate<OpenAiProjectKey>(
            `/v1/organization/projects/${encProj}/api_keys`,
            `project ${projName} api_keys`,
          );
          if (pkRes.ok) {
            for (const pk of pkRes.items) {
              if (!pk.id) continue;
              const fp = await makeResourceFingerprint(
                options.orgId,
                'openai',
                `project_key:${proj.id}:${pk.id}`,
                options.fingerprintSalt,
              );
              const isSvc = pk.owner?.type === 'service_account';
              if (isSvc && pk.owner?.service_account?.id) {
                seenServiceAccountIds.add(pk.owner.service_account.id);
              }
              const ownerName = isSvc ? pk.owner?.service_account?.name : pk.owner?.user?.name;
              const ownerEmail = pk.owner?.user?.email;
              const expiresAt = optionalIsoTimestamp(pk.expires_at);
              // CR-20: Check BOTH service_account.role and user.role for 'owner' privilege!
              const isOwnerRole =
                pk.owner?.service_account?.role === 'owner' ||
                pk.owner?.user?.role === 'owner';
              const privilege: PrivilegeLevel = isOwnerRole ? 'admin' : 'write';

              identities.push({
                id: `openai-key-${fp.slice(0, 16)}`,
                orgId: options.orgId,
                provider: 'openai',
                kind: isSvc ? 'openai_service_account' : 'openai_api_key',
                fingerprintHmac: fp,
                displayLabel: `openai/${projName}/${sanitizeDisplayText(pk.name ?? fp.slice(0, 8), 40)}`,
                keyPrefix: isSvc ? 'sk-svcacct-****' : 'sk-proj-****',
                ...(ownerName ? { ownerHandle: sanitizeDisplayText(ownerName, 48) } : {}),
                ...(ownerEmail ? { ownerEmail: sanitizeDisplayText(ownerEmail, 80) } : {}),
                ownerActive: true,
                credentialStatus: computeStatusFromExpiry(expiresAt, nowMs),
                isStaticKey: true,
                isShortLived: false,
                privilegeLevel: privilege,
                scopes: [`project:${projName}`],
                createdAt: safeIsoTimestamp(pk.created_at, nowIso),
                ...(optionalIsoTimestamp(pk.last_used_at) ? { lastUsedAt: optionalIsoTimestamp(pk.last_used_at) } : {}),
                ...(expiresAt ? { expiresAt } : {}),
                metadata: {
                  projectName: projName,
                  ownerType: pk.owner?.type ?? 'user',
                },
              });
            }
          }
        } catch (err) {
          warnings.push(redactSecrets(`openai project ${projName} api_keys error: ${err instanceof Error ? err.message : String(err)}`));
        }

        // Project service accounts — deduplicated against seen `owner.service_account.id` (CR-20)
        try {
          const saRes = await openaiPaginate<OpenAiServiceAccount>(
            `/v1/organization/projects/${encProj}/service_accounts`,
            `project ${projName} service_accounts`,
          );
          if (saRes.ok) {
            for (const sa of saRes.items) {
              if (!sa.id || seenServiceAccountIds.has(sa.id)) continue;
              seenServiceAccountIds.add(sa.id);
              const fp = await makeResourceFingerprint(
                options.orgId,
                'openai',
                `service_account:${proj.id}:${sa.id}`,
                options.fingerprintSalt,
              );
              identities.push({
                id: `openai-sa-${fp.slice(0, 16)}`,
                orgId: options.orgId,
                provider: 'openai',
                kind: 'openai_service_account',
                fingerprintHmac: fp,
                displayLabel: `openai-sa/${projName}/${sanitizeDisplayText(sa.name ?? sa.id, 40)}`,
                ownerActive: true,
                credentialStatus: 'active',
                isStaticKey: false,
                isShortLived: false,
                privilegeLevel: sa.role === 'owner' ? 'admin' : 'write',
                scopes: [`project:${projName}`, `role:${sa.role ?? 'member'}`],
                createdAt: safeIsoTimestamp(sa.created_at, nowIso),
                metadata: {
                  projectName: projName,
                  role: sa.role ?? 'member',
                },
              });
            }
          }
        } catch {
          // Optional endpoint; skip quietly if unavailable
        }
      }
    } else {
      warnings.push(`openai /v1/organization/projects returned HTTP ${projRes.status}`);
    }
  } catch (err) {
    warnings.push(redactSecrets(`openai projects error: ${err instanceof Error ? err.message : String(err)}`));
  }

  return {
    provider: 'openai',
    identities,
    warnings,
    skipped: false,
  };
}

interface AnthropicApiKeyItem {
  readonly id?: string;
  readonly name?: string;
  readonly status?: string;
  readonly created_at?: string;
  readonly expires_at?: string | null;
  readonly created_by?: { readonly id?: string; readonly type?: string };
  readonly workspace_id?: string | null;
  readonly scope?: { readonly workspace_id?: string | null };
}

interface AnthropicListResponse {
  readonly data?: readonly AnthropicApiKeyItem[];
  readonly has_more?: boolean;
  readonly last_id?: string;
}

function mapAnthropicCredentialStatus(status: string, expiresAt: string | undefined, nowMs: number): CredentialStatus {
  const lower = status.toLowerCase();
  if (lower === 'archived') return 'archived';
  if (lower === 'inactive' || lower === 'disabled') return 'disabled';
  if (lower === 'expired') return 'expired';
  return computeStatusFromExpiry(expiresAt, nowMs);
}

export async function collectAnthropicIdentities(
  options: AnthropicCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const adminKey = options.adminKey ?? env['ANTHROPIC_ADMIN_KEY'];
  if (!adminKey) {
    return {
      provider: 'anthropic',
      identities: [],
      warnings: ['anthropic skipped: ANTHROPIC_ADMIN_KEY not set in environment'],
      skipped: true,
    };
  }

  const baseUrl = (options.endpoint ?? DEFAULT_ANTHROPIC_API).replace(/\/+$/, '');
  const nowDate = options.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const identities: NhiRecord[] = [];
  const warnings: string[] = [];
  const seenIds = new Set<string>();

  try {
    let afterId: string | undefined;
    let truncated = false;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      // CR-20: Filter active keys via `?status=active` and paginate via `after_id`
      const qs = new URLSearchParams({ status: 'active', limit: '100' });
      if (afterId) qs.set('after_id', afterId);

      const res = await safeProviderFetch({
        provider: 'anthropic',
        url: `${baseUrl}/v1/organizations/api_keys?${qs.toString()}`,
        method: 'GET',
        headers: {
          'x-api-key': adminKey,
          'anthropic-version': '2023-06-01',
          accept: 'application/json',
        },
        timeoutMs: options.timeoutMs,
        maxResponseBytes: options.maxResponseBytes,
        allowInsecureLocalhost: options.allowInsecureLocalhost,
        fetchImpl: options.fetchImpl,
        secretValuesToScrub: [adminKey],
      });

      if (!res.ok) {
        warnings.push(`anthropic /v1/organizations/api_keys returned HTTP ${res.status}`);
        break;
      }

      const payload = parseJsonSafe<AnthropicListResponse>(res.text, 'anthropic');
      const items = Array.isArray(payload.data) ? payload.data : [];

      for (const item of items) {
        if (!item.id || seenIds.has(item.id)) continue;
        seenIds.add(item.id);

        const fp = await makeResourceFingerprint(
          options.orgId,
          'anthropic',
          `api_key:${item.id}`,
          options.fingerprintSalt,
        );
        const status = (item.status ?? 'active').toLowerCase();
        const expiresAt = optionalIsoTimestamp(item.expires_at);
        const credentialStatus = mapAnthropicCredentialStatus(status, expiresAt, nowMs);
        const label = sanitizeDisplayText(item.name ?? `anthropic-key-${fp.slice(0, 8)}`, 64);
        // CR-20: Parse both `item.scope?.workspace_id` and `item.workspace_id`
        const workspaceId = item.scope?.workspace_id ?? item.workspace_id ?? undefined;
        const isWorkspaceScoped = Boolean(workspaceId);

        identities.push({
          id: `anthropic-key-${fp.slice(0, 16)}`,
          orgId: options.orgId,
          provider: 'anthropic',
          kind: 'anthropic_api_key',
          fingerprintHmac: fp,
          displayLabel: `anthropic-key/${label}`,
          keyPrefix: 'sk-ant-****',
          ...(item.created_by?.id ? { ownerHandle: sanitizeDisplayText(item.created_by.id, 48) } : {}),
          ownerActive: true,
          credentialStatus,
          isStaticKey: true,
          isShortLived: false,
          privilegeLevel: isWorkspaceScoped ? 'write' : 'admin',
          scopes: isWorkspaceScoped
            ? [`workspace:${sanitizeDisplayText(workspaceId!, 32)}`]
            : ['organization:default'],
          createdAt: safeIsoTimestamp(item.created_at, nowIso),
          ...(expiresAt ? { expiresAt } : {}),
          metadata: {
            status,
            workspaceScoped: isWorkspaceScoped,
          },
        });
      }

      const nextCursor = payload.last_id ?? items[items.length - 1]?.id;
      if (!payload.has_more || !nextCursor) {
        break;
      }
      if (seenCursors.has(nextCursor)) {
        warnings.push('anthropic api_keys pagination stopped: repeated after_id cursor');
        break;
      }
      seenCursors.add(nextCursor);
      if (page === MAX_PAGINATION_PAGES - 1) {
        truncated = true;
        break;
      }
      afterId = nextCursor;
    }

    if (truncated) {
      warnings.push(`anthropic api_keys truncated at safety cap (${identities.length} keys / ${MAX_PAGINATION_PAGES} pages)`);
    }
  } catch (err) {
    warnings.push(redactSecrets(`anthropic api_keys error: ${err instanceof Error ? err.message : String(err)}`));
  }

  return {
    provider: 'anthropic',
    identities,
    warnings,
    skipped: false,
  };
}
