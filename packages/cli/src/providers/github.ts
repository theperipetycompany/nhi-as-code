/**
 * Read-only, zero-dependency GitHub REST API NHI collector.
 *
 * Collects metadata ONLY (never secret values, never raw tokens):
 * - Repository deploy keys (`/repos/:owner/:repo/keys`) — paginated
 * - Organization & repository Actions secrets names + updated_at (`/actions/secrets`) — paginated
 * - Fine-grained Personal Access Tokens metadata (`/orgs/:org/personal-access-tokens`) — paginated
 * - GitHub App installations metadata (`/orgs/:org/installations`) — paginated
 * - Enumerates `/orgs/:org/repos` in org-mode so repo secrets & deploy keys are audited too (CR-17)
 * - Detects `ghs_` installation tokens to use `/installation/repositories` instead of `/user/repos` (CR-18)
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

export interface GitHubCollectorOptions extends ProviderCollectorBaseOptions {
  readonly token?: string;
  readonly githubOrg?: string;
  readonly githubRepo?: string; // "owner/repo"
  readonly endpoint?: string;
  readonly maxRepos?: number;
}

const DEFAULT_GITHUB_API = 'https://api.github.com';
const DEFAULT_MAX_REPOS = 50;

interface GhSecretItem {
  readonly name?: string;
  readonly created_at?: string;
  readonly updated_at?: string;
  readonly visibility?: string;
}

interface GhDeployKey {
  readonly id?: number;
  readonly title?: string;
  readonly read_only?: boolean;
  readonly created_at?: string;
  readonly last_used?: string | null;
  readonly verified?: boolean;
}

interface GhFineGrainedPat {
  readonly id?: number;
  readonly owner?: { readonly login?: string };
  readonly repository_selection?: string;
  readonly permissions?: Readonly<Record<string, Readonly<Record<string, string>>>>;
  readonly created_at?: string;
  readonly token_last_used_at?: string | null;
  readonly token_expires_at?: string | null;
  readonly token_expired?: boolean;
}

interface GhInstallation {
  readonly id?: number;
  readonly app_slug?: string;
  readonly repository_selection?: string;
  readonly permissions?: Readonly<Record<string, string>>;
  readonly created_at?: string;
  readonly updated_at?: string;
  readonly suspended_at?: string | null;
}

/**
 * Extracts a safe same-origin, base-path-prefixed `rel="next"` URL from a GitHub RFC 8288 `Link` header (SEC-36).
 */
export function parseNextLinkHeader(
  linkHeader: string | null,
  expectedOrigin: string,
  expectedBasePath = '',
): string | undefined {
  if (!linkHeader || !expectedOrigin) return undefined;
  const normalizedBasePath = expectedBasePath.replace(/\/+$/, '');
  const parts = linkHeader.split(',');
  for (const part of parts) {
    const match = /<([^>]+)>\s*;\s*rel="next"/i.exec(part.trim());
    if (!match?.[1]) continue;
    try {
      const nextUrl = new URL(match[1]);
      if (nextUrl.origin !== expectedOrigin) continue;
      if (
        normalizedBasePath.length > 0 &&
        nextUrl.pathname !== normalizedBasePath &&
        !nextUrl.pathname.startsWith(`${normalizedBasePath}/`)
      ) {
        continue;
      }
      return nextUrl.toString();
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function derivePermissionsPrivilege(
  permissions?: Readonly<Record<string, unknown>>,
  repoSelection?: string,
): { privilege: PrivilegeLevel; scopes: string[] } {
  const scopes: string[] = [];
  let hasAdmin = false;
  let hasWrite = false;

  if (permissions && typeof permissions === 'object') {
    for (const [k, v] of Object.entries(permissions)) {
      if (typeof v === 'string') {
        scopes.push(`${k}:${v}`);
        if (v === 'admin') hasAdmin = true;
        else if (v === 'write') hasWrite = true;
      } else if (v && typeof v === 'object') {
        for (const [subK, subV] of Object.entries(v as Record<string, unknown>)) {
          const valStr = String(subV);
          scopes.push(`${k}.${subK}:${valStr}`);
          if (valStr === 'admin') hasAdmin = true;
          else if (valStr === 'write') hasWrite = true;
        }
      }
    }
  }

  let privilege: PrivilegeLevel = 'read';
  if (hasAdmin && repoSelection === 'all') privilege = 'wildcard';
  else if (hasAdmin) privilege = 'admin';
  else if (hasWrite) privilege = 'write';

  return { privilege, scopes: scopes.slice(0, 16) };
}

export async function collectGitHubIdentities(
  options: GitHubCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const token = options.token ?? env['GITHUB_TOKEN'];
  if (!token) {
    return {
      provider: 'github',
      identities: [],
      warnings: ['github skipped: GITHUB_TOKEN not set in environment'],
      skipped: true,
    };
  }

  const baseUrl = (options.endpoint ?? env['GITHUB_API_URL'] ?? DEFAULT_GITHUB_API).replace(/\/+$/, '');
  const parsedBase = (() => {
    try {
      const u = new URL(baseUrl);
      return { origin: u.origin, basePath: u.pathname.replace(/\/+$/, '') };
    } catch {
      return { origin: '', basePath: '' };
    }
  })();
  const ghOrg = options.githubOrg ?? env['GITHUB_ORG'];
  const ghRepo = options.githubRepo ?? env['GITHUB_REPO'];
  const maxRepos = Math.max(1, Math.min(options.maxRepos ?? DEFAULT_MAX_REPOS, 200));
  const nowIso = (options.now ?? new Date()).toISOString();
  const isInstallationToken = token.startsWith('ghs_');

  const identities: NhiRecord[] = [];
  const warnings: string[] = [];

  async function ghGetUrl<T>(url: string): Promise<{ ok: boolean; status: number; data?: T; nextUrl?: string }> {
    const res = await safeProviderFetch({
      provider: 'github',
      url,
      method: 'GET',
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
      },
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      allowInsecureLocalhost: options.allowInsecureLocalhost,
      fetchImpl: options.fetchImpl,
      secretValuesToScrub: [token!],
    });
    if (!res.ok) {
      return { ok: false, status: res.status };
    }
    return {
      ok: true,
      status: res.status,
      data: parseJsonSafe<T>(res.text, 'github'),
      nextUrl: parseNextLinkHeader(res.headers.get('link'), parsedBase.origin, parsedBase.basePath),
    };
  }

  async function ghPaginate<T, R>(
    initialPath: string,
    extractItems: (data: R) => readonly T[],
    label: string,
    maxItems = 500,
  ): Promise<{ ok: boolean; status: number; items: T[]; truncated: boolean }> {
    const items: T[] = [];
    const seenCursors = new Set<string>();
    let nextUrl: string | undefined = `${baseUrl}${initialPath}`;
    let truncated = false;
    let lastStatus = 200;

    for (let page = 0; page < MAX_PAGINATION_PAGES && nextUrl; page++) {
      if (seenCursors.has(nextUrl)) {
        warnings.push(`github ${label} pagination stopped: repeated Link cursor`);
        break;
      }
      seenCursors.add(nextUrl);

      const res: { ok: boolean; status: number; data?: R; nextUrl?: string } = await ghGetUrl<R>(nextUrl);
      lastStatus = res.status;
      if (!res.ok || res.data === undefined) {
        return { ok: page > 0, status: res.status, items, truncated };
      }
      const pageItems = extractItems(res.data);
      for (const item of pageItems) {
        if (items.length >= maxItems) {
          truncated = true;
          break;
        }
        items.push(item);
      }
      if (truncated) break;
      if (res.nextUrl && page === MAX_PAGINATION_PAGES - 1) {
        truncated = true;
        break;
      }
      nextUrl = res.nextUrl;
    }

    if (truncated) {
      warnings.push(`github ${label} truncated at safety cap (${items.length} items / ${MAX_PAGINATION_PAGES} pages)`);
    }
    return { ok: true, status: lastStatus, items, truncated };
  }

  let encOrg: string | undefined;
  if (ghOrg) {
    try {
      encOrg = encodeSafePathSegment(ghOrg, 'GitHub org');
    } catch (err) {
      warnings.push(redactSecrets(`github invalid org: ${err instanceof Error ? err.message : String(err)}`));
    }
  }

  // 1. Organization-level metadata (Actions secrets names, fine-grained PATs, App installations)
  if (ghOrg && encOrg) {

    // Org Actions secrets (metadata only: name, created_at, updated_at)
    try {
      const secretsRes = await ghPaginate<GhSecretItem, { secrets?: GhSecretItem[] }>(
        `/orgs/${encOrg}/actions/secrets?per_page=100`,
        (d) => (Array.isArray(d?.secrets) ? d.secrets : []),
        `org ${ghOrg} actions secrets`,
      );
      if (secretsRes.ok) {
        for (const s of secretsRes.items) {
          if (!s.name) continue;
          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'github',
            `org_secret:${ghOrg}:${s.name}`,
            options.fingerprintSalt,
          );
          const upper = s.name.toUpperCase();
          const isHighPriv =
            upper.includes('ADMIN') ||
            upper.includes('PAT') ||
            upper.includes('AWS_SECRET') ||
            upper.includes('DEPLOY');
          identities.push({
            id: `gh-org-secret-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'github',
            kind: 'ci_workflow_secret_ref',
            fingerprintHmac,
            displayLabel: `org/${sanitizeDisplayText(ghOrg, 40)}/actions-secret/${sanitizeDisplayText(s.name, 48)}`,
            ownerActive: true,
            credentialStatus: 'active',
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: isHighPriv ? 'admin' : 'write',
            scopes: [`visibility:${s.visibility ?? 'private'}`],
            createdAt: safeIsoTimestamp(s.created_at, nowIso),
            ...(optionalIsoTimestamp(s.updated_at) ? { lastRotatedAt: optionalIsoTimestamp(s.updated_at) } : {}),
            metadata: {
              secretName: sanitizeDisplayText(s.name, 64),
              visibility: s.visibility ?? 'private',
            },
          });
        }
      } else {
        warnings.push(`github org actions secrets returned HTTP ${secretsRes.status} (check org secrets read scope)`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github org secrets warning: ${err instanceof Error ? err.message : String(err)}`));
    }

    // Fine-grained PATs in org (GitHub REST API restricts this endpoint to GitHub App tokens)
    try {
      const patsRes = await ghPaginate<GhFineGrainedPat, GhFineGrainedPat[]>(
        `/orgs/${encOrg}/personal-access-tokens?per_page=100`,
        (d) => (Array.isArray(d) ? d : []),
        `org ${ghOrg} personal-access-tokens`,
      );
      if (patsRes.ok) {
        for (const pat of patsRes.items) {
          if (pat.id === undefined) continue;
          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'github',
            `fg_pat:${ghOrg}:${pat.id}`,
            options.fingerprintSalt,
          );
          const { privilege, scopes } = derivePermissionsPrivilege(pat.permissions, pat.repository_selection);
          const ownerLogin = pat.owner?.login ? sanitizeDisplayText(pat.owner.login, 48) : undefined;
          const credentialStatus: CredentialStatus = pat.token_expired ? 'expired' : 'active';
          identities.push({
            id: `gh-pat-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'github',
            kind: 'github_pat_fine_grained',
            fingerprintHmac,
            displayLabel: `github-pat/${ownerLogin ?? 'unknown'}/#${pat.id}`,
            keyPrefix: 'github_pat_****',
            ...(ownerLogin ? { ownerHandle: ownerLogin } : {}),
            ownerActive: true,
            credentialStatus,
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: privilege,
            scopes: scopes.length > 0 ? scopes : [`repos:${pat.repository_selection ?? 'selected'}`],
            createdAt: safeIsoTimestamp(pat.created_at, nowIso),
            ...(optionalIsoTimestamp(pat.token_last_used_at) ? { lastUsedAt: optionalIsoTimestamp(pat.token_last_used_at) } : {}),
            ...(optionalIsoTimestamp(pat.token_expires_at) ? { expiresAt: optionalIsoTimestamp(pat.token_expires_at) } : {}),
            metadata: {
              repositorySelection: pat.repository_selection ?? 'selected',
              expired: Boolean(pat.token_expired),
            },
          });
        }
      } else if (patsRes.status === 403 && !isInstallationToken) {
        // CR-18: Clear actionable diagnostic for PAT callers on GitHub-App-only endpoint
        warnings.push(
          'github org personal-access-tokens returned HTTP 403: GitHub REST API restricts /orgs/{org}/personal-access-tokens to GitHub App installation tokens (ghs_*) with organization_personal_access_tokens:read; classic/fine-grained PATs cannot list org PATs',
        );
      } else {
        warnings.push(`github org personal-access-tokens returned HTTP ${patsRes.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github org PATs warning: ${err instanceof Error ? err.message : String(err)}`));
    }

    // GitHub App installations in org
    try {
      const instRes = await ghPaginate<GhInstallation, { installations?: GhInstallation[] }>(
        `/orgs/${encOrg}/installations?per_page=100`,
        (d) => (Array.isArray(d?.installations) ? d.installations : []),
        `org ${ghOrg} installations`,
      );
      if (instRes.ok) {
        for (const inst of instRes.items) {
          if (inst.id === undefined) continue;
          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'github',
            `app_inst:${ghOrg}:${inst.id}`,
            options.fingerprintSalt,
          );
          const { privilege, scopes } = derivePermissionsPrivilege(inst.permissions, inst.repository_selection);
          const slug = sanitizeDisplayText(inst.app_slug ?? `app-${inst.id}`, 48);
          const credentialStatus: CredentialStatus = inst.suspended_at ? 'disabled' : 'active';
          const updatedAt = optionalIsoTimestamp(inst.updated_at);
          // CR-53: Do NOT map inst.updated_at (config edit timestamp) to lastUsedAt!
          identities.push({
            id: `gh-app-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'github',
            kind: 'github_app_installation',
            fingerprintHmac,
            displayLabel: `github-app/${slug}`,
            ownerActive: true,
            credentialStatus,
            isStaticKey: false,
            isShortLived: true,
            privilegeLevel: privilege,
            scopes: scopes.length > 0 ? scopes : [`repos:${inst.repository_selection ?? 'selected'}`],
            createdAt: safeIsoTimestamp(inst.created_at, nowIso),
            metadata: {
              appSlug: slug,
              repositorySelection: inst.repository_selection ?? 'selected',
              suspended: Boolean(inst.suspended_at),
              ...(updatedAt ? { configUpdatedAt: updatedAt } : {}),
            },
          });
        }
      } else {
        warnings.push(`github org installations returned HTTP ${instRes.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github org installations warning: ${err instanceof Error ? err.message : String(err)}`));
    }
  }

  // 2. Repository-level deploy keys & Actions secrets metadata
  const targetRepos: string[] = [];
  if (ghRepo && ghRepo.includes('/')) {
    targetRepos.push(ghRepo);
  } else if (ghOrg && encOrg) {
    // CR-17: Enumerate /orgs/{org}/repos in org-mode so repo secrets & deploy keys are NOT skipped!
    try {
      const orgRepos = await ghPaginate<{ full_name?: string; archived?: boolean }, Array<{ full_name?: string; archived?: boolean }>>(
        `/orgs/${encOrg}/repos?per_page=100&sort=updated`,
        (d) => (Array.isArray(d) ? d : []),
        `org ${ghOrg} repos`,
        maxRepos,
      );
      if (orgRepos.ok) {
        for (const r of orgRepos.items) {
          if (r.full_name && r.full_name.includes('/') && !r.archived) {
            targetRepos.push(r.full_name);
          }
        }
      } else {
        warnings.push(`github org repos returned HTTP ${orgRepos.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github org repos warning: ${err instanceof Error ? err.message : String(err)}`));
    }
  } else if (isInstallationToken) {
    // CR-18: GitHub App installation tokens (ghs_*) cannot call /user/repos — use /installation/repositories!
    try {
      const instRepos = await ghPaginate<
        { full_name?: string; archived?: boolean },
        { repositories?: Array<{ full_name?: string; archived?: boolean }> }
      >(
        '/installation/repositories?per_page=100',
        (d) => (Array.isArray(d?.repositories) ? d.repositories : []),
        'installation repositories',
        maxRepos,
      );
      if (instRepos.ok) {
        for (const r of instRepos.items) {
          if (r.full_name && r.full_name.includes('/') && !r.archived) {
            targetRepos.push(r.full_name);
          }
        }
      } else {
        warnings.push(`github /installation/repositories returned HTTP ${instRepos.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github installation repos warning: ${err instanceof Error ? err.message : String(err)}`));
    }
  } else {
    try {
      const userRepos = await ghPaginate<{ full_name?: string; archived?: boolean }, Array<{ full_name?: string; archived?: boolean }>>(
        '/user/repos?per_page=100&sort=updated',
        (d) => (Array.isArray(d) ? d : []),
        'user repos',
        maxRepos,
      );
      if (userRepos.ok) {
        for (const r of userRepos.items) {
          if (r.full_name && r.full_name.includes('/') && !r.archived) {
            targetRepos.push(r.full_name);
          }
        }
      } else {
        warnings.push(`github user repos returned HTTP ${userRepos.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github user repos warning: ${err instanceof Error ? err.message : String(err)}`));
    }
  }

  for (const fullRepo of targetRepos.slice(0, maxRepos)) {
    const parts = fullRepo.split('/');
    if (parts.length !== 2) {
      warnings.push(`github skipped invalid repository slug "${sanitizeDisplayText(fullRepo, 64)}"`);
      continue;
    }
    const owner = parts[0];
    const repo = parts[1];
    if (!owner || !repo) continue;
    let encOwner: string;
    let encRepo: string;
    try {
      encOwner = encodeSafePathSegment(owner, 'GitHub repo owner');
      encRepo = encodeSafePathSegment(repo, 'GitHub repo name');
    } catch (err) {
      warnings.push(
        redactSecrets(`github skipped unsafe repository path: ${err instanceof Error ? err.message : String(err)}`),
      );
      continue;
    }

    // Deploy keys (paginated)
    try {
      const keysRes = await ghPaginate<GhDeployKey, GhDeployKey[]>(
        `/repos/${encOwner}/${encRepo}/keys?per_page=100`,
        (d) => (Array.isArray(d) ? d : []),
        `deploy keys (${fullRepo})`,
      );
      if (keysRes.ok) {
        for (const dk of keysRes.items) {
          if (dk.id === undefined) continue;
          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'github',
            `deploy_key:${fullRepo}:${dk.id}`,
            options.fingerprintSalt,
          );
          const title = sanitizeDisplayText(dk.title ?? `key-${dk.id}`, 48);
          identities.push({
            id: `gh-dk-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'github',
            kind: 'github_deploy_key',
            fingerprintHmac,
            displayLabel: `deploy-key/${sanitizeDisplayText(fullRepo, 40)}/${title}`,
            repository: sanitizeDisplayText(fullRepo, 64),
            ownerActive: true,
            credentialStatus: 'active',
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: dk.read_only ? 'read' : 'write',
            scopes: [dk.read_only ? 'contents:read' : 'contents:write'],
            createdAt: safeIsoTimestamp(dk.created_at, nowIso),
            ...(optionalIsoTimestamp(dk.last_used) ? { lastUsedAt: optionalIsoTimestamp(dk.last_used) } : {}),
            metadata: {
              readOnly: Boolean(dk.read_only),
              verified: Boolean(dk.verified),
            },
          });
        }
      } else {
        warnings.push(`github deploy keys for ${fullRepo} returned HTTP ${keysRes.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github deploy keys warning: ${err instanceof Error ? err.message : String(err)}`));
    }

    // Repo Actions secrets metadata (paginated)
    try {
      const repoSecretsRes = await ghPaginate<GhSecretItem, { secrets?: GhSecretItem[] }>(
        `/repos/${encOwner}/${encRepo}/actions/secrets?per_page=100`,
        (d) => (Array.isArray(d?.secrets) ? d.secrets : []),
        `actions secrets (${fullRepo})`,
      );
      if (repoSecretsRes.ok) {
        for (const s of repoSecretsRes.items) {
          if (!s.name) continue;
          const fingerprintHmac = await makeResourceFingerprint(
            options.orgId,
            'github',
            `repo_secret:${fullRepo}:${s.name}`,
            options.fingerprintSalt,
          );
          const upper = s.name.toUpperCase();
          const isAdminSecret = upper.includes('ADMIN') || upper.includes('AWS_SECRET') || upper.includes('PAT');
          identities.push({
            id: `gh-secret-${fingerprintHmac.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'github',
            kind: 'ci_workflow_secret_ref',
            fingerprintHmac,
            displayLabel: `repo/${sanitizeDisplayText(fullRepo, 40)}/secret/${sanitizeDisplayText(s.name, 48)}`,
            repository: sanitizeDisplayText(fullRepo, 64),
            ownerActive: true,
            credentialStatus: 'active',
            isStaticKey: true,
            isShortLived: false,
            privilegeLevel: isAdminSecret ? 'admin' : 'write',
            scopes: ['actions:secret'],
            createdAt: safeIsoTimestamp(s.created_at, nowIso),
            ...(optionalIsoTimestamp(s.updated_at) ? { lastRotatedAt: optionalIsoTimestamp(s.updated_at) } : {}),
            metadata: {
              secretName: sanitizeDisplayText(s.name, 64),
            },
          });
        }
      } else {
        warnings.push(`github actions secrets for ${fullRepo} returned HTTP ${repoSecretsRes.status}`);
      }
    } catch (err) {
      warnings.push(redactSecrets(`github repo secrets warning: ${err instanceof Error ? err.message : String(err)}`));
    }
  }

  return {
    provider: 'github',
    identities,
    warnings,
    skipped: false,
  };
}
