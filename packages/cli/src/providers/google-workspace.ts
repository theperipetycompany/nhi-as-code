/**
 * Read-only, zero-dependency Google Cloud IAM Service Account Keys &
 * Google Workspace OAuth Token Grant metadata collector.
 *
 * Fixes (CR-14, CR-17, CR-21, CR-53):
 * - When `GOOGLE_CUSTOMER_ID` is set (without `GOOGLE_ADMIN_USER_KEY`), paginates
 *   `GET /admin/directory/v1/users?customer=${encCustomer}` (bounded) and queries
 *   `/admin/directory/v1/users/${encUserKey}/tokens` per user instead of passing
 *   `customerId` as `{userKey}` (which returns HTTP 404 on real Google Directory API).
 * - Paginates GCP `serviceAccounts` and Workspace `users` via `nextPageToken` with truncation warnings.
 * - Emits `kind: 'google_oauth_grant'` for Google Workspace OAuth token grants.
 * - Separates `credentialStatus` (`active` | `disabled` | `expired`) from `ownerActive`.
 * - Stops fabricating `createdAt: nowIso` on SAs and OAuth grants where API omits creation time.
 */

import { redactSecrets, sha256Hex } from '../../../core/src/index.ts';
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

export interface GoogleWorkspaceCollectorOptions extends ProviderCollectorBaseOptions {
  readonly accessToken?: string;
  readonly projectId?: string;
  readonly customerId?: string;
  readonly adminUserKey?: string;
  readonly iamEndpoint?: string;
  readonly adminEndpoint?: string;
  readonly maxServiceAccounts?: number;
  readonly maxWorkspaceUsers?: number;
}

const DEFAULT_GOOGLE_IAM_API = 'https://iam.googleapis.com';
const DEFAULT_GOOGLE_ADMIN_API = 'https://admin.googleapis.com';
const DEFAULT_MAX_SERVICE_ACCOUNTS = 100;
const DEFAULT_MAX_WORKSPACE_USERS = 50;

interface GcpServiceAccount {
  readonly name?: string;
  readonly email?: string;
  readonly displayName?: string;
  readonly disabled?: boolean;
}

interface GcpServiceAccountKey {
  readonly name?: string;
  readonly keyAlgorithm?: string;
  readonly keyOrigin?: string;
  readonly keyType?: string;
  readonly validAfterTime?: string;
  readonly validBeforeTime?: string;
  readonly disabled?: boolean;
}

interface WorkspaceDirectoryUser {
  readonly id?: string;
  readonly primaryEmail?: string;
  readonly suspended?: boolean;
}

interface WorkspaceOAuthToken {
  readonly clientId?: string;
  readonly displayText?: string;
  readonly scopes?: readonly string[];
  readonly anonymous?: boolean;
  readonly nativeApp?: boolean;
  readonly userKey?: string;
}

function inferGoogleSaPrivilege(email: string): PrivilegeLevel {
  const lower = email.toLowerCase();
  if (lower.includes('admin') || lower.includes('owner') || lower.includes('terraform') || lower.includes('org-')) {
    return 'admin';
  }
  if (lower.includes('deploy') || lower.includes('ci') || lower.includes('writer') || lower.includes('builder')) {
    return 'write';
  }
  return 'read';
}

function inferOAuthPrivilege(scopes: readonly string[]): PrivilegeLevel {
  for (const s of scopes) {
    const lower = s.toLowerCase();
    if (lower.includes('admin.directory') || lower.includes('cloud-platform') || lower.endsWith('/mail.google.com/')) {
      return 'admin';
    }
  }
  for (const s of scopes) {
    const lower = s.toLowerCase();
    if (!lower.includes('readonly') && !lower.includes('.read')) {
      return 'write';
    }
  }
  return 'read';
}

export async function collectGoogleWorkspaceIdentities(
  options: GoogleWorkspaceCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const accessToken = options.accessToken ?? env['GOOGLE_ACCESS_TOKEN'];
  const projectId = options.projectId ?? env['GOOGLE_PROJECT_ID'];
  const customerId = options.customerId ?? env['GOOGLE_CUSTOMER_ID'];
  const adminUserKey = options.adminUserKey ?? env['GOOGLE_ADMIN_USER_KEY'];

  if (!accessToken || (!projectId && !customerId && !adminUserKey)) {
    return {
      provider: 'google_workspace',
      identities: [],
      warnings: [
        'google_workspace skipped: set GOOGLE_ACCESS_TOKEN plus GOOGLE_PROJECT_ID (for GCP IAM) and/or GOOGLE_ADMIN_USER_KEY or GOOGLE_CUSTOMER_ID (for Workspace OAuth grants)',
      ],
      skipped: true,
    };
  }

  const iamBase = (options.iamEndpoint ?? DEFAULT_GOOGLE_IAM_API).replace(/\/+$/, '');
  const adminBase = (options.adminEndpoint ?? DEFAULT_GOOGLE_ADMIN_API).replace(/\/+$/, '');
  const nowDate = options.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const maxServiceAccounts = Math.max(1, Math.min(options.maxServiceAccounts ?? DEFAULT_MAX_SERVICE_ACCOUNTS, 500));
  const maxWorkspaceUsers = Math.max(1, Math.min(options.maxWorkspaceUsers ?? DEFAULT_MAX_WORKSPACE_USERS, 200));

  const identities: NhiRecord[] = [];
  const warnings: string[] = [];

  async function googleGet<T>(url: string): Promise<{ ok: boolean; status: number; data?: T }> {
    const res = await safeProviderFetch({
      provider: 'google_workspace',
      url,
      method: 'GET',
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: 'application/json',
      },
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      allowInsecureLocalhost: options.allowInsecureLocalhost,
      fetchImpl: options.fetchImpl,
      secretValuesToScrub: [accessToken!],
    });
    if (!res.ok) return { ok: false, status: res.status };
    return { ok: true, status: res.status, data: parseJsonSafe<T>(res.text, 'google_workspace') };
  }

  // 1. GCP Service Accounts (paginated via nextPageToken) & User-Managed Static Keys
  if (projectId) {
    let encProj: string | undefined;
    try {
      encProj = encodeSafePathSegment(projectId, 'Google Cloud projectId');
    } catch (err) {
      warnings.push(
        redactSecrets(`google_workspace invalid projectId: ${err instanceof Error ? err.message : String(err)}`),
      );
    }

    if (encProj) {
      try {
        const accounts: GcpServiceAccount[] = [];
        const seenSaCursors = new Set<string>();
        let pageToken: string | undefined;
        let truncated = false;

        for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
          const qs = new URLSearchParams({ pageSize: '100' });
          if (pageToken) qs.set('pageToken', pageToken);

          const saRes = await googleGet<{ accounts?: GcpServiceAccount[]; nextPageToken?: string }>(
            `${iamBase}/v1/projects/${encProj}/serviceAccounts?${qs.toString()}`,
          );
          if (!saRes.ok) {
            warnings.push(`google_workspace serviceAccounts returned HTTP ${saRes.status}`);
            break;
          }
          const batch = Array.isArray(saRes.data?.accounts) ? saRes.data.accounts : [];
          for (const sa of batch) {
            if (accounts.length >= maxServiceAccounts) {
              truncated = true;
              break;
            }
            accounts.push(sa);
          }
          if (truncated) break;
          const nextTok = saRes.data?.nextPageToken;
          if (!nextTok) break;
          if (seenSaCursors.has(nextTok)) {
            warnings.push('google_workspace serviceAccounts pagination stopped: repeated nextPageToken cursor');
            break;
          }
          seenSaCursors.add(nextTok);
          if (page === MAX_PAGINATION_PAGES - 1) {
            truncated = true;
            break;
          }
          pageToken = nextTok;
        }

        if (truncated) {
          warnings.push(`google_workspace serviceAccounts truncated at safety cap (${accounts.length} accounts / ${MAX_PAGINATION_PAGES} pages)`);
        }

        for (const sa of accounts) {
          const email = sa.email;
          if (!email) continue;
          let encEmail: string;
          try {
            encEmail = encodeSafePathSegment(email, 'Google service account email');
          } catch (err) {
            warnings.push(
              redactSecrets(`google_workspace skipped unsafe service account path: ${err instanceof Error ? err.message : String(err)}`),
            );
            continue;
          }
          const safeEmail = sanitizeDisplayText(email, 80);

          const saFp = await makeResourceFingerprint(
            options.orgId,
            'google_workspace',
            `sa:${projectId}:${email}`,
            options.fingerprintSalt,
          );

          identities.push({
            id: `gcp-sa-${saFp.slice(0, 16)}`,
            orgId: options.orgId,
            provider: 'google_workspace',
            kind: 'google_service_account',
            fingerprintHmac: saFp,
            displayLabel: `gcp-sa/${safeEmail}`,
            ownerActive: true,
            credentialStatus: sa.disabled ? 'disabled' : 'active',
            isStaticKey: false,
            isShortLived: true,
            privilegeLevel: inferGoogleSaPrivilege(email),
            scopes: [`project:${sanitizeDisplayText(projectId, 48)}`],
            createdAt: '',
            metadata: {
              projectId: sanitizeDisplayText(projectId, 48),
              disabled: Boolean(sa.disabled),
              createdAtUnknown: true,
            },
          });

          try {
            const keysRes = await googleGet<{ keys?: GcpServiceAccountKey[] }>(
              `${iamBase}/v1/projects/${encProj}/serviceAccounts/${encEmail}/keys?keyTypes=USER_MANAGED`,
            );
            if (keysRes.ok && Array.isArray(keysRes.data?.keys)) {
              for (const k of keysRes.data.keys.slice(0, 500)) {
                if (!k.name) continue;
                const keyFp = await makeResourceFingerprint(
                  options.orgId,
                  'google_workspace',
                  `sa_key:${k.name}`,
                  options.fingerprintSalt,
                );
                const validBefore = optionalIsoTimestamp(k.validBeforeTime);
                const isEffectivelyNonExpiring =
                  validBefore !== undefined && validBefore.startsWith('9999-');

                let credentialStatus: CredentialStatus = 'active';
                if (sa.disabled || k.disabled) {
                  credentialStatus = 'disabled';
                } else if (validBefore && !isEffectivelyNonExpiring) {
                  const expMs = Date.parse(validBefore);
                  if (Number.isFinite(expMs) && expMs <= nowMs) {
                    credentialStatus = 'expired';
                  }
                }

                identities.push({
                  id: `gcp-sakey-${keyFp.slice(0, 16)}`,
                  orgId: options.orgId,
                  provider: 'google_workspace',
                  kind: 'google_service_account_key',
                  fingerprintHmac: keyFp,
                  displayLabel: `gcp-sa-key/${safeEmail}/${keyFp.slice(0, 8)}`,
                  ownerActive: true,
                  credentialStatus,
                  isStaticKey: true,
                  isShortLived: false,
                  privilegeLevel: inferGoogleSaPrivilege(email),
                  scopes: [`project:${sanitizeDisplayText(projectId, 48)}`, `keyType:${k.keyType ?? 'USER_MANAGED'}`],
                  createdAt: safeIsoTimestamp(k.validAfterTime, nowIso),
                  ...(validBefore && !isEffectivelyNonExpiring ? { expiresAt: validBefore } : {}),
                  metadata: {
                    projectId: sanitizeDisplayText(projectId, 48),
                    keyAlgorithm: sanitizeDisplayText(k.keyAlgorithm ?? 'KEY_ALG_RSA_2048', 32),
                    keyOrigin: sanitizeDisplayText(k.keyOrigin ?? 'GOOGLE_PROVIDED', 32),
                    disabled: Boolean(k.disabled),
                  },
                });
              }
            } else if (!keysRes.ok) {
              warnings.push(`google_workspace keys for ${safeEmail} returned HTTP ${keysRes.status}`);
            }
          } catch (err) {
            warnings.push(
              redactSecrets(`google_workspace keys error: ${err instanceof Error ? err.message : String(err)}`),
            );
          }
        }
      } catch (err) {
        warnings.push(
          redactSecrets(`google_workspace IAM error: ${err instanceof Error ? err.message : String(err)}`),
        );
      }
    }
  }

  // 2. Google Workspace OAuth Token Grants Metadata (CR-14, CR-17, CR-53)
  if (adminUserKey || customerId) {
    const targetUsers: Array<{ userKey: string; suspended: boolean }> = [];

    if (adminUserKey) {
      targetUsers.push({ userKey: adminUserKey, suspended: false });
    } else if (customerId) {
      // CR-14: Enumerate directory users via `/admin/directory/v1/users?customer=...`
      // NEVER pass `customerId` directly as `{userKey}` (404 on real Directory API!)
      const seenUserCursors = new Set<string>();
      let pageToken: string | undefined;
      let truncated = false;
      try {
        for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
          const qs = new URLSearchParams({
            customer: customerId,
            maxResults: String(Math.min(100, maxWorkspaceUsers)),
          });
          if (pageToken) qs.set('pageToken', pageToken);

          const usersRes = await googleGet<{ users?: WorkspaceDirectoryUser[]; nextPageToken?: string }>(
            `${adminBase}/admin/directory/v1/users?${qs.toString()}`,
          );
          if (!usersRes.ok) {
            warnings.push(`google_workspace Directory users list returned HTTP ${usersRes.status}`);
            break;
          }
          const batch = Array.isArray(usersRes.data?.users) ? usersRes.data.users : [];
          for (const u of batch) {
            const key = u.primaryEmail ?? u.id;
            if (!key) continue;
            if (targetUsers.length >= maxWorkspaceUsers) {
              truncated = true;
              break;
            }
            targetUsers.push({ userKey: key, suspended: Boolean(u.suspended) });
          }
          if (truncated) break;
          const nextTok = usersRes.data?.nextPageToken;
          if (!nextTok) break;
          if (seenUserCursors.has(nextTok)) {
            warnings.push('google_workspace Directory users pagination stopped: repeated nextPageToken cursor');
            break;
          }
          seenUserCursors.add(nextTok);
          if (page === MAX_PAGINATION_PAGES - 1) {
            truncated = true;
            break;
          }
          pageToken = nextTok;
        }
        if (truncated) {
          warnings.push(`google_workspace Directory users truncated at safety cap (${targetUsers.length} users / ${MAX_PAGINATION_PAGES} pages)`);
        }
      } catch (err) {
        warnings.push(
          redactSecrets(`google_workspace Directory users error: ${err instanceof Error ? err.message : String(err)}`),
        );
      }
    }

    for (const target of targetUsers) {
      let userSegment: string;
      try {
        userSegment = encodeSafePathSegment(target.userKey, 'Google Workspace userKey');
      } catch (err) {
        warnings.push(
          redactSecrets(`google_workspace skipped unsafe userKey: ${err instanceof Error ? err.message : String(err)}`),
        );
        continue;
      }
      try {
        const tokRes = await googleGet<{ items?: WorkspaceOAuthToken[] }>(
          `${adminBase}/admin/directory/v1/users/${userSegment}/tokens`,
        );
        if (tokRes.ok && Array.isArray(tokRes.data?.items)) {
          for (const grant of tokRes.data.items.slice(0, 500)) {
            if (!grant.clientId) continue;
            const effectiveUser = grant.userKey ?? target.userKey;
            const grantFp = await makeResourceFingerprint(
              options.orgId,
              'google_workspace',
              `oauth_grant:${effectiveUser}:${grant.clientId}`,
              options.fingerprintSalt,
            );
            const scopes = Array.isArray(grant.scopes)
              ? grant.scopes.map((s) => sanitizeDisplayText(String(s), 80)).slice(0, 12)
              : [];
            const appLabel = sanitizeDisplayText(grant.displayText ?? `oauth-client-${grantFp.slice(0, 8)}`, 64);
            // SEC-10: NEVER place plaintext email PII into ownerHandle; keep email strictly in ownerEmail
            const isEmailUser = effectiveUser.includes('@');
            const safeOwnerHandle = isEmailUser
              ? `email-hash:${sha256Hex(effectiveUser.trim().toLowerCase()).slice(0, 12)}`
              : sanitizeDisplayText(effectiveUser, 64);

            identities.push({
              id: `gws-oauth-${grantFp.slice(0, 16)}`,
              orgId: options.orgId,
              provider: 'google_workspace',
              kind: 'google_oauth_grant',
              fingerprintHmac: grantFp,
              displayLabel: `gws-oauth/${appLabel}`,
              ownerHandle: safeOwnerHandle,
              ...(isEmailUser ? { ownerEmail: sanitizeDisplayText(effectiveUser, 80) } : {}),
              ownerActive: !target.suspended,
              credentialStatus: 'active',
              isStaticKey: false,
              isShortLived: false,
              privilegeLevel: inferOAuthPrivilege(scopes),
              scopes: scopes.length > 0 ? scopes : ['workspace:oauth-grant'],
              createdAt: '',
              metadata: {
                grantType: 'oauth_token',
                anonymous: Boolean(grant.anonymous),
                nativeApp: Boolean(grant.nativeApp),
                createdAtUnknown: true,
              },
            });
          }
        } else if (!tokRes.ok) {
          const safeUserWarn = target.userKey.includes('@')
            ? `email-hash:${sha256Hex(target.userKey.trim().toLowerCase()).slice(0, 12)}`
            : sanitizeDisplayText(target.userKey, 48);
          warnings.push(`google_workspace OAuth tokens for ${safeUserWarn} returned HTTP ${tokRes.status}`);
        }
      } catch (err) {
        warnings.push(
          redactSecrets(`google_workspace OAuth error: ${err instanceof Error ? err.message : String(err)}`),
        );
      }
    }
  }

  return {
    provider: 'google_workspace',
    identities,
    warnings,
    skipped: false,
  };
}
