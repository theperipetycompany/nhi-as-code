/**
 * Read-only, zero-dependency AWS IAM collector using pure WebCrypto AWS SigV4.
 *
 * Calls IAM Query API over signed HTTP POST form body (zero AccessKeyId in URLs):
 * - ListUsers (paginated via IsTruncated/Marker)
 * - ListAccessKeys (paginated via IsTruncated/Marker)
 * - GetAccessKeyLastUsed
 * - ListOpenIDConnectProviders
 * - ListRoles (paginated via IsTruncated/Marker)
 *
 * SECURITY INVARIANTS (INV-2, INV-7, CR-15, CR-17, CR-19, CR-21):
 * - Commercial global IAM (`iam.amazonaws.com`) is ALWAYS signed with `us-east-1`
 *   (`iam.us-gov.amazonaws.com` -> `us-gov-west-1`, `iam.amazonaws.cn` -> `cn-north-1`)
 *   regardless of `AWS_REGION` unless a custom endpoint is explicitly supplied.
 * - Raw AWS Access Key IDs (AKIA/ASIA...) and Secret Access Keys are NEVER placed
 *   in any returned `NhiRecord`, log, URL, or error message.
 * - `analyzeAssumeRolePolicy` filters `Effect === 'Allow'` and flags open GitHub OIDC
 *   trust policies (missing `sub` OR missing `aud: sts.amazonaws.com`) as `wildcard`.
 * - Disabled IAM keys set `credentialStatus: 'disabled'` with `ownerActive: true`.
 */

import { redactSecrets } from '../../../core/src/index.ts';
import type { CredentialStatus, NhiRecord, PrivilegeLevel } from '../../../core/src/index.ts';
import { signAwsSigV4Request } from './aws-sigv4.ts';
import {
  makeResourceFingerprint,
  MAX_PAGINATION_PAGES,
  optionalIsoTimestamp,
  safeIsoTimestamp,
  safeProviderFetch,
  sanitizeDisplayText,
  scrubOpaqueSecrets,
} from './http.ts';
import type { ProviderCollectionResult, ProviderCollectorBaseOptions } from './http.ts';

export interface AwsIamCollectorOptions extends ProviderCollectorBaseOptions {
  readonly accessKeyId?: string;
  readonly secretAccessKey?: string;
  readonly sessionToken?: string;
  readonly region?: string;
  readonly endpoint?: string;
  readonly maxUsers?: number;
  readonly maxRoles?: number;
}

const DEFAULT_IAM_ENDPOINT = 'https://iam.amazonaws.com/';
const IAM_API_VERSION = '2010-05-08';
const MAX_XML_MEMBERS = 500;

/**
 * Resolves the required SigV4 signing region for AWS IAM global partition endpoints (CR-15).
 * Commercial `iam.amazonaws.com` ALWAYS requires `us-east-1` regardless of `AWS_REGION`.
 */
export function resolveIamSigningRegion(
  endpoint: string,
  explicitRegion?: string,
  envRegion?: string,
): string {
  try {
    const host = new URL(endpoint).hostname.toLowerCase().replace(/\.+$/, '');
    if (host === 'iam.amazonaws.com' || host === 'iam-fips.amazonaws.com') {
      return 'us-east-1';
    }
    if (host === 'iam.us-gov.amazonaws.com' || host === 'iam-fips.us-gov.amazonaws.com') {
      return 'us-gov-west-1';
    }
    if (host === 'iam.amazonaws.cn') {
      return 'cn-north-1';
    }
  } catch {
    // Fall through to explicit/default region; URL validation happens in safeProviderFetch
  }
  return explicitRegion ?? envRegion ?? 'us-east-1';
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

/**
 * Linear-time XML element extractor (strictly bounded, immune to ReDoS).
 */
export function extractXmlBlocks(xml: string, tagName: string, maxBlocks = MAX_XML_MEMBERS): string[] {
  const openTag = `<${tagName}>`;
  const closeTag = `</${tagName}>`;
  const blocks: string[] = [];
  let cursor = 0;

  while (cursor < xml.length && blocks.length < maxBlocks) {
    const start = xml.indexOf(openTag, cursor);
    if (start === -1) break;
    const contentStart = start + openTag.length;
    const end = xml.indexOf(closeTag, contentStart);
    if (end === -1) break;
    blocks.push(xml.slice(contentStart, end));
    cursor = end + closeTag.length;
  }

  return blocks;
}

export function extractXmlTagValue(xml: string, tagName: string): string | undefined {
  const openTag = `<${tagName}>`;
  const closeTag = `</${tagName}>`;
  const start = xml.indexOf(openTag);
  if (start === -1) return undefined;
  const contentStart = start + openTag.length;
  const end = xml.indexOf(closeTag, contentStart);
  if (end === -1) return undefined;
  return decodeXmlEntities(xml.slice(contentStart, end).trim());
}

export interface TrustPolicyAnalysis {
  readonly isGitHubOidc: boolean;
  readonly hasWildcardSub: boolean;
  readonly hasStsAud: boolean;
  readonly trustedSubjects: readonly string[];
}

export function analyzeAssumeRolePolicy(encodedPolicy?: string): TrustPolicyAnalysis {
  if (!encodedPolicy) {
    return { isGitHubOidc: false, hasWildcardSub: false, hasStsAud: false, trustedSubjects: [] };
  }
  let decoded = encodedPolicy;
  try {
    decoded = decodeURIComponent(encodedPolicy);
  } catch {
    decoded = encodedPolicy;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return { isGitHubOidc: false, hasWildcardSub: false, hasStsAud: false, trustedSubjects: [] };
  }

  const doc = parsed as { Statement?: unknown };
  const statements = Array.isArray(doc?.Statement)
    ? doc.Statement
    : doc?.Statement && typeof doc.Statement === 'object'
      ? [doc.Statement]
      : [];

  let isGitHubOidc = false;
  let hasWildcardSub = false;
  let anyAllowMissingAud = false;
  let anyAllowMissingSubOrAud = false;
  const subjects: string[] = [];

  for (const stmt of statements) {
    if (!stmt || typeof stmt !== 'object') continue;
    const s = stmt as Record<string, unknown>;
    // CR-19: Only evaluate Allow statements (ignore Deny statements)
    if (String(s['Effect'] ?? '').toLowerCase() !== 'allow') {
      continue;
    }
    const principalStr = JSON.stringify(s['Principal'] ?? '');
    if (!principalStr.includes('token.actions.githubusercontent.com')) {
      continue;
    }

    isGitHubOidc = true;
    let stmtHasSub = false;
    let stmtHasStsAud = false;

    const condition = s['Condition'];
    if (condition && typeof condition === 'object' && !Array.isArray(condition)) {
      for (const [op, condMap] of Object.entries(condition as Record<string, unknown>)) {
        if (!condMap || typeof condMap !== 'object' || Array.isArray(condMap)) continue;
        // SEC-26: Allowlist ONLY exact-equality operators (case-insensitive)
        const opLower = op.toLowerCase();
        const isExactStringEquals =
          opLower === 'stringequals' || opLower === 'stringequalsignorecase';

        for (const [key, val] of Object.entries(condMap as Record<string, unknown>)) {
          const keyLower = key.toLowerCase();
          const vals = Array.isArray(val)
            ? val.map(String)
            : val === undefined || val === null
              ? []
              : [String(val)];

          if (keyLower === 'token.actions.githubusercontent.com:aud') {
            if (isExactStringEquals && vals.length > 0 && vals.every((v) => v === 'sts.amazonaws.com')) {
              stmtHasStsAud = true;
            } else {
              hasWildcardSub = true;
            }
          }
          if (keyLower === 'token.actions.githubusercontent.com:sub') {
            for (const v of vals) {
              subjects.push(v);
            }
            if (isExactStringEquals && vals.length > 0 && vals.every((v) => !v.includes('*') && !v.includes('?'))) {
              stmtHasSub = true;
            } else {
              hasWildcardSub = true;
            }
          }
        }
      }
    }

    // CR-19 & SEC-26: An Allow statement trusting GitHub OIDC without BOTH exact `sub`
    // and exact `aud: sts.amazonaws.com` is wide-open / confused-deputy vulnerable!
    if (!stmtHasStsAud) {
      anyAllowMissingAud = true;
    }
    if (!stmtHasSub || !stmtHasStsAud) {
      anyAllowMissingSubOrAud = true;
    }
  }

  const hasStsAud = isGitHubOidc && !anyAllowMissingAud;
  if (isGitHubOidc && (subjects.length === 0 || !hasStsAud || anyAllowMissingSubOrAud)) {
    hasWildcardSub = true;
  }

  return { isGitHubOidc, hasWildcardSub, hasStsAud, trustedSubjects: subjects };
}

function inferPrivilegeFromName(name: string): PrivilegeLevel {
  const lower = name.toLowerCase();
  if (lower.includes('admin') || lower.includes('root') || lower.includes('poweruser') || lower.includes('super')) {
    return 'admin';
  }
  if (lower.includes('deploy') || lower.includes('ci') || lower.includes('terraform') || lower.includes('write')) {
    return 'write';
  }
  return 'read';
}

export async function collectAwsIamIdentities(
  options: AwsIamCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const accessKeyId = options.accessKeyId ?? env['AWS_ACCESS_KEY_ID'];
  const secretAccessKey = options.secretAccessKey ?? env['AWS_SECRET_ACCESS_KEY'];
  const sessionToken = options.sessionToken ?? env['AWS_SESSION_TOKEN'];

  if (!accessKeyId || !secretAccessKey) {
    return {
      provider: 'aws_iam',
      identities: [],
      warnings: ['aws_iam skipped: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY not set in environment'],
      skipped: true,
    };
  }

  const endpoint = options.endpoint ?? DEFAULT_IAM_ENDPOINT;
  const region = resolveIamSigningRegion(endpoint, options.region, env['AWS_REGION']);
  const nowIso = (options.now ?? new Date()).toISOString();
  const maxUsers = Math.min(options.maxUsers ?? 200, MAX_XML_MEMBERS);
  const maxRoles = Math.min(options.maxRoles ?? 200, MAX_XML_MEMBERS);

  const warnings: string[] = [];
  const identities: NhiRecord[] = [];

  async function iamQuery(params: Readonly<Record<string, string>>): Promise<string> {
    const formParams = new URLSearchParams({
      Version: IAM_API_VERSION,
      ...params,
    });
    const body = formParams.toString();
    // Send IAM Query API parameters in signed POST form body (NEVER in GET query string)
    // so AccessKeyId never appears in URLs, proxy logs, or error diagnostics.
    const url = new URL(endpoint);
    url.search = '';

    const signed = await signAwsSigV4Request({
      method: 'POST',
      url: url.toString(),
      region,
      service: 'iam',
      credentials: { accessKeyId: accessKeyId!, secretAccessKey: secretAccessKey!, sessionToken },
      headers: {
        'content-type': 'application/x-www-form-urlencoded; charset=utf-8',
      },
      body,
      date: options.now,
    });

    const secretsToScrub = [accessKeyId!, secretAccessKey!, ...(sessionToken ? [sessionToken] : [])];
    const res = await safeProviderFetch({
      provider: 'aws_iam',
      url: url.toString(),
      method: 'POST',
      headers: signed.headers,
      body,
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      allowInsecureLocalhost: options.allowInsecureLocalhost,
      fetchImpl: options.fetchImpl,
      secretValuesToScrub: secretsToScrub,
    });

    if (!res.ok) {
      const rawCode = extractXmlTagValue(res.text, 'Code') ?? `HTTP_${res.status}`;
      const rawMsg = extractXmlTagValue(res.text, 'Message') ?? 'IAM API request failed';
      // SEC-32: Scrub opaque session/credential values and bound error body length
      const safeCode = sanitizeDisplayText(scrubOpaqueSecrets(rawCode, secretsToScrub), 64);
      const safeMsg = sanitizeDisplayText(scrubOpaqueSecrets(rawMsg, secretsToScrub), 240);
      throw new Error(`IAM ${params['Action'] ?? 'query'} failed (${safeCode}): ${safeMsg}`);
    }
    return res.text;
  }

  async function paginatedIamMembers(
    action: string,
    extraParams: Readonly<Record<string, string>>,
    maxItemsTotal: number,
  ): Promise<{ blocks: string[]; truncated: boolean }> {
    const blocks: string[] = [];
    const seenCursors = new Set<string>();
    let marker: string | undefined;
    let truncated = false;

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      const remaining = maxItemsTotal - blocks.length;
      if (remaining <= 0) {
        truncated = true;
        break;
      }
      const pageMax = Math.min(100, remaining);
      const xml = await iamQuery({
        Action: action,
        MaxItems: String(pageMax),
        ...extraParams,
        ...(marker ? { Marker: marker } : {}),
      });

      const pageBlocks = extractXmlBlocks(xml, 'member', remaining);
      blocks.push(...pageBlocks);

      const isTruncated = (extractXmlTagValue(xml, 'IsTruncated') ?? '').toLowerCase() === 'true';
      const nextMarker = extractXmlTagValue(xml, 'Marker');
      if (!isTruncated || !nextMarker) {
        break;
      }
      if (seenCursors.has(nextMarker)) {
        warnings.push(`aws_iam ${action} pagination stopped: repeated Marker cursor`);
        break;
      }
      seenCursors.add(nextMarker);
      if (page === MAX_PAGINATION_PAGES - 1 || blocks.length >= maxItemsTotal) {
        truncated = true;
        break;
      }
      marker = nextMarker;
    }

    return { blocks, truncated };
  }

  // 1. Check OIDC Providers
  let hasGitHubOidcProvider = false;
  try {
    const oidcXml = await iamQuery({ Action: 'ListOpenIDConnectProviders' });
    const members = extractXmlBlocks(oidcXml, 'member');
    for (const block of members) {
      const arn = extractXmlTagValue(block, 'Arn') ?? '';
      if (arn.includes('token.actions.githubusercontent.com')) {
        hasGitHubOidcProvider = true;
      }
    }
  } catch (err) {
    warnings.push(redactSecrets(`aws_iam ListOpenIDConnectProviders warning: ${err instanceof Error ? err.message : String(err)}`));
  }

  // 2. List IAM Users (paginated) & their Access Keys + Last Used metadata
  try {
    const usersPage = await paginatedIamMembers('ListUsers', {}, maxUsers);
    if (usersPage.truncated) {
      warnings.push(`aws_iam ListUsers truncated at safety cap (${usersPage.blocks.length} users / ${MAX_PAGINATION_PAGES} pages)`);
    }

    for (const userBlock of usersPage.blocks) {
      const userName = extractXmlTagValue(userBlock, 'UserName');
      if (!userName) continue;
      const userCreated = safeIsoTimestamp(extractXmlTagValue(userBlock, 'CreateDate'), nowIso);

      let keyBlocks: string[];
      try {
        const keysPage = await paginatedIamMembers('ListAccessKeys', { UserName: userName }, 20);
        keyBlocks = keysPage.blocks;
      } catch (err) {
        warnings.push(
          redactSecrets(`aws_iam ListAccessKeys(${userName}) warning: ${err instanceof Error ? err.message : String(err)}`),
        );
        continue;
      }

      for (const keyBlock of keyBlocks) {
        const rawKeyId = extractXmlTagValue(keyBlock, 'AccessKeyId');
        if (!rawKeyId) continue;
        const status = extractXmlTagValue(keyBlock, 'Status') ?? 'Active';
        const credentialStatus: CredentialStatus =
          status.toLowerCase() === 'active' ? 'active' : 'disabled';
        const createdAt = safeIsoTimestamp(extractXmlTagValue(keyBlock, 'CreateDate'), userCreated);

        let lastUsedAt: string | undefined;
        let lastUsedService: string | undefined;
        try {
          const lastUsedXml = await iamQuery({ Action: 'GetAccessKeyLastUsed', AccessKeyId: rawKeyId });
          lastUsedAt = optionalIsoTimestamp(extractXmlTagValue(lastUsedXml, 'LastUsedDate'));
          lastUsedService = extractXmlTagValue(lastUsedXml, 'ServiceName');
        } catch (err) {
          warnings.push(
            redactSecrets(`aws_iam GetAccessKeyLastUsed warning: ${err instanceof Error ? err.message : String(err)}`),
          );
        }

        // INV-2: NEVER store raw AKIA/ASIA access key ID anywhere! Hash via salted HMAC.
        const fingerprintHmac = await makeResourceFingerprint(
          options.orgId,
          'aws_iam',
          `access_key:${userName}:${rawKeyId}`,
          options.fingerprintSalt,
        );
        const safePrefix = `${rawKeyId.slice(0, 4).replace(/[^A-Z0-9]/g, 'X')}****`;
        const safeUser = sanitizeDisplayText(userName, 64);

        identities.push({
          id: `aws-key-${fingerprintHmac.slice(0, 16)}`,
          orgId: options.orgId,
          provider: 'aws_iam',
          kind: 'aws_iam_access_key',
          fingerprintHmac,
          displayLabel: `iam-user/${safeUser}/key-${fingerprintHmac.slice(0, 8)}`,
          keyPrefix: safePrefix,
          ownerHandle: safeUser,
          ownerActive: true,
          credentialStatus,
          isStaticKey: true,
          isShortLived: false,
          privilegeLevel: inferPrivilegeFromName(safeUser),
          scopes: lastUsedService && lastUsedService !== 'N/A' ? [`service:${lastUsedService}`] : ['iam:static-access-key'],
          createdAt,
          ...(lastUsedAt ? { lastUsedAt } : {}),
          metadata: {
            status,
            privilegeInferredFromName: true,
            githubOidcProviderConfigured: hasGitHubOidcProvider,
            ...(lastUsedService && lastUsedService !== 'N/A' ? { lastUsedService } : {}),
          },
        });
      }
    }
  } catch (err) {
    warnings.push(redactSecrets(`aws_iam ListUsers warning: ${err instanceof Error ? err.message : String(err)}`));
  }

  // 3. List IAM Roles (paginated; identify GitHub OIDC federated roles & open/wildcard trust risks)
  try {
    const rolesPage = await paginatedIamMembers('ListRoles', {}, maxRoles);
    if (rolesPage.truncated) {
      warnings.push(`aws_iam ListRoles truncated at safety cap (${rolesPage.blocks.length} roles / ${MAX_PAGINATION_PAGES} pages)`);
    }

    for (const roleBlock of rolesPage.blocks) {
      const roleName = extractXmlTagValue(roleBlock, 'RoleName');
      const arn = extractXmlTagValue(roleBlock, 'Arn') ?? roleName ?? '';
      if (!roleName) continue;
      // Skip AWS service-linked internal roles to keep NHI inventory focused
      if (roleName.startsWith('AWSServiceRoleFor')) continue;

      const createdAt = safeIsoTimestamp(extractXmlTagValue(roleBlock, 'CreateDate'), nowIso);
      const trustPolicy = analyzeAssumeRolePolicy(extractXmlTagValue(roleBlock, 'AssumeRolePolicyDocument'));

      const fingerprintHmac = await makeResourceFingerprint(
        options.orgId,
        'aws_iam',
        `role:${arn}`,
        options.fingerprintSalt,
      );
      const safeRole = sanitizeDisplayText(roleName, 64);
      const privilegeLevel: PrivilegeLevel = trustPolicy.hasWildcardSub
        ? 'wildcard'
        : inferPrivilegeFromName(safeRole);

      identities.push({
        id: `aws-role-${fingerprintHmac.slice(0, 16)}`,
        orgId: options.orgId,
        provider: 'aws_iam',
        kind: trustPolicy.isGitHubOidc ? 'aws_oidc_role' : 'aws_iam_role',
        fingerprintHmac,
        displayLabel: `iam-role/${safeRole}`,
        ownerActive: true,
        credentialStatus: 'active',
        isStaticKey: false,
        isShortLived: true,
        privilegeLevel,
        scopes: trustPolicy.isGitHubOidc
          ? [
              'sts:AssumeRoleWithWebIdentity',
              ...(trustPolicy.trustedSubjects.length > 0
                ? trustPolicy.trustedSubjects.slice(0, 4).map((s) => `sub:${sanitizeDisplayText(s, 64)}`)
                : ['sub:<unrestricted>']),
            ]
          : ['sts:AssumeRole'],
        createdAt,
        metadata: {
          isGitHubOidc: trustPolicy.isGitHubOidc,
          hasWildcardOidcSub: trustPolicy.hasWildcardSub,
          hasStsAudience: trustPolicy.hasStsAud,
          privilegeInferredFromName: !trustPolicy.hasWildcardSub,
        },
      });
    }
  } catch (err) {
    warnings.push(redactSecrets(`aws_iam ListRoles warning: ${err instanceof Error ? err.message : String(err)}`));
  }

  return {
    provider: 'aws_iam',
    identities,
    warnings,
    skipped: false,
  };
}
