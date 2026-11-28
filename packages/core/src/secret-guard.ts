/**
 * Zero-Secret Exfiltration Firewall & ReDoS-Proof Credential Detector/Redactor.
 *
 * SECURITY DESIGN:
 * 1. Every regular expression is strictly linear-time (no nested quantifiers,
 *    no unbounded backtracking alternations) and verified against 150KB+ pathological inputs.
 * 2. Span deduplication uses O(K log K) sort + linear sweep (zero O(K^2) loops) and
 *    respects `maxDetections` stop budgets to stay well under Cloudflare Workers CPU caps (CR-08).
 * 3. Forbidden secret field checks run BEFORE `typeof value === 'string'` so structured
 *    secret objects like `{ privateKeyJwk: { kty, crv, x, d } }` and short passwords (<8 chars)
 *    are ALWAYS rejected and redacted (CR-09).
 * 4. Fail-closed limits: `assertZeroRawSecrets` throws `SecretScanLimitError` (HTTP 413)
 *    if any string exceeds `maxStringLength` (2 MiB default), nesting exceeds `maxDepth`,
 *    or object graph exceeds `maxNodes` — preventing silent truncation bypasses.
 * 5. `SecretDetection.preview` and error messages NEVER echo raw secret material or
 *    smuggled object keys.
 */

import type { ProviderId } from './types.ts';

export interface SecretDetection {
  readonly ruleId: string;
  readonly provider: ProviderId | 'generic';
  readonly path: string;
  readonly length: number;
  readonly preview: string;
}

export interface SecretScanOptions {
  readonly maxDepth?: number;
  readonly maxNodes?: number;
  readonly maxStringLength?: number;
  readonly maxDetections?: number;
  /** When true (default in `assertZeroRawSecrets`), exceeding scan limits throws `SecretScanLimitError` instead of truncating. */
  readonly strictLimits?: boolean;
}

const DEFAULT_SCAN_OPTIONS: Required<SecretScanOptions> = {
  maxDepth: 32,
  maxNodes: 50_000,
  maxStringLength: 2_097_152, // 2 MiB — matches wrangler.toml MAX_PAYLOAD_BYTES
  maxDetections: 100,
  strictLimits: false,
};

export class RawSecretDetectedError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly detections: readonly SecretDetection[];

  constructor(detections: readonly SecretDetection[], context?: string) {
    const summary = detections
      .slice(0, 5)
      .map((d) => `${d.ruleId} at ${d.path}`)
      .join(', ');
    const prefix = context ? `${context}: ` : '';
    super(
      `${prefix}Raw secret material detected and rejected (${detections.length} match${detections.length === 1 ? '' : 'es'}: ${summary})`,
    );
    this.name = 'RawSecretDetectedError';
    this.statusCode = 422;
    this.code = 'RAW_SECRET_REJECTED';
    this.detections = detections;
  }
}

export class SecretScanLimitError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly limitKind: 'maxStringLength' | 'maxDepth' | 'maxNodes';
  readonly path: string;

  constructor(limitKind: 'maxStringLength' | 'maxDepth' | 'maxNodes', path: string, limit: number) {
    super(`Zero-secret firewall fail-closed: payload exceeded ${limitKind} (${limit}) at ${path}`);
    this.name = 'SecretScanLimitError';
    this.statusCode = 413;
    this.code = 'SECRET_SCAN_LIMIT_EXCEEDED';
    this.limitKind = limitKind;
    this.path = path;
  }
}

interface SecretRule {
  readonly ruleId: string;
  readonly provider: ProviderId | 'generic';
  /** Must be strictly linear-time and have the `g` flag (no nested quantifiers). */
  readonly pattern: RegExp;
  /** Safe prefix length to expose in preview (never exposes full secret). */
  readonly safePrefixLen: number;
  /** Capture group index containing strictly the secret token (never surrounding separator). */
  readonly secretGroup?: number;
  /** Optional linear-time post-filter to suppress false positives (e.g., pure-hex IDs). */
  readonly filter?: (matchedSecret: string) => boolean;
}

function isMixedCaseAlnumSecret(token: string): boolean {
  // Reject pure hex strings (e.g., sk-0123456789abcdef...) and require mixed case + digit
  const body = token.startsWith('sk-') ? token.slice(3) : token;
  if (/^[0-9a-fA-F]+$/.test(body)) return false;
  return /[a-z]/.test(body) && /[A-Z]/.test(body) && /[0-9]/.test(body);
}

/**
 * Ordered from most specific prefix to more general patterns so redaction
 * tags tokens with their most accurate provider rule.
 * Uses `(?:^|[^A-Za-z0-9])` boundaries instead of `\b` so underscore-adjacent
 * strings like `prefix_AKIA...` or `my_ghp_...` cannot bypass detection.
 * Every regex uses bounded quantifiers and disjoint character classes — O(n) worst-case.
 */
const SECRET_RULES: readonly SecretRule[] = [
  // PEM Private Key & PGP Private Key Block headers (aligned with redactPemBlocks — SEC-05)
  {
    ruleId: 'pem_private_key',
    provider: 'generic',
    pattern: /-----BEGIN (?:[A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/gi,
    safePrefixLen: 15,
  },
  // NHI-as-Code own API keys (nhi_live_ / nhi_test_)
  {
    ruleId: 'nhi_api_key',
    provider: 'generic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(nhi_(?:live|test)_[A-Za-z0-9_-]{16,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 9,
    secretGroup: 1,
  },
  // GitHub fine-grained PAT
  {
    ruleId: 'github_pat_fine_grained',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g,
    safePrefixLen: 11,
    secretGroup: 1,
  },
  // GitHub classic & app/OAuth tokens
  {
    ruleId: 'github_pat_classic',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(ghp_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'github_oauth_token',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(gho_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'github_user_token',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(ghu_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'github_server_token',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(ghs_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'github_refresh_token',
    provider: 'github',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(ghr_[A-Za-z0-9]{20,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  // AWS IAM Access Key IDs — strictly credential prefixes AKIA (long-lived) & ASIA (STS) (CR-41)
  {
    ruleId: 'aws_access_key_id',
    provider: 'aws_iam',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  // AWS 40-char secret access key assignment (supports hyphen/underscore & JSON-escaped separators — SEC-07)
  {
    ruleId: 'aws_secret_access_key',
    provider: 'aws_iam',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(?:aws[-_]?secret[-_]?(?:access[-_]?)?key|secret[-_]?access[-_]?key|secretaccesskey)[\s:=\x22\x27\\]{1,12}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    safePrefixLen: 0,
    secretGroup: 1,
  },
  // Stripe keys & Standard Webhooks (Stripe + Polar) signing secrets
  {
    ruleId: 'stripe_secret_key_live',
    provider: 'stripe',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk_live_[A-Za-z0-9]{16,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'stripe_secret_key_test',
    provider: 'stripe',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk_test_[A-Za-z0-9]{16,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'stripe_restricted_key_live',
    provider: 'stripe',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(rk_live_[A-Za-z0-9]{16,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'stripe_restricted_key_test',
    provider: 'stripe',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(rk_test_[A-Za-z0-9]{16,255})(?![A-Za-z0-9])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  // Standard Webhooks secret (Stripe & Polar whsec_<base64/url>) (CR-42)
  {
    ruleId: 'stripe_webhook_secret',
    provider: 'stripe',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(whsec_[A-Za-z0-9+/=_-]{16,255})(?![A-Za-z0-9+/=_-])/g,
    safePrefixLen: 6,
    secretGroup: 1,
  },
  // Anthropic API keys (must precede legacy OpenAI sk-)
  {
    ruleId: 'anthropic_api_key',
    provider: 'anthropic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 7,
    secretGroup: 1,
  },
  // OpenAI scoped keys
  {
    ruleId: 'openai_project_key',
    provider: 'openai',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-proj-[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 8,
    secretGroup: 1,
  },
  {
    ruleId: 'openai_service_account_key',
    provider: 'openai',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-svcacct-[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 11,
    secretGroup: 1,
  },
  {
    ruleId: 'openai_admin_key',
    provider: 'openai',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-admin-[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 9,
    secretGroup: 1,
  },
  // OpenAI legacy keys: T3BlbkFJ marker OR strict 48-char mixed-case alphanumeric (CR-41)
  {
    ruleId: 'openai_legacy_key',
    provider: 'openai',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})(?![A-Za-z0-9])/g,
    safePrefixLen: 3,
    secretGroup: 1,
  },
  {
    ruleId: 'openai_legacy_key',
    provider: 'openai',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(sk-[A-Za-z0-9]{48})(?![A-Za-z0-9])/g,
    safePrefixLen: 3,
    secretGroup: 1,
    filter: isMixedCaseAlnumSecret,
  },
  // Google API keys & OAuth2 access tokens
  {
    ruleId: 'google_api_key',
    provider: 'google_workspace',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'google_oauth_token',
    provider: 'google_workspace',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(ya29\.[A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 5,
    secretGroup: 1,
  },
  // npm / PyPI / Slack tokens
  {
    ruleId: 'npm_access_token',
    provider: 'ci_workflow',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])/g,
    safePrefixLen: 4,
    secretGroup: 1,
  },
  {
    ruleId: 'pypi_api_token',
    provider: 'ci_workflow',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(pypi-AgEI[A-Za-z0-9_-]{50,255})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 9,
    secretGroup: 1,
  },
  {
    ruleId: 'slack_token',
    provider: 'generic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(xox[baprs]-[A-Za-z0-9-]{10,255})(?![A-Za-z0-9-])/g,
    safePrefixLen: 5,
    secretGroup: 1,
  },
  // Cloudflare API token assignment (bounded separator {1,12} including JSON-escaped `\` — SEC-07)
  {
    ruleId: 'cloudflare_api_token',
    provider: 'cloudflare',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(?:cloudflare[-_]?api[-_]?token|cf[-_]?api[-_]?token|cf[-_]?token|cloudflare[-_]?token)[\s:=\x22\x27\\]{1,12}([A-Za-z0-9_-]{32,64})(?![A-Za-z0-9_-])/gi,
    safePrefixLen: 0,
    secretGroup: 1,
  },
  // Bearer JWTs (raised bounds: payload <=8192, sig <=1024 for RSA-4096 & large OIDC JWTs — CR-42)
  {
    ruleId: 'bearer_jwt',
    provider: 'generic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(Bearer[ \t]{1,4}eyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{8,1024})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 10,
    secretGroup: 1,
  },
  // Opaque HTTP Authorization: Bearer/Basic/Token header (no rejecting lookahead; detects >512/1024-char tokens — SEC-07)
  {
    ruleId: 'authorization_header_credential',
    provider: 'generic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])Authorization[ \t]{0,4}:[ \t]{0,4}(?:Bearer|Basic|Token)[ \t]{1,4}([A-Za-z0-9._~+/=-]{16,8192})/gi,
    safePrefixLen: 0,
    secretGroup: 1,
  },
  // Standalone 3-segment JWT (base64url JSON header starting with eyJ)
  {
    ruleId: 'raw_jwt',
    provider: 'generic',
    pattern: /(?:^|\\[nrt]|%[0-9A-Fa-f]{2}|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,8192}\.[A-Za-z0-9_-]{16,1024})(?![A-Za-z0-9_-])/g,
    safePrefixLen: 6,
    secretGroup: 1,
  },
];

/**
 * Normalized (lowercase, stripped of `-`, `_`, whitespace) object property names
 * that must NEVER carry raw credential strings OR credential objects (e.g. privateKeyJwk).
 * Note: generic `'authorization'` is intentionally excluded here (CR-41) and handled via
 * explicit auth-scheme detection (`Bearer`/`Basic`/`Token`) to prevent metadata false positives.
 */
const FORBIDDEN_SECRET_FIELD_NAMES = new Set<string>([
  'rawsecret',
  'secretvalue',
  'privatekey',
  'privatekeypem',
  'privatekeyjwk',
  'awssecretaccesskey',
  'secretaccesskey',
  'cloudflareapitoken',
  'cfapitoken',
  'cftoken',
  'cloudflaretoken',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'apikey',
  'xapikey',
  'bearertoken',
  'password',
  'passwd',
  'ghpat',
  'githubpat',
  'githubtoken',
  'stripesecretkey',
  'openaiapikey',
  'anthropicapikey',
  'webhooksecret',
  'npmtoken',
  'pypitoken',
  'slacktoken',
]);

const AUTH_SCHEME_VALUE_RE = /^[ \t]*(?:Bearer|Basic|Token)[ \t]{1,4}[A-Za-z0-9._~+/=-]{8,8192}[ \t]*$/i;

function normalizeFieldName(key: string): string {
  return key.toLowerCase().replace(/[-_.\s/]+/g, '');
}

const ALLOWED_REDACTED_RULE_IDS = new Set<string>([
  ...SECRET_RULES.map((r) => r.ruleId),
  'forbidden_secret_field',
  'authorization_header_credential',
  'max_depth',
  'max_nodes',
  'cycle',
  'pem_private_key',
  'pgp_private_key',
  'jwk_private_key',
  'credential',
  'api_key',
]);

const GITHUB_SECRET_REF_RE = /^\$\{\{[ \t]*secrets\.[A-Za-z0-9_]{1,80}[ \t]*\}\}$/;
const ENV_VAR_REF_RE = /^\$(?:[A-Z_][A-Z0-9_]{0,79}|\{[A-Z_][A-Z0-9_]{0,79}\})$/;

function isAllowlistedRedactedMarker(trimmed: string): boolean {
  if (trimmed === '[REDACTED]') return true;
  if (trimmed.startsWith('[REDACTED:') && trimmed.endsWith(']')) {
    const tag = trimmed.slice('[REDACTED:'.length, -1);
    return ALLOWED_REDACTED_RULE_IDS.has(tag);
  }
  return false;
}

function isSafeReferenceOrRedacted(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (isAllowlistedRedactedMarker(trimmed)) return true;
  if (GITHUB_SECRET_REF_RE.test(trimmed)) return true;
  if (ENV_VAR_REF_RE.test(trimmed)) return true;
  if (/^redacted$/i.test(trimmed)) return true;
  return false;
}

const JWK_PRIVATE_KEY_TYPES = new Set<string>(['OKP', 'RSA', 'EC', 'oct']);

function isJwkPrivateKeyObject(value: unknown): boolean {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  const rec = value as Record<string, unknown>;
  if (typeof rec['kty'] !== 'string' || !JWK_PRIVATE_KEY_TYPES.has(rec['kty'])) {
    return false;
  }
  const dVal = rec['d'];
  const kVal = rec['k'];
  const hasSecretD =
    typeof dVal === 'string' && dVal.trim().length > 0 && !isSafeReferenceOrRedacted(dVal);
  const hasSecretK =
    typeof kVal === 'string' && kVal.trim().length > 0 && !isSafeReferenceOrRedacted(kVal);
  return hasSecretD || hasSecretK;
}

function makeSafePreview(matched: string, safePrefixLen: number): string {
  if (safePrefixLen <= 0) {
    return '***[redacted]';
  }
  const safePrefix = matched.slice(0, Math.min(safePrefixLen, matched.length));
  return `${safePrefix}***[redacted]`;
}

interface MatchSpan {
  readonly start: number;
  readonly end: number;
  readonly priority: number;
  readonly ruleId: string;
  readonly provider: ProviderId | 'generic';
  readonly matched: string;
  readonly safePrefixLen: number;
}

/**
 * O(K log K) span finder with linear interval deduplication and optional `maxMatches`
 * stop budget to eliminate O(K^2) CPU DoS under Workers CPU limits (CR-08).
 */
function findStringSecretSpans(
  text: string,
  maxLength: number,
  maxMatches: number = Number.POSITIVE_INFINITY,
): MatchSpan[] {
  const bounded = text.length > maxLength ? text.slice(0, maxLength) : text;
  const rawSpans: MatchSpan[] = [];
  const collectCap = Number.isFinite(maxMatches) ? Math.max(1, maxMatches) : Number.POSITIVE_INFINITY;

  for (let rIdx = 0; rIdx < SECRET_RULES.length; rIdx++) {
    const rule = SECRET_RULES[rIdx]!;
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    let ruleMatches = 0;

    while ((match = rule.pattern.exec(bounded)) !== null) {
      const fullMatch = match[0] ?? '';
      if (fullMatch.length === 0) {
        rule.pattern.lastIndex += 1;
        continue;
      }

      let start = match.index;
      let end = start + fullMatch.length;
      let matchedSecret = fullMatch;

      if (rule.secretGroup !== undefined) {
        const captured = match[rule.secretGroup];
        if (!captured || isSafeReferenceOrRedacted(captured)) {
          continue;
        }
        const groupOffset = fullMatch.lastIndexOf(captured);
        if (groupOffset >= 0) {
          start = match.index + groupOffset;
          end = start + captured.length;
          matchedSecret = captured;
        }
      }

      if (rule.filter && !rule.filter(matchedSecret)) {
        continue;
      }

      rawSpans.push({
        start,
        end,
        priority: rIdx,
        ruleId: rule.ruleId,
        provider: rule.provider,
        matched: matchedSecret,
        safePrefixLen: rule.safePrefixLen,
      });

      ruleMatches += 1;
      // Per-rule stop budget when caller only needs bounded detections
      if (ruleMatches >= collectCap) {
        break;
      }
    }

    if (rawSpans.length >= collectCap * 2) {
      break;
    }
  }

  if (rawSpans.length <= 1) {
    return rawSpans;
  }

  // O(K log K) sort: earliest start, longest span, highest rule specificity (lowest priority index)
  rawSpans.sort(
    (a, b) => a.start - b.start || b.end - a.end || a.priority - b.priority,
  );

  // O(K) linear sweep to drop spans fully contained inside an already-selected span
  const deduplicated: MatchSpan[] = [];
  let maxEnd = -1;
  for (let i = 0; i < rawSpans.length; i++) {
    const span = rawSpans[i]!;
    if (span.end <= maxEnd) {
      continue;
    }
    deduplicated.push(span);
    if (span.end > maxEnd) {
      maxEnd = span.end;
    }
    if (deduplicated.length >= collectCap) {
      break;
    }
  }

  return deduplicated;
}

function inferProviderFromFieldName(normKey: string): ProviderId | 'generic' {
  if (normKey.includes('aws')) return 'aws_iam';
  if (normKey.includes('cloudflare') || normKey.startsWith('cf')) return 'cloudflare';
  if (normKey.includes('gh') || normKey.includes('github')) return 'github';
  if (normKey.includes('stripe') || normKey.includes('webhook')) return 'stripe';
  if (normKey.includes('openai')) return 'openai';
  if (normKey.includes('anthropic')) return 'anthropic';
  if (normKey.includes('google') || normKey.includes('gcp')) return 'google_workspace';
  if (normKey.includes('npm') || normKey.includes('pypi')) return 'ci_workflow';
  return 'generic';
}

function isNonEmptyForbiddenValue(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') return !isSafeReferenceOrRedacted(value);
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value as Record<string, unknown>).length > 0;
  return true;
}

/**
 * Recursively detects raw credentials inside strings, arrays, or nested JSON objects.
 * Returns metadata-only detections (NEVER echoes raw secret values or smuggled object keys).
 * When `options.strictLimits` is true, throws `SecretScanLimitError` (fail-closed)
 * instead of silently truncating oversized strings or deeply nested graphs.
 */
export function detectRawSecrets(
  input: unknown,
  options?: SecretScanOptions,
): SecretDetection[] {
  const opts: Required<SecretScanOptions> = {
    maxDepth: options?.maxDepth ?? DEFAULT_SCAN_OPTIONS.maxDepth,
    maxNodes: options?.maxNodes ?? DEFAULT_SCAN_OPTIONS.maxNodes,
    maxStringLength: options?.maxStringLength ?? DEFAULT_SCAN_OPTIONS.maxStringLength,
    maxDetections: options?.maxDetections ?? DEFAULT_SCAN_OPTIONS.maxDetections,
    strictLimits: options?.strictLimits ?? DEFAULT_SCAN_OPTIONS.strictLimits,
  };

  const detections: SecretDetection[] = [];
  const seenObjects = new WeakSet<object>();
  let visitedNodes = 0;

  function pushDetection(d: SecretDetection): void {
    if (detections.length < opts.maxDetections) {
      detections.push(d);
    }
  }

  function scanString(str: string, path: string): void {
    if (str.length > opts.maxStringLength) {
      if (opts.strictLimits) {
        throw new SecretScanLimitError('maxStringLength', path, opts.maxStringLength);
      }
    }
    if (str.length < 8) return;
    const remaining = opts.maxDetections - detections.length;
    if (remaining <= 0) return;
    const spans = findStringSecretSpans(str, opts.maxStringLength, remaining);
    for (const span of spans) {
      pushDetection({
        ruleId: span.ruleId,
        provider: span.provider,
        path,
        length: span.matched.length,
        preview: makeSafePreview(span.matched, span.safePrefixLen),
      });
    }
  }

  function walk(value: unknown, path: string, depth: number, propKey?: string): void {
    if (detections.length >= opts.maxDetections) return;
    visitedNodes += 1;
    if (visitedNodes > opts.maxNodes) {
      if (opts.strictLimits) {
        throw new SecretScanLimitError('maxNodes', path, opts.maxNodes);
      }
      return;
    }
    if (depth > opts.maxDepth) {
      if (opts.strictLimits) {
        throw new SecretScanLimitError('maxDepth', path, opts.maxDepth);
      }
      return;
    }

    // Check forbidden secret field names BEFORE typeof === 'string' (CR-09, SEC-03: blocks JWK objects, short passwords, and smuggled refs)
    if (propKey !== undefined) {
      const normKey = normalizeFieldName(propKey);
      if (FORBIDDEN_SECRET_FIELD_NAMES.has(normKey)) {
        if (typeof value === 'string') {
          if (value.length > opts.maxStringLength && opts.strictLimits) {
            throw new SecretScanLimitError('maxStringLength', path, opts.maxStringLength);
          }
          // ALWAYS scan string values inside forbidden fields (even safe references) so raw tokens cannot be smuggled (SEC-03)
          const beforeCount = detections.length;
          scanString(value, path);
          if (detections.length === beforeCount && !isSafeReferenceOrRedacted(value)) {
            pushDetection({
              ruleId: 'forbidden_secret_field',
              provider: inferProviderFromFieldName(normKey),
              path,
              length: value.length,
              preview: '***[redacted]',
            });
          }
          return;
        }
        if (isNonEmptyForbiddenValue(value)) {
          pushDetection({
            ruleId: 'forbidden_secret_field',
            provider: inferProviderFromFieldName(normKey),
            path,
            length: typeof value === 'object' ? Object.keys(value as Record<string, unknown>).length : 1,
            preview: '***[redacted]',
          });
          return;
        }
      } else if (normKey === 'authorization' && typeof value === 'string') {
        if (value.length > opts.maxStringLength && opts.strictLimits) {
          throw new SecretScanLimitError('maxStringLength', path, opts.maxStringLength);
        }
        // Detect auth-scheme credentials (`Bearer ...`, `Basic ...`, `Token ...`) without rejecting metadata like "least-privilege" (CR-41, SEC-03, SEC-07)
        const beforeCount = detections.length;
        scanString(value, path);
        if (
          detections.length === beforeCount &&
          !isSafeReferenceOrRedacted(value) &&
          AUTH_SCHEME_VALUE_RE.test(value)
        ) {
          pushDetection({
            ruleId: 'authorization_header_credential',
            provider: 'generic',
            path,
            length: value.length,
            preview: '***[redacted]',
          });
        }
        return;
      }
    }

    if (typeof value === 'string') {
      scanString(value, path);
      return;
    }

    if (value === null || typeof value !== 'object') {
      return;
    }

    if (seenObjects.has(value)) {
      return;
    }
    seenObjects.add(value);

    // Structural JWK private-key detection under arbitrary field names (SEC-07)
    if (isJwkPrivateKeyObject(value)) {
      pushDetection({
        ruleId: 'jwk_private_key',
        provider: 'generic',
        path,
        length: Object.keys(value as Record<string, unknown>).length,
        preview: '***[redacted]',
      });
      return;
    }

    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        walk(value[i], `${path}[${i}]`, depth + 1);
        if (detections.length >= opts.maxDetections) return;
      }
      return;
    }

    const record = value as Record<string, unknown>;
    const keys = Object.keys(record);
    for (let kIdx = 0; kIdx < keys.length; kIdx++) {
      const key = keys[kIdx]!;
      const keyDetectionsBefore = detections.length;
      scanString(key, `${path}.<key#${kIdx}>`);
      const safePathSegment = detections.length > keyDetectionsBefore ? `<key#${kIdx}>` : key;
      walk(
        record[key],
        path === '$' ? `$.${safePathSegment}` : `${path}.${safePathSegment}`,
        depth + 1,
        key,
      );
      if (detections.length >= opts.maxDetections) return;
    }
  }

  walk(input, '$', 0);
  return detections;
}

/**
 * Redacts all recognized raw secrets from a string in O(N + K log K) time.
 * Handles complete PEM/PGP blocks, truncated PEMs, and truncated encrypted PEMs with armor headers (CR-42).
 */
export function redactSecrets(text: string): string {
  if (typeof text !== 'string' || text.length === 0) {
    return text;
  }

  let output = redactPemBlocks(text);

  const spans = findStringSecretSpans(
    output,
    Math.max(output.length, DEFAULT_SCAN_OPTIONS.maxStringLength),
    Number.POSITIVE_INFINITY,
  );
  if (spans.length === 0) {
    return output;
  }

  const nonOverlapping: MatchSpan[] = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start < cursor) continue;
    nonOverlapping.push(span);
    cursor = span.end;
  }

  let rebuilt = '';
  let lastIndex = 0;
  for (const span of nonOverlapping) {
    rebuilt += output.slice(lastIndex, span.start);
    rebuilt += `[REDACTED:${span.ruleId}]`;
    lastIndex = span.end;
  }
  rebuilt += output.slice(lastIndex);
  output = rebuilt;
  return output;
}

function isBase64PemBodyChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    ch === '+' ||
    ch === '/' ||
    ch === '=' ||
    ch === '\r' ||
    ch === '\n' ||
    ch === ' ' ||
    ch === '\t'
  );
}

// Allows quotes inside bounded armor header values while stopping cleanly before raw or JSON-escaped newlines (SEC-06)
const PEM_ARMOR_HEADER_RE = /^[A-Za-z][A-Za-z0-9-]{0,30}:[ \t](?:\\[^rn\r\n]|[^\\\r\n]){0,200}/;

const PRIVATE_PEM_BEGIN_RE = /-----BEGIN ([A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/gi;
const PRIVATE_PEM_END_RE = /-----END ([A-Za-z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/gi;

function consumeEscapedOrRawNewline(input: string, idx: number): number {
  if (input[idx] === '\r' && input[idx + 1] === '\n') return idx + 2;
  if (input[idx] === '\n' || input[idx] === '\r') return idx + 1;
  // Match 4-char JSON-escaped `\r\n` BEFORE 2-char `\r` or `\n` (SEC-06)
  if (
    input[idx] === '\\' &&
    input[idx + 1] === 'r' &&
    input[idx + 2] === '\\' &&
    input[idx + 3] === 'n'
  ) {
    return idx + 4;
  }
  if (input[idx] === '\\' && (input[idx + 1] === 'n' || input[idx + 1] === 'r')) return idx + 2;
  return idx;
}

function redactPemBlocks(input: string): string {
  // Fast path: skip if no BEGIN private-key header exists
  PRIVATE_PEM_BEGIN_RE.lastIndex = 0;
  let beginMatch = PRIVATE_PEM_BEGIN_RE.exec(input);
  if (!beginMatch) {
    return input;
  }

  // Single O(N) pre-scan of all END markers indexed by uppercased label (defeats O(N^2) unclosed-BEGIN DoS — SEC-05)
  const endPositionsByLabel = new Map<string, Array<{ readonly start: number; readonly end: number }>>();
  PRIVATE_PEM_END_RE.lastIndex = 0;
  let endScan: RegExpExecArray | null;
  while ((endScan = PRIVATE_PEM_END_RE.exec(input)) !== null) {
    const labelKey = (endScan[1] ?? '').toUpperCase();
    let list = endPositionsByLabel.get(labelKey);
    if (!list) {
      list = [];
      endPositionsByLabel.set(labelKey, list);
    }
    list.push({ start: endScan.index, end: endScan.index + endScan[0].length });
  }
  const endCursors = new Map<string, number>();
  const missingEndLabels = new Set<string>();

  let result = '';
  let pos = 0;

  while (beginMatch !== null) {
    const start = beginMatch.index;
    const afterHeader = start + beginMatch[0].length;
    const labelKey = (beginMatch[1] ?? '').toUpperCase();

    let matchedEnd: { readonly start: number; readonly end: number } | undefined;
    if (!missingEndLabels.has(labelKey)) {
      const list = endPositionsByLabel.get(labelKey);
      if (!list) {
        missingEndLabels.add(labelKey);
      } else {
        let cursor = endCursors.get(labelKey) ?? 0;
        while (cursor < list.length && list[cursor]!.start < afterHeader) {
          cursor += 1;
        }
        endCursors.set(labelKey, cursor);
        if (cursor < list.length) {
          matchedEnd = list[cursor]!;
        } else {
          missingEndLabels.add(labelKey);
        }
      }
    }

    if (matchedEnd) {
      result += input.slice(pos, start);
      result += '[REDACTED:pem_private_key]';
      pos = matchedEnd.end;
      PRIVATE_PEM_BEGIN_RE.lastIndex = pos;
      beginMatch = PRIVATE_PEM_BEGIN_RE.exec(input);
      continue;
    }

    // Truncated PEM/PGP without closing END marker (SEC-06):
    // 1. Skip optional trailing spaces/tabs after `-----BEGIN ...-----` before newline
    let bodyEnd = afterHeader;
    let afterSpaces = bodyEnd;
    while (afterSpaces < input.length && (input[afterSpaces] === ' ' || input[afterSpaces] === '\t')) {
      afterSpaces += 1;
    }
    if (consumeEscapedOrRawNewline(input, afterSpaces) > afterSpaces) {
      bodyEnd = afterSpaces;
    }

    // 2. Consume optional RFC 1421 / PGP armor headers (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: ...`, `Comment: "..."`)
    //    and separating blank line (CR-42, SEC-06).
    let consumedHeaders = false;
    while (bodyEnd < input.length) {
      const nextAfterNl = consumeEscapedOrRawNewline(input, bodyEnd);
      if (nextAfterNl > bodyEnd) {
        bodyEnd = nextAfterNl;
        const remaining = input.slice(bodyEnd, bodyEnd + 240);
        const headerMatch = PEM_ARMOR_HEADER_RE.exec(remaining);
        if (headerMatch) {
          bodyEnd += headerMatch[0].length;
          consumedHeaders = true;
          continue;
        }
        // Blank line after armor headers -> proceed to base64 body
        const afterBlank = consumeEscapedOrRawNewline(input, bodyEnd);
        if (consumedHeaders && afterBlank > bodyEnd) {
          bodyEnd = afterBlank;
        }
        break;
      }
      break;
    }

    // 3. Consume trailing base64 / escaped `\r\n` / armor header PEM body
    while (bodyEnd < input.length) {
      const nl1 = consumeEscapedOrRawNewline(input, bodyEnd);
      if (nl1 > bodyEnd) {
        // Stop on blank line (double raw or escaped newline)
        if (consumeEscapedOrRawNewline(input, nl1) > nl1) {
          break;
        }
        bodyEnd = nl1;
        const remaining = input.slice(bodyEnd, bodyEnd + 240);
        const headerMatch = PEM_ARMOR_HEADER_RE.exec(remaining);
        if (headerMatch) {
          bodyEnd += headerMatch[0].length;
          continue;
        }
        continue;
      }
      const ch = input[bodyEnd]!;
      if (!isBase64PemBodyChar(ch)) {
        break;
      }
      bodyEnd += 1;
    }

    result += input.slice(pos, start);
    result += '[REDACTED:pem_private_key]';
    pos = bodyEnd;
    PRIVATE_PEM_BEGIN_RE.lastIndex = pos;
    beginMatch = PRIVATE_PEM_BEGIN_RE.exec(input);
  }

  result += input.slice(pos);
  return result;
}

/**
 * Recursively clones and redacts any raw secrets inside an arbitrary JSON-compatible value:
 * - Redacts both property values (including forbidden objects like `privateKeyJwk` and structural JWKs) and property keys.
 * - Preserves `Date` instances cleanly (CR-43).
 * - Prevents `__proto__` prototype pollution via `Object.defineProperty` (CR-43).
 * - Enforces `maxNodes` (50,000) to prevent exponential DAG expansion (SEC-35).
 * - Tracks active ancestor stack with `finally` unwind so shared non-cyclic refs are preserved (CR-43).
 */
export function redactObjectSecrets<T>(
  input: T,
  maxDepth = 32,
  maxNodes = DEFAULT_SCAN_OPTIONS.maxNodes,
): T {
  const active = new WeakSet<object>();
  let visitedNodes = 0;

  function cloneAndRedact(val: unknown, depth: number, propKey?: string): unknown {
    visitedNodes += 1;
    if (visitedNodes > maxNodes) return '[REDACTED:max_nodes]';
    if (depth > maxDepth) return '[REDACTED:max_depth]';

    if (propKey !== undefined) {
      const normKey = normalizeFieldName(propKey);
      if (FORBIDDEN_SECRET_FIELD_NAMES.has(normKey)) {
        if (typeof val === 'string') {
          if (!isSafeReferenceOrRedacted(val)) {
            return '[REDACTED:forbidden_secret_field]';
          }
          // Even allowlisted reference wrappers inside forbidden fields are scanned/redacted for smuggled tokens (SEC-03)
          return redactSecrets(val);
        }
        if (isNonEmptyForbiddenValue(val)) {
          return '[REDACTED:forbidden_secret_field]';
        }
      }
      if (
        normKey === 'authorization' &&
        typeof val === 'string' &&
        !isSafeReferenceOrRedacted(val) &&
        AUTH_SCHEME_VALUE_RE.test(val)
      ) {
        return '[REDACTED:authorization_header_credential]';
      }
    }

    if (typeof val === 'string') {
      return redactSecrets(val);
    }
    if (val === null || typeof val !== 'object') {
      return val;
    }
    if (val instanceof Date) {
      return new Date(val.getTime());
    }
    if (active.has(val)) {
      return '[REDACTED:cycle]';
    }
    if (isJwkPrivateKeyObject(val)) {
      return '[REDACTED:jwk_private_key]';
    }

    active.add(val);
    try {
      if (Array.isArray(val)) {
        const out: unknown[] = [];
        for (let i = 0; i < val.length; i++) {
          if (visitedNodes > maxNodes) {
            out.push('[REDACTED:max_nodes]');
            break;
          }
          out.push(cloneAndRedact(val[i], depth + 1));
        }
        return out;
      }
      const out: Record<string, unknown> = {};
      const record = val as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (visitedNodes > maxNodes) {
          break;
        }
        // Call redactSecrets(key) directly so >2 MiB keys are never pre-truncated by detectRawSecrets (SEC-35)
        const safeKey = redactSecrets(key);
        if (safeKey === '__proto__') {
          // Never pollute prototype via `__proto__` assignment; define own property safely or omit
          continue;
        }
        Object.defineProperty(out, safeKey, {
          value: cloneAndRedact(record[key], depth + 1, key),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    } finally {
      active.delete(val);
    }
  }

  return cloneAndRedact(input, 0) as T;
}

/**
 * Hard zero-secret firewall assertion (fail-closed).
 * - Throws `SecretScanLimitError` (statusCode = 413) if payload exceeds string/depth/node caps.
 * - Throws `RawSecretDetectedError` (statusCode = 422) if any raw secret is found anywhere in `input`.
 */
export function assertZeroRawSecrets(
  input: unknown,
  context?: string,
  options?: SecretScanOptions,
): void {
  const detections = detectRawSecrets(input, {
    ...options,
    strictLimits: options?.strictLimits ?? true,
  });
  if (detections.length > 0) {
    throw new RawSecretDetectedError(detections, context);
  }
}
