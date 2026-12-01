/**
 * Hardened `/admin` CEO Command Center Controller (INV-3, INV-6, CR-22, CR-29, CR-55, CR-56, L-11).
 *
 * SECURITY CONTROLS:
 * 1. Fails CLOSED with HTTP 503 if `ADMIN_DASHBOARD_TOKEN` is unset or < 32 characters.
 * 2. Constant-time WebCrypto HMAC comparison for admin token, session cookie MAC, and CSRF token.
 * 3. Server-side revocable sessions persisted in D1 `admin_sessions` (2-hour TTL; revoked immediately on logout — CR-55).
 * 4. Cookie: `__Host-nhi_admin` on HTTPS (`Secure; HttpOnly; SameSite=Strict; Path=/`),
 *    `nhi_admin` on local HTTP dev (`HttpOnly; SameSite=Strict; Path=/admin`).
 * 5. Per-IP rate limiting via D1 `rate_limits` (NO unauthenticated global lockout bucket — CR-22).
 * 6. All POST mutations enforce fail-closed same-origin check + constant-time CSRF token + PRG `303 See Other` (L-11).
 * 7. Paginated single-query org posture + cached `audit_log_checkpoints` view (eliminates N+1 — CR-29).
 * 8. `script-src 'none'` CSP, `X-Robots-Tag: noindex, nofollow`, and `Cache-Control: no-store` on every `/admin` response.
 */

import {
  constantTimeEqualAsync,
  hmacSha256Hex,
  randomHex,
} from '../../core/src/crypto.ts';
import {
  BODY_LIMITS,
  InvalidBodyError,
  PayloadTooLargeError,
  readBoundedForm,
  readBoundedJsonObject,
} from './body.ts';
import { runScheduled } from './cron.ts';
import {
  buildClientRateLimitKey,
  buildRateLimitHeaders,
  checkRateLimit,
} from './rate-limit.ts';
import {
  applySecurityHeaders,
  errorResponse,
  htmlResponse,
  isHttpsRequest,
  jsonResponse,
} from './security.ts';
import {
  appendAdminAuditLog,
  appendAuditLog,
  createAdminSession,
  getAdminKpiSummary,
  getOrgById,
  isAdminSessionActive,
  listAdminAuditLogs,
  listAdminChecklist,
  listCanaryRuns,
  listGitHubInstallations,
  listOffboardingEvents,
  listOrgsWithLatestPosture,
  listRecentAuditLogs,
  listRemediationPrs,
  listSubscriptions,
  resolveSigningKeys,
  revokeAdminSession,
  setAdminChecklistItem,
} from './storage.ts';
import type {
  AdminChecklistItem,
  AdminConfigCheck,
  WorkerEnv,
} from './types.ts';
import { renderAdminDashboardHtml, renderAdminLoginHtml } from './web/admin-ui.ts';

const MIN_ADMIN_TOKEN_LEN = 32;
const SESSION_TTL_SECONDS = 2 * 3600; // 2 hours (CR-55)
const ADMIN_PAGE_SIZE = 25;

const ALLOWED_FLASH_MESSAGES: Readonly<Record<string, string>> = {
  canary_ok: 'Synthetic canary finished: ALL CHECKS PASSED.',
  canary_fail: 'Synthetic canary finished: FAILURES DETECTED.',
  trust_updated: 'Updated public trust portal setting.',
  checklist_updated: 'Saved Founder Execution Checklist item to Cloudflare D1.',
};

// ---------------------------------------------------------------------------
// Default 8 Founder / CEO Execution Checklist Items (Merged with D1 `admin_checklist`)
// ---------------------------------------------------------------------------

export const DEFAULT_ADMIN_CHECKLIST: ReadonlyArray<
  Omit<AdminChecklistItem, 'done' | 'note' | 'updatedAt'>
> = [
  {
    id: 'backup_delete_local_secrets',
    title: 'Back up & delete local GitHub App .pem and .env.local copies',
    category: 'security',
    description:
      'Store ~/.secrets/nhi-as-code.pem and production secrets in your password vault (already pushed to Cloudflare Workers) and shred local disk copies.',
    actionUrl: 'https://github.com/settings/apps/nhi-as-code',
  },
  {
    id: 'verify_resend_domain',
    title: 'Confirm Resend domain nhiascode.dev Verified & test alert delivery',
    category: 'security',
    description:
      'Verify DKIM/SPF/DMARC status is green in Resend and confirm security@, billing@, and abuse@nhiascode.dev email routing delivers cleanly.',
    actionUrl: 'https://resend.com/domains',
  },
  {
    id: 'verify_public_packages',
    title: 'Verify npm @nhiascode packages & GitHub Marketplace Action v1.0.1',
    category: 'launch',
    description:
      'Confirm live npx @nhiascode/cli demo, npx @nhiascode/mcp-server, and GitHub Marketplace listing under Security & Code quality.',
    actionUrl:
      'https://github.com/marketplace/actions/nhi-as-code-ci-supply-chain-non-human-identity-auditor',
  },
  {
    id: 'seed_dogfood_org',
    title: 'Dogfood GitHub App on theperipetycompany & enable showcase Trust Portal',
    category: 'launch',
    description:
      'Install the NHI-as-Code GitHub App on a public repo, ingest a live metadata-only digest, and optionally set PUBLIC_SHOWCASE_ORG_SLUG.',
    actionUrl: 'https://github.com/apps/nhi-as-code/installations/new',
  },
  {
    id: 'configure_canary_webhook',
    title: 'Configure CANARY_WEBHOOK_URL for automated failure paging',
    category: 'security',
    description:
      'Set an HTTPS Slack/Discord/PagerDuty webhook secret so daily 03:00 UTC synthetic canary or audit-chain alerts page immediately.',
    actionUrl: 'https://dash.cloudflare.com',
  },
  {
    id: 'launch_distribution_post',
    title: 'Publish launch post featuring zero-secret browser workflow scanner',
    category: 'growth',
    description:
      'Share nhiascode.dev browser CI supply-chain / GhostAction scanner, zero-dependency CLI, and MCP server on Show HN and security communities.',
    actionUrl: 'https://nhiascode.dev/',
  },
  {
    id: 'first_paying_polar_org',
    title: 'Close first paying Polar.sh org & verify webhook tier upgrade',
    category: 'billing',
    description:
      'Verify end-to-end Polar checkout (Starter $49 / Team $249 / Growth $599 / Scale $1,299), HMAC tenant binding, and automatic org tier upgrade in D1.',
    actionUrl: 'https://polar.sh/dashboard/the-peripety-company-llc',
  },
  {
    id: 'github_verified_publisher_100',
    title: 'At 100+ installs: apply for GitHub Verified Publisher & SOC 2 review',
    category: 'billing',
    description:
      'Apply for GitHub Marketplace Verified Publisher badge at 100+ installs and schedule formal E&O / SOC 2 Type II readiness review.',
    actionUrl: 'https://github.com/settings/apps/nhi-as-code/advanced',
  },
];

const ALLOWED_CHECKLIST_IDS = new Set(DEFAULT_ADMIN_CHECKLIST.map((item) => item.id));

function isLiveHttpsUrl(raw: string | undefined): boolean {
  if (!raw) return false;
  const trimmed = raw.trim();
  return (
    trimmed.startsWith('https://') &&
    !trimmed.includes('placeholder-') &&
    !trimmed.includes('replace-with-') &&
    !trimmed.includes('.example.invalid')
  );
}

function buildConfigReadinessChecks(env: WorkerEnv): AdminConfigCheck[] {
  const signing = resolveSigningKeys(env);
  const hasSalt =
    (env.ORG_FINGERPRINT_SALT?.length ?? 0) >= 16 || (env.FINGERPRINT_HMAC_SALT?.length ?? 0) >= 16;
  const hasPepper = (env.API_KEY_PEPPER?.length ?? 0) >= 16;
  const hasGhApp = Boolean(
    env.GITHUB_APP_ID?.trim() &&
      env.GITHUB_PRIVATE_KEY_PEM?.includes('PRIVATE KEY') &&
      env.GITHUB_WEBHOOK_SECRET?.trim(),
  );
  const hasGhOauth = Boolean(
    env.GITHUB_OAUTH_CLIENT_ID?.trim() && env.GITHUB_OAUTH_CLIENT_SECRET?.trim(),
  );
  const hasPolarProducts = Boolean(
    env.POLAR_TEAM_PRODUCT_ID?.trim() &&
      env.POLAR_GROWTH_PRODUCT_ID?.trim() &&
      env.POLAR_SCALE_PRODUCT_ID?.trim(),
  );
  const hasPolarUrls =
    isLiveHttpsUrl(env.POLAR_TEAM_CHECKOUT_URL) &&
    isLiveHttpsUrl(env.POLAR_GROWTH_CHECKOUT_URL) &&
    isLiveHttpsUrl(env.POLAR_SCALE_CHECKOUT_URL);
  const hasPolarSecrets = Boolean(
    env.POLAR_WEBHOOK_SECRET?.trim() && env.POLAR_CHECKOUT_SIGNING_SECRET?.trim(),
  );
  const hasResend = Boolean(env.RESEND_API_KEY?.trim());
  const hasCanaryHook = isLiveHttpsUrl(env.CANARY_WEBHOOK_URL);
  const x402Enabled = env.ENABLE_X402 === 'true';
  const hasX402Config = Boolean(
    env.X402_PAY_TO_ADDRESS?.trim() && isLiveHttpsUrl(env.X402_FACILITATOR_URL),
  );

  return [
    {
      key: 'd1_r2',
      label: 'Cloudflare D1 & R2 Bindings',
      status: env.DB && env.ARTIFACTS ? 'ready' : 'missing',
      detail: env.DB && env.ARTIFACTS ? 'DB + ARTIFACTS bound' : 'Missing D1 or R2 binding',
    },
    {
      key: 'ed25519',
      label: 'Ed25519 JWKS Signing Keypair',
      status: signing ? 'ready' : 'missing',
      detail: signing ? `Active kid=${signing.keyId}` : 'Invalid or missing Ed25519 JWK pair',
    },
    {
      key: 'salts',
      label: 'Fingerprint Salt & API Key Pepper',
      status: hasSalt && hasPepper ? 'ready' : hasSalt ? 'optional' : 'missing',
      detail:
        hasSalt && hasPepper
          ? 'HMAC salt & API key pepper active'
          : hasSalt
            ? 'HMAC salt active; API_KEY_PEPPER optional'
            : 'Missing cryptographic salt',
    },
    {
      key: 'github_app',
      label: 'GitHub App & Webhook Verification',
      status: hasGhApp ? 'ready' : 'missing',
      detail: hasGhApp
        ? 'App ID, RSA PEM & webhook HMAC configured'
        : 'Missing App ID, PEM key, or webhook secret',
    },
    {
      key: 'github_oauth',
      label: 'GitHub OAuth Installation Ownership',
      status: hasGhOauth ? 'ready' : 'missing',
      detail: hasGhOauth
        ? 'User-to-Server OAuth client configured'
        : 'Missing GITHUB_OAUTH_CLIENT_ID / SECRET',
    },
    {
      key: 'polar_billing',
      label: 'Polar.sh Billing (Starter/Team/Growth/Scale + Webhooks)',
      status: hasPolarProducts && hasPolarUrls && hasPolarSecrets ? 'ready' : 'missing',
      detail:
        hasPolarProducts && hasPolarUrls && hasPolarSecrets
          ? `${env.POLAR_STARTER_PRODUCT_ID?.trim() ? 'Starter/' : ''}Team/Growth/Scale URLs, product IDs & HMAC secrets active`
          : 'Incomplete Polar URLs, product IDs, or webhook secrets',
    },
    {
      key: 'resend',
      label: 'Resend Transactional Email',
      status: hasResend ? 'ready' : 'optional',
      detail: hasResend ? 'RESEND_API_KEY configured' : 'Not configured (optional)',
    },
    {
      key: 'canary_webhook',
      label: 'Canary Failure Alert Webhook',
      status: hasCanaryHook ? 'ready' : 'optional',
      detail: hasCanaryHook ? 'HTTPS alert webhook active' : 'Optional — daily cron records in D1',
    },
    {
      key: 'x402',
      label: 'x402 M2M Attestation Rail',
      status: x402Enabled ? (hasX402Config ? 'ready' : 'missing') : 'optional',
      detail: x402Enabled
        ? hasX402Config
          ? 'Enabled & wallet/facilitator set'
          : 'Enabled but missing wallet/facilitator'
        : 'Standby (ENABLE_X402 = false)',
    },
  ];
}

function getAdminCookieName(request: Request): string {
  return isHttpsRequest(request) ? '__Host-nhi_admin' : 'nhi_admin';
}

function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      out[key] = val;
    }
  }
  return out;
}

async function signAdminSession(
  secret: string,
  sid: string,
  expEpochSec: number,
): Promise<string> {
  const mac = await hmacSha256Hex(secret, `nhi-admin-session|${sid}|${expEpochSec}`);
  return `${sid}.${expEpochSec}.${mac}`;
}

async function computeCsrfToken(secret: string, sid: string): Promise<string> {
  return hmacSha256Hex(secret, `nhi-admin-csrf|${sid}`);
}

async function verifyAdminSessionCookie(
  cookieVal: string | undefined,
  secret: string,
  env: WorkerEnv,
): Promise<{ readonly valid: true; readonly sid: string } | { readonly valid: false }> {
  if (!cookieVal) return { valid: false };
  const parts = cookieVal.split('.');
  if (parts.length !== 3) return { valid: false };
  const [sid, expStr, mac] = parts as [string, string, string];
  if (!/^[0-9a-f]{32}$/.test(sid) || !/^[0-9]{9,12}$/.test(expStr) || !/^[0-9a-f]{64}$/.test(mac)) {
    return { valid: false };
  }
  const expSec = Number.parseInt(expStr, 10);
  if (!Number.isFinite(expSec) || expSec <= Math.floor(Date.now() / 1000)) {
    return { valid: false };
  }
  const expectedMac = await hmacSha256Hex(secret, `nhi-admin-session|${sid}|${expSec}`);
  const macOk = await constantTimeEqualAsync(mac, expectedMac);
  if (!macOk) return { valid: false };

  // Server-side revocation check in D1 `admin_sessions` (CR-55)
  const active = await isAdminSessionActive(env.DB, sid);
  return active ? { valid: true, sid } : { valid: false };
}

function buildSessionSetCookieHeader(
  request: Request,
  cookieValue: string,
  maxAgeSeconds: number,
): string {
  const isHttps = isHttpsRequest(request);
  const name = getAdminCookieName(request);
  const attrs = [
    `${name}=${cookieValue}`,
    'HttpOnly',
    'SameSite=Strict',
    isHttps ? 'Path=/' : 'Path=/admin',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isHttps) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

function isSameOriginPost(request: Request): boolean {
  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(request.url).origin;
  } catch {
    return false;
  }

  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite !== undefined && secFetchSite !== '' && secFetchSite !== 'same-origin') {
    return false;
  }

  const origin = request.headers.get('origin')?.trim();
  if (origin && origin.toLowerCase() !== 'null') {
    try {
      return new URL(origin).origin === expectedOrigin;
    } catch {
      return false;
    }
  }

  const referer = request.headers.get('referer')?.trim();
  if (referer) {
    try {
      return new URL(referer).origin === expectedOrigin;
    } catch {
      return false;
    }
  }

  // Under `Referrer-Policy: no-referrer`, browsers strip `Referer` and send `Origin: null`
  // (or omit `Origin`) on same-origin `<form method="POST">`, while still sending the
  // browser-enforced Fetch Metadata header `Sec-Fetch-Site: same-origin`.
  if (secFetchSite === 'same-origin') {
    return true;
  }

  return false;
}

function extractHeaderAdminToken(request: Request): string | null {
  const xToken = request.headers.get('x-admin-token')?.trim();
  if (xToken) return xToken;
  const auth = request.headers.get('authorization')?.trim();
  if (auth) {
    const m = /^Bearer[ \t]+([^\s]+)$/i.exec(auth);
    if (m?.[1]) return m[1];
  }
  return null;
}

/**
 * Writes platform-level admin events strictly to the dedicated `admin_audit_log` table —
 * NEVER into an arbitrary customer organization's hash-chained compliance `audit_log` (SEC-12).
 */
async function auditAdminEvent(
  env: WorkerEnv,
  actorId: string,
  action: string,
  details: Record<string, unknown>,
  targetOrgId?: string,
): Promise<void> {
  try {
    await appendAdminAuditLog(env.DB, {
      actorType: 'admin',
      actorId,
      action,
      targetOrgId: targetOrgId ?? null,
      details,
    });
  } catch {
    // Non-fatal if DB write fails transiently
  }
}

/**
 * Logs unauthenticated failed admin login attempts strictly as redacted structured JSON
 * telemetry without writing to D1 (prevents cross-tenant audit pollution & contention DoS — SEC-12).
 */
function logAdminLoginFailureTelemetry(method: 'form' | 'header'): void {
  console.warn(
    JSON.stringify({
      level: 'warn',
      event: 'admin.login_failed',
      method,
      timestamp: new Date().toISOString(),
    }),
  );
}

async function issueAdminSessionCookie(
  request: Request,
  env: WorkerEnv,
  adminSecret: string,
): Promise<{ readonly sid: string; readonly setCookie: string }> {
  const sid = randomHex(16);
  const expEpochSec = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  await createAdminSession(env.DB, sid, new Date(expEpochSec * 1000).toISOString());
  const cookieVal = await signAdminSession(adminSecret, sid, expEpochSec);
  const setCookie = buildSessionSetCookieHeader(request, cookieVal, SESSION_TTL_SECONDS);
  return { sid, setCookie };
}

async function buildAdminDashboardSnapshot(request: Request, env: WorkerEnv) {
  const url = new URL(request.url);
  const rawPage = Number.parseInt(url.searchParams.get('page') ?? '1', 10);
  const page = Number.isFinite(rawPage) && rawPage >= 1 && rawPage <= 1000 ? rawPage : 1;
  const offset = (page - 1) * ADMIN_PAGE_SIZE;

  const [
    kpis,
    orgSummaries,
    installations,
    remediationPrs,
    subscriptions,
    offboardingEvents,
    recentAudit,
    adminAuditLogs,
    canaryRuns,
    checklistRows,
  ] = await Promise.all([
    getAdminKpiSummary(env.DB),
    listOrgsWithLatestPosture(env.DB, ADMIN_PAGE_SIZE, offset),
    listGitHubInstallations(env.DB, 30),
    listRemediationPrs(env.DB, 30),
    listSubscriptions(env.DB, 30),
    listOffboardingEvents(env.DB, 20),
    listRecentAuditLogs(env.DB, 30),
    listAdminAuditLogs(env.DB, 20),
    listCanaryRuns(env.DB, 10),
    listAdminChecklist(env.DB),
  ]);

  const savedById = new Map(checklistRows.map((row) => [row.id, row]));
  const checklist: AdminChecklistItem[] = DEFAULT_ADMIN_CHECKLIST.map((def) => {
    const saved = savedById.get(def.id);
    return {
      ...def,
      done: saved ? saved.done === 1 : false,
      note: saved?.note ?? undefined,
      updatedAt: saved?.updated_at,
    };
  });

  const baseUrl = (env.APP_BASE_URL ?? '').trim().replace(/\/+$/, '') || url.origin;
  return {
    generatedAt: new Date().toISOString(),
    appBaseUrl: baseUrl,
    x402Enabled: env.ENABLE_X402 === 'true',
    page,
    hasMoreOrgs: orgSummaries.length === ADMIN_PAGE_SIZE,
    kpis,
    checklist,
    configChecks: buildConfigReadinessChecks(env),
    orgSummaries,
    installations,
    remediationPrs,
    subscriptions,
    offboardingEvents,
    recentAudit,
    adminAuditLogs,
    canaryRuns,
  };
}

async function renderDashboard(
  request: Request,
  env: WorkerEnv,
  sid: string,
  setCookies?: readonly string[],
): Promise<Response> {
  const secret = env.ADMIN_DASHBOARD_TOKEN!;
  const csrfToken = await computeCsrfToken(secret, sid);
  const url = new URL(request.url);
  const flashCode = url.searchParams.get('flash') ?? '';
  const flashMessage = ALLOWED_FLASH_MESSAGES[flashCode];
  const snapshot = await buildAdminDashboardSnapshot(request, env);

  const html = renderAdminDashboardHtml({
    ...snapshot,
    csrfToken,
    flashMessage,
  });

  return htmlResponse(html, {
    status: 200,
    noStore: true,
    setCookies,
    extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
  });
}

async function handleAdminApiRequest(
  request: Request,
  env: WorkerEnv,
  pathname: string,
  adminSecret: string,
): Promise<Response> {
  if (request.method === 'HEAD') {
    const allow = pathname === '/admin/api/summary' ? 'GET' : 'POST';
    return errorResponse(405, 'METHOD_NOT_ALLOWED', `Method HEAD not allowed for ${pathname}`, undefined, {
      Allow: allow,
    });
  }

  const rlKey = await buildClientRateLimitKey(request, env, 'admin_api_auth');
  const rl = await checkRateLimit(env.DB, rlKey, { limit: 60, windowSeconds: 60 });
  const rlHeaders = buildRateLimitHeaders(rl);
  if (!rl.allowed) {
    return errorResponse(429, 'RATE_LIMITED', 'Too many admin API requests', undefined, rlHeaders);
  }

  const headerToken = extractHeaderAdminToken(request);
  if (!headerToken) {
    return errorResponse(401, 'UNAUTHORIZED', 'Missing administrator Bearer token', undefined, {
      ...rlHeaders,
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }
  const validHeader = await constantTimeEqualAsync(headerToken, adminSecret);
  if (!validHeader) {
    logAdminLoginFailureTelemetry('header');
    return errorResponse(401, 'UNAUTHORIZED', 'Invalid administrator token', undefined, {
      ...rlHeaders,
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }

  if (pathname === '/admin/api/summary') {
    if (request.method !== 'GET') {
      return errorResponse(405, 'METHOD_NOT_ALLOWED', 'Use GET /admin/api/summary', undefined, {
        Allow: 'GET',
      });
    }
    const snapshot = await buildAdminDashboardSnapshot(request, env);
    return jsonResponse(snapshot, 200, { 'X-Robots-Tag': 'noindex, nofollow' });
  }

  if (request.method !== 'POST') {
    return errorResponse(405, 'METHOD_NOT_ALLOWED', `Use POST for ${pathname}`, undefined, {
      Allow: 'POST',
    });
  }

  if (pathname === '/admin/api/canary') {
    const result = await runScheduled('0 3 * * *', env);
    await auditAdminEvent(env, 'perseus-gateway', 'admin.canary_triggered', {
      ok: result.ok,
      steps: result.steps.length,
    });
    return jsonResponse({ ok: result.ok, canary: result }, 200, {
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }

  if (pathname === '/admin/api/checklist/toggle') {
    let body: Record<string, unknown>;
    try {
      body = await readBoundedJsonObject(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
      if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message);
      return errorResponse(400, 'INVALID_BODY', 'Malformed JSON body');
    }
    const itemId = typeof body.id === 'string' ? body.id.trim() : '';
    const done = body.done;
    const noteRaw = body.note;
    if (!itemId || !ALLOWED_CHECKLIST_IDS.has(itemId)) {
      return errorResponse(400, 'INVALID_CHECKLIST_ID', 'Unknown founder checklist item ID');
    }
    if (typeof done !== 'boolean') {
      return errorResponse(400, 'INVALID_DONE_FLAG', 'done must be a boolean');
    }
    const note =
      typeof noteRaw === 'string' && noteRaw.trim().length > 0 ? noteRaw.trim().slice(0, 500) : undefined;
    await setAdminChecklistItem(env.DB, itemId, done, note);
    await auditAdminEvent(env, 'perseus-gateway', 'admin.checklist_updated', {
      itemId,
      done,
    });
    return jsonResponse({ ok: true, id: itemId, done, note }, 200, {
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }

  if (pathname === '/admin/api/orgs/toggle-trust') {
    let body: Record<string, unknown>;
    try {
      body = await readBoundedJsonObject(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
      if (err instanceof InvalidBodyError) return errorResponse(400, err.code, err.message);
      return errorResponse(400, 'INVALID_BODY', 'Malformed JSON body');
    }
    const orgId = typeof body.orgId === 'string' ? body.orgId.trim() : '';
    const enableBool = typeof body.enable === 'boolean' ? body.enable : body.enable === 1 || body.enable === '1';
    const enable = enableBool ? 1 : 0;
    if (!orgId) {
      return errorResponse(400, 'MISSING_ORG_ID', 'orgId is required');
    }
    const existingOrg = await getOrgById(env.DB, orgId);
    if (!existingOrg) {
      return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
    }
    await env.DB.prepare('UPDATE orgs SET trust_badge_public = ?, updated_at = ? WHERE id = ?')
      .bind(enable, new Date().toISOString(), existingOrg.id)
      .run();
    await appendAuditLog(env.DB, {
      orgId: existingOrg.id,
      actorType: 'admin',
      actorId: 'perseus-gateway',
      action: enable === 1 ? 'org.public_trust_enabled' : 'org.public_trust_disabled',
      resourceType: 'org',
      resourceId: existingOrg.id,
      details: { trustBadgePublic: enable === 1 },
    });
    await auditAdminEvent(
      env,
      'perseus-gateway',
      enable === 1 ? 'admin.org_trust_enabled' : 'admin.org_trust_disabled',
      { trustBadgePublic: enable === 1 },
      existingOrg.id,
    );
    return jsonResponse({ ok: true, orgId: existingOrg.id, trustBadgePublic: enable === 1 }, 200, {
      'X-Robots-Tag': 'noindex, nofollow',
    });
  }

  return errorResponse(404, 'ADMIN_API_ROUTE_NOT_FOUND', 'Unknown /admin/api route');
}

export async function handleAdminRequest(
  request: Request,
  env: WorkerEnv,
  pathname: string,
): Promise<Response> {
  const adminSecret = env.ADMIN_DASHBOARD_TOKEN;
  if (!adminSecret || adminSecret.length < MIN_ADMIN_TOKEN_LEN) {
    return errorResponse(
      503,
      'ADMIN_DISABLED',
      'Admin console is disabled: ADMIN_DASHBOARD_TOKEN must be configured with at least 32 characters.',
    );
  }

  // Hardened JSON API for unified Perseus Command Platform gateway
  if (pathname.startsWith('/admin/api/')) {
    return handleAdminApiRequest(request, env, pathname, adminSecret);
  }

  // Retire standalone /admin HTML UI in production when PERSEUS_ADMIN_URL is configured
  const perseusUrl = env.PERSEUS_ADMIN_URL?.trim().replace(/\/+$/, '');
  if (
    perseusUrl &&
    perseusUrl.startsWith('https://') &&
    request.method === 'GET' &&
    (pathname === '/admin' || pathname === '/admin/') &&
    extractHeaderAdminToken(request) === null
  ) {
    const redirectResp = new Response(null, {
      status: 302,
      headers: {
        Location: `${perseusUrl}/#nhi-as-code`,
      },
    });
    return applySecurityHeaders(redirectResp, {
      kind: 'html',
      noStore: true,
      extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
    });
  }

  const baseUrl =
    (env.APP_BASE_URL ?? '').trim().replace(/\/+$/, '') || new URL(request.url).origin;

  // POST /admin/login — authenticate via form token (per-IP rate limit only, no global lockout DoS — CR-22)
  if (pathname === '/admin/login') {
    if (request.method !== 'POST') {
      return errorResponse(405, 'METHOD_NOT_ALLOWED', 'Use POST /admin/login', undefined, {
        Allow: 'POST',
      });
    }
    if (!isSameOriginPost(request)) {
      return errorResponse(403, 'ORIGIN_MISMATCH', 'Cross-origin admin login rejected');
    }

    const rlKey = await buildClientRateLimitKey(request, env, 'admin_login');
    const rl = await checkRateLimit(env.DB, rlKey, { limit: 10, windowSeconds: 60 });
    const rlHeaders = buildRateLimitHeaders(rl);
    if (!rl.allowed) {
      return errorResponse(
        429,
        'RATE_LIMITED',
        'Too many admin login attempts',
        undefined,
        rlHeaders,
      );
    }

    let form: URLSearchParams;
    try {
      form = await readBoundedForm(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return errorResponse(413, err.code, err.message, undefined, rlHeaders);
      }
      return errorResponse(400, 'INVALID_FORM', 'Unable to parse login form', undefined, rlHeaders);
    }

    const candidate = form.get('token') ?? '';
    const valid = await constantTimeEqualAsync(candidate, adminSecret);
    if (!valid) {
      logAdminLoginFailureTelemetry('form');
      return htmlResponse(
        renderAdminLoginHtml({ baseUrl, errorMessage: 'Invalid administrator token.' }),
        {
          status: 401,
          noStore: true,
          extraHeaders: { ...rlHeaders, 'X-Robots-Tag': 'noindex, nofollow' },
        },
      );
    }

    const { sid, setCookie } = await issueAdminSessionCookie(request, env, adminSecret);
    await auditAdminEvent(env, `session:${sid.slice(0, 8)}`, 'admin.login_succeeded', {
      method: 'form',
      sessionPrefix: sid.slice(0, 8),
    });

    const redirectResp = new Response(null, {
      status: 303,
      headers: {
        Location: '/admin',
        'Set-Cookie': setCookie,
      },
    });
    return applySecurityHeaders(redirectResp, {
      kind: 'html',
      noStore: true,
      extraHeaders: { ...rlHeaders, 'X-Robots-Tag': 'noindex, nofollow' },
    });
  }

  // Authenticate via header token (explicit JSON error on non-GET routes including HEAD — CR-56, SEC-14)
  const headerToken = extractHeaderAdminToken(request);
  if (headerToken !== null) {
    if (request.method !== 'GET' || (pathname !== '/admin' && pathname !== '/admin/')) {
      return errorResponse(
        405,
        'HEADER_AUTH_GET_ONLY',
        'Header token authentication is supported only on GET /admin; use an authenticated session cookie with CSRF token for POST actions.',
        undefined,
        { Allow: 'GET' },
      );
    }
    const rlKey = await buildClientRateLimitKey(request, env, 'admin_header_auth');
    const rl = await checkRateLimit(env.DB, rlKey, { limit: 30, windowSeconds: 60 });
    if (!rl.allowed) {
      return errorResponse(
        429,
        'RATE_LIMITED',
        'Too many admin authentication attempts',
        undefined,
        buildRateLimitHeaders(rl),
      );
    }
    const validHeader = await constantTimeEqualAsync(headerToken, adminSecret);
    if (!validHeader) {
      logAdminLoginFailureTelemetry('header');
      return errorResponse(401, 'UNAUTHORIZED', 'Invalid administrator token');
    }
    const { sid, setCookie } = await issueAdminSessionCookie(request, env, adminSecret);
    await auditAdminEvent(env, `session:${sid.slice(0, 8)}`, 'admin.login_succeeded', {
      method: 'header',
      sessionPrefix: sid.slice(0, 8),
    });
    return renderDashboard(request, env, sid, [setCookie]);
  }

  // Reject HEAD on /admin routes (SEC-14)
  if (request.method === 'HEAD') {
    const allow = pathname === '/admin' || pathname === '/admin/' ? 'GET' : 'POST';
    return errorResponse(
      405,
      'METHOD_NOT_ALLOWED',
      `Method HEAD not allowed for ${pathname}`,
      undefined,
      { Allow: allow },
    );
  }

  const cookies = parseCookies(request.headers.get('cookie'));
  const sessionCookie = isHttpsRequest(request)
    ? cookies['__Host-nhi_admin']
    : cookies['nhi_admin'];
  const session = await verifyAdminSessionCookie(sessionCookie, adminSecret, env);

  if (!session.valid) {
    return htmlResponse(
      renderAdminLoginHtml({
        baseUrl,
        errorMessage: sessionCookie
          ? 'Session expired or invalid. Please sign in again.'
          : undefined,
      }),
      {
        status: 401,
        noStore: true,
        extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
      },
    );
  }

  // GET /admin
  if (request.method === 'GET' && (pathname === '/admin' || pathname === '/admin/')) {
    return renderDashboard(request, env, session.sid);
  }

  // POST state-changing admin routes require Origin/Sec-Fetch-Site, rate limiting, AND valid CSRF token
  if (request.method === 'POST') {
    const postRlKey = await buildClientRateLimitKey(request, env, 'admin_post');
    const postRl = await checkRateLimit(env.DB, postRlKey, { limit: 30, windowSeconds: 60 });
    if (!postRl.allowed) {
      return errorResponse(
        429,
        'RATE_LIMITED',
        'Too many admin mutation requests',
        undefined,
        buildRateLimitHeaders(postRl),
      );
    }

    if (!isSameOriginPost(request)) {
      return errorResponse(403, 'CSRF_ORIGIN_REJECTED', 'Cross-origin POST to /admin rejected');
    }

    let form: URLSearchParams;
    try {
      form = await readBoundedForm(request, BODY_LIMITS.adminFormBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) return errorResponse(413, err.code, err.message);
      return errorResponse(400, 'INVALID_FORM', 'Malformed form body');
    }

    const submittedCsrf = form.get('_csrf') ?? '';
    const expectedCsrf = await computeCsrfToken(adminSecret, session.sid);
    const csrfOk = await constantTimeEqualAsync(submittedCsrf, expectedCsrf);
    if (!csrfOk) {
      return errorResponse(403, 'INVALID_CSRF_TOKEN', 'CSRF token validation failed');
    }

    if (pathname === '/admin/logout') {
      // Server-side session revocation in D1 `admin_sessions` (CR-55)
      await revokeAdminSession(env.DB, session.sid);
      await auditAdminEvent(env, `session:${session.sid.slice(0, 8)}`, 'admin.logout', {
        sessionPrefix: session.sid.slice(0, 8),
      });
      const clearCookie = buildSessionSetCookieHeader(request, '', 0);
      const resp = new Response(null, {
        status: 303,
        headers: {
          Location: '/admin',
          'Set-Cookie': clearCookie,
        },
      });
      return applySecurityHeaders(resp, {
        kind: 'html',
        noStore: true,
        extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
      });
    }

    if (pathname === '/admin/canary') {
      const result = await runScheduled('0 3 * * *', env);
      await auditAdminEvent(env, `session:${session.sid.slice(0, 8)}`, 'admin.canary_triggered', {
        ok: result.ok,
        steps: result.steps.length,
      });
      const resp = new Response(null, {
        status: 303,
        headers: { Location: `/admin?flash=${result.ok ? 'canary_ok' : 'canary_fail'}` },
      });
      return applySecurityHeaders(resp, {
        kind: 'html',
        noStore: true,
        extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
      });
    }

    if (pathname === '/admin/checklist/toggle') {
      const itemId = form.get('id')?.trim() ?? '';
      const doneRaw = form.get('done')?.trim() ?? '';
      const noteRaw = form.get('note');
      if (!itemId || !ALLOWED_CHECKLIST_IDS.has(itemId)) {
        return errorResponse(400, 'INVALID_CHECKLIST_ID', 'Unknown founder checklist item ID');
      }
      if (doneRaw !== '0' && doneRaw !== '1') {
        return errorResponse(400, 'INVALID_DONE_FLAG', 'done must be 0 or 1');
      }
      const done = doneRaw === '1';
      const note = typeof noteRaw === 'string' && noteRaw.trim().length > 0 ? noteRaw.trim().slice(0, 500) : undefined;
      await setAdminChecklistItem(env.DB, itemId, done, note);
      await auditAdminEvent(env, `session:${session.sid.slice(0, 8)}`, 'admin.checklist_updated', {
        itemId,
        done,
      });
      const resp = new Response(null, {
        status: 303,
        headers: { Location: '/admin?flash=checklist_updated' },
      });
      return applySecurityHeaders(resp, {
        kind: 'html',
        noStore: true,
        extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
      });
    }

    if (pathname === '/admin/orgs/toggle-trust') {
      const orgId = form.get('org_id')?.trim() ?? '';
      const enable = form.get('enable') === '1' ? 1 : 0;
      if (!orgId) {
        return errorResponse(400, 'MISSING_ORG_ID', 'org_id is required');
      }
      const existingOrg = await getOrgById(env.DB, orgId);
      if (!existingOrg) {
        return errorResponse(404, 'ORG_NOT_FOUND', 'Organization not found');
      }
      await env.DB.prepare('UPDATE orgs SET trust_badge_public = ?, updated_at = ? WHERE id = ?')
        .bind(enable, new Date().toISOString(), existingOrg.id)
        .run();

      await appendAuditLog(env.DB, {
        orgId: existingOrg.id,
        actorType: 'admin',
        actorId: `session:${session.sid.slice(0, 8)}`,
        action: enable === 1 ? 'org.public_trust_enabled' : 'org.public_trust_disabled',
        resourceType: 'org',
        resourceId: existingOrg.id,
        details: { trustBadgePublic: enable === 1 },
      });

      const resp = new Response(null, {
        status: 303,
        headers: { Location: '/admin?flash=trust_updated' },
      });
      return applySecurityHeaders(resp, {
        kind: 'html',
        noStore: true,
        extraHeaders: { 'X-Robots-Tag': 'noindex, nofollow' },
      });
    }
  }

  return errorResponse(404, 'ADMIN_ROUTE_NOT_FOUND', 'Unknown /admin route');
}
