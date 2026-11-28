/**
 * Hardened `/admin` Operator Console Controller (INV-3, INV-6, CR-22, CR-29, CR-55, CR-56, L-11).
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
 * 8. `script-src 'none'` CSP and `Cache-Control: no-store` on every `/admin` response.
 */

import {
  constantTimeEqualAsync,
  hmacSha256Hex,
  randomHex,
} from '../../core/src/crypto.ts';
import { BODY_LIMITS, PayloadTooLargeError, readBoundedForm } from './body.ts';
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
} from './security.ts';
import {
  appendAdminAuditLog,
  appendAuditLog,
  createAdminSession,
  getOrgById,
  isAdminSessionActive,
  listCanaryRuns,
  listOrgsWithLatestPosture,
  listRecentAuditLogs,
  listRemediationPrs,
  listSubscriptions,
  revokeAdminSession,
} from './storage.ts';
import type { WorkerEnv } from './types.ts';
import { renderAdminDashboardHtml, renderAdminLoginHtml } from './web/admin-ui.ts';

const MIN_ADMIN_TOKEN_LEN = 32;
const SESSION_TTL_SECONDS = 2 * 3600; // 2 hours (CR-55)
const ADMIN_PAGE_SIZE = 25;

const ALLOWED_FLASH_MESSAGES: Readonly<Record<string, string>> = {
  canary_ok: 'Synthetic canary finished: ALL CHECKS PASSED.',
  canary_fail: 'Synthetic canary finished: FAILURES DETECTED.',
  trust_updated: 'Updated public trust portal setting.',
};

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
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite !== undefined && secFetchSite !== '' && secFetchSite !== 'same-origin') {
    return false;
  }

  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(request.url).origin;
  } catch {
    return false;
  }

  const origin = request.headers.get('origin')?.trim();
  if (origin) {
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

async function renderDashboard(
  request: Request,
  env: WorkerEnv,
  sid: string,
  setCookies?: readonly string[],
): Promise<Response> {
  const secret = env.ADMIN_DASHBOARD_TOKEN!;
  const csrfToken = await computeCsrfToken(secret, sid);
  const url = new URL(request.url);
  const rawPage = Number.parseInt(url.searchParams.get('page') ?? '1', 10);
  const page = Number.isFinite(rawPage) && rawPage >= 1 && rawPage <= 1000 ? rawPage : 1;
  const offset = (page - 1) * ADMIN_PAGE_SIZE;
  const flashCode = url.searchParams.get('flash') ?? '';
  const flashMessage = ALLOWED_FLASH_MESSAGES[flashCode];

  const [orgSummaries, remediationPrs, subscriptions, recentAudit, canaryRuns] = await Promise.all([
    listOrgsWithLatestPosture(env.DB, ADMIN_PAGE_SIZE, offset),
    listRemediationPrs(env.DB, 30),
    listSubscriptions(env.DB, 30),
    listRecentAuditLogs(env.DB, 30),
    listCanaryRuns(env.DB, 10),
  ]);

  const html = renderAdminDashboardHtml({
    csrfToken,
    flashMessage,
    page,
    hasMoreOrgs: orgSummaries.length === ADMIN_PAGE_SIZE,
    orgSummaries,
    remediationPrs,
    subscriptions,
    recentAudit,
    canaryRuns,
  });

  return htmlResponse(html, {
    status: 200,
    noStore: true,
    setCookies,
  });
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

  // POST /admin/login — authenticate via form token (per-IP rate limit only, no global lockout DoS — CR-22)
  if (pathname === '/admin/login') {
    if (request.method !== 'POST') {
      return errorResponse(405, 'METHOD_NOT_ALLOWED', 'Use POST /admin/login', undefined, { Allow: 'POST' });
    }
    if (!isSameOriginPost(request)) {
      return errorResponse(403, 'ORIGIN_MISMATCH', 'Cross-origin admin login rejected');
    }

    const rlKey = await buildClientRateLimitKey(request, env, 'admin_login');
    const rl = await checkRateLimit(env.DB, rlKey, { limit: 10, windowSeconds: 60 });
    const rlHeaders = buildRateLimitHeaders(rl);
    if (!rl.allowed) {
      return errorResponse(429, 'RATE_LIMITED', 'Too many admin login attempts', undefined, rlHeaders);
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
        renderAdminLoginHtml({ errorMessage: 'Invalid administrator token.' }),
        { status: 401, noStore: true, extraHeaders: rlHeaders },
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
      extraHeaders: rlHeaders,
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
    return errorResponse(405, 'METHOD_NOT_ALLOWED', `Method HEAD not allowed for ${pathname}`, undefined, {
      Allow: allow,
    });
  }

  const cookies = parseCookies(request.headers.get('cookie'));
  const sessionCookie = isHttpsRequest(request)
    ? cookies['__Host-nhi_admin']
    : cookies['nhi_admin'];
  const session = await verifyAdminSessionCookie(sessionCookie, adminSecret, env);

  if (!session.valid) {
    return htmlResponse(
      renderAdminLoginHtml({
        errorMessage: sessionCookie ? 'Session expired or invalid. Please sign in again.' : undefined,
      }),
      { status: 401, noStore: true },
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
      return applySecurityHeaders(resp, { kind: 'html', noStore: true });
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
      return applySecurityHeaders(resp, { kind: 'html', noStore: true });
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
      return applySecurityHeaders(resp, { kind: 'html', noStore: true });
    }
  }

  return errorResponse(404, 'ADMIN_ROUTE_NOT_FOUND', 'Unknown /admin route');
}
