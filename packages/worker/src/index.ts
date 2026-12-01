/**
 * @nhi-as-code/worker — Cloudflare Workers Control-Plane Entrypoint.
 *
 * SECURITY & HTTP INVARIANTS:
 * - Zero external dependencies (`dependencies: {}`).
 * - Zero module-level mutable request state (INV-6).
 * - Global security headers applied to EVERY response, including errors (INV-6).
 * - Supports `HEAD` on all `GET` routes, returns `405` with RFC 9110 `Allow` header on disallowed
 *   methods, normalizes trailing slashes, and returns `400 BAD_REQUEST` on malformed URI encoding
 *   without 5xx log pollution (CR-58, CR-59, L-12).
 * - Node-only SQLite adapter lives strictly in `./node-sqlite-adapter.ts` (never imported here).
 */

import { RawSecretDetectedError } from '../../core/src/crypto.ts';
import { redactSecrets, SecretScanLimitError } from '../../core/src/secret-guard.ts';
import { handleAdminRequest } from './admin.ts';
import {
  handleCreateBillingCheckout,
  handleCreateGitHubSetupState,
  handleGitHubSetupCallback,
  handleHealth,
  handleIngestDigest,
  handleJwks,
  handleOrgEvidence,
  handleOrgInventory,
  handleOrgOffboard,
  handleOrgRemediate,
  handlePublicBadgeSvg,
  handleScanWorkflow,
  handleSecurityTxt,
  handleX402Attest,
  resolveSecurityContactEmail,
} from './api.ts';
import { runScheduled } from './cron.ts';
import {
  buildClientRateLimitKey,
  buildRateLimitHeaders,
  checkRateLimit,
  resolveRouteRateLimit,
} from './rate-limit.ts';
import {
  errorResponse,
  generateCspNonce,
  htmlResponse,
  textResponse,
} from './security.ts';
import {
  getLatestSnapshotForOrg,
  getOrgBySlug,
  resolveSigningKeys,
  verifyPersistedTrustAttestation,
} from './storage.ts';
import type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  ExecutionContextLike,
  R2LikeBucket,
  ScheduledRunResult,
  WorkerEnv,
} from './types.ts';
import { renderDocsPageHtml } from './web/docs.ts';
import { renderLandingHtml } from './web/landing.ts';
import { renderLegalPageHtml } from './web/legal.ts';
import { renderLlmsTxt } from './web/llms-txt.ts';
import { renderSecurityPageHtml } from './web/security-page.ts';
import { renderTrustPortalHtml } from './web/trust.ts';
import { handleGitHubWebhook, handlePolarWebhook } from './webhooks.ts';

export type {
  D1LikeDatabase,
  D1PreparedStatementLike,
  D1ResultLike,
  ExecutionContextLike,
  R2LikeBucket,
  ScheduledRunResult,
  WorkerEnv,
};
export { runScheduled };

const ORG_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

function methodNotAllowed(method: string, pathname: string, allow: string): Response {
  return errorResponse(405, 'METHOD_NOT_ALLOWED', `Method ${method} not allowed for ${pathname}`, undefined, {
    Allow: allow,
  });
}

async function stripBodyForHead(response: Response): Promise<Response> {
  try {
    await response.body?.cancel();
  } catch {
    // ignore cancel error
  }
  return new Response(null, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

function safeDecodeParam(raw: string): string {
  return decodeURIComponent(raw);
}

async function routeRequest(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  // Normalize trailing slashes including `///` -> `/` (L-12, SEC-34)
  const pathname = url.pathname.replace(/\/+$/, '') || '/';
  const origMethod = request.method.toUpperCase();
  const isHead = origMethod === 'HEAD';
  const method = isHead ? 'GET' : origMethod;

  // Well-known & Health endpoints
  if (pathname === '/api/health') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleHealth(env);
  }
  if (pathname === '/.well-known/nhi-jwks.json') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleJwks(env);
  }
  if (pathname === '/.well-known/security.txt') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return handleSecurityTxt(env);
  }
  if (pathname === '/llms.txt') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return textResponse(renderLlmsTxt(env.APP_BASE_URL), 200, 'text/plain; charset=utf-8', 'public, max-age=3600');
  }

  // Public Web UI routes
  const showcaseSlug = (env.PUBLIC_SHOWCASE_ORG_SLUG ?? '').trim().toLowerCase();
  if (pathname === '/') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const nonce = generateCspNonce();
    return htmlResponse(renderLandingHtml(env, nonce), { status: 200, nonce });
  }
  if (pathname === '/security') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderSecurityPageHtml(showcaseSlug, resolveSecurityContactEmail(env)), { status: 200 });
  }
  if (pathname === '/docs') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderDocsPageHtml(showcaseSlug), { status: 200 });
  }
  if (pathname === '/legal/terms') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderLegalPageHtml('terms', env), { status: 200 });
  }
  if (pathname === '/legal/privacy') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderLegalPageHtml('privacy', env), { status: 200 });
  }
  if (pathname === '/legal/security') {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    return htmlResponse(renderLegalPageHtml('security', env), { status: 200 });
  }

  // Public Trust Portal (`/trust/:org`) — opt-in ONLY (`trust_badge_public === 1`) + rate-limited
  const trustMatch = /^\/trust\/([^/]+)$/.exec(pathname);
  if (trustMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const rlKey = await buildClientRateLimitKey(request, env, 'public_trust');
    const rl = await checkRateLimit(env.DB, rlKey, {
      limit: resolveRouteRateLimit(env, 60),
    });
    if (!rl.allowed) {
      return errorResponse(
        429,
        'RATE_LIMITED',
        'Too many trust portal requests',
        undefined,
        buildRateLimitHeaders(rl),
      );
    }

    const slug = safeDecodeParam(trustMatch[1] ?? '').toLowerCase();
    if (!ORG_SLUG_RE.test(slug)) {
      return errorResponse(404, 'TRUST_PORTAL_NOT_FOUND', 'Public trust portal not found');
    }
    const org = await getOrgBySlug(env.DB, slug);
    if (!org || org.trust_badge_public !== 1) {
      return errorResponse(
        404,
        'TRUST_PORTAL_NOT_FOUND',
        'Public trust portal is not enabled for this organization',
      );
    }
    const snapshot = await getLatestSnapshotForOrg(env.DB, org.id);
    const signing = resolveSigningKeys(env);
    let signedAttestation:
      | {
          readonly canonicalPayload: string;
          readonly digestSha256: string;
          readonly signatureB64Url: string;
          readonly keyId: string;
        }
      | undefined;

    if (snapshot) {
      // SEC-04: Serve persisted ingest-signed `trust_attestation_json` ONLY — fail closed 503 if missing/tampered!
      if (!signing) {
        return errorResponse(
          503,
          'SIGNING_KEY_UNAVAILABLE',
          'Ed25519 verification key is not configured for trust portal attestation',
        );
      }
      const verified = await verifyPersistedTrustAttestation(org, snapshot, signing);
      if (!verified) {
        return errorResponse(
          503,
          'ATTESTATION_INTEGRITY_FAILED',
          'Persisted signed trust attestation is unavailable or failed cryptographic verification',
        );
      }
      signedAttestation = {
        canonicalPayload: verified.canonicalPayload,
        digestSha256: verified.digestSha256,
        signatureB64Url: verified.signatureB64Url,
        keyId: verified.keyId,
      };
    }

    const nonce = signedAttestation ? generateCspNonce() : undefined;
    return htmlResponse(
      renderTrustPortalHtml({
        org,
        snapshot,
        signedAttestation,
        nonce: nonce ?? '',
        appBaseUrl: env.APP_BASE_URL,
        showcaseOrgSlug: showcaseSlug,
      }),
      { status: 200, nonce, cacheControl: signedAttestation ? undefined : 'public, max-age=60' },
    );
  }

  // Public SVG Badge (`/badge/:org.svg`) — opt-in ONLY, slug-validated & rate-limited
  const badgeMatch = /^\/badge\/([^/]+)\.svg$/.exec(pathname);
  if (badgeMatch) {
    if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
    const rlKey = await buildClientRateLimitKey(request, env, 'public_badge');
    const rl = await checkRateLimit(env.DB, rlKey, {
      limit: resolveRouteRateLimit(env, 120),
    });
    if (!rl.allowed) {
      return errorResponse(
        429,
        'RATE_LIMITED',
        'Too many badge requests',
        undefined,
        buildRateLimitHeaders(rl),
      );
    }

    const slug = safeDecodeParam(badgeMatch[1] ?? '').toLowerCase();
    if (!ORG_SLUG_RE.test(slug)) {
      return errorResponse(404, 'BADGE_NOT_FOUND', 'Public trust badge not found');
    }
    return handlePublicBadgeSvg(env, slug);
  }

  // Public & Authenticated API v1 routes
  if (pathname === '/api/v1/scan/workflow') {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleScanWorkflow(request, env);
  }
  if (pathname === '/api/v1/ingests/digest') {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleIngestDigest(request, env, ctx);
  }
  if (pathname === '/api/v1/github/setup-callback') {
    // SEC-14: Mutating GET route MUST reject HEAD (405, Allow: GET)
    if (origMethod !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET');
    return handleGitHubSetupCallback(request, env);
  }

  const ghSetupMatch = /^\/api\/v1\/orgs\/([^/]+)\/github\/setup-state$/.exec(pathname);
  if (ghSetupMatch) {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    const orgParam = safeDecodeParam(ghSetupMatch[1] ?? '');
    return handleCreateGitHubSetupState(request, env, orgParam, ctx);
  }

  const billingCheckoutMatch = /^\/api\/v1\/orgs\/([^/]+)\/billing\/checkout$/.exec(pathname);
  if (billingCheckoutMatch) {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    const orgParam = safeDecodeParam(billingCheckoutMatch[1] ?? '');
    return handleCreateBillingCheckout(request, env, orgParam, ctx);
  }

  const orgApiMatch = /^\/api\/v1\/orgs\/([^/]+)\/(inventory|evidence|remediate|offboard)$/.exec(pathname);
  if (orgApiMatch) {
    const orgParam = safeDecodeParam(orgApiMatch[1] ?? '');
    const action = orgApiMatch[2] ?? '';
    if (action === 'inventory') {
      if (method !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET, HEAD');
      return handleOrgInventory(request, env, orgParam, ctx);
    }
    if (action === 'evidence') {
      // SEC-14: Mutating GET route (R2 write + audit_log append) MUST reject HEAD (405, Allow: GET)
      if (origMethod !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET');
      return handleOrgEvidence(request, env, orgParam, ctx);
    }
    if (action === 'remediate') {
      if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
      return handleOrgRemediate(request, env, orgParam, ctx);
    }
    if (action === 'offboard') {
      if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
      return handleOrgOffboard(request, env, orgParam, ctx);
    }
  }

  // Optional x402 M2M Attestation (mutating payment settlement -> reject HEAD — SEC-14)
  const x402Match = /^\/api\/v1\/x402\/attest\/([^/]+)$/.exec(pathname);
  if (x402Match) {
    if (origMethod !== 'GET') return methodNotAllowed(origMethod, pathname, 'GET');
    const slug = safeDecodeParam(x402Match[1] ?? '').toLowerCase();
    return handleX402Attest(request, env, slug);
  }

  // Webhooks
  if (pathname === '/webhooks/github') {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handleGitHubWebhook(request, env);
  }
  if (pathname === '/webhooks/polar') {
    if (origMethod !== 'POST') return methodNotAllowed(origMethod, pathname, 'POST');
    return handlePolarWebhook(request, env);
  }

  // Admin Console (NEVER rewrite HEAD -> GET — SEC-14)
  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    return handleAdminRequest(request, env, pathname);
  }

  return errorResponse(404, 'NOT_FOUND', `Route not found: ${pathname}`);
}

export async function handleRequest(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const isHead = request.method.toUpperCase() === 'HEAD';
  let response: Response;
  try {
    response = await routeRequest(request, env, ctx);
  } catch (err) {
    if (err instanceof URIError) {
      // Malformed percent-encoding is a client 400 error, never a 500 log event (CR-59)
      response = errorResponse(400, 'BAD_REQUEST', 'Malformed URL encoding');
    } else if (err instanceof RawSecretDetectedError) {
      response = errorResponse(422, err.code, 'Raw secret material rejected by Zero-Secret Firewall');
    } else if (err instanceof SecretScanLimitError) {
      response = errorResponse(413, err.code, err.message);
    } else {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'unhandled_worker_error',
          errorName: err instanceof Error ? err.name : 'UnknownError',
          message: redactSecrets(err instanceof Error ? err.message : 'Unexpected failure').slice(0, 240),
          timestamp: new Date().toISOString(),
        }),
      );
      response = errorResponse(500, 'INTERNAL_ERROR', 'Internal control-plane error');
    }
  }
  // SEC-14 & SEC-34: Strip & cancel body centrally on ALL HEAD responses (including 4xx/5xx)
  return isHead ? stripBodyForHead(response) : response;
}

const worker = {
  async fetch(
    request: Request,
    env: WorkerEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    return handleRequest(request, env, ctx);
  },

  async scheduled(
    controller: { readonly cron: string },
    env: WorkerEnv,
    ctx?: ExecutionContextLike,
  ): Promise<void> {
    const promise = runScheduled(controller.cron, env).catch((err) => {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'scheduled_cron_error',
          cron: controller.cron,
          errorName: err instanceof Error ? err.name : 'UnknownError',
          message: redactSecrets(err instanceof Error ? err.message : 'Scheduled execution failed').slice(0, 240),
          timestamp: new Date().toISOString(),
        }),
      );
    });
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(promise);
    } else {
      await promise;
    }
  },
};

export default worker;
