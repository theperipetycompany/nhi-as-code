/**
 * Hardened Inbound Webhook Handlers: GitHub App & Polar Billing (INV-3, INV-6, CR-05, CR-24, CR-25, CR-26, CR-69, CR-71).
 *
 * SECURITY & RELIABILITY CONTROLS:
 * 1. Bounded streaming body read (`BODY_LIMITS.webhookBytes` = 256 KiB -> HTTP 413).
 * 2. Constant-time WebCrypto HMAC-SHA256 verification over exact raw bytes BEFORE JSON parse.
 * 3. Polar timestamp freshness validation (`|now - ts| <= 300` seconds).
 * 4. Parse & validate BEFORE executing `webhook_deliveries` insert + state mutations ATOMICALLY
 *    in ONE `env.DB.batch()` transaction so transient failures roll back cleanly without burning retries (CR-25).
 * 5. Polar allowlists ONLY `subscription.*` events (ignores `order.paid` etc. — CR-05), honors
 *    `cancel_at_period_end` until `subscription.revoked` (CR-24), and maps plans via `POLAR_*_PRODUCT_ID` (CR-69).
 * 6. GitHub never binds unlinked orgs via unverified `account.login -> orgs.slug` (CR-26), restricts
 *    `unsuspend` to active rows, scopes `pull_request` to active unsuspended installations, handles
 *    `installation_target.renamed` & `new_permissions_accepted`, and runs `assertZeroRawSecrets` strictly
 *    on extracted persisted fields (CR-71).
 */

import {
  assertZeroRawSecrets,
  base64ToBytes,
  bytesToUtf8,
  constantTimeEqualAsync,
  hexToBytes,
  hmacSha256Hex,
  randomHex,
  RawSecretDetectedError,
  redactObjectSecrets,
  sha256Hex,
  utf8ToBytes,
  verifyHmacSha256,
} from '../../core/src/crypto.ts';
import { SecretScanLimitError } from '../../core/src/secret-guard.ts';
import type { PlanTier } from '../../core/src/types.ts';
import {
  assertNoPrototypePollution,
  BODY_LIMITS,
  InvalidBodyError,
  PayloadTooLargeError,
  readBoundedBytes,
} from './body.ts';
import {
  buildClientRateLimitKey,
  buildRateLimitHeaders,
  checkRateLimit,
  resolveRouteRateLimit,
} from './rate-limit.ts';
import { errorResponse, jsonResponse } from './security.ts';
import {
  appendAuditLog,
  getOrgById,
  getOrgBySlug,
  hasWebhookDelivery,
} from './storage.ts';
import type { D1PreparedStatementLike, WorkerEnv } from './types.ts';

const MAX_WEBHOOK_SKEW_SECONDS = 300; // 5 minutes per INV-3
const WEBHOOK_DEDUP_TTL_SECONDS = 86_400 * 7;

const ALLOWED_POLAR_SUBSCRIPTION_EVENTS = new Set<string>([
  'subscription.created',
  'subscription.updated',
  'subscription.active',
  'subscription.canceled',
  'subscription.uncanceled',
  'subscription.revoked',
]);

function toBuf(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

function isUniqueConstraintError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return msg.includes('unique');
}

function buildDeliveryClaimStatement(
  env: WorkerEnv,
  provider: 'github' | 'polar',
  deliveryId: string,
  payloadSha256: string,
): D1PreparedStatementLike {
  const now = new Date();
  const expires = new Date(now.getTime() + WEBHOOK_DEDUP_TTL_SECONDS * 1000);
  return env.DB.prepare(
    `INSERT INTO webhook_deliveries (
       provider, delivery_id, payload_sha256, received_at, expires_at
     ) VALUES (?, ?, ?, ?, ?)`,
  ).bind(
    provider,
    deliveryId.slice(0, 128),
    payloadSha256,
    now.toISOString(),
    expires.toISOString(),
  );
}

/**
 * Verifies a Standard Webhooks / Polar HMAC-SHA256 signature (`v1,<base64>` or `sha256=<hex>`)
 * strictly in constant time via WebCrypto `crypto.subtle.verify`.
 */
async function verifyPolarSignature(
  secret: string,
  webhookId: string,
  webhookTimestamp: string,
  rawBytes: Uint8Array,
  signatureHeader: string,
): Promise<boolean> {
  const trimmedSecret = secret.trim();
  if (!trimmedSecret) return false;

  let secretBytes: Uint8Array;
  if (trimmedSecret.startsWith('whsec_')) {
    try {
      secretBytes = base64ToBytes(trimmedSecret.slice('whsec_'.length));
    } catch {
      secretBytes = utf8ToBytes(trimmedSecret);
    }
  } else {
    secretBytes = utf8ToBytes(trimmedSecret);
  }

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    toBuf(secretBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify'],
  );

  const signedPayload = utf8ToBytes(`${webhookId}.${webhookTimestamp}.${bytesToUtf8(rawBytes)}`);
  const signedBuf = toBuf(signedPayload);

  const tokens = signatureHeader.trim().split(/\s+/).filter(Boolean);
  for (const token of tokens) {
    if (token.startsWith('v1,')) {
      try {
        const sigBytes = base64ToBytes(token.slice(3));
        if (sigBytes.byteLength !== 32) continue;
        const ok = await globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), signedBuf);
        if (ok) return true;
      } catch {
        continue;
      }
    } else if (/^(?:sha256=)?[0-9a-fA-F]{64}$/.test(token)) {
      try {
        const hexPart = token.replace(/^sha256=/i, '');
        const sigBytes = hexToBytes(hexPart);
        if (sigBytes.byteLength !== 32) continue;
        const ok = await globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), signedBuf);
        if (ok) return true;
      } catch {
        continue;
      }
    }
  }

  return false;
}

function parseSafeWebhookJson(rawBytes: Uint8Array): Record<string, unknown> {
  const rawText = bytesToUtf8(rawBytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText, (key, value) => {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        throw new InvalidBodyError('Forbidden JSON key rejected', 'PROTOTYPE_POLLUTION_REJECTED');
      }
      return value;
    });
  } catch (err) {
    if (err instanceof InvalidBodyError) throw err;
    throw new InvalidBodyError('Malformed webhook JSON body');
  }
  assertNoPrototypePollution(parsed);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InvalidBodyError('Webhook JSON payload must be an object');
  }
  return parsed as Record<string, unknown>;
}

/**
 * `POST /webhooks/github`
 * Verifies `X-Hub-Signature-256` over raw bytes, parses & validates first,
 * then executes replay claim + state mutations atomically in `env.DB.batch()`.
 */
export async function handleGitHubWebhook(request: Request, env: WorkerEnv): Promise<Response> {
  if (!env.GITHUB_WEBHOOK_SECRET || env.GITHUB_WEBHOOK_SECRET.length < 16) {
    return errorResponse(503, 'WEBHOOK_NOT_CONFIGURED', 'GitHub webhook secret is not configured');
  }

  const rlKey = await buildClientRateLimitKey(request, env, 'webhook_github');
  const rl = await checkRateLimit(env.DB, rlKey, {
    limit: resolveRouteRateLimit(env, 120),
  });
  if (!rl.allowed) {
    return errorResponse(
      429,
      'RATE_LIMITED',
      'GitHub webhook rate limit exceeded',
      undefined,
      buildRateLimitHeaders(rl),
    );
  }

  let rawBytes: Uint8Array;
  try {
    rawBytes = await readBoundedBytes(request, BODY_LIMITS.webhookBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return errorResponse(413, err.code, err.message);
    }
    return errorResponse(400, 'BODY_READ_ERROR', 'Failed to read webhook body');
  }

  const sigHeader = request.headers.get('x-hub-signature-256');
  const deliveryId = request.headers.get('x-github-delivery')?.trim() ?? '';
  const eventType = request.headers.get('x-github-event')?.trim() ?? 'unknown';

  if (!sigHeader || !sigHeader.startsWith('sha256=')) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'Missing or invalid X-Hub-Signature-256 header');
  }

  const verified = await verifyHmacSha256(env.GITHUB_WEBHOOK_SECRET, rawBytes, sigHeader);
  if (!verified) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'GitHub webhook signature verification failed');
  }

  if (deliveryId.length < 4 || deliveryId.length > 128) {
    return errorResponse(400, 'MISSING_DELIVERY_ID', 'Valid X-GitHub-Delivery header is required');
  }

  // Parse JSON BEFORE claiming delivery ID so invalid payloads don't burn retry IDs (CR-25)
  let payload: Record<string, unknown>;
  try {
    payload = parseSafeWebhookJson(rawBytes);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON payload';
    return errorResponse(400, 'INVALID_BODY', msg);
  }

  const payloadSha = sha256Hex(rawBytes);
  if (await hasWebhookDelivery(env.DB, 'github', deliveryId)) {
    return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate GitHub webhook delivery rejected');
  }

  const nowIso = new Date().toISOString();
  const batch: D1PreparedStatementLike[] = [
    buildDeliveryClaimStatement(env, 'github', deliveryId, payloadSha),
  ];
  let auditTask: {
    readonly orgId: string;
    readonly action: string;
    readonly resourceType: string;
    readonly resourceId: string;
    readonly details: Record<string, unknown>;
  } | null = null;
  let ignored = false;
  let note: string | undefined;

  if (eventType === 'ping') {
    // Claim delivery atomically and return
  } else if (eventType === 'installation') {
    const action = typeof payload.action === 'string' ? payload.action : '';
    const inst = (payload.installation ?? {}) as Record<string, unknown>;
    const extId = inst.id !== undefined && inst.id !== null ? String(inst.id) : '';
    const account = (inst.account ?? {}) as Record<string, unknown>;
    const login = typeof account.login === 'string' ? account.login : '';
    const repoSel = inst.repository_selection === 'all' ? 'all' : 'selected';
    const rawPerms =
      inst.permissions && typeof inst.permissions === 'object' ? inst.permissions : {};

    // Scope INV-2 check strictly to extracted persisted fields (CR-71)
    try {
      assertZeroRawSecrets({ action, extId, login, permissions: rawPerms }, 'webhooks.github.installation');
    } catch (err) {
      if (err instanceof RawSecretDetectedError) {
        return errorResponse(422, err.code, 'Raw secret material detected and rejected in webhook metadata');
      }
      if (err instanceof SecretScanLimitError) {
        return errorResponse(413, err.code, err.message);
      }
      throw err;
    }

    const permissionsJson = JSON.stringify(redactObjectSecrets(rawPerms));

    if (extId) {
      const existing = await env.DB.prepare(
        'SELECT id, org_id, active, account_login FROM github_installations WHERE external_installation_id = ? LIMIT 1',
      )
        .bind(extId)
        .first<{ id: string; org_id: string; active: number; account_login: string }>();

      if (action === 'created') {
        if (!existing) {
          // Do NOT blindly bind unlinked orgs by matching account.login -> orgs.slug (CR-26)!
          // Binding must happen through authenticated `/api/v1/orgs/:org/github/setup-state` + `/api/v1/github/setup-callback`.
          ignored = true;
          note = 'Unbound installation requires authenticated GitHub App setup callback';
        } else if (existing.active !== 1) {
          // Never resurrect a previously deleted installation on out-of-order `installation.created` (SEC-39)
          ignored = true;
          note = 'Ignored out-of-order installation.created for deleted installation';
        } else {
          // Only update metadata for the already-verified active installation owner
          if (login && existing.account_login.toLowerCase() !== login.toLowerCase()) {
            return errorResponse(
              409,
              'CROSS_ORG_OWNERSHIP_CONFLICT',
              'GitHub installation ID is already bound to a different organization',
            );
          }
          batch.push(
            env.DB.prepare(
              `UPDATE github_installations
               SET repository_selection = ?, permissions_json = ?, suspended_at = NULL, updated_at = ?
               WHERE external_installation_id = ? AND org_id = ? AND active = 1`,
            ).bind(repoSel, permissionsJson, nowIso, extId, existing.org_id),
          );
          auditTask = {
            orgId: existing.org_id,
            action: 'github_app.installation_created',
            resourceType: 'github_installation',
            resourceId: extId,
            details: { accountLogin: existing.account_login, repositorySelection: repoSel },
          };
        }
      } else if (action === 'new_permissions_accepted' && existing && existing.active === 1) {
        batch.push(
          env.DB.prepare(
            `UPDATE github_installations
             SET permissions_json = ?, updated_at = ?
             WHERE external_installation_id = ? AND org_id = ? AND active = 1`,
          ).bind(permissionsJson, nowIso, extId, existing.org_id),
        );
        auditTask = {
          orgId: existing.org_id,
          action: 'github_app.permissions_updated',
          resourceType: 'github_installation',
          resourceId: extId,
          details: { accountLogin: existing.account_login },
        };
      } else if (action === 'unsuspend' && existing) {
        // Restrict unsuspend strictly to active = 1 (never resurrect deleted installations — CR-26)
        if (existing.active === 1) {
          batch.push(
            env.DB.prepare(
              `UPDATE github_installations
               SET suspended_at = NULL, updated_at = ?
               WHERE external_installation_id = ? AND org_id = ? AND active = 1`,
            ).bind(nowIso, extId, existing.org_id),
          );
          auditTask = {
            orgId: existing.org_id,
            action: 'github_app.installation_unsuspend',
            resourceType: 'github_installation',
            resourceId: extId,
            details: { accountLogin: existing.account_login },
          };
        } else {
          ignored = true;
        }
      } else if ((action === 'deleted' || action === 'suspend') && existing) {
        batch.push(
          env.DB.prepare(
            `UPDATE github_installations
             SET active = ?, suspended_at = ?, updated_at = ?
             WHERE external_installation_id = ? AND org_id = ?`,
          ).bind(
            action === 'deleted' ? 0 : existing.active,
            action === 'suspend' ? nowIso : existing.active === 1 ? null : nowIso,
            nowIso,
            extId,
            existing.org_id,
          ),
        );
        auditTask = {
          orgId: existing.org_id,
          action: `github_app.installation_${action}`,
          resourceType: 'github_installation',
          resourceId: extId,
          details: { accountLogin: existing.account_login },
        };
      }
    }
  } else if (eventType === 'installation_target') {
    const action = typeof payload.action === 'string' ? payload.action : '';
    const inst = (payload.installation ?? {}) as Record<string, unknown>;
    const extId = inst.id !== undefined && inst.id !== null ? String(inst.id) : '';
    const account = (payload.account ?? {}) as Record<string, unknown>;
    const newLogin = typeof account.login === 'string' ? account.login.trim() : '';

    try {
      assertZeroRawSecrets({ action, extId, newLogin }, 'webhooks.github.installation_target');
    } catch (err) {
      if (err instanceof RawSecretDetectedError) {
        return errorResponse(422, err.code, 'Raw secret material rejected in webhook metadata');
      }
      throw err;
    }

    if (action === 'renamed' && extId && newLogin && newLogin.length <= 64) {
      const existing = await env.DB.prepare(
        'SELECT id, org_id, account_login FROM github_installations WHERE external_installation_id = ? AND active = 1 LIMIT 1',
      )
        .bind(extId)
        .first<{ id: string; org_id: string; account_login: string }>();

      if (existing) {
        batch.push(
          env.DB.prepare(
            `UPDATE github_installations SET account_login = ?, updated_at = ?
             WHERE external_installation_id = ? AND org_id = ? AND active = 1`,
          ).bind(newLogin, nowIso, extId, existing.org_id),
        );
        auditTask = {
          orgId: existing.org_id,
          action: 'github_app.account_renamed',
          resourceType: 'github_installation',
          resourceId: extId,
          details: { previousLogin: existing.account_login, newLogin },
        };
      }
    }
  } else if (eventType === 'pull_request') {
    const action = typeof payload.action === 'string' ? payload.action : '';
    const pr = (payload.pull_request ?? {}) as Record<string, unknown>;
    const repo = (payload.repository ?? {}) as Record<string, unknown>;
    const instObj = (payload.installation ?? {}) as Record<string, unknown>;
    const extInstId = instObj.id !== undefined && instObj.id !== null ? String(instObj.id) : '';
    const fullName = typeof repo.full_name === 'string' ? repo.full_name : '';
    const prNumber = typeof pr.number === 'number' && Number.isInteger(pr.number) ? pr.number : null;
    const merged = Boolean(pr.merged);

    // Scope INV-2 check strictly to extracted persisted fields (NOT unpersisted PR body — CR-71)
    try {
      assertZeroRawSecrets({ action, extInstId, fullName }, 'webhooks.github.pull_request');
    } catch (err) {
      if (err instanceof RawSecretDetectedError) {
        return errorResponse(422, err.code, 'Raw secret material rejected in webhook metadata');
      }
      throw err;
    }

    if (extInstId && fullName && prNumber !== null && (action === 'closed' || action === 'reopened')) {
      // Strictly require active = 1 AND suspended_at IS NULL (CR-26)
      const installation = await env.DB.prepare(
        `SELECT id, org_id FROM github_installations
         WHERE external_installation_id = ? AND active = 1 AND suspended_at IS NULL
         LIMIT 1`,
      )
        .bind(extInstId)
        .first<{ id: string; org_id: string }>();

      if (installation) {
        const nextStatus = action === 'closed' ? (merged ? 'merged' : 'closed') : 'opened';
        batch.push(
          env.DB.prepare(
            `UPDATE remediation_prs SET status = ?, updated_at = ?
             WHERE org_id = ? AND installation_id = ? AND repository = ? AND pr_number = ?`,
          ).bind(nextStatus, nowIso, installation.org_id, installation.id, fullName, prNumber),
        );
      }
    }
  } else {
    ignored = true;
  }

  try {
    await env.DB.batch(batch);
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate GitHub webhook delivery rejected');
    }
    throw err;
  }

  if (auditTask) {
    await appendAuditLog(env.DB, {
      orgId: auditTask.orgId,
      actorType: 'webhook',
      actorId: `github:${deliveryId}`,
      action: auditTask.action,
      resourceType: auditTask.resourceType,
      resourceId: auditTask.resourceId,
      details: auditTask.details,
    });
  }

  return jsonResponse({
    ok: true,
    event: eventType,
    deliveryId,
    ...(ignored ? { ignored: true } : {}),
    ...(note ? { note } : {}),
  });
}

function isConfiguredPolarProductId(raw: string | undefined): boolean {
  const trimmed = (raw ?? '').trim();
  return trimmed.length >= 2 && !trimmed.toLowerCase().includes('replace-with');
}

export function arePolarProductsConfigured(env: WorkerEnv): boolean {
  return (
    isConfiguredPolarProductId(env.POLAR_TEAM_PRODUCT_ID) &&
    isConfiguredPolarProductId(env.POLAR_GROWTH_PRODUCT_ID) &&
    isConfiguredPolarProductId(env.POLAR_SCALE_PRODUCT_ID)
  );
}

/**
 * Resolves the HMAC-SHA256 signing secret for Polar checkout org-binding tokens (SEC-02).
 * Uses `POLAR_CHECKOUT_SIGNING_SECRET`, falling back only to `POLAR_WEBHOOK_SECRET`. Fails closed if unset.
 */
export function resolvePolarCheckoutSigningSecret(env: WorkerEnv): string | null {
  const dedicated = (env.POLAR_CHECKOUT_SIGNING_SECRET ?? '').trim();
  if (dedicated.length >= 16 && !dedicated.toLowerCase().includes('replace-with')) {
    return dedicated;
  }
  const webhook = (env.POLAR_WEBHOOK_SECRET ?? '').trim();
  if (webhook.length >= 16 && !webhook.toLowerCase().includes('replace-with')) {
    return webhook;
  }
  return null;
}

/**
 * Mints an HMAC-SHA256 signed `(orgId, nonce, exp)` token embedded into Polar checkout metadata (SEC-02).
 */
export async function createPolarOrgBindingToken(
  env: WorkerEnv,
  orgId: string,
  ttlSeconds = 3600,
): Promise<{ readonly token: string; readonly expiresAt: string }> {
  const secret = resolvePolarCheckoutSigningSecret(env);
  if (!secret) {
    throw new Error('Polar checkout signing secret is not configured');
  }
  const cleanOrgId = orgId.trim();
  if (!/^[A-Za-z0-9_-]{4,128}$/.test(cleanOrgId)) {
    throw new TypeError('Invalid orgId for Polar checkout binding token');
  }
  const nonce = randomHex(16);
  const expSec = Math.floor(Date.now() / 1000) + Math.max(60, Math.min(ttlSeconds, 86_400));
  const mac = await hmacSha256Hex(secret, `nhi-polar-org-binding|v1|${cleanOrgId}|${nonce}|${expSec}`);
  return {
    token: `v1.${cleanOrgId}.${nonce}.${expSec}.${mac}`,
    expiresAt: new Date(expSec * 1000).toISOString(),
  };
}

/**
 * Verifies an HMAC-SHA256 signed `metadata.org_binding_token` in constant time (SEC-02).
 */
export async function verifyPolarOrgBindingToken(
  env: WorkerEnv,
  token: string,
  expectedOrgId?: string,
): Promise<{ readonly valid: true; readonly orgId: string; readonly nonce: string; readonly exp: number } | { readonly valid: false }> {
  const secret = resolvePolarCheckoutSigningSecret(env);
  if (!secret || typeof token !== 'string') return { valid: false };
  const parts = token.trim().split('.');
  if (parts.length !== 5) return { valid: false };
  const [ver, orgId, nonce, expStr, mac] = parts as [string, string, string, string, string];
  if (
    ver !== 'v1' ||
    !/^[A-Za-z0-9_-]{4,128}$/.test(orgId) ||
    !/^[0-9a-f]{32}$/.test(nonce) ||
    !/^[0-9]{9,12}$/.test(expStr) ||
    !/^[0-9a-f]{64}$/.test(mac)
  ) {
    return { valid: false };
  }
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000)) {
    return { valid: false };
  }
  if (expectedOrgId && orgId !== expectedOrgId) {
    return { valid: false };
  }
  const expectedMac = await hmacSha256Hex(secret, `nhi-polar-org-binding|v1|${orgId}|${nonce}|${exp}`);
  const ok = await constantTimeEqualAsync(mac, expectedMac);
  return ok ? { valid: true, orgId, nonce, exp } : { valid: false };
}

/**
 * Strictly maps Polar `product_id` to a configured plan tier (SEC-02).
 * Fails closed (`null`) on any unrecognized `product_id` — NEVER trusts `metadata.plan_tier`,
 * product name, or amount fallbacks!
 */
function resolvePolarPlanTier(env: WorkerEnv, productId: string): PlanTier | null {
  if (!productId) return null;
  if (env.POLAR_SCALE_PRODUCT_ID && productId === env.POLAR_SCALE_PRODUCT_ID.trim()) return 'scale';
  if (env.POLAR_GROWTH_PRODUCT_ID && productId === env.POLAR_GROWTH_PRODUCT_ID.trim()) return 'growth';
  if (env.POLAR_TEAM_PRODUCT_ID && productId === env.POLAR_TEAM_PRODUCT_ID.trim()) return 'team';
  if (env.POLAR_STARTER_PRODUCT_ID && productId === env.POLAR_STARTER_PRODUCT_ID.trim()) return 'starter';
  return null;
}

function parseOptionalPolarPeriodIso(
  raw: unknown,
  fieldName: string,
): { readonly ok: true; readonly value: string | null } | { readonly ok: false; readonly reason: string } {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: null };
  }
  if (typeof raw !== 'string' || raw.length > 64) {
    return { ok: false, reason: `${fieldName} must be an ISO-8601 timestamp string (<= 64 chars)` };
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    return { ok: false, reason: `${fieldName} is not a valid ISO-8601 timestamp` };
  }
  return { ok: true, value: new Date(ms).toISOString() };
}

function mapPolarSubscriptionStatus(
  rawStatus: string,
  eventType: string,
  cancelAtPeriodEnd: boolean,
): 'active' | 'trialing' | 'past_due' | 'canceled' | 'incomplete' | 'revoked' {
  const lower = rawStatus.toLowerCase();
  if (eventType === 'subscription.revoked') return 'revoked';
  if (eventType === 'subscription.canceled') {
    // Polar sends `subscription.canceled` with status="active" & cancel_at_period_end=true;
    // keep access active through the paid period until `subscription.revoked` (CR-24)!
    if ((lower === 'active' || lower === 'trialing') && cancelAtPeriodEnd) {
      return lower;
    }
    return 'canceled';
  }
  if (eventType === 'subscription.active' || eventType === 'subscription.uncanceled') {
    return lower === 'trialing' ? 'trialing' : 'active';
  }
  switch (lower) {
    case 'active':
      return 'active';
    case 'trialing':
      return 'trialing';
    case 'past_due':
      return 'past_due';
    case 'canceled':
    case 'cancelled':
      return 'canceled';
    case 'revoked':
      return 'revoked';
    default:
      return 'incomplete';
  }
}

/**
 * `POST /webhooks/polar`
 * Verifies Standard Webhooks HMAC signature, timestamp freshness (<= 300s), allowlists ONLY
 * `subscription.*` events (CR-05), honors `cancel_at_period_end` (CR-24), and executes replay
 * dedup + subscription reconciliation atomically via `env.DB.batch()` (CR-25).
 */
export async function handlePolarWebhook(request: Request, env: WorkerEnv): Promise<Response> {
  if (!env.POLAR_WEBHOOK_SECRET || env.POLAR_WEBHOOK_SECRET.length < 16) {
    return errorResponse(503, 'WEBHOOK_NOT_CONFIGURED', 'Polar webhook secret is not configured');
  }

  const rlKey = await buildClientRateLimitKey(request, env, 'webhook_polar');
  const rl = await checkRateLimit(env.DB, rlKey, {
    limit: resolveRouteRateLimit(env, 120),
  });
  if (!rl.allowed) {
    return errorResponse(
      429,
      'RATE_LIMITED',
      'Polar webhook rate limit exceeded',
      undefined,
      buildRateLimitHeaders(rl),
    );
  }

  let rawBytes: Uint8Array;
  try {
    rawBytes = await readBoundedBytes(request, BODY_LIMITS.webhookBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return errorResponse(413, err.code, err.message);
    }
    return errorResponse(400, 'BODY_READ_ERROR', 'Failed to read webhook body');
  }

  const webhookId = request.headers.get('webhook-id')?.trim() ?? '';
  const webhookTs = request.headers.get('webhook-timestamp')?.trim() ?? '';
  const webhookSig =
    request.headers.get('webhook-signature')?.trim() ??
    request.headers.get('x-polar-signature')?.trim() ??
    '';

  if (webhookId.length < 4 || webhookId.length > 128) {
    return errorResponse(401, 'MISSING_WEBHOOK_ID', 'Valid webhook-id header is required');
  }
  if (!/^[0-9]{9,12}$/.test(webhookTs)) {
    return errorResponse(401, 'INVALID_TIMESTAMP', 'Valid Unix webhook-timestamp header is required');
  }

  const tsSec = Number.parseInt(webhookTs, 10);
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsSec) > MAX_WEBHOOK_SKEW_SECONDS) {
    return errorResponse(
      401,
      'STALE_WEBHOOK_TIMESTAMP',
      'Webhook timestamp is outside the allowed 300-second freshness window',
    );
  }

  if (!webhookSig) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'Missing webhook-signature header');
  }

  const verified = await verifyPolarSignature(
    env.POLAR_WEBHOOK_SECRET,
    webhookId,
    webhookTs,
    rawBytes,
    webhookSig,
  );
  if (!verified) {
    return errorResponse(401, 'INVALID_SIGNATURE', 'Polar webhook signature verification failed');
  }

  // Parse & validate BEFORE claiming delivery ID (CR-25)
  let payload: Record<string, unknown>;
  try {
    payload = parseSafeWebhookJson(rawBytes);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON payload';
    return errorResponse(400, 'INVALID_BODY', msg);
  }

  const payloadSha = sha256Hex(rawBytes);
  if (await hasWebhookDelivery(env.DB, 'polar', webhookId)) {
    return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate Polar webhook delivery rejected');
  }

  const eventType = typeof payload.type === 'string' ? payload.type : 'unknown';

  // CR-05: Allowlist ONLY subscription.* events! Ignore order.paid, checkout.created, etc.
  if (!ALLOWED_POLAR_SUBSCRIPTION_EVENTS.has(eventType)) {
    try {
      await env.DB.batch([buildDeliveryClaimStatement(env, 'polar', webhookId, payloadSha)]);
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate Polar webhook delivery rejected');
      }
      throw err;
    }
    return jsonResponse({ ok: true, ignored: true, event: eventType, webhookId });
  }

  if (!arePolarProductsConfigured(env)) {
    return errorResponse(
      503,
      'POLAR_PRODUCTS_UNCONFIGURED',
      'Polar product IDs (POLAR_TEAM_PRODUCT_ID, POLAR_GROWTH_PRODUCT_ID, POLAR_SCALE_PRODUCT_ID) must be configured',
    );
  }

  if (!payload.data || typeof payload.data !== 'object' || Array.isArray(payload.data)) {
    return errorResponse(400, 'INVALID_BODY', 'Polar subscription webhook requires object data');
  }
  const data = payload.data as Record<string, unknown>;
  const metadata =
    data.metadata && typeof data.metadata === 'object' && !Array.isArray(data.metadata)
      ? (data.metadata as Record<string, unknown>)
      : {};
  const customer =
    data.customer && typeof data.customer === 'object' && !Array.isArray(data.customer)
      ? (data.customer as Record<string, unknown>)
      : {};

  // Require real string `data.id` (never fabricate `sub_${webhookId}` — CR-69)
  const extSubId = typeof data.id === 'string' ? data.id.trim() : '';
  if (extSubId.length < 2 || extSubId.length > 128) {
    return errorResponse(400, 'INVALID_BODY', 'Polar subscription webhook missing valid string data.id');
  }

  const extCustId =
    typeof data.customer_id === 'string' && data.customer_id.trim().length > 0
      ? data.customer_id.trim()
      : typeof customer.id === 'string' && customer.id.trim().length > 0
        ? customer.id.trim()
        : 'polar_customer';
  const product =
    data.product && typeof data.product === 'object' && !Array.isArray(data.product)
      ? (data.product as Record<string, unknown>)
      : {};
  const productId =
    typeof data.product_id === 'string'
      ? data.product_id.trim()
      : typeof product.id === 'string'
        ? product.id.trim()
        : '';

  // INV-2 check on all extracted persisted fields including raw timestamps BEFORE format validation (SEC-40)
  try {
    assertZeroRawSecrets(
      {
        eventType,
        extSubId,
        extCustId,
        productId,
        metadata,
        currentPeriodStart: data.current_period_start ?? null,
        currentPeriodEnd: data.current_period_end ?? null,
      },
      'webhooks.polar',
    );
  } catch (err) {
    if (err instanceof RawSecretDetectedError) {
      return errorResponse(422, err.code, 'Raw secret material detected and rejected in webhook payload');
    }
    if (err instanceof SecretScanLimitError) {
      return errorResponse(413, err.code, err.message);
    }
    throw err;
  }

  // Validate bounded ISO-8601 billing period timestamps (SEC-40)
  const periodStartParsed = parseOptionalPolarPeriodIso(
    data.current_period_start,
    'data.current_period_start',
  );
  if (!periodStartParsed.ok) {
    return errorResponse(400, 'INVALID_BODY', periodStartParsed.reason);
  }
  const periodEndParsed = parseOptionalPolarPeriodIso(
    data.current_period_end,
    'data.current_period_end',
  );
  if (!periodEndParsed.ok) {
    return errorResponse(400, 'INVALID_BODY', periodEndParsed.reason);
  }

  // Strictly enforce configured Polar product_id mapping — fail closed on any unknown product_id (SEC-02)
  const planTier = resolvePolarPlanTier(env, productId);
  if (!planTier) {
    return errorResponse(
      422,
      'UNKNOWN_PRODUCT_ID',
      'Unrecognized or missing Polar product_id; failing closed',
    );
  }

  const orgIdHint =
    typeof metadata.org_id === 'string' && metadata.org_id.trim().length > 0
      ? metadata.org_id.trim()
      : typeof customer.external_id === 'string' && customer.external_id.trim().length > 0
        ? customer.external_id.trim()
        : undefined;
  const orgSlugHint =
    typeof metadata.org_slug === 'string' && metadata.org_slug.trim().length > 0
      ? metadata.org_slug.trim().toLowerCase()
      : undefined;
  const rawBindingToken =
    typeof metadata.org_binding_token === 'string' ? metadata.org_binding_token.trim() : '';

  const existingSub = await env.DB.prepare(
    'SELECT org_id FROM subscriptions WHERE external_subscription_id = ? LIMIT 1',
  )
    .bind(extSubId)
    .first<{ org_id: string }>();

  let org = existingSub ? await getOrgById(env.DB, existingSub.org_id) : null;

  if (existingSub) {
    // For already-bound subscriptions, look up bound org directly and block cross-org hijack attempts (SEC-02)
    if (!org) {
      return errorResponse(404, 'ORG_NOT_FOUND', 'Bound organization not found');
    }
    if (
      (orgIdHint && orgIdHint !== org.id && orgIdHint.toLowerCase() !== org.slug.toLowerCase()) ||
      (orgSlugHint && orgSlugHint !== org.slug.toLowerCase())
    ) {
      return errorResponse(
        409,
        'CROSS_ORG_OWNERSHIP_CONFLICT',
        'Subscription ID is already bound to a different organization',
      );
    }
    if (rawBindingToken) {
      const checkedToken = await verifyPolarOrgBindingToken(env, rawBindingToken);
      if (checkedToken.valid && checkedToken.orgId !== org.id) {
        return errorResponse(
          409,
          'CROSS_ORG_OWNERSHIP_CONFLICT',
          'Subscription ID is already bound to a different organization',
        );
      }
    }
  } else {
    // New external_subscription_id MUST carry a valid, unexpired HMAC-signed `metadata.org_binding_token` (SEC-02)
    if (!rawBindingToken) {
      return errorResponse(
        403,
        'INVALID_ORG_BINDING',
        'New Polar subscriptions require a valid server-signed metadata.org_binding_token',
      );
    }
    const verifiedBinding = await verifyPolarOrgBindingToken(env, rawBindingToken);
    if (!verifiedBinding.valid) {
      return errorResponse(
        403,
        'INVALID_ORG_BINDING',
        'Polar checkout org_binding_token is invalid or expired',
      );
    }
    org = await getOrgById(env.DB, verifiedBinding.orgId);
    if (!org) {
      return errorResponse(
        403,
        'INVALID_ORG_BINDING',
        'Signed org_binding_token references an unknown or inactive organization',
      );
    }
    if (
      (orgIdHint && orgIdHint !== org.id && orgIdHint.toLowerCase() !== org.slug.toLowerCase()) ||
      (orgSlugHint && orgSlugHint !== org.slug.toLowerCase())
    ) {
      return errorResponse(
        403,
        'INVALID_ORG_BINDING',
        'Webhook organization metadata does not match signed org_binding_token',
      );
    }
  }

  const amountCents =
    typeof data.amount === 'number' && Number.isFinite(data.amount)
      ? Math.max(0, Math.round(data.amount))
      : 0;
  const currency =
    typeof data.currency === 'string' && data.currency.length === 3
      ? data.currency.toUpperCase()
      : 'USD';

  const cancelAtPeriodEnd = Boolean(data.cancel_at_period_end);
  const status = mapPolarSubscriptionStatus(
    typeof data.status === 'string' ? data.status : 'active',
    eventType,
    cancelAtPeriodEnd,
  );
  const nowIso = new Date().toISOString();
  const subRowId = `sub_${randomHex(10)}`;

  // Execute delivery claim + subscription upsert + atomic org plan_tier sync in ONE DB.batch() (CR-25, SEC-02)
  let batchResults: Array<{ readonly results: Array<Record<string, unknown>>; readonly meta?: { readonly changes?: number } }>;
  try {
    batchResults = await env.DB.batch([
      buildDeliveryClaimStatement(env, 'polar', webhookId, payloadSha),
      env.DB.prepare(
        `INSERT INTO subscriptions (
           id, org_id, billing_provider, external_subscription_id, external_customer_id,
           plan_tier, status, amount_cents, currency, current_period_start, current_period_end,
           cancel_at_period_end, created_at, updated_at
         ) VALUES (?, ?, 'polar', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(external_subscription_id) DO UPDATE SET
           plan_tier = excluded.plan_tier,
           status = excluded.status,
           amount_cents = excluded.amount_cents,
           currency = excluded.currency,
           current_period_start = excluded.current_period_start,
           current_period_end = excluded.current_period_end,
           cancel_at_period_end = excluded.cancel_at_period_end,
           updated_at = excluded.updated_at
         WHERE subscriptions.org_id = excluded.org_id`,
      ).bind(
        subRowId,
        org.id,
        extSubId,
        extCustId,
        planTier,
        status,
        amountCents,
        currency,
        periodStartParsed.value,
        periodEndParsed.value,
        cancelAtPeriodEnd ? 1 : 0,
        nowIso,
        nowIso,
      ),
      env.DB.prepare(
        `UPDATE orgs
         SET billing_plan_tier = COALESCE(
           (
             SELECT CASE MAX(
               CASE plan_tier
                 WHEN 'scale' THEN 4
                 WHEN 'growth' THEN 3
                 WHEN 'team' THEN 2
                 WHEN 'starter' THEN 1
                 ELSE 0
               END
             )
               WHEN 4 THEN 'scale'
               WHEN 3 THEN 'growth'
               WHEN 2 THEN 'team'
               WHEN 1 THEN 'starter'
               ELSE 'free'
             END
             FROM subscriptions
             WHERE org_id = ? AND status IN ('active', 'trialing')
           ),
           'free'
         ),
         plan_tier = COALESCE(
           (
             SELECT CASE MAX(
               CASE plan_tier
                 WHEN 'scale' THEN 4
                 WHEN 'growth' THEN 3
                 WHEN 'team' THEN 2
                 WHEN 'starter' THEN 1
                 ELSE 0
               END
             )
               WHEN 4 THEN 'scale'
               WHEN 3 THEN 'growth'
               WHEN 2 THEN 'team'
               ELSE 'free'
             END
             FROM subscriptions
             WHERE org_id = ? AND status IN ('active', 'trialing')
           ),
           'free'
         ),
         updated_at = ?
         WHERE id = ?`,
      ).bind(org.id, org.id, nowIso, org.id),
      env.DB.prepare('SELECT COALESCE(billing_plan_tier, plan_tier) AS plan_tier FROM orgs WHERE id = ? LIMIT 1').bind(org.id),
    ]);
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      return errorResponse(409, 'WEBHOOK_REPLAY_DETECTED', 'Duplicate Polar webhook delivery rejected');
    }
    throw err;
  }

  const subChanges = Number(batchResults[1]?.meta?.changes ?? 0);
  if (subChanges !== 1) {
    return errorResponse(
      409,
      'CROSS_ORG_OWNERSHIP_CONFLICT',
      'Subscription update rejected due to concurrent cross-org ownership conflict',
    );
  }
  const orgChanges = Number(batchResults[2]?.meta?.changes ?? 0);
  if (orgChanges !== 1) {
    return errorResponse(500, 'TIER_SYNC_FAILED', 'Failed to synchronize organization plan tier');
  }

  const effectiveRow = batchResults[3]?.results?.[0] as { plan_tier?: PlanTier } | undefined;
  const effectiveOrgTier: PlanTier = effectiveRow?.plan_tier ?? 'free';

  await appendAuditLog(env.DB, {
    orgId: org.id,
    actorType: 'webhook',
    actorId: `polar:${webhookId}`,
    action: 'billing.subscription_reconciled',
    resourceType: 'subscription',
    resourceId: extSubId,
    details: {
      eventType,
      planTier,
      effectiveOrgTier,
      status,
      cancelAtPeriodEnd,
      amountCents,
      currency,
    },
  });

  return jsonResponse({
    ok: true,
    event: eventType,
    webhookId,
    reconciled: true,
    orgSlug: org.slug,
    planTier: effectiveOrgTier,
    status,
    cancelAtPeriodEnd,
  });
}
