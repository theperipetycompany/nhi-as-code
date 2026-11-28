/**
 * Read-only, zero-dependency Stripe NHI metadata collector.
 *
 * SECURITY INVARIANTS (INV-2, INV-7, CR-17, CR-21, CR-53):
 * - Validates key prefix class (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`) locally
 *   WITHOUT ever outputting, logging, or storing the raw API key!
 * - Verifies Stripe API authentication via `/v1/webhook_endpoints` BEFORE marking the
 *   key active; marks HTTP 401/403 keys as `credentialStatus: 'disabled'` with warning.
 * - Paginates `/v1/webhook_endpoints` via `starting_after` / `has_more` (bounded).
 * - Never fabricates `createdAt: nowIso` or `lastUsedAt: nowIso` for the API key.
 * - Maps webhook status to `credentialStatus` separately from `ownerActive`.
 */

import { redactSecrets } from '../../../core/src/index.ts';
import type { CredentialStatus, NhiKind, NhiRecord, PrivilegeLevel } from '../../../core/src/index.ts';
import {
  makeResourceFingerprint,
  MAX_PAGINATION_PAGES,
  parseJsonSafe,
  safeIsoTimestamp,
  safeProviderFetch,
  sanitizeDisplayText,
} from './http.ts';
import type { ProviderCollectionResult, ProviderCollectorBaseOptions } from './http.ts';

export interface StripeCollectorOptions extends ProviderCollectorBaseOptions {
  readonly apiKey?: string;
  readonly endpoint?: string;
}

const DEFAULT_STRIPE_API = 'https://api.stripe.com';

interface StripeKeyClassification {
  readonly kind: NhiKind;
  readonly keyPrefix: string;
  readonly privilegeLevel: PrivilegeLevel;
  readonly environment: string;
  readonly displayLabel: string;
  readonly scopes: readonly string[];
}

function classifyStripeKeyPrefix(rawKey: string): StripeKeyClassification {
  if (rawKey.startsWith('sk_live_')) {
    return {
      kind: 'stripe_api_key',
      keyPrefix: 'sk_live_****',
      privilegeLevel: 'admin',
      environment: 'production',
      displayLabel: 'stripe-live-secret-key',
      scopes: ['stripe:full-live-access'],
    };
  }
  if (rawKey.startsWith('rk_live_')) {
    return {
      kind: 'stripe_restricted_key',
      keyPrefix: 'rk_live_****',
      privilegeLevel: 'write',
      environment: 'production',
      displayLabel: 'stripe-live-restricted-key',
      scopes: ['stripe:restricted-live'],
    };
  }
  if (rawKey.startsWith('sk_test_')) {
    return {
      kind: 'stripe_api_key',
      keyPrefix: 'sk_test_****',
      privilegeLevel: 'write',
      environment: 'test',
      displayLabel: 'stripe-test-secret-key',
      scopes: ['stripe:full-test-access'],
    };
  }
  if (rawKey.startsWith('rk_test_')) {
    return {
      kind: 'stripe_restricted_key',
      keyPrefix: 'rk_test_****',
      privilegeLevel: 'read',
      environment: 'test',
      displayLabel: 'stripe-test-restricted-key',
      scopes: ['stripe:restricted-test'],
    };
  }
  return {
    kind: 'stripe_api_key',
    keyPrefix: 'stripe_****',
    privilegeLevel: 'write',
    environment: 'unknown',
    displayLabel: 'stripe-api-key',
    scopes: ['stripe:api'],
  };
}

function sanitizeWebhookUrl(rawUrl?: string): string {
  if (!rawUrl) return 'unknown-endpoint';
  try {
    const u = new URL(rawUrl);
    return sanitizeDisplayText(`${u.host}${u.pathname}`, 80);
  } catch {
    return 'invalid-url';
  }
}

interface StripeWebhookEndpoint {
  readonly id?: string;
  readonly url?: string;
  readonly status?: string;
  readonly enabled_events?: readonly string[];
  readonly created?: number;
  readonly api_version?: string | null;
  readonly livemode?: boolean;
}

interface StripeWebhookListResponse {
  readonly data?: readonly StripeWebhookEndpoint[];
  readonly has_more?: boolean;
}

export async function collectStripeIdentities(
  options: StripeCollectorOptions,
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<ProviderCollectionResult> {
  const apiKey = options.apiKey ?? env['STRIPE_API_KEY'];
  if (!apiKey) {
    return {
      provider: 'stripe',
      identities: [],
      warnings: ['stripe skipped: STRIPE_API_KEY not set in environment'],
      skipped: true,
    };
  }

  const baseUrl = (options.endpoint ?? DEFAULT_STRIPE_API).replace(/\/+$/, '');
  const nowIso = (options.now ?? new Date()).toISOString();
  const identities: NhiRecord[] = [];
  const warnings: string[] = [];

  // 1. Audit `/v1/webhook_endpoints` with bounded `starting_after` pagination FIRST
  //    so we verify authentication before marking the configured key active (CR-17, CR-53).
  let authStatus: 'verified' | 'unauthorized' | 'forbidden' | 'error' = 'error';
  const webhookRecords: NhiRecord[] = [];
  const seenWebhookIds = new Set<string>();

  try {
    let startingAfter: string | undefined;
    let truncated = false;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      const qs = new URLSearchParams({ limit: '100' });
      if (startingAfter) qs.set('starting_after', startingAfter);

      const res = await safeProviderFetch({
        provider: 'stripe',
        url: `${baseUrl}/v1/webhook_endpoints?${qs.toString()}`,
        method: 'GET',
        headers: {
          authorization: `Bearer ${apiKey}`,
          accept: 'application/json',
        },
        timeoutMs: options.timeoutMs,
        maxResponseBytes: options.maxResponseBytes,
        allowInsecureLocalhost: options.allowInsecureLocalhost,
        fetchImpl: options.fetchImpl,
        secretValuesToScrub: [apiKey],
      });

      if (!res.ok) {
        if (page === 0) {
          if (res.status === 401) {
            authStatus = 'unauthorized';
            warnings.push('stripe /v1/webhook_endpoints returned HTTP 401: configured STRIPE_API_KEY is invalid or revoked');
          } else if (res.status === 403) {
            // Restricted key is valid/active but lacks webhook read permission
            authStatus = 'forbidden';
            warnings.push('stripe /v1/webhook_endpoints returned HTTP 403: key authenticated but lacks rak_webhook_endpoint_read permission');
          } else {
            warnings.push(`stripe /v1/webhook_endpoints returned HTTP ${res.status}`);
          }
        } else {
          warnings.push(`stripe /v1/webhook_endpoints pagination returned HTTP ${res.status}`);
        }
        break;
      }

      authStatus = 'verified';
      const payload = parseJsonSafe<StripeWebhookListResponse>(res.text, 'stripe');
      const endpoints = Array.isArray(payload.data) ? payload.data : [];

      for (const ep of endpoints) {
        if (!ep.id || seenWebhookIds.has(ep.id)) continue;
        seenWebhookIds.add(ep.id);

        const fp = await makeResourceFingerprint(
          options.orgId,
          'stripe',
          `webhook:${ep.id}`,
          options.fingerprintSalt,
        );
        const events = Array.isArray(ep.enabled_events) ? ep.enabled_events.map(String) : [];
        const hasWildcardEvents = events.includes('*');
        const safeUrl = sanitizeWebhookUrl(ep.url);
        const statusStr = (ep.status ?? 'enabled').toLowerCase();
        const credentialStatus: CredentialStatus = statusStr === 'enabled' ? 'active' : 'disabled';

        webhookRecords.push({
          id: `stripe-wh-${fp.slice(0, 16)}`,
          orgId: options.orgId,
          provider: 'stripe',
          kind: 'stripe_webhook_secret',
          fingerprintHmac: fp,
          displayLabel: `stripe-webhook/${safeUrl}`,
          keyPrefix: 'whsec_****',
          environment: ep.livemode ? 'production' : 'test',
          ownerActive: true,
          credentialStatus,
          isStaticKey: true,
          isShortLived: false,
          privilegeLevel: hasWildcardEvents ? 'wildcard' : 'write',
          scopes: events.slice(0, 12),
          createdAt: safeIsoTimestamp(ep.created, nowIso),
          metadata: {
            status: statusStr,
            livemode: Boolean(ep.livemode),
            eventCount: events.length,
            ...(ep.api_version ? { apiVersion: sanitizeDisplayText(ep.api_version, 32) } : {}),
          },
        });
      }

      const lastId = endpoints[endpoints.length - 1]?.id;
      if (!payload.has_more || !lastId) {
        break;
      }
      if (seenCursors.has(lastId)) {
        warnings.push('stripe webhook_endpoints pagination stopped: repeated starting_after cursor');
        break;
      }
      seenCursors.add(lastId);
      if (page === MAX_PAGINATION_PAGES - 1) {
        truncated = true;
        break;
      }
      startingAfter = lastId;
    }

    if (truncated) {
      warnings.push(`stripe webhook_endpoints truncated at safety cap (${webhookRecords.length} endpoints / ${MAX_PAGINATION_PAGES} pages)`);
    }
  } catch (err) {
    warnings.push(redactSecrets(`stripe webhook_endpoints error: ${err instanceof Error ? err.message : String(err)}`));
  }

  // 2. Record metadata-only classification of the configured Stripe API key
  //    CR-53: Do NOT fabricate createdAt: nowIso / lastUsedAt: nowIso; reflect verified auth status.
  const keyClass = classifyStripeKeyPrefix(apiKey);
  const keyFingerprint = await makeResourceFingerprint(
    options.orgId,
    'stripe',
    `configured_key:${apiKey}`,
    options.fingerprintSalt,
  );

  if (authStatus === 'verified' || authStatus === 'forbidden' || authStatus === 'unauthorized') {
    const keyCredentialStatus: CredentialStatus =
      authStatus === 'unauthorized' ? 'disabled' : 'active';
    identities.push({
      id: `stripe-key-${keyFingerprint.slice(0, 16)}`,
      orgId: options.orgId,
      provider: 'stripe',
      kind: keyClass.kind,
      fingerprintHmac: keyFingerprint,
      displayLabel: `${keyClass.displayLabel}-${keyFingerprint.slice(0, 8)}`,
      keyPrefix: keyClass.keyPrefix,
      environment: keyClass.environment,
      ownerActive: true,
      credentialStatus: keyCredentialStatus,
      isStaticKey: true,
      isShortLived: false,
      privilegeLevel: keyClass.privilegeLevel,
      scopes: keyClass.scopes,
      createdAt: '',
      metadata: {
        keyClass: keyClass.keyPrefix.replace('****', ''),
        livemode: keyClass.environment === 'production',
        authStatus,
        createdAtUnknown: true,
      },
    });
  }

  identities.push(...webhookRecords);

  return {
    provider: 'stripe',
    identities,
    warnings,
    skipped: false,
  };
}
