import { generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';

import { bytesToBase64, hmacSha256Hex, utf8ToBytes } from '../../core/src/crypto.ts';
import { handleRequest, runScheduled } from '../src/index.ts';
import { createLocalEnv } from '../src/node-sqlite-adapter.ts';
import type { LocalEnvHandle } from '../src/node-sqlite-adapter.ts';
import { createPolarOrgBindingToken } from '../src/webhooks.ts';

async function signPolarStandardWebhook(
  secret: string,
  webhookId: string,
  timestamp: string,
  rawBody: string,
): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    utf8ToBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    utf8ToBytes(`${webhookId}.${timestamp}.${rawBody}`),
  );
  return `v1,${bytesToBase64(new Uint8Array(sig))}`;
}

describe('Webhooks (GitHub & Polar), Hardened Admin Console, and Cron', () => {
  let local: LocalEnvHandle;

  before(async () => {
    local = await createLocalEnv({
      seedDemo: true,
      githubWebhookSecret: 'gh_webhook_super_secret_test_value_123456',
      polarWebhookSecret: 'polar_webhook_super_secret_test_value_123456',
      adminToken: 'nhi_admin_super_secret_token_at_least_48_chars_long',
    });
  });

  after(() => {
    local.close();
  });

  it('POST /webhooks/github verifies X-Hub-Signature-256 and blocks replay deliveries (409)', async () => {
    const body = JSON.stringify({
      action: 'created',
      installation: {
        id: 555111222,
        account: { login: 'legacy-fintech', type: 'Organization' },
        repository_selection: 'selected',
        permissions: { contents: 'write', pull_requests: 'write' },
      },
    });

    // Invalid signature -> 401
    const badSig = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'installation',
          'X-GitHub-Delivery': 'deliv-gh-0001',
          'X-Hub-Signature-256': `sha256=${'0'.repeat(64)}`,
        },
        body,
      }),
      local.env,
    );
    assert.equal(badSig.status, 401);

    // Valid signature -> 200
    const validMac = await hmacSha256Hex(local.env.GITHUB_WEBHOOK_SECRET!, body);
    const okRes = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'installation',
          'X-GitHub-Delivery': 'deliv-gh-0001',
          'X-Hub-Signature-256': `sha256=${validMac}`,
        },
        body,
      }),
      local.env,
    );
    assert.equal(okRes.status, 200);

    // Replay with same X-GitHub-Delivery -> 409 Conflict
    const replay = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'installation',
          'X-GitHub-Delivery': 'deliv-gh-0001',
          'X-Hub-Signature-256': `sha256=${validMac}`,
        },
        body,
      }),
      local.env,
    );
    assert.equal(replay.status, 409);
  });

  it('POST /webhooks/polar enforces signature, 300s timestamp freshness, replay dedup, and reconciles tiers', async () => {
    const binding = await createPolarOrgBindingToken(local.env, 'org_legacy_fintech');
    const body = JSON.stringify({
      type: 'subscription.updated',
      data: {
        id: 'polar_sub_scale_001',
        customer_id: 'polar_cust_001',
        product_id: local.env.POLAR_SCALE_PRODUCT_ID,
        status: 'active',
        amount: 129900,
        currency: 'USD',
        product: { name: 'NHI-as-Code Scale' },
        metadata: { org_slug: 'legacy-fintech', org_binding_token: binding.token },
      },
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const staleTs = String(nowSec - 600);
    const staleSig = await signPolarStandardWebhook(
      local.env.POLAR_WEBHOOK_SECRET!,
      'wh_polar_stale_1',
      staleTs,
      body,
    );

    // Stale timestamp (>300s) -> 401
    const staleRes = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_polar_stale_1',
          'webhook-timestamp': staleTs,
          'webhook-signature': staleSig,
        },
        body,
      }),
      local.env,
    );
    assert.equal(staleRes.status, 401);

    // Valid signature + fresh timestamp -> 200 & upgrades org tier to scale
    const freshTs = String(nowSec);
    const validSig = await signPolarStandardWebhook(
      local.env.POLAR_WEBHOOK_SECRET!,
      'wh_polar_valid_1',
      freshTs,
      body,
    );

    const okRes = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_polar_valid_1',
          'webhook-timestamp': freshTs,
          'webhook-signature': validSig,
        },
        body,
      }),
      local.env,
    );
    assert.equal(okRes.status, 200);
    const okData = (await okRes.json()) as { ok: boolean; planTier: string; reconciled: boolean };
    assert.equal(okData.ok, true);
    assert.equal(okData.reconciled, true);
    assert.equal(okData.planTier, 'scale');

    const orgRow = await local.db
      .prepare('SELECT plan_tier FROM orgs WHERE slug = ?')
      .bind('legacy-fintech')
      .first<{ plan_tier: string }>();
    assert.equal(orgRow?.plan_tier, 'scale');

    // Replay same webhook-id -> 409
    const replay = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_polar_valid_1',
          'webhook-timestamp': freshTs,
          'webhook-signature': validSig,
        },
        body,
      }),
      local.env,
    );
    assert.equal(replay.status, 409);
  });

  it('/admin fails closed (503) when token is unset/short, rejects bad tokens (401), and enforces CSRF & Origin', async () => {
    // 503 when ADMIN_DASHBOARD_TOKEN is unset or < 32 chars
    const noTokenEnv = { ...local.env, ADMIN_DASHBOARD_TOKEN: undefined };
    const r503a = await handleRequest(new Request('https://nhiascode.dev/admin'), noTokenEnv);
    assert.equal(r503a.status, 503);

    const shortTokenEnv = { ...local.env, ADMIN_DASHBOARD_TOKEN: 'too-short-token' };
    const r503b = await handleRequest(new Request('https://nhiascode.dev/admin'), shortTokenEnv);
    assert.equal(r503b.status, 503);

    // 401 when unauthenticated or bad token
    const unauth = await handleRequest(new Request('https://nhiascode.dev/admin'), local.env);
    assert.equal(unauth.status, 401);
    assert.equal(unauth.headers.get('cache-control'), 'no-store');

    const badBearer = await handleRequest(
      new Request('https://nhiascode.dev/admin', {
        headers: { Authorization: 'Bearer wrong-admin-token-12345678901234567890' },
      }),
      local.env,
    );
    assert.equal(badBearer.status, 401);

    // Browser form POST under Referrer-Policy: no-referrer sends `Origin: null` + `Sec-Fetch-Site: same-origin`
    const nullOriginLogin = await handleRequest(
      new Request('https://nhiascode.dev/admin/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'null',
          'Sec-Fetch-Site': 'same-origin',
        },
        body: new URLSearchParams({ token: local.env.ADMIN_DASHBOARD_TOKEN! }).toString(),
      }),
      local.env,
    );
    assert.equal(nullOriginLogin.status, 303);

    // Cross-site `Origin: null` with `Sec-Fetch-Site: cross-site` or missing `Sec-Fetch-Site` MUST still fail closed (403)
    const crossSiteNullOrigin = await handleRequest(
      new Request('https://nhiascode.dev/admin/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'null',
          'Sec-Fetch-Site': 'cross-site',
        },
        body: new URLSearchParams({ token: local.env.ADMIN_DASHBOARD_TOKEN! }).toString(),
      }),
      local.env,
    );
    assert.equal(crossSiteNullOrigin.status, 403);

    const bareNullOrigin = await handleRequest(
      new Request('https://nhiascode.dev/admin/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'null',
        },
        body: new URLSearchParams({ token: local.env.ADMIN_DASHBOARD_TOKEN! }).toString(),
      }),
      local.env,
    );
    assert.equal(bareNullOrigin.status, 403);

    // Authenticate via POST /admin/login over HTTPS -> sets __Host-nhi_admin Secure HttpOnly SameSite=Strict
    const loginRes = await handleRequest(
      new Request('https://nhiascode.dev/admin/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
        },
        body: new URLSearchParams({ token: local.env.ADMIN_DASHBOARD_TOKEN! }).toString(),
      }),
      local.env,
    );
    assert.equal(loginRes.status, 303);
    const setCookie = loginRes.headers.get('set-cookie') ?? '';
    assert.match(setCookie, /__Host-nhi_admin=/);
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /Secure/);
    assert.match(setCookie, /SameSite=Strict/);

    const cookiePair = setCookie.split(';')[0]!;

    // Load authenticated dashboard and extract CSRF token
    const dashRes = await handleRequest(
      new Request('https://nhiascode.dev/admin', {
        headers: { Cookie: cookiePair },
      }),
      local.env,
    );
    assert.equal(dashRes.status, 200);
    assert.equal(dashRes.headers.get('cache-control'), 'no-store');
    const dashHtml = await dashRes.text();
    assert.match(dashHtml, /NHI-as-Code Control-Plane Admin/);
    assert.match(dashHtml, /VERIFIED/);

    const csrfMatch = /name="_csrf" value="([0-9a-f]{64})"/.exec(dashHtml);
    assert.ok(csrfMatch?.[1], 'Dashboard forms must include 64-hex CSRF token');
    const csrfToken = csrfMatch[1];

    // POST /admin/canary with missing/wrong CSRF -> 403
    const badCsrf = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: '0'.repeat(64) }).toString(),
      }),
      local.env,
    );
    assert.equal(badCsrf.status, 403);

    // POST /admin/canary with cross-origin Origin -> 403
    const badOrigin = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://attacker.example',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken }).toString(),
      }),
      local.env,
    );
    assert.equal(badOrigin.status, 403);

    // POST /admin/canary with BOTH Origin and Sec-Fetch-Site omitted -> 403 fail closed!
    const missingOrigin = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken }).toString(),
      }),
      local.env,
    );
    assert.equal(missingOrigin.status, 403);

    // POST /admin/canary with Sec-Fetch-Site: none -> 403
    const badFetchSite = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'none',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken }).toString(),
      }),
      local.env,
    );
    assert.equal(badFetchSite.status, 403);

    // HTTPS /admin rejects unprefixed `nhi_admin` cookie (prevents cookie tossing)
    const tossedCookie = cookiePair.replace('__Host-nhi_admin=', 'nhi_admin=');
    const tossedRes = await handleRequest(
      new Request('https://nhiascode.dev/admin', {
        headers: { Cookie: tossedCookie },
      }),
      local.env,
    );
    assert.equal(tossedRes.status, 401);

    // /admin CSP strictly enforces script-src 'none'
    assert.match(dashRes.headers.get('content-security-policy') ?? '', /script-src 'none'/);

    // POST /admin/orgs/toggle-trust with nonexistent org_id -> 404 (never 500)
    const missingOrgRes = await handleRequest(
      new Request('https://nhiascode.dev/admin/orgs/toggle-trust', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken, org_id: 'org_does_not_exist', enable: '1' }).toString(),
      }),
      local.env,
    );
    assert.equal(missingOrgRes.status, 404);

    // POST /admin/checklist/toggle persists founder checklist item in D1 & rejects unknown IDs (400)
    const badChecklist = await handleRequest(
      new Request('https://nhiascode.dev/admin/checklist/toggle', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken, id: 'nonexistent_item', done: '1' }).toString(),
      }),
      local.env,
    );
    assert.equal(badChecklist.status, 400);

    const okChecklist = await handleRequest(
      new Request('https://nhiascode.dev/admin/checklist/toggle', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          _csrf: csrfToken,
          id: 'verify_public_packages',
          done: '1',
        }).toString(),
      }),
      local.env,
    );
    assert.equal(okChecklist.status, 303);
    assert.equal(okChecklist.headers.get('location'), '/admin?flash=checklist_updated');

    const checklistDash = await handleRequest(
      new Request('https://nhiascode.dev/admin?flash=checklist_updated', {
        headers: { Cookie: cookiePair },
      }),
      local.env,
    );
    assert.equal(checklistDash.status, 200);
    assert.equal(checklistDash.headers.get('x-robots-tag'), 'noindex, nofollow');
    const checklistHtml = await checklistDash.text();
    assert.match(checklistHtml, /CEO Command Center/);
    assert.match(checklistHtml, /Founder Execution Checklist/);
    assert.match(checklistHtml, /1 \/ 8 Done/);
    assert.match(checklistHtml, /Production Configuration Readiness/);

    // POST /admin/canary with valid cookie + Origin + CSRF -> 303 PRG redirect to /admin?flash=canary_ok (L-11)
    const okCanary = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken }).toString(),
      }),
      local.env,
    );
    assert.equal(okCanary.status, 303);
    assert.equal(okCanary.headers.get('location'), '/admin?flash=canary_ok');

    const flashDash = await handleRequest(
      new Request('https://nhiascode.dev/admin?flash=canary_ok', {
        headers: { Cookie: cookiePair },
      }),
      local.env,
    );
    assert.equal(flashDash.status, 200);
    const okHtml = await flashDash.text();
    assert.match(okHtml, /ALL CHECKS PASSED/);

    // Header-token auth on POST /admin/canary -> 405 read-only rejection (CR-56)
    const headerPost = await handleRequest(
      new Request('https://nhiascode.dev/admin/canary', {
        method: 'POST',
        headers: {
          'X-Admin-Token': local.env.ADMIN_DASHBOARD_TOKEN!,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
        },
      }),
      local.env,
    );
    assert.equal(headerPost.status, 405);

    // POST /admin/logout revokes session server-side in D1 `admin_sessions` (CR-55)
    const logoutRes = await handleRequest(
      new Request('https://nhiascode.dev/admin/logout', {
        method: 'POST',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://nhiascode.dev',
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ _csrf: csrfToken }).toString(),
      }),
      local.env,
    );
    assert.equal(logoutRes.status, 303);

    // Replaying the old signed cookie MUST now fail with 401!
    const replayedCookie = await handleRequest(
      new Request('https://nhiascode.dev/admin', {
        headers: { Cookie: cookiePair },
      }),
      local.env,
    );
    assert.equal(replayedCookie.status, 401, 'Revoked admin session cookie must be rejected (CR-55)');
  });

  it('webhooks reject raw secrets (422) and block cross-org installation/subscription hijacking (409)', async () => {
    // GitHub webhook carrying raw secret -> 422
    const secretGhBody = JSON.stringify({
      action: 'created',
      installation: {
        id: 777888999,
        account: { login: 'acme-saas', type: 'Organization' },
        permissions: { leaked: `ghp_${'M'.repeat(36)}` },
      },
    });
    const secretGhMac = await hmacSha256Hex(local.env.GITHUB_WEBHOOK_SECRET!, secretGhBody);
    const gh422 = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'installation',
          'X-GitHub-Delivery': 'deliv-gh-secret-422',
          'X-Hub-Signature-256': `sha256=${secretGhMac}`,
        },
        body: secretGhBody,
      }),
      local.env,
    );
    assert.equal(gh422.status, 422);

    // Cross-org GitHub installation hijack attempt (acme-saas's seeded ID 987654321 claimed by legacy-fintech) -> 409
    const hijackGhBody = JSON.stringify({
      action: 'created',
      installation: {
        id: 987654321,
        account: { login: 'legacy-fintech', type: 'Organization' },
      },
    });
    const hijackGhMac = await hmacSha256Hex(local.env.GITHUB_WEBHOOK_SECRET!, hijackGhBody);
    const ghHijack = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/github', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Event': 'installation',
          'X-GitHub-Delivery': 'deliv-gh-hijack-409',
          'X-Hub-Signature-256': `sha256=${hijackGhMac}`,
        },
        body: hijackGhBody,
      }),
      local.env,
    );
    assert.equal(ghHijack.status, 409);

    // Cross-org Polar subscription hijack attempt (polar_sub_scale_001 belongs to legacy-fintech, claimed by acme-saas) -> 409
    const nowSec = String(Math.floor(Date.now() / 1000));
    const hijackPolarBody = JSON.stringify({
      type: 'subscription.updated',
      data: {
        id: 'polar_sub_scale_001',
        customer_id: 'polar_cust_hijack',
        product_id: local.env.POLAR_SCALE_PRODUCT_ID,
        status: 'active',
        amount: 129900,
        currency: 'USD',
        metadata: { org_slug: 'acme-saas' },
      },
    });
    const hijackPolarSig = await signPolarStandardWebhook(
      local.env.POLAR_WEBHOOK_SECRET!,
      'wh_polar_hijack_409',
      nowSec,
      hijackPolarBody,
    );
    const polarHijack = await handleRequest(
      new Request('https://nhiascode.dev/webhooks/polar', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'wh_polar_hijack_409',
          'webhook-timestamp': nowSec,
          'webhook-signature': hijackPolarSig,
        },
        body: hijackPolarBody,
      }),
      local.env,
    );
    assert.equal(polarHijack.status, 409);
  });

  it('runScheduled executes housekeeping (6h) and full canary (daily) cron branches cleanly', async () => {
    const housekeeping = await runScheduled('0 */6 * * *', local.env);
    assert.equal(housekeeping.ok, true);
    assert.ok(housekeeping.steps.some((s) => s.name === 'housekeeping_prune'));
    assert.ok(housekeeping.steps.every((s) => s.ok));

    const result = await runScheduled('0 3 * * *', local.env);
    assert.equal(result.ok, true);
    assert.ok(result.steps.length >= 5);
    assert.ok(result.steps.every((s) => s.ok));
  });

  it('Stage B webhook regressions: GitHub setup-state binding, scoped 422, Polar allowlist/cancel-at-period-end/product-id & invalid-JSON retry', async () => {
    const isolated = await createLocalEnv({
      seedDemo: true,
      githubWebhookSecret: 'gh_stage_b_secret_1234567890abcdef',
      polarWebhookSecret: 'polar_stage_b_secret_1234567890abcdef',
    });
    try {
      // 1. Unlinked GitHub `installation.created` must NOT bind by matching org slug (CR-26)
      const unlinkedBody = JSON.stringify({
        action: 'created',
        installation: {
          id: 444555666,
          account: { login: 'legacy-fintech', type: 'Organization' },
        },
      });
      const unlinkedMac = await hmacSha256Hex(isolated.env.GITHUB_WEBHOOK_SECRET!, unlinkedBody);
      const unlinkedRes = await handleRequest(
        new Request('https://nhiascode.dev/webhooks/github', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'installation',
            'X-GitHub-Delivery': 'deliv-unlinked-1',
            'X-Hub-Signature-256': `sha256=${unlinkedMac}`,
          },
          body: unlinkedBody,
        }),
        isolated.env,
      );
      assert.equal(unlinkedRes.status, 200);
      const unlinkedRow = await isolated.db
        .prepare("SELECT id FROM github_installations WHERE external_installation_id = '444555666'")
        .first<{ id: string }>();
      assert.equal(unlinkedRow, null, 'Unverified installation.created must not auto-bind org by slug (CR-26)');

      // 2. Authenticated setup-state + OAuth-verified setup-callback binds installation cleanly (CR-26, SEC-01)
      const rsa = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      const ghEnv = {
        ...isolated.env,
        GITHUB_APP_ID: '654321',
        GITHUB_PRIVATE_KEY_PEM: rsa.privateKey,
        GITHUB_OAUTH_CLIENT_ID: 'Iv23liTestClientId',
        GITHUB_OAUTH_CLIENT_SECRET: 'gh_oauth_test_secret_value_123456',
      };
      const stateRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/github/setup-state', {
          method: 'POST',
          headers: { Authorization: `Bearer ${isolated.demoOrgApiKey}` },
        }),
        ghEnv,
      );
      assert.equal(stateRes.status, 200);
      const stateJson = (await stateRes.json()) as { state: string };

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(JSON.stringify({ access_token: 'ghu_mock_oauth_user_token_123456' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.startsWith('https://api.github.com/user/installations')) {
          return new Response(
            JSON.stringify({
              total_count: 1,
              installations: [
                {
                  id: 777111222,
                  account: { login: 'acme-saas-new', type: 'Organization' },
                  repository_selection: 'selected',
                  permissions: { contents: 'write', pull_requests: 'write' },
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/user/memberships/orgs/acme-saas-new') {
          return new Response(JSON.stringify({ state: 'active', role: 'admin' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url === 'https://api.github.com/app/installations/777111222') {
          return new Response(
            JSON.stringify({
              id: 777111222,
              account: { login: 'acme-saas-new', type: 'Organization' },
              repository_selection: 'selected',
              permissions: { contents: 'write', pull_requests: 'write' },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return origFetch(input, init);
      }) as typeof fetch;
      try {
        const cbRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=777111222&code=gh_oauth_code_1234&state=${encodeURIComponent(stateJson.state)}`,
          ),
          ghEnv,
        );
        assert.equal(cbRes.status, 200);
        const bound = await isolated.db
          .prepare("SELECT org_id, account_login FROM github_installations WHERE external_installation_id = '777111222'")
          .first<{ org_id: string; account_login: string }>();
        assert.equal(bound?.org_id, 'org_acme_saas');
        assert.equal(bound?.account_login, 'acme-saas-new');
      } finally {
        globalThis.fetch = origFetch;
      }

      // 3. GitHub `pull_request` webhook with raw key in unpersisted PR body returns 200, not 422 (CR-71)
      const prBody = JSON.stringify({
        action: 'closed',
        installation: { id: 987654321 },
        repository: { full_name: 'acme-saas/core-api' },
        pull_request: {
          number: 99,
          merged: true,
          body: 'Removed leaked key AKIAIOSFODNN7EXAMPLE from CI!',
        },
      });
      const prMac = await hmacSha256Hex(isolated.env.GITHUB_WEBHOOK_SECRET!, prBody);
      const prRes = await handleRequest(
        new Request('https://nhiascode.dev/webhooks/github', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'pull_request',
            'X-GitHub-Delivery': 'deliv-pr-body-secret-1',
            'X-Hub-Signature-256': `sha256=${prMac}`,
          },
          body: prBody,
        }),
        isolated.env,
      );
      assert.equal(prRes.status, 200, 'Unpersisted PR body text must not trigger 422 false positive (CR-71)');

      // 4. Invalid JSON must NOT burn webhook delivery_id (CR-25)
      const badJson = '{not-valid-json';
      const badMac = await hmacSha256Hex(isolated.env.GITHUB_WEBHOOK_SECRET!, badJson);
      const badRes = await handleRequest(
        new Request('https://nhiascode.dev/webhooks/github', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'ping',
            'X-GitHub-Delivery': 'deliv-retryable-1',
            'X-Hub-Signature-256': `sha256=${badMac}`,
          },
          body: badJson,
        }),
        isolated.env,
      );
      assert.equal(badRes.status, 400);

      const goodPing = JSON.stringify({ zen: 'Keep it logically awesome.' });
      const goodMac = await hmacSha256Hex(isolated.env.GITHUB_WEBHOOK_SECRET!, goodPing);
      const retryRes = await handleRequest(
        new Request('https://nhiascode.dev/webhooks/github', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'ping',
            'X-GitHub-Delivery': 'deliv-retryable-1',
            'X-Hub-Signature-256': `sha256=${goodMac}`,
          },
          body: goodPing,
        }),
        isolated.env,
      );
      assert.equal(retryRes.status, 200, 'Delivery ID must not be burned by prior 400 parse failure (CR-25)');

      // 5. Polar allowlist (`order.paid` ignored without downgrade — CR-05), cancel_at_period_end (CR-24), signed org binding & POLAR_TEAM_PRODUCT_ID (CR-69, SEC-02)
      const polarEnv = { ...isolated.env, POLAR_TEAM_PRODUCT_ID: 'prod_team_discounted_123' };
      const legacyBinding = await createPolarOrgBindingToken(polarEnv, 'org_legacy_fintech');
      const nowSec = String(Math.floor(Date.now() / 1000));

      const sendPolar = async (id: string, payload: Record<string, unknown>) => {
        const raw = JSON.stringify(payload);
        const sig = await signPolarStandardWebhook(polarEnv.POLAR_WEBHOOK_SECRET!, id, nowSec, raw);
        return handleRequest(
          new Request('https://nhiascode.dev/webhooks/polar', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'webhook-id': id,
              'webhook-timestamp': nowSec,
              'webhook-signature': sig,
            },
            body: raw,
          }),
          polarEnv,
        );
      };

      // Activate discounted team plan via product_id with amount=0 and signed org_binding_token (CR-69, SEC-02)
      const subCreate = await sendPolar('wh_p_1', {
        type: 'subscription.active',
        data: {
          id: 'sub_disc_team_1',
          customer_id: 'cust_1',
          product_id: 'prod_team_discounted_123',
          status: 'active',
          amount: 0,
          currency: 'USD',
          metadata: { org_slug: 'legacy-fintech', org_binding_token: legacyBinding.token },
        },
      });
      assert.equal(subCreate.status, 200);
      assert.equal(
        (await isolated.db.prepare('SELECT plan_tier FROM orgs WHERE slug = ?').bind('legacy-fintech').first<{ plan_tier: string }>())?.plan_tier,
        'team',
      );

      // `order.paid` must be ignored and MUST NOT downgrade legacy-fintech (CR-05)
      const orderPaid = await sendPolar('wh_p_2', {
        type: 'order.paid',
        data: {
          id: 'order_123',
          status: 'paid',
          amount: 24900,
          metadata: { org_slug: 'legacy-fintech' },
        },
      });
      assert.equal(orderPaid.status, 200);
      const orderJson = (await orderPaid.json()) as { ignored?: boolean };
      assert.equal(orderJson.ignored, true);
      assert.equal(
        (await isolated.db.prepare('SELECT plan_tier FROM orgs WHERE slug = ?').bind('legacy-fintech').first<{ plan_tier: string }>())?.plan_tier,
        'team',
      );

      // `subscription.canceled` with `status: 'active'` + `cancel_at_period_end: true` preserves `team` until period end (CR-24)
      const cancelAtEnd = await sendPolar('wh_p_3', {
        type: 'subscription.canceled',
        data: {
          id: 'sub_disc_team_1',
          customer_id: 'cust_1',
          product_id: 'prod_team_discounted_123',
          status: 'active',
          cancel_at_period_end: true,
          amount: 0,
          currency: 'USD',
          metadata: { org_slug: 'legacy-fintech' },
        },
      });
      assert.equal(cancelAtEnd.status, 200);
      assert.equal(
        (await isolated.db.prepare('SELECT plan_tier FROM orgs WHERE slug = ?').bind('legacy-fintech').first<{ plan_tier: string }>())?.plan_tier,
        'team',
        'cancel_at_period_end must preserve paid tier until revocation (CR-24)',
      );

      // `subscription.revoked` downgrades to `free`
      const revoked = await sendPolar('wh_p_4', {
        type: 'subscription.revoked',
        data: {
          id: 'sub_disc_team_1',
          customer_id: 'cust_1',
          product_id: 'prod_team_discounted_123',
          status: 'revoked',
          amount: 0,
          currency: 'USD',
          metadata: { org_slug: 'legacy-fintech' },
        },
      });
      assert.equal(revoked.status, 200);
      assert.equal(
        (await isolated.db.prepare('SELECT plan_tier FROM orgs WHERE slug = ?').bind('legacy-fintech').first<{ plan_tier: string }>())?.plan_tier,
        'free',
      );
    } finally {
      isolated.close();
    }
  });
});
