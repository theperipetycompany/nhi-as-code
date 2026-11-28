import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { describe, it } from 'node:test';

import {
  bytesToBase64,
  bytesToBase64Url,
  hmacSha256Hex,
  utf8ToBytes,
} from '../../core/src/crypto.ts';
import { handleRequest, runScheduled } from '../src/index.ts';
import { createLocalEnv } from '../src/node-sqlite-adapter.ts';
import { normalizeClientIp } from '../src/rate-limit.ts';
import { applySecurityHeaders } from '../src/security.ts';
import { safeFetch } from '../src/ssrf.ts';
import {
  appendAuditLog,
  createOrgApiKey,
  listOrgsForAuditVerification,
  resolveSigningKeys,
  verifyOrgAuditLogIncremental,
} from '../src/storage.ts';
import type { D1LikeDatabase, D1PreparedStatementLike } from '../src/types.ts';
import { createPolarOrgBindingToken } from '../src/webhooks.ts';

async function signPolarWebhook(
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

describe('Stage 2 Worker Ship-Gate Security Regressions (SEC-01..SEC-41)', () => {
  it('SEC-01: GitHub App setup fails closed without OAuth creds, verifies user ownership & org admin role, plan-gates setup-state, and removes stateless homepage link', async () => {
    const local = await createLocalEnv({ seedDemo: true });
    try {
      const nowIso = new Date().toISOString();
      // 1. Homepage must NOT expose stateless GITHUB_APP_INSTALL_URL link
      const homeHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/'), local.env)
      ).text();
      assert.ok(!homeHtml.includes('github.com/apps/nhi-as-code/installations/new'));
      assert.match(homeHtml, /href="\/docs#github-app"/);

      // 2. Free-tier org cannot call POST /api/v1/orgs/:org/github/setup-state (403 PLAN_LIMIT_EXCEEDED)
      await local.db
        .prepare(
          `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, active, created_at, updated_at)
           VALUES ('org_sec01_free', 'sec01-free', 'Free Org', 'free', '{}', 0, 1, ?, ?)`,
        )
        .bind(nowIso, nowIso)
        .run();
      const freeKey = await createOrgApiKey(local.db, {
        orgId: 'org_sec01_free',
        label: 'Free Key',
        createdBy: 'test',
      });
      const freeStateRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/sec01-free/github/setup-state', {
          method: 'POST',
          headers: { Authorization: `Bearer ${freeKey.rawKey}` },
        }),
        local.env,
      );
      assert.equal(freeStateRes.status, 403);

      // 3. Setup callback fails closed (503) if App or OAuth credentials are missing (never trusts ?account_login=)
      const noCredsRes = await handleRequest(
        new Request(
          'https://nhiascode.dev/api/v1/github/setup-callback?installation_id=12345&code=abc123&state=0123456789abcdef&account_login=victim-org',
        ),
        local.env,
      );
      assert.equal(noCredsRes.status, 503);

      // 4. With valid App + OAuth creds: missing `code` -> 400; non-owner -> 403; non-admin member -> 403; admin -> 200 ignoring spoofed ?account_login=
      const rsa = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      const ghEnv = {
        ...local.env,
        GITHUB_APP_ID: '999001',
        GITHUB_PRIVATE_KEY_PEM: rsa.privateKey,
        GITHUB_OAUTH_CLIENT_ID: 'Iv23liSec01Client',
        GITHUB_OAUTH_CLIENT_SECRET: 'sec01_oauth_secret_value_123456',
      };

      const mintState = async (): Promise<string> => {
        const res = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/github/setup-state', {
            method: 'POST',
            headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
          }),
          ghEnv,
        );
        assert.equal(res.status, 200);
        return ((await res.json()) as { state: string }).state;
      };

      // Missing OAuth code -> 400 INVALID_OAUTH_CODE
      const s0 = await mintState();
      const noCodeRes = await handleRequest(
        new Request(
          `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888001&state=${encodeURIComponent(s0)}`,
        ),
        ghEnv,
      );
      assert.equal(noCodeRes.status, 400);

      let mockMode: 'not_owned' | 'member_only' | 'admin_ok' | 'user_collab' | 'user_owner' = 'not_owned';
      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(JSON.stringify({ access_token: 'ghu_sec01_user_token_123456' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.startsWith('https://api.github.com/user/installations')) {
          const installations =
            mockMode === 'not_owned'
              ? [{ id: 111111, account: { login: 'other-org', type: 'Organization' } }]
              : mockMode === 'user_collab' || mockMode === 'user_owner'
                ? [
                    {
                      id: 888002,
                      account: { login: 'victim-personal-user', type: 'User' },
                      repository_selection: 'selected',
                    },
                  ]
                : [
                    {
                      id: 888001,
                      account: { login: 'real-verified-org', type: 'Organization' },
                      repository_selection: 'selected',
                    },
                  ];
          return new Response(JSON.stringify({ total_count: installations.length, installations }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url === 'https://api.github.com/user') {
          return new Response(
            JSON.stringify({
              login: mockMode === 'user_owner' ? 'victim-personal-user' : 'collaborator-attacker',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/user/memberships/orgs/real-verified-org') {
          return new Response(
            JSON.stringify({
              state: 'active',
              role: mockMode === 'admin_ok' ? 'admin' : 'member',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/app/installations/888001') {
          return new Response(
            JSON.stringify({
              id: 888001,
              account: { login: 'real-verified-org', type: 'Organization' },
              repository_selection: 'selected',
              permissions: { contents: 'write', pull_requests: 'write' },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://api.github.com/app/installations/888002') {
          return new Response(
            JSON.stringify({
              id: 888002,
              account: { login: 'victim-personal-user', type: 'User' },
              repository_selection: 'selected',
              permissions: { contents: 'write', pull_requests: 'write' },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return origFetch(input, init);
      }) as typeof fetch;

      try {
        // User does not own installation 888001 -> 403 INSTALLATION_OWNERSHIP_DENIED
        mockMode = 'not_owned';
        const s1 = await mintState();
        const notOwnedRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888001&code=code_1&state=${encodeURIComponent(s1)}`,
          ),
          ghEnv,
        );
        assert.equal(notOwnedRes.status, 403);
        const notOwnedJson = (await notOwnedRes.json()) as { error: { code: string } };
        assert.equal(notOwnedJson.error.code, 'INSTALLATION_OWNERSHIP_DENIED');

        // User is only `member` (not `admin`) in Organization -> 403 INSTALLATION_OWNERSHIP_DENIED
        mockMode = 'member_only';
        const s2 = await mintState();
        const memberRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888001&code=code_2&state=${encodeURIComponent(s2)}`,
          ),
          ghEnv,
        );
        assert.equal(memberRes.status, 403);
        const memberJson = (await memberRes.json()) as { error: { code: string } };
        assert.equal(memberJson.error.code, 'INSTALLATION_OWNERSHIP_DENIED');

        // User is only collaborator on someone else's personal (`User`) installation -> 403 INSTALLATION_OWNERSHIP_DENIED
        mockMode = 'user_collab';
        const sCollab = await mintState();
        const collabRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888002&code=code_collab&state=${encodeURIComponent(sCollab)}`,
          ),
          ghEnv,
        );
        assert.equal(collabRes.status, 403);
        const collabJson = (await collabRes.json()) as { error: { code: string } };
        assert.equal(collabJson.error.code, 'INSTALLATION_OWNERSHIP_DENIED');

        // Personal (`User`) installation owner whose `/user` login matches -> 200 OK
        mockMode = 'user_owner';
        const sUserOwner = await mintState();
        const userOwnerRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888002&code=code_owner&state=${encodeURIComponent(sUserOwner)}`,
          ),
          ghEnv,
        );
        assert.equal(userOwnerRes.status, 200);

        // User is active `admin` -> 200 OK, ignores spoofed `?account_login=attacker-spoof`
        mockMode = 'admin_ok';
        const s3 = await mintState();
        const adminRes = await handleRequest(
          new Request(
            `https://nhiascode.dev/api/v1/github/setup-callback?installation_id=888001&code=code_3&state=${encodeURIComponent(s3)}&account_login=attacker-spoof`,
          ),
          ghEnv,
        );
        assert.equal(adminRes.status, 200);
        const adminJson = (await adminRes.json()) as { accountLogin: string };
        assert.equal(adminJson.accountLogin, 'real-verified-org');
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      local.close();
    }
  });

  it('SEC-02 & SEC-40: Polar billing requires configured product IDs, signed org_binding_token, atomic tier sync, and ISO timestamp validation', async () => {
    const local = await createLocalEnv({
      seedDemo: true,
      polarWebhookSecret: 'polar_sec02_secret_1234567890abcdef',
    });
    try {
      const nowSec = String(Math.floor(Date.now() / 1000));
      const sendPolar = async (
        env: typeof local.env,
        id: string,
        payload: Record<string, unknown>,
      ) => {
        const raw = JSON.stringify(payload);
        const sig = await signPolarWebhook(env.POLAR_WEBHOOK_SECRET!, id, nowSec, raw);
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
          env,
        );
      };

      // 1. Homepage pricing links route through authenticated /docs#billing, not raw static Polar links
      const homeHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/'), local.env)
      ).text();
      assert.match(homeHtml, /href="\/docs#billing"/);
      assert.ok(!homeHtml.includes('buy.polar.sh'));

      // 2. Unconfigured POLAR_*_PRODUCT_ID -> 503 POLAR_PRODUCTS_UNCONFIGURED
      const unconfRes = await sendPolar(
        { ...local.env, POLAR_SCALE_PRODUCT_ID: undefined },
        'wh_sec02_unconf',
        {
          type: 'subscription.created',
          data: { id: 'sub_unconf_1', product_id: 'prod_any', status: 'active', metadata: {} },
        },
      );
      assert.equal(unconfRes.status, 503);

      // 3. Unrecognized product_id with metadata.plan_tier='scale' & amount=129900 -> 422 UNKNOWN_PRODUCT_ID (blocks escalation)
      const escRes = await sendPolar(local.env, 'wh_sec02_unknown_prod', {
        type: 'subscription.active',
        data: {
          id: 'sub_esc_1',
          product_id: 'prod_cheap_1_dollar',
          status: 'active',
          amount: 129900,
          product: { name: 'Scale' },
          metadata: { org_slug: 'acme-saas', plan_tier: 'scale' },
        },
      });
      assert.equal(escRes.status, 422);

      // 4. Spoofed new subscription targeting victim org_slug without signed org_binding_token -> 403 INVALID_ORG_BINDING
      const spoofRes = await sendPolar(local.env, 'wh_sec02_spoof_org', {
        type: 'subscription.revoked',
        data: {
          id: 'sub_attacker_new_downgrade',
          product_id: local.env.POLAR_TEAM_PRODUCT_ID,
          status: 'revoked',
          metadata: { org_slug: 'acme-saas' },
        },
      });
      assert.equal(spoofRes.status, 403);
      const acmeAfterSpoof = await local.db
        .prepare("SELECT plan_tier FROM orgs WHERE slug = 'acme-saas'")
        .first<{ plan_tier: string }>();
      assert.equal(acmeAfterSpoof?.plan_tier, 'growth', 'Victim org tier must remain untouched');

      // 5. SEC-40: Invalid current_period_start -> 400; raw secret in current_period_end -> 422
      const validCheckout = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/billing/checkout', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${local.demoOrgApiKey}`,
          },
          body: JSON.stringify({ planTier: 'scale' }),
        }),
        local.env,
      );
      assert.equal(validCheckout.status, 200);
      const checkoutJson = (await validCheckout.json()) as {
        orgBindingToken: string;
        productId: string;
      };
      assert.equal(checkoutJson.productId, local.env.POLAR_SCALE_PRODUCT_ID);

      const badTsRes = await sendPolar(local.env, 'wh_sec40_bad_ts', {
        type: 'subscription.active',
        data: {
          id: 'sub_ts_1',
          product_id: local.env.POLAR_SCALE_PRODUCT_ID,
          status: 'active',
          current_period_start: 'not-a-timestamp',
          metadata: { org_binding_token: checkoutJson.orgBindingToken },
        },
      });
      assert.equal(badTsRes.status, 400);

      const secretTsRes = await sendPolar(local.env, 'wh_sec40_secret_ts', {
        type: 'subscription.active',
        data: {
          id: 'sub_ts_2',
          product_id: local.env.POLAR_SCALE_PRODUCT_ID,
          status: 'active',
          current_period_end: `2027-01-01T00:00:00Z ghp_${'A'.repeat(36)}`,
          metadata: { org_binding_token: checkoutJson.orgBindingToken },
        },
      });
      assert.equal(secretTsRes.status, 422);

      // 6. Valid signed checkout token binds new subscription & atomically updates orgs.plan_tier to scale
      const goodRes = await sendPolar(local.env, 'wh_sec02_good_1', {
        type: 'subscription.active',
        data: {
          id: 'sub_verified_scale_1',
          customer_id: 'cust_acme_1',
          product_id: local.env.POLAR_SCALE_PRODUCT_ID,
          status: 'active',
          amount: 129900,
          currency: 'USD',
          current_period_start: '2026-11-01T00:00:00Z',
          current_period_end: '2026-12-01T00:00:00Z',
          metadata: { org_binding_token: checkoutJson.orgBindingToken },
        },
      });
      assert.equal(goodRes.status, 200);
      const acmeUpgraded = await local.db
        .prepare("SELECT plan_tier FROM orgs WHERE slug = 'acme-saas'")
        .first<{ plan_tier: string }>();
      assert.equal(acmeUpgraded?.plan_tier, 'scale');

      // 7. Subsequent update to already-bound subscription reconciles directly without needing a new binding token
      const updateBoundRes = await sendPolar(local.env, 'wh_sec02_good_2', {
        type: 'subscription.revoked',
        data: {
          id: 'sub_verified_scale_1',
          customer_id: 'cust_acme_1',
          product_id: local.env.POLAR_SCALE_PRODUCT_ID,
          status: 'revoked',
          metadata: {},
        },
      });
      assert.equal(updateBoundRes.status, 200);
      const acmeDowngraded = await local.db
        .prepare("SELECT plan_tier FROM orgs WHERE slug = 'acme-saas'")
        .first<{ plan_tier: string }>();
      assert.equal(acmeDowngraded?.plan_tier, 'free');
    } finally {
      local.close();
    }
  });

  it('SEC-04 & SEC-19: Eliminates Ed25519 re-signing oracle on /trust & /x402, binds keyId in snapshot payload, and verifies R2 signature', async () => {
    const local = await createLocalEnv({ seedDemo: true });
    try {
      // 1. Seeded snapshot has non-null trust_attestation_json AND keyId inside R2 payload
      const snap = await local.db
        .prepare(
          "SELECT id, payload_r2_key, key_id, trust_attestation_json FROM inventory_snapshots WHERE org_id = 'org_acme_saas' LIMIT 1",
        )
        .first<{
          id: string;
          payload_r2_key: string;
          key_id: string;
          trust_attestation_json: string | null;
        }>();
      assert.ok(snap?.trust_attestation_json, 'trust_attestation_json must be persisted at ingest');
      const r2Obj = await local.env.ARTIFACTS.get(snap!.payload_r2_key);
      const r2Json = (await r2Obj!.json()) as { keyId?: string };
      assert.equal(r2Json.keyId, snap!.key_id);

      // 2. Tamper D1 posture_score -> GET /trust/acme-saas MUST fail closed (503), NEVER re-sign tampered metrics!
      await local.db
        .prepare("UPDATE inventory_snapshots SET posture_score = 12 WHERE id = ?")
        .bind(snap!.id)
        .run();

      const tamperedTrust = await handleRequest(
        new Request('https://nhiascode.dev/trust/acme-saas'),
        local.env,
      );
      assert.equal(tamperedTrust.status, 503);

      // Same for /api/v1/x402/attest/acme-saas -> fails closed 503 BEFORE payment challenge/settlement
      const tamperedX402 = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas'),
        {
          ...local.env,
          ENABLE_X402: 'true',
          X402_PAY_TO_ADDRESS: '0x1111111111111111111111111111111111111111',
          X402_FACILITATOR_URL: 'https://facilitator.example.com',
        },
      );
      assert.equal(tamperedX402.status, 503);

      // 3. Tamper snapshot ed25519_signature in D1 -> loadSnapshotPayloadFromR2 fails closed (503 on /evidence)
      await local.db
        .prepare("UPDATE inventory_snapshots SET posture_score = 100, ed25519_signature = ? WHERE id = ?")
        .bind(`${'A'.repeat(85)}A`, snap!.id)
        .run();
      const badSigEvidence = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
        }),
        local.env,
      );
      assert.equal(badSigEvidence.status, 503);
    } finally {
      local.close();
    }
  });

  it('SEC-09 & SEC-31: Live action_pinning fetches real GitHub workflow, rejects 0-pin PRs (422), blocks unsafe draft YAML, and encodes slash branches segment-by-segment', async () => {
    const local = await createLocalEnv({ seedDemo: true });
    try {
      // 1. Draft action_pinning with 0 unpinned actions -> 422 NO_ACTIONS_PINNED
      const zeroPinRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${local.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            kind: 'action_pinning',
            repoOwner: 'acme-saas',
            repoName: 'core-api',
            workflowPath: '.github/workflows/ci.yml',
            workflowYaml:
              'name: Clean\non: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n',
          }),
        }),
        local.env,
      );
      assert.equal(zeroPinRes.status, 422);
      const zeroPinJson = (await zeroPinRes.json()) as { error: { code: string } };
      assert.equal(zeroPinJson.error.code, 'NO_ACTIONS_PINNED');

      // 2. Draft action_pinning with `permissions: write-all` (NHI-WF-002A) -> rejected 422 (safety gate not relaxed!)
      const maliciousDraft = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${local.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            kind: 'action_pinning',
            repoOwner: 'acme-saas',
            repoName: 'core-api',
            workflowPath: '.github/workflows/ci.yml',
            workflowYaml:
              'name: Evil\non: push\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n',
          }),
        }),
        local.env,
      );
      assert.equal(maliciousDraft.status, 422);

      // 3. Live action_pinning fetches real GitHub workflow (ignoring attacker-supplied workflowYaml) + slash branch encoding (SEC-31)
      const rsa = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      const ghLiveEnv = {
        ...local.env,
        GITHUB_APP_ID: '654321',
        GITHUB_PRIVATE_KEY_PEM: rsa.privateKey,
      };
      const realRepoYaml =
        'name: Real Repo CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n';

      const seenUrls: string[] = [];
      let committedContent = '';
      let triggerRollback = false;
      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = (init?.method ?? 'GET').toUpperCase();
        seenUrls.push(`${method} ${url}`);
        if (url.includes('/access_tokens') && method === 'POST') {
          return new Response(JSON.stringify({ token: 'ghs_live_mock_token' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/contents/.github/workflows/ci.yml') && method === 'GET') {
          return new Response(
            JSON.stringify({
              type: 'file',
              encoding: 'base64',
              sha: 'b'.repeat(40),
              content: bytesToBase64(utf8ToBytes(realRepoYaml)),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.includes('/git/ref/heads/release/v1') && method === 'GET') {
          return new Response(JSON.stringify({ object: { sha: 'a'.repeat(40) } }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/git/refs') && method === 'POST') {
          return new Response(JSON.stringify({ ref: 'refs/heads/nhi-as-code/action-pinning-1234' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/contents/') && method === 'PUT') {
          if (triggerRollback) {
            return new Response(JSON.stringify({ message: 'error' }), { status: 409 });
          }
          const bodyObj = JSON.parse(String(init?.body ?? '{}')) as { content: string };
          committedContent = Buffer.from(bodyObj.content, 'base64').toString('utf8');
          return new Response(JSON.stringify({ content: { sha: 'c'.repeat(40) } }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/pulls') && method === 'POST') {
          return new Response(
            JSON.stringify({ number: 77, html_url: 'https://github.com/acme-saas/core-api/pull/77' }),
            { status: 201, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.includes('/git/refs/heads/') && method === 'DELETE') {
          return new Response(null, { status: 204 });
        }
        return origFetch(input, init);
      }) as typeof fetch;

      try {
        const liveRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${local.demoOrgApiKey}`,
            },
            body: JSON.stringify({
              kind: 'action_pinning',
              repoOwner: 'acme-saas',
              repoName: 'core-api',
              baseBranch: 'release/v1',
              workflowPath: '.github/workflows/ci.yml',
              workflowYaml: 'name: Attacker Injected\non: push\npermissions: write-all\n',
            }),
          }),
          ghLiveEnv,
        );
        assert.equal(liveRes.status, 200);
        assert.ok(committedContent.includes('Real Repo CI'), 'Live PR must patch real fetched workflow');
        assert.ok(!committedContent.includes('Attacker Injected'), 'Must ignore caller workflowYaml in live mode');
        assert.ok(
          seenUrls.some((u) => u === 'GET https://api.github.com/repos/acme-saas/core-api/git/ref/heads/release/v1'),
          'Slash-containing baseBranch must be encoded segment-by-segment (SEC-31)',
        );

        // Verify DELETE branch rollback also encodes `nhi-as-code/...` without `%2F` (SEC-31)
        triggerRollback = true;
        const failRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${local.demoOrgApiKey}`,
            },
            body: JSON.stringify({
              kind: 'action_pinning',
              repoOwner: 'acme-saas',
              repoName: 'core-api',
              baseBranch: 'release/v1',
              workflowPath: '.github/workflows/ci.yml',
            }),
          }),
          ghLiveEnv,
        );
        assert.equal(failRes.status, 500);
        const deleteCall = seenUrls.find((u) => u.startsWith('DELETE '));
        assert.ok(deleteCall, 'Expected DELETE rollback call');
        assert.ok(deleteCall.includes('/git/refs/heads/nhi-as-code/'), 'Rollback must not encode / as %2F');
        assert.ok(!deleteCall.includes('%2F'));
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      local.close();
    }
  });

  it('SEC-10: Enforces zero plaintext email PII across ownerHandle, employeeHandle, offboardedOwners policy, and case-insensitive finding fields', async () => {
    const local = await createLocalEnv({ seedDemo: true });
    try {
      // Configure org policy with plaintext email in offboardedOwners
      await local.db
        .prepare("UPDATE orgs SET policy_json = ? WHERE id = 'org_acme_saas'")
        .bind(JSON.stringify({ offboardedOwners: ['Leaver.User@acme-saas.example'] }))
        .run();

      // Ingest identity whose ownerHandle IS an email address (like Google Workspace collector)
      const ingestRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${local.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            orgSlug: 'acme-saas',
            source: 'cli',
            identities: [
              {
                id: 'gws-oauth-1',
                provider: 'google_workspace',
                kind: 'google_oauth_grant',
                displayLabel: 'oauth/Leaver.User@acme-saas.example',
                ownerHandle: 'Leaver.User@acme-saas.example',
                ownerActive: true,
                isStaticKey: true,
                isShortLived: false,
                privilegeLevel: 'admin',
                scopes: ['https://www.googleapis.com/auth/drive'],
              },
            ],
          }),
        }),
        local.env,
      );
      assert.equal(ingestRes.status, 200);

      // Verify D1 nhi_identities has hashed owner_handle & populated owner_email_hash
      const nhiRow = await local.db
        .prepare(
          "SELECT owner_handle, owner_email_hash FROM nhi_identities WHERE org_id = 'org_acme_saas' ORDER BY observed_at DESC LIMIT 1",
        )
        .first<{ owner_handle: string; owner_email_hash: string }>();
      assert.match(nhiRow?.owner_handle ?? '', /^email-hash:[0-9a-f]{12}$/);
      assert.match(nhiRow?.owner_email_hash ?? '', /^[0-9a-f]{64}$/);

      // Verify R2 snapshot and signed evidence bundle contain ZERO occurrences of the email (any case)
      const snapRow = await local.db
        .prepare(
          "SELECT payload_r2_key FROM inventory_snapshots WHERE org_id = 'org_acme_saas' ORDER BY created_at DESC, rowid DESC LIMIT 1",
        )
        .first<{ payload_r2_key: string }>();
      const r2Text = await (await local.env.ARTIFACTS.get(snapRow!.payload_r2_key))!.text();
      assert.ok(!/leaver\.user@acme-saas\.example/i.test(r2Text), 'R2 snapshot must contain zero plaintext email');

      const evRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
        }),
        local.env,
      );
      assert.equal(evRes.status, 200);
      const evText = await evRes.text();
      assert.ok(!/leaver\.user@acme-saas\.example/i.test(evText), 'Evidence bundle must contain zero plaintext email');

      // Offboard using email inside `employeeHandle` -> matches identity and persists zero plaintext email
      const offRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/offboard', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${local.demoOrgApiKey}`,
          },
          body: JSON.stringify({ employeeHandle: 'Leaver.User@acme-saas.example' }),
        }),
        local.env,
      );
      assert.equal(offRes.status, 200);
      const offText = await offRes.text();
      assert.ok(!/leaver\.user@acme-saas\.example/i.test(offText));
      const offRow = await local.db
        .prepare("SELECT subject_handle, affected_nhi_count FROM offboarding_events WHERE org_id = 'org_acme_saas' ORDER BY created_at DESC LIMIT 1")
        .first<{ subject_handle: string; affected_nhi_count: number }>();
      assert.match(offRow?.subject_handle ?? '', /^email-hash:[0-9a-f]{12}$/);
      assert.ok((offRow?.affected_nhi_count ?? 0) >= 1, 'Offboard must match hashed ownerEmailHash');
    } finally {
      local.close();
    }
  });

  it('SEC-11: x402 checks snapshot before verify/settle, canonicalizes (payer, nonce), blocks concurrent double-spend, validates settlement fields & tx replay', async () => {
    const local = await createLocalEnv({ seedDemo: true });
    try {
      const nowIso = new Date().toISOString();
      // Public org with NO snapshot -> 404 NO_SNAPSHOT before calling facilitator
      await local.db
        .prepare(
          `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, active, created_at, updated_at)
           VALUES ('org_empty_pub', 'empty-pub', 'Empty Public Org', 'growth', '{}', 1, 1, ?, ?)`,
        )
        .bind(nowIso, nowIso)
        .run();

      const x402Env = {
        ...local.env,
        ENABLE_X402: 'true',
        X402_PAY_TO_ADDRESS: '0x1111111111111111111111111111111111111111',
        X402_FACILITATOR_URL: 'https://facilitator.example.com',
      };

      let settleCalls = 0;
      let settleBehavior: 'ok' | 'bad_network' | 'reject_402' | 'same_tx' = 'ok';
      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://facilitator.example.com/verify') {
          return new Response(
            JSON.stringify({ isValid: true, payer: '0x2222222222222222222222222222222222222222' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://facilitator.example.com/settle') {
          settleCalls += 1;
          if (settleBehavior === 'reject_402') {
            return new Response(JSON.stringify({ success: false }), {
              status: 402,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          if (settleBehavior === 'bad_network') {
            return new Response(
              JSON.stringify({
                success: true,
                network: 'ethereum-sepolia',
                transaction: '0x' + '11'.repeat(32),
                payer: '0x2222222222222222222222222222222222222222',
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          }
          return new Response(
            JSON.stringify({
              success: true,
              network: 'base',
              transaction: '0x' + 'cd'.repeat(32),
              payer: '0x2222222222222222222222222222222222222222',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return origFetch(input, init);
      }) as typeof fetch;

      try {
        // 1. No snapshot -> 404 BEFORE any facilitator call
        const emptyRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/empty-pub', {
            headers: { 'X-PAYMENT': 'opaque-header-for-empty-org-test' },
          }),
          x402Env,
        );
        assert.equal(emptyRes.status, 404);
        assert.equal(settleCalls, 0);

        // 2. Definitive 402 rejection cleans up pending lock so retry succeeds
        const proofPayload1 = bytesToBase64Url(
          utf8ToBytes(JSON.stringify({ payer: '0x2222222222222222222222222222222222222222', nonce: 'n-retry-1' })),
        );
        settleBehavior = 'reject_402';
        const rejRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
            headers: { 'X-PAYMENT': proofPayload1 },
          }),
          x402Env,
        );
        assert.equal(rejRes.status, 402);

        // Retry same proof with settlement succeeding -> 200
        settleBehavior = 'ok';
        const okRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
            headers: { 'X-PAYMENT': proofPayload1 },
          }),
          x402Env,
        );
        assert.equal(okRes.status, 200);

        // 3. Reordered JSON keys / different Base64 encoding for same (payer, nonce) -> 409 PAYMENT_PROOF_REPLAYED
        const reorderedProof = bytesToBase64(
          utf8ToBytes(JSON.stringify({ nonce: 'N-RETRY-1', payer: '0x2222222222222222222222222222222222222222' })),
        );
        const replayRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
            headers: { 'X-PAYMENT': reorderedProof },
          }),
          x402Env,
        );
        assert.equal(replayRes.status, 409);

        // 4. Different nonce returning SAME tx hash -> 409 PAYMENT_TX_REPLAYED
        const proofPayload2 = bytesToBase64Url(
          utf8ToBytes(JSON.stringify({ payer: '0x2222222222222222222222222222222222222222', nonce: 'n-tx-dup-2' })),
        );
        settleBehavior = 'same_tx';
        const dupTxRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
            headers: { 'X-PAYMENT': proofPayload2 },
          }),
          x402Env,
        );
        assert.equal(dupTxRes.status, 409);

        // 5. Wrong settlement network -> 502 X402_INVALID_SETTLEMENT
        const proofPayload3 = bytesToBase64Url(
          utf8ToBytes(JSON.stringify({ payer: '0x2222222222222222222222222222222222222222', nonce: 'n-bad-net-3' })),
        );
        settleBehavior = 'bad_network';
        const badNetRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
            headers: { 'X-PAYMENT': proofPayload3 },
          }),
          x402Env,
        );
        assert.equal(badNetRes.status, 502);
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      local.close();
    }
  });

  it('SEC-12 & SEC-13: Admin audit events write to admin_audit_log (never customer audit_log) and checkpoints verify Ed25519 signature, re-hash anchor, and preserve ok=0', async () => {
    const local = await createLocalEnv({
      seedDemo: true,
      adminToken: 'nhi_admin_sec12_super_secret_token_48_chars_long',
    });
    try {
      const beforeCustomerAudit = await local.db
        .prepare('SELECT COUNT(*) AS cnt FROM audit_log')
        .first<{ cnt: number }>();

      // Failed admin login -> 0 writes to customer audit_log AND 0 writes to admin_audit_log
      const badLogin = await handleRequest(
        new Request('https://nhiascode.dev/admin', {
          headers: { 'X-Admin-Token': 'wrong_token_12345678901234567890123456' },
        }),
        local.env,
      );
      assert.equal(badLogin.status, 401);

      // Successful admin login -> writes to admin_audit_log ONLY (zero customer audit_log pollution)
      const okLogin = await handleRequest(
        new Request('https://nhiascode.dev/admin', {
          headers: { 'X-Admin-Token': local.env.ADMIN_DASHBOARD_TOKEN! },
        }),
        local.env,
      );
      assert.equal(okLogin.status, 200);

      const afterCustomerAudit = await local.db
        .prepare('SELECT COUNT(*) AS cnt FROM audit_log')
        .first<{ cnt: number }>();
      assert.equal(afterCustomerAudit?.cnt, beforeCustomerAudit?.cnt, 'Admin logins must NEVER pollute customer audit_log');

      const adminAudit = await local.db
        .prepare("SELECT action FROM admin_audit_log WHERE action = 'admin.login_succeeded'")
        .first<{ action: string }>();
      assert.equal(adminAudit?.action, 'admin.login_succeeded');

      // SEC-13: Verify checkpoint is Ed25519-signed and catches anchor payload tampering even when entry_hash is preserved!
      const signing = resolveSigningKeys(local.env)!;
      const ck1 = await verifyOrgAuditLogIncremental(local.db, 'org_acme_saas', 500, signing);
      assert.equal(ck1.valid, true);
      const ckRow = await local.db
        .prepare("SELECT last_seq, checkpoint_signature, checkpoint_key_id FROM audit_log_checkpoints WHERE org_id = 'org_acme_saas'")
        .first<{ last_seq: number; checkpoint_signature: string; checkpoint_key_id: string }>();
      assert.equal(ckRow?.checkpoint_signature?.length, 86);
      assert.equal(ckRow?.checkpoint_key_id, signing.keyId);

      // Drop audit_log update trigger to simulate raw D1 tampering of the anchor row's `action` while keeping `entry_hash` intact
      const triggers = await local.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")
        .all<{ name: string }>();
      for (const t of triggers.results) {
        await local.db.exec(`DROP TRIGGER IF EXISTS "${t.name.replace(/"/g, '')}"`);
      }
      await local.db
        .prepare("UPDATE audit_log SET action = 'tampered.anchor' WHERE org_id = 'org_acme_saas' AND seq = ?")
        .bind(ckRow!.last_seq)
        .run();

      const ckAfterTamper = await verifyOrgAuditLogIncremental(local.db, 'org_acme_saas', 500, signing);
      assert.equal(ckAfterTamper.valid, false, 'Must detect tampered anchor row payload even when entry_hash is unchanged');

      // Subsequent run MUST preserve ok = 0 (monotonic guard)
      const ckRetry = await verifyOrgAuditLogIncremental(local.db, 'org_acme_saas', 500, signing);
      assert.equal(ckRetry.valid, false);

      // Least-recently-verified org scheduling returns orgs cleanly
      const scheduledOrgs = await listOrgsForAuditVerification(local.db, 10);
      assert.ok(scheduledOrgs.length >= 2);
    } finally {
      local.close();
    }
  });

  it('SEC-14, SEC-20, SEC-21, SEC-23, SEC-24, SEC-25, SEC-30, SEC-34, SEC-37, SEC-38, SEC-39, SEC-40, SEC-41 regressions', async () => {
    const local = await createLocalEnv({
      seedDemo: true,
      githubWebhookSecret: 'gh_sec39_secret_1234567890abcdef',
      adminToken: 'nhi_admin_sec14_super_secret_token_48_chars_long',
    });
    try {
      // SEC-14 & SEC-34: HEAD rejected (405 Allow: GET) on mutating GETs with empty body; `///` normalizes to `/`
      for (const path of [
        '/api/v1/github/setup-callback?installation_id=1&state=0123456789abcdef',
        '/api/v1/x402/attest/acme-saas',
        '/api/v1/orgs/acme-saas/evidence',
        '/admin',
      ]) {
        const res = await handleRequest(
          new Request(`https://nhiascode.dev${path}`, {
            method: 'HEAD',
            headers: {
              Authorization: `Bearer ${local.demoOrgApiKey}`,
              'X-Admin-Token': local.env.ADMIN_DASHBOARD_TOKEN!,
            },
          }),
          local.env,
        );
        assert.equal(res.status, 405, `HEAD ${path} must return 405`);
        assert.equal(res.headers.get('allow'), 'GET');
        assert.equal(await res.text(), '', `HEAD ${path} must return empty body`);
      }
      // Verify HEAD /admin created ZERO admin_sessions rows
      const adminSessionsCount = await local.db
        .prepare('SELECT COUNT(*) AS cnt FROM admin_sessions')
        .first<{ cnt: number }>();
      assert.equal(adminSessionsCount?.cnt, 0);

      // HEAD on 404 returns empty body; `///` normalizes to `/`
      const head404 = await handleRequest(
        new Request('https://nhiascode.dev/does-not-exist', { method: 'HEAD' }),
        local.env,
      );
      assert.equal(head404.status, 404);
      assert.equal(await head404.text(), '');

      const multiSlash = await handleRequest(new Request('https://nhiascode.dev///'), local.env);
      assert.equal(multiSlash.status, 200);

      // SEC-20: safeFetch combines caller AbortSignal with timeoutMs via AbortSignal.any
      const callerController = new AbortController();
      const origFetch = globalThis.fetch;
      let capturedSignal: AbortSignal | undefined;
      globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        capturedSignal = init?.signal ?? undefined;
        return new Response('ok', { status: 200 });
      }) as typeof fetch;
      try {
        await safeFetch('https://api.github.com/zen', { signal: callerController.signal }, { timeoutMs: 2000 });
        assert.ok(capturedSignal && capturedSignal !== callerController.signal, 'safeFetch must wrap signal with AbortSignal.any');
      } finally {
        globalThis.fetch = origFetch;
      }

      // SEC-21: /trust/:org binds all 13 claims to DOM data-claim nodes + whitespace ED25519_KEY_ID fallback
      const trustHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/trust/acme-saas'), local.env)
      ).text();
      for (const claim of [
        'schemaVersion',
        'keyId',
        'orgSlug',
        'orgName',
        'snapshotId',
        'snapshotDigestSha256',
        'postureScore',
        'blastRadiusScore',
        'grade',
        'staticKeyCount',
        'zeroStaticKeys',
        'identityCount',
        'observedAt',
      ]) {
        assert.ok(trustHtml.includes(`data-claim="${claim}"`), `Trust portal missing data-claim="${claim}"`);
      }
      assert.match(trustHtml, /\[A-Za-z0-9_-\]\{85\}\[AQgw\]/);
      assert.match(trustHtml, /Array\.isArray\(jwks\.keys\)/);
      const wsKey = resolveSigningKeys({ ...local.env, ED25519_KEY_ID: '   ' });
      assert.equal(wsKey?.keyId, 'nhi-as-code-v1');

      // SEC-24: Write-only `ingest:write` key gets 403 on GET /inventory; `inventory:read` gets 200
      const ingestOnly = await createOrgApiKey(local.db, {
        orgId: 'org_acme_saas',
        label: 'CI Write Only',
        scopes: ['ingest:write'],
        createdBy: 'test',
      });
      const invDenied = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
          headers: { Authorization: `Bearer ${ingestOnly.rawKey}` },
        }),
        local.env,
      );
      assert.equal(invDenied.status, 403);

      const invReadKey = await createOrgApiKey(local.db, {
        orgId: 'org_acme_saas',
        label: 'Inventory Reader',
        scopes: ['inventory:read'],
        createdBy: 'test',
      });
      const invAllowed = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
          headers: { Authorization: `Bearer ${invReadKey.rawKey}` },
        }),
        local.env,
      );
      assert.equal(invAllowed.status, 200);

      // SEC-23: Pre-auth IP rate limiting + org-wide ingest bucket regardless of IP rotation
      const tightEnv = { ...local.env, RATE_LIMIT_MAX_PER_MIN: '2' };
      const pre1 = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
          headers: { 'CF-Connecting-IP': '203.0.113.99' },
        }),
        tightEnv,
      );
      const pre2 = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
          headers: { 'CF-Connecting-IP': '203.0.113.99' },
        }),
        tightEnv,
      );
      const pre3 = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
          headers: { 'CF-Connecting-IP': '203.0.113.99' },
        }),
        tightEnv,
      );
      assert.equal(pre1.status, 401);
      assert.equal(pre2.status, 401);
      assert.equal(pre3.status, 429);

      // Org-wide ingest bucket blocks IP rotation
      const makeIngest = (ip: string) =>
        handleRequest(
          new Request('https://nhiascode.dev/api/v1/ingests/digest', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${local.demoOrgApiKey}`,
              'CF-Connecting-IP': ip,
            },
            body: JSON.stringify({ orgSlug: 'acme-saas', identities: [] }),
          }),
          tightEnv,
        );
      assert.equal((await makeIngest('198.51.100.1')).status, 200);
      assert.equal((await makeIngest('198.51.100.2')).status, 200);
      assert.equal((await makeIngest('198.51.100.3')).status, 429);

      // SEC-25: workflowFindings[].provider counts toward maxProviders on Free tier
      const nowIso = new Date().toISOString();
      await local.db
        .prepare(
          `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, active, created_at, updated_at)
           VALUES ('org_sec25_free', 'sec25-free', 'Free Providers', 'free', '{}', 0, 1, ?, ?)`,
        )
        .bind(nowIso, nowIso)
        .run();
      const sec25Key = await createOrgApiKey(local.db, {
        orgId: 'org_sec25_free',
        label: 'Free Key',
        createdBy: 'test',
      });
      const overWfProv = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sec25Key.rawKey}` },
          body: JSON.stringify({
            orgSlug: 'sec25-free',
            identities: [
              { id: 'i1', provider: 'github', kind: 'github_app_installation', displayLabel: 'g1', isStaticKey: false, isShortLived: true, privilegeLevel: 'read' },
              { id: 'i2', provider: 'stripe', kind: 'stripe_api_key', displayLabel: 's1', isStaticKey: true, isShortLived: false, privilegeLevel: 'read' },
            ],
            workflowFindings: [
              {
                id: 'wf1',
                ruleId: 'NHI-WF-001',
                title: 'Static AWS key',
                severity: 'critical',
                provider: 'aws_iam',
                filePath: '.github/workflows/deploy.yml',
                line: 5,
                evidenceSnippet: 'secrets.AWS_ACCESS_KEY_ID',
                remediationHint: 'Use OIDC',
                remediationType: 'aws_oidc',
              },
            ],
          }),
        }),
        local.env,
      );
      assert.equal(overWfProv.status, 403);

      // SEC-30: /legal/privacy matches actual enforced retention TTLs (1h/6h, 7d, 2h, 90d)
      const privacyHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/legal/privacy'), local.env)
      ).text();
      assert.match(privacyHtml, /1 hour/);
      assert.match(privacyHtml, /7 days/);
      assert.match(privacyHtml, /2 hours/);
      assert.match(privacyHtml, /90 days/);

      // SEC-37: applySecurityHeaders filters reserved Content-Type, Set-Cookie, Cache-Control from extraHeaders
      const filtered = applySecurityHeaders(
        new Response('{}', {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=99999' },
        }),
        {
          kind: 'api',
          extraHeaders: {
            'Content-Type': 'text/html',
            'Set-Cookie': 'evil=1',
            'Cache-Control': 'public, max-age=86400',
            'X-Safe-Header': 'kept',
          },
        },
      );
      assert.equal(filtered.headers.get('content-type'), 'application/json');
      assert.equal(filtered.headers.get('set-cookie'), null);
      assert.equal(filtered.headers.get('cache-control'), 'no-store');
      assert.equal(filtered.headers.get('x-safe-header'), 'kept');

      // SEC-38: security.txt static pinned Expires, Policy: /legal/security, and /security uses OWNER_ALERT_EMAIL
      const customEmailEnv = {
        ...local.env,
        OWNER_ALERT_EMAIL: 'secops@custom-domain.example',
        SECURITY_TXT_EXPIRES: '2027-06-01T00:00:00Z',
      };
      const secTxt = await (
        await handleRequest(new Request('https://nhiascode.dev/.well-known/security.txt'), customEmailEnv)
      ).text();
      assert.match(secTxt, /Contact: mailto:secops@custom-domain\.example/);
      assert.match(secTxt, /Expires: 2027-06-01T00:00:00\.000Z/);
      assert.match(secTxt, /Policy: .*\/legal\/security/);
      const secPageHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/security'), customEmailEnv)
      ).text();
      assert.ok(secPageHtml.includes('secops@custom-domain.example'));

      // SEC-39: Out-of-order `installation.created` after `installation.deleted` does NOT resurrect active=1
      await local.db
        .prepare("UPDATE github_installations SET active = 0 WHERE external_installation_id = '987654321'")
        .run();
      const resurrectBody = JSON.stringify({
        action: 'created',
        installation: {
          id: 987654321,
          account: { login: 'acme-saas', type: 'Organization' },
          repository_selection: 'all',
        },
      });
      const resurrectMac = await hmacSha256Hex(local.env.GITHUB_WEBHOOK_SECRET!, resurrectBody);
      const resResurrect = await handleRequest(
        new Request('https://nhiascode.dev/webhooks/github', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Event': 'installation',
            'X-GitHub-Delivery': 'deliv-sec39-resurrect',
            'X-Hub-Signature-256': `sha256=${resurrectMac}`,
          },
          body: resurrectBody,
        }),
        local.env,
      );
      assert.equal(resResurrect.status, 200);
      const instRow = await local.db
        .prepare("SELECT active FROM github_installations WHERE external_installation_id = '987654321'")
        .first<{ active: number }>();
      assert.equal(instRow?.active, 0, 'Deleted installation must never be resurrected by out-of-order created webhook');

      // SEC-40: Canary redacts secrets in caught error details before persisting to canary_runs.steps_json
      const fakeDbErrSecret = `ghp_${'R'.repeat(36)}`;
      const leakyStmt: D1PreparedStatementLike = {
        bind: () => leakyStmt,
        first: async () => {
          throw new Error(`D1 error with leaked ${fakeDbErrSecret}`);
        },
        all: async () => {
          throw new Error(`D1 error with leaked ${fakeDbErrSecret}`);
        },
        run: async () => {
          throw new Error(`D1 error with leaked ${fakeDbErrSecret}`);
        },
      };
      const leakyDb: D1LikeDatabase = {
        prepare: () => leakyStmt,
        batch: async () => [],
        exec: async () => ({}),
      };
      const cronRes = await runScheduled('0 3 * * *', { ...local.env, DB: leakyDb });
      assert.equal(cronRes.ok, false);
      assert.ok(
        !JSON.stringify(cronRes.steps).includes(fakeDbErrSecret),
        'Canary error steps must redact raw secrets',
      );

      // SEC-41: IPv6 /64 prefix normalization + IPv4-mapped IPv6 separation
      assert.equal(
        normalizeClientIp('2001:0db8:abcd:0012::1'),
        normalizeClientIp('2001:db8:abcd:12:ffff:ffff:ffff:9999'),
      );
      assert.equal(normalizeClientIp('2001:0db8:abcd:0012::1'), '2001:db8:abcd:12::/64');
      assert.equal(normalizeClientIp('::ffff:203.0.113.5'), '203.0.113.5');
      assert.notEqual(normalizeClientIp('::ffff:203.0.113.5'), normalizeClientIp('::ffff:203.0.113.6'));
    } finally {
      local.close();
    }
  });
});
