#!/usr/bin/env node
/**
 * End-to-end synthetic functional & security canary for NHI-as-Code.
 * Boots the real Cloudflare Worker in-process with `createLocalEnv({ seedDemo: true })`
 * and verifies all 8 critical functional and security invariants (INV-2, INV-3, INV-4, INV-6).
 *
 * Usage:
 *   npm run canary
 *   node --experimental-strip-types scripts/canary.mjs
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { verifyEvidenceBundle } from '../packages/core/src/index.ts';
import worker from '../packages/worker/src/index.ts';
import { createLocalEnv } from '../packages/worker/src/node-sqlite-adapter.ts';
import { createOrgApiKey, getOrgBySlug } from '../packages/worker/src/storage.ts';

const BASE_URL = 'https://canary.nhiascode.dev';

async function runCheck(index, name, fn) {
  const started = Date.now();
  try {
    await fn();
    const ms = Date.now() - started;
    console.log(`  [PASS] (${index}/8) ${name} (${ms}ms)`);
    return true;
  } catch (err) {
    const ms = Date.now() - started;
    console.error(`  [FAIL] (${index}/8) ${name} (${ms}ms): ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
}

async function callWorker(env, pathname, init = {}) {
  const req = new Request(`${BASE_URL}${pathname}`, init);
  return worker.fetch(req, env);
}

async function main() {
  console.log('==> Running NHI-as-Code end-to-end synthetic functional & security canary...');

  const adminToken = `nhi_canary_admin_${crypto.randomBytes(24).toString('hex')}`;
  const local = await createLocalEnv({
    seedDemo: true,
    baseUrl: BASE_URL,
    adminToken,
  });

  const baseEnv = local?.env ?? local;
  const env = {
    ...baseEnv,
    APP_BASE_URL: BASE_URL,
    ADMIN_DASHBOARD_TOKEN: baseEnv.ADMIN_DASHBOARD_TOKEN || adminToken,
  };

  let acmeApiKey = local?.demoOrgApiKey ?? local?.demoApiKey ?? local?.acmeApiKey ?? local?.apiKey ?? null;
  if (!acmeApiKey) {
    const acmeOrg = await getOrgBySlug(env.DB, 'acme-saas');
    assert.ok(acmeOrg, 'Seeded demo org "acme-saas" must exist in D1');
    const created = await createOrgApiKey(env.DB, {
      orgId: acmeOrg.id,
      label: 'synthetic-canary-key',
      createdBy: 'canary',
    });
    acmeApiKey = created.rawKey;
  }

  let publishedPublicJwk = null;
  let passed = 0;

  try {
    // 1. /api/health = 200 + strict security headers (CSP, HSTS, XFO, nosniff)
    if (
      await runCheck(1, 'GET /api/health returns 200 with strict security headers', async () => {
        const res = await callWorker(env, '/api/health');
        assert.equal(res.status, 200, `Expected 200, got ${res.status}`);
        assert.ok(res.headers.get('content-security-policy'), 'Missing Content-Security-Policy');
        assert.match(res.headers.get('strict-transport-security') ?? '', /max-age=\d+/i, 'Missing HSTS');
        assert.equal(res.headers.get('x-frame-options'), 'DENY', 'Missing X-Frame-Options: DENY');
        assert.equal(res.headers.get('x-content-type-options'), 'nosniff', 'Missing X-Content-Type-Options: nosniff');
        const body = await res.json();
        assert.equal(body.ok, true);
        assert.equal(body.checks?.database, 'ok');
        assert.equal(body.checks?.signingKey, 'ready');
      })
    ) {
      passed += 1;
    }

    // 2. /.well-known/nhi-jwks.json valid Ed25519 JWK
    if (
      await runCheck(2, 'GET /.well-known/nhi-jwks.json publishes valid public Ed25519 JWK', async () => {
        const res = await callWorker(env, '/.well-known/nhi-jwks.json');
        assert.equal(res.status, 200);
        const jwks = await res.json();
        assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1, 'JWKS must contain at least one key');
        const key = jwks.keys[0];
        assert.equal(key.kty, 'OKP');
        assert.equal(key.crv, 'Ed25519');
        assert.equal(typeof key.x, 'string');
        assert.ok(key.x.length >= 40, 'Ed25519 public key x coordinate must be valid base64url');
        assert.equal('d' in key, false, 'Public JWKS must NEVER expose private parameter d');
        publishedPublicJwk = key;
      })
    ) {
      passed += 1;
    }

    // 3. POST /api/v1/scan/workflow detects static AWS key & returns OIDC Terraform fix
    if (
      await runCheck(3, 'POST /api/v1/scan/workflow detects static AWS keys & returns zero-wildcard OIDC Terraform', async () => {
        const vulnerableYaml = [
          'name: Deploy Prod',
          'on: push',
          'permissions: write-all',
          'jobs:',
          '  deploy:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - uses: actions/checkout@v4',
          '      - uses: aws-actions/configure-aws-credentials@v4',
          '        with:',
          '          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}',
          '          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}',
          '          aws-region: us-east-1',
        ].join('\n');

        const res = await callWorker(env, '/api/v1/scan/workflow', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            yaml: vulnerableYaml,
            filePath: '.github/workflows/deploy.yml',
            org: 'acme-saas',
            repo: 'billing-api',
            branch: 'main',
            awsAccountId: '123456789012',
          }),
        });
        assert.equal(res.status, 200);
        const data = await res.json();
        assert.equal(data.ok, true);
        assert.ok(Array.isArray(data.findings) && data.findings.some((f) => f.ruleId === 'NHI-WF-001'));
        assert.equal(typeof data.terraformHcl, 'string');
        assert.ok(data.terraformHcl.includes('StringEquals'), 'Terraform OIDC must enforce StringEquals');
        assert.ok(!data.terraformHcl.includes('StringLike'), 'Terraform OIDC must never emit StringLike');
        assert.ok(data.terraformHcl.includes('repo:acme-saas/billing-api:ref:refs/heads/main'));
      })
    ) {
      passed += 1;
    }

    // 4. POST /api/v1/scan/workflow REJECTS accidentally pasted raw ghp_ / AKIA secret with 422
    if (
      await runCheck(4, 'POST /api/v1/scan/workflow rejects raw ghp_ & AKIA credentials with HTTP 422 (INV-2)', async () => {
        const fakeGhPat = 'ghp_1234567890abcdef1234567890abcdef1234';
        const fakeAkia = 'AKIAIOSFODNN7EXAMPLE';

        for (const secret of [fakeGhPat, fakeAkia]) {
          const res = await callWorker(env, '/api/v1/scan/workflow', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ yaml: `name: Leaky\nenv:\n  TOKEN: ${secret}\n` }),
          });
          assert.equal(res.status, 422, `Expected 422 for raw secret, got ${res.status}`);
          const rawBody = await res.text();
          assert.ok(!rawBody.includes(secret), '422 response must NEVER echo the raw secret');
          assert.ok(rawBody.includes('RAW_SECRET_REJECTED'));
        }
      })
    ) {
      passed += 1;
    }

    // 5. POST /api/v1/ingests/digest enforces auth (401, 403 IDOR, 422 raw secret, 200 valid digest)
    if (
      await runCheck(5, 'POST /api/v1/ingests/digest enforces 401 auth, 403 IDOR, 422 firewall & 200 metadata ingest', async () => {
        // 401 without key
        const unauth = await callWorker(env, '/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ orgSlug: 'acme-saas', identities: [] }),
        });
        assert.equal(unauth.status, 401);

        // 403 cross-tenant IDOR
        const idor = await callWorker(env, '/api/v1/ingests/digest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${acmeApiKey}`,
          },
          body: JSON.stringify({ orgSlug: 'other-victim-corp', identities: [] }),
        });
        assert.equal(idor.status, 403);

        // 422 raw secret inside digest payload
        const fakeStripe = 'sk_' + 'live_51NxMockKey1234567890abcdef123456';
        const rawSecretRes = await callWorker(env, '/api/v1/ingests/digest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${acmeApiKey}`,
          },
          body: JSON.stringify({
            orgSlug: 'acme-saas',
            source: 'api',
            identities: [
              {
                id: 'canary-bad-1',
                provider: 'stripe',
                kind: 'stripe_api_key',
                displayLabel: fakeStripe,
                isStaticKey: true,
                isShortLived: false,
                privilegeLevel: 'write',
              },
            ],
          }),
        });
        assert.equal(rawSecretRes.status, 422);
        const rawErrText = await rawSecretRes.text();
        assert.ok(!rawErrText.includes(fakeStripe), '422 digest response must never echo raw secret');

        // 200 valid metadata-only digest
        const validRes = await callWorker(env, '/api/v1/ingests/digest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${acmeApiKey}`,
          },
          body: JSON.stringify({
            orgSlug: 'acme-saas',
            source: 'github_action',
            identities: [
              {
                id: 'canary-oidc-1',
                provider: 'aws_iam',
                kind: 'aws_oidc_role',
                fingerprintHmac: 'a'.repeat(64),
                displayLabel: 'role/gha-canary-deploy',
                ownerHandle: 'platform-team',
                ownerActive: true,
                isStaticKey: false,
                isShortLived: true,
                privilegeLevel: 'write',
                scopes: ['ecr:PushImage'],
                createdAt: new Date().toISOString(),
              },
            ],
            workflowFindings: [],
          }),
        });
        assert.equal(validRes.status, 200);
        const ingestData = await validRes.json();
        assert.equal(ingestData.ok, true);
        assert.ok(typeof ingestData.signatureB64Url === 'string' && ingestData.signatureB64Url.length >= 80);
      })
    ) {
      passed += 1;
    }

    // 6. GET /api/v1/orgs/acme-saas/evidence returns Ed25519-signed bundle verifiable against JWKS
    if (
      await runCheck(6, 'GET /api/v1/orgs/acme-saas/evidence verifies cryptographically against JWKS (INV-3)', async () => {
        assert.ok(publishedPublicJwk, 'JWKS key from check #2 is required');
        const res = await callWorker(env, '/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${acmeApiKey}` },
        });
        assert.equal(res.status, 200);
        const data = await res.json();
        const bundle = data.bundle ?? data;
        const verified = await verifyEvidenceBundle(bundle, publishedPublicJwk);
        assert.equal(verified.valid, true, `Evidence verification failed: ${verified.reason ?? 'unknown'}`);
      })
    ) {
      passed += 1;
    }

    // 7. GET /trust/acme-saas & GET /badge/acme-saas.svg return 200 with XSS-safe SVG
    if (
      await runCheck(7, 'GET /trust/acme-saas & /badge/acme-saas.svg return 200 with XSS-safe SVG (INV-6)', async () => {
        const trustRes = await callWorker(env, '/trust/acme-saas');
        assert.equal(trustRes.status, 200);
        const trustHtml = await trustRes.text();
        assert.ok(trustHtml.includes('acme-saas') || trustHtml.includes('Acme'), 'Trust portal should render org details');

        const badgeRes = await callWorker(env, '/badge/acme-saas.svg');
        assert.equal(badgeRes.status, 200);
        assert.match(badgeRes.headers.get('content-type') ?? '', /image\/svg\+xml/i);
        assert.match(badgeRes.headers.get('content-security-policy') ?? '', /sandbox/i);
        const svg = await badgeRes.text();
        assert.ok(svg.startsWith('<svg '), 'Badge must be an SVG document');
        assert.ok(!/<script/i.test(svg) && !/onload=/i.test(svg), 'SVG badge must contain zero scripts/handlers');
      })
    ) {
      passed += 1;
    }

    // 8. /admin fails closed on bad token (401) and renders with valid token
    if (
      await runCheck(8, 'GET /admin fails closed on invalid token (401) and renders with valid token', async () => {
        const badRes = await callWorker(env, '/admin', {
          headers: { 'X-Admin-Token': 'wrong_token_value_12345678901234567890' },
        });
        assert.equal(badRes.status, 401);

        const okRes = await callWorker(env, '/admin', {
          headers: { 'X-Admin-Token': env.ADMIN_DASHBOARD_TOKEN },
        });
        assert.equal(okRes.status, 200);
        assert.equal(okRes.headers.get('cache-control'), 'no-store');
        const adminHtml = await okRes.text();
        assert.ok(adminHtml.includes('NHI-as-Code') || adminHtml.includes('Admin'));
      })
    ) {
      passed += 1;
    }
  } finally {
    if (typeof local?.close === 'function') {
      local.close();
    } else if (typeof env.DB?.close === 'function') {
      env.DB.close();
    }
  }

  console.log(`==> Canary summary: ${passed}/8 checks passed.`);
  if (passed !== 8) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Canary crashed:', err);
  process.exit(1);
});
