import { generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';

import { generateEd25519KeyPair } from '../../core/src/crypto.ts';
import { verifyEvidenceBundle } from '../../core/src/evidence.ts';
import type { EvidenceBundle } from '../../core/src/types.ts';
import { createGitHubAppJwt } from '../src/github-app.ts';
import { handleRequest } from '../src/index.ts';
import { createLocalEnv } from '../src/node-sqlite-adapter.ts';
import type { LocalEnvHandle } from '../src/node-sqlite-adapter.ts';
import { createOrgApiKey, resolveFingerprintSalt, resolveSigningKeys } from '../src/storage.ts';

describe('NHI-as-Code Worker API & SSR Integration', () => {
  let local: LocalEnvHandle;

  before(async () => {
    local = await createLocalEnv({ seedDemo: true });
  });

  after(() => {
    local.close();
  });

  it('GET /api/health returns 200 with D1 ok, signing key ready, canary status, and security headers', async () => {
    const res = await handleRequest(new Request('https://nhiascode.dev/api/health'), local.env);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.match(res.headers.get('strict-transport-security') ?? '', /max-age=63072000/);
    assert.equal(res.headers.get('cache-control'), 'no-store');

    const data = (await res.json()) as {
      ok: boolean;
      checks: { database: string; signingKey: string };
      latestCanary: { ok: boolean } | null;
    };
    assert.equal(data.ok, true);
    assert.equal(data.checks.database, 'ok');
    assert.equal(data.checks.signingKey, 'ready');
    assert.equal(data.latestCanary?.ok, true);
  });

  it('GET /.well-known/nhi-jwks.json returns public Ed25519 JWK without private key material', async () => {
    const res = await handleRequest(
      new Request('https://nhiascode.dev/.well-known/nhi-jwks.json'),
      local.env,
    );
    assert.equal(res.status, 200);
    const data = (await res.json()) as { keys: Array<Record<string, unknown>> };
    assert.equal(data.keys.length, 1);
    const key = data.keys[0]!;
    assert.equal(key.kty, 'OKP');
    assert.equal(key.crv, 'Ed25519');
    assert.equal(typeof key.x, 'string');
    assert.equal(key.d, undefined, 'Private parameter d must NEVER be published');
  });

  it('GET /.well-known/security.txt returns RFC 9116 disclosure metadata without signing-only Encryption field', async () => {
    const res = await handleRequest(
      new Request('https://nhiascode.dev/.well-known/security.txt'),
      local.env,
    );
    assert.equal(res.status, 200);
    const text = await res.text();
    assert.match(text, /Contact: mailto:security@nhiascode\.dev/);
    assert.match(text, /Expires: \d{4}-\d{2}-\d{2}T/);
    assert.match(text, /Canonical: .*\/\.well-known\/security\.txt/);
    assert.match(text, /Policy: .*\/security/);
    assert.doesNotMatch(text, /^Encryption:/m, 'Signing-only JWKS must not be listed in Encryption: (CR-72)');
  });

  it('POST /api/v1/scan/workflow detects static AWS keys & generates zero-wildcard Terraform OIDC fix', async () => {
    const vulnerableYaml = [
      'name: Deploy',
      'on: push',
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

    const res = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: vulnerableYaml, org: 'acme-saas', repo: 'core-api' }),
      }),
      local.env,
    );
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      ok: boolean;
      findings: Array<{ ruleId: string }>;
      terraformHcl: string;
      report: { blastRadiusScore: number; ghostActionChainDetected: boolean };
    };
    assert.equal(data.ok, true);
    assert.ok(data.findings.some((f) => f.ruleId === 'NHI-WF-001'));
    assert.ok(data.findings.some((f) => f.ruleId === 'NHI-WF-004'));
    assert.equal(data.report.ghostActionChainDetected, true);
    assert.match(data.terraformHcl, /StringEquals/);
    assert.match(data.terraformHcl, /repo:acme-saas\/core-api:ref:refs\/heads\/main/);
    assert.doesNotMatch(data.terraformHcl, /StringLike/);
  });

  it('POST /api/v1/scan/workflow rejects raw secrets with HTTP 422 without echoing secret value', async () => {
    const leakedPat = `ghp_${'Z'.repeat(36)}`;
    const res = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: `env:\n  TOKEN: ${leakedPat}\n` }),
      }),
      local.env,
    );
    assert.equal(res.status, 422);
    const bodyText = await res.text();
    assert.ok(!bodyText.includes(leakedPat), 'Response must never echo raw secret');
    const data = JSON.parse(bodyText) as { error: { code: string } };
    assert.equal(data.error.code, 'RAW_SECRET_REJECTED');
  });

  it('POST /api/v1/ingests/digest enforces auth (401), cross-tenant IDOR (403), raw-secret firewall (422), and valid ingest (200)', async () => {
    // 401 without Bearer key
    const noAuth = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/ingests/digest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identities: [] }),
      }),
      local.env,
    );
    assert.equal(noAuth.status, 401);

    // 403 cross-tenant IDOR (acme-saas key attempting to ingest for legacy-fintech)
    const idor = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/ingests/digest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({ orgSlug: 'legacy-fintech', identities: [] }),
      }),
      local.env,
    );
    assert.equal(idor.status, 403);

    // 422 raw secret deeply nested — must NOT persist to D1
    const beforeCount = await local.db
      .prepare('SELECT COUNT(*) AS cnt FROM inventory_snapshots WHERE org_id = ?')
      .bind('org_acme_saas')
      .first<{ cnt: number }>();

    const leakedAws = 'AKIAIOSFODNN7EXAMPLE';
    const rawSecretRes = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/ingests/digest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({
          orgSlug: 'acme-saas',
          identities: [
            {
              id: 'bad-1',
              provider: 'aws_iam',
              kind: 'aws_iam_access_key',
              displayLabel: `key-${leakedAws}`,
              ownerActive: true,
              isStaticKey: true,
              isShortLived: false,
              privilegeLevel: 'read',
              scopes: [],
              createdAt: new Date().toISOString(),
            },
          ],
        }),
      }),
      local.env,
    );
    assert.equal(rawSecretRes.status, 422);
    const rawText = await rawSecretRes.text();
    assert.ok(!rawText.includes(leakedAws));

    const afterRejectCount = await local.db
      .prepare('SELECT COUNT(*) AS cnt FROM inventory_snapshots WHERE org_id = ?')
      .bind('org_acme_saas')
      .first<{ cnt: number }>();
    assert.equal(afterRejectCount?.cnt, beforeCount?.cnt, '422 rejection must persist zero rows');

    // 200 valid metadata-only digest
    const okRes = await handleRequest(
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
              id: 'acme-oidc-ci',
              provider: 'aws_iam',
              kind: 'aws_oidc_role',
              displayLabel: 'role/acme-ci-oidc',
              ownerHandle: 'sec-team',
              ownerActive: true,
              isStaticKey: false,
              isShortLived: true,
              privilegeLevel: 'write',
              scopes: ['s3:PutObject'],
              createdAt: new Date().toISOString(),
              lastUsedAt: new Date().toISOString(),
            },
          ],
        }),
      }),
      local.env,
    );
    assert.equal(okRes.status, 200);
    const okData = (await okRes.json()) as {
      ok: boolean;
      snapshotId: string;
      digestSha256: string;
      signatureB64Url: string;
      report: { zeroStaticKeys: boolean; postureScore: number };
    };
    assert.equal(okData.ok, true);
    assert.equal(okData.report.zeroStaticKeys, true);
    assert.equal(okData.report.postureScore, 100);
    assert.equal(okData.digestSha256.length, 64);
  });

  it('GET /api/v1/orgs/:org/inventory & /evidence enforce tenant isolation and return verifiable Ed25519 bundle', async () => {
    // Cross-tenant IDOR rejected with 403
    const crossInv = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/legacy-fintech/inventory', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(crossInv.status, 403);

    const crossEv = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/legacy-fintech/evidence', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(crossEv.status, 403);

    // Authorized inventory
    const invRes = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }),
      local.env,
    );
    assert.equal(invRes.status, 200);
    const inv = (await invRes.json()) as { ok: boolean; snapshot: { postureScore: number } };
    assert.equal(inv.ok, true);
    assert.equal(inv.snapshot.postureScore, 100);

    // Authorized evidence bundle + cryptographic verification against /.well-known/nhi-jwks.json
    const [evRes, jwksRes] = await Promise.all([
      handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
        }),
        local.env,
      ),
      handleRequest(new Request('https://nhiascode.dev/.well-known/nhi-jwks.json'), local.env),
    ]);
    assert.equal(evRes.status, 200);
    const evData = (await evRes.json()) as EvidenceBundle & {
      bundle: EvidenceBundle;
      vanta: { passing: boolean };
      drata: { complianceStatus: string };
    };
    const jwks = (await jwksRes.json()) as { keys: JsonWebKey[] };
    const pubJwk = jwks.keys[0]!;

    const verifyTop = await verifyEvidenceBundle(evData, pubJwk);
    assert.equal(verifyTop.valid, true);
    const verifyNested = await verifyEvidenceBundle(evData.bundle, pubJwk);
    assert.equal(verifyNested.valid, true);
    assert.equal(evData.vanta.passing, true);
    assert.equal(evData.drata.complianceStatus, 'COMPLIANT');
  });

  it('POST /api/v1/orgs/:org/remediate & /offboard validate installations, reject wildcards, and log audit entries', async () => {
    // Valid OIDC remediation PR draft for opted-in acme-saas installation
    const okRem = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({
          kind: 'aws_oidc',
          repoOwner: 'acme-saas',
          repoName: 'core-api',
          branch: 'main',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'github-actions-deploy',
        }),
      }),
      local.env,
    );
    assert.equal(okRem.status, 200);
    const remData = (await okRem.json()) as { ok: boolean; remediation: { status: string; repository: string } };
    assert.equal(remData.ok, true);
    assert.equal(remData.remediation.status, 'drafted');
    assert.equal(remData.remediation.repository, 'acme-saas/core-api');

    // Wildcard branch rejected with 400 (INV-4)
    const wildcardRem = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({
          kind: 'aws_oidc',
          repoOwner: 'acme-saas',
          repoName: 'core-api',
          branch: 'main/*',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'github-actions-deploy',
        }),
      }),
      local.env,
    );
    assert.equal(wildcardRem.status, 400);

    // Mismatched repo owner (outside installation) rejected with 403
    const wrongOwner = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({
          kind: 'aws_oidc',
          repoOwner: 'other-org',
          repoName: 'secret-repo',
          branch: 'main',
          awsAccountId: '123456789012',
          awsRegion: 'us-east-1',
          roleName: 'github-actions-deploy',
        }),
      }),
      local.env,
    );
    assert.equal(wrongOwner.status, 403);

    // Offboarding playbook generation
    const offRes = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/offboard', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${local.demoOrgApiKey}`,
        },
        body: JSON.stringify({
          employeeHandle: 'sec-team',
          employeeEmail: 'sec-team@acme-saas.example',
        }),
      }),
      local.env,
    );
    assert.equal(offRes.status, 200);
    const offData = (await offRes.json()) as {
      ok: boolean;
      offboardingEvent: { status: string; subjectHandle: string };
    };
    assert.equal(offData.ok, true);
    assert.equal(offData.offboardingEvent.status, 'pending_review');
  });

  it('Public Trust Portal & SVG Badge serve opt-in orgs and block private orgs with 404', async () => {
    const publicTrust = await handleRequest(
      new Request('https://nhiascode.dev/trust/acme-saas'),
      local.env,
    );
    assert.equal(publicTrust.status, 200);
    const trustHtml = await publicTrust.text();
    assert.match(trustHtml, /Acme SaaS Inc\./);
    assert.match(trustHtml, /crypto\.subtle\.verify/);
    assert.match(publicTrust.headers.get('content-security-policy') ?? '', /script-src 'nonce-/);

    const publicBadge = await handleRequest(
      new Request('https://nhiascode.dev/badge/acme-saas.svg'),
      local.env,
    );
    assert.equal(publicBadge.status, 200);
    assert.match(publicBadge.headers.get('content-type') ?? '', /image\/svg\+xml/);
    assert.match(publicBadge.headers.get('content-security-policy') ?? '', /sandbox/);
    const svg = await publicBadge.text();
    assert.match(svg, /NHI-Verified/);
    assert.match(svg, /Zero Static Keys/);

    // legacy-fintech has trust_badge_public = 0 -> MUST return 404
    const privateTrust = await handleRequest(
      new Request('https://nhiascode.dev/trust/legacy-fintech'),
      local.env,
    );
    assert.equal(privateTrust.status, 404);

    const privateBadge = await handleRequest(
      new Request('https://nhiascode.dev/badge/legacy-fintech.svg'),
      local.env,
    );
    assert.equal(privateBadge.status, 404);
  });

  it('SSR marketing, security, docs, and legal pages render with strict CSP and security headers', async () => {
    for (const path of ['/', '/security', '/docs', '/legal/terms', '/legal/privacy', '/legal/security']) {
      const res = await handleRequest(new Request(`https://nhiascode.dev${path}`), local.env);
      assert.equal(res.status, 200, `Expected 200 for ${path}`);
      assert.match(res.headers.get('content-type') ?? '', /text\/html/);
      assert.ok(res.headers.get('content-security-policy'));
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    }
  });

  it('Optional x402 endpoint follows v1 /verify+/settle spec, fails closed before facilitator, and blocks proof replay (409)', async () => {
    const disabled = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas'),
      local.env,
    );
    assert.equal(disabled.status, 404);

    // Enabled without valid non-burn payout or facilitator -> 503 fail closed
    const misconfigured = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas'),
      { ...local.env, ENABLE_X402: 'true', X402_PAY_TO_ADDRESS: '0x000000000000000000000000000000000000dEaD' },
    );
    assert.equal(misconfigured.status, 503);

    const validPayTo = '0x1111111111111111111111111111111111111111';
    const x402Env = {
      ...local.env,
      ENABLE_X402: 'true',
      X402_PAY_TO_ADDRESS: validPayTo,
      X402_FACILITATOR_URL: 'https://facilitator.example.com',
    };

    const challenge = await handleRequest(
      new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas'),
      x402Env,
    );
    assert.equal(challenge.status, 402);
    const challengeBody = (await challenge.json()) as {
      x402Version: number;
      accepts: Array<{ network: string; payTo: string }>;
    };
    assert.equal(challengeBody.x402Version, 1);
    assert.equal(challengeBody.accepts[0]?.network, 'base');

    let facilitatorCalls = 0;
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const target = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (target === 'https://facilitator.example.com/verify') {
        facilitatorCalls += 1;
        const parsed = JSON.parse(String(init?.body ?? '{}')) as { paymentHeader?: string };
        if (parsed.paymentHeader === 'valid-facilitator-proof-0123456789abcdef') {
          return new Response(
            JSON.stringify({ isValid: true, payer: '0x2222222222222222222222222222222222222222' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({ isValid: false, invalidReason: 'bad_signature' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (target === 'https://facilitator.example.com/settle') {
        facilitatorCalls += 1;
        return new Response(
          JSON.stringify({
            success: true,
            transaction: '0x' + 'ab'.repeat(32),
            network: 'base',
            payer: '0x2222222222222222222222222222222222222222',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return origFetch(input, init);
    }) as typeof fetch;

    try {
      // Missing signing keys -> 503 BEFORE calling facilitator (zero wasted settlement!)
      const noSignKey = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
          headers: { 'X-PAYMENT': 'valid-facilitator-proof-0123456789abcdef' },
        }),
        { ...x402Env, ED25519_PRIVATE_KEY_JWK: undefined },
      );
      assert.equal(noSignKey.status, 503);
      assert.equal(facilitatorCalls, 0, 'Must check signing keys before contacting facilitator');

      // Forged/unsettled proof -> 402
      const forged = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
          headers: { 'X-PAYMENT': 'forged-proof-1234567890abcdef' },
        }),
        x402Env,
      );
      assert.equal(forged.status, 402);

      // Verified proof -> 200 signed attestation + X-Payment-Response header
      const paid = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
          headers: { 'X-PAYMENT': 'valid-facilitator-proof-0123456789abcdef' },
        }),
        x402Env,
      );
      assert.equal(paid.status, 200);
      assert.ok(paid.headers.get('x-payment-response'), 'Must include X-Payment-Response header');
      const data = (await paid.json()) as { ok: boolean; signatureB64Url: string };
      assert.equal(data.ok, true);
      assert.ok(data.signatureB64Url.length >= 80);

      // Replaying the same proof -> 409 Conflict BEFORE calling facilitator again
      const callsBeforeReplay = facilitatorCalls;
      const replayed = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/x402/attest/acme-saas', {
          headers: { 'X-PAYMENT': 'valid-facilitator-proof-0123456789abcdef' },
        }),
        x402Env,
      );
      assert.equal(replayed.status, 409);
      assert.equal(facilitatorCalls, callsBeforeReplay, 'Local replay check must run before facilitator');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('Hardening regressions: R2 evidence fail-closed, key divergence, scopes/pepper/salt, cross-tenant findingId, PKCS#1 JWT', async () => {
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      // 1. Keypair divergence -> resolveSigningKeys returns null
      const otherKp = await generateEd25519KeyPair('other');
      const diverged = resolveSigningKeys({
        ...isolated.env,
        ED25519_PUBLIC_KEY_JWK: JSON.stringify(otherKp.publicKeyJwk),
      });
      assert.equal(diverged, null, 'Mismatched public/private Ed25519 keys must fail closed');

      // 2. HTTPS prod salt fail-closed
      assert.throws(() =>
        resolveFingerprintSalt({
          ...isolated.env,
          APP_BASE_URL: 'https://nhiascode.dev',
          ORG_FINGERPRINT_SALT: undefined,
          FINGERPRINT_HMAC_SALT: undefined,
        }),
      );

      // 3. API key scopes + API_KEY_PEPPER enforcement
      const pepper = 'test-pepper-super-secret-value-32chars';
      const readOnly = await createOrgApiKey(isolated.db, {
        orgId: 'org_acme_saas',
        label: 'Read Only Auditor',
        scopes: ['evidence:read'],
        createdBy: 'test',
        pepper,
      });
      assert.equal(readOnly.keyPrefix.length, 16);

      const pepperedEnv = { ...isolated.env, API_KEY_PEPPER: pepper };
      // Read-only key CAN read evidence
      const evOk = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${readOnly.rawKey}` },
        }),
        pepperedEnv,
      );
      assert.equal(evOk.status, 200);

      // Read-only key CANNOT ingest, remediate, or offboard (403 INSUFFICIENT_SCOPE)
      const ingDenied = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${readOnly.rawKey}` },
          body: JSON.stringify({ orgSlug: 'acme-saas', identities: [] }),
        }),
        pepperedEnv,
      );
      assert.equal(ingDenied.status, 403);

      const remDenied = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${readOnly.rawKey}` },
          body: JSON.stringify({ kind: 'aws_oidc', repoOwner: 'acme-saas', repoName: 'api', awsAccountId: '123456789012' }),
        }),
        pepperedEnv,
      );
      assert.equal(remDenied.status, 403);

      // Without matching pepper, key fails auth (401)
      const wrongPepper = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${readOnly.rawKey}` },
        }),
        { ...isolated.env, API_KEY_PEPPER: 'different-pepper-value-1234567890' },
      );
      assert.equal(wrongPepper.status, 401);

      // 4. Cross-tenant findingId linkage blocked (404 FINDING_NOT_FOUND)
      const legacyFinding = await isolated.db
        .prepare('SELECT id FROM findings WHERE org_id = ? LIMIT 1')
        .bind('org_legacy_fintech')
        .first<{ id: string }>();
      assert.ok(legacyFinding?.id);

      const crossFindingRem = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${isolated.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            kind: 'aws_oidc',
            findingId: legacyFinding.id,
            repoOwner: 'acme-saas',
            repoName: 'core-api',
            branch: 'main',
            awsAccountId: '123456789012',
          }),
        }),
        isolated.env,
      );
      assert.equal(crossFindingRem.status, 404);

      // 5. Invalid workflowFindings rejected with 400
      const badWf = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${isolated.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            orgSlug: 'acme-saas',
            identities: [],
            workflowFindings: [{ bad: 'shape' }],
          }),
        }),
        isolated.env,
      );
      assert.equal(badWf.status, 400);

      // 6. R2 missing/tampered snapshot fails CLOSED with 503 on BOTH /evidence AND /offboard!
      const snapRow = await isolated.db
        .prepare('SELECT payload_r2_key FROM inventory_snapshots WHERE org_id = ? LIMIT 1')
        .bind('org_acme_saas')
        .first<{ payload_r2_key: string }>();
      assert.ok(snapRow?.payload_r2_key);
      await isolated.env.ARTIFACTS.delete(snapRow.payload_r2_key);

      const missingEvidence = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/evidence', {
          headers: { Authorization: `Bearer ${isolated.demoOrgApiKey}` },
        }),
        isolated.env,
      );
      assert.equal(missingEvidence.status, 503);

      const missingOffboard = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/offboard', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${isolated.demoOrgApiKey}`,
          },
          body: JSON.stringify({ employeeHandle: 'sec-team' }),
        }),
        isolated.env,
      );
      assert.equal(missingOffboard.status, 503);

      // 7. GitHub App PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) JWT signing works via pure WebCrypto
      const rsa = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      const jwt = await createGitHubAppJwt('123456', rsa.privateKey);
      assert.equal(jwt.split('.').length, 3);
    } finally {
      isolated.close();
    }
  });

  it('Round 2 regressions: PLAN_LIMITS enforcement, duplicate fingerprints (400), private no-store CSP nonces, and badge rate-limiting', async () => {
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      const nowIso = new Date().toISOString();
      // Create a `free` tier org (maxIdentities = 25)
      await isolated.db
        .prepare(
          `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, active, created_at, updated_at)
           VALUES ('org_free_tier', 'free-tier', 'Free Tier Org', 'free', '{}', 1, 1, ?, ?)`,
        )
        .bind(nowIso, nowIso)
        .run();
      const freeKey = await createOrgApiKey(isolated.db, {
        orgId: 'org_free_tier',
        label: 'Free Key',
        createdBy: 'test',
      });

      const makeIdentities = (count: number) =>
        Array.from({ length: count }, (_, i) => ({
          id: `free-ident-${i}`,
          provider: 'aws_iam',
          kind: 'aws_oidc_role',
          displayLabel: `role/free-${i}`,
          ownerActive: true,
          isStaticKey: false,
          isShortLived: true,
          privilegeLevel: 'read',
          scopes: [],
          createdAt: nowIso,
        }));

      // 26 identities on `free` tier -> 403 PLAN_LIMIT_EXCEEDED
      const overLimit = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({ orgSlug: 'free-tier', identities: makeIdentities(26) }),
        }),
        isolated.env,
      );
      assert.equal(overLimit.status, 403);
      const overJson = (await overLimit.json()) as { error: { code: string; maxIdentities: number } };
      assert.equal(overJson.error.code, 'PLAN_LIMIT_EXCEEDED');
      assert.equal(overJson.error.maxIdentities, 25);

      // Duplicate identities in one batch -> 400 INVALID_IDENTITIES (before any DB/R2 write!)
      const dupIdent = makeIdentities(1)[0]!;
      const dupRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({ orgSlug: 'free-tier', identities: [dupIdent, dupIdent] }),
        }),
        isolated.env,
      );
      assert.equal(dupRes.status, 400);

      // 25 identities on `free` tier -> 200 OK
      const atLimit = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({ orgSlug: 'free-tier', identities: makeIdentities(25) }),
        }),
        isolated.env,
      );
      assert.equal(atLimit.status, 200);

      // Nonce-bearing HTML pages (`/` and `/trust/acme-saas`) MUST NOT be publicly cacheable
      const homeRes = await handleRequest(new Request('https://nhiascode.dev/'), isolated.env);
      assert.equal(homeRes.headers.get('cache-control'), 'private, no-store');
      const trustRes = await handleRequest(new Request('https://nhiascode.dev/trust/acme-saas'), isolated.env);
      assert.equal(trustRes.headers.get('cache-control'), 'private, no-store');

      // Badge endpoint enforces slug validation & D1 rate limit
      const badSlugBadge = await handleRequest(
        new Request('https://nhiascode.dev/badge/INVALID_SLUG!.svg'),
        isolated.env,
      );
      assert.equal(badSlugBadge.status, 404);

      const tightEnv = { ...isolated.env, RATE_LIMIT_MAX_PER_MIN: '1' };
      const b1 = await handleRequest(
        new Request('https://nhiascode.dev/badge/acme-saas.svg', {
          headers: { 'CF-Connecting-IP': '198.51.100.77' },
        }),
        tightEnv,
      );
      const b2 = await handleRequest(
        new Request('https://nhiascode.dev/badge/acme-saas.svg', {
          headers: { 'CF-Connecting-IP': '198.51.100.77' },
        }),
        tightEnv,
      );
      assert.equal(b1.status, 200);
      assert.equal(b2.status, 429);
    } finally {
      isolated.close();
    }
  });

  it('Stage B regressions: GitHub App live PR sha/rollback/token-scoping, action_pinning, PLAN_LIMITS, zero-PII, truthful zeroStaticKeys, HTTP edge cases & UI polish', async () => {
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      const nowIso = new Date().toISOString();

      // 1. Live GitHub App PR creation: repository-scoped token, existing-file sha lookup, and branch cleanup on failure (CR-06, CR-67)
      const rsa = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      const ghLiveEnv = {
        ...isolated.env,
        GITHUB_APP_ID: '123456',
        GITHUB_PRIVATE_KEY_PEM: rsa.privateKey,
      };

      const seenTokenBodies: Array<Record<string, unknown>> = [];
      const seenPutBodies: Array<{ url: string; body: Record<string, unknown> }> = [];
      const deletedRefs: string[] = [];
      let failPut = false;
      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = (init?.method ?? 'GET').toUpperCase();
        if (url.includes('/access_tokens') && method === 'POST') {
          seenTokenBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return new Response(JSON.stringify({ token: 'ghs_mock_ephemeral_token', expires_at: nowIso }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/git/ref/heads/main') && method === 'GET') {
          return new Response(JSON.stringify({ object: { sha: 'a'.repeat(40) } }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/git/refs') && method === 'POST') {
          return new Response(JSON.stringify({ ref: 'refs/heads/nhi-as-code/test' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/git/refs/heads/') && method === 'DELETE') {
          deletedRefs.push(url);
          return new Response(null, { status: 204 });
        }
        if (url.includes('/contents/') && method === 'GET') {
          // Simulate existing workflow file with sha; new .tf file returns 404
          if (url.includes('.github/workflows/')) {
            return new Response(JSON.stringify({ sha: 'b'.repeat(40) }), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
        }
        if (url.includes('/contents/') && method === 'PUT') {
          if (failPut) {
            return new Response(JSON.stringify({ message: 'conflict' }), { status: 409 });
          }
          seenPutBodies.push({ url, body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown> });
          return new Response(JSON.stringify({ content: { sha: 'c'.repeat(40) } }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/pulls') && method === 'POST') {
          return new Response(
            JSON.stringify({ number: 42, html_url: 'https://github.com/acme-saas/core-api/pull/42' }),
            { status: 201, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return origFetch(input, init);
      }) as typeof fetch;

      try {
        const livePrRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${isolated.demoOrgApiKey}`,
            },
            body: JSON.stringify({
              kind: 'aws_oidc',
              repoOwner: 'acme-saas',
              repoName: 'core-api',
              branch: 'main',
              awsAccountId: '123456789012',
              awsRegion: 'us-east-1',
              roleName: 'github-actions-deploy',
            }),
          }),
          ghLiveEnv,
        );
        assert.equal(livePrRes.status, 200);
        const livePrJson = (await livePrRes.json()) as {
          remediation: { status: string; prNumber: number };
        };
        assert.equal(livePrJson.remediation.status, 'opened');
        assert.equal(livePrJson.remediation.prNumber, 42);
        assert.deepEqual(seenTokenBodies[0]?.repositories, ['core-api']);
        assert.deepEqual(seenTokenBodies[0]?.permissions, { contents: 'write', pull_requests: 'write' });
        const workflowPut = seenPutBodies.find((p) => p.url.includes('.github/workflows/'));
        assert.equal(workflowPut?.body.sha, 'b'.repeat(40), 'PUT /contents must include existing file sha (CR-06)');

        // Simulate mid-commit failure -> must best-effort DELETE branch ref and mark DB row `failed`
        failPut = true;
        const failPrRes = await handleRequest(
          new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${isolated.demoOrgApiKey}`,
            },
            body: JSON.stringify({
              kind: 'aws_oidc',
              repoOwner: 'acme-saas',
              repoName: 'core-api',
              branch: 'main',
              awsAccountId: '123456789012',
            }),
          }),
          ghLiveEnv,
        );
        assert.equal(failPrRes.status, 500);
        assert.equal(deletedRefs.length, 1, 'Failed PR creation must roll back created branch ref (CR-06)');
        const failedPrRow = await isolated.db
          .prepare("SELECT status FROM remediation_prs WHERE status = 'failed' LIMIT 1")
          .first<{ status: string }>();
        assert.equal(failedPrRow?.status, 'failed');
      } finally {
        globalThis.fetch = origFetch;
      }

      // 2. action_pinning remediation: 422 when unresolved, 200 when resolvedShas provided (CR-32)
      const unpinnedWf = 'name: CI\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: custom-org/custom-action@v1\n';
      const unresolvedPin = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${isolated.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            kind: 'action_pinning',
            repoOwner: 'acme-saas',
            repoName: 'core-api',
            workflowPath: '.github/workflows/ci.yml',
            workflowYaml: unpinnedWf,
          }),
        }),
        isolated.env,
      );
      assert.equal(unresolvedPin.status, 422);

      const resolvedPin = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/remediate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${isolated.demoOrgApiKey}`,
          },
          body: JSON.stringify({
            kind: 'action_pinning',
            repoOwner: 'acme-saas',
            repoName: 'core-api',
            workflowPath: '.github/workflows/ci.yml',
            workflowYaml: unpinnedWf,
            resolvedShas: { 'custom-org/custom-action@v1': 'd'.repeat(40) },
          }),
        }),
        isolated.env,
      );
      assert.equal(resolvedPin.status, 200);

      // 3. PLAN_LIMITS enforcement on free & team orgs (CR-30)
      await isolated.db
        .prepare(
          `INSERT INTO orgs (id, slug, name, plan_tier, policy_json, trust_badge_public, active, created_at, updated_at)
           VALUES ('org_free_gates', 'free-gates', 'Free Gates', 'free', '{}', 1, 1, ?, ?),
                  ('org_team_gates', 'team-gates', 'Team Gates', 'team', '{}', 1, 1, ?, ?)`,
        )
        .bind(nowIso, nowIso, nowIso, nowIso)
        .run();
      const freeKey = await createOrgApiKey(isolated.db, {
        orgId: 'org_free_gates',
        label: 'Free Gates Key',
        createdBy: 'test',
      });
      const teamKey = await createOrgApiKey(isolated.db, {
        orgId: 'org_team_gates',
        label: 'Team Gates Key',
        createdBy: 'test',
      });

      // Free tier: maxProviders = 2 -> 3 providers returns 403 PLAN_LIMIT_EXCEEDED
      const overProviders = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({
            orgSlug: 'free-gates',
            identities: [
              { id: 'p1', provider: 'aws_iam', kind: 'aws_oidc_role', displayLabel: 'r1', isStaticKey: false, isShortLived: true, privilegeLevel: 'read' },
              { id: 'p2', provider: 'github', kind: 'github_app_installation', displayLabel: 'r2', isStaticKey: false, isShortLived: true, privilegeLevel: 'read' },
              { id: 'p3', provider: 'stripe', kind: 'stripe_api_key', displayLabel: 'r3', isStaticKey: true, isShortLived: false, privilegeLevel: 'read' },
            ],
          }),
        }),
        isolated.env,
      );
      assert.equal(overProviders.status, 403);

      // Free tier: /evidence, /offboard, /remediate all return 403 PLAN_LIMIT_EXCEEDED
      assert.equal(
        (await handleRequest(new Request('https://nhiascode.dev/api/v1/orgs/free-gates/evidence', {
          headers: { Authorization: `Bearer ${freeKey.rawKey}` },
        }), isolated.env)).status,
        403,
      );
      assert.equal(
        (await handleRequest(new Request('https://nhiascode.dev/api/v1/orgs/free-gates/offboard', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({ employeeHandle: 'alice' }),
        }), isolated.env)).status,
        403,
      );
      assert.equal(
        (await handleRequest(new Request('https://nhiascode.dev/api/v1/orgs/free-gates/remediate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({ kind: 'aws_oidc', repoOwner: 'free-gates', repoName: 'app', awsAccountId: '123456789012' }),
        }), isolated.env)).status,
        403,
      );

      // Team tier: /evidence succeeds (200) with vanta: null & drata: null (vantaDrataExport is growth+)
      const teamIngest = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamKey.rawKey}` },
          body: JSON.stringify({
            orgSlug: 'team-gates',
            identities: Array.from({ length: 12 }, (_, i) => ({
              id: `batch-id-${i}`,
              provider: 'aws_iam',
              kind: 'aws_oidc_role',
              displayLabel: `role/batch-${i}`,
              ownerHandle: 'alice',
              ownerEmail: 'alice.secret.pii@team-gates.example',
              ownerActive: true,
              isStaticKey: false,
              isShortLived: true,
              privilegeLevel: 'read',
            })),
          }),
        }),
        isolated.env,
      );
      assert.equal(teamIngest.status, 200);
      const teamEvRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/team-gates/evidence', {
          headers: { Authorization: `Bearer ${teamKey.rawKey}` },
        }),
        isolated.env,
      );
      assert.equal(teamEvRes.status, 200);
      const teamEvJson = (await teamEvRes.json()) as { vanta: unknown; drata: unknown };
      assert.equal(teamEvJson.vanta, null, 'Team plan must not include Vanta export (CR-30)');
      assert.equal(teamEvJson.drata, null, 'Team plan must not include Drata export (CR-30)');

      // 4. Zero plaintext email PII persisted in R2 snapshots, offboarding playbooks, or audit_log (CR-23)
      const teamSnapRow = await isolated.db
        .prepare('SELECT payload_r2_key FROM inventory_snapshots WHERE org_id = ? LIMIT 1')
        .bind('org_team_gates')
        .first<{ payload_r2_key: string }>();
      const r2SnapObj = await isolated.env.ARTIFACTS.get(teamSnapRow!.payload_r2_key);
      const r2SnapText = await r2SnapObj!.text();
      assert.ok(
        !r2SnapText.includes('alice.secret.pii@team-gates.example'),
        'R2 snapshot must never persist plaintext ownerEmail (CR-23)',
      );

      const offboardRes = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/orgs/team-gates/offboard', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamKey.rawKey}` },
          body: JSON.stringify({
            employeeHandle: 'alice',
            employeeEmail: 'alice.secret.pii@team-gates.example',
          }),
        }),
        isolated.env,
      );
      assert.equal(offboardRes.status, 200);
      const offRow = await isolated.db
        .prepare('SELECT subject_handle, playbook_r2_key FROM offboarding_events WHERE org_id = ? LIMIT 1')
        .bind('org_team_gates')
        .first<{ subject_handle: string; playbook_r2_key: string }>();
      assert.ok(offRow?.playbook_r2_key);
      assert.ok(
        !offRow.subject_handle.includes('alice.secret.pii@team-gates.example'),
        'D1 offboarding_events.subject_handle must never store plaintext email (CR-23)',
      );
      const r2PlaybookText = await (await isolated.env.ARTIFACTS.get(offRow.playbook_r2_key))!.text();
      assert.ok(
        !r2PlaybookText.includes('alice.secret.pii@team-gates.example'),
        'R2 offboarding playbook must never persist plaintext employeeEmail (CR-23)',
      );

      // 5. Truthful zero_static_keys when CI workflow has static AWS key finding even with 0 identities (CR-27)
      const wfStaticIngest = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${freeKey.rawKey}` },
          body: JSON.stringify({
            orgSlug: 'free-gates',
            identities: [],
            workflowFindings: [
              {
                id: 'wf-static-1',
                ruleId: 'NHI-WF-001',
                title: 'Static AWS access key in workflow',
                severity: 'critical',
                provider: 'aws_iam',
                filePath: '.github/workflows/deploy.yml',
                line: 10,
                evidenceSnippet: 'aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}',
                remediationHint: 'Migrate to AWS OIDC',
                remediationType: 'aws_oidc',
              },
            ],
          }),
        }),
        isolated.env,
      );
      assert.equal(wfStaticIngest.status, 200);
      const wfStaticJson = (await wfStaticIngest.json()) as { report: { zeroStaticKeys: boolean } };
      assert.equal(wfStaticJson.report.zeroStaticKeys, false);
      const freeBadgeSvg = await (
        await handleRequest(new Request('https://nhiascode.dev/badge/free-gates.svg'), isolated.env)
      ).text();
      assert.doesNotMatch(freeBadgeSvg, /Zero Static Keys/, 'Badge must reflect truthful zero_static_keys (CR-27)');

      // 6. NodeSqliteD1Database batch() row results & unknown column error (CR-66)
      const batchRes = await isolated.db.batch([
        isolated.db.prepare('SELECT slug FROM orgs WHERE id = ?').bind('org_acme_saas'),
      ]);
      assert.equal((batchRes[0]?.results[0] as { slug?: string })?.slug, 'acme-saas');
      await assert.rejects(
        () => isolated.db.prepare('SELECT slug FROM orgs LIMIT 1').first('nonexistent_col'),
        /D1_COLUMN_NOTFOUND/,
      );

      // 7. HTTP edge cases & health 503 (CR-58, CR-59, CR-63, CR-64, CR-70)
      const headHealth = await handleRequest(
        new Request('https://nhiascode.dev/api/health', { method: 'HEAD' }),
        isolated.env,
      );
      assert.equal(headHealth.status, 200);
      assert.equal(await headHealth.text(), '');

      const delHealth = await handleRequest(
        new Request('https://nhiascode.dev/api/health', { method: 'DELETE' }),
        isolated.env,
      );
      assert.equal(delHealth.status, 405);
      assert.equal(delHealth.headers.get('allow'), 'GET, HEAD');

      const badEncoding = await handleRequest(
        new Request('https://nhiascode.dev/trust/%E0%A4%A'),
        isolated.env,
      );
      assert.equal(badEncoding.status, 400);

      const nullBodyScan = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/scan/workflow', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: 'null',
        }),
        isolated.env,
      );
      assert.equal(nullBodyScan.status, 400);

      const nonArrayIdent = await handleRequest(
        new Request('https://nhiascode.dev/api/v1/ingests/digest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${isolated.demoOrgApiKey}` },
          body: JSON.stringify({ orgSlug: 'acme-saas', identities: 'not-an-array' }),
        }),
        isolated.env,
      );
      assert.equal(nonArrayIdent.status, 400);

      const healthNoKey = await handleRequest(
        new Request('https://nhiascode.dev/api/health'),
        { ...isolated.env, ED25519_PRIVATE_KEY_JWK: undefined },
      );
      assert.equal(healthNoKey.status, 503);

      // 8. UI polish: no /admin in public nav, placeholder checkout fallback, opt-in showcase slug, full legal terms/privacy (CR-33, CR-34, CR-60, L-11)
      const homeNoShowcase = await (
        await handleRequest(new Request('https://nhiascode.dev/'), {
          ...isolated.env,
          PUBLIC_SHOWCASE_ORG_SLUG: '',
        })
      ).text();
      assert.doesNotMatch(homeNoShowcase, /href="\/admin"/);
      assert.doesNotMatch(homeNoShowcase, /href="\/trust\/acme-saas"/);
      assert.doesNotMatch(homeNoShowcase, /placeholder-team-249/);

      const termsHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/legal/terms'), isolated.env)
      ).text();
      assert.match(termsHtml, /Limitation of Liability/);
      assert.match(termsHtml, /Governing Law/);

      const privacyHtml = await (
        await handleRequest(new Request('https://nhiascode.dev/legal/privacy'), isolated.env)
      ).text();
      assert.match(privacyHtml, /__Host-nhi_admin/);
      assert.match(privacyHtml, /Subprocessors/);
    } finally {
      isolated.close();
    }
  });
});
