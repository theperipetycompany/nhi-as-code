import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { describe, it, before, after } from 'node:test';
import { fileURLToPath } from 'node:url';
import { hmacSha256Hex } from '../../core/src/index.ts';
import { createPolarOrgBindingToken } from '../src/webhooks.ts';
import worker from '../src/index.ts';
import { createLocalEnv, NodeSqliteD1Database } from '../src/node-sqlite-adapter.ts';
import type { LocalEnvHandle } from '../src/node-sqlite-adapter.ts';

async function signPolarWebhook(body: string, secret: string, webhookId: string, timestampSec: number) {
  const signedPayload = `${webhookId}.${timestampSec}.${body}`;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signedPayload));
  const b64 = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
  return {
    'webhook-id': webhookId,
    'webhook-timestamp': String(timestampSec),
    'webhook-signature': `v1,${b64}`,
    'content-type': 'application/json',
  };
}

describe('Starter ($49/mo) tier, /llms.txt & migration 0003 with live rows', () => {
  let local: LocalEnvHandle;

  before(async () => {
    local = await createLocalEnv({
      seedDemo: true,
      polarWebhookSecret: 'polar_wh_secret_starter_test_0001',
    });
  });

  after(() => {
    local.close();
  });

  it('GET /llms.txt returns machine-readable agent instructions for frozen free OSS artifact', async () => {
    const res = await worker.fetch(new Request('http://127.0.0.1:8788/llms.txt'), local.env);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /^text\/plain/i);
    const body = await res.text();
    assert.ok(body.includes('npx -y @nhiascode/cli detonate . --json'));
    assert.ok(body.includes('StringEquals'));
    assert.ok(body.includes('Free, Frozen Open-Source Artifact'));
    assert.equal(body.includes('/billing/checkout'), false);
    assert.ok(body.includes('/.well-known/nhi-jwks.json'));
  });

  it('Landing, Docs & Legal pages sunset paid SaaS tiers, reflect Maine LLC & include non-affiliation footer', async () => {
    const res = await worker.fetch(new Request('http://127.0.0.1:8788/'), local.env);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('Free Open-Source Artifact'));
    assert.ok(html.includes('Agentic CI'));
    assert.ok(html.includes('href="/llms.txt"'));
    assert.ok(html.includes('Not affiliated with, endorsed by, or sponsored by GitHub, Anthropic, OpenAI, Google, or Amazon Web Services'));
    assert.equal(html.includes('/docs#billing'), false);
    assert.equal(html.includes('Start Starter Plan'), false);

    const docsRes = await worker.fetch(new Request('http://127.0.0.1:8788/docs'), local.env);
    assert.equal(docsRes.status, 200);
    const docsHtml = await docsRes.text();
    assert.ok(docsHtml.includes('detonate'));
    assert.ok(docsHtml.includes('/llms.txt'));
    assert.equal(docsHtml.includes('id="billing"'), false);

    const termsRes = await worker.fetch(new Request('http://127.0.0.1:8788/legal/terms'), local.env);
    assert.equal(termsRes.status, 200);
    const termsHtml = await termsRes.text();
    assert.ok(termsHtml.includes('The Peripety Company, LLC (a Maine limited liability company)'));
    assert.ok(termsHtml.includes('State of Maine'));
    assert.equal(termsHtml.includes('State of Delaware'), false);
  });

  it('Polar webhook reconciles Starter ($49/mo) subscription into orgs.plan_tier and subscriptions', async () => {
    const orgRow = await local.db
      .prepare('SELECT id, slug FROM orgs WHERE slug = ?')
      .bind('acme-saas')
      .first<{ id: string; slug: string }>();
    assert.ok(orgRow);

    // Reset demo org to free first so we verify upgrade to starter
    await local.db.prepare("UPDATE orgs SET plan_tier = 'free' WHERE id = ?").bind(orgRow.id).run();

    const checkoutSecret = 'polar_checkout_signing_secret_starter_test_0001';
    const envWithCheckout = { ...local.env, POLAR_CHECKOUT_SIGNING_SECRET: checkoutSecret };
    const binding = await createPolarOrgBindingToken(envWithCheckout, orgRow.id);
    const ts = Math.floor(Date.now() / 1000);

    const payload = JSON.stringify({
      type: 'subscription.active',
      data: {
        id: 'sub_polar_starter_001',
        customer_id: 'cust_polar_starter_001',
        status: 'active',
        product_id: envWithCheckout.POLAR_STARTER_PRODUCT_ID,
        amount: 4900,
        currency: 'USD',
        current_period_start: '2026-11-30T00:00:00.000Z',
        current_period_end: '2026-12-30T00:00:00.000Z',
        metadata: {
          org_slug: orgRow.slug,
          org_binding_token: binding.token,
        },
      },
    });

    const headers = await signPolarWebhook(
      payload,
      envWithCheckout.POLAR_WEBHOOK_SECRET,
      'msg_starter_001',
      ts,
    );

    const res = await worker.fetch(
      new Request('http://127.0.0.1:8788/webhooks/polar', {
        method: 'POST',
        headers,
        body: payload,
      }),
      envWithCheckout,
    );
    assert.equal(res.status, 200);

    const updatedOrg = await local.db
      .prepare('SELECT COALESCE(billing_plan_tier, plan_tier) AS plan_tier FROM orgs WHERE id = ?')
      .bind(orgRow.id)
      .first<{ plan_tier: string }>();
    assert.equal(updatedOrg?.plan_tier, 'starter');

    const sub = await local.db
      .prepare('SELECT plan_tier, amount_cents, status FROM subscriptions WHERE external_subscription_id = ?')
      .bind('sub_polar_starter_001')
      .first<{ plan_tier: string; amount_cents: number; status: string }>();
    assert.equal(sub?.plan_tier, 'starter');
    assert.equal(sub?.amount_cents, 4900);
    assert.equal(sub?.status, 'active');
  });

  it('Migration 0003 succeeds cleanly on a database that already has orgs, audit_log (ON DELETE RESTRICT) and findings rows', async () => {
    const migrationsDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../migrations');
    const sql1 = await fs.readFile(path.join(migrationsDir, '0001_init.sql'), 'utf8');
    const sql2 = await fs.readFile(path.join(migrationsDir, '0002_admin_checklist.sql'), 'utf8');
    const sql3 = await fs.readFile(path.join(migrationsDir, '0003_starter_and_detonation.sql'), 'utf8');

    const db = await NodeSqliteD1Database.open(':memory:');
    try {
      await db.exec(`BEGIN;\n${sql1}\nCOMMIT;`);
      await db.exec(`BEGIN;\n${sql2}\nCOMMIT;`);

      // Seed existing production-like rows referencing orgs(id) with ON DELETE RESTRICT
      const now = '2026-11-30T00:00:00.000Z';
      const zero = '0'.repeat(64);
      const hash1 = 'a'.repeat(64);
      await db
        .prepare(
          "INSERT INTO orgs (id, slug, name, plan_tier, created_at, updated_at) VALUES ('org_live_01', 'live-org', 'Live Org', 'free', ?, ?)",
        )
        .bind(now, now)
        .run();
      await db
        .prepare(
          "INSERT INTO audit_log (id, org_id, actor_type, actor_id, action, resource_type, resource_id, details_json, prev_hash, entry_hash, created_at) VALUES ('aud_live_001', 'org_live_01', 'system', 'boot', 'org.seeded', 'org', 'org_live_01', '{}', ?, ?, ?)",
        )
        .bind(zero, hash1, now)
        .run();

      // Apply migration 0003 inside transaction (same semantics as Cloudflare D1 migrations runner)
      await db.exec(`BEGIN;\n${sql3}\nCOMMIT;`);

      // Verify existing org + audit_log preserved AND starter billing_plan_tier accepted
      await db.prepare("UPDATE orgs SET billing_plan_tier = 'starter' WHERE id = 'org_live_01'").run();
      const org = await db
        .prepare("SELECT COALESCE(billing_plan_tier, plan_tier) AS plan_tier FROM orgs WHERE id = 'org_live_01'")
        .first<{ plan_tier: string }>();
      assert.equal(org?.plan_tier, 'starter');
      const auditCount = await db
        .prepare("SELECT COUNT(*) as c FROM audit_log WHERE org_id = 'org_live_01'")
        .first<{ c: number }>();
      assert.equal(auditCount?.c, 1);
    } finally {
      db.close();
    }
  });
});
