import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';

import {
  BODY_LIMITS,
  InvalidBodyError,
  PayloadTooLargeError,
  readBoundedBytes,
  readBoundedJson,
} from '../src/body.ts';
import { handleRequest } from '../src/index.ts';
import { createLocalEnv } from '../src/node-sqlite-adapter.ts';
import type { LocalEnvHandle } from '../src/node-sqlite-adapter.ts';
import {
  applySecurityHeaders,
  errorResponse,
  escapeHtml,
  isHttpsRequest,
  safeJsonForScript,
  safeUrl,
} from '../src/security.ts';
import { assertSafeOutboundUrl, SsrfBlockedError } from '../src/ssrf.ts';
import {
  appendAuditLog,
  verifyOrgAuditLog,
  verifyOrgAuditLogIncremental,
} from '../src/storage.ts';

describe('Worker Security Hardening (INV-2, INV-3, INV-6)', () => {
  let local: LocalEnvHandle;

  before(async () => {
    local = await createLocalEnv({ seedDemo: true });
  });

  after(() => {
    local.close();
  });

  it('applies mandatory security headers to 200, 401, 403, 404, 413, and 422 responses', async () => {
    const requests = [
      new Request('https://nhiascode.dev/api/health'),
      new Request('https://nhiascode.dev/api/v1/orgs/acme-saas/inventory'), // 401
      new Request('https://nhiascode.dev/api/v1/orgs/legacy-fintech/inventory', {
        headers: { Authorization: `Bearer ${local.demoOrgApiKey}` },
      }), // 403
      new Request('https://nhiascode.dev/nonexistent-route'), // 404
      new Request('https://nhiascode.dev/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: 'A'.repeat(BODY_LIMITS.workflowScanBytes + 1024) }),
      }), // 413
      new Request('https://nhiascode.dev/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: `key: ghp_${'X'.repeat(36)}` }),
      }), // 422
    ];

    const expectedStatuses = [200, 401, 403, 404, 413, 422];
    for (let i = 0; i < requests.length; i++) {
      const res = await handleRequest(requests[i]!, local.env);
      assert.equal(res.status, expectedStatuses[i], `Unexpected status for case ${i}`);
      assert.ok(res.headers.get('content-security-policy'), `Missing CSP on status ${res.status}`);
      assert.match(res.headers.get('strict-transport-security') ?? '', /max-age=63072000/);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      assert.ok(res.headers.get('permissions-policy'));
      assert.equal(res.headers.get('cache-control'), 'no-store');
    }
  });

  it('enforces streaming byte limit (413) even when Content-Length header is omitted or spoofed', async () => {
    const makeStreamReq = () => {
      const chunk = new Uint8Array(32_768).fill(65);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (let i = 0; i < 6; i++) controller.enqueue(chunk); // 192 KiB > 128 KiB
          controller.close();
        },
      });
      return new Request('https://nhiascode.dev/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: stream,
        // @ts-expect-error Node fetch Request duplex option
        duplex: 'half',
      });
    };

    await assert.rejects(
      () => readBoundedBytes(makeStreamReq(), BODY_LIMITS.workflowScanBytes),
      (err: unknown) => err instanceof PayloadTooLargeError && err.statusCode === 413,
    );

    const res = await handleRequest(makeStreamReq(), local.env);
    assert.equal(res.status, 413);
  });

  it('rejects prototype pollution keys (__proto__, constructor, prototype) in JSON bodies', async () => {
    const payloads = [
      '{"__proto__":{"isAdmin":true}}',
      '{"nested":{"constructor":{"prototype":{"pwn":1}}}}',
      '{"prototype":"evil"}',
    ];
    for (const raw of payloads) {
      const req = new Request('https://nhiascode.dev/test', {
        method: 'POST',
        body: raw,
      });
      await assert.rejects(
        () => readBoundedJson(req, 4096),
        (err: unknown) => err instanceof InvalidBodyError && err.code === 'PROTOTYPE_POLLUTION_REJECTED',
      );
    }
  });

  it('SSRF guard blocks all dangerous schemes, private/metadata IPs, decimal/hex/octal IPs, IPv6 mapped, and userinfo', () => {
    const blockedUrls = [
      'http://api.github.com/repos',
      'file:///etc/passwd',
      'data:text/html,<script>alert(1)</script>',
      'javascript:alert(1)',
      'https://user:pass@api.github.com/',
      'https://api.github.com:8443/hook',
      'https://127.0.0.1/admin',
      'https://127.1/admin',
      'https://10.0.0.1/internal',
      'https://172.16.0.5/internal',
      'https://192.168.1.10/internal',
      'https://169.254.169.254/latest/meta-data/',
      'https://100.64.0.1/cgnat',
      'https://0.0.0.0/',
      'https://2130706433/', // 127.0.0.1 decimal
      'https://0x7f000001/', // 127.0.0.1 hex
      'https://0177.0.0.1/', // 127.0.0.1 octal
      'https://[::1]/',
      'https://[::]/',
      'https://[fc00::1]/',
      'https://[fd00:ec2::254]/latest/meta-data/',
      'https://[fe80::1]/',
      'https://[::ffff:127.0.0.1]/',
      'https://[::ffff:169.254.169.254]/',
      'https://[::ffff:0:127.0.0.1]/',
      'https://[::ffff:0:0:127.0.0.1]/',
      'https://[2002:a9fe:a9fe::1]/', // 6to4 -> 169.254.169.254
      'https://[2002:7f00:0001::1]/', // 6to4 -> 127.0.0.1
      'https://[2001:0000::1]/', // Teredo
      'https://[64:ff9b:1::127.0.0.1]/', // Local-use NAT64
      'https://[100::1]/', // Discard-only
      'https://[2001:2::1]/', // Benchmarking
      'https://010.0.0.1\\evil.com/', // Backslash parser differential
      'https://localhost/secret',
      'https://metadata.google.internal/computeMetadata/v1/',
      'https://printer.local/api',
    ];

    for (const url of blockedUrls) {
      assert.throws(
        () => assertSafeOutboundUrl(url),
        (err: unknown) => err instanceof SsrfBlockedError,
        `SSRF guard MUST block ${url}`,
      );
    }

    // Exact allowedHosts check: evil subdomain of api.github.com must be rejected
    assert.throws(
      () => assertSafeOutboundUrl('https://evil.api.github.com/x', { allowedHosts: ['api.github.com'] }),
      (err: unknown) => err instanceof SsrfBlockedError,
    );

    // Legitimate public HTTPS endpoints succeed (exact match & explicit wildcard)
    const ok1 = assertSafeOutboundUrl('https://api.github.com/repos/acme-saas/core-api', {
      allowedHosts: ['api.github.com'],
    });
    assert.equal(ok1.hostname, 'api.github.com');
    const ok2 = assertSafeOutboundUrl('https://hooks.vanta.com/v1/evidence', {
      allowedHosts: ['*.vanta.com'],
    });
    assert.equal(ok2.hostname, 'hooks.vanta.com');
  });

  it('enforces D1 rate limiting (429 + Retry-After), blocks X-Forwarded-For spoofing, and stores only hashed IP keys', async () => {
    const isolated = await createLocalEnv({ seedDemo: false });
    try {
      const tightEnv = { ...isolated.env, RATE_LIMIT_MAX_PER_MIN: '2' };
      const clientIp = '203.0.113.42';

      const makeReq = (spoofXff: string) =>
        new Request('https://nhiascode.dev/api/v1/scan/workflow', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': clientIp,
            'X-Forwarded-For': spoofXff,
          },
          body: JSON.stringify({ yaml: 'name: Clean\non: push\npermissions:\n  contents: read\n' }),
        });

      const r1 = await handleRequest(makeReq('198.51.100.1'), tightEnv);
      const r2 = await handleRequest(makeReq('198.51.100.2'), tightEnv);
      const r3 = await handleRequest(makeReq('198.51.100.3'), tightEnv);

      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 429);
      assert.ok(Number(r3.headers.get('retry-after')) >= 1);

      // Without CF-Connecting-IP, rotating X-Forwarded-For must NOT bypass rate limit
      const makeNoCf = (spoofXff: string) =>
        new Request('https://nhiascode.dev/api/v1/scan/workflow', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': spoofXff,
          },
          body: JSON.stringify({ yaml: 'name: Clean\non: push\npermissions:\n  contents: read\n' }),
        });
      assert.equal((await handleRequest(makeNoCf('198.51.100.10'), tightEnv)).status, 200);
      assert.equal((await handleRequest(makeNoCf('198.51.100.11'), tightEnv)).status, 200);
      assert.equal((await handleRequest(makeNoCf('198.51.100.12'), tightEnv)).status, 429);

      // Confirm raw IP was NEVER stored in rate_limits
      const rows = await isolated.db.prepare('SELECT bucket_key FROM rate_limits').all<{ bucket_key: string }>();
      for (const row of rows.results) {
        assert.ok(!row.bucket_key.includes(clientIp), 'Raw client IP must never be persisted in D1');
      }
    } finally {
      isolated.close();
    }
  });

  it('escapes HTML, inline JSON, safeUrl attribute breakout, errorResponse secrets, and ignores X-Forwarded-Proto', async () => {
    assert.equal(escapeHtml('<script>alert("x&\'y")</script>'), '&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;');
    const jsonScript = safeJsonForScript({ x: '</script><img onerror=alert(1)>' });
    assert.ok(!jsonScript.includes('</script>'));
    assert.ok(jsonScript.includes('\\u003c/script\\u003e'));

    assert.equal(safeUrl('javascript:alert(1)', '/safe'), '/safe');
    assert.equal(safeUrl('data:text/html,hi', '/safe'), '/safe');
    assert.equal(safeUrl('//evil.example/x', '/safe'), '/safe');
    assert.equal(safeUrl('/docs" onclick="alert(1)', '/safe'), '/safe');
    assert.equal(safeUrl('https://nhiascode.dev/docs', '/safe'), 'https://nhiascode.dev/docs');
    assert.equal(safeUrl('/security', '/safe'), '/security');

    // errorResponse redacts accidental secret values
    const fakeTok = `ghp_${'Q'.repeat(36)}`;
    const errRes = errorResponse(500, 'ERR', `Failure with ${fakeTok}`);
    const errText = await errRes.text();
    assert.ok(!errText.includes(fakeTok));

    // isHttpsRequest ignores spoofable X-Forwarded-Proto on http:// requests
    const spoofed = new Request('http://127.0.0.1:8788/admin', {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(isHttpsRequest(spoofed), false);
  });

  it('maintains valid audit_log hash chain under concurrent appendAuditLog writes', async () => {
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      await Promise.all(
        Array.from({ length: 6 }, (_, i) =>
          appendAuditLog(isolated.db, {
            orgId: 'org_acme_saas',
            actorType: 'system',
            actorId: `worker-${i}`,
            action: 'concurrent.test',
            resourceType: 'test',
            resourceId: `res-${i}`,
            details: { idx: i },
          }),
        ),
      );
      const check = await verifyOrgAuditLog(isolated.db, 'org_acme_saas');
      assert.equal(check.valid, true);
      assert.ok(check.count >= 7);
    } finally {
      isolated.close();
    }
  });

  it('verifies hash-chained audit_log integrity, enforces DB append-only trigger, and detects hash tampering', async () => {
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      const beforeCheck = await verifyOrgAuditLog(isolated.db, 'org_acme_saas');
      assert.equal(beforeCheck.valid, true);
      assert.ok(beforeCheck.count >= 1);

      // 1. SQLite append-only trigger blocks direct UPDATE/DELETE at the DB layer
      await assert.rejects(
        () =>
          isolated.db.exec(
            "UPDATE audit_log SET action = 'tampered.action' WHERE org_id = 'org_acme_saas'",
          ),
        /append-only/i,
      );

      // 2. Even if triggers are dropped by an attacker with raw DB access, hash-chain verifier catches tampering
      const triggers = await isolated.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")
        .all<{ name: string }>();
      for (const t of triggers.results) {
        await isolated.db.exec(`DROP TRIGGER IF EXISTS "${t.name.replace(/"/g, '')}"`);
      }
      await isolated.db.exec(
        "UPDATE audit_log SET action = 'tampered.action' WHERE org_id = 'org_acme_saas'",
      );

      const afterTamper = await verifyOrgAuditLog(isolated.db, 'org_acme_saas');
      assert.equal(afterTamper.valid, false, 'Hash chain verifier must detect tampered audit row');
    } finally {
      isolated.close();
    }
  });

  it('Stage B security regressions: immutable security headers (CR-61), single-label SSRF block (CR-57), and incremental audit checkpoints (CR-29, CR-62)', async () => {
    // 1. extraHeaders MUST NOT overwrite mandatory security headers (CR-61)
    const secured = applySecurityHeaders(new Response('ok', { status: 200 }), {
      kind: 'api',
      extraHeaders: {
        'Content-Security-Policy': "default-src * 'unsafe-inline' 'unsafe-eval'",
        'X-Frame-Options': 'ALLOWALL',
        'X-Content-Type-Options': 'sniff',
        'X-Custom-Allowed': 'ok',
      },
    });
    const h = secured.headers;
    assert.match(h.get('content-security-policy') ?? '', /default-src 'none'/);
    assert.equal(h.get('x-frame-options'), 'DENY');
    assert.equal(h.get('x-content-type-options'), 'nosniff');
    assert.equal(h.get('x-custom-allowed'), 'ok');

    // 2. Single-label internal hostnames blocked by SSRF guard (CR-57)
    for (const hostUrl of [
      'https://kubernetes/api',
      'https://metadata/computeMetadata/v1/',
      'https://redis/info',
    ]) {
      assert.throws(
        () => assertSafeOutboundUrl(hostUrl),
        (err: unknown) => err instanceof SsrfBlockedError,
        `Must block single-label internal host ${hostUrl}`,
      );
    }

    // 3. safeUrl blocks userinfo credentials (L-17)
    assert.equal(safeUrl('https://user:pass@nhiascode.dev/docs', '/safe'), '/safe');

    // 4. Incremental audit checkpoints advance cleanly across concurrent writes (CR-29, CR-62)
    const isolated = await createLocalEnv({ seedDemo: true });
    try {
      const firstCheck = await verifyOrgAuditLogIncremental(isolated.db, 'org_acme_saas');
      assert.equal(firstCheck.valid, true);
      const seqAfterFirst = firstCheck.lastSeq;

      await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          appendAuditLog(isolated.db, {
            orgId: 'org_acme_saas',
            actorType: 'system',
            actorId: `burst-${i}`,
            action: 'burst.write',
            resourceType: 'test',
            resourceId: `b-${i}`,
            details: { idx: i },
          }),
        ),
      );

      const secondCheck = await verifyOrgAuditLogIncremental(isolated.db, 'org_acme_saas');
      assert.equal(secondCheck.valid, true);
      assert.equal(secondCheck.checkedCount, 10, 'Incremental verification should only scan rows after checkpoint');
      assert.ok(secondCheck.lastSeq >= seqAfterFirst + 10);

      const thirdCheck = await verifyOrgAuditLogIncremental(isolated.db, 'org_acme_saas');
      assert.equal(thirdCheck.valid, true);
      assert.equal(thirdCheck.checkedCount, 0, 'Re-running with no new audit rows should check 0 rows');
      assert.equal(thirdCheck.lastSeq, secondCheck.lastSeq);
    } finally {
      isolated.close();
    }
  });
});
