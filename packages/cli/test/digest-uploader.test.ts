import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { evaluatePolicies, RawSecretDetectedError } from '../../core/src/index.ts';
import { createDemoDataset } from '../src/demo-data.ts';
import {
  buildSanitizedDigest,
  DigestUploadSecurityError,
  uploadDigest,
  validateUploadUrl,
} from '../src/digest-uploader.ts';

async function withServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  try {
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('validateUploadUrl enforces HTTPS-only, blocks credentials, and restricts localhost opt-in', () => {
  // Valid HTTPS URL passes
  assert.equal(validateUploadUrl('https://api.nhiascode.dev/api/v1/ingests/digest').protocol, 'https:');

  // Plaintext external HTTP is ALWAYS rejected (even with allowInsecureLocalhost=true)
  assert.throws(
    () => validateUploadUrl('http://evil.example.com/ingest'),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'INSECURE_HTTP_FORBIDDEN',
  );
  assert.throws(
    () => validateUploadUrl('http://evil.example.com/ingest', { allowInsecureLocalhost: true }),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'INSECURE_HTTP_FORBIDDEN',
  );

  // Plaintext localhost HTTP is rejected by default
  assert.throws(
    () => validateUploadUrl('http://127.0.0.1:8788/api/v1/ingests/digest'),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'INSECURE_HTTP_FORBIDDEN',
  );

  // Plaintext localhost HTTP allowed ONLY with explicit allowInsecureLocalhost
  assert.equal(
    validateUploadUrl('http://127.0.0.1:8788/api/v1/ingests/digest', { allowInsecureLocalhost: true }).hostname,
    '127.0.0.1',
  );
  assert.equal(
    validateUploadUrl('http://localhost:8788/api/v1/ingests/digest', { allowInsecureLocalhost: true }).hostname,
    'localhost',
  );

  // Embedded credentials in URL blocked
  assert.throws(
    () => validateUploadUrl('https://user:pass@api.nhiascode.dev/ingest'),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'URL_CREDENTIALS_FORBIDDEN',
  );

  // Non-HTTP(S) schemes blocked
  assert.throws(
    () => validateUploadUrl('file:///etc/passwd'),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'UNSUPPORTED_SCHEME',
  );

  // Cloud metadata / link-local / IPv4-mapped IPv6 / .internal / trailing-dot SSRF targets blocked on https:
  for (const blocked of [
    'https://169.254.169.254/latest/meta-data/',
    'https://[::ffff:169.254.169.254]/ingest',
    'https://[fd00:ec2::254]/ingest',
    'https://[fe80::1]/ingest',
    'https://0.0.0.0/ingest',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://metadata.google.internal./computeMetadata/v1/',
    'https://10.0.0.1/ingest',
  ]) {
    assert.throws(
      () => validateUploadUrl(blocked),
      (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'SSRF_HOST_BLOCKED',
      `Expected SSRF block for ${blocked}`,
    );
  }
});

test('uploadDigest rejects CRLF API keys and scrubs opaque API keys from network errors', async () => {
  await assert.rejects(
    () =>
      uploadDigest({
        url: 'https://api.nhiascode.dev/api/v1/ingests/digest',
        apiKey: 'nhi_live_key\r\nX-Injected: 1',
        payload: { orgSlug: 'acme' },
      }),
    (err: unknown) => err instanceof DigestUploadSecurityError && err.code === 'INVALID_API_KEY',
  );

  const opaqueKey = 'nhi_opaque_secret_token_998877665544';
  await assert.rejects(
    () =>
      uploadDigest({
        url: 'https://api.nhiascode.dev/api/v1/ingests/digest',
        apiKey: opaqueKey,
        payload: { orgSlug: 'acme' },
        fetchImpl: async () => {
          throw new Error(`socket hangup while sending Bearer ${opaqueKey}`);
        },
      }),
    (err: unknown) =>
      err instanceof DigestUploadSecurityError &&
      !err.message.includes(opaqueKey) &&
      err.message.includes('[REDACTED:api_key]'),
  );
});

test('uploadDigest rejects raw secrets BEFORE making any network request', async () => {
  let networkCalled = false;
  const fakeFetch: typeof globalThis.fetch = async () => {
    networkCalled = true;
    return new Response('ok', { status: 200 });
  };

  await assert.rejects(
    () =>
      uploadDigest({
        url: 'https://api.nhiascode.dev/api/v1/ingests/digest',
        apiKey: 'nhi_test_key_0123456789abcdef',
        payload: {
          orgSlug: 'acme',
          nested: { leakedToken: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234' },
        },
        fetchImpl: fakeFetch,
      }),
    (err: unknown) => err instanceof RawSecretDetectedError && err.statusCode === 422,
  );
  assert.equal(networkCalled, false);
});

test('uploadDigest disables redirects and refuses 302 redirect responses', async () => {
  let redirectTargetHit = false;

  await withServer(
    (req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { location: '/secret-sink' });
        res.end();
      } else if (req.url === '/secret-sink') {
        redirectTargetHit = true;
        res.writeHead(200);
        res.end('leaked');
      }
    },
    async (baseUrl) => {
      await assert.rejects(
        () =>
          uploadDigest({
            url: `${baseUrl}/redirect`,
            apiKey: 'nhi_test_key_0123456789abcdef',
            payload: { orgSlug: 'acme', totalIdentities: 0 },
            allowInsecureLocalhost: true,
          }),
        DigestUploadSecurityError,
      );
      assert.equal(redirectTargetHit, false);
    },
  );
});

test('CR-31, CR-51, CR-80: buildSanitizedDigest omits report & optional orgSlug, and x-nhi-digest-sha256 matches payload.digestSha256', async () => {
  const demo = createDemoDataset();
  const report = evaluatePolicies({
    orgId: demo.orgId,
    identities: demo.identities,
    workflowFindings: demo.workflowFindings,
    filesScanned: 1,
    now: demo.now,
  });

  // Omit orgSlug (default when --org is not explicitly passed)
  const digest = buildSanitizedDigest({
    generatedAt: report.generatedAt,
    filesScanned: 1,
    identities: demo.identities,
    workflowFindings: demo.workflowFindings,
  });

  assert.equal('orgSlug' in digest, false);
  assert.equal('report' in digest, false);
  assert.equal(digest.filesScanned, 1);

  let receivedAuth = '';
  let receivedDigestHeader = '';
  let receivedBody = '';

  await withServer(
    (req, res) => {
      receivedAuth = String(req.headers['authorization'] ?? '');
      receivedDigestHeader = String(req.headers['x-nhi-digest-sha256'] ?? '');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        receivedBody = Buffer.concat(chunks).toString('utf8');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ accepted: true }));
      });
    },
    async (baseUrl) => {
      const res = await uploadDigest({
        url: `${baseUrl}/api/v1/ingests/digest`,
        apiKey: 'nhi_live_test_api_key_0123456789',
        payload: digest,
        allowInsecureLocalhost: true,
      });
      assert.equal(res.ok, true);
      assert.equal(res.status, 200);
      assert.equal(receivedAuth, 'Bearer nhi_live_test_api_key_0123456789');
      // CR-51: Header, returned digestSha256, and payload.digestSha256 MUST all match identically!
      assert.equal(receivedDigestHeader, digest.digestSha256);
      assert.equal(res.digestSha256, digest.digestSha256);
      assert.ok(receivedBody.includes('"schemaVersion":"nhi.snapshot.v1"'));
      assert.ok(receivedBody.includes('"source":"cli"'));
    },
  );
});
