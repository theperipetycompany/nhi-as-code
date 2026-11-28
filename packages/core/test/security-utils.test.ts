import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertNoPrototypePollution,
  buildSarifReport,
  encodeSarifArtifactUri,
  PrototypePollutionError,
  readBoundedStream,
  sanitizeMarkdownInline,
  SARIF_SCHEMA_URL,
  SsrfBlockedError,
  validateOutboundUrl,
} from '../src/security-utils.ts';
import { evaluatePolicies } from '../src/scoring.ts';
import { scanWorkflowContent } from '../src/workflow-scanner.ts';

test('validateOutboundUrl blocks trailing-dot SSRF, single-label hosts, private/metadata IPs, and IPv6 tunnels', () => {
  // Valid public HTTPS URLs pass
  assert.equal(validateOutboundUrl('https://api.github.com/repos/acme/app').hostname, 'api.github.com');
  assert.equal(
    validateOutboundUrl('https://sub.example.com/hook', { allowedHosts: ['*.example.com'] }).hostname,
    'sub.example.com',
  );

  // Localhost allowed ONLY when allowInsecureLocalhost: true
  assert.throws(() => validateOutboundUrl('http://127.0.0.1:8788/api/v1/ingests/digest'), SsrfBlockedError);
  assert.equal(
    validateOutboundUrl('http://127.0.0.1:8788/api/v1/ingests/digest', { allowInsecureLocalhost: true }).port,
    '8788',
  );

  const blockedUrls = [
    'https://metadata.google.internal./computeMetadata/v1/', // CR-81 trailing-dot bypass
    'https://foo.local./api',
    'https://kubernetes/api', // CR-57 single-label internal hostname
    'https://redis/',
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.1/internal',
    'https://172.16.0.5/internal',
    'https://192.168.1.1/admin',
    'https://100.64.0.1/cgnat',
    'https://2130706433/', // decimal IPv4
    'https://0177.0.0.1/', // octal IPv4
    'https://0x7f000001/', // hex IPv4
    'https://127.1/', // shorthand IPv4
    'https://[::1]/',
    'https://[fd00:ec2::254]/', // AWS IPv6 IMDS
    'https://[2002:a9fe:a9fe::1]/', // 6to4
    'https://[2001:0000::1]/', // Teredo
    'https://[64:ff9b:1::1]/', // local NAT64
    'https://[::ffff:127.0.0.1]/',
    'https://user:pass@api.github.com/',
    'https://api.github.com\\@evil.com/',
    'https://api.github.com:8443/',
    'http://api.github.com/',
  ];

  for (const bad of blockedUrls) {
    assert.throws(() => validateOutboundUrl(bad), SsrfBlockedError, `Expected SSRF block for ${bad}`);
  }

  // Exact allowedHosts does NOT allow arbitrary subdomain
  assert.throws(
    () => validateOutboundUrl('https://evil.api.github.com/', { allowedHosts: ['api.github.com'] }),
    SsrfBlockedError,
  );
});

test('assertNoPrototypePollution rejects polluted keys and handles cycles/depth/nodes safely', () => {
  assert.doesNotThrow(() => assertNoPrototypePollution({ a: { b: [1, 2, { ok: true }] } }));
  assert.throws(() => assertNoPrototypePollution(JSON.parse('{"__proto__":{"admin":true}}')), PrototypePollutionError);
  assert.throws(() => assertNoPrototypePollution({ nested: { constructor: {} } }), PrototypePollutionError);
  assert.throws(() => assertNoPrototypePollution({ nested: { prototype: {} } }), PrototypePollutionError);

  // Cycle safe (does not stack overflow)
  const cyclic: Record<string, unknown> = { ok: 1 };
  cyclic.self = cyclic;
  assert.doesNotThrow(() => assertNoPrototypePollution(cyclic));

  // Bounded depth & nodes
  let deep: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < 40; i++) deep = { next: deep };
  assert.throws(() => assertNoPrototypePollution(deep, { maxDepth: 32 }), PrototypePollutionError);
  assert.throws(() => assertNoPrototypePollution([1, 2, 3, 4, 5], { maxNodes: 3 }), PrototypePollutionError);
});

test('sanitizeMarkdownInline neutralizes HTML, backticks, pipes, newlines, and Markdown links/images', () => {
  const dirty = 'Hello `code` <script>x</script> | [click](https://evil.test) ![img](https://evil.test/x.png)\nnext';
  const clean = sanitizeMarkdownInline(dirty);
  assert.equal(clean.includes('<script>'), false);
  assert.equal(clean.includes('`'), false);
  assert.equal(clean.includes('\n'), false);
  assert.ok(clean.includes('\\[click\\](https://evil.test)'));
  assert.ok(clean.includes('!\\[img\\](https://evil.test/x.png)'));
});

test('buildSarifReport emits static generic rule catalog, percent-encoded URIs, and line-independent fingerprints (CR-50)', () => {
  const wf1 = scanWorkflowContent(
    '.github/workflows/my deploy #1.yml',
    [
      'name: Deploy',
      'on: push',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  d:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - env:',
      '          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}',
      '        run: echo deploy',
    ].join('\n'),
  );
  // Shift lines by 3 blank lines to verify line-independent partialFingerprints
  const wf2 = scanWorkflowContent(
    '.github/workflows/my deploy #1.yml',
    '\n\n\n' +
      [
        'name: Deploy',
        'on: push',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  d:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - env:',
        '          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}',
        '        run: echo deploy',
      ].join('\n'),
  );

  const report1 = evaluatePolicies({ orgId: 'org-acme', identities: [], workflowFindings: wf1, filesScanned: 1 });
  const report2 = evaluatePolicies({ orgId: 'org-acme', identities: [], workflowFindings: wf2, filesScanned: 1 });

  const sarif1 = buildSarifReport(report1, { workflowFindings: wf1 }) as {
    $schema: string;
    version: string;
    runs: Array<{
      tool: { driver: { rules: Array<{ id: string; shortDescription: { text: string } }> } };
      results: Array<{
        ruleId: string;
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        partialFingerprints: { primaryLocationLineHash: string };
      }>;
    }>;
  };
  const sarif2 = buildSarifReport(report2, { workflowFindings: wf2 }) as typeof sarif1;

  assert.equal(sarif1.$schema, SARIF_SCHEMA_URL);
  assert.equal(sarif1.version, '2.1.0');
  const ruleWf4 = sarif1.runs[0]!.tool.driver.rules.find((r) => r.id === 'NHI-WF-004')!;
  // Generic rule description must NOT contain finding-specific resource/action ref
  assert.equal(ruleWf4.shortDescription.text.includes('actions/checkout@v4'), false);
  // Percent-encoded URI
  assert.equal(
    sarif1.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri,
    encodeSarifArtifactUri('.github/workflows/my deploy #1.yml'),
  );
  assert.ok(sarif1.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri.includes('%20'));
  assert.ok(sarif1.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri.includes('%23'));
  // Line-independent fingerprints match across line shift!
  assert.deepEqual(
    sarif1.runs[0]!.results.map((r) => r.partialFingerprints.primaryLocationLineHash),
    sarif2.runs[0]!.results.map((r) => r.partialFingerprints.primaryLocationLineHash),
  );
});

test('readBoundedStream reads cleanly within limit and throws RangeError above cap', async () => {
  const okStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('hello '));
      controller.enqueue(new TextEncoder().encode('world'));
      controller.close();
    },
  });
  const data = await readBoundedStream(okStream, 64);
  assert.equal(new TextDecoder().decode(data), 'hello world');

  const bigStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(100));
      controller.close();
    },
  });
  await assert.rejects(() => readBoundedStream(bigStream, 50), RangeError);
});

test('SEC-06, SEC-20, SEC-34, SEC-36 regressions: IPv6 2000::/3, trailing-dot URL, stream caps, SARIF URI/line/PEM safety', async () => {
  // SEC-20: IPv6 Global Unicast allowlist (2000::/3 minus special-purpose) + IPv4 192.88.99.0/24
  const blockedSec20 = [
    'https://[::5efe:169.254.169.254]/', // ISATAP IMDS
    'https://[4000::1]/', // non-global 4000::/2
    'https://[fe00::1]/', // reserved fe00::/9
    'https://[3fff::1]/', // RFC 9637 documentation
    'https://[2001:10::1]/', // ORCHID
    'https://[2001:20::1]/', // ORCHIDv2
    'https://192.88.99.1/', // IPv4 6to4 relay anycast
  ];
  for (const url of blockedSec20) {
    assert.throws(() => validateOutboundUrl(url), SsrfBlockedError, `Expected SEC-20 block for ${url}`);
  }
  // Legitimate public Global Unicast IPv6 passes
  assert.equal(validateOutboundUrl('https://[2606:4700:4700::1111]/').hostname, '[2606:4700:4700::1111]');
  // Trailing dot is stripped on the returned URL hostname
  const normalizedUrl = validateOutboundUrl('https://api.github.com./repos');
  assert.equal(normalizedUrl.hostname, 'api.github.com');

  // SEC-34: readBoundedStream validates maxBytes, caps chunk count, cancels reader, copies backing buffers
  const tinyStream = () =>
    new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array([1, 2, 3]));
        c.close();
      },
    });
  await assert.rejects(() => readBoundedStream(tinyStream(), Number.NaN), RangeError);
  await assert.rejects(() => readBoundedStream(tinyStream(), -1), RangeError);
  await assert.rejects(() => readBoundedStream(tinyStream(), 1.5), RangeError);

  let cancelled = false;
  const manyChunks = new ReadableStream<Uint8Array>({
    pull(c) {
      c.enqueue(new Uint8Array(0));
    },
    cancel() {
      cancelled = true;
    },
  });
  await assert.rejects(() => readBoundedStream(manyChunks, 64), RangeError);
  assert.equal(cancelled, true);

  // SEC-36: encodeSarifArtifactUri strips `..`, defaults empty to `'unknown'`, clamps startLine to [1, 1_000_000]
  assert.equal(encodeSarifArtifactUri('../../etc/passwd'), 'etc/passwd');
  assert.equal(encodeSarifArtifactUri(''), 'unknown');
  assert.equal(encodeSarifArtifactUri('/./..'), 'unknown');

  const emptyReport = evaluatePolicies({ orgId: 'org-acme', identities: [], filesScanned: 1 });
  const sarif = buildSarifReport(emptyReport, {
    workflowFindings: [
      {
        id: 'f1',
        ruleId: 'NHI-WF-007',
        severity: 'critical',
        provider: 'ci_workflow',
        filePath: '../../secret.yml',
        line: 999_999_999,
        title: 'Truncated PEM',
        description: 'desc',
        evidenceSnippet: '-----BEGIN ' + 'RSA PRIVATE KEY-----\\r\\nComment: \\"k\\"\\r\\n\\r\\nMIIEpAIBAAKCAQEAleakedBody999',
        remediationHint: '-----BEGIN ' + 'RSA PRIVATE KEY-----   \nProc-Type: 4,ENCRYPTED\n\nMIIEpAIBAAKCAQEAleakedBody888',
        remediationType: 'manual_rotation',
      },
    ],
  }) as {
    runs: Array<{
      results: Array<{
        message: { text: string };
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
      }>;
    }>;
  };
  const res0 = sarif.runs[0]!.results[0]!;
  assert.equal(res0.locations[0]!.physicalLocation.artifactLocation.uri, 'secret.yml');
  assert.equal(res0.locations[0]!.physicalLocation.region.startLine, 1_000_000);
  assert.equal(JSON.stringify(sarif).includes('leakedBody'), false);
});
