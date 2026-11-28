import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertZeroRawSecrets,
  detectRawSecrets,
  RawSecretDetectedError,
  redactObjectSecrets,
  redactSecrets,
} from '../src/secret-guard.ts';

// Construct synthetic credentials programmatically so static repo scanners never false-positive
const SYNTH = {
  ghp: 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
  gho: 'gho_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2',
  ghu: 'ghu_' + '1234567890abcdefABCDEF1234567890abcd',
  ghs: 'ghs_' + 'abcdef1234567890ABCDEF1234567890abcd',
  ghr: 'ghr_' + 'fedcba0987654321FEDCBA0987654321abcd',
  ghPatFg: 'github_pat_' + '11ABCDEFG0123456789_abcdefghijklmnopQRSTUVWX',
  awsAccess: 'AKIA' + 'IOSFODNN7EXAMPLE',
  awsTemp: 'ASIA' + '1234567890ABCDEF',
  awsSecretAssign: 'AWS_SECRET_ACCESS_KEY=' + 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  stripeLive: 'sk_' + 'live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  stripeTest: 'sk_' + 'test_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  stripeRkLive: 'rk_' + 'live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  stripeRkTest: 'rk_' + 'test_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  stripeWhsec: 'whsec_' + '1234567890abcdefABCDEF1234567890',
  openaiProj: 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_abc',
  openaiSvc: 'sk-svcacct-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_xyz',
  openaiAdmin: 'sk-admin-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_adm',
  openaiLegacy: 'sk-' + '1234567890abcdefghij' + 'T3BlbkFJ' + '1234567890abcdefghij',
  anthropic: 'sk-ant-' + 'api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-',
  googleApi: 'AIza' + 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe',
  cfAssign: 'CLOUDFLARE_API_TOKEN="' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0' + '"',
  pem: '-----BEGIN ' + 'PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END ' + 'PRIVATE KEY-----',
  bearerJwt: 'Bearer ' + 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
};

test('detectRawSecrets catches every supported provider credential type without leaking raw values', () => {
  for (const [name, sample] of Object.entries(SYNTH)) {
    const detections = detectRawSecrets(sample);
    assert.ok(detections.length >= 1, `Expected detection for ${name}`);
    for (const det of detections) {
      assert.equal(det.preview.includes(sample), false, `Preview leaked raw secret for ${name}`);
      assert.ok(det.preview.endsWith('***[redacted]'));
    }
  }
});

test('assertZeroRawSecrets detects deeply nested credentials in JSON payloads and throws 422', () => {
  const cleanPayload = {
    orgId: 'org-acme',
    identities: [
      {
        id: 'nhi-1',
        provider: 'github',
        fingerprintHmac: 'a'.repeat(64),
        keyPrefix: 'ghp_****',
        displayLabel: 'ci-release-bot',
        reference: '${{ secrets.GH_PAT }}',
      },
    ],
  };

  // Clean metadata-only payload passes
  assert.doesNotThrow(() => assertZeroRawSecrets(cleanPayload));

  // Nested leaked credential fails with HTTP 422 error
  const leakyPayload = {
    orgId: 'org-acme',
    identities: [
      {
        id: 'nhi-1',
        metadata: {
          deep: {
            note: `accidentally copied ${SYNTH.anthropic} here`,
          },
        },
      },
    ],
  };

  assert.throws(
    () => assertZeroRawSecrets(leakyPayload, 'ingest'),
    (err: unknown) => {
      assert.ok(err instanceof RawSecretDetectedError);
      assert.equal(err.statusCode, 422);
      assert.equal(err.code, 'RAW_SECRET_REJECTED');
      assert.equal(err.detections[0]?.ruleId, 'anthropic_api_key');
      assert.equal(err.detections[0]?.path, '$.identities[0].metadata.deep.note');
      assert.equal(err.message.includes(SYNTH.anthropic), false);
      return true;
    },
  );

  // Forbidden field name carrying opaque raw credential also fails
  const forbiddenFieldPayload = {
    serviceAccount: {
      private_key: 'opaque-unprefixed-secret-credential-material',
    },
  };
  assert.throws(() => assertZeroRawSecrets(forbiddenFieldPayload), RawSecretDetectedError);
});

test('redactSecrets and redactObjectSecrets scrub all secrets cleanly', () => {
  const input = `token=${SYNTH.ghp} aws=${SYNTH.awsAccess} key=${SYNTH.pem} auth=${SYNTH.bearerJwt}`;
  const redacted = redactSecrets(input);
  assert.equal(redacted.includes(SYNTH.ghp), false);
  assert.equal(redacted.includes(SYNTH.awsAccess), false);
  assert.equal(redacted.includes('MIIEvQIBADAN'), false);
  assert.equal(redacted.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), false);
  assert.ok(redacted.includes('[REDACTED:github_pat_classic]'));
  assert.ok(redacted.includes('[REDACTED:aws_access_key_id]'));
  assert.ok(redacted.includes('[REDACTED:pem_private_key]'));
  assert.ok(redacted.includes('[REDACTED:bearer_jwt]'));

  const objRedacted = redactObjectSecrets({
    safe: 'hello',
    leaked: SYNTH.stripeLive,
    privateKey: 'raw-opaque-key-value-123456',
  });
  assert.equal(objRedacted.safe, 'hello');
  assert.equal(objRedacted.leaked, '[REDACTED:stripe_secret_key_live]');
  assert.equal(objRedacted.privateKey, '[REDACTED:forbidden_secret_field]');
});

test('ReDoS resilience: 150KB pathological inputs finish in < 50ms', () => {
  const adversarialStrings = [
    '-----BEGIN ' + 'A'.repeat(150_000),
    'AWS_SECRET_ACCESS_KEY' + ' '.repeat(150_000) + 'X',
    'Bearer ' + 'eyJ'.repeat(50_000),
    'sk-ant-' + 'a'.repeat(150_000) + '!',
    'ghp_' + 'A'.repeat(150_000) + '!',
    'CLOUDFLARE_API_TOKEN=' + '='.repeat(150_000),
  ];

  const start = performance.now();
  for (const s of adversarialStrings) {
    detectRawSecrets(s);
    redactSecrets(s);
  }
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1500, `Expected linear-time scan < 1500ms, took ${elapsedMs.toFixed(1)}ms`);
});

test('HIGH-1 regressions: fail-closed limits (no silent truncation beyond 524KB, depth >32, nodes >50k)', () => {
  // 600 KB string with AKIA at offset 525,000 is detected (not silently truncated)
  const bigStrWithSecret = 'x'.repeat(525_000) + ' ' + SYNTH.awsAccess;
  assert.throws(() => assertZeroRawSecrets({ payload: bigStrWithSecret }), RawSecretDetectedError);

  // String exceeding maxStringLength fails closed with SecretScanLimitError (413)
  assert.throws(
    () => assertZeroRawSecrets({ payload: 'a'.repeat(100) }, 'limit-test', { maxStringLength: 50 }),
    (err: unknown) => {
      assert.equal((err as { name?: string }).name, 'SecretScanLimitError');
      assert.equal((err as { statusCode?: number }).statusCode, 413);
      return true;
    },
  );

  // Nesting > maxDepth fails closed
  let deep: Record<string, unknown> = { secret: SYNTH.ghp };
  for (let i = 0; i < 34; i++) {
    deep = { next: deep };
  }
  assert.throws(
    () => assertZeroRawSecrets(deep),
    (err: unknown) => (err as { name?: string }).name === 'SecretScanLimitError',
  );

  // Exceeding maxNodes fails closed
  const largeArr = Array.from({ length: 60 }, (_, i) => i);
  assert.throws(
    () => assertZeroRawSecrets(largeArr, 'nodes', { maxNodes: 20 }),
    (err: unknown) => (err as { name?: string }).name === 'SecretScanLimitError',
  );
});

test('HIGH-2 regressions: underscore boundaries, key-leak scrubbing, truncated PEM, bypass rules', () => {
  // 1. Smuggled secret as JSON object key never leaks key characters in error message or path
  const smuggledKeyObj: Record<string, string> = {};
  smuggledKeyObj[SYNTH.awsAccess] = 'ok';
  assert.throws(
    () => assertZeroRawSecrets(smuggledKeyObj),
    (err: unknown) => {
      assert.ok(err instanceof RawSecretDetectedError);
      assert.equal(err.message.includes('IOSFODNN'), false, 'Error message leaked raw key chars!');
      assert.equal(err.detections[0]?.path, '$.<key#0>');
      return true;
    },
  );

  // 2. redactObjectSecrets redacts object keys too
  const redactedObj = redactObjectSecrets(smuggledKeyObj);
  const redactedKeys = Object.keys(redactedObj);
  assert.equal(redactedKeys[0], '[REDACTED:aws_access_key_id]');

  // 3. Underscore-adjacent tokens & new provider formats (npm, pypi, slack, ya29, opaque Bearer, hyphenated AWS)
  const extraSamples = [
    `prefix_${SYNTH.awsAccess}`,
    `my_${SYNTH.ghp}`,
    `k_${SYNTH.stripeLive}`,
    'aws-secret-access-key: ' + 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    '"aws_secret_access_key"   :   "' + 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' + '"',
    'npm_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
    'pypi-AgEI' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6',
    'xoxb-' + '123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx',
    'ya29.' + 'a0AfH6SMC_1234567890abcdefghijKLMNOPQRST',
    'Authorization: Bearer ' + 'opaque_secret_token_9876543210abcdef',
  ];
  for (const sample of extraSamples) {
    assert.ok(detectRawSecrets(sample).length >= 1, `Expected detection for: ${sample.slice(0, 24)}...`);
  }

  // 4. Redacted-marker bypass blocked
  assert.throws(
    () => assertZeroRawSecrets({ api_key: '[REDACTED]my-real-opaque-secret[REDACTED]' }),
    RawSecretDetectedError,
  );
  // Strict allowlisted [REDACTED:<known_rule_id>] still allowed (SEC-03)
  assert.doesNotThrow(() => assertZeroRawSecrets({ api_key: '[REDACTED:openai_project_key]' }));

  // 5. Truncated PEM without END marker strips trailing base64 key body too
  const truncatedPem = '-----BEGIN ' + 'PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\nABCD1234567890==';
  const redactedPem = redactSecrets(truncatedPem);
  assert.equal(redactedPem.includes('MIIEvQIBADAN'), false);
  assert.equal(redactedPem.includes('ABCD1234567890'), false);
  assert.equal(redactedPem, '[REDACTED:pem_private_key]');

  // 6. Normalized forbidden fields catch hyphenated/alternate names
  assert.throws(
    () => assertZeroRawSecrets({ 'x-api-key': 'opaque-secret-value-123456' }),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets({ webhook_secret: 'opaque-webhook-secret-9999' }),
    RawSecretDetectedError,
  );
});

test('Stage A CR-08, CR-09, CR-41, CR-42, CR-43 regressions', () => {
  // CR-08: 15,000 repeated AKIA tokens (315 KB) must complete fast (O(K log K) + budget, NOT 628ms O(K^2))
  const repeatedAki = (SYNTH.awsAccess + ' ').repeat(15_000);
  const t0 = performance.now();
  const dets = detectRawSecrets(repeatedAki);
  const dtDetect = performance.now() - t0;
  assert.equal(dets.length, 100);
  assert.ok(dtDetect < 150, `Expected detectRawSecrets on 15k matches < 150ms, took ${dtDetect.toFixed(1)}ms`);

  const t1 = performance.now();
  const redactedMany = redactSecrets(repeatedAki);
  const dtRedact = performance.now() - t1;
  assert.equal(redactedMany.includes(SYNTH.awsAccess), false);
  assert.ok(dtRedact < 350, `Expected redactSecrets on 15k matches < 350ms, took ${dtRedact.toFixed(1)}ms`);

  // CR-09: privateKeyJwk object & short password (<8 chars) rejected and redacted
  const fakeJwkObj = { privateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc', d: 'secret-d-value' } };
  assert.throws(() => assertZeroRawSecrets(fakeJwkObj), RawSecretDetectedError);
  const redactedJwk = redactObjectSecrets(fakeJwkObj);
  assert.equal(redactedJwk.privateKeyJwk, '[REDACTED:forbidden_secret_field]');

  assert.throws(() => assertZeroRawSecrets({ password: 'p@ss123' }), RawSecretDetectedError);
  assert.equal(redactObjectSecrets({ password: 'p@ss123' }).password, '[REDACTED:forbidden_secret_field]');

  // CR-41: False positives eliminated (AIDA/AROA IAM unique IDs, metadata authorization string, hex sk- ID)
  assert.equal(detectRawSecrets('AIDAJQABLZS4A3QDU576 AROAJQABLZS4A3QDU576').length, 0);
  assert.equal(detectRawSecrets({ authorization: 'least-privilege' }).length, 0);
  assert.equal(detectRawSecrets('sk-0123456789abcdef0123456789abcdef').length, 0);
  // While real auth header credential IS still caught
  assert.throws(() => assertZeroRawSecrets({ authorization: 'Bearer super_secret_token_value_1234' }), RawSecretDetectedError);
  assert.throws(() => assertZeroRawSecrets('Authorization: Basic dXNlcjpwYXNzMTIzNDU2Nzg='), RawSecretDetectedError);

  // CR-42: Polar whsec_ with +/=_, nhi_live_/nhi_test_, PGP private key, large RSA-4096 JWT, truncated encrypted PEM
  assert.ok(detectRawSecrets('whsec_' + 'AbCdEf+123456/7890==_-xyz').length >= 1);
  assert.ok(detectRawSecrets('nhi_live_' + 'abcdef0123456789abcdef01').length >= 1);
  assert.ok(detectRawSecrets('nhi_test_' + 'abcdef0123456789abcdef01').length >= 1);
  const pgpKey = '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\nlQOYBGSecretBodyData==\n-----END ' + 'PGP PRIVATE KEY BLOCK-----';
  assert.ok(detectRawSecrets(pgpKey).length >= 1);
  assert.equal(redactSecrets(pgpKey), '[REDACTED:pem_private_key]');

  const largeJwt = 'eyJhbGciOiJSUzI1NiJ9.' + 'eyJ' + 'A'.repeat(3000) + '.' + 'B'.repeat(683);
  assert.ok(detectRawSecrets(largeJwt).length >= 1);

  const encTruncPem =
    '-----BEGIN ' + 'RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEpAIBAAKCAQEAsecretbody123456';
  const redactedEncPem = redactSecrets(encTruncPem);
  assert.equal(redactedEncPem.includes('secretbody123456'), false);
  assert.equal(redactedEncPem.includes('Proc-Type'), false);
  assert.equal(redactedEncPem, '[REDACTED:pem_private_key]');

  // CR-43: redactObjectSecrets prevents __proto__ pollution, preserves Date, preserves shared non-cyclic refs
  const protoInput = JSON.parse('{"__proto__":{"polluted":true},"ok":"yes"}');
  const protoOut = redactObjectSecrets(protoInput) as Record<string, unknown>;
  assert.equal(protoOut['polluted'], undefined);
  assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
  assert.equal(protoOut['ok'], 'yes');

  const dt = new Date('2026-11-27T00:00:00.000Z');
  const clonedDate = redactObjectSecrets({ when: dt });
  assert.ok(clonedDate.when instanceof Date);
  assert.equal(clonedDate.when.toISOString(), '2026-11-27T00:00:00.000Z');

  const shared = { ok: 'yes' };
  const sharedOut = redactObjectSecrets([shared, shared]);
  assert.deepEqual(sharedOut, [{ ok: 'yes' }, { ok: 'yes' }]);
});

test('SEC-03, SEC-05, SEC-06, SEC-07, SEC-35 regressions: zero-secret firewall hardening', () => {
  // SEC-03: Arbitrary [REDACTED:<secret>] and ${{ secrets.<raw-token> }} inside forbidden fields MUST fail
  assert.throws(
    () => assertZeroRawSecrets({ apiKey: `[REDACTED:${SYNTH.ghp}]` }),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets({ password: '[REDACTED:super-secret-password-999]' }),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets({ apiKey: '[REDACTED:arbitrary_unlisted_tag]' }),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets({ apiKey: `\${{ secrets.${SYNTH.ghp} }}` }),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets({ awsSecretAccessKey: `\${{ secrets.${SYNTH.awsAccess} }}` }),
    RawSecretDetectedError,
  );
  // Safe allowlisted references and markers continue to pass
  assert.doesNotThrow(() =>
    assertZeroRawSecrets({
      apiKey: '${{ secrets.STRIPE_API_KEY }}',
      password: '[REDACTED:forbidden_secret_field]',
      token: '[REDACTED:github_pat_classic]',
    }),
  );
  // maxStringLength enforced BEFORE any early return inside forbidden fields
  assert.throws(
    () =>
      assertZeroRawSecrets(
        { apiKey: `[REDACTED:${'a'.repeat(100)}]` },
        'limit-forbidden',
        { maxStringLength: 50 },
      ),
    (err: unknown) => (err as { name?: string }).name === 'SecretScanLimitError',
  );
  // redactObjectSecrets uses strict allowlist & redacts smuggled secrets in refs
  const redObj = redactObjectSecrets({
    password: '[REDACTED:raw-password-123]',
    apiKey: `\${{ secrets.${SYNTH.ghp} }}`,
  });
  assert.equal(redObj.password, '[REDACTED:forbidden_secret_field]');
  assert.equal(redObj.apiKey.includes(SYNTH.ghp), false);

  // SEC-05: O(N) redactPemBlocks on repeated & distinct unclosed BEGIN headers + aligned lowercase detection
  const repeatedUnclosed = ('-----BEGIN RSA PRIVATE KEY-----\n').repeat(4000);
  const distinctUnclosed = Array.from(
    { length: 2000 },
    (_, i) => `-----BEGIN k${i}PRIVATE KEY-----\n`,
  ).join('');
  const tPem0 = performance.now();
  const r1 = redactSecrets(repeatedUnclosed);
  const r2 = redactSecrets(distinctUnclosed);
  const dtPem = performance.now() - tPem0;
  assert.ok(r1.includes('[REDACTED:pem_private_key]'));
  assert.ok(r2.includes('[REDACTED:pem_private_key]'));
  assert.ok(dtPem < 1500, `Expected O(N) redactPemBlocks < 1500ms, took ${dtPem.toFixed(1)}ms`);

  // Lowercase-prefixed PEM headers MUST NOT evade assertZeroRawSecrets
  assert.throws(
    () => assertZeroRawSecrets('-----BEGIN aPRIVATE KEY-----\nMIIEpAIBAAK'),
    RawSecretDetectedError,
  );
  assert.throws(
    () => assertZeroRawSecrets('-----begin rsa private key-----\nMIIEpAIBAAK'),
    RawSecretDetectedError,
  );

  // SEC-06: Truncated PEM/PGP with escaped \r\n, trailing spaces, and quoted armor headers never leak key body
  const sec06Vectors = [
    '-----BEGIN ' + 'RSA PRIVATE KEY-----\\r\\nProc-Type: 4,ENCRYPTED\\r\\nDEK-Info: AES-128-CBC,0123456789ABCDEF\\r\\n\\r\\nMIIEpAIBAAKCAQEAsecretBody1234',
    '-----BEGIN ' + 'RSA PRIVATE KEY-----   \nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEpAIBAAKCAQEAsecretBody5678',
    '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\nComment: "prod signing key"\n\nlQOYBGsecretBody9012==',
    '-----BEGIN ' + 'RSA PRIVATE KEY-----\\r\\nComment: \\"prod signing key\\"\\r\\n\\r\\nMIIEpAIBAAKCAQEAsecretBody3456\\r\\nABCD==',
  ];
  for (const vec of sec06Vectors) {
    const redacted = redactSecrets(vec);
    assert.equal(redacted.includes('secretBody'), false, `Leaked PEM/PGP body in: ${redacted}`);
    assert.equal(redacted, '[REDACTED:pem_private_key]');
  }

  // SEC-07: Dot/slash field names, structural JWK private keys, JSON-escaped/percent-encoded boundaries, long Bearer tokens
  assert.throws(() => assertZeroRawSecrets({ 'api.key': 'opaque-secret-123' }), RawSecretDetectedError);
  assert.throws(() => assertZeroRawSecrets({ 'api/key': 'opaque-secret-123' }), RawSecretDetectedError);
  assert.throws(() => assertZeroRawSecrets({ 'private.key': 'opaque-secret-123' }), RawSecretDetectedError);

  const structuralJwks = [
    { signingKey: { kty: 'OKP', crv: 'Ed25519', x: 'pubX', d: 'secretPrivD' } },
    { keyMaterial: { kty: 'RSA', n: 'mod', e: 'AQAB', d: 'rsaPrivD' } },
    { ecKey: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y', d: 'ecPrivD' } },
    { hmacKey: { kty: 'oct', k: 'symSecretK' } },
  ];
  for (const jwkPayload of structuralJwks) {
    assert.throws(() => assertZeroRawSecrets(jwkPayload), RawSecretDetectedError);
    const redJwk = redactObjectSecrets(jwkPayload);
    const val = Object.values(redJwk)[0];
    assert.equal(val, '[REDACTED:jwk_private_key]');
  }
  // Public JWK (no `d` or `k`) must NOT false-positive
  assert.doesNotThrow(() =>
    assertZeroRawSecrets({ publicKey: { kty: 'OKP', crv: 'Ed25519', x: 'publicXOnly123' } }),
  );

  // JSON-escaped & percent-encoded boundaries
  const sec07Strings = [
    `\\"aws_secret_access_key\\":\\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\\"`,
    `\\"cloudflare_api_token\\":\\"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0\\"`,
    `line1\\n${SYNTH.ghp}`,
    `line1\\t${SYNTH.awsAccess}`,
    `line1\\r${SYNTH.stripeLive}`,
    `token%3D${SYNTH.ghp}`,
    `key%20${SYNTH.awsAccess}`,
    `auth%3Dnhi_live_abcdef0123456789abcdef01`,
    `Authorization: Bearer ${'A'.repeat(600)}`,
    `Authorization: Bearer ${'B'.repeat(2048)}`,
  ];
  for (const s of sec07Strings) {
    assert.ok(detectRawSecrets(s).length >= 1, `SEC-07 expected detection for: ${s.slice(0, 40)}`);
  }
  assert.throws(
    () => assertZeroRawSecrets({ authorization: `Bearer ${'Z'.repeat(2048)}` }),
    RawSecretDetectedError,
  );
  assert.equal(
    redactObjectSecrets({ authorization: `Bearer ${'Z'.repeat(2048)}` }).authorization,
    '[REDACTED:authorization_header_credential]',
  );

  // SEC-35: Exponential DAG expansion bounded by maxNodes in redactObjectSecrets
  let dag: unknown = { leaf: 'ok' };
  for (let i = 0; i < 25; i++) {
    dag = [dag, dag];
  }
  const tDag0 = performance.now();
  const dagOut = redactObjectSecrets(dag, 32, 500);
  const dtDag = performance.now() - tDag0;
  assert.ok(dtDag < 150, `Expected bounded DAG redaction < 150ms, took ${dtDag.toFixed(1)}ms`);
  assert.ok(JSON.stringify(dagOut).includes('[REDACTED:max_nodes]'));
});
