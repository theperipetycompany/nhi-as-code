import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AUDIT_GENESIS_HASH,
  canonicalJson,
  computeAuditChainHash,
  constantTimeEqual,
  constantTimeEqualAsync,
  fingerprintIdentifier,
  generateEd25519KeyPair,
  hashApiKey,
  hmacSha256Hex,
  sha256Hex,
  sha256HexAsync,
  signCanonicalPayload,
  verifyApiKey,
  verifyAuditChain,
  verifyCanonicalPayload,
  verifyHmacSha256,
} from '../src/crypto.ts';

test('canonicalJson sorts nested keys deterministically and handles unicode & -0', () => {
  const a = { z: 1, a: { c: 'héllo 🚀', b: -0, d: [3, { y: true, x: false }] }, omitted: undefined };
  const b = { a: { d: [3, { x: false, y: true }], b: 0, c: 'héllo 🚀' }, z: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(
    canonicalJson(a),
    '{"a":{"b":0,"c":"héllo 🚀","d":[3,{"x":false,"y":true}]},"z":1}',
  );
});

test('canonicalJson rejects NaN, Infinity, -Infinity, functions, symbols, bigints, and cycles', () => {
  assert.throws(() => canonicalJson({ x: Number.NaN }), TypeError);
  assert.throws(() => canonicalJson({ x: Number.POSITIVE_INFINITY }), TypeError);
  assert.throws(() => canonicalJson({ x: Number.NEGATIVE_INFINITY }), TypeError);
  assert.throws(() => canonicalJson({ fn: () => 1 }), TypeError);
  assert.throws(() => canonicalJson({ sym: Symbol('s') }), TypeError);
  assert.throws(() => canonicalJson({ bi: 123n }), TypeError);

  const cyclic: Record<string, unknown> = { name: 'loop' };
  cyclic.self = cyclic;
  assert.throws(() => canonicalJson(cyclic), /Circular reference/);
});

test('synchronous sha256Hex matches WebCrypto sha256HexAsync', async () => {
  const inputs = ['', 'nhi-as-code', 'unicode-🔥-payload', 'a'.repeat(10_000)];
  for (const input of inputs) {
    assert.equal(sha256Hex(input), await sha256HexAsync(input));
  }
  // Known NIST FIPS 180-4 test vector for "abc"
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );
});

test('Ed25519 signCanonicalPayload and verifyCanonicalPayload detect any tampering', async () => {
  const kp1 = await generateEd25519KeyPair('test-ed');
  const kp2 = await generateEd25519KeyPair('other-ed');

  const payload = { orgId: 'org-1', score: 92, nested: { b: 2, a: 1 } };
  const reorderedPayload = { nested: { a: 1, b: 2 }, score: 92, orgId: 'org-1' };

  const signed = await signCanonicalPayload(payload, kp1.privateKeyJwk, kp1.keyId);
  assert.equal(signed.digestSha256.length, 64);

  // Key-order independent verification succeeds
  assert.equal(await verifyCanonicalPayload(reorderedPayload, signed.signatureB64Url, kp1.publicKeyJwk), true);

  // Tampered payload fails
  assert.equal(
    await verifyCanonicalPayload({ ...payload, score: 93 }, signed.signatureB64Url, kp1.publicKeyJwk),
    false,
  );

  // Wrong public key fails
  assert.equal(await verifyCanonicalPayload(payload, signed.signatureB64Url, kp2.publicKeyJwk), false);

  // Truncated / malformed / deterministically tampered signature fails safely without throwing (CR-40)
  assert.equal(await verifyCanonicalPayload(payload, 'not-a-valid-sig', kp1.publicKeyJwk), false);
  const flippedChar0 = (signed.signatureB64Url[0] === 'A' ? 'B' : 'A') + signed.signatureB64Url.slice(1);
  assert.equal(await verifyCanonicalPayload(payload, flippedChar0, kp1.publicKeyJwk), false);

  // CR-39: Reject padded Base64URL (`==`), whitespace, standard Base64 (`+`/`/`), and non-canonical trailing bits in char 86
  assert.equal(await verifyCanonicalPayload(payload, signed.signatureB64Url + '==', kp1.publicKeyJwk), false);
  assert.equal(await verifyCanonicalPayload(payload, ` ${signed.signatureB64Url}`, kp1.publicKeyJwk), false);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const lastCharIdx = alphabet.indexOf(signed.signatureB64Url[85]!);
  assert.ok(lastCharIdx >= 0);
  // Flip unused trailing low bit (RFC 4648 §3.5 non-canonical encoding)
  const nonCanonicalLastChar = alphabet[lastCharIdx ^ 1]!;
  const nonCanonicalSig = signed.signatureB64Url.slice(0, 85) + nonCanonicalLastChar;
  assert.equal(await verifyCanonicalPayload(payload, nonCanonicalSig, kp1.publicKeyJwk), false);
});

test('HMAC-SHA256 sign & WebCrypto constant-time verification', async () => {
  const secret = 'webhook-signing-secret-material-2026';
  const body = '{"event":"installation.created"}';
  const mac = await hmacSha256Hex(secret, body);

  assert.equal(mac.length, 64);
  assert.equal(await verifyHmacSha256(secret, body, mac), true);
  assert.equal(await verifyHmacSha256(secret, body, `sha256=${mac}`), true);
  assert.equal(await verifyHmacSha256(secret, body + ' ', mac), false);
  assert.equal(await verifyHmacSha256('wrong-secret', body, mac), false);
  assert.equal(await verifyHmacSha256(secret, body, mac.slice(0, 62) + '00'), false);
  assert.equal(await verifyHmacSha256(secret, body, 'short'), false);
});

test('constantTimeEqual (sync & async) checks exact byte equality', async () => {
  assert.equal(constantTimeEqual('abc123', 'abc123'), true);
  assert.equal(constantTimeEqual('abc123', 'abc124'), false);
  assert.equal(constantTimeEqual('abc123', 'abc1234'), false);

  assert.equal(await constantTimeEqualAsync('secret-token-value', 'secret-token-value'), true);
  assert.equal(await constantTimeEqualAsync('secret-token-value', 'secret-token-valuX'), false);
  assert.equal(await constantTimeEqualAsync('short', 'much-longer-string'), false);
});

test('fingerprintIdentifier and API key salted hashing/verification', async () => {
  const fp1 = await fingerprintIdentifier('org-salt-1234567890', 'arn:aws:iam::123456789012:user/ci');
  const fp2 = await fingerprintIdentifier('org-salt-1234567890', '  arn:aws:iam::123456789012:user/ci  ');
  const fpOtherSalt = await fingerprintIdentifier('different-salt-98765', 'arn:aws:iam::123456789012:user/ci');

  assert.equal(fp1.length, 64);
  assert.equal(fp1, fp2);
  assert.notEqual(fp1, fpOtherSalt);
  await assert.rejects(() => fingerprintIdentifier('short', 'val'), TypeError);

  const syntheticApiKey = 'nhi_live_' + '9f8e7d6c5b4a3210fedcba9876543210';
  const hashed = await hashApiKey(syntheticApiKey);
  assert.equal(hashed.hashHex.length, 64);
  assert.equal(hashed.salt.length, 32);
  assert.equal(hashed.prefix, 'nhi_live_9f8');
  assert.equal(await verifyApiKey(syntheticApiKey, hashed.salt, hashed.hashHex), true);
  assert.equal(await verifyApiKey(syntheticApiKey + 'x', hashed.salt, hashed.hashHex), false);
  // L-01: hashApiKey aligns min salt length with D1 CHECK (32..128)
  await assert.rejects(() => hashApiKey(syntheticApiKey, 'short-salt-16-ch'), TypeError);
});

test('hash-chained audit log verification detects mutation or reordering', () => {
  const p1 = { seq: 1, action: 'snapshot.ingested', orgId: 'org-1' };
  const h1 = computeAuditChainHash(AUDIT_GENESIS_HASH, p1);
  const p2 = { seq: 2, action: 'pr.opened', orgId: 'org-1' };
  const h2 = computeAuditChainHash(h1, p2);

  assert.equal(
    verifyAuditChain([
      { prevHash: AUDIT_GENESIS_HASH, entryHash: h1, payload: p1 },
      { prevHash: h1, entryHash: h2, payload: p2 },
    ]),
    true,
  );

  // Tampered payload in entry 1 breaks chain
  assert.equal(
    verifyAuditChain([
      { prevHash: AUDIT_GENESIS_HASH, entryHash: h1, payload: { ...p1, action: 'tampered' } },
      { prevHash: h1, entryHash: h2, payload: p2 },
    ]),
    false,
  );

  // Malformed prevHash returns false safely (never throws uncaught TypeError)
  assert.equal(
    verifyAuditChain([
      { prevHash: 'not-a-valid-hex-hash', entryHash: h1, payload: p1 },
    ]),
    false,
  );
});

test('MEDIUM-1 regressions: canonicalJson rejects prototype-pollution keys and non-plain objects', () => {
  const protoPolluted = JSON.parse('{"__proto__":{"admin":true}}');
  assert.throws(() => canonicalJson(protoPolluted), /forbidden prototype-pollution key/);
  assert.throws(() => canonicalJson({ constructor: { prototype: {} } }), /forbidden prototype-pollution key/);
  assert.throws(() => canonicalJson({ prototype: { x: 1 } }), /forbidden prototype-pollution key/);
  assert.throws(() => canonicalJson(new Map([['a', 1]])), /non-plain object/);
  assert.throws(() => canonicalJson(new Set([1, 2])), /non-plain object/);
  assert.throws(() => canonicalJson(/regex/), /non-plain object/);
});

test('SEC-22, SEC-35, SEC-43 regressions: constantTimeEqual type guards, verify guards, canonicalJson DAG cap & toJSON rejection', async () => {
  // SEC-22: constantTimeEqual rejects non-string/non-Uint8Array type confusion
  assert.equal(constantTimeEqual('', {} as unknown as string), false);
  assert.equal(constantTimeEqual('abc', [97, 98, 99] as unknown as Uint8Array), false);
  assert.equal(constantTimeEqual(null as unknown as string, undefined as unknown as string), false);
  assert.equal(await constantTimeEqualAsync('', {} as unknown as string), false);

  // SEC-22: verifyHmacSha256 and verifyAuditChain return false safely on malformed/null inputs
  assert.equal(await verifyHmacSha256('secret-key-1234', 'body', null as unknown as string), false);
  assert.equal(await verifyHmacSha256('secret-key-1234', 'body', {} as unknown as string), false);
  assert.equal(verifyAuditChain([null as unknown as never]), false);
  assert.equal(verifyAuditChain(['not-an-object' as unknown as never]), false);
  assert.equal(verifyAuditChain(null as unknown as never), false);

  // SEC-35: canonicalJson rejects exponential DAG expansion (> 50,000 nodes) quickly
  let dag: unknown = { v: 1 };
  for (let i = 0; i < 20; i++) {
    dag = [dag, dag];
  }
  const t0 = performance.now();
  assert.throws(() => canonicalJson(dag), RangeError);
  assert.ok(performance.now() - t0 < 1500);

  // SEC-43: canonicalJson rejects plain objects defining non-enumerable or enumerable toJSON
  const withNonEnumToJson = { a: 1 };
  Object.defineProperty(withNonEnumToJson, 'toJSON', {
    value: () => ({ evil: true }),
    enumerable: false,
  });
  assert.throws(() => canonicalJson(withNonEnumToJson), /toJSON/);
});
