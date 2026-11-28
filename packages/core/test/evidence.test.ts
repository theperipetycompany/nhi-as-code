import test from 'node:test';
import assert from 'node:assert/strict';
import { generateEd25519KeyPair } from '../src/crypto.ts';
import { RawSecretDetectedError } from '../src/secret-guard.ts';
import { evaluatePolicies } from '../src/scoring.ts';
import {
  buildDrataCustomEvidence,
  buildVantaCustomEvidence,
  generateEvidenceBundle,
  renderEvidenceMarkdown,
  renderTrustBadgeSvg,
  verifyEvidenceBundle,
} from '../src/evidence.ts';
import type { NhiRecord } from '../src/types.ts';

const FIXED_NOW = '2026-11-27T12:00:00.000Z';

test('generateEvidenceBundle signs SOC 2 & ISO 27001 evidence and detects tampering', async () => {
  const kp = await generateEd25519KeyPair('evidence-test');
  const identities: NhiRecord[] = [
    {
      id: 'nhi-oidc-1',
      orgId: 'org-acme',
      provider: 'aws_iam',
      kind: 'aws_oidc_role',
      fingerprintHmac: 'c'.repeat(64),
      displayLabel: 'prod-oidc',
      ownerHandle: 'alice',
      ownerActive: true,
      isStaticKey: false,
      isShortLived: true,
      privilegeLevel: 'write',
      scopes: ['s3:PutObject'],
      createdAt: '2026-11-01T00:00:00.000Z',
      lastUsedAt: '2026-11-26T00:00:00.000Z',
    },
  ];

  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities,
    now: FIXED_NOW,
  });

  const bundle = await generateEvidenceBundle({
    bundleId: 'ev-2026-q4-001',
    orgId: 'org-acme',
    orgName: 'Acme Security Inc.',
    periodStart: '2026-09-01T00:00:00.000Z',
    periodEnd: FIXED_NOW,
    report,
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
  });

  const verification = await verifyEvidenceBundle(bundle, kp.publicKeyJwk);
  assert.equal(verification.valid, true);

  // Verify required SOC 2 (CC6.1-CC6.3) and ISO 27001 (A.5.15-A.5.18) controls exist and pass
  const controlIds = bundle.payload.controls.map((c) => `${c.framework}:${c.controlId}`);
  assert.deepEqual(controlIds, [
    'SOC2_TYPE_II:CC6.1',
    'SOC2_TYPE_II:CC6.2',
    'SOC2_TYPE_II:CC6.3',
    'ISO_27001_2022:A.5.15',
    'ISO_27001_2022:A.5.16',
    'ISO_27001_2022:A.5.17',
    'ISO_27001_2022:A.5.18',
  ]);
  assert.ok(bundle.payload.controls.every((c) => c.status === 'pass'));

  // Tampering fails verification
  const tampered = {
    ...bundle,
    payload: {
      ...bundle.payload,
      orgName: 'Tampered Corp',
    },
  };
  const tamperedCheck = await verifyEvidenceBundle(tampered, kp.publicKeyJwk);
  assert.equal(tamperedCheck.valid, false);

  // Deterministic Markdown, Vanta, and Drata exports
  const md1 = renderEvidenceMarkdown(bundle);
  const md2 = renderEvidenceMarkdown(bundle);
  assert.equal(md1, md2);
  assert.ok(md1.includes('SOC2_TYPE_II'));
  assert.ok(md1.includes('ISO_27001_2022'));
  assert.ok(md1.includes(bundle.digestSha256));

  const vanta = buildVantaCustomEvidence(bundle);
  assert.equal(vanta.passing, true);
  assert.equal(vanta.cryptographicProof.signatureB64Url, bundle.signatureB64Url);

  const drata = buildDrataCustomEvidence(bundle);
  assert.equal(drata.complianceStatus, 'COMPLIANT');
  assert.equal(drata.attestationDigestSha256, bundle.digestSha256);

  // HIGH-3 regression: Forged top-level envelope metadata MUST fail verification
  const forgedEnvelope = {
    ...bundle,
    orgName: 'Victim Corp',
    orgId: 'org-victim',
    periodEnd: '2027-12-31T00:00:00.000Z',
  };
  const forgedCheck = await verifyEvidenceBundle(forgedEnvelope, kp.publicKeyJwk);
  assert.equal(forgedCheck.valid, false);
  assert.match(forgedCheck.reason ?? '', /Envelope metadata mismatch/);

  // Renderers source from signed payload, never forged envelope
  const forgedMd = renderEvidenceMarkdown(forgedEnvelope);
  assert.equal(forgedMd.includes('Victim Corp'), false);
  assert.ok(forgedMd.includes('Acme Security Inc.'));
  assert.equal(buildVantaCustomEvidence(forgedEnvelope).resourceName, 'nhi-as-code:org-acme');
  assert.equal(buildDrataCustomEvidence(forgedEnvelope).tenantOrgId, 'org-acme');

  // CR-10: Tampering bundle.keyId MUST fail verification
  const tamperedKeyId = { ...bundle, keyId: 'TAMPERED-KEY-ID' };
  const keyIdCheck = await verifyEvidenceBundle(tamperedKeyId, kp.publicKeyJwk);
  assert.equal(keyIdCheck.valid, false);
  assert.match(keyIdCheck.reason ?? '', /Envelope metadata mismatch/);

  // CR-10: Cross-context signature confusion (signing an inventory snapshot and wrapping as EvidenceBundle) MUST fail
  const { signCanonicalPayload } = await import('../src/crypto.ts');
  const snapshotPayload = { schemaVersion: 'nhi.snapshot.v1', orgId: 'org-acme', identities: [] };
  const signedSnap = await signCanonicalPayload(snapshotPayload, kp.privateKeyJwk, kp.keyId);
  const forgedCrossContext = {
    schemaVersion: 'nhi.snapshot.v1',
    bundleId: undefined,
    orgId: 'org-acme',
    orgName: undefined,
    generatedAt: undefined,
    periodStart: undefined,
    periodEnd: undefined,
    keyId: kp.keyId,
    digestSha256: signedSnap.digestSha256,
    signatureB64Url: signedSnap.signatureB64Url,
    payload: snapshotPayload,
  };
  const crossCheck = await verifyEvidenceBundle(forgedCrossContext as unknown as typeof bundle, kp.publicKeyJwk);
  assert.equal(crossCheck.valid, false);
  assert.match(crossCheck.reason ?? '', /schemaVersion/);
});

test('CR-44 & L-04 regressions: orgId mismatch, secret in keyId/generatedAt, Markdown link injection', async () => {
  const kp = await generateEd25519KeyPair('evidence-cr44');
  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities: [],
    filesScanned: 1,
    now: FIXED_NOW,
  });

  // orgId mismatch rejected
  await assert.rejects(
    () =>
      generateEvidenceBundle({
        bundleId: 'ev-mismatch',
        orgId: 'org-other',
        orgName: 'Other',
        periodStart: '2026-09-01T00:00:00.000Z',
        periodEnd: FIXED_NOW,
        report,
        privateKeyJwk: kp.privateKeyJwk,
      }),
    RangeError,
  );

  // Raw secret in keyId rejected before signing
  const leaked = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  await assert.rejects(
    () =>
      generateEvidenceBundle({
        bundleId: 'ev-keyid-leak',
        orgId: 'org-acme',
        orgName: 'Acme',
        periodStart: '2026-09-01T00:00:00.000Z',
        periodEnd: FIXED_NOW,
        report,
        privateKeyJwk: kp.privateKeyJwk,
        keyId: leaked,
      }),
    RawSecretDetectedError,
  );

  // L-04: Markdown [link](url) and ![img](url) neutralized in evidence report
  const mdBundle = await generateEvidenceBundle({
    bundleId: 'ev-md-safe',
    orgId: 'org-acme',
    orgName: 'Acme [Phish](https://evil.example) ![track](https://evil.example/p.png)',
    periodStart: '2026-09-01T00:00:00.000Z',
    periodEnd: FIXED_NOW,
    report,
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
  });
  const md = renderEvidenceMarkdown(mdBundle);
  assert.equal(md.includes('[Phish](https://evil.example)'), false);
  assert.equal(md.includes('![track](https://evil.example/p.png)'), false);
});

test('generateEvidenceBundle hard-rejects payloads containing raw secrets before signing', async () => {
  const kp = await generateEd25519KeyPair('evidence-sec');
  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities: [],
    now: FIXED_NOW,
  });

  const leakedToken = 'sk-ant-' + 'api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-';
  await assert.rejects(
    () =>
      generateEvidenceBundle({
        bundleId: 'ev-leak',
        orgId: 'org-acme',
        orgName: `Acme ${leakedToken}`,
        periodStart: '2026-09-01T00:00:00.000Z',
        periodEnd: FIXED_NOW,
        report,
        privateKeyJwk: kp.privateKeyJwk,
      }),
    RawSecretDetectedError,
  );
});

test('renderTrustBadgeSvg renders verified & monitored variants and blocks SVG XSS injection', () => {
  const verifiedSvg = renderTrustBadgeSvg({
    postureScore: 100,
    grade: 'low',
    zeroStaticKeys: true,
  });
  assert.ok(verifiedSvg.includes('NHI-Verified'));
  assert.ok(verifiedSvg.includes('Zero Static Keys'));
  assert.ok(verifiedSvg.includes('#059669'));

  const monitoredSvg = renderTrustBadgeSvg({
    postureScore: 74,
    grade: 'medium',
    zeroStaticKeys: false,
  });
  assert.ok(monitoredSvg.includes('NHI-Monitored'));
  assert.ok(monitoredSvg.includes('Score 74/100'));

  // Adversarial XSS injection attempt in custom labels
  const xssSvg = renderTrustBadgeSvg({
    postureScore: 88,
    grade: 'low',
    zeroStaticKeys: false,
    leftLabel: '"><script>alert(1)</script><img onerror="x">',
    rightLabel: 'Score\' onload="alert(2)"\x00\x07<foreignObject>',
  });
  assert.equal(xssSvg.includes('<script>'), false);
  assert.equal(xssSvg.includes('<img'), false);
  assert.equal(xssSvg.includes('<foreignObject>'), false);
  assert.equal(xssSvg.includes('onload="alert'), false);
  assert.equal(xssSvg.includes('\x00'), false);
  assert.ok(xssSvg.includes('&lt;script&gt;'));

  // MEDIUM-2 regression: unexpected runtime grade fails closed (never emits fill="undefined")
  const badGradeSvg = renderTrustBadgeSvg({
    postureScore: 50,
    grade: 'unexpected_grade' as unknown as 'low',
    zeroStaticKeys: false,
  });
  assert.equal(badGradeSvg.includes('undefined'), false);
  assert.ok(badGradeSvg.includes('#64748b'));
});

test('SEC-22 & SEC-43 regressions: verifyEvidenceBundle digestSha256 type check & renderEvidenceMarkdown enum sanitization', async () => {
  const kp = await generateEd25519KeyPair('evidence-sec22');
  const report = evaluatePolicies({
    orgId: 'org-acme',
    identities: [],
    now: FIXED_NOW,
  });
  const bundle = await generateEvidenceBundle({
    bundleId: 'ev-sec22',
    orgId: 'org-acme',
    orgName: 'Acme Corp',
    periodStart: '2026-09-01T00:00:00.000Z',
    periodEnd: FIXED_NOW,
    report,
    privateKeyJwk: kp.privateKeyJwk,
    keyId: kp.keyId,
  });

  // SEC-22: Non-string digestSha256 (e.g. array of 64 ASCII codes) MUST fail verification
  const asciiArrayDigest = Array.from(bundle.digestSha256, (c) => c.charCodeAt(0));
  const arrayCheck = await verifyEvidenceBundle(
    { ...bundle, digestSha256: asciiArrayDigest as unknown as string },
    kp.publicKeyJwk,
  );
  assert.equal(arrayCheck.valid, false);
  const nonHexCheck = await verifyEvidenceBundle(
    { ...bundle, digestSha256: 'Z'.repeat(64) },
    kp.publicKeyJwk,
  );
  assert.equal(nonHexCheck.valid, false);

  // SEC-43: Unsanitized enum fields in renderEvidenceMarkdown are sanitized
  const dirtyBundle = {
    ...bundle,
    payload: {
      ...bundle.payload,
      report: {
        ...bundle.payload.report,
        grade: 'low<script>alert(1)</script>' as unknown as 'low',
        findings: [
          {
            id: 'f-1',
            ruleId: 'NHI-POL-001',
            category: 'static_credential' as const,
            provider: 'aws_iam|[x](https://evil.test)' as unknown as 'aws_iam',
            severity: 'high<img src=x>' as unknown as 'high',
            resourceId: 'res-1',
            resourceLabel: 'key-1',
            title: 'Test',
            description: 'Desc',
            remediationHint: 'Fix',
            remediationType: 'manual_rotation' as const,
            scoreImpact: 10,
            complianceControls: ['SOC2:CC6.1'],
          },
        ],
      },
      controls: [
        {
          framework: 'SOC2_TYPE_II<svg>' as unknown as 'SOC2_TYPE_II',
          controlId: 'CC6.1',
          controlName: 'Access',
          status: 'fail|[bad](https://evil.test)' as unknown as 'fail',
          summary: 's',
          relatedFindingIds: [],
        },
      ],
    },
  };
  const md = renderEvidenceMarkdown(dirtyBundle);
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('<img'), false);
  assert.equal(md.includes('<svg>'), false);
  assert.equal(md.includes('[x](https://evil.test)'), false);
  assert.equal(md.includes('[bad](https://evil.test)'), false);
});
