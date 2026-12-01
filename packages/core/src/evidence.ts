/**
 * Ed25519-Signed SOC 2 Type II (CC6.1, CC6.2, CC6.3) & ISO 27001:2022 (A.5.15-A.5.18)
 * Evidence Bundle Generator, Vanta/Drata Exporters, and XSS-Safe SVG Trust Badge.
 *
 * SECURITY INVARIANTS:
 * 1. `assertZeroRawSecrets` runs on the full constructed `payload` + `keyId` BEFORE signing (CR-44).
 * 2. `keyId` is embedded inside the signed `EvidencePayload` and verified against envelope `bundle.keyId`
 *    alongside strict `schemaVersion === SCHEMA_VERSIONS.evidenceBundle` domain separation (CR-10).
 * 3. Markdown output uses shared `sanitizeMarkdownInline` neutralizing HTML tags, backticks,
 *    and `[link](url)`/`![img](url)` injection (L-04).
 * 4. SVG trust badges escape all XML special characters, strip control characters,
 *    clamp label lengths, fail closed on unexpected grades, and emit zero scripts or handlers.
 */

import {
  assertZeroRawSecrets,
  canonicalJson,
  constantTimeEqual,
  sha256Hex,
  signCanonicalPayload,
  verifyCanonicalPayload,
} from './crypto.ts';
import { sanitizeMarkdownInline } from './security-utils.ts';
import { SCHEMA_VERSIONS } from './types.ts';
import type {
  AgenticCiAttestation,
  BlastRadiusReport,
  ComplianceControlAssessment,
  ControlStatus,
  DrataCustomEvidencePayload,
  EvidenceBundle,
  EvidencePayload,
  RiskGrade,
  VantaCustomEvidencePayload,
} from './types.ts';

export interface EvidenceBundleInput {
  readonly bundleId: string;
  readonly orgId: string;
  readonly orgName: string;
  readonly periodStart: string;
  readonly periodEnd: string;
  readonly report: BlastRadiusReport;
  readonly privateKeyJwk: JsonWebKey;
  readonly keyId?: string;
  readonly snapshotDigestSha256?: string;
  readonly agenticCiAttestation?: AgenticCiAttestation;
  readonly generatedAt?: string;
}

interface ControlSpec {
  readonly framework: 'SOC2_TYPE_II' | 'ISO_27001_2022';
  readonly controlId: string;
  readonly controlName: string;
  readonly tag: string;
}

const COMPLIANCE_CONTROLS: readonly ControlSpec[] = [
  {
    framework: 'SOC2_TYPE_II',
    controlId: 'CC6.1',
    controlName: 'Logical Access Security Software, Infrastructure, and Architectures',
    tag: 'SOC2:CC6.1',
  },
  {
    framework: 'SOC2_TYPE_II',
    controlId: 'CC6.2',
    controlName: 'Prior to Issuing System Credentials and Granting Access / Timely Revocation',
    tag: 'SOC2:CC6.2',
  },
  {
    framework: 'SOC2_TYPE_II',
    controlId: 'CC6.3',
    controlName: 'Role-Based Access and Least-Privilege Authorization',
    tag: 'SOC2:CC6.3',
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'A.5.15',
    controlName: 'Access Control',
    tag: 'ISO27001:A.5.15',
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'A.5.16',
    controlName: 'Identity Management',
    tag: 'ISO27001:A.5.16',
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'A.5.17',
    controlName: 'Authentication Information',
    tag: 'ISO27001:A.5.17',
  },
  {
    framework: 'ISO_27001_2022',
    controlId: 'A.5.18',
    controlName: 'Access Rights',
    tag: 'ISO27001:A.5.18',
  },
] as const;

export function assessComplianceControls(
  report: BlastRadiusReport,
): ComplianceControlAssessment[] {
  return COMPLIANCE_CONTROLS.map((spec) => {
    const related = report.findings.filter((f) => f.complianceControls.includes(spec.tag));
    const hasCriticalOrHigh = related.some((f) => f.severity === 'critical' || f.severity === 'high');
    const hasMediumOrLow = related.some((f) => f.severity === 'medium' || f.severity === 'low');

    let status: ControlStatus = 'pass';
    let summary = 'All automated NHI governance checks passed for this control.';
    if (hasCriticalOrHigh) {
      status = 'fail';
      summary = `${related.length} open finding(s) including critical/high severity NHI risks affecting ${spec.controlId}.`;
    } else if (hasMediumOrLow) {
      status = 'warning';
      summary = `${related.length} medium/low severity NHI hygiene finding(s) noted for ${spec.controlId}.`;
    }

    return {
      framework: spec.framework,
      controlId: spec.controlId,
      controlName: spec.controlName,
      status,
      summary,
      relatedFindingIds: related.map((f) => f.id),
    };
  });
}

/**
 * Generates an Ed25519-signed SOC 2 Type II + ISO 27001:2022 evidence bundle.
 * - Asserts `input.orgId === input.report.orgId` (CR-44).
 * - Embeds `keyId` inside the signed `EvidencePayload` (CR-10).
 * - Hard-rejects (`RawSecretDetectedError`, HTTP 422) if any raw secret appears anywhere in `payload` or `keyId`.
 */
export async function generateEvidenceBundle(
  input: EvidenceBundleInput,
): Promise<EvidenceBundle> {
  if (input.orgId !== input.report.orgId) {
    throw new RangeError(
      `generateEvidenceBundle orgId mismatch: input.orgId ("${input.orgId}") !== report.orgId ("${input.report.orgId}")`,
    );
  }

  const keyId = input.keyId ?? 'nhi-as-code-v1';
  const generatedAt = input.generatedAt ?? input.report.generatedAt;
  const controls = assessComplianceControls(input.report);

  const payload: EvidencePayload = {
    schemaVersion: SCHEMA_VERSIONS.evidenceBundle,
    bundleId: input.bundleId,
    orgId: input.orgId,
    orgName: input.orgName,
    generatedAt,
    periodStart: input.periodStart,
    periodEnd: input.periodEnd,
    keyId,
    ...(input.snapshotDigestSha256 ? { snapshotDigestSha256: input.snapshotDigestSha256 } : {}),
    report: input.report,
    controls,
    ...(input.agenticCiAttestation ? { agenticCiAttestation: input.agenticCiAttestation } : {}),
    zeroSecretAttestation: {
      rawSecretsStored: false,
      firewallVerified: true,
      canonicalization: 'RFC-8785-JCS',
      signatureAlgorithm: 'Ed25519',
    },
  };

  // Scan constructed payload + keyId (excludes privateKeyJwk) BEFORE signing (CR-44)
  assertZeroRawSecrets({ keyId, payload }, 'generateEvidenceBundle');

  const signed = await signCanonicalPayload(payload, input.privateKeyJwk, keyId);

  return {
    schemaVersion: SCHEMA_VERSIONS.evidenceBundle,
    bundleId: input.bundleId,
    orgId: input.orgId,
    orgName: input.orgName,
    generatedAt,
    periodStart: input.periodStart,
    periodEnd: input.periodEnd,
    keyId: signed.keyId,
    digestSha256: signed.digestSha256,
    signatureB64Url: signed.signatureB64Url,
    payload,
  };
}

export interface EvidenceVerificationResult {
  readonly valid: boolean;
  readonly reason?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Verifies:
 * 1. Strict domain separation: `payload.schemaVersion === SCHEMA_VERSIONS.evidenceBundle` (CR-10).
 * 2. All required payload fields exist and have valid types (`bundleId`, `orgId`, `orgName`, `keyId`, `report`, `controls`).
 * 3. Every envelope metadata field (including `keyId`) matches the signed `bundle.payload`.
 * 4. Canonical SHA-256 digest matches `bundle.digestSha256`.
 * 5. Canonical unpadded Ed25519 signature verifies against `publicKeyJwk`.
 */
export async function verifyEvidenceBundle(
  bundle: EvidenceBundle,
  publicKeyJwk: JsonWebKey,
): Promise<EvidenceVerificationResult> {
  try {
    if (!isPlainObject(bundle) || !isPlainObject(bundle.payload)) {
      return { valid: false, reason: 'Invalid evidence bundle or payload structure' };
    }

    const p = bundle.payload;

    // Strict schema domain separation prevents cross-context snapshot-as-evidence forgery (CR-10)
    if (p.schemaVersion !== SCHEMA_VERSIONS.evidenceBundle) {
      return {
        valid: false,
        reason: `Invalid evidence payload schemaVersion (expected "${SCHEMA_VERSIONS.evidenceBundle}")`,
      };
    }

    if (
      !isNonEmptyString(p.bundleId) ||
      !isNonEmptyString(p.orgId) ||
      !isNonEmptyString(p.orgName) ||
      !isNonEmptyString(p.generatedAt) ||
      !isNonEmptyString(p.periodStart) ||
      !isNonEmptyString(p.periodEnd) ||
      !isNonEmptyString(p.keyId) ||
      !isPlainObject(p.report) ||
      !Array.isArray(p.controls)
    ) {
      return { valid: false, reason: 'Evidence payload missing required signed fields' };
    }

    if (
      bundle.schemaVersion !== p.schemaVersion ||
      bundle.bundleId !== p.bundleId ||
      bundle.orgId !== p.orgId ||
      bundle.orgName !== p.orgName ||
      bundle.generatedAt !== p.generatedAt ||
      bundle.periodStart !== p.periodStart ||
      bundle.periodEnd !== p.periodEnd ||
      bundle.keyId !== p.keyId
    ) {
      return { valid: false, reason: 'Envelope metadata mismatch with signed payload' };
    }

    if (p.report.orgId !== p.orgId) {
      return { valid: false, reason: 'Evidence payload orgId does not match embedded report orgId' };
    }

    if (typeof bundle.digestSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(bundle.digestSha256)) {
      return { valid: false, reason: 'Invalid evidence bundle digestSha256 format' };
    }

    const recomputedDigest = sha256Hex(canonicalJson(bundle.payload));
    if (!constantTimeEqual(recomputedDigest, bundle.digestSha256)) {
      return { valid: false, reason: 'Canonical payload digest mismatch (payload modified)' };
    }
    const sigValid = await verifyCanonicalPayload(
      bundle.payload,
      bundle.signatureB64Url,
      publicKeyJwk,
    );
    if (!sigValid) {
      return { valid: false, reason: 'Ed25519 signature verification failed' };
    }
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'Verification error',
    };
  }
}

/**
 * Renders a deterministic Markdown audit evidence report from a signed EvidenceBundle.
 * Sources all metadata from the signed `bundle.payload` and sanitizes untrusted text
 * against Markdown/HTML/link injection.
 */
export function renderEvidenceMarkdown(bundle: EvidenceBundle): string {
  const { payload } = bundle;
  const { report, controls } = payload;

  const lines: string[] = [
    `# NHI-as-Code Compliance Evidence Report — ${sanitizeMarkdownInline(payload.orgName)}`,
    '',
    `- **Bundle ID**: \`${sanitizeMarkdownInline(payload.bundleId)}\``,
    `- **Organization ID**: \`${sanitizeMarkdownInline(payload.orgId)}\``,
    `- **Audit Period**: \`${sanitizeMarkdownInline(payload.periodStart)}\` to \`${sanitizeMarkdownInline(payload.periodEnd)}\``,
    `- **Generated At**: \`${sanitizeMarkdownInline(payload.generatedAt)}\``,
    `- **Signing Key ID**: \`${sanitizeMarkdownInline(payload.keyId)}\``,
    `- **Canonical SHA-256 Digest**: \`${sanitizeMarkdownInline(bundle.digestSha256)}\``,
    `- **Ed25519 Signature (Base64URL)**: \`${sanitizeMarkdownInline(bundle.signatureB64Url)}\``,
    '- **Zero-Secret Attestation**: Verified (zero raw credentials stored or transmitted)',
    '',
    '## Executive Posture Summary',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Posture Score | **${report.postureScore}/100** |`,
    `| GhostAction Blast-Radius Score | **${report.blastRadiusScore}/100** (${sanitizeMarkdownInline(String(report.grade)).toUpperCase()}) |`,
    `| Zero Static Keys | ${report.zeroStaticKeys ? 'YES' : 'NO'} |`,
    `| Total Monitored NHIs | ${report.totalIdentities} |`,
    `| Static Long-Lived Keys | ${report.staticKeyCount} |`,
    `| Short-Lived / OIDC Identities | ${report.shortLivedCount} |`,
    `| Orphaned / Offboarded Identities | ${report.orphanedCount} |`,
    `| Unpinned GitHub Actions | ${report.unpinnedActionCount} |`,
    `| GhostAction Chain Detected | ${report.ghostActionChainDetected ? 'YES (CRITICAL)' : 'NO'} |`,
    '',
    '## SOC 2 Type II & ISO 27001:2022 Control Mapping',
    '',
    '| Framework | Control | Name | Status | Findings |',
    '| --- | --- | --- | --- | --- |',
  ];

  for (const ctrl of controls) {
    lines.push(
      `| ${sanitizeMarkdownInline(String(ctrl.framework))} | \`${sanitizeMarkdownInline(ctrl.controlId)}\` | ${sanitizeMarkdownInline(ctrl.controlName)} | **${sanitizeMarkdownInline(String(ctrl.status)).toUpperCase()}** | ${ctrl.relatedFindingIds.length} |`,
    );
  }

  if (payload.agenticCiAttestation) {
    const att = payload.agenticCiAttestation;
    lines.push(
      '',
      '## Agentic CI Security Attestation (Runtime Canary / Taint / Egress Oracles)',
      '',
      `- **Detonation Run ID**: \`${sanitizeMarkdownInline(att.runId)}\``,
      `- **Zero-Secret Preflight Verified**: ${att.preflightZeroSecretsVerified ? 'YES' : 'NO'}`,
      `- **AI Coding Actions Detected**: ${att.aiActionsDetected}`,
      `- **Oracles Evaluated**: ${att.oraclesEvaluated.map((o) => `\`${sanitizeMarkdownInline(o)}\``).join(', ')}`,
      `- **Probes Passed / Failed**: ${att.probesPassed} passed / ${att.probesFailed} failed (${att.probesTotal} total)`,
    );
  }

  lines.push('', '## Open Findings', '');
  if (report.findings.length === 0) {
    lines.push('Zero open NHI or CI supply-chain findings for this audit period.');
  } else {
    lines.push('| Severity | Rule | Provider | Resource | Title |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      const safeTitle = sanitizeMarkdownInline(f.title);
      const safeRes = sanitizeMarkdownInline(f.resourceLabel);
      const safeSeverity = sanitizeMarkdownInline(String(f.severity)).toUpperCase();
      const safeProvider = sanitizeMarkdownInline(String(f.provider));
      lines.push(`| ${safeSeverity} | \`${sanitizeMarkdownInline(f.ruleId)}\` | \`${safeProvider}\` | \`${safeRes}\` | ${safeTitle} |`);
    }
  }

  return lines.join('\n') + '\n';
}

/**
 * Generates a structured Vanta Custom Evidence JSON payload from a signed EvidenceBundle
 * (sourcing identity, keyId & period fields directly from the signed `bundle.payload`).
 */
export function buildVantaCustomEvidence(bundle: EvidenceBundle): VantaCustomEvidencePayload {
  const { payload } = bundle;
  const { report, controls } = payload;
  const passing = controls.every((c) => c.status !== 'fail');

  return {
    schemaVersion: SCHEMA_VERSIONS.vantaEvidence,
    externalId: payload.bundleId,
    resourceName: `nhi-as-code:${payload.orgId}`,
    frameworkMappings: controls.map((c) => `${c.framework}:${c.controlId}`),
    collectedAt: payload.generatedAt,
    passing,
    summary: passing
      ? `NHI posture verified (${report.postureScore}/100, grade ${report.grade}, ${report.staticKeyCount} static keys).`
      : `NHI governance attention required (${report.postureScore}/100, grade ${report.grade}, ${report.severityCounts.critical} critical / ${report.severityCounts.high} high findings).`,
    cryptographicProof: {
      algorithm: 'Ed25519',
      keyId: payload.keyId,
      digestSha256: bundle.digestSha256,
      signatureB64Url: bundle.signatureB64Url,
    },
    metrics: {
      blastRadiusScore: report.blastRadiusScore,
      postureScore: report.postureScore,
      grade: report.grade,
      totalIdentities: report.totalIdentities,
      staticKeyCount: report.staticKeyCount,
      orphanedCount: report.orphanedCount,
      unpinnedActionCount: report.unpinnedActionCount,
    },
    controls,
  };
}

/**
 * Generates a structured Drata Custom Evidence JSON payload from a signed EvidenceBundle
 * (sourcing identity, keyId & timestamp fields directly from the signed `bundle.payload`).
 */
export function buildDrataCustomEvidence(bundle: EvidenceBundle): DrataCustomEvidencePayload {
  const { payload } = bundle;
  const { report, controls } = payload;
  const hasFail = controls.some((c) => c.status === 'fail');
  const hasWarn = controls.some((c) => c.status === 'warning');
  const complianceStatus = hasFail
    ? 'NON_COMPLIANT'
    : hasWarn
      ? 'NEEDS_ATTENTION'
      : 'COMPLIANT';

  return {
    schemaVersion: SCHEMA_VERSIONS.drataEvidence,
    evidenceId: payload.bundleId,
    tenantOrgId: payload.orgId,
    controlCodes: controls.map((c) => c.controlId),
    complianceStatus,
    timestamp: payload.generatedAt,
    attestationDigestSha256: bundle.digestSha256,
    signatureB64Url: bundle.signatureB64Url,
    keyId: payload.keyId,
    reportSummary: {
      blastRadiusScore: report.blastRadiusScore,
      postureScore: report.postureScore,
      grade: report.grade,
      zeroStaticKeys: report.zeroStaticKeys,
      openCriticalFindings: report.severityCounts.critical,
      openHighFindings: report.severityCounts.high,
    },
    findings: report.findings,
  };
}

// ---------------------------------------------------------------------------
// XSS-Safe SVG Trust Badge Renderer
// ---------------------------------------------------------------------------

/**
 * Strict XML/SVG character escaper. Strips ASCII control chars (0x00-0x1F, 0x7F)
 * and escapes `&`, `<`, `>`, `"`, `'`.
 */
export function escapeXml(text: string): string {
  const sanitized = String(text).replace(/[\u0000-\u001F\u007F]/g, '');
  return sanitized
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface TrustBadgeInput {
  readonly postureScore?: number;
  readonly grade?: RiskGrade | 'unmonitored';
  readonly zeroStaticKeys?: boolean;
  readonly leftLabel?: string;
  readonly rightLabel?: string;
}

function clampLabel(text: string, maxLen = 48): string {
  const cleaned = text.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

function estimateTextWidth(text: string, bold = false): number {
  let width = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? '';
    if ('ilIj1|.,:!;\'"'.includes(ch)) width += 4.3;
    else if ('frt()[]'.includes(ch)) width += 5.0;
    else if ('mwMW@%'.includes(ch)) width += 10.4;
    else if (ch >= 'A' && ch <= 'Z') width += 8.2;
    else width += 7.2;
  }
  return Math.ceil(bold ? width * 1.08 : width);
}

/**
 * Renders an XSS-safe, self-contained SVG Trust Badge for README embeds & trust portals.
 * - Verified zero-static-key posture: `NHI-Verified | Zero Static Keys`
 * - Monitored posture: `NHI-Monitored | Score XX/100`
 * - Unmonitored: `NHI-as-Code | Unmonitored`
 */
export function renderTrustBadgeSvg(input: TrustBadgeInput): string {
  const grade = input.grade ?? 'unmonitored';
  const rawScore = Number.isFinite(input.postureScore) ? Math.max(0, Math.min(100, Math.round(input.postureScore!))) : 0;
  const isVerifiedZeroStatic = Boolean(input.zeroStaticKeys) && grade === 'low';

  let defaultLeft: string;
  let defaultRight: string;
  let rightColor: string;
  let dotColor: string;

  if (grade === 'unmonitored') {
    defaultLeft = 'NHI-as-Code';
    defaultRight = 'Unmonitored';
    rightColor = '#64748b';
    dotColor = '#cbd5e1';
  } else if (isVerifiedZeroStatic) {
    defaultLeft = 'NHI-Verified';
    defaultRight = 'Zero Static Keys';
    rightColor = '#059669';
    dotColor = '#a7f3d0';
  } else {
    defaultLeft = 'NHI-Monitored';
    defaultRight = `Score ${rawScore}/100`;
    switch (grade) {
      case 'low':
        rightColor = '#059669';
        dotColor = '#a7f3d0';
        break;
      case 'medium':
        rightColor = '#d97706';
        dotColor = '#fde68a';
        break;
      case 'high':
        rightColor = '#ea580c';
        dotColor = '#fed7aa';
        break;
      case 'critical':
        rightColor = '#dc2626';
        dotColor = '#fecaca';
        break;
      default:
        defaultLeft = 'NHI-as-Code';
        defaultRight = 'Unmonitored';
        rightColor = '#64748b';
        dotColor = '#cbd5e1';
        break;
    }
  }

  const leftText = clampLabel(input.leftLabel ?? defaultLeft) || defaultLeft;
  const rightText = clampLabel(input.rightLabel ?? defaultRight) || defaultRight;

  const escapedLeft = escapeXml(leftText);
  const escapedRight = escapeXml(rightText);
  const ariaLabel = escapeXml(`${leftText}: ${rightText}`);

  const leftPadding = 16;
  const dotRadius = 3;
  const dotLeftOffset = 10;
  const dotToTextGap = 6;
  const rightTrailingPadding = 10;

  const leftWidth = Math.max(76, estimateTextWidth(leftText, false) + leftPadding);
  const rightTextOffset = dotLeftOffset + dotRadius + dotToTextGap;
  const rightWidth = Math.max(88, rightTextOffset + estimateTextWidth(rightText, true) + rightTrailingPadding);
  const totalWidth = leftWidth + rightWidth;

  const leftCenterX = Math.round(leftWidth / 2);
  const dotX = leftWidth + dotLeftOffset;
  const rightTextStartX = leftWidth + rightTextOffset;

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${ariaLabel}">`,
    `  <title>${ariaLabel}</title>`,
    '  <linearGradient id="s" x2="0" y2="100%">',
    '    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>',
    '    <stop offset="1" stop-opacity=".12"/>',
    '  </linearGradient>',
    '  <clipPath id="r">',
    `    <rect width="${totalWidth}" height="20" rx="3" fill="#fff"/>`,
    '  </clipPath>',
    '  <g clip-path="url(#r)">',
    `    <rect width="${leftWidth}" height="20" fill="#0f172a"/>`,
    `    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${rightColor}"/>`,
    `    <rect width="${totalWidth}" height="20" fill="url(#s)"/>`,
    '  </g>',
    `  <circle cx="${dotX}" cy="10" r="${dotRadius}" fill="${dotColor}"/>`,
    '  <g fill="#fff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">',
    `    <text aria-hidden="true" text-anchor="middle" x="${leftCenterX}" y="15" fill="#010101" fill-opacity=".3">${escapedLeft}</text>`,
    `    <text text-anchor="middle" x="${leftCenterX}" y="14" fill="#f8fafc">${escapedLeft}</text>`,
    `    <text aria-hidden="true" text-anchor="start" x="${rightTextStartX}" y="15" fill="#010101" fill-opacity=".3" font-weight="600">${escapedRight}</text>`,
    `    <text text-anchor="start" x="${rightTextStartX}" y="14" fill="#ffffff" font-weight="600">${escapedRight}</text>`,
    '  </g>',
    '</svg>',
  ].join('\n');
}
