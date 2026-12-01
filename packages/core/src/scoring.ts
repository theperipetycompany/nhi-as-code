/**
 * Deterministic GhostAction Blast-Radius Scorer & NHI Policy Engine.
 *
 * Evaluates Non-Human Identity metadata + CI/IaC static workflow findings against
 * configurable enterprise governance policies to produce:
 * - `blastRadiusScore` (0-100, higher = greater blast radius / risk)
 * - `postureScore` (0-100 = `100 - blastRadiusScore`, higher = stronger posture)
 * - `grade` (`low` | `medium` | `high` | `critical`, with a minimum `'high'` floor when any critical finding exists)
 * - `zeroStaticKeys` (requires actual scanned coverage AND zero active static keys / CI static secrets)
 * - Deterministic compliance-mapped `PolicyFinding[]`
 */

import {
  ALL_PROVIDERS,
  DEFAULT_POLICY_CONFIG,
  SCHEMA_VERSIONS,
} from './types.ts';
import type {
  BlastRadiusReport,
  FindingCategory,
  NhiRecord,
  PolicyConfig,
  PolicyFinding,
  ProviderId,
  ProviderSummary,
  RiskGrade,
  Severity,
  WorkflowFinding,
} from './types.ts';

export interface ScoringInput {
  readonly orgId: string;
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings?: readonly WorkflowFinding[];
  /** Number of repository files statically scanned (used to ensure empty scans never claim zeroStaticKeys). */
  readonly filesScanned?: number;
  readonly policy?: Partial<PolicyConfig>;
  /** Reference timestamp for age/unused calculations (defaults to current UTC time). */
  readonly now?: Date | string;
}

const MS_PER_DAY = 86_400_000;

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function parseTimestampMs(value?: string): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function daysBetween(olderMs: number, newerMs: number): number {
  if (newerMs <= olderMs) return 0;
  return Math.floor((newerMs - olderMs) / MS_PER_DAY);
}

function safePositiveInt(val: unknown, fallback: number, min: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    return fallback;
  }
  return Math.max(min, Math.floor(val));
}

export function resolvePolicyConfig(override?: Partial<PolicyConfig>): PolicyConfig {
  return {
    maxKeyAgeDays: safePositiveInt(override?.maxKeyAgeDays, DEFAULT_POLICY_CONFIG.maxKeyAgeDays, 1),
    maxUnusedDays: safePositiveInt(override?.maxUnusedDays, DEFAULT_POLICY_CONFIG.maxUnusedDays, 1),
    requirePinnedActions: override?.requirePinnedActions ?? DEFAULT_POLICY_CONFIG.requirePinnedActions,
    forbidStaticCloudKeysInCi: override?.forbidStaticCloudKeysInCi ?? DEFAULT_POLICY_CONFIG.forbidStaticCloudKeysInCi,
    forbidWriteAllPermissions: override?.forbidWriteAllPermissions ?? DEFAULT_POLICY_CONFIG.forbidWriteAllPermissions,
    forbidWildcardOidcTrust: override?.forbidWildcardOidcTrust ?? DEFAULT_POLICY_CONFIG.forbidWildcardOidcTrust,
    requireRotationProof: override?.requireRotationProof ?? DEFAULT_POLICY_CONFIG.requireRotationProof,
    maxAdminStaticKeys: safePositiveInt(override?.maxAdminStaticKeys, DEFAULT_POLICY_CONFIG.maxAdminStaticKeys, 0),
    exemptRuleIds: [...(override?.exemptRuleIds ?? DEFAULT_POLICY_CONFIG.exemptRuleIds)],
    offboardedOwners: [...(override?.offboardedOwners ?? DEFAULT_POLICY_CONFIG.offboardedOwners)],
  };
}

export function computeRiskGrade(blastRadiusScore: number, criticalCount = 0): RiskGrade {
  let grade: RiskGrade;
  if (blastRadiusScore >= 75) grade = 'critical';
  else if (blastRadiusScore >= 50) grade = 'high';
  else if (blastRadiusScore >= 25) grade = 'medium';
  else grade = 'low';

  // Minimum grade floor: any open critical finding is at least 'high' risk (CR-45)
  if (criticalCount > 0 && (grade === 'low' || grade === 'medium')) {
    return 'high';
  }
  return grade;
}

function mapWorkflowFindingCategory(ruleId: string): FindingCategory {
  if (ruleId.startsWith('FP-')) {
    return 'agentic_ci_detonation';
  }
  if (
    ruleId === 'NHI-WF-001' ||
    ruleId === 'NHI-WF-003' ||
    ruleId === 'NHI-WF-006' ||
    ruleId === 'NHI-WF-007' ||
    ruleId === 'NHI-DF-001' ||
    ruleId === 'NHI-TF-003'
  ) {
    return 'static_credential';
  }
  if (ruleId === 'NHI-TF-001' || ruleId === 'NHI-TF-002') {
    return 'oidc_misconfiguration';
  }
  if (ruleId === 'NHI-WF-002A' || ruleId === 'NHI-WF-002B') {
    return 'excessive_privilege';
  }
  return 'workflow_supply_chain';
}

function mapWorkflowControls(ruleId: string): readonly string[] {
  if (
    ruleId === 'NHI-WF-001' ||
    ruleId === 'NHI-WF-003' ||
    ruleId === 'NHI-WF-006' ||
    ruleId === 'NHI-WF-007' ||
    ruleId === 'NHI-DF-001' ||
    ruleId === 'NHI-TF-003'
  ) {
    return ['SOC2:CC6.1', 'SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.17'];
  }
  if (ruleId === 'NHI-TF-001' || ruleId === 'NHI-TF-002') {
    return ['SOC2:CC6.1', 'SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.18'];
  }
  return ['SOC2:CC6.1', 'SOC2:CC6.2', 'ISO27001:A.5.15', 'ISO27001:A.5.16'];
}

function workflowFindingWeight(wf: WorkflowFinding): number {
  switch (wf.severity) {
    case 'critical':
      return 18;
    case 'high':
      return 10;
    case 'medium':
      return 5;
    case 'low':
      return 2;
    case 'info':
      return 0;
  }
}

function isCredentialActive(identity: NhiRecord): boolean {
  return (identity.credentialStatus ?? 'active') === 'active';
}

function isOwnerOffboarded(identity: NhiRecord, offboardedSet: ReadonlySet<string>): boolean {
  if (!identity.ownerActive) return true;
  if (identity.ownerHandle && offboardedSet.has(identity.ownerHandle.toLowerCase())) return true;
  if (identity.ownerEmail && offboardedSet.has(identity.ownerEmail.toLowerCase())) return true;
  return false;
}

const STATIC_CREDENTIAL_KINDS = new Set<string>([
  'aws_iam_access_key',
  'google_service_account_key',
  'github_pat_classic',
  'github_pat_fine_grained',
  'github_deploy_key',
  'cloudflare_api_token',
  'stripe_api_key',
  'stripe_restricted_key',
  'stripe_webhook_secret',
  'openai_api_key',
  'anthropic_api_key',
  'ci_workflow_secret_ref',
]);

/**
 * Evaluates all NHI records and workflow findings against the policy configuration
 * and computes a deterministic GhostAction Blast-Radius Report.
 */
export function evaluatePolicies(input: ScoringInput): BlastRadiusReport {
  const policy = resolvePolicyConfig(input.policy);
  const nowDate = input.now instanceof Date ? input.now : input.now ? new Date(input.now) : new Date();
  const nowMs = nowDate.getTime();
  const generatedAt = nowDate.toISOString();

  const exemptSet = new Set(policy.exemptRuleIds);
  const offboardedSet = new Set(policy.offboardedOwners.map((o) => o.trim().toLowerCase()).filter(Boolean));
  const workflowFindings = input.workflowFindings ?? [];
  const filesScanned =
    typeof input.filesScanned === 'number' && Number.isFinite(input.filesScanned)
      ? Math.max(0, Math.floor(input.filesScanned))
      : undefined;

  const findings: PolicyFinding[] = [];
  let staticKeyCount = 0;
  let shortLivedCount = 0;
  let orphanedCount = 0;
  let adminStaticKeys = 0;

  function addPolicyFinding(f: PolicyFinding): void {
    if (exemptSet.has(f.ruleId)) return;
    findings.push(f);
  }

  for (const identity of input.identities) {
    const active = isCredentialActive(identity);
    if (identity.isShortLived) shortLivedCount += 1;

    // Non-active credentials (disabled/expired/archived) are excluded from active static-key
    // and orphaned-owner critical penalties so disabling a key improves posture (CR-21)
    if (!active) {
      continue;
    }

    if (identity.isStaticKey) staticKeyCount += 1;

    const orphaned = isOwnerOffboarded(identity, offboardedSet);
    if (orphaned) orphanedCount += 1;

    const isAdminOrWildcard = identity.privilegeLevel === 'admin' || identity.privilegeLevel === 'wildcard';
    if (identity.isStaticKey && isAdminOrWildcard) {
      adminStaticKeys += 1;
    }

    // Rule 1: Static long-lived cloud, GitHub, SaaS, AI, or CI secret credentials (CR-45)
    if (identity.isStaticKey && !identity.isShortLived && STATIC_CREDENTIAL_KINDS.has(identity.kind)) {
      const isCloudOrAdmin =
        identity.kind === 'aws_iam_access_key' ||
        identity.kind === 'google_service_account_key' ||
        isAdminOrWildcard;
      addPolicyFinding({
        id: `NHI-POL-001:${identity.id}`,
        ruleId: 'NHI-POL-001',
        severity: isCloudOrAdmin ? 'critical' : 'high',
        category: 'static_credential',
        provider: identity.provider,
        resourceId: identity.id,
        resourceLabel: identity.displayLabel,
        title: `Static long-lived ${identity.kind} credential "${identity.displayLabel}"`,
        description: `Identity "${identity.displayLabel}" (${identity.provider}) uses a static non-ephemeral key rather than OIDC or short-lived token minting.`,
        remediationHint:
          identity.provider === 'aws_iam'
            ? 'Migrate to GitHub Actions AWS OIDC federation with a repo-and-branch-pinned IAM trust policy.'
            : identity.provider === 'github'
              ? 'Replace static PAT/deploy key with short-lived GitHub App installation tokens.'
              : 'Rotate key, enforce <=90d expiry, and narrow scopes to least privilege.',
        remediationType:
          identity.provider === 'aws_iam'
            ? 'aws_oidc'
            : identity.provider === 'github'
              ? 'github_app_token'
              : 'manual_rotation',
        scoreImpact: isCloudOrAdmin ? 20 : 12,
        complianceControls: ['SOC2:CC6.1', 'SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.17'],
      });
    }

    // Rule 2: Offboarded or orphaned owner (active credentials only)
    if (orphaned) {
      addPolicyFinding({
        id: `NHI-POL-002:${identity.id}`,
        ruleId: 'NHI-POL-002',
        severity: identity.isStaticKey || isAdminOrWildcard ? 'critical' : 'high',
        category: 'orphaned_identity',
        provider: identity.provider,
        resourceId: identity.id,
        resourceLabel: identity.displayLabel,
        title: `Orphaned / offboarded owner on "${identity.displayLabel}"`,
        description: `NHI "${identity.displayLabel}" (${identity.provider}) belongs to an inactive or offboarded owner (${identity.ownerHandle ?? identity.ownerEmail ?? 'unassigned'}).`,
        remediationHint: 'Generate an offboarding revocation playbook, verify workload dependencies, reassign or revoke immediately.',
        remediationType: 'offboarding_playbook',
        scoreImpact: identity.isStaticKey || isAdminOrWildcard ? 20 : 12,
        complianceControls: ['SOC2:CC6.2', 'SOC2:CC6.3', 'ISO27001:A.5.16', 'ISO27001:A.5.18'],
      });
    }

    // Rule 3: Admin or wildcard privilege level
    if (isAdminOrWildcard) {
      const isWildcard = identity.privilegeLevel === 'wildcard';
      addPolicyFinding({
        id: `NHI-POL-003:${identity.id}`,
        ruleId: 'NHI-POL-003',
        severity: isWildcard || identity.isStaticKey ? 'critical' : 'high',
        category: 'excessive_privilege',
        provider: identity.provider,
        resourceId: identity.id,
        resourceLabel: identity.displayLabel,
        title: `Excessive ${identity.privilegeLevel} privileges on "${identity.displayLabel}"`,
        description: `NHI "${identity.displayLabel}" holds ${identity.privilegeLevel} privileges${identity.scopes.length > 0 ? ` (${identity.scopes.slice(0, 4).join(', ')})` : ''}, maximizing lateral-movement blast radius.`,
        remediationHint: 'Apply least-privilege scoping and split read/deploy roles across dedicated environments.',
        remediationType: identity.provider === 'aws_iam' ? 'aws_oidc' : 'manual_rotation',
        scoreImpact: isWildcard ? 18 : 14,
        complianceControls: ['SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.18'],
      });
    }

    // Rule 4: Stale age exceeding maxKeyAgeDays
    const rotatedOrCreatedMs = parseTimestampMs(identity.lastRotatedAt ?? identity.createdAt);
    if (identity.isStaticKey && rotatedOrCreatedMs !== null) {
      const ageDays = daysBetween(rotatedOrCreatedMs, nowMs);
      if (ageDays > policy.maxKeyAgeDays) {
        addPolicyFinding({
          id: `NHI-POL-004:${identity.id}`,
          ruleId: 'NHI-POL-004',
          severity: ageDays > policy.maxKeyAgeDays * 2 ? 'high' : 'medium',
          category: 'stale_credential',
          provider: identity.provider,
          resourceId: identity.id,
          resourceLabel: identity.displayLabel,
          title: `Stale credential "${identity.displayLabel}" (${ageDays}d > ${policy.maxKeyAgeDays}d policy)`,
          description: `Credential "${identity.displayLabel}" has not been rotated for ${ageDays} days, breaching the ${policy.maxKeyAgeDays}-day rotation policy.`,
          remediationHint: `Rotate "${identity.displayLabel}" or migrate to ephemeral OIDC credentials.`,
          remediationType: identity.provider === 'aws_iam' ? 'aws_oidc' : 'manual_rotation',
          scoreImpact: ageDays > policy.maxKeyAgeDays * 2 ? 12 : 8,
          complianceControls: ['SOC2:CC6.1', 'ISO27001:A.5.17'],
        });
      }
    }

    // Rule 5: Unused exceeding maxUnusedDays
    const lastUsedMs = parseTimestampMs(identity.lastUsedAt);
    const createdMs = parseTimestampMs(identity.createdAt);
    const referenceIdleMs = lastUsedMs ?? createdMs;
    if (referenceIdleMs !== null) {
      const idleDays = daysBetween(referenceIdleMs, nowMs);
      if (idleDays > policy.maxUnusedDays) {
        addPolicyFinding({
          id: `NHI-POL-005:${identity.id}`,
          ruleId: 'NHI-POL-005',
          severity: identity.isStaticKey ? 'high' : 'medium',
          category: 'unused_credential',
          provider: identity.provider,
          resourceId: identity.id,
          resourceLabel: identity.displayLabel,
          title: `Dormant NHI "${identity.displayLabel}" unused for ${idleDays}d (> ${policy.maxUnusedDays}d policy)`,
          description: `Identity "${identity.displayLabel}" has no recorded usage for ${idleDays} days${lastUsedMs === null ? ' (never used since creation)' : ''}.`,
          remediationHint: 'Verify no disaster-recovery dependency exists, then disable and revoke this dormant identity.',
          remediationType: 'offboarding_playbook',
          scoreImpact: identity.isStaticKey ? 10 : 6,
          complianceControls: ['SOC2:CC6.2', 'ISO27001:A.5.16', 'ISO27001:A.5.18'],
        });
      }
    }

    // Rule 6: Missing expiration date on static key
    if (identity.isStaticKey && !identity.expiresAt) {
      addPolicyFinding({
        id: `NHI-POL-006:${identity.id}`,
        ruleId: 'NHI-POL-006',
        severity: 'medium',
        category: 'stale_credential',
        provider: identity.provider,
        resourceId: identity.id,
        resourceLabel: identity.displayLabel,
        title: `Static key "${identity.displayLabel}" has no expiration date`,
        description: 'Non-expiring static credentials remain valid indefinitely if leaked or forgotten.',
        remediationHint: 'Set an explicit <=90-day expiration date or replace with OIDC short-lived tokens.',
        remediationType: 'manual_rotation',
        scoreImpact: 5,
        complianceControls: ['SOC2:CC6.1', 'ISO27001:A.5.17'],
      });
    }

    // Rule 7: Missing rotation proof when required by policy (CR-82: no fake CLI command)
    if (policy.requireRotationProof && identity.isStaticKey && !identity.rotationProofHash) {
      addPolicyFinding({
        id: `NHI-POL-007:${identity.id}`,
        ruleId: 'NHI-POL-007',
        severity: 'medium',
        category: 'stale_credential',
        provider: identity.provider,
        resourceId: identity.id,
        resourceLabel: identity.displayLabel,
        title: `Missing cryptographic rotation proof for "${identity.displayLabel}"`,
        description: 'Organization policy requires verifiable rotation proof hashes for all active static credentials.',
        remediationHint: 'Record a SHA-256 rotation attestation hash in your NHI inventory metadata during credential rotation.',
        remediationType: 'manual_rotation',
        scoreImpact: 5,
        complianceControls: ['SOC2:CC6.1', 'ISO27001:A.5.17'],
      });
    }
  }

  // Rule 8: Org-wide active admin static key cap
  if (adminStaticKeys > policy.maxAdminStaticKeys) {
    addPolicyFinding({
      id: `NHI-POL-008:${input.orgId}`,
      ruleId: 'NHI-POL-008',
      severity: 'critical',
      category: 'excessive_privilege',
      provider: 'ci_workflow',
      resourceId: input.orgId,
      resourceLabel: `org/${input.orgId}`,
      title: `Admin/wildcard static key budget exceeded (${adminStaticKeys} > ${policy.maxAdminStaticKeys})`,
      description: `Organization holds ${adminStaticKeys} active admin or wildcard static credentials, exceeding the configured maximum of ${policy.maxAdminStaticKeys}.`,
      remediationHint: 'Eliminate static admin keys via OIDC roles and scoped GitHub App installations.',
      remediationType: 'aws_oidc',
      scoreImpact: 12,
      complianceControls: ['SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.18'],
    });
  }

  // Incorporate static workflow/IaC findings subject to policy toggles
  let unpinnedActionCount = 0;
  let hasCiStaticSecrets = false;

  for (const wf of workflowFindings) {
    if (wf.ruleId === 'NHI-WF-004') {
      unpinnedActionCount += 1;
      if (!policy.requirePinnedActions) continue;
    }
    if (wf.ruleId === 'NHI-WF-001' && !policy.forbidStaticCloudKeysInCi) continue;
    if (wf.ruleId === 'NHI-WF-002A' && !policy.forbidWriteAllPermissions) continue;
    if (wf.ruleId === 'NHI-TF-001' && !policy.forbidWildcardOidcTrust) continue;

    // Include Dockerfile (NHI-DF-001) & Terraform (NHI-TF-003) static secrets in hasCiStaticSecrets (CR-45)
    if (
      wf.ruleId === 'NHI-WF-001' ||
      wf.ruleId === 'NHI-WF-003' ||
      wf.ruleId === 'NHI-WF-006' ||
      wf.ruleId === 'NHI-WF-007' ||
      wf.ruleId === 'NHI-DF-001' ||
      wf.ruleId === 'NHI-TF-003'
    ) {
      hasCiStaticSecrets = true;
    }

    addPolicyFinding({
      id: `WF:${wf.id}`,
      ruleId: wf.ruleId,
      severity: wf.severity,
      category: mapWorkflowFindingCategory(wf.ruleId),
      provider: wf.provider,
      resourceId: `${wf.filePath}:L${wf.line}`,
      resourceLabel: `${wf.filePath}:${wf.line}`,
      title: wf.title,
      description: wf.description,
      remediationHint: wf.remediationHint,
      remediationType: wf.remediationType,
      scoreImpact: workflowFindingWeight(wf),
      complianceControls: mapWorkflowControls(wf.ruleId),
    });
  }

  // Compound CI Exfiltration Chain Detection (distinguishes tj-actions CVE-2025-30066 from GhostAction — CR-83)
  const ghostActionChainDetected =
    unpinnedActionCount > 0 && (hasCiStaticSecrets || staticKeyCount > 0);

  if (ghostActionChainDetected) {
    addPolicyFinding({
      id: `NHI-POL-GHOSTACTION:${input.orgId}`,
      ruleId: 'NHI-POL-GHOSTACTION',
      severity: 'critical',
      category: 'ghostaction_chain',
      provider: 'ci_workflow',
      resourceId: input.orgId,
      resourceLabel: `org/${input.orgId}`,
      title: 'Compound CI supply-chain secret exfiltration blast radius detected',
      description: `Repository combines ${unpinnedActionCount} unpinned third-party GitHub Action(s) (tj-actions/changed-files CVE-2025-30066 mutable-tag hijack vector) with long-lived static secrets (GhostAction compromised-PAT workflow-injection target).`,
      remediationHint:
        'Immediately pin all GitHub Actions to 40-char commit SHAs and migrate static cloud/GitHub keys to OIDC / GitHub App tokens.',
      remediationType: 'action_pinning',
      scoreImpact: 20,
      complianceControls: ['SOC2:CC6.1', 'SOC2:CC6.2', 'SOC2:CC6.3', 'ISO27001:A.5.15', 'ISO27001:A.5.17'],
    });
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      b.scoreImpact - a.scoreImpact ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );

  const perRuleImpact = new Map<string, number>();
  let rawScore = 0;

  for (const f of findings) {
    const capForRule =
      f.severity === 'critical'
        ? 40
        : f.severity === 'high'
          ? 24
          : f.severity === 'medium'
            ? 14
            : 6;
    const current = perRuleImpact.get(f.ruleId) ?? 0;
    const remaining = Math.max(0, capForRule - current);
    const added = Math.min(f.scoreImpact, remaining);
    perRuleImpact.set(f.ruleId, current + added);
    rawScore += added;
  }

  const blastRadiusScore = Math.max(0, Math.min(100, Math.round(rawScore)));
  const postureScore = 100 - blastRadiusScore;

  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    severityCounts[f.severity] += 1;
  }

  // Enforce minimum 'high' grade floor when any critical finding exists (CR-45)
  const grade = computeRiskGrade(blastRadiusScore, severityCounts.critical);

  const providerBreakdown: ProviderSummary[] = ALL_PROVIDERS.map((provider: ProviderId) => {
    const providerIdentities = input.identities.filter((id) => id.provider === provider);
    const activeProviderIdentities = providerIdentities.filter(isCredentialActive);
    const providerFindings = findings.filter((f) => f.provider === provider);
    return {
      provider,
      totalIdentities: providerIdentities.length,
      staticKeyCount: activeProviderIdentities.filter((id) => id.isStaticKey).length,
      orphanedCount: activeProviderIdentities.filter((id) => isOwnerOffboarded(id, offboardedSet)).length,
      findingCount: providerFindings.length,
      criticalFindingCount: providerFindings.filter((f) => f.severity === 'critical').length,
    };
  });

  // Require real scanned coverage (identities > 0 OR filesScanned > 0) before claiming zeroStaticKeys (CR-27, CR-45)
  const hasScannedCoverage = input.identities.length > 0 || (filesScanned ?? 0) > 0;
  const zeroStaticKeys = hasScannedCoverage && staticKeyCount === 0 && !hasCiStaticSecrets;

  return {
    schemaVersion: SCHEMA_VERSIONS.blastRadiusReport,
    orgId: input.orgId,
    generatedAt,
    blastRadiusScore,
    postureScore,
    grade,
    zeroStaticKeys,
    ...(filesScanned !== undefined ? { filesScanned } : {}),
    totalIdentities: input.identities.length,
    staticKeyCount,
    shortLivedCount,
    orphanedCount,
    unpinnedActionCount,
    ghostActionChainDetected,
    severityCounts,
    providerBreakdown,
    findings,
    appliedPolicy: policy,
  };
}
