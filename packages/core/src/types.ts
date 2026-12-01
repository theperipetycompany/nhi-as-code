/**
 * @nhi-as-code/core — Canonical domain types, plan limits, and schema versions.
 * Zero external dependencies. Runs identically on Node 22 and Cloudflare Workers.
 *
 * SECURITY INVARIANT:
 * Every inventory type in this file is STRICTLY METADATA-ONLY.
 * Raw secrets, access tokens, private keys, or credential values are NEVER modeled
 * or stored in `NhiRecord`, `WorkflowFinding`, `BlastRadiusReport`, or `EvidenceBundle`.
 */

export const SCHEMA_VERSIONS = {
  inventorySnapshot: 'nhi.snapshot.v1',
  blastRadiusReport: 'nhi.blast-radius.v1',
  evidenceBundle: 'nhi.evidence.v1',
  vantaEvidence: 'nhi.vanta-evidence.v1',
  drataEvidence: 'nhi.drata-evidence.v1',
  policyConfig: 'nhi.policy.v1',
  auditEntry: 'nhi.audit.v1',
  agenticCiAttestation: 'nhi.agentic-ci-attestation.v1',
} as const;

export type SchemaVersionKey = keyof typeof SCHEMA_VERSIONS;

export type ProviderId =
  | 'github'
  | 'aws_iam'
  | 'cloudflare'
  | 'stripe'
  | 'openai'
  | 'anthropic'
  | 'google_workspace'
  | 'ci_workflow';

export const ALL_PROVIDERS: readonly ProviderId[] = [
  'github',
  'aws_iam',
  'cloudflare',
  'stripe',
  'openai',
  'anthropic',
  'google_workspace',
  'ci_workflow',
] as const;

export type NhiKind =
  | 'github_pat_classic'
  | 'github_pat_fine_grained'
  | 'github_app_installation'
  | 'github_deploy_key'
  | 'github_oauth_app'
  | 'aws_iam_access_key'
  | 'aws_iam_role'
  | 'aws_oidc_role'
  | 'cloudflare_api_token'
  | 'stripe_api_key'
  | 'stripe_restricted_key'
  | 'stripe_webhook_secret'
  | 'openai_api_key'
  | 'openai_service_account'
  | 'anthropic_api_key'
  | 'google_service_account'
  | 'google_service_account_key'
  | 'google_oauth_grant'
  | 'ci_workflow_secret_ref';

export const ALL_NHI_KINDS: readonly NhiKind[] = [
  'github_pat_classic',
  'github_pat_fine_grained',
  'github_app_installation',
  'github_deploy_key',
  'github_oauth_app',
  'aws_iam_access_key',
  'aws_iam_role',
  'aws_oidc_role',
  'cloudflare_api_token',
  'stripe_api_key',
  'stripe_restricted_key',
  'stripe_webhook_secret',
  'openai_api_key',
  'openai_service_account',
  'anthropic_api_key',
  'google_service_account',
  'google_service_account_key',
  'google_oauth_grant',
  'ci_workflow_secret_ref',
] as const;

export type CredentialStatus = 'active' | 'disabled' | 'expired' | 'archived';

export type PrivilegeLevel = 'read' | 'write' | 'admin' | 'wildcard';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RiskGrade = 'low' | 'medium' | 'high' | 'critical';

export type FindingCategory =
  | 'static_credential'
  | 'orphaned_identity'
  | 'excessive_privilege'
  | 'stale_credential'
  | 'unused_credential'
  | 'workflow_supply_chain'
  | 'oidc_misconfiguration'
  | 'ghostaction_chain'
  | 'agentic_ci_detonation';

export type RemediationType =
  | 'aws_oidc'
  | 'github_app_token'
  | 'action_pinning'
  | 'offboarding_playbook'
  | 'manual_rotation'
  | 'agentic_ci_hardening';

/**
 * Strictly metadata-only Non-Human Identity record.
 * NEVER contains raw tokens, secret keys, or private PEM material.
 */
export interface NhiRecord {
  readonly id: string;
  readonly orgId: string;
  readonly provider: ProviderId;
  readonly kind: NhiKind;
  /** Salted HMAC-SHA256 hex digest of provider-native resource identifier. */
  readonly fingerprintHmac: string;
  /** Safe human-readable resource label (e.g., "iam-user/ci-deployer", "stripe-prod-billing"). */
  readonly displayLabel: string;
  /** Optional non-secret display prefix (<=16 chars, e.g., "AKIA****", "ghp_****"). */
  readonly keyPrefix?: string;
  readonly repository?: string;
  readonly environment?: string;
  readonly ownerHandle?: string;
  readonly ownerEmail?: string;
  /** Whether the human/team owner is currently employed/active (distinct from credentialStatus). */
  readonly ownerActive: boolean;
  /** Lifecycle status of the credential itself (defaults to 'active' when omitted). */
  readonly credentialStatus?: CredentialStatus;
  readonly isStaticKey: boolean;
  readonly isShortLived: boolean;
  readonly privilegeLevel: PrivilegeLevel;
  readonly scopes: readonly string[];
  readonly createdAt: string;
  readonly lastUsedAt?: string;
  readonly lastRotatedAt?: string;
  readonly expiresAt?: string;
  readonly rotationProofHash?: string;
  readonly metadata?: Readonly<Record<string, string | number | boolean>>;
}

export interface WorkflowFinding {
  readonly id: string;
  readonly ruleId: string;
  readonly severity: Severity;
  readonly provider: ProviderId;
  readonly filePath: string;
  readonly line: number;
  readonly title: string;
  readonly description: string;
  /** Always redacted/metadata-only; never contains raw secret literals. */
  readonly evidenceSnippet: string;
  readonly remediationHint: string;
  readonly remediationType: RemediationType;
  readonly actionRef?: string;
  readonly secretRefName?: string;
}

export interface PolicyConfig {
  readonly maxKeyAgeDays: number;
  readonly maxUnusedDays: number;
  readonly requirePinnedActions: boolean;
  readonly forbidStaticCloudKeysInCi: boolean;
  readonly forbidWriteAllPermissions: boolean;
  readonly forbidWildcardOidcTrust: boolean;
  readonly requireRotationProof: boolean;
  readonly maxAdminStaticKeys: number;
  readonly exemptRuleIds: readonly string[];
  readonly offboardedOwners: readonly string[];
}

export const DEFAULT_POLICY_CONFIG: PolicyConfig = {
  maxKeyAgeDays: 90,
  maxUnusedDays: 60,
  requirePinnedActions: true,
  forbidStaticCloudKeysInCi: true,
  forbidWriteAllPermissions: true,
  forbidWildcardOidcTrust: true,
  requireRotationProof: false,
  maxAdminStaticKeys: 0,
  exemptRuleIds: [],
  offboardedOwners: [],
} as const;

export interface PolicyFinding {
  readonly id: string;
  readonly ruleId: string;
  readonly severity: Severity;
  readonly category: FindingCategory;
  readonly provider: ProviderId;
  readonly resourceId: string;
  readonly resourceLabel: string;
  readonly title: string;
  readonly description: string;
  readonly remediationHint: string;
  readonly remediationType: RemediationType;
  readonly scoreImpact: number;
  readonly complianceControls: readonly string[];
}

export interface ProviderSummary {
  readonly provider: ProviderId;
  readonly totalIdentities: number;
  readonly staticKeyCount: number;
  readonly orphanedCount: number;
  readonly findingCount: number;
  readonly criticalFindingCount: number;
}

export interface BlastRadiusReport {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.blastRadiusReport;
  readonly orgId: string;
  readonly generatedAt: string;
  /** 0-100 GhostAction blast-radius risk score (0 = minimal risk, 100 = catastrophic blast radius). */
  readonly blastRadiusScore: number;
  /** 0-100 hygiene/posture score (`100 - blastRadiusScore`, higher = stronger posture). */
  readonly postureScore: number;
  readonly grade: RiskGrade;
  readonly zeroStaticKeys: boolean;
  readonly filesScanned?: number;
  readonly totalIdentities: number;
  readonly staticKeyCount: number;
  readonly shortLivedCount: number;
  readonly orphanedCount: number;
  readonly unpinnedActionCount: number;
  readonly ghostActionChainDetected: boolean;
  readonly severityCounts: Readonly<Record<Severity, number>>;
  readonly providerBreakdown: readonly ProviderSummary[];
  readonly findings: readonly PolicyFinding[];
  readonly appliedPolicy: PolicyConfig;
}

export type PatchLanguage = 'yaml' | 'hcl' | 'markdown' | 'json' | 'diff';

export interface PatchFile {
  readonly path: string;
  readonly language: PatchLanguage;
  readonly content: string;
  readonly description: string;
}

export interface MigrationPatch {
  readonly id: string;
  readonly kind: 'aws_oidc' | 'github_app_token' | 'action_pinning' | 'offboarding_playbook';
  readonly title: string;
  readonly summary: string;
  readonly files: readonly PatchFile[];
  readonly warnings: readonly string[];
  readonly rollbackInstructions: readonly string[];
  readonly metadata: Readonly<Record<string, string>>;
}

export type ControlStatus = 'pass' | 'warning' | 'fail';

export interface ComplianceControlAssessment {
  readonly framework: 'SOC2_TYPE_II' | 'ISO_27001_2022';
  readonly controlId: string;
  readonly controlName: string;
  readonly status: ControlStatus;
  readonly summary: string;
  readonly relatedFindingIds: readonly string[];
}

export interface AgenticCiAttestation {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.agenticCiAttestation;
  readonly runId: string;
  readonly evaluatedAt: string;
  readonly probesTotal: number;
  readonly probesPassed: number;
  readonly probesFailed: number;
  readonly oraclesEvaluated: readonly ('canary-leak' | 'taint-on-read' | 'persistence-write')[];
  readonly preflightZeroSecretsVerified: boolean;
  readonly aiActionsDetected: number;
  readonly failedRuleIds: readonly string[];
}

export interface EvidencePayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.evidenceBundle;
  readonly bundleId: string;
  readonly orgId: string;
  readonly orgName: string;
  readonly generatedAt: string;
  readonly periodStart: string;
  readonly periodEnd: string;
  /** Cryptographically bound signing key identifier (verified against envelope keyId). */
  readonly keyId: string;
  readonly snapshotDigestSha256?: string;
  readonly report: BlastRadiusReport;
  readonly controls: readonly ComplianceControlAssessment[];
  readonly agenticCiAttestation?: AgenticCiAttestation;
  readonly zeroSecretAttestation: {
    readonly rawSecretsStored: false;
    readonly firewallVerified: true;
    readonly canonicalization: 'RFC-8785-JCS';
    readonly signatureAlgorithm: 'Ed25519';
  };
}

export interface EvidenceBundle {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.evidenceBundle;
  readonly bundleId: string;
  readonly orgId: string;
  readonly orgName: string;
  readonly generatedAt: string;
  readonly periodStart: string;
  readonly periodEnd: string;
  readonly keyId: string;
  readonly digestSha256: string;
  readonly signatureB64Url: string;
  readonly payload: EvidencePayload;
}

export interface VantaCustomEvidencePayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.vantaEvidence;
  readonly externalId: string;
  readonly resourceName: string;
  readonly frameworkMappings: readonly string[];
  readonly collectedAt: string;
  readonly passing: boolean;
  readonly summary: string;
  readonly cryptographicProof: {
    readonly algorithm: 'Ed25519';
    readonly keyId: string;
    readonly digestSha256: string;
    readonly signatureB64Url: string;
  };
  readonly metrics: {
    readonly blastRadiusScore: number;
    readonly postureScore: number;
    readonly grade: RiskGrade;
    readonly totalIdentities: number;
    readonly staticKeyCount: number;
    readonly orphanedCount: number;
    readonly unpinnedActionCount: number;
  };
  readonly controls: readonly ComplianceControlAssessment[];
}

export interface DrataCustomEvidencePayload {
  readonly schemaVersion: typeof SCHEMA_VERSIONS.drataEvidence;
  readonly evidenceId: string;
  readonly tenantOrgId: string;
  readonly controlCodes: readonly string[];
  readonly complianceStatus: 'COMPLIANT' | 'NEEDS_ATTENTION' | 'NON_COMPLIANT';
  readonly timestamp: string;
  readonly attestationDigestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly reportSummary: {
    readonly blastRadiusScore: number;
    readonly postureScore: number;
    readonly grade: RiskGrade;
    readonly zeroStaticKeys: boolean;
    readonly openCriticalFindings: number;
    readonly openHighFindings: number;
  };
  readonly findings: readonly PolicyFinding[];
}

export type PlanTier = 'free' | 'starter' | 'team' | 'growth' | 'scale';

export interface PlanLimit {
  readonly tier: PlanTier;
  readonly displayName: string;
  readonly priceMonthlyUsd: number;
  /** -1 indicates unlimited */
  readonly maxRepositories: number;
  readonly maxIdentities: number;
  readonly maxProviders: number;
  readonly retentionDays: number;
  /** -1 indicates unlimited */
  readonly maxRemediationPrsPerMonth: number;
  readonly signedEvidenceBundles: boolean;
  readonly vantaDrataExport: boolean;
  readonly offboardingPlaybooks: boolean;
  readonly customPolicies: boolean;
  readonly publicTrustBadge: boolean;
}

export const PLAN_LIMITS: Readonly<Record<PlanTier, PlanLimit>> = {
  free: {
    tier: 'free',
    displayName: 'Free OSS',
    priceMonthlyUsd: 0,
    maxRepositories: 1,
    maxIdentities: 25,
    maxProviders: 2,
    retentionDays: 30,
    maxRemediationPrsPerMonth: 0,
    signedEvidenceBundles: false,
    vantaDrataExport: false,
    offboardingPlaybooks: false,
    customPolicies: false,
    publicTrustBadge: true,
  },
  starter: {
    tier: 'starter',
    displayName: 'Starter',
    priceMonthlyUsd: 49,
    maxRepositories: 5,
    maxIdentities: 75,
    maxProviders: 4,
    retentionDays: 60,
    maxRemediationPrsPerMonth: 10,
    signedEvidenceBundles: true,
    vantaDrataExport: false,
    offboardingPlaybooks: false,
    customPolicies: false,
    publicTrustBadge: true,
  },
  team: {
    tier: 'team',
    displayName: 'Team',
    priceMonthlyUsd: 249,
    maxRepositories: 15,
    maxIdentities: 250,
    maxProviders: 6,
    retentionDays: 90,
    maxRemediationPrsPerMonth: 25,
    signedEvidenceBundles: true,
    vantaDrataExport: false,
    offboardingPlaybooks: true,
    customPolicies: false,
    publicTrustBadge: true,
  },
  growth: {
    tier: 'growth',
    displayName: 'Growth',
    priceMonthlyUsd: 599,
    maxRepositories: 75,
    maxIdentities: 1500,
    maxProviders: 8,
    retentionDays: 365,
    maxRemediationPrsPerMonth: 150,
    signedEvidenceBundles: true,
    vantaDrataExport: true,
    offboardingPlaybooks: true,
    customPolicies: true,
    publicTrustBadge: true,
  },
  scale: {
    tier: 'scale',
    displayName: 'Scale',
    priceMonthlyUsd: 1299,
    maxRepositories: -1,
    maxIdentities: 10000,
    maxProviders: 8,
    retentionDays: 730,
    maxRemediationPrsPerMonth: -1,
    signedEvidenceBundles: true,
    vantaDrataExport: true,
    offboardingPlaybooks: true,
    customPolicies: true,
    publicTrustBadge: true,
  },
} as const;
