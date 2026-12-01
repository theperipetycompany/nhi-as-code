/**
 * @nhi-as-code/worker — Runtime environment bindings, D1/R2 interfaces, and internal domain rows.
 * Zero external dependencies. Runs identically on Cloudflare Workers and Node 22.
 */

import type { PlanTier, RiskGrade, Severity } from '../../core/src/types.ts';

export interface D1MetaLike {
  readonly changes?: number;
  readonly last_row_id?: number;
  readonly duration?: number;
}

export interface D1ResultLike<T = Record<string, unknown>> {
  readonly results: T[];
  readonly success: boolean;
  readonly meta?: D1MetaLike;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
  run(): Promise<D1ResultLike<never>>;
}

export interface D1LikeDatabase {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = Record<string, unknown>>(
    statements: D1PreparedStatementLike[],
  ): Promise<Array<D1ResultLike<T>>>;
  exec(query: string): Promise<unknown>;
}

export interface R2ObjectBodyLike {
  readonly key: string;
  readonly size: number;
  readonly etag: string;
  readonly httpMetadata?: Readonly<Record<string, string>>;
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface R2PutOptionsLike {
  readonly httpMetadata?: Readonly<Record<string, string>>;
  readonly customMetadata?: Readonly<Record<string, string>>;
}

export interface R2ListResultLike {
  readonly objects: ReadonlyArray<{ readonly key: string; readonly size: number }>;
  readonly truncated: boolean;
}

export interface R2LikeBucket {
  put(
    key: string,
    value: string | ArrayBuffer | Uint8Array,
    options?: R2PutOptionsLike,
  ): Promise<unknown>;
  get(key: string): Promise<R2ObjectBodyLike | null>;
  delete(key: string | string[]): Promise<void>;
  list?(options?: { readonly prefix?: string; readonly limit?: number }): Promise<R2ListResultLike>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface WorkerEnv {
  readonly DB: D1LikeDatabase;
  readonly ARTIFACTS: R2LikeBucket;
  readonly APP_BASE_URL: string;
  readonly PUBLIC_SHOWCASE_ORG_SLUG?: string;
  readonly ALERT_FROM_EMAIL?: string;
  readonly OWNER_ALERT_EMAIL?: string;
  readonly GITHUB_APP_INSTALL_URL?: string;
  readonly POLAR_STARTER_CHECKOUT_URL?: string;
  readonly POLAR_TEAM_CHECKOUT_URL?: string;
  readonly POLAR_SCALE_CHECKOUT_URL?: string;
  readonly POLAR_GROWTH_CHECKOUT_URL?: string;
  readonly POLAR_STARTER_PRODUCT_ID?: string;
  readonly POLAR_TEAM_PRODUCT_ID?: string;
  readonly POLAR_GROWTH_PRODUCT_ID?: string;
  readonly POLAR_SCALE_PRODUCT_ID?: string;
  readonly ED25519_KEY_ID?: string;
  readonly ED25519_PRIVATE_KEY_JWK?: string;
  readonly ED25519_PUBLIC_KEY_JWK?: string;
  readonly GITHUB_APP_ID?: string;
  readonly GITHUB_PRIVATE_KEY_PEM?: string;
  readonly GITHUB_OAUTH_CLIENT_ID?: string;
  readonly GITHUB_OAUTH_CLIENT_SECRET?: string;
  readonly GITHUB_WEBHOOK_SECRET?: string;
  readonly POLAR_WEBHOOK_SECRET?: string;
  readonly POLAR_CHECKOUT_SIGNING_SECRET?: string;
  readonly POLAR_API_TOKEN?: string;
  readonly SECURITY_TXT_EXPIRES?: string;
  readonly RESEND_API_KEY?: string;
  readonly ADMIN_DASHBOARD_TOKEN?: string;
  readonly ORG_FINGERPRINT_SALT?: string;
  readonly FINGERPRINT_HMAC_SALT?: string;
  readonly API_KEY_PEPPER?: string;
  readonly MAX_PAYLOAD_BYTES?: string;
  readonly ENABLE_X402?: string;
  readonly X402_PAY_TO_ADDRESS?: string;
  readonly X402_FACILITATOR_URL?: string;
  readonly RATE_LIMIT_MAX_PER_MIN?: string;
  readonly VANTA_WEBHOOK_URL?: string;
  readonly DRATA_WEBHOOK_URL?: string;
  readonly CANARY_WEBHOOK_URL?: string;
  readonly PERSEUS_ADMIN_URL?: string;
}

export interface ScheduledStepResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface ScheduledRunResult {
  readonly cron: string;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly ok: boolean;
  readonly steps: readonly ScheduledStepResult[];
}

export interface OrgRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly plan_tier: PlanTier;
  readonly policy_json: string;
  readonly trust_badge_public: number;
  readonly security_email: string | null;
  readonly active: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ApiKeyRow {
  readonly id: string;
  readonly org_id: string;
  readonly label: string;
  readonly key_prefix: string;
  readonly key_salt: string;
  readonly key_hash_sha256: string;
  readonly scopes_json: string;
  readonly created_by: string;
  readonly last_used_at: string | null;
  readonly expires_at: string | null;
  readonly revoked_at: string | null;
  readonly created_at: string;
}

export interface AuthenticatedKeyContext {
  readonly apiKeyId: string;
  readonly orgId: string;
  readonly orgSlug: string;
  readonly orgName: string;
  readonly planTier: PlanTier;
  readonly scopes: readonly string[];
  readonly label: string;
}

export interface SnapshotRow {
  readonly id: string;
  readonly org_id: string;
  readonly source: string;
  readonly schema_version: string;
  readonly identity_count: number;
  readonly static_key_count: number;
  readonly orphaned_count: number;
  readonly finding_count: number;
  readonly files_scanned: number;
  readonly zero_static_keys: number;
  readonly blast_radius_score: number;
  readonly posture_score: number;
  readonly grade: RiskGrade;
  readonly digest_sha256: string;
  readonly ed25519_signature: string;
  readonly key_id: string;
  readonly payload_r2_key: string;
  readonly trust_attestation_json?: string | null;
  readonly created_at: string;
}

export interface FindingRow {
  readonly id: string;
  readonly org_id: string;
  readonly snapshot_id: string;
  readonly nhi_id: string | null;
  readonly rule_id: string;
  readonly category: string;
  readonly provider: string;
  readonly severity: Severity;
  readonly status: string;
  readonly resource_ref: string;
  readonly title: string;
  readonly description: string;
  readonly remediation_type: string | null;
  readonly score_impact: number;
  readonly compliance_controls_json: string;
  readonly first_seen_at: string;
  readonly resolved_at: string | null;
  readonly updated_at: string;
}

export interface GitHubInstallationRow {
  readonly id: string;
  readonly org_id: string;
  readonly external_installation_id: string;
  readonly account_login: string;
  readonly account_type: string;
  readonly repository_selection: string;
  readonly permissions_json: string;
  readonly suspended_at: string | null;
  readonly active: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface RemediationPrRow {
  readonly id: string;
  readonly org_id: string;
  readonly finding_id: string | null;
  readonly installation_id: string | null;
  readonly repository: string;
  readonly base_branch: string;
  readonly head_branch: string;
  readonly migration_type: string;
  readonly pr_number: number | null;
  readonly pr_url: string | null;
  readonly patch_digest_sha256: string;
  readonly status: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface SubscriptionRow {
  readonly id: string;
  readonly org_id: string;
  readonly billing_provider: string;
  readonly external_subscription_id: string;
  readonly external_customer_id: string;
  readonly plan_tier: PlanTier;
  readonly status: string;
  readonly amount_cents: number;
  readonly currency: string;
  readonly current_period_start: string | null;
  readonly current_period_end: string | null;
  readonly cancel_at_period_end: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface AuditLogRow {
  readonly seq: number;
  readonly id: string;
  readonly org_id: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly action: string;
  readonly resource_type: string;
  readonly resource_id: string;
  readonly details_json: string;
  readonly prev_hash: string;
  readonly entry_hash: string;
  readonly created_at: string;
}

export interface AuditCheckpointRow {
  readonly org_id: string;
  readonly last_seq: number;
  readonly last_entry_hash: string;
  readonly verified_at: string;
  readonly ok: number;
  readonly checkpoint_signature?: string | null;
  readonly checkpoint_key_id?: string | null;
}

export interface AdminAuditLogRow {
  readonly seq: number;
  readonly id: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly action: string;
  readonly target_org_id: string | null;
  readonly details_json: string;
  readonly created_at: string;
}

export interface AdminSessionRow {
  readonly session_id: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly revoked_at: string | null;
}

export interface CanaryRunRow {
  readonly id: string;
  readonly started_at: string;
  readonly finished_at: string;
  readonly ok: number;
  readonly checks_passed: number;
  readonly checks_failed: number;
  readonly steps_json: string;
}

export interface OffboardingEventRow {
  readonly id: string;
  readonly org_id: string;
  readonly subject_handle: string;
  readonly subject_email_hash: string;
  readonly affected_nhi_count: number;
  readonly critical_nhi_count: number;
  readonly playbook_r2_key: string;
  readonly status: string;
  readonly triggered_by: string;
  readonly created_at: string;
  readonly completed_at: string | null;
}

export interface AdminChecklistRow {
  readonly id: string;
  readonly done: number;
  readonly note: string | null;
  readonly updated_at: string;
}

export interface AdminChecklistItem {
  readonly id: string;
  readonly title: string;
  readonly category: 'security' | 'launch' | 'growth' | 'billing';
  readonly description: string;
  readonly actionUrl?: string;
  readonly done: boolean;
  readonly note?: string;
  readonly updatedAt?: string;
}

export interface AdminKpiSummary {
  readonly totalOrgs: number;
  readonly activeOrgs: number;
  readonly publicTrustOrgs: number;
  readonly freeOrgs: number;
  readonly starterOrgs: number;
  readonly teamOrgs: number;
  readonly growthOrgs: number;
  readonly scaleOrgs: number;
  readonly activeSubscriptions: number;
  readonly mrrCents: number;
  readonly arrCents: number;
  readonly totalInstallations: number;
  readonly activeInstallations: number;
  readonly totalSnapshots: number;
  readonly totalIdentities: number;
  readonly staticKeyCount: number;
  readonly openFindingsCount: number;
  readonly criticalFindingsCount: number;
  readonly remediationPrsTotal: number;
  readonly remediationPrsOpened: number;
  readonly remediationPrsMerged: number;
  readonly offboardingEventsCount: number;
  readonly auditEntriesCount: number;
  readonly verifiedCheckpointsCount: number;
  readonly brokenCheckpointsCount: number;
  readonly webhookDeliveriesCount: number;
}

export interface AdminConfigCheck {
  readonly key: string;
  readonly label: string;
  readonly status: 'ready' | 'optional' | 'missing';
  readonly detail: string;
}
