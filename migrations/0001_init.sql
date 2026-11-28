-- NHI-as-Code D1 / SQLite Schema (v1)
-- Zero-secret metadata-only Non-Human Identity (NHI) governance control plane.
-- Security invariants:
--   1. NO raw secret, token, or private key column exists anywhere in this schema.
--   2. API keys store ONLY salted SHA-256 hash + non-secret display prefix.
--   3. Audit logs are append-only (enforced by triggers + ON DELETE RESTRICT) and
--      SHA-256 hash-chained (`prev_hash` -> `entry_hash`) with atomic linearity (`UNIQUE (org_id, prev_hash)`).
--   4. Webhook deliveries are deduplicated by `(provider, delivery_id)` to block replays.
--   5. Foreign keys and strict CHECK constraints enforce relational and domain integrity.
-- Note: Cloudflare D1 enforces foreign keys automatically; PRAGMA foreign_keys is omitted (L-01).

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  slug TEXT NOT NULL UNIQUE CHECK (length(slug) >= 2 AND length(slug) <= 64 AND slug NOT GLOB '*[^a-z0-9-]*'),
  name TEXT NOT NULL CHECK (length(name) >= 1 AND length(name) <= 128),
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'team', 'growth', 'scale')),
  policy_json TEXT NOT NULL DEFAULT '{}',
  trust_badge_public INTEGER NOT NULL DEFAULT 0 CHECK (trust_badge_public IN (0, 1)),
  security_email TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_orgs_plan_active ON orgs(plan_tier, active);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  label TEXT NOT NULL CHECK (length(label) >= 1 AND length(label) <= 128),
  -- Non-secret prefix for UI/CLI display only (e.g. "nhi_live_ab12")
  key_prefix TEXT NOT NULL CHECK (length(key_prefix) >= 6 AND length(key_prefix) <= 20),
  -- Per-key cryptographic salt (hex, 32-128 chars)
  key_salt TEXT NOT NULL CHECK (length(key_salt) >= 32 AND length(key_salt) <= 128),
  -- Salted SHA-256 hex digest (64 lowercase hex chars); plaintext key is NEVER persisted
  key_hash_sha256 TEXT NOT NULL UNIQUE CHECK (length(key_hash_sha256) = 64 AND key_hash_sha256 NOT GLOB '*[^0-9a-f]*'),
  scopes_json TEXT NOT NULL DEFAULT '["ingest:write","evidence:read"]',
  created_by TEXT NOT NULL,
  last_used_at TEXT,
  expires_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_keys_org_active ON api_keys(org_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);

CREATE TABLE IF NOT EXISTS github_installations (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  external_installation_id TEXT NOT NULL UNIQUE CHECK (length(external_installation_id) >= 1),
  account_login TEXT NOT NULL CHECK (length(account_login) >= 1 AND length(account_login) <= 64),
  account_type TEXT NOT NULL DEFAULT 'Organization' CHECK (account_type IN ('Organization', 'User')),
  repository_selection TEXT NOT NULL DEFAULT 'selected' CHECK (repository_selection IN ('all', 'selected')),
  permissions_json TEXT NOT NULL DEFAULT '{}',
  suspended_at TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_gh_installations_org ON github_installations(org_id, active);
CREATE INDEX IF NOT EXISTS idx_gh_installations_login ON github_installations(account_login);

-- Authenticated GitHub App setup callback state tokens (CR-26)
CREATE TABLE IF NOT EXISTS github_setup_states (
  state_token_hash TEXT PRIMARY KEY CHECK (length(state_token_hash) = 64 AND state_token_hash NOT GLOB '*[^0-9a-f]*'),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_github_setup_states_org ON github_setup_states(org_id);
CREATE INDEX IF NOT EXISTS idx_github_setup_states_expires ON github_setup_states(expires_at);

CREATE TABLE IF NOT EXISTS inventory_snapshots (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  source TEXT NOT NULL DEFAULT 'cli' CHECK (source IN ('cli', 'github_action', 'github_app', 'mcp', 'api')),
  schema_version TEXT NOT NULL,
  identity_count INTEGER NOT NULL DEFAULT 0 CHECK (identity_count >= 0),
  static_key_count INTEGER NOT NULL DEFAULT 0 CHECK (static_key_count >= 0),
  orphaned_count INTEGER NOT NULL DEFAULT 0 CHECK (orphaned_count >= 0),
  finding_count INTEGER NOT NULL DEFAULT 0 CHECK (finding_count >= 0),
  files_scanned INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0),
  zero_static_keys INTEGER NOT NULL DEFAULT 0 CHECK (zero_static_keys IN (0, 1)),
  blast_radius_score INTEGER NOT NULL CHECK (blast_radius_score >= 0 AND blast_radius_score <= 100),
  posture_score INTEGER NOT NULL CHECK (posture_score >= 0 AND posture_score <= 100),
  grade TEXT NOT NULL CHECK (grade IN ('low', 'medium', 'high', 'critical')),
  -- SHA-256 hex digest of canonical JSON snapshot payload
  digest_sha256 TEXT NOT NULL CHECK (length(digest_sha256) = 64 AND digest_sha256 NOT GLOB '*[^0-9a-f]*'),
  -- Canonical 86-char unpadded Base64URL Ed25519 signature over canonical JSON snapshot payload (SEC-18)
  ed25519_signature TEXT NOT NULL CHECK (length(ed25519_signature) = 86 AND ed25519_signature NOT GLOB '*[^A-Za-z0-9_-]*'),
  key_id TEXT NOT NULL CHECK (length(key_id) >= 2 AND length(key_id) <= 64),
  payload_r2_key TEXT NOT NULL CHECK (length(payload_r2_key) >= 4),
  -- Ingest-time signed `nhi.trust-attestation.v1` JSON (eliminates on-demand D1 re-signing oracle — SEC-04)
  trust_attestation_json TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_snapshots_org_created ON inventory_snapshots(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_digest ON inventory_snapshots(org_id, digest_sha256);

-- Strictly metadata-only Non-Human Identity inventory (ZERO raw secret columns)
CREATE TABLE IF NOT EXISTS nhi_identities (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN (
    'github', 'aws_iam', 'cloudflare', 'stripe', 'openai', 'anthropic', 'google_workspace', 'ci_workflow'
  )),
  kind TEXT NOT NULL CHECK (kind IN (
    'github_pat_classic', 'github_pat_fine_grained', 'github_app_installation',
    'github_deploy_key', 'github_oauth_app',
    'aws_iam_access_key', 'aws_iam_role', 'aws_oidc_role',
    'cloudflare_api_token',
    'stripe_api_key', 'stripe_restricted_key', 'stripe_webhook_secret',
    'openai_api_key', 'openai_service_account',
    'anthropic_api_key',
    'google_service_account', 'google_service_account_key', 'google_oauth_grant',
    'ci_workflow_secret_ref'
  )),
  -- Salted HMAC-SHA256 fingerprint of provider resource identifier; irreversible without salt
  fingerprint_hmac TEXT NOT NULL CHECK (length(fingerprint_hmac) = 64 AND fingerprint_hmac NOT GLOB '*[^0-9a-f]*'),
  display_label TEXT NOT NULL CHECK (length(display_label) >= 1 AND length(display_label) <= 200),
  -- Strictly redacted/non-secret prefix (max 16 chars, e.g., "AKIA****")
  key_prefix TEXT CHECK (key_prefix IS NULL OR length(key_prefix) <= 16),
  repository TEXT,
  environment TEXT,
  owner_handle TEXT,
  owner_email_hash TEXT CHECK (owner_email_hash IS NULL OR (length(owner_email_hash) = 64 AND owner_email_hash NOT GLOB '*[^0-9a-f]*')),
  owner_active INTEGER NOT NULL DEFAULT 1 CHECK (owner_active IN (0, 1)),
  credential_status TEXT NOT NULL DEFAULT 'active' CHECK (credential_status IN ('active', 'disabled', 'expired', 'archived')),
  is_static_key INTEGER NOT NULL DEFAULT 0 CHECK (is_static_key IN (0, 1)),
  is_short_lived INTEGER NOT NULL DEFAULT 0 CHECK (is_short_lived IN (0, 1)),
  privilege_level TEXT NOT NULL CHECK (privilege_level IN ('read', 'write', 'admin', 'wildcard')),
  scopes_json TEXT NOT NULL DEFAULT '[]',
  rotation_proof_hash TEXT CHECK (rotation_proof_hash IS NULL OR (length(rotation_proof_hash) = 64 AND rotation_proof_hash NOT GLOB '*[^0-9a-f]*')),
  identity_created_at TEXT NOT NULL,
  last_used_at TEXT,
  last_rotated_at TEXT,
  expires_at TEXT,
  observed_at TEXT NOT NULL,
  UNIQUE (org_id, id),
  UNIQUE (org_id, snapshot_id, fingerprint_hmac),
  FOREIGN KEY (org_id, snapshot_id) REFERENCES inventory_snapshots(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_nhi_org_provider ON nhi_identities(org_id, provider);
CREATE INDEX IF NOT EXISTS idx_nhi_org_fingerprint ON nhi_identities(org_id, fingerprint_hmac);
CREATE INDEX IF NOT EXISTS idx_nhi_org_owner ON nhi_identities(org_id, owner_handle, owner_active);
CREATE INDEX IF NOT EXISTS idx_nhi_static_priv ON nhi_identities(org_id, is_static_key, privilege_level);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  nhi_id TEXT REFERENCES nhi_identities(id) ON DELETE SET NULL,
  rule_id TEXT NOT NULL CHECK (length(rule_id) >= 3 AND length(rule_id) <= 64),
  category TEXT NOT NULL CHECK (category IN (
    'static_credential', 'orphaned_identity', 'excessive_privilege',
    'stale_credential', 'unused_credential', 'workflow_supply_chain',
    'oidc_misconfiguration', 'ghostaction_chain'
  )),
  provider TEXT NOT NULL CHECK (provider IN (
    'github', 'aws_iam', 'cloudflare', 'stripe', 'openai', 'anthropic', 'google_workspace', 'ci_workflow'
  )),
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_remediation', 'resolved', 'suppressed')),
  resource_ref TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  remediation_type TEXT CHECK (remediation_type IS NULL OR remediation_type IN (
    'aws_oidc', 'github_app_token', 'action_pinning', 'offboarding_playbook', 'manual_rotation'
  )),
  score_impact INTEGER NOT NULL DEFAULT 0 CHECK (score_impact >= 0 AND score_impact <= 100),
  compliance_controls_json TEXT NOT NULL DEFAULT '[]',
  first_seen_at TEXT NOT NULL,
  resolved_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, snapshot_id) REFERENCES inventory_snapshots(org_id, id) ON DELETE CASCADE
);

-- Tenant-match triggers for nullable `findings.nhi_id` (SEC-33)
CREATE TRIGGER IF NOT EXISTS trg_findings_nhi_tenant_insert
BEFORE INSERT ON findings
WHEN NEW.nhi_id IS NOT NULL
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM nhi_identities WHERE id = NEW.nhi_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant nhi_id reference forbidden on findings')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_findings_nhi_tenant_update
BEFORE UPDATE OF org_id, nhi_id ON findings
WHEN NEW.nhi_id IS NOT NULL
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM nhi_identities WHERE id = NEW.nhi_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant nhi_id reference forbidden on findings')
  END;
END;

CREATE INDEX IF NOT EXISTS idx_findings_org_status ON findings(org_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_snapshot ON findings(org_id, snapshot_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(org_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_nhi ON findings(nhi_id);

CREATE TABLE IF NOT EXISTS remediation_prs (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  installation_id TEXT REFERENCES github_installations(id) ON DELETE SET NULL,
  repository TEXT NOT NULL CHECK (length(repository) >= 3 AND length(repository) <= 160),
  base_branch TEXT NOT NULL DEFAULT 'main',
  head_branch TEXT NOT NULL,
  migration_type TEXT NOT NULL CHECK (migration_type IN ('aws_oidc', 'github_app_token', 'action_pinning', 'offboarding_playbook')),
  pr_number INTEGER CHECK (pr_number IS NULL OR pr_number > 0),
  pr_url TEXT,
  patch_digest_sha256 TEXT NOT NULL CHECK (length(patch_digest_sha256) = 64 AND patch_digest_sha256 NOT GLOB '*[^0-9a-f]*'),
  status TEXT NOT NULL DEFAULT 'drafted' CHECK (status IN ('drafted', 'opened', 'merged', 'closed', 'failed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Tenant-match triggers for nullable `remediation_prs.finding_id` & `installation_id` (SEC-33)
CREATE TRIGGER IF NOT EXISTS trg_remediation_prs_tenant_insert
BEFORE INSERT ON remediation_prs
BEGIN
  SELECT CASE
    WHEN NEW.finding_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM findings WHERE id = NEW.finding_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant finding_id reference forbidden on remediation_prs')
  END;
  SELECT CASE
    WHEN NEW.installation_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM github_installations WHERE id = NEW.installation_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant installation_id reference forbidden on remediation_prs')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_remediation_prs_tenant_update
BEFORE UPDATE OF org_id, finding_id, installation_id ON remediation_prs
BEGIN
  SELECT CASE
    WHEN NEW.finding_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM findings WHERE id = NEW.finding_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant finding_id reference forbidden on remediation_prs')
  END;
  SELECT CASE
    WHEN NEW.installation_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM github_installations WHERE id = NEW.installation_id AND org_id = NEW.org_id
    )
    THEN RAISE(ABORT, 'cross-tenant installation_id reference forbidden on remediation_prs')
  END;
END;

CREATE INDEX IF NOT EXISTS idx_remediation_prs_org_status ON remediation_prs(org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_remediation_prs_repo ON remediation_prs(org_id, repository);
CREATE INDEX IF NOT EXISTS idx_remediation_prs_finding ON remediation_prs(org_id, finding_id);
CREATE INDEX IF NOT EXISTS idx_remediation_prs_installation ON remediation_prs(installation_id);

CREATE TABLE IF NOT EXISTS offboarding_events (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  subject_handle TEXT NOT NULL CHECK (length(subject_handle) >= 1 AND length(subject_handle) <= 128),
  subject_email_hash TEXT NOT NULL CHECK (length(subject_email_hash) = 64 AND subject_email_hash NOT GLOB '*[^0-9a-f]*'),
  affected_nhi_count INTEGER NOT NULL DEFAULT 0 CHECK (affected_nhi_count >= 0),
  critical_nhi_count INTEGER NOT NULL DEFAULT 0 CHECK (critical_nhi_count >= 0),
  playbook_r2_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_review' CHECK (status IN ('pending_review', 'in_progress', 'completed', 'cancelled')),
  triggered_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_offboarding_org_status ON offboarding_events(org_id, status, created_at DESC);

-- Webhook replay deduplication table (delivery ID + timestamp window enforced in Worker)
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  provider TEXT NOT NULL CHECK (provider IN ('github', 'polar', 'vanta', 'drata', 'custom')),
  delivery_id TEXT NOT NULL CHECK (length(delivery_id) >= 4 AND length(delivery_id) <= 128),
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
  received_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (provider, delivery_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_expires ON webhook_deliveries(expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY CHECK (length(bucket_key) >= 3 AND length(bucket_key) <= 256),
  window_start INTEGER NOT NULL CHECK (window_start >= 0),
  count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);

-- Hash-chained append-only audit log (enforced by immutability triggers, head shadow table & ON DELETE RESTRICT)
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE CHECK (length(id) >= 8 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE RESTRICT,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('api_key', 'github_app', 'admin', 'cron', 'webhook', 'system')),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL CHECK (length(action) >= 3 AND length(action) <= 96),
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64 AND prev_hash NOT GLOB '*[^0-9a-f]*'),
  entry_hash TEXT NOT NULL UNIQUE CHECK (length(entry_hash) = 64 AND entry_hash NOT GLOB '*[^0-9a-f]*'),
  created_at TEXT NOT NULL
);

-- Shadow head tracker defeating `INSERT OR REPLACE` trigger bypass under `recursive_triggers = OFF` (SEC-18)
CREATE TABLE IF NOT EXISTS audit_log_heads (
  org_id TEXT PRIMARY KEY REFERENCES orgs(id) ON DELETE RESTRICT,
  head_hash TEXT NOT NULL CHECK (length(head_hash) = 64 AND head_hash NOT GLOB '*[^0-9a-f]*'),
  row_count INTEGER NOT NULL CHECK (row_count >= 1)
);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_heads_no_delete
BEFORE DELETE ON audit_log_heads
BEGIN
  SELECT RAISE(ABORT, 'audit_log_heads is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_append_verify
AFTER INSERT ON audit_log
BEGIN
  -- 1. Verify prev_hash matches org head_hash (or 64-zero genesis for first row)
  SELECT CASE
    WHEN COALESCE(
      (SELECT head_hash FROM audit_log_heads WHERE org_id = NEW.org_id),
      '0000000000000000000000000000000000000000000000000000000000000000'
    ) != NEW.prev_hash
    THEN RAISE(ABORT, 'audit_log hash chain discontinuity')
  END;

  -- 2. Verify org row count incremented by exactly 1 (blocks same-org INSERT OR REPLACE)
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log WHERE org_id = NEW.org_id) !=
         COALESCE((SELECT row_count FROM audit_log_heads WHERE org_id = NEW.org_id), 0) + 1
    THEN RAISE(ABORT, 'audit_log is append-only (row replacement forbidden)')
  END;

  -- 3. Verify global row count incremented by exactly 1 (blocks cross-org INSERT OR REPLACE by seq/id)
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM audit_log) !=
         (SELECT COALESCE(SUM(row_count), 0) FROM audit_log_heads) + 1
    THEN RAISE(ABORT, 'audit_log is append-only (cross-org row replacement forbidden)')
  END;

  -- 4. Initialize or advance org head_hash and row_count
  INSERT INTO audit_log_heads (org_id, head_hash, row_count)
  VALUES (NEW.org_id, NEW.entry_hash, 1)
  ON CONFLICT(org_id) DO UPDATE SET
    head_hash = excluded.head_hash,
    row_count = audit_log_heads.row_count + 1;
END;

CREATE INDEX IF NOT EXISTS idx_audit_log_org_seq ON audit_log(org_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(org_id, action, created_at DESC);
-- Atomically enforces strict hash-chain linearity per org (prevents concurrent chain forks)
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_log_org_prev_hash ON audit_log(org_id, prev_hash);

-- Dedicated platform admin audit log so operator/login events NEVER pollute customer `audit_log` (SEC-12)
CREATE TABLE IF NOT EXISTS admin_audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE CHECK (length(id) >= 8 AND length(id) <= 128),
  actor_type TEXT NOT NULL CHECK (actor_type IN ('admin', 'cron', 'system', 'anonymous', 'api_key', 'webhook', 'github_app')),
  actor_id TEXT NOT NULL CHECK (length(actor_id) >= 1 AND length(actor_id) <= 128),
  action TEXT NOT NULL CHECK (length(action) >= 3 AND length(action) <= 96),
  target_org_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_log_created ON admin_audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_log_action ON admin_audit_log(action, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_log_target_org ON admin_audit_log(target_org_id, created_at DESC);

-- Incremental audit-chain verification checkpoints with optional Ed25519 signature (CR-29, SEC-13)
CREATE TABLE IF NOT EXISTS audit_log_checkpoints (
  org_id TEXT PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
  last_seq INTEGER NOT NULL CHECK (last_seq >= 0),
  last_entry_hash TEXT NOT NULL CHECK (length(last_entry_hash) = 64 AND last_entry_hash NOT GLOB '*[^0-9a-f]*'),
  verified_at TEXT NOT NULL,
  ok INTEGER NOT NULL DEFAULT 1 CHECK (ok IN (0, 1)),
  checkpoint_signature TEXT CHECK (
    checkpoint_signature IS NULL OR (
      length(checkpoint_signature) = 86 AND checkpoint_signature NOT GLOB '*[^A-Za-z0-9_-]*'
    )
  ),
  checkpoint_key_id TEXT CHECK (
    checkpoint_key_id IS NULL OR (length(checkpoint_key_id) >= 2 AND length(checkpoint_key_id) <= 64)
  )
);

-- Server-side revocable admin sessions (CR-55)
CREATE TABLE IF NOT EXISTS admin_sessions (
  session_id TEXT PRIMARY KEY CHECK (length(session_id) >= 16 AND length(session_id) <= 128),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);

-- Polar Merchant-of-Record billing subscriptions
CREATE TABLE IF NOT EXISTS subscriptions (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  billing_provider TEXT NOT NULL DEFAULT 'polar' CHECK (billing_provider IN ('polar', 'github_marketplace', 'manual')),
  external_subscription_id TEXT NOT NULL UNIQUE,
  external_customer_id TEXT NOT NULL,
  plan_tier TEXT NOT NULL CHECK (plan_tier IN ('free', 'team', 'growth', 'scale')),
  status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete', 'revoked')),
  amount_cents INTEGER NOT NULL DEFAULT 0 CHECK (amount_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD' CHECK (length(currency) = 3),
  current_period_start TEXT,
  current_period_end TEXT,
  cancel_at_period_end INTEGER NOT NULL DEFAULT 0 CHECK (cancel_at_period_end IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_org_status ON subscriptions(org_id, status);

CREATE TABLE IF NOT EXISTS canary_runs (
  id TEXT PRIMARY KEY CHECK (length(id) >= 8 AND length(id) <= 128),
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
  checks_passed INTEGER NOT NULL DEFAULT 0 CHECK (checks_passed >= 0),
  checks_failed INTEGER NOT NULL DEFAULT 0 CHECK (checks_failed >= 0),
  steps_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_canary_runs_started ON canary_runs(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_canary_runs_finished_at ON canary_runs(finished_at DESC);
