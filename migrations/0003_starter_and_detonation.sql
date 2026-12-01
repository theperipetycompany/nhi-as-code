-- NHI-as-Code D1 / SQLite Schema Migration 0003
-- 1. Adds the self-serve `starter` ($49/mo) tier safely WITHOUT dropping `orgs`
--    (Cloudflare D1 enforces `PRAGMA foreign_keys = ON` and rejects `DROP TABLE orgs`
--    when `audit_log` / `audit_log_heads` hold `ON DELETE RESTRICT` references, and
--    dropping `orgs` would also trigger `ON DELETE CASCADE` on child tables).
--    Instead, `orgs.billing_plan_tier` is added via `ALTER TABLE orgs ADD COLUMN`
--    and read with `COALESCE(billing_plan_tier, plan_tier)`.
-- 2. Rebuilds `subscriptions` (zero inbound FK references) to allow `'starter'`.
-- 3. Rebuilds `findings` to allow `'agentic_ci_detonation'` category and
--    `'agentic_ci_hardening'` remediation_type while preserving `remediation_prs.finding_id`
--    links and recreating all tenant-isolation triggers.

-- Step 1: Additive column on `orgs` (zero table drop, zero FK cascade, zero downtime)
ALTER TABLE orgs ADD COLUMN billing_plan_tier TEXT CHECK (
  billing_plan_tier IS NULL OR billing_plan_tier IN ('free', 'starter', 'team', 'growth', 'scale')
);
CREATE INDEX IF NOT EXISTS idx_orgs_billing_plan_active ON orgs(billing_plan_tier, active);

-- Step 2: Rebuild `subscriptions` (no table references `subscriptions`)
CREATE TABLE subscriptions_new (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  billing_provider TEXT NOT NULL DEFAULT 'polar' CHECK (billing_provider IN ('polar', 'github_marketplace', 'manual')),
  external_subscription_id TEXT NOT NULL UNIQUE,
  external_customer_id TEXT NOT NULL,
  plan_tier TEXT NOT NULL CHECK (plan_tier IN ('free', 'starter', 'team', 'growth', 'scale')),
  status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete', 'revoked')),
  amount_cents INTEGER NOT NULL DEFAULT 0 CHECK (amount_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD' CHECK (length(currency) = 3),
  current_period_start TEXT,
  current_period_end TEXT,
  cancel_at_period_end INTEGER NOT NULL DEFAULT 0 CHECK (cancel_at_period_end IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT INTO subscriptions_new (
  id, org_id, billing_provider, external_subscription_id, external_customer_id,
  plan_tier, status, amount_cents, currency, current_period_start, current_period_end,
  cancel_at_period_end, created_at, updated_at
)
SELECT
  id, org_id, billing_provider, external_subscription_id, external_customer_id,
  plan_tier, status, amount_cents, currency, current_period_start, current_period_end,
  cancel_at_period_end, created_at, updated_at
FROM subscriptions;

DROP TABLE subscriptions;
ALTER TABLE subscriptions_new RENAME TO subscriptions;
CREATE INDEX IF NOT EXISTS idx_subscriptions_org_status ON subscriptions(org_id, status);

-- Step 3: Rebuild `findings` while preserving `remediation_prs.finding_id` links
CREATE TABLE _mig0003_pr_findings (
  pr_id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL
);
INSERT INTO _mig0003_pr_findings (pr_id, finding_id)
SELECT id, finding_id FROM remediation_prs WHERE finding_id IS NOT NULL;

CREATE TABLE findings_new (
  id TEXT PRIMARY KEY CHECK (length(id) >= 4 AND length(id) <= 128),
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  nhi_id TEXT REFERENCES nhi_identities(id) ON DELETE SET NULL,
  rule_id TEXT NOT NULL CHECK (length(rule_id) >= 3 AND length(rule_id) <= 64),
  category TEXT NOT NULL CHECK (category IN (
    'static_credential', 'orphaned_identity', 'excessive_privilege',
    'stale_credential', 'unused_credential', 'workflow_supply_chain',
    'oidc_misconfiguration', 'ghostaction_chain', 'agentic_ci_detonation'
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
    'aws_oidc', 'github_app_token', 'action_pinning', 'offboarding_playbook', 'manual_rotation', 'agentic_ci_hardening'
  )),
  score_impact INTEGER NOT NULL DEFAULT 0 CHECK (score_impact >= 0 AND score_impact <= 100),
  compliance_controls_json TEXT NOT NULL DEFAULT '[]',
  first_seen_at TEXT NOT NULL,
  resolved_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, snapshot_id) REFERENCES inventory_snapshots(org_id, id) ON DELETE CASCADE
);

INSERT INTO findings_new (
  id, org_id, snapshot_id, nhi_id, rule_id, category, provider, severity, status,
  resource_ref, title, description, remediation_type, score_impact, compliance_controls_json,
  first_seen_at, resolved_at, updated_at
)
SELECT
  id, org_id, snapshot_id, nhi_id, rule_id, category, provider, severity, status,
  resource_ref, title, description, remediation_type, score_impact, compliance_controls_json,
  first_seen_at, resolved_at, updated_at
FROM findings;

DROP TRIGGER IF EXISTS trg_remediation_prs_tenant_insert;
DROP TRIGGER IF EXISTS trg_remediation_prs_tenant_update;

DROP TABLE findings;
ALTER TABLE findings_new RENAME TO findings;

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

CREATE INDEX IF NOT EXISTS idx_findings_org_status ON findings(org_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_snapshot ON findings(org_id, snapshot_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(org_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_nhi ON findings(nhi_id);

-- Restore any `remediation_prs.finding_id` values nulled by `ON DELETE SET NULL` during findings rebuild
UPDATE remediation_prs
SET finding_id = (SELECT m.finding_id FROM _mig0003_pr_findings m WHERE m.pr_id = remediation_prs.id)
WHERE id IN (SELECT pr_id FROM _mig0003_pr_findings);

DROP TABLE _mig0003_pr_findings;
