/**
 * Parameterized D1/SQLite Storage, R2 Artifact Persistence, Ed25519 Signing Key Resolution,
 * Tenant-Isolated API Key Authentication, and Append-Only Hash-Chained Audit Log.
 *
 * SECURITY & RELIABILITY INVARIANTS:
 * - Zero module-level mutable state (INV-6).
 * - 100% parameterized SQL statements (INV-6).
 * - Zero UPDATE or DELETE queries against `audit_log` (INV-3).
 * - Atomic `env.DB.batch()` snapshot persistence under D1's 100-param/stmt cap (CR-07).
 * - Zero plaintext emails persisted in D1, R2 snapshots, or audit logs (CR-23).
 * - Incremental `audit_log_checkpoints` verification (CR-29) & server-side `admin_sessions` (CR-55).
 */

import {
  AUDIT_GENESIS_HASH,
  assertZeroRawSecrets,
  canonicalJson,
  computeAuditChainHash,
  constantTimeEqual,
  fingerprintIdentifier,
  hashApiKey,
  randomHex,
  sha256Hex,
  sha256HexAsync,
  signCanonicalPayload,
  verifyApiKey,
  verifyAuditChain,
  verifyCanonicalPayload,
} from '../../core/src/crypto.ts';
import type { AuditChainRecord } from '../../core/src/crypto.ts';
import {
  buildDrataCustomEvidence,
  buildVantaCustomEvidence,
  generateEvidenceBundle,
  renderEvidenceMarkdown,
} from '../../core/src/evidence.ts';
import { evaluatePolicies } from '../../core/src/scoring.ts';
import { SCHEMA_VERSIONS } from '../../core/src/types.ts';
import type {
  BlastRadiusReport,
  DrataCustomEvidencePayload,
  EvidenceBundle,
  NhiRecord,
  PlanTier,
  PolicyConfig,
  VantaCustomEvidencePayload,
  WorkflowFinding,
} from '../../core/src/types.ts';
import type {
  AdminAuditLogRow,
  AdminChecklistRow,
  AdminKpiSummary,
  AdminSessionRow,
  ApiKeyRow,
  AuditCheckpointRow,
  AuditLogRow,
  AuthenticatedKeyContext,
  CanaryRunRow,
  D1LikeDatabase,
  D1PreparedStatementLike,
  ExecutionContextLike,
  FindingRow,
  GitHubInstallationRow,
  OffboardingEventRow,
  OrgRow,
  RemediationPrRow,
  SnapshotRow,
  SubscriptionRow,
  WorkerEnv,
} from './types.ts';

const MAX_R2_JSON_BYTES = 4_194_304; // 4 MiB guard before calling obj.json() (CR-68)

export class EvidenceIntegrityError extends Error {
  readonly statusCode = 503;
  readonly code = 'EVIDENCE_SOURCE_UNAVAILABLE';

  constructor(message: string) {
    super(message);
    this.name = 'EvidenceIntegrityError';
  }
}

export interface ResolvedSigningKeys {
  readonly keyId: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly publicKeyJwk: JsonWebKey;
}

/**
 * Resolves Ed25519 signing keys exclusively from `env` (zero module-level cache).
 * Strips private parameter `d` when constructing the public JWK and verifies keypair consistency.
 */
export function resolveSigningKeys(env: WorkerEnv): ResolvedSigningKeys | null {
  if (!env.ED25519_PRIVATE_KEY_JWK) {
    return null;
  }
  try {
    const priv = JSON.parse(env.ED25519_PRIVATE_KEY_JWK) as JsonWebKey;
    if (priv.kty !== 'OKP' || priv.crv !== 'Ed25519' || typeof priv.d !== 'string' || typeof priv.x !== 'string') {
      return null;
    }

    let pub: JsonWebKey;
    if (env.ED25519_PUBLIC_KEY_JWK) {
      const parsedPub = JSON.parse(env.ED25519_PUBLIC_KEY_JWK) as JsonWebKey;
      if (parsedPub.kty !== 'OKP' || parsedPub.crv !== 'Ed25519' || typeof parsedPub.x !== 'string') {
        return null;
      }
      if (!constantTimeEqual(parsedPub.x, priv.x)) {
        return null;
      }
      pub = { kty: 'OKP', crv: 'Ed25519', x: parsedPub.x };
    } else {
      pub = { kty: 'OKP', crv: 'Ed25519', x: priv.x };
    }

    const keyId = (env.ED25519_KEY_ID ?? '').trim() || 'nhi-as-code-v1';
    return {
      keyId,
      privateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: priv.x, d: priv.d },
      publicKeyJwk: pub,
    };
  } catch {
    return null;
  }
}

export function resolveFingerprintSalt(env: Pick<WorkerEnv, 'ORG_FINGERPRINT_SALT' | 'FINGERPRINT_HMAC_SALT' | 'APP_BASE_URL'>): string {
  const configured = env.ORG_FINGERPRINT_SALT || env.FINGERPRINT_HMAC_SALT;
  if (configured && configured.length >= 16) {
    return configured;
  }
  const baseUrl = (env.APP_BASE_URL || '').trim().toLowerCase();
  if (baseUrl.startsWith('https://')) {
    throw new Error(
      'ORG_FINGERPRINT_SALT / FINGERPRINT_HMAC_SALT (>= 16 chars) is mandatory in HTTPS production environments',
    );
  }
  return 'nhi-as-code-dev-salt-32-chars-min';
}

// ---------------------------------------------------------------------------
// Org & API Key Management / Constant-Time Auth
// ---------------------------------------------------------------------------

const ORG_SELECT_COLUMNS =
  'id, slug, name, COALESCE(billing_plan_tier, plan_tier) AS plan_tier, policy_json, trust_badge_public, security_email, active, created_at, updated_at';

export async function getOrgBySlug(db: D1LikeDatabase, slug: string): Promise<OrgRow | null> {
  return db
    .prepare(`SELECT ${ORG_SELECT_COLUMNS} FROM orgs WHERE slug = ? AND active = 1 LIMIT 1`)
    .bind(slug.trim().toLowerCase())
    .first<OrgRow>();
}

export async function getOrgById(db: D1LikeDatabase, orgId: string): Promise<OrgRow | null> {
  return db
    .prepare(`SELECT ${ORG_SELECT_COLUMNS} FROM orgs WHERE id = ? AND active = 1 LIMIT 1`)
    .bind(orgId)
    .first<OrgRow>();
}

export async function listOrgs(db: D1LikeDatabase, limit = 100, offset = 0): Promise<OrgRow[]> {
  const res = await db
    .prepare(`SELECT ${ORG_SELECT_COLUMNS} FROM orgs ORDER BY created_at DESC LIMIT ? OFFSET ?`)
    .bind(Math.max(1, Math.min(limit, 500)), Math.max(0, offset))
    .all<OrgRow>();
  return res.results;
}

/**
 * Least-recently-verified org scheduling for incremental audit verification (SEC-13).
 * Ensures every org is eventually verified without a hardcoded 2,000-org ceiling.
 */
export async function listOrgsForAuditVerification(
  db: D1LikeDatabase,
  limit = 200,
): Promise<OrgRow[]> {
  const res = await db
    .prepare(
      `SELECT o.id, o.slug, o.name, COALESCE(o.billing_plan_tier, o.plan_tier) AS plan_tier,
              o.policy_json, o.trust_badge_public, o.security_email, o.active, o.created_at, o.updated_at
       FROM orgs o
       LEFT JOIN audit_log_checkpoints c ON c.org_id = o.id
       ORDER BY COALESCE(c.verified_at, '') ASC, o.created_at ASC
       LIMIT ?`,
    )
    .bind(Math.max(1, Math.min(limit, 500)))
    .all<OrgRow>();
  return res.results;
}

export interface OrgWithLatestPosture {
  readonly org: OrgRow;
  readonly latestSnapshot: {
    readonly id: string;
    readonly posture_score: number;
    readonly blast_radius_score: number;
    readonly grade: string;
    readonly identity_count: number;
    readonly static_key_count: number;
    readonly finding_count: number;
    readonly zero_static_keys: number;
    readonly created_at: string;
  } | null;
  readonly auditCheckpoint: AuditCheckpointRow | null;
}

/**
 * Single-query paginated `/admin` org overview (eliminates N+1 snapshot & audit queries — CR-29).
 */
export async function listOrgsWithLatestPosture(
  db: D1LikeDatabase,
  limit = 25,
  offset = 0,
): Promise<OrgWithLatestPosture[]> {
  const boundedLimit = Math.max(1, Math.min(limit, 100));
  const boundedOffset = Math.max(0, offset);
  const res = await db
    .prepare(
      `SELECT
         o.id, o.slug, o.name, COALESCE(o.billing_plan_tier, o.plan_tier) AS plan_tier, o.policy_json, o.trust_badge_public,
         o.security_email, o.active, o.created_at, o.updated_at,
         s.id AS snap_id, s.posture_score AS snap_posture_score,
         s.blast_radius_score AS snap_blast_radius_score, s.grade AS snap_grade,
         s.identity_count AS snap_identity_count, s.static_key_count AS snap_static_key_count,
         s.finding_count AS snap_finding_count, s.zero_static_keys AS snap_zero_static_keys,
         s.created_at AS snap_created_at,
         c.last_seq AS ck_last_seq, c.last_entry_hash AS ck_last_entry_hash,
         c.verified_at AS ck_verified_at, c.ok AS ck_ok,
         c.checkpoint_signature AS ck_sig, c.checkpoint_key_id AS ck_kid
       FROM orgs o
       LEFT JOIN inventory_snapshots s
         ON s.id = (
           SELECT s2.id FROM inventory_snapshots s2
           WHERE s2.org_id = o.id
           ORDER BY s2.created_at DESC, s2.rowid DESC
           LIMIT 1
         )
       LEFT JOIN audit_log_checkpoints c ON c.org_id = o.id
       ORDER BY o.created_at DESC
       LIMIT ? OFFSET ?`,
    )
    .bind(boundedLimit, boundedOffset)
    .all<Record<string, unknown>>();

  return res.results.map((r) => {
    const org: OrgRow = {
      id: String(r.id),
      slug: String(r.slug),
      name: String(r.name),
      plan_tier: r.plan_tier as PlanTier,
      policy_json: String(r.policy_json ?? '{}'),
      trust_badge_public: Number(r.trust_badge_public ?? 0),
      security_email: r.security_email ? String(r.security_email) : null,
      active: Number(r.active ?? 1),
      created_at: String(r.created_at),
      updated_at: String(r.updated_at),
    };
    const latestSnapshot = r.snap_id
      ? {
          id: String(r.snap_id),
          posture_score: Number(r.snap_posture_score ?? 0),
          blast_radius_score: Number(r.snap_blast_radius_score ?? 0),
          grade: String(r.snap_grade ?? 'low'),
          identity_count: Number(r.snap_identity_count ?? 0),
          static_key_count: Number(r.snap_static_key_count ?? 0),
          finding_count: Number(r.snap_finding_count ?? 0),
          zero_static_keys: Number(r.snap_zero_static_keys ?? 0),
          created_at: String(r.snap_created_at),
        }
      : null;
    const auditCheckpoint: AuditCheckpointRow | null = r.ck_verified_at
      ? {
          org_id: org.id,
          last_seq: Number(r.ck_last_seq ?? 0),
          last_entry_hash: String(r.ck_last_entry_hash ?? AUDIT_GENESIS_HASH),
          verified_at: String(r.ck_verified_at),
          ok: Number(r.ck_ok ?? 0),
          checkpoint_signature: r.ck_sig ? String(r.ck_sig) : null,
          checkpoint_key_id: r.ck_kid ? String(r.ck_kid) : null,
        }
      : null;
    return { org, latestSnapshot, auditCheckpoint };
  });
}

export async function createOrgApiKey(
  db: D1LikeDatabase,
  params: {
    readonly orgId: string;
    readonly label: string;
    readonly scopes?: readonly string[];
    readonly createdBy: string;
    readonly rawKey?: string;
    readonly pepper?: string;
  },
): Promise<{ readonly apiKeyId: string; readonly rawKey: string; readonly keyPrefix: string }> {
  const rawKey = params.rawKey ?? `nhi_live_${randomHex(24)}`;
  const keyMaterial = params.pepper ? `${params.pepper}:${rawKey}` : rawKey;
  const hashed = await hashApiKey(keyMaterial);
  const keyPrefix = rawKey.slice(0, Math.min(16, rawKey.length));
  const apiKeyId = `key_${randomHex(12)}`;
  const now = new Date().toISOString();
  const scopesJson = JSON.stringify(
    params.scopes ?? ['ingest:write', 'evidence:read', 'remediate:write', 'offboard:write'],
  );

  await db
    .prepare(
      `INSERT INTO api_keys (
         id, org_id, label, key_prefix, key_salt, key_hash_sha256,
         scopes_json, created_by, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      apiKeyId,
      params.orgId,
      params.label,
      keyPrefix,
      hashed.salt,
      hashed.hashHex,
      scopesJson,
      params.createdBy,
      now,
    )
    .run();

  return { apiKeyId, rawKey, keyPrefix };
}

/**
 * Authenticates `Authorization: Bearer <api_key>` using constant-time verification
 * against salted (+ optionally peppered) SHA-256 digests stored in `api_keys`.
 * Fails closed on unparseable `expires_at` and offloads `last_used_at` updates via `ctx.waitUntil` (CR-68).
 */
export async function authenticateBearerKey(
  request: Request,
  db: D1LikeDatabase,
  pepper?: string,
  ctx?: ExecutionContextLike,
): Promise<AuthenticatedKeyContext | null> {
  const authHeader = request.headers.get('authorization');
  if (!authHeader) return null;
  const match = /^Bearer[ \t]+([^\s]+)$/i.exec(authHeader.trim());
  if (!match) return null;

  const rawKey = match[1] ?? '';
  if (rawKey.length < 16 || rawKey.length > 256) {
    return null;
  }

  const keyPrefix16 = rawKey.slice(0, Math.min(16, rawKey.length));
  const keyPrefix12 = rawKey.slice(0, Math.min(12, rawKey.length));
  const candidates = await db
    .prepare(
      `SELECT k.*, o.slug AS org_slug, o.name AS org_name, COALESCE(o.billing_plan_tier, o.plan_tier) AS org_plan_tier, o.active AS org_active
       FROM api_keys k
       INNER JOIN orgs o ON o.id = k.org_id
       WHERE (k.key_prefix = ? OR k.key_prefix = ?) AND k.revoked_at IS NULL AND o.active = 1
       LIMIT 50`,
    )
    .bind(keyPrefix16, keyPrefix12)
    .all<ApiKeyRow & { org_slug: string; org_name: string; org_plan_tier: PlanTier; org_active: number }>();

  const keyMaterial = pepper ? `${pepper}:${rawKey}` : rawKey;
  const nowMs = Date.now();
  for (const row of candidates.results) {
    if (row.expires_at !== null && row.expires_at !== undefined) {
      const expMs = Date.parse(row.expires_at);
      // Fail closed on unparseable OR expired timestamps (CR-68)
      if (!Number.isFinite(expMs) || expMs <= nowMs) {
        continue;
      }
    }
    const valid = await verifyApiKey(keyMaterial, row.key_salt, row.key_hash_sha256);
    if (valid) {
      const lastUsedMs = row.last_used_at ? Date.parse(row.last_used_at) : 0;
      const shouldTouch = !Number.isFinite(lastUsedMs) || nowMs - lastUsedMs > 60_000;
      if (shouldTouch) {
        const updatePromise = db
          .prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
          .bind(new Date(nowMs).toISOString(), row.id)
          .run()
          .catch(() => undefined);
        if (ctx && typeof ctx.waitUntil === 'function') {
          ctx.waitUntil(updatePromise);
        } else {
          await updatePromise;
        }
      }

      let scopes: string[] = [];
      try {
        const parsed = JSON.parse(row.scopes_json) as unknown;
        if (Array.isArray(parsed)) {
          scopes = parsed.filter((s): s is string => typeof s === 'string');
        }
      } catch {
        scopes = [];
      }

      return {
        apiKeyId: row.id,
        orgId: row.org_id,
        orgSlug: row.org_slug,
        orgName: row.org_name,
        planTier: row.org_plan_tier,
        scopes,
        label: row.label,
      };
    }
  }

  return null;
}

// ---------------------------------------------------------------------------
// Hash-Chained Append-Only Audit Log (INV-3, CR-29, CR-62)
// ---------------------------------------------------------------------------

export interface AppendAuditParams {
  readonly orgId: string;
  readonly actorType: 'api_key' | 'github_app' | 'admin' | 'cron' | 'webhook' | 'system';
  readonly actorId: string;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

function isPrevHashUniqueConflict(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return msg.includes('unique');
}

export async function appendAuditLog(
  db: D1LikeDatabase,
  params: AppendAuditParams,
): Promise<{ readonly id: string; readonly prevHash: string; readonly entryHash: string }> {
  const details = params.details ?? {};
  assertZeroRawSecrets(
    {
      actorId: params.actorId,
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      details,
    },
    'audit_log',
  );

  const maxAttempts = 12;
  const detailsJson = JSON.stringify(details);

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const latest = await db
      .prepare('SELECT entry_hash FROM audit_log WHERE org_id = ? ORDER BY seq DESC LIMIT 1')
      .bind(params.orgId)
      .first<{ entry_hash: string }>();

    const prevHash = latest?.entry_hash ?? AUDIT_GENESIS_HASH;
    const id = `aud_${randomHex(12)}`;
    const createdAt = new Date().toISOString();

    const entryPayload: Record<string, unknown> = {
      id,
      orgId: params.orgId,
      actorType: params.actorType,
      actorId: params.actorId,
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      detailsJson,
      createdAt,
    };

    const entryHash = computeAuditChainHash(prevHash, entryPayload);

    try {
      await db
        .prepare(
          `INSERT INTO audit_log (
             id, org_id, actor_type, actor_id, action, resource_type,
             resource_id, details_json, prev_hash, entry_hash, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          params.orgId,
          params.actorType,
          params.actorId,
          params.action,
          params.resourceType,
          params.resourceId,
          detailsJson,
          prevHash,
          entryHash,
          createdAt,
        )
        .run();

      return { id, prevHash, entryHash };
    } catch (err) {
      if (isPrevHashUniqueConflict(err) && attempt < maxAttempts) {
        const randByte = new Uint8Array(1);
        globalThis.crypto.getRandomValues(randByte);
        const jitterMs = 2 + ((randByte[0] ?? 0) % 16) + attempt;
        await new Promise<void>((resolve) => setTimeout(resolve, jitterMs));
        continue;
      }
      throw err;
    }
  }

  throw new Error('Failed to append audit log entry after optimistic concurrency retries');
}

export async function verifyOrgAuditLog(
  db: D1LikeDatabase,
  orgId: string,
): Promise<{ readonly valid: boolean; readonly count: number; readonly headHash: string }> {
  const rows = await db
    .prepare(
      `SELECT id, org_id, actor_type, actor_id, action, resource_type,
              resource_id, details_json, prev_hash, entry_hash, created_at
       FROM audit_log
       WHERE org_id = ?
       ORDER BY seq ASC`,
    )
    .bind(orgId)
    .all<AuditLogRow>();

  const records: AuditChainRecord[] = rows.results.map((r) => ({
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
    payload: {
      id: r.id,
      orgId: r.org_id,
      actorType: r.actor_type,
      actorId: r.actor_id,
      action: r.action,
      resourceType: r.resource_type,
      resourceId: r.resource_id,
      detailsJson: r.details_json,
      createdAt: r.created_at,
    },
  }));

  const valid = verifyAuditChain(records, AUDIT_GENESIS_HASH);
  const headHash =
    rows.results.length > 0
      ? rows.results[rows.results.length - 1]!.entry_hash
      : AUDIT_GENESIS_HASH;

  return { valid, count: rows.results.length, headHash };
}

function buildAuditCheckpointPayload(params: {
  readonly orgId: string;
  readonly lastSeq: number;
  readonly lastEntryHash: string;
  readonly verifiedAt: string;
  readonly ok: number;
  readonly keyId: string;
}): Record<string, unknown> {
  return {
    schemaVersion: 'nhi.audit-checkpoint.v1',
    keyId: params.keyId,
    orgId: params.orgId,
    lastSeq: params.lastSeq,
    lastEntryHash: params.lastEntryHash,
    verifiedAt: params.verifiedAt,
    ok: params.ok,
  };
}

/**
 * Bounded incremental audit-chain verification using Ed25519-signed `audit_log_checkpoints` (CR-29, SEC-13).
 * - Verifies `checkpoint_signature` before trusting an existing checkpoint (falling back to full chain
 *   verification if signature is missing/invalid).
 * - Re-hashes ALL columns of the anchor row at `seq = cursorSeq` (detecting payload tampering even if `entry_hash` is preserved).
 * - Guards checkpoint upserts monotonically (`WHERE ok = 1 AND (excluded.ok = 0 OR excluded.last_seq >= last_seq)`)
 *   so concurrent runs can never clear a detected `ok = 0` tamper alert or roll `last_seq` backward.
 */
export async function verifyOrgAuditLogIncremental(
  db: D1LikeDatabase,
  orgId: string,
  pageSize = 500,
  signing?: ResolvedSigningKeys | null,
): Promise<{
  readonly valid: boolean;
  readonly checkedCount: number;
  readonly lastSeq: number;
  readonly headHash: string;
}> {
  const boundedPage = Math.max(1, Math.min(pageSize, 500));
  const existing = await db
    .prepare('SELECT * FROM audit_log_checkpoints WHERE org_id = ? LIMIT 1')
    .bind(orgId)
    .first<AuditCheckpointRow>();

  if (existing && existing.ok === 0) {
    return {
      valid: false,
      checkedCount: 0,
      lastSeq: existing.last_seq,
      headHash: existing.last_entry_hash,
    };
  }

  let cursorSeq = existing?.last_seq ?? 0;
  let expectedPrev = existing?.last_entry_hash ?? AUDIT_GENESIS_HASH;
  let fullRescan = false;

  if (existing && signing) {
    const hasSig =
      typeof existing.checkpoint_signature === 'string' &&
      existing.checkpoint_signature.length === 86 &&
      typeof existing.checkpoint_key_id === 'string' &&
      existing.checkpoint_key_id === signing.keyId;
    if (!hasSig) {
      fullRescan = true;
    } else {
      const ckPayload = buildAuditCheckpointPayload({
        orgId,
        lastSeq: existing.last_seq,
        lastEntryHash: existing.last_entry_hash,
        verifiedAt: existing.verified_at,
        ok: existing.ok,
        keyId: existing.checkpoint_key_id!,
      });
      const sigOk = await verifyCanonicalPayload(
        ckPayload,
        existing.checkpoint_signature!,
        signing.publicKeyJwk,
      );
      if (!sigOk) {
        fullRescan = true;
      }
    }
  }

  if (fullRescan) {
    cursorSeq = 0;
    expectedPrev = AUDIT_GENESIS_HASH;
  }

  const upsertCheckpoint = async (
    nextSeq: number,
    nextHash: string,
    okFlag: 0 | 1,
  ): Promise<void> => {
    const nowIso = new Date().toISOString();
    let ckSig: string | null = null;
    let ckKeyId: string | null = null;
    if (signing) {
      const ckPayload = buildAuditCheckpointPayload({
        orgId,
        lastSeq: nextSeq,
        lastEntryHash: nextHash,
        verifiedAt: nowIso,
        ok: okFlag,
        keyId: signing.keyId,
      });
      const signedCk = await signCanonicalPayload(ckPayload, signing.privateKeyJwk, signing.keyId);
      ckSig = signedCk.signatureB64Url;
      ckKeyId = signedCk.keyId;
    }

    await db
      .prepare(
        `INSERT INTO audit_log_checkpoints (
           org_id, last_seq, last_entry_hash, verified_at, ok, checkpoint_signature, checkpoint_key_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(org_id) DO UPDATE SET
           last_seq = excluded.last_seq,
           last_entry_hash = excluded.last_entry_hash,
           verified_at = excluded.verified_at,
           ok = excluded.ok,
           checkpoint_signature = excluded.checkpoint_signature,
           checkpoint_key_id = excluded.checkpoint_key_id
         WHERE audit_log_checkpoints.ok = 1
           AND (excluded.ok = 0 OR excluded.last_seq >= audit_log_checkpoints.last_seq)`,
      )
      .bind(orgId, nextSeq, nextHash, nowIso, okFlag, ckSig, ckKeyId)
      .run();
  };

  // Re-hash the FULL anchor row at `seq = cursorSeq` before trusting the checkpoint (SEC-13)
  if (!fullRescan && cursorSeq > 0) {
    const anchor = await db
      .prepare(
        `SELECT seq, id, org_id, actor_type, actor_id, action, resource_type,
                resource_id, details_json, prev_hash, entry_hash, created_at
         FROM audit_log
         WHERE org_id = ? AND seq = ?
         LIMIT 1`,
      )
      .bind(orgId, cursorSeq)
      .first<AuditLogRow>();

    const anchorValid = (() => {
      if (!anchor) return false;
      if (!constantTimeEqual(anchor.entry_hash, expectedPrev)) return false;
      try {
        const recomputedAnchorHash = computeAuditChainHash(anchor.prev_hash, {
          id: anchor.id,
          orgId: anchor.org_id,
          actorType: anchor.actor_type,
          actorId: anchor.actor_id,
          action: anchor.action,
          resourceType: anchor.resource_type,
          resourceId: anchor.resource_id,
          detailsJson: anchor.details_json,
          createdAt: anchor.created_at,
        });
        return constantTimeEqual(recomputedAnchorHash, expectedPrev);
      } catch {
        return false;
      }
    })();

    if (!anchorValid) {
      await upsertCheckpoint(cursorSeq, expectedPrev, 0);
      return { valid: false, checkedCount: 0, lastSeq: cursorSeq, headHash: expectedPrev };
    }
  }

  let totalChecked = 0;
  let valid = true;

  const verifyBatch = (rows: AuditLogRow[]): boolean => {
    const records: AuditChainRecord[] = rows.map((r) => ({
      prevHash: r.prev_hash,
      entryHash: r.entry_hash,
      payload: {
        id: r.id,
        orgId: r.org_id,
        actorType: r.actor_type,
        actorId: r.actor_id,
        action: r.action,
        resourceType: r.resource_type,
        resourceId: r.resource_id,
        detailsJson: r.details_json,
        createdAt: r.created_at,
      },
    }));
    return verifyAuditChain(records, expectedPrev);
  };

  if (fullRescan) {
    // Full chain fallback when checkpoint signature was missing or invalid (SEC-13)
    while (true) {
      const batch = await db
        .prepare(
          `SELECT seq, id, org_id, actor_type, actor_id, action, resource_type,
                  resource_id, details_json, prev_hash, entry_hash, created_at
           FROM audit_log
           WHERE org_id = ? AND seq > ?
           ORDER BY seq ASC
           LIMIT ?`,
        )
        .bind(orgId, cursorSeq, boundedPage)
        .all<AuditLogRow>();

      if (batch.results.length === 0) break;
      totalChecked += batch.results.length;
      if (!verifyBatch(batch.results)) {
        valid = false;
        break;
      }
      const last = batch.results[batch.results.length - 1]!;
      cursorSeq = last.seq;
      expectedPrev = last.entry_hash;
      if (batch.results.length < boundedPage) break;
    }
  } else {
    const rows = await db
      .prepare(
        `SELECT seq, id, org_id, actor_type, actor_id, action, resource_type,
                resource_id, details_json, prev_hash, entry_hash, created_at
         FROM audit_log
         WHERE org_id = ? AND seq > ?
         ORDER BY seq ASC
         LIMIT ?`,
      )
      .bind(orgId, cursorSeq, boundedPage)
      .all<AuditLogRow>();

    totalChecked = rows.results.length;
    valid = verifyBatch(rows.results);
    if (valid && rows.results.length > 0) {
      const last = rows.results[rows.results.length - 1]!;
      cursorSeq = last.seq;
      expectedPrev = last.entry_hash;
    }
  }

  await upsertCheckpoint(cursorSeq, expectedPrev, valid ? 1 : 0);

  return {
    valid,
    checkedCount: totalChecked,
    lastSeq: cursorSeq,
    headHash: expectedPrev,
  };
}

export async function appendAdminAuditLog(
  db: D1LikeDatabase,
  params: {
    readonly actorType: 'admin' | 'cron' | 'system' | 'anonymous' | 'api_key' | 'webhook' | 'github_app';
    readonly actorId: string;
    readonly action: string;
    readonly targetOrgId?: string | null;
    readonly details?: Readonly<Record<string, unknown>>;
  },
): Promise<{ readonly id: string }> {
  const details = params.details ?? {};
  assertZeroRawSecrets(
    {
      actorId: params.actorId,
      action: params.action,
      targetOrgId: params.targetOrgId ?? null,
      details,
    },
    'admin_audit_log',
  );
  const id = `adm_${randomHex(12)}`;
  const createdAt = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO admin_audit_log (
         id, actor_type, actor_id, action, target_org_id, details_json, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.actorType,
      params.actorId.slice(0, 128),
      params.action.slice(0, 96),
      params.targetOrgId ?? null,
      JSON.stringify(details),
      createdAt,
    )
    .run();
  return { id };
}

export async function listRecentAdminAuditLogs(
  db: D1LikeDatabase,
  limit = 50,
): Promise<AdminAuditLogRow[]> {
  const res = await db
    .prepare('SELECT * FROM admin_audit_log ORDER BY seq DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 200)))
    .all<AdminAuditLogRow>();
  return res.results;
}

export async function listRecentAuditLogs(
  db: D1LikeDatabase,
  limit = 50,
): Promise<AuditLogRow[]> {
  const res = await db
    .prepare('SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 200)))
    .all<AuditLogRow>();
  return res.results;
}

// ---------------------------------------------------------------------------
// Inventory Snapshot Ingestion (Atomic DB.batch + Zero Plaintext PII — CR-07, CR-23, CR-27)
// ---------------------------------------------------------------------------

export interface PersistSnapshotInput {
  readonly org: OrgRow;
  readonly source: 'cli' | 'github_action' | 'github_app' | 'mcp' | 'api';
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings?: readonly WorkflowFinding[];
  readonly filesScanned?: number;
  readonly actorType: 'api_key' | 'github_app' | 'admin' | 'system';
  readonly actorId: string;
  readonly now?: string;
}

export interface PersistedSnapshotResult {
  readonly snapshotId: string;
  readonly digestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
  readonly r2Key: string;
  readonly report: BlastRadiusReport;
  readonly createdAt: string;
}

export async function persistInventorySnapshot(
  env: WorkerEnv,
  input: PersistSnapshotInput,
): Promise<PersistedSnapshotResult> {
  assertZeroRawSecrets(
    { identities: input.identities, workflowFindings: input.workflowFindings ?? [] },
    'persistInventorySnapshot',
  );

  const signing = resolveSigningKeys(env);
  if (!signing) {
    throw new Error('Ed25519 signing key is not configured');
  }

  let orgPolicy: Partial<PolicyConfig> = {};
  try {
    orgPolicy = JSON.parse(input.org.policy_json || '{}') as Partial<PolicyConfig>;
  } catch {
    orgPolicy = {};
  }

  const nowIso = input.now ?? new Date().toISOString();
  const salt = resolveFingerprintSalt(env);

  // Evaluate policies with original metadata (including ownerEmail for offboardedOwners policy match),
  // then strip plaintext ownerEmail and store ONLY salted HMAC-SHA256 digests in D1 & R2 (CR-23).
  const evalIdentities: NhiRecord[] = input.identities.map((id) => ({
    ...id,
    orgId: input.org.id,
  }));

  const filesScanned =
    typeof input.filesScanned === 'number' && Number.isInteger(input.filesScanned) && input.filesScanned >= 0
      ? input.filesScanned
      : (input.workflowFindings?.length ?? 0) > 0
        ? new Set((input.workflowFindings ?? []).map((f) => f.filePath)).size
        : 0;

  const report = evaluatePolicies({
    orgId: input.org.id,
    identities: evalIdentities,
    workflowFindings: input.workflowFindings ?? [],
    policy: orgPolicy,
    now: nowIso,
    filesScanned,
  });

  // Build PII-free persisted identities: strip `ownerEmail` AND detect email-formatted `ownerHandle`
  // (`/@/`), hashing both to `email-hash:<12hex>` and populating `ownerEmailHash` (CR-23, SEC-10).
  const persistedIdentities: NhiRecord[] = [];
  const computedRows: Array<{
    readonly rowId: string;
    readonly origId: string;
    readonly ident: NhiRecord;
    readonly fingerprint: string;
    readonly ownerEmailHash: string | null;
  }> = [];
  const emailRedactions = new Map<string, string>();

  for (const ident of evalIdentities) {
    const rowId = `nhi_${randomHex(10)}`;
    const fingerprint = /^[0-9a-f]{64}$/i.test(ident.fingerprintHmac)
      ? ident.fingerprintHmac.toLowerCase()
      : await fingerprintIdentifier(salt, `${ident.provider}:${ident.kind}:${ident.id}`);

    const rawOwnerEmail = ident.ownerEmail?.trim();
    const rawOwnerHandle = ident.ownerHandle?.trim();
    const handleHasEmail = Boolean(rawOwnerHandle && /@/.test(rawOwnerHandle));

    const emailHashFromEmail = rawOwnerEmail
      ? await fingerprintIdentifier(salt, rawOwnerEmail.toLowerCase())
      : null;
    const emailHashFromHandle = handleHasEmail
      ? await fingerprintIdentifier(salt, rawOwnerHandle!.toLowerCase())
      : null;

    const ownerEmailHash =
      emailHashFromEmail ??
      emailHashFromHandle ??
      (typeof ident.metadata?.ownerEmailHash === 'string' &&
      /^[0-9a-f]{64}$/i.test(ident.metadata.ownerEmailHash)
        ? ident.metadata.ownerEmailHash.toLowerCase()
        : null);

    if (rawOwnerEmail && emailHashFromEmail) {
      emailRedactions.set(rawOwnerEmail.toLowerCase(), `email-hash:${emailHashFromEmail.slice(0, 12)}`);
    }
    let sanitizedOwnerHandle = ident.ownerHandle;
    if (handleHasEmail && emailHashFromHandle) {
      const handleToken = `email-hash:${emailHashFromHandle.slice(0, 12)}`;
      emailRedactions.set(rawOwnerHandle!.toLowerCase(), handleToken);
      sanitizedOwnerHandle = handleToken;
    }

    const { ownerEmail: _strippedEmail, ...rest } = ident;
    const sanitizedIdent: NhiRecord = {
      ...rest,
      ownerHandle: sanitizedOwnerHandle,
      fingerprintHmac: fingerprint,
      credentialStatus: ident.credentialStatus ?? 'active',
      ...(ownerEmailHash
        ? {
            metadata: {
              ...(ident.metadata ?? {}),
              ownerEmailHash,
            },
          }
        : {}),
    };
    persistedIdentities.push(sanitizedIdent);
    computedRows.push({
      rowId,
      origId: ident.id,
      ident: sanitizedIdent,
      fingerprint,
      ownerEmailHash,
    });
  }

  // Hash/redact email-formatted entries in `report.appliedPolicy.offboardedOwners` (SEC-10)
  const sanitizedOffboardedOwners: string[] = [];
  for (const entry of report.appliedPolicy.offboardedOwners) {
    const trimmed = entry.trim();
    if (/@/.test(trimmed)) {
      const h = await fingerprintIdentifier(salt, trimmed.toLowerCase());
      const token = `email-hash:${h.slice(0, 12)}`;
      emailRedactions.set(trimmed.toLowerCase(), token);
      sanitizedOffboardedOwners.push(token);
    } else {
      sanitizedOffboardedOwners.push(entry);
    }
  }

  // Case-insensitive email redaction across displayLabel, title, description, resourceLabel, and remediationHint (SEC-10)
  const redactionPairs: Array<{ readonly re: RegExp; readonly token: string }> = [];
  for (const [emailLower, token] of emailRedactions.entries()) {
    const escaped = emailLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    redactionPairs.push({ re: new RegExp(escaped, 'gi'), token });
  }
  const sanitizePiiText = (text: string): string => {
    let out = text;
    for (const pair of redactionPairs) {
      out = out.replace(pair.re, pair.token);
    }
    return out;
  };

  // Scrub any collected emails from persisted identity displayLabel as well (SEC-10)
  const finalPersistedIdentities: NhiRecord[] =
    redactionPairs.length === 0
      ? persistedIdentities
      : persistedIdentities.map((ident) => ({
          ...ident,
          displayLabel: sanitizePiiText(ident.displayLabel),
        }));
  const finalComputedRows =
    redactionPairs.length === 0
      ? computedRows
      : computedRows.map((row, idx) => ({
          ...row,
          ident: finalPersistedIdentities[idx]!,
        }));

  const sanitizedReport: BlastRadiusReport = {
    ...report,
    appliedPolicy: {
      ...report.appliedPolicy,
      offboardedOwners: sanitizedOffboardedOwners,
    },
    findings:
      redactionPairs.length === 0
        ? report.findings
        : report.findings.map((f) => ({
            ...f,
            title: sanitizePiiText(f.title),
            description: sanitizePiiText(f.description),
            resourceLabel: sanitizePiiText(f.resourceLabel),
            remediationHint: sanitizePiiText(f.remediationHint),
          })),
  };

  const snapshotId = `snap_${randomHex(12)}`;
  // Embed `keyId` INSIDE `snapshotPayload` so the Ed25519 signature binds it (SEC-19)
  const snapshotPayload = {
    schemaVersion: SCHEMA_VERSIONS.inventorySnapshot,
    keyId: signing.keyId,
    snapshotId,
    orgId: input.org.id,
    orgSlug: input.org.slug,
    source: input.source,
    createdAt: nowIso,
    filesScanned,
    identities: finalPersistedIdentities,
    workflowFindings: input.workflowFindings ?? [],
    report: sanitizedReport,
  };

  const signed = await signCanonicalPayload(
    snapshotPayload,
    signing.privateKeyJwk,
    signing.keyId,
  );

  // Sign `nhi.trust-attestation.v1` ONCE at ingest time and persist in D1 (eliminates re-signing oracle — SEC-04)
  const trustAttestationPayload = {
    schemaVersion: 'nhi.trust-attestation.v1',
    keyId: signing.keyId,
    orgSlug: input.org.slug,
    orgName: input.org.name,
    snapshotId,
    snapshotDigestSha256: signed.digestSha256,
    postureScore: sanitizedReport.postureScore,
    blastRadiusScore: sanitizedReport.blastRadiusScore,
    grade: sanitizedReport.grade,
    staticKeyCount: sanitizedReport.staticKeyCount,
    zeroStaticKeys: sanitizedReport.zeroStaticKeys,
    identityCount: sanitizedReport.totalIdentities,
    observedAt: nowIso,
  };
  const signedTrustAttestation = await signCanonicalPayload(
    trustAttestationPayload,
    signing.privateKeyJwk,
    signing.keyId,
  );
  const trustAttestationJson = JSON.stringify({
    canonicalPayload: signedTrustAttestation.canonicalJson,
    digestSha256: signedTrustAttestation.digestSha256,
    signatureB64Url: signedTrustAttestation.signatureB64Url,
    keyId: signedTrustAttestation.keyId,
  });

  const r2Key = `orgs/${input.org.id}/snapshots/${snapshotId}.json`;
  await env.ARTIFACTS.put(
    r2Key,
    JSON.stringify({
      ...snapshotPayload,
      digestSha256: signed.digestSha256,
      signatureB64Url: signed.signatureB64Url,
      keyId: signed.keyId,
    }),
    {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
      customMetadata: {
        orgId: input.org.id,
        snapshotId,
        digestSha256: signed.digestSha256,
      },
    },
  );

  // Build atomic D1 batch respecting D1's 100-bound-parameter-per-statement cap (CR-07):
  // - inventory_snapshots: 19 params
  // - nhi_identities: 24 columns -> chunk by 4 rows (96 params <= 100)
  // - findings: 17 columns -> chunk by 5 rows (85 params <= 100)
  const batchStatements: D1PreparedStatementLike[] = [];

  batchStatements.push(
    env.DB.prepare(
      `INSERT INTO inventory_snapshots (
         id, org_id, source, schema_version, identity_count, static_key_count,
         orphaned_count, finding_count, files_scanned, zero_static_keys,
         blast_radius_score, posture_score, grade,
         digest_sha256, ed25519_signature, key_id, payload_r2_key, trust_attestation_json, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      snapshotId,
      input.org.id,
      input.source,
      SCHEMA_VERSIONS.inventorySnapshot,
      sanitizedReport.totalIdentities,
      sanitizedReport.staticKeyCount,
      sanitizedReport.orphanedCount,
      sanitizedReport.findings.length,
      filesScanned,
      sanitizedReport.zeroStaticKeys ? 1 : 0,
      sanitizedReport.blastRadiusScore,
      sanitizedReport.postureScore,
      sanitizedReport.grade,
      signed.digestSha256,
      signed.signatureB64Url,
      signed.keyId,
      r2Key,
      trustAttestationJson,
      nowIso,
    ),
  );

  const identityIdMap = new Map<string, string>();
  const NHI_CHUNK_SIZE = 4; // 4 * 24 = 96 params <= 100
  const nhiTuple = '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)';
  for (let i = 0; i < finalComputedRows.length; i += NHI_CHUNK_SIZE) {
    const chunk = finalComputedRows.slice(i, i + NHI_CHUNK_SIZE);
    const placeholders = chunk.map(() => nhiTuple).join(', ');
    const params: unknown[] = [];
    for (const item of chunk) {
      identityIdMap.set(item.origId, item.rowId);
      const ident = item.ident;
      params.push(
        item.rowId,
        input.org.id,
        snapshotId,
        ident.provider,
        ident.kind,
        item.fingerprint,
        ident.displayLabel.slice(0, 200),
        ident.keyPrefix ? ident.keyPrefix.slice(0, 16) : null,
        ident.repository ?? null,
        ident.environment ?? null,
        ident.ownerHandle ?? null,
        item.ownerEmailHash,
        ident.ownerActive ? 1 : 0,
        ident.credentialStatus ?? 'active',
        ident.isStaticKey ? 1 : 0,
        ident.isShortLived ? 1 : 0,
        ident.privilegeLevel,
        JSON.stringify(ident.scopes ?? []),
        ident.rotationProofHash && /^[0-9a-f]{64}$/i.test(ident.rotationProofHash)
          ? ident.rotationProofHash.toLowerCase()
          : null,
        ident.createdAt || nowIso,
        ident.lastUsedAt ?? null,
        ident.lastRotatedAt ?? null,
        ident.expiresAt ?? null,
        nowIso,
      );
    }
    batchStatements.push(
      env.DB.prepare(
        `INSERT INTO nhi_identities (
           id, org_id, snapshot_id, provider, kind, fingerprint_hmac, display_label,
           key_prefix, repository, environment, owner_handle, owner_email_hash,
           owner_active, credential_status, is_static_key, is_short_lived, privilege_level,
           scopes_json, rotation_proof_hash, identity_created_at, last_used_at,
           last_rotated_at, expires_at, observed_at
         ) VALUES ${placeholders}`,
      ).bind(...params),
    );
  }

  const FINDING_CHUNK_SIZE = 5; // 5 * 17 = 85 params <= 100
  const findingTuple = "(?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)";
  for (let i = 0; i < sanitizedReport.findings.length; i += FINDING_CHUNK_SIZE) {
    const chunk = sanitizedReport.findings.slice(i, i + FINDING_CHUNK_SIZE);
    const placeholders = chunk.map(() => findingTuple).join(', ');
    const params: unknown[] = [];
    for (const finding of chunk) {
      const fId = `fnd_${randomHex(10)}`;
      const mappedNhiId = identityIdMap.get(finding.resourceId) ?? null;
      params.push(
        fId,
        input.org.id,
        snapshotId,
        mappedNhiId,
        finding.ruleId,
        finding.category,
        finding.provider,
        finding.severity,
        finding.resourceLabel,
        finding.title,
        finding.description,
        finding.remediationType,
        finding.scoreImpact,
        JSON.stringify(finding.complianceControls),
        nowIso,
        nowIso,
      );
    }
    batchStatements.push(
      env.DB.prepare(
        `INSERT INTO findings (
           id, org_id, snapshot_id, nhi_id, rule_id, category, provider, severity,
           status, resource_ref, title, description, remediation_type, score_impact,
           compliance_controls_json, first_seen_at, updated_at
         ) VALUES ${placeholders}`,
      ).bind(...params),
    );
  }

  try {
    await env.DB.batch(batchStatements);
  } catch (err) {
    // Best-effort cleanup of R2 object if atomic D1 batch fails (CR-07)
    try {
      await env.ARTIFACTS.delete(r2Key);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }

  await appendAuditLog(env.DB, {
    orgId: input.org.id,
    actorType: input.actorType,
    actorId: input.actorId,
    action: 'snapshot.ingested',
    resourceType: 'inventory_snapshot',
    resourceId: snapshotId,
    details: {
      source: input.source,
      identityCount: sanitizedReport.totalIdentities,
      findingCount: sanitizedReport.findings.length,
      filesScanned,
      zeroStaticKeys: sanitizedReport.zeroStaticKeys,
      blastRadiusScore: sanitizedReport.blastRadiusScore,
      postureScore: sanitizedReport.postureScore,
      grade: sanitizedReport.grade,
      digestSha256: signed.digestSha256,
    },
  });

  return {
    snapshotId,
    digestSha256: signed.digestSha256,
    signatureB64Url: signed.signatureB64Url,
    keyId: signed.keyId,
    r2Key,
    report: sanitizedReport,
    createdAt: nowIso,
  };
}

export async function getLatestSnapshotForOrg(
  db: D1LikeDatabase,
  orgId: string,
): Promise<SnapshotRow | null> {
  return db
    .prepare(
      'SELECT * FROM inventory_snapshots WHERE org_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1',
    )
    .bind(orgId)
    .first<SnapshotRow>();
}

export async function loadSnapshotPayloadFromR2(
  env: WorkerEnv,
  orgId: string,
  snapshot: SnapshotRow,
): Promise<{
  readonly identities: readonly NhiRecord[];
  readonly workflowFindings: readonly WorkflowFinding[];
  readonly report: BlastRadiusReport;
} | null> {
  if (!snapshot.payload_r2_key.startsWith(`orgs/${orgId}/`)) {
    return null;
  }
  const obj = await env.ARTIFACTS.get(snapshot.payload_r2_key);
  if (!obj) return null;
  // Bound R2 object size before JSON parsing (CR-68)
  if (typeof obj.size === 'number' && obj.size > MAX_R2_JSON_BYTES) {
    return null;
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = await obj.json<Record<string, unknown>>();
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  if (parsed.orgId !== orgId || parsed.snapshotId !== snapshot.id || !parsed.report) {
    return null;
  }
  if (typeof parsed.keyId !== 'string' || parsed.keyId !== snapshot.key_id) {
    return null;
  }

  const unsignedPayload: Record<string, unknown> = {
    schemaVersion: parsed.schemaVersion,
    keyId: parsed.keyId,
    snapshotId: parsed.snapshotId,
    orgId: parsed.orgId,
    orgSlug: parsed.orgSlug,
    source: parsed.source,
    createdAt: parsed.createdAt,
    ...(parsed.filesScanned !== undefined ? { filesScanned: parsed.filesScanned } : {}),
    identities: parsed.identities,
    workflowFindings: parsed.workflowFindings,
    report: parsed.report,
  };
  const recomputedDigest = sha256Hex(canonicalJson(unsignedPayload));
  if (!constantTimeEqual(recomputedDigest, snapshot.digest_sha256)) {
    return null;
  }

  // Verify ingest-time Ed25519 signature over canonical snapshot payload (SEC-04, SEC-19)
  const signing = resolveSigningKeys(env);
  if (!signing || snapshot.key_id !== signing.keyId) {
    return null;
  }
  const sigValid = await verifyCanonicalPayload(
    unsignedPayload,
    snapshot.ed25519_signature,
    signing.publicKeyJwk,
  );
  if (!sigValid) {
    return null;
  }

  return {
    identities: (Array.isArray(parsed.identities) ? parsed.identities : []) as NhiRecord[],
    workflowFindings: (Array.isArray(parsed.workflowFindings) ? parsed.workflowFindings : []) as WorkflowFinding[],
    report: parsed.report as BlastRadiusReport,
  };
}

export interface VerifiedTrustAttestation {
  readonly canonicalPayload: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly digestSha256: string;
  readonly signatureB64Url: string;
  readonly keyId: string;
}

const CANONICAL_ED25519_SIG_RE = /^[A-Za-z0-9_-]{85}[AQgw]$/;

/**
 * Verifies the ingest-signed `inventory_snapshots.trust_attestation_json` against the Worker's
 * Ed25519 public key AND checks parity with all D1 org/snapshot columns (SEC-04).
 * Returns `null` (fail closed) on missing, malformed, or tampered attestations/metrics.
 */
export async function verifyPersistedTrustAttestation(
  org: OrgRow,
  snapshot: SnapshotRow,
  signing: ResolvedSigningKeys,
): Promise<VerifiedTrustAttestation | null> {
  if (!snapshot.trust_attestation_json || typeof snapshot.trust_attestation_json !== 'string') {
    return null;
  }
  let envelope: Record<string, unknown>;
  try {
    const raw = JSON.parse(snapshot.trust_attestation_json) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    envelope = raw as Record<string, unknown>;
  } catch {
    return null;
  }

  const canonicalPayload = envelope.canonicalPayload;
  const digestSha256 = envelope.digestSha256;
  const signatureB64Url = envelope.signatureB64Url;
  const keyId = envelope.keyId;

  if (
    typeof canonicalPayload !== 'string' ||
    typeof digestSha256 !== 'string' ||
    typeof signatureB64Url !== 'string' ||
    typeof keyId !== 'string' ||
    keyId.trim().length === 0 ||
    keyId !== signing.keyId ||
    keyId !== snapshot.key_id ||
    !/^[0-9a-f]{64}$/.test(digestSha256) ||
    !CANONICAL_ED25519_SIG_RE.test(signatureB64Url)
  ) {
    return null;
  }

  if (!constantTimeEqual(sha256Hex(canonicalPayload), digestSha256)) {
    return null;
  }

  let payload: Record<string, unknown>;
  try {
    const rawPayload = JSON.parse(canonicalPayload) as unknown;
    if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) return null;
    payload = rawPayload as Record<string, unknown>;
  } catch {
    return null;
  }

  if (canonicalJson(payload) !== canonicalPayload) {
    return null;
  }

  // Verify ALL 13 signed claims match the D1 org + snapshot rows (catches any D1 metric tampering)
  if (
    payload.schemaVersion !== 'nhi.trust-attestation.v1' ||
    payload.keyId !== signing.keyId ||
    payload.orgSlug !== org.slug ||
    payload.orgName !== org.name ||
    payload.snapshotId !== snapshot.id ||
    payload.snapshotDigestSha256 !== snapshot.digest_sha256 ||
    payload.postureScore !== snapshot.posture_score ||
    payload.blastRadiusScore !== snapshot.blast_radius_score ||
    payload.grade !== snapshot.grade ||
    payload.staticKeyCount !== snapshot.static_key_count ||
    payload.zeroStaticKeys !== (snapshot.zero_static_keys === 1) ||
    payload.identityCount !== snapshot.identity_count ||
    payload.observedAt !== snapshot.created_at
  ) {
    return null;
  }

  const sigValid = await verifyCanonicalPayload(payload, signatureB64Url, signing.publicKeyJwk);
  if (!sigValid) {
    return null;
  }

  return {
    canonicalPayload,
    payload,
    digestSha256,
    signatureB64Url,
    keyId,
  };
}

export async function getOrgIdentitiesForSnapshot(
  db: D1LikeDatabase,
  orgId: string,
  snapshotId: string,
): Promise<Record<string, unknown>[]> {
  const res = await db
    .prepare(
      `SELECT id, provider, kind, fingerprint_hmac, display_label, key_prefix,
              repository, environment, owner_handle, owner_active, credential_status,
              is_static_key, is_short_lived, privilege_level, scopes_json,
              identity_created_at, last_used_at, last_rotated_at, expires_at, observed_at
       FROM nhi_identities
       WHERE org_id = ? AND snapshot_id = ?
       ORDER BY is_static_key DESC, display_label ASC`,
    )
    .bind(orgId, snapshotId)
    .all<Record<string, unknown>>();
  return res.results;
}

export async function getOrgFindingsForSnapshot(
  db: D1LikeDatabase,
  orgId: string,
  snapshotId: string,
): Promise<FindingRow[]> {
  const res = await db
    .prepare(
      `SELECT * FROM findings
       WHERE org_id = ? AND snapshot_id = ?
       ORDER BY score_impact DESC, severity ASC`,
    )
    .bind(orgId, snapshotId)
    .all<FindingRow>();
  return res.results;
}

export async function buildSignedOrgEvidence(
  env: WorkerEnv,
  org: OrgRow,
  snapshot: SnapshotRow,
  ctx?: ExecutionContextLike,
): Promise<{
  readonly bundle: EvidenceBundle;
  readonly vanta: VantaCustomEvidencePayload;
  readonly drata: DrataCustomEvidencePayload;
  readonly markdown: string;
}> {
  const signing = resolveSigningKeys(env);
  if (!signing) {
    throw new Error('Ed25519 signing key is not configured');
  }

  const r2Data = await loadSnapshotPayloadFromR2(env, org.id, snapshot);
  if (!r2Data) {
    throw new EvidenceIntegrityError(
      'Snapshot artifact is unavailable or failed canonical SHA-256 integrity verification against D1',
    );
  }
  const report: BlastRadiusReport = r2Data.report;

  const periodEnd = snapshot.created_at;
  const endMs = Date.parse(periodEnd);
  const periodStart = new Date((Number.isFinite(endMs) ? endMs : Date.now()) - 30 * 86_400_000).toISOString();

  const bundleId = `evd_${sha256Hex(`${org.id}:${snapshot.id}:${snapshot.digest_sha256}`).slice(0, 16)}`;
  const bundle = await generateEvidenceBundle({
    bundleId,
    orgId: org.id,
    orgName: org.name,
    periodStart,
    periodEnd,
    report,
    privateKeyJwk: signing.privateKeyJwk,
    keyId: signing.keyId,
    snapshotDigestSha256: snapshot.digest_sha256,
    generatedAt: snapshot.created_at,
  });

  const vanta = buildVantaCustomEvidence(bundle);
  const drata = buildDrataCustomEvidence(bundle);
  const markdown = renderEvidenceMarkdown(bundle);

  // Offload non-critical R2 Class-A evidence write via ctx.waitUntil when available (CR-68)
  const putPromise = env.ARTIFACTS.put(
    `orgs/${org.id}/evidence/${bundleId}.json`,
    JSON.stringify(bundle),
    {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
      customMetadata: { orgId: org.id, bundleId, digestSha256: bundle.digestSha256 },
    },
  ).catch(() => undefined);

  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(putPromise);
  } else {
    await putPromise;
  }

  return { bundle, vanta, drata, markdown };
}

// ---------------------------------------------------------------------------
// Webhook Replay Deduplication, Installations, Setup States, Sessions, Subscriptions, Canary Runs
// ---------------------------------------------------------------------------

export async function claimWebhookDelivery(
  db: D1LikeDatabase,
  provider: 'github' | 'polar' | 'vanta' | 'drata' | 'custom',
  deliveryId: string,
  payloadSha256: string,
  ttlSeconds = 86_400 * 7,
): Promise<boolean> {
  const now = new Date();
  const expires = new Date(now.getTime() + ttlSeconds * 1000);
  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO webhook_deliveries (
         provider, delivery_id, payload_sha256, received_at, expires_at
       ) VALUES (?, ?, ?, ?, ?)`,
    )
    .bind(
      provider,
      deliveryId.slice(0, 128),
      payloadSha256,
      now.toISOString(),
      expires.toISOString(),
    )
    .run();

  return Number(res.meta?.changes ?? 0) === 1;
}

export async function hasWebhookDelivery(
  db: D1LikeDatabase,
  provider: 'github' | 'polar' | 'vanta' | 'drata' | 'custom',
  deliveryId: string,
): Promise<boolean> {
  const row = await db
    .prepare('SELECT 1 AS found FROM webhook_deliveries WHERE provider = ? AND delivery_id = ? LIMIT 1')
    .bind(provider, deliveryId.slice(0, 128))
    .first<{ found: number }>();
  return Number(row?.found) === 1;
}

export async function deleteWebhookDelivery(
  db: D1LikeDatabase,
  provider: 'github' | 'polar' | 'vanta' | 'drata' | 'custom',
  deliveryId: string,
): Promise<void> {
  await db
    .prepare('DELETE FROM webhook_deliveries WHERE provider = ? AND delivery_id = ?')
    .bind(provider, deliveryId.slice(0, 128))
    .run();
}

export async function pruneExpiredWebhookDeliveries(
  db: D1LikeDatabase,
  nowIso: string = new Date().toISOString(),
): Promise<number> {
  const res = await db
    .prepare('DELETE FROM webhook_deliveries WHERE expires_at < ?')
    .bind(nowIso)
    .run();
  return Number(res.meta?.changes ?? 0);
}

export async function pruneOldCanaryRuns(
  db: D1LikeDatabase,
  cutoffIso: string,
): Promise<number> {
  const res = await db
    .prepare('DELETE FROM canary_runs WHERE finished_at < ?')
    .bind(cutoffIso)
    .run();
  return Number(res.meta?.changes ?? 0);
}

export async function getActiveGitHubInstallation(
  db: D1LikeDatabase,
  orgId: string,
  accountLogin?: string,
): Promise<GitHubInstallationRow | null> {
  if (accountLogin) {
    return db
      .prepare(
        `SELECT * FROM github_installations
         WHERE org_id = ? AND LOWER(account_login) = LOWER(?) AND active = 1 AND suspended_at IS NULL
         ORDER BY updated_at DESC LIMIT 1`,
      )
      .bind(orgId, accountLogin.trim())
      .first<GitHubInstallationRow>();
  }
  return db
    .prepare(
      `SELECT * FROM github_installations
       WHERE org_id = ? AND active = 1 AND suspended_at IS NULL
       ORDER BY updated_at DESC LIMIT 1`,
    )
    .bind(orgId)
    .first<GitHubInstallationRow>();
}

export async function createGitHubSetupState(
  db: D1LikeDatabase,
  orgId: string,
  ttlSeconds = 900,
): Promise<{ readonly stateToken: string; readonly expiresAt: string }> {
  const stateToken = `ghs_state_${randomHex(24)}`;
  const stateHash = await sha256HexAsync(stateToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();

  await db
    .prepare(
      `INSERT INTO github_setup_states (state_token_hash, org_id, created_at, expires_at, used_at)
       VALUES (?, ?, ?, ?, NULL)`,
    )
    .bind(stateHash, orgId, now.toISOString(), expiresAt)
    .run();

  return { stateToken, expiresAt };
}

export async function consumeGitHubSetupState(
  db: D1LikeDatabase,
  stateToken: string,
): Promise<{ readonly orgId: string } | null> {
  if (!stateToken || stateToken.length < 16 || stateToken.length > 128) return null;
  const stateHash = await sha256HexAsync(stateToken);
  const nowIso = new Date().toISOString();

  const row = await db
    .prepare(
      `SELECT org_id, expires_at, used_at FROM github_setup_states
       WHERE state_token_hash = ? LIMIT 1`,
    )
    .bind(stateHash)
    .first<{ org_id: string; expires_at: string; used_at: string | null }>();

  if (!row || row.used_at !== null) return null;
  const expMs = Date.parse(row.expires_at);
  if (!Number.isFinite(expMs) || expMs <= Date.now()) return null;

  const updated = await db
    .prepare(
      `UPDATE github_setup_states SET used_at = ?
       WHERE state_token_hash = ? AND used_at IS NULL`,
    )
    .bind(nowIso, stateHash)
    .run();

  if (Number(updated.meta?.changes ?? 0) !== 1) return null;
  return { orgId: row.org_id };
}

export async function pruneExpiredGitHubSetupStates(
  db: D1LikeDatabase,
  nowIso: string = new Date().toISOString(),
): Promise<number> {
  const res = await db
    .prepare('DELETE FROM github_setup_states WHERE expires_at < ? OR used_at IS NOT NULL')
    .bind(nowIso)
    .run();
  return Number(res.meta?.changes ?? 0);
}

// ---------------------------------------------------------------------------
// Server-Side Revocable Admin Sessions (CR-55)
// ---------------------------------------------------------------------------

export async function createAdminSession(
  db: D1LikeDatabase,
  sessionId: string,
  expiresAtIso: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO admin_sessions (session_id, created_at, expires_at, revoked_at)
       VALUES (?, ?, ?, NULL)`,
    )
    .bind(sessionId, new Date().toISOString(), expiresAtIso)
    .run();
}

export async function isAdminSessionActive(
  db: D1LikeDatabase,
  sessionId: string,
): Promise<boolean> {
  const row = await db
    .prepare('SELECT session_id, expires_at, revoked_at FROM admin_sessions WHERE session_id = ? LIMIT 1')
    .bind(sessionId)
    .first<AdminSessionRow>();
  if (!row || row.revoked_at !== null) return false;
  const expMs = Date.parse(row.expires_at);
  return Number.isFinite(expMs) && expMs > Date.now();
}

export async function revokeAdminSession(
  db: D1LikeDatabase,
  sessionId: string,
): Promise<void> {
  await db
    .prepare('UPDATE admin_sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL')
    .bind(new Date().toISOString(), sessionId)
    .run();
}

export async function pruneExpiredAdminSessions(
  db: D1LikeDatabase,
  nowIso: string = new Date().toISOString(),
): Promise<number> {
  const res = await db
    .prepare('DELETE FROM admin_sessions WHERE expires_at < ? OR revoked_at IS NOT NULL')
    .bind(nowIso)
    .run();
  return Number(res.meta?.changes ?? 0);
}

// ---------------------------------------------------------------------------
// Quotas, Subscriptions, Remediation PRs & Canary Runs
// ---------------------------------------------------------------------------

export async function countMonthlyRemediationPrs(
  db: D1LikeDatabase,
  orgId: string,
  nowDate = new Date(),
): Promise<number> {
  const monthStart = new Date(Date.UTC(nowDate.getUTCFullYear(), nowDate.getUTCMonth(), 1)).toISOString();
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM remediation_prs
       WHERE org_id = ? AND created_at >= ? AND status != 'failed'`,
    )
    .bind(orgId, monthStart)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

const PLAN_TIER_RANK: Readonly<Record<PlanTier, number>> = {
  free: 0,
  starter: 1,
  team: 2,
  growth: 3,
  scale: 4,
};

export async function computeHighestActiveOrgTier(
  db: D1LikeDatabase,
  orgId: string,
): Promise<PlanTier> {
  const rows = await db
    .prepare(
      `SELECT plan_tier FROM subscriptions
       WHERE org_id = ? AND status IN ('active', 'trialing')`,
    )
    .bind(orgId)
    .all<{ plan_tier: PlanTier }>();

  let best: PlanTier = 'free';
  for (const r of rows.results) {
    if ((PLAN_TIER_RANK[r.plan_tier] ?? 0) > PLAN_TIER_RANK[best]) {
      best = r.plan_tier;
    }
  }
  return best;
}

export async function listRemediationPrs(
  db: D1LikeDatabase,
  limit = 50,
): Promise<RemediationPrRow[]> {
  const res = await db
    .prepare('SELECT * FROM remediation_prs ORDER BY created_at DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 200)))
    .all<RemediationPrRow>();
  return res.results;
}

export async function listSubscriptions(
  db: D1LikeDatabase,
  limit = 50,
): Promise<SubscriptionRow[]> {
  const res = await db
    .prepare('SELECT * FROM subscriptions ORDER BY updated_at DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 200)))
    .all<SubscriptionRow>();
  return res.results;
}

export async function getLatestCanaryRun(db: D1LikeDatabase): Promise<CanaryRunRow | null> {
  return db
    .prepare('SELECT * FROM canary_runs ORDER BY started_at DESC LIMIT 1')
    .first<CanaryRunRow>();
}

export async function listCanaryRuns(db: D1LikeDatabase, limit = 20): Promise<CanaryRunRow[]> {
  const res = await db
    .prepare('SELECT * FROM canary_runs ORDER BY started_at DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 100)))
    .all<CanaryRunRow>();
  return res.results;
}

export async function recordCanaryRun(
  db: D1LikeDatabase,
  run: {
    readonly startedAt: string;
    readonly finishedAt: string;
    readonly ok: boolean;
    readonly checksPassed: number;
    readonly checksFailed: number;
    readonly steps: readonly { readonly name: string; readonly ok: boolean; readonly detail: string }[];
  },
): Promise<string> {
  const id = `cnr_${randomHex(10)}`;
  await db
    .prepare(
      `INSERT INTO canary_runs (id, started_at, finished_at, ok, checks_passed, checks_failed, steps_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      run.startedAt,
      run.finishedAt,
      run.ok ? 1 : 0,
      run.checksPassed,
      run.checksFailed,
      JSON.stringify(run.steps),
    )
    .run();
  return id;
}

// ---------------------------------------------------------------------------
// CEO Command Center (`/admin`) Aggregates, Lists & Persistent Checklist
// ---------------------------------------------------------------------------

export async function getAdminKpiSummary(db: D1LikeDatabase): Promise<AdminKpiSummary> {
  const [
    orgAgg,
    subAgg,
    instAgg,
    snapAgg,
    latestPostureAgg,
    findingAgg,
    prAgg,
    offboardAgg,
    auditAgg,
    ckAgg,
    webhookAgg,
  ] = await Promise.all([
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_orgs,
           COALESCE(SUM(CASE WHEN active = 1 THEN 1 ELSE 0 END), 0) AS active_orgs,
           COALESCE(SUM(CASE WHEN trust_badge_public = 1 THEN 1 ELSE 0 END), 0) AS public_trust_orgs,
           COALESCE(SUM(CASE WHEN COALESCE(billing_plan_tier, plan_tier) = 'free' THEN 1 ELSE 0 END), 0) AS free_orgs,
           COALESCE(SUM(CASE WHEN COALESCE(billing_plan_tier, plan_tier) = 'starter' THEN 1 ELSE 0 END), 0) AS starter_orgs,
           COALESCE(SUM(CASE WHEN COALESCE(billing_plan_tier, plan_tier) = 'team' THEN 1 ELSE 0 END), 0) AS team_orgs,
           COALESCE(SUM(CASE WHEN COALESCE(billing_plan_tier, plan_tier) = 'growth' THEN 1 ELSE 0 END), 0) AS growth_orgs,
           COALESCE(SUM(CASE WHEN COALESCE(billing_plan_tier, plan_tier) = 'scale' THEN 1 ELSE 0 END), 0) AS scale_orgs
         FROM orgs`,
      )
      .first<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT
           COUNT(*) AS active_subs,
           COALESCE(SUM(amount_cents), 0) AS mrr_cents
         FROM subscriptions
         WHERE status IN ('active', 'trialing')`,
      )
      .first<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_inst,
           COALESCE(SUM(CASE WHEN active = 1 AND suspended_at IS NULL THEN 1 ELSE 0 END), 0) AS active_inst
         FROM github_installations`,
      )
      .first<Record<string, unknown>>(),
    db.prepare('SELECT COUNT(*) AS cnt FROM inventory_snapshots').first<{ cnt: number }>(),
    db
      .prepare(
        `SELECT
           COALESCE(SUM(s.identity_count), 0) AS identities,
           COALESCE(SUM(s.static_key_count), 0) AS static_keys
         FROM inventory_snapshots s
         WHERE s.id = (
           SELECT s2.id FROM inventory_snapshots s2
           WHERE s2.org_id = s.org_id
           ORDER BY s2.created_at DESC, s2.rowid DESC
           LIMIT 1
         )`,
      )
      .first<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT
           COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0) AS open_cnt,
           COALESCE(SUM(CASE WHEN status = 'open' AND severity = 'critical' THEN 1 ELSE 0 END), 0) AS crit_cnt
         FROM findings`,
      )
      .first<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_prs,
           COALESCE(SUM(CASE WHEN status = 'opened' THEN 1 ELSE 0 END), 0) AS opened_prs,
           COALESCE(SUM(CASE WHEN status = 'merged' THEN 1 ELSE 0 END), 0) AS merged_prs
         FROM remediation_prs`,
      )
      .first<Record<string, unknown>>(),
    db.prepare('SELECT COUNT(*) AS cnt FROM offboarding_events').first<{ cnt: number }>(),
    db.prepare('SELECT COUNT(*) AS cnt FROM audit_log').first<{ cnt: number }>(),
    db
      .prepare(
        `SELECT
           COALESCE(SUM(CASE WHEN ok = 1 THEN 1 ELSE 0 END), 0) AS ok_cnt,
           COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0) AS broken_cnt
         FROM audit_log_checkpoints`,
      )
      .first<Record<string, unknown>>(),
    db.prepare('SELECT COUNT(*) AS cnt FROM webhook_deliveries').first<{ cnt: number }>(),
  ]);

  const mrrCents = Number(subAgg?.mrr_cents ?? 0);
  return {
    totalOrgs: Number(orgAgg?.total_orgs ?? 0),
    activeOrgs: Number(orgAgg?.active_orgs ?? 0),
    publicTrustOrgs: Number(orgAgg?.public_trust_orgs ?? 0),
    freeOrgs: Number(orgAgg?.free_orgs ?? 0),
    starterOrgs: Number(orgAgg?.starter_orgs ?? 0),
    teamOrgs: Number(orgAgg?.team_orgs ?? 0),
    growthOrgs: Number(orgAgg?.growth_orgs ?? 0),
    scaleOrgs: Number(orgAgg?.scale_orgs ?? 0),
    activeSubscriptions: Number(subAgg?.active_subs ?? 0),
    mrrCents,
    arrCents: mrrCents * 12,
    totalInstallations: Number(instAgg?.total_inst ?? 0),
    activeInstallations: Number(instAgg?.active_inst ?? 0),
    totalSnapshots: Number(snapAgg?.cnt ?? 0),
    totalIdentities: Number(latestPostureAgg?.identities ?? 0),
    staticKeyCount: Number(latestPostureAgg?.static_keys ?? 0),
    openFindingsCount: Number(findingAgg?.open_cnt ?? 0),
    criticalFindingsCount: Number(findingAgg?.crit_cnt ?? 0),
    remediationPrsTotal: Number(prAgg?.total_prs ?? 0),
    remediationPrsOpened: Number(prAgg?.opened_prs ?? 0),
    remediationPrsMerged: Number(prAgg?.merged_prs ?? 0),
    offboardingEventsCount: Number(offboardAgg?.cnt ?? 0),
    auditEntriesCount: Number(auditAgg?.cnt ?? 0),
    verifiedCheckpointsCount: Number(ckAgg?.ok_cnt ?? 0),
    brokenCheckpointsCount: Number(ckAgg?.broken_cnt ?? 0),
    webhookDeliveriesCount: Number(webhookAgg?.cnt ?? 0),
  };
}

export async function listGitHubInstallations(
  db: D1LikeDatabase,
  limit = 30,
): Promise<GitHubInstallationRow[]> {
  const res = await db
    .prepare('SELECT * FROM github_installations ORDER BY updated_at DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 100)))
    .all<GitHubInstallationRow>();
  return res.results;
}

export async function listOffboardingEvents(
  db: D1LikeDatabase,
  limit = 20,
): Promise<OffboardingEventRow[]> {
  const res = await db
    .prepare('SELECT * FROM offboarding_events ORDER BY created_at DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 100)))
    .all<OffboardingEventRow>();
  return res.results;
}

export async function listAdminAuditLogs(
  db: D1LikeDatabase,
  limit = 20,
): Promise<AdminAuditLogRow[]> {
  const res = await db
    .prepare('SELECT * FROM admin_audit_log ORDER BY seq DESC LIMIT ?')
    .bind(Math.max(1, Math.min(limit, 100)))
    .all<AdminAuditLogRow>();
  return res.results;
}

export async function listAdminChecklist(db: D1LikeDatabase): Promise<AdminChecklistRow[]> {
  try {
    const res = await db
      .prepare('SELECT id, done, note, updated_at FROM admin_checklist ORDER BY id ASC')
      .all<AdminChecklistRow>();
    return res.results;
  } catch {
    return [];
  }
}

export async function setAdminChecklistItem(
  db: D1LikeDatabase,
  id: string,
  done: boolean,
  note?: string,
  updatedAt: string = new Date().toISOString(),
): Promise<AdminChecklistRow> {
  const doneInt = done ? 1 : 0;
  const cleanNote = note !== undefined ? note.slice(0, 500) : null;
  await db
    .prepare(
      `INSERT INTO admin_checklist (id, done, note, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         done = excluded.done,
         note = COALESCE(excluded.note, admin_checklist.note),
         updated_at = excluded.updated_at`,
    )
    .bind(id, doneInt, cleanNote, updatedAt)
    .run();
  return {
    id,
    done: doneInt,
    note: cleanNote,
    updated_at: updatedAt,
  };
}
