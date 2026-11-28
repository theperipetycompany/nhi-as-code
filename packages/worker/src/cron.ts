// Scheduled Cron Handler (every 6h housekeeping + incremental audit verification; daily 03:00 UTC canary).
/**
 * SECURITY & RELIABILITY CONTROLS (CR-29, CR-55, CR-78):
 * - Zero module-level mutable state.
 * - Branches behavior on `cron` (`0 *\/6 * * *` = housekeeping + incremental audit checkpoints;
 *   `0 3 * * *` / default = full synthetic canary + audit verification recorded to `canary_runs`).
 * - Incremental bounded audit verification (`LIMIT 500 WHERE seq > ?`) avoids CPU timeouts on large orgs.
 * - Optional `CANARY_WEBHOOK_URL` alerts ONLY on failure (`!ok`), routed strictly through `safeFetch`.
 */

import {
  assertZeroRawSecrets,
  RawSecretDetectedError,
  signCanonicalPayload,
  verifyCanonicalPayload,
} from '../../core/src/crypto.ts';
import { redactSecrets } from '../../core/src/secret-guard.ts';
import { pruneExpiredRateLimits } from './rate-limit.ts';
import { safeFetch } from './ssrf.ts';
import {
  listOrgsForAuditVerification,
  pruneExpiredAdminSessions,
  pruneExpiredGitHubSetupStates,
  pruneExpiredWebhookDeliveries,
  pruneOldCanaryRuns,
  recordCanaryRun,
  resolveSigningKeys,
  verifyOrgAuditLogIncremental,
} from './storage.ts';
import type { ScheduledRunResult, ScheduledStepResult, WorkerEnv } from './types.ts';

function safeCronErrorDetail(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : fallback;
  return redactSecrets(raw).slice(0, 200);
}

async function runIncrementalAuditVerification(env: WorkerEnv): Promise<ScheduledStepResult> {
  try {
    let brokenOrgs = 0;
    let totalChecked = 0;
    const signing = resolveSigningKeys(env);
    // Least-recently-verified scheduling removes the 2,000-org coverage cap (SEC-13)
    const orgs = await listOrgsForAuditVerification(env.DB, 200);
    for (const org of orgs) {
      const res = await verifyOrgAuditLogIncremental(env.DB, org.id, 500, signing);
      totalChecked += res.checkedCount;
      if (!res.valid) brokenOrgs += 1;
    }

    return {
      name: 'audit_chain_integrity',
      ok: brokenOrgs === 0,
      detail:
        brokenOrgs === 0
          ? `Incrementally verified ${totalChecked} new audit entries across ${orgs.length} org(s)`
          : `${brokenOrgs} org(s) failed incremental audit-chain integrity verification`,
    };
  } catch (err) {
    return {
      name: 'audit_chain_integrity',
      ok: false,
      detail: safeCronErrorDetail(err, 'Audit verification error'),
    };
  }
}

async function runSyntheticCanaryChecks(env: WorkerEnv): Promise<ScheduledStepResult[]> {
  const steps: ScheduledStepResult[] = [];

  // 1. D1 database liveness
  try {
    const row = await env.DB.prepare('SELECT 1 AS ok').first<{ ok: number }>();
    steps.push({
      name: 'd1_liveness',
      ok: Number(row?.ok) === 1,
      detail: Number(row?.ok) === 1 ? 'D1 query succeeded' : 'Unexpected D1 probe result',
    });
  } catch (err) {
    steps.push({
      name: 'd1_liveness',
      ok: false,
      detail: safeCronErrorDetail(err, 'D1 query failed'),
    });
  }

  // 2. Ed25519 sign + verify round-trip with explicit domain separator & keyId (SEC-19)
  try {
    const signing = resolveSigningKeys(env);
    if (!signing) {
      steps.push({ name: 'ed25519_signing', ok: false, detail: 'Ed25519 key not configured' });
    } else {
      const sample = {
        schemaVersion: 'nhi.canary.v1',
        keyId: signing.keyId,
        check: 'canary',
        ts: new Date().toISOString(),
      };
      const signed = await signCanonicalPayload(sample, signing.privateKeyJwk, signing.keyId);
      const valid = await verifyCanonicalPayload(sample, signed.signatureB64Url, signing.publicKeyJwk);
      steps.push({
        name: 'ed25519_signing',
        ok: valid,
        detail: valid ? `Verified signature with kid=${signing.keyId}` : 'Ed25519 self-verify failed',
      });
    }
  } catch (err) {
    steps.push({
      name: 'ed25519_signing',
      ok: false,
      detail: safeCronErrorDetail(err, 'Signing error'),
    });
  }

  // 3. Zero-Secret Firewall self-test
  try {
    const synthetic = { nested: { leaked: `ghp_${'A'.repeat(36)}` } };
    let rejected = false;
    try {
      assertZeroRawSecrets(synthetic, 'canary');
    } catch (err) {
      rejected = err instanceof RawSecretDetectedError && err.statusCode === 422;
    }
    steps.push({
      name: 'zero_secret_firewall',
      ok: rejected,
      detail: rejected ? 'Synthetic credential rejected with 422' : 'Firewall failed to reject synthetic token',
    });
  } catch (err) {
    steps.push({
      name: 'zero_secret_firewall',
      ok: false,
      detail: safeCronErrorDetail(err, 'Firewall error'),
    });
  }

  // 4. Bounded incremental audit-chain integrity check
  steps.push(await runIncrementalAuditVerification(env));

  return steps;
}

export async function runScheduled(cron: string, env: WorkerEnv): Promise<ScheduledRunResult> {
  const startedAt = new Date().toISOString();
  const steps: ScheduledStepResult[] = [];
  const isHousekeepingOnly = cron.trim() === '0 */6 * * *';

  // Always prune expired rate_limits, webhook_deliveries, admin_sessions, github_setup_states & old canary_runs (>90d)
  try {
    const cutoffSec = Math.floor(Date.now() / 1000) - 3600;
    const canaryCutoffIso = new Date(Date.now() - 90 * 86_400_000).toISOString();
    const [prunedLimits, prunedWebhooks, prunedSessions, prunedStates, prunedCanaries] =
      await Promise.all([
        pruneExpiredRateLimits(env.DB, cutoffSec),
        pruneExpiredWebhookDeliveries(env.DB),
        pruneExpiredAdminSessions(env.DB),
        pruneExpiredGitHubSetupStates(env.DB),
        pruneOldCanaryRuns(env.DB, canaryCutoffIso),
      ]);
    steps.push({
      name: 'housekeeping_prune',
      ok: true,
      detail: `Pruned ${prunedLimits} rate_limits, ${prunedWebhooks} webhook_deliveries, ${prunedSessions} admin_sessions, ${prunedStates} github_setup_states, ${prunedCanaries} canary_runs`,
    });
  } catch (err) {
    steps.push({
      name: 'housekeeping_prune',
      ok: false,
      detail: safeCronErrorDetail(err, 'Housekeeping prune failed'),
    });
  }

  if (isHousekeepingOnly) {
    steps.push(await runIncrementalAuditVerification(env));
  } else {
    const canarySteps = await runSyntheticCanaryChecks(env);
    steps.push(...canarySteps);
  }

  const finishedAt = new Date().toISOString();
  const checksPassed = steps.filter((s) => s.ok).length;
  const checksFailed = steps.length - checksPassed;
  const ok = checksFailed === 0;

  if (!isHousekeepingOnly) {
    try {
      await recordCanaryRun(env.DB, {
        startedAt,
        finishedAt,
        ok,
        checksPassed,
        checksFailed,
        steps,
      });
    } catch {
      // Non-fatal if DB itself was down
    }
  }

  // Alert CANARY_WEBHOOK_URL ONLY on failure (CR-78)
  if (!ok && env.CANARY_WEBHOOK_URL && !env.CANARY_WEBHOOK_URL.includes('.invalid')) {
    try {
      const res = await safeFetch(env.CANARY_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service: 'nhi-as-code',
          cron,
          ok,
          checksPassed,
          checksFailed,
          finishedAt,
        }),
      });
      await res.body?.cancel();
    } catch {
      // Blocked by SSRF policy or unreachable; never throw unhandled in cron
    }
  }

  return {
    cron,
    startedAt,
    finishedAt,
    ok,
    steps,
  };
}
