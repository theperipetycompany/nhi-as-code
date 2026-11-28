/**
 * `/admin` Operator Console SSR Views (Login Form & Hardened Paginated Dashboard).
 * Every dynamic value is strictly HTML-escaped; all POST forms embed per-session CSRF tokens.
 * Uses cached `audit_log_checkpoints` from scheduled cron (zero O(N*M) load on `/admin` — CR-29).
 */

import { escapeHtml } from '../security.ts';
import type { OrgWithLatestPosture } from '../storage.ts';
import type {
  AuditLogRow,
  CanaryRunRow,
  RemediationPrRow,
  SubscriptionRow,
} from '../types.ts';
import { renderLayout } from './layout.ts';

export function renderAdminLoginHtml(options: {
  readonly errorMessage?: string;
}): string {
  const bodyHtml = `
<section class="card" style="max-width:480px;margin:40px auto;">
  <span class="badge">Operator Console</span>
  <h1 style="font-size:1.6rem;margin-top:10px;">NHI-as-Code Admin Sign In</h1>
  <p class="muted">Protected by constant-time token verification, HMAC-signed server-backed <code>HttpOnly; SameSite=Strict</code> session cookies, and D1 rate limiting.</p>
  ${
    options.errorMessage
      ? `<div class="card" role="alert" style="background:rgba(239,68,68,0.12);border-color:rgba(239,68,68,0.45);color:#fca5a5;padding:12px;">${escapeHtml(options.errorMessage)}</div>`
      : ''
  }
  <form method="POST" action="/admin/login">
    <label for="admin-token" class="muted" style="display:block;margin-bottom:6px;font-size:0.86rem;">Administrator Token</label>
    <input id="admin-token" name="token" type="password" autocomplete="current-password" required placeholder="Enter ADMIN_DASHBOARD_TOKEN">
    <button type="submit" class="btn btn-primary" style="width:100%;margin-top:14px;">Authenticate</button>
  </form>
</section>
`;

  return renderLayout({
    title: 'Admin Sign In',
    activePath: '/admin',
    bodyHtml,
  });
}

export interface AdminDashboardViewModel {
  readonly csrfToken: string;
  readonly flashMessage?: string;
  readonly page: number;
  readonly hasMoreOrgs: boolean;
  readonly orgSummaries: readonly OrgWithLatestPosture[];
  readonly remediationPrs: readonly RemediationPrRow[];
  readonly subscriptions: readonly SubscriptionRow[];
  readonly recentAudit: readonly AuditLogRow[];
  readonly canaryRuns: readonly CanaryRunRow[];
}

export function renderAdminDashboardHtml(vm: AdminDashboardViewModel): string {
  const shownOrgs = vm.orgSummaries.length;
  const anyBroken = vm.orgSummaries.some((o) => o.auditCheckpoint && o.auditCheckpoint.ok !== 1);
  const anyVerified = vm.orgSummaries.some((o) => o.auditCheckpoint && o.auditCheckpoint.ok === 1);
  const chainBanner = anyBroken ? 'ALERT' : anyVerified ? 'VERIFIED' : 'PENDING';
  const chainColor = anyBroken ? '#fca5a5' : anyVerified ? '#6ee7b7' : '#fcd34d';
  const latestCanary = vm.canaryRuns[0] ?? null;

  const orgRows =
    vm.orgSummaries.length === 0
      ? '<tr><td colspan="5" class="muted">No organizations on this page.</td></tr>'
      : vm.orgSummaries
          .map(({ org, latestSnapshot, auditCheckpoint }) => {
            const nextEnable = org.trust_badge_public === 1 ? '0' : '1';
            const toggleLabel =
              org.trust_badge_public === 1 ? 'Disable Public Trust' : 'Enable Public Trust';
            const auditCell = auditCheckpoint
              ? `<span class="badge ${auditCheckpoint.ok === 1 ? 'badge-emerald' : 'badge-crimson'}">${
                  auditCheckpoint.ok === 1 ? 'VERIFIED' : 'ALERT'
                } (#${auditCheckpoint.last_seq})</span>`
              : '<span class="badge badge-amber">PENDING CRON</span>';
            return `<tr>
              <td><strong>${escapeHtml(org.name)}</strong><br><code class="muted">${escapeHtml(org.slug)}</code></td>
              <td><span class="badge">${escapeHtml(org.plan_tier)}</span></td>
              <td>${
                latestSnapshot
                  ? `<strong>${latestSnapshot.posture_score}/100</strong> (${escapeHtml(latestSnapshot.grade)})<br><span class="muted">${latestSnapshot.identity_count} NHIs · ${latestSnapshot.static_key_count} static · ${latestSnapshot.finding_count} findings</span>`
                  : '<span class="muted">No snapshot</span>'
              }</td>
              <td>${auditCell}</td>
              <td>
                <form method="POST" action="/admin/orgs/toggle-trust" style="display:inline;">
                  <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}">
                  <input type="hidden" name="org_id" value="${escapeHtml(org.id)}">
                  <input type="hidden" name="enable" value="${nextEnable}">
                  <button type="submit" class="btn btn-sm">${toggleLabel}</button>
                </form>
              </td>
            </tr>`;
          })
          .join('');

  const prRows =
    vm.remediationPrs.length === 0
      ? '<tr><td colspan="5" class="muted">No remediation PRs recorded yet.</td></tr>'
      : vm.remediationPrs
          .map(
            (pr) => `<tr>
              <td><code>${escapeHtml(pr.repository)}</code></td>
              <td><code>${escapeHtml(pr.migration_type)}</code></td>
              <td><code>${escapeHtml(pr.head_branch)}</code></td>
              <td><span class="badge">${escapeHtml(pr.status)}</span></td>
              <td class="muted"><code>${escapeHtml(pr.patch_digest_sha256.slice(0, 16))}…</code></td>
            </tr>`,
          )
          .join('');

  const subRows =
    vm.subscriptions.length === 0
      ? '<tr><td colspan="5" class="muted">No Polar subscriptions recorded yet.</td></tr>'
      : vm.subscriptions
          .map(
            (s) => `<tr>
              <td><code>${escapeHtml(s.org_id)}</code></td>
              <td><span class="badge badge-emerald">${escapeHtml(s.plan_tier)}</span></td>
              <td><span class="badge">${escapeHtml(s.status)}</span></td>
              <td>$${(s.amount_cents / 100).toFixed(2)} ${escapeHtml(s.currency)}</td>
              <td class="muted"><code>${escapeHtml(s.external_subscription_id)}</code></td>
            </tr>`,
          )
          .join('');

  const auditRows =
    vm.recentAudit.length === 0
      ? '<tr><td colspan="5" class="muted">No audit events recorded.</td></tr>'
      : vm.recentAudit
          .map(
            (a) => `<tr>
              <td><code>#${a.seq}</code></td>
              <td><code>${escapeHtml(a.org_id)}</code></td>
              <td><code>${escapeHtml(a.action)}</code></td>
              <td><code>${escapeHtml(a.actor_type)}:${escapeHtml(a.actor_id)}</code></td>
              <td class="muted"><code>${escapeHtml(a.entry_hash.slice(0, 16))}…</code></td>
            </tr>`,
          )
          .join('');

  const canaryRows =
    vm.canaryRuns.length === 0
      ? '<tr><td colspan="4" class="muted">No canary runs recorded yet.</td></tr>'
      : vm.canaryRuns
          .map(
            (c) => `<tr>
              <td><code>${escapeHtml(c.id)}</code></td>
              <td><span class="badge ${c.ok === 1 ? 'badge-emerald' : 'badge-crimson'}">${c.ok === 1 ? 'PASS' : 'FAIL'}</span></td>
              <td>${c.checks_passed} passed / ${c.checks_failed} failed</td>
              <td class="muted"><code>${escapeHtml(c.finished_at)}</code></td>
            </tr>`,
          )
          .join('');

  const paginationHtml =
    vm.page > 1 || vm.hasMoreOrgs
      ? `<div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;">
           <div>${vm.page > 1 ? `<a class="btn btn-sm" href="/admin?page=${vm.page - 1}">Previous Page</a>` : ''}</div>
           <div class="muted" style="font-size:0.84rem;">Page ${vm.page}</div>
           <div>${vm.hasMoreOrgs ? `<a class="btn btn-sm" href="/admin?page=${vm.page + 1}">Next Page</a>` : ''}</div>
         </div>`
      : '';

  const bodyHtml = `
<section style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px;">
  <div>
    <span class="badge badge-emerald">Authenticated Operator Session</span>
    <h1 style="margin:8px 0 0;">NHI-as-Code Control-Plane Admin</h1>
  </div>
  <div style="display:flex;gap:10px;">
    <form method="POST" action="/admin/canary">
      <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}">
      <button type="submit" class="btn btn-primary btn-sm">Run Synthetic Canary Now</button>
    </form>
    <form method="POST" action="/admin/logout">
      <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}">
      <button type="submit" class="btn btn-sm">Sign Out</button>
    </form>
  </div>
</section>

${
  vm.flashMessage
    ? `<div class="card" role="status" style="background:rgba(16,185,129,0.12);border-color:rgba(16,185,129,0.45);color:#6ee7b7;padding:12px 16px;">${escapeHtml(vm.flashMessage)}</div>`
    : ''
}

<section class="grid grid-4">
  <div class="card"><div class="muted" style="font-size:0.82rem;">Orgs (Page ${vm.page})</div><div class="metric">${shownOrgs}</div></div>
  <div class="card"><div class="muted" style="font-size:0.82rem;">Audit Checkpoints</div><div class="metric" style="color:${chainColor};">${chainBanner}</div></div>
  <div class="card"><div class="muted" style="font-size:0.82rem;">Remediation PRs</div><div class="metric">${vm.remediationPrs.length}</div></div>
  <div class="card"><div class="muted" style="font-size:0.82rem;">Latest Canary</div><div class="metric" style="color:${latestCanary?.ok === 1 ? '#6ee7b7' : '#fcd34d'};">${latestCanary ? (latestCanary.ok === 1 ? 'PASS' : 'FAIL') : 'NONE'}</div></div>
</section>

<section class="card">
  <h2>Organizations &amp; Posture</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Organization</th><th scope="col">Plan</th><th scope="col">Latest Snapshot</th><th scope="col">Audit Checkpoint</th><th scope="col">Public Trust</th></tr></thead>
      <tbody>${orgRows}</tbody>
    </table>
  </div>
  ${paginationHtml}
</section>

<section class="card">
  <h2>Remediation Pull Requests</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Repository</th><th scope="col">Type</th><th scope="col">Branch</th><th scope="col">Status</th><th scope="col">Patch Digest</th></tr></thead>
      <tbody>${prRows}</tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Polar Subscriptions</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Org ID</th><th scope="col">Tier</th><th scope="col">Status</th><th scope="col">Amount</th><th scope="col">External ID</th></tr></thead>
      <tbody>${subRows}</tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Append-Only Hash-Chained Audit Log (Recent)</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Seq</th><th scope="col">Org</th><th scope="col">Action</th><th scope="col">Actor</th><th scope="col">Entry Hash</th></tr></thead>
      <tbody>${auditRows}</tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Synthetic Canary Runs</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th scope="col">Run ID</th><th scope="col">Status</th><th scope="col">Checks</th><th scope="col">Finished At</th></tr></thead>
      <tbody>${canaryRows}</tbody>
    </table>
  </div>
</section>
`;

  return renderLayout({
    title: 'Admin Console',
    activePath: '/admin',
    bodyHtml,
  });
}
