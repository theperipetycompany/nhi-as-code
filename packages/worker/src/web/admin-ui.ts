/**
 * `/admin` CEO Command Center SSR Views (Login & Hardened Executive Operator Dashboard).
 *
 * Visual architecture matches the Peripety CEO Command Center design system (dark obsidian canvas,
 * emerald/cyan/amber/crimson telemetry pills, KPI strip, D1-backed Founder Execution Checklist,
 * Growth & Governance Milestones, Quick Operator Links, Production Readiness Matrix, Step-by-Step
 * Synthetic Canary, and live governance tables) while strictly enforcing `script-src 'none'` CSP
 * via pure HTML CSRF-protected forms (zero client-side JS attack surface).
 */

import { escapeHtml, safeUrl } from '../security.ts';
import type { OrgWithLatestPosture } from '../storage.ts';
import type {
  AdminAuditLogRow,
  AdminChecklistItem,
  AdminConfigCheck,
  AdminKpiSummary,
  AuditLogRow,
  CanaryRunRow,
  GitHubInstallationRow,
  OffboardingEventRow,
  RemediationPrRow,
  ScheduledStepResult,
  SubscriptionRow,
} from '../types.ts';

const FAVICON_SVG =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230b1220'/%3E%3Cpath d='M16 5l9 4v7c0 5.5-3.8 9.9-9 11-5.2-1.1-9-5.5-9-11V9l9-4z' fill='none' stroke='%2310b981' stroke-width='2.2'/%3E%3Ccircle cx='16' cy='15' r='3' fill='%2338bdf8'/%3E%3C/svg%3E";

const ADMIN_STYLES = `
:root {
  --bg-canvas: #070b11;
  --bg-surface: #0d1420;
  --bg-elevated: #131c2c;
  --bg-inset: #090e17;
  --border-subtle: #1d293d;
  --border-strong: #2d3e59;
  --text-primary: #eef3f9;
  --text-secondary: #9aa9c0;
  --text-muted: #6c7c94;
  --emerald: #10b981;
  --emerald-bright: #34d399;
  --emerald-bg: rgba(16, 185, 129, 0.12);
  --emerald-border: rgba(16, 185, 129, 0.36);
  --amber: #f59e0b;
  --amber-bright: #fbbf24;
  --amber-bg: rgba(245, 158, 11, 0.12);
  --amber-border: rgba(245, 158, 11, 0.38);
  --crimson: #ef4444;
  --crimson-bright: #f87171;
  --crimson-bg: rgba(239, 68, 68, 0.13);
  --crimson-border: rgba(239, 68, 68, 0.42);
  --cyan: #38bdf8;
  --cyan-bg: rgba(56, 189, 248, 0.1);
  --cyan-border: rgba(56, 189, 248, 0.32);
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, system-ui, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
}

*, *::before, *::after { box-sizing: border-box; }

html {
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

body {
  margin: 0;
  min-height: 100vh;
  background-color: var(--bg-canvas);
  background-image:
    radial-gradient(ellipse 75% 45% at 50% -12%, rgba(16, 185, 129, 0.085), transparent 70%),
    linear-gradient(rgba(255, 255, 255, 0.016) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255, 255, 255, 0.016) 1px, transparent 1px);
  background-size: 100% 100%, 36px 36px, 36px 36px;
}

a { color: var(--cyan); text-decoration: none; }
a:hover { text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 2px solid var(--cyan);
  outline-offset: 2px;
}
code, .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }

.container {
  width: 100%;
  max-width: 1240px;
  margin: 0 auto;
  padding: 0 1.25rem;
}

.admin-header {
  position: sticky;
  top: 0;
  z-index: 40;
  backdrop-filter: blur(12px);
  background: rgba(7, 11, 17, 0.88);
  border-bottom: 1px solid var(--border-subtle);
}

.admin-header-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  min-height: 62px;
  padding: 0.55rem 0;
  flex-wrap: wrap;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.6rem;
  color: var(--text-primary);
  font-weight: 720;
  letter-spacing: -0.02em;
  font-size: 1rem;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  flex-wrap: wrap;
}

main { padding: 1.75rem 0 3.5rem; }

h1, h2, h3 {
  margin: 0;
  letter-spacing: -0.02em;
  color: var(--text-primary);
}
h1 { font-size: 1.45rem; font-weight: 740; }
h2 { font-size: 1.1rem; font-weight: 680; }
h3 { font-size: 0.96rem; font-weight: 640; }

.subtle { color: var(--text-muted); font-size: 0.82rem; }
.muted { color: var(--text-secondary); font-size: 0.88rem; }
.wrap-anywhere { overflow-wrap: anywhere; word-break: break-word; }

.panel {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-lg);
  padding: 1.25rem;
  min-width: 0;
}

.card {
  background: var(--bg-elevated);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 1rem 1.1rem;
  min-width: 0;
}

.section { margin-top: 1.5rem; }

.section-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  flex-wrap: wrap;
  margin-bottom: 0.95rem;
}

.grid-4 {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.95rem;
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 1.1rem;
}

.grid-2 > *, .grid-4 > * { min-width: 0; }

@media (max-width: 1024px) {
  .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

@media (max-width: 780px) {
  .grid-2, .grid-4 { grid-template-columns: minmax(0, 1fr); }
}

.kpi-label {
  font-family: var(--font-mono);
  font-size: 0.71rem;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--text-muted);
}

.kpi-value {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 1.75rem;
  font-weight: 760;
  color: var(--text-primary);
  margin-top: 0.28rem;
  line-height: 1.15;
}

.kpi-sub {
  font-size: 0.79rem;
  color: var(--text-secondary);
  margin-top: 0.35rem;
}

.progress-track {
  width: 100%;
  height: 7px;
  border-radius: 999px;
  background: var(--bg-inset);
  border: 1px solid var(--border-subtle);
  overflow: hidden;
  margin-top: 0.5rem;
}

.progress-fill {
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--emerald), var(--cyan));
}

.pill {
  display: inline-flex;
  align-items: center;
  gap: 0.38rem;
  font-family: var(--font-mono);
  font-size: 0.71rem;
  font-weight: 650;
  padding: 0.18rem 0.55rem;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: rgba(148, 163, 184, 0.1);
  color: var(--text-secondary);
  white-space: nowrap;
}

.pill-emerald { color: var(--emerald-bright); background: var(--emerald-bg); border-color: var(--emerald-border); }
.pill-amber { color: var(--amber-bright); background: var(--amber-bg); border-color: var(--amber-border); }
.pill-crimson { color: var(--crimson-bright); background: var(--crimson-bg); border-color: var(--crimson-border); }
.pill-cyan { color: var(--cyan); background: var(--cyan-bg); border-color: var(--cyan-border); }

.dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  display: inline-block;
  flex-shrink: 0;
}
.dot-emerald { background: var(--emerald); box-shadow: 0 0 8px rgba(16, 185, 129, 0.7); }
.dot-amber { background: var(--amber); box-shadow: 0 0 8px rgba(245, 158, 11, 0.7); }
.dot-crimson { background: var(--crimson); box-shadow: 0 0 8px rgba(239, 68, 68, 0.8); }

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.4rem;
  font-family: var(--font-sans);
  font-size: 0.84rem;
  font-weight: 600;
  padding: 0.48rem 0.85rem;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-strong);
  background: var(--bg-elevated);
  color: var(--text-primary);
  cursor: pointer;
  text-decoration: none;
}

.btn:hover { background: #1a263b; border-color: #41557a; text-decoration: none; }
.btn-primary { background: var(--emerald); border-color: #059669; color: #04130d; }
.btn-primary:hover { background: var(--emerald-bright); border-color: var(--emerald); color: #03110c; }
.btn-cyan { background: var(--cyan-bg); border-color: var(--cyan-border); color: var(--cyan); }
.btn-cyan:hover { background: rgba(56, 189, 248, 0.18); border-color: var(--cyan); }
.btn-danger { background: var(--crimson-bg); border-color: var(--crimson-border); color: var(--crimson-bright); }
.btn-danger:hover { background: rgba(239, 68, 68, 0.22); border-color: var(--crimson); }
.btn-sm { font-size: 0.78rem; padding: 0.36rem 0.68rem; }

.ops-banner {
  border-radius: var(--radius-sm);
  padding: 0.65rem 0.85rem;
  font-size: 0.84rem;
  margin-bottom: 1rem;
  border: 1px solid var(--border-strong);
  background: var(--bg-inset);
}
.ops-banner-ok { border-color: var(--emerald-border); background: var(--emerald-bg); color: #bbf7d0; }
.ops-banner-err { border-color: var(--crimson-border); background: var(--crimson-bg); color: #fecaca; }

.checklist-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: grid;
  gap: 0.62rem;
}

.checklist-item {
  display: flex;
  align-items: flex-start;
  gap: 0.72rem;
  background: var(--bg-inset);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 0.75rem 0.88rem;
}

.checklist-item.is-done {
  border-color: rgba(16, 185, 129, 0.28);
  background: rgba(16, 185, 129, 0.045);
}

.check-toggle {
  width: 22px;
  height: 22px;
  border-radius: 5px;
  border: 1px solid var(--border-strong);
  background: var(--bg-elevated);
  color: var(--text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.82rem;
  font-weight: 700;
  cursor: pointer;
  padding: 0;
  margin-top: 0.1rem;
  flex-shrink: 0;
}

.checklist-item.is-done .check-toggle {
  background: var(--emerald);
  border-color: var(--emerald);
  color: #04130d;
}

.checklist-title {
  font-weight: 600;
  font-size: 0.88rem;
  color: var(--text-primary);
}

.checklist-item.is-done .checklist-title {
  text-decoration: line-through;
  color: var(--text-secondary);
}

.milestone-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.75rem;
}

@media (max-width: 600px) {
  .milestone-grid { grid-template-columns: minmax(0, 1fr); }
}

.milestone-card {
  background: var(--bg-inset);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 0.85rem 0.95rem;
  min-width: 0;
}

.milestone-card.reached {
  border-color: var(--emerald-border);
  background: linear-gradient(180deg, rgba(16, 185, 129, 0.07), var(--bg-inset) 70%);
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  background: var(--bg-inset);
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.83rem;
}

th, td {
  text-align: left;
  padding: 0.6rem 0.75rem;
  border-bottom: 1px solid var(--border-subtle);
  vertical-align: middle;
}

th {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  background: rgba(255, 255, 255, 0.02);
  white-space: nowrap;
}

tr:last-child td { border-bottom: 0; }

.ops-links {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

/* Login Page */
.login-shell {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1.5rem;
}

.login-card {
  width: 100%;
  max-width: 440px;
  background: var(--bg-surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-lg);
  padding: 1.75rem;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
}

.field-label {
  display: block;
  font-family: var(--font-mono);
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-secondary);
  margin-bottom: 0.4rem;
}

.input {
  width: 100%;
  background: var(--bg-inset);
  color: var(--text-primary);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  padding: 0.64rem 0.78rem;
  font-family: var(--font-mono);
  font-size: 0.88rem;
}
`;

function renderBrandSvg(): string {
  return `<svg width="24" height="24" viewBox="0 0 32 32" aria-hidden="true">
    <rect width="32" height="32" rx="6" fill="#101a2b" stroke="#243550" />
    <path d="M16 5l9 4v7c0 5.5-3.8 9.9-9 11-5.2-1.1-9-5.5-9-11V9l9-4z" fill="none" stroke="#10b981" stroke-width="2.2" />
    <circle cx="16" cy="15" r="3" fill="#38bdf8" />
  </svg>`;
}

function formatUsdFromCents(cents: number): string {
  const dollars = cents / 100;
  if (!Number.isFinite(dollars)) return '0';
  return dollars % 1 === 0 ? dollars.toLocaleString('en-US') : dollars.toFixed(2);
}

function formatCategoryBadge(cat: AdminChecklistItem['category']): string {
  if (cat === 'launch') return '<span class="pill pill-emerald">launch</span>';
  if (cat === 'billing') return '<span class="pill pill-cyan">billing</span>';
  if (cat === 'security') return '<span class="pill pill-amber">security</span>';
  return '<span class="pill">growth</span>';
}

function formatPlanBadge(plan: string): string {
  if (plan === 'scale') return '<span class="pill pill-amber">Scale ($1,299)</span>';
  if (plan === 'growth') return '<span class="pill pill-cyan">Growth ($599)</span>';
  if (plan === 'team') return '<span class="pill pill-emerald">Team ($249)</span>';
  if (plan === 'starter') return '<span class="pill pill-emerald">Starter ($49)</span>';
  return '<span class="pill">Free ($0)</span>';
}

function parseCanarySteps(stepsJson: string): ScheduledStepResult[] {
  try {
    const parsed = JSON.parse(stepsJson) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
      .map((s) => ({
        name: String(s.name ?? 'step'),
        ok: Boolean(s.ok),
        detail: String(s.detail ?? ''),
      }));
  } catch {
    return [];
  }
}

export function renderAdminLoginHtml(options: {
  readonly baseUrl?: string;
  readonly errorMessage?: string;
}): string {
  const base = options.baseUrl ?? 'https://nhiascode.dev';
  const errorHtml = options.errorMessage
    ? `<div class="ops-banner ops-banner-err" role="alert">${escapeHtml(options.errorMessage)}</div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <meta name="theme-color" content="#070b11" />
  <title>NHI-as-Code · CEO Command Center Sign In</title>
  <link rel="icon" type="image/svg+xml" href="${FAVICON_SVG}" />
  <style>${ADMIN_STYLES}</style>
</head>
<body>
  <div class="login-shell">
    <section class="login-card" aria-label="Admin Authentication">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;margin-bottom:1.1rem;">
        <div class="brand">
          ${renderBrandSvg()}
          <span>NHI-as-Code</span>
        </div>
        <span class="pill pill-emerald">Operator Access</span>
      </div>
      <h1 style="font-size:1.3rem;">CEO Command Center</h1>
      <p class="muted" style="margin:0.35rem 0 1.25rem;">
        Private operator console for <code>${escapeHtml(base)}</code>. Enter your administrator token to start a revocable D1-backed session.
      </p>

      ${errorHtml}

      <form method="POST" action="/admin/login" autocomplete="on">
        <label class="field-label" for="admin-token">Administrator Token</label>
        <input
          id="admin-token"
          class="input"
          type="password"
          name="token"
          autocomplete="current-password"
          required
          autofocus
          placeholder="Enter ADMIN_DASHBOARD_TOKEN"
        />
        <button type="submit" class="btn btn-primary" style="width:100%;margin-top:0.95rem;padding:0.62rem;">
          Sign In
        </button>
      </form>

      <p class="subtle mono" style="margin:1.15rem 0 0;text-align:center;">
        Fail-closed &middot; __Host-nhi_admin &middot; script-src 'none' &middot; noindex
      </p>
    </section>
  </div>
</body>
</html>`;
}

export interface AdminDashboardViewModel {
  readonly generatedAt: string;
  readonly appBaseUrl: string;
  readonly x402Enabled: boolean;
  readonly csrfToken: string;
  readonly flashMessage?: string;
  readonly page: number;
  readonly hasMoreOrgs: boolean;
  readonly kpis: AdminKpiSummary;
  readonly checklist: readonly AdminChecklistItem[];
  readonly configChecks: readonly AdminConfigCheck[];
  readonly orgSummaries: readonly OrgWithLatestPosture[];
  readonly installations: readonly GitHubInstallationRow[];
  readonly remediationPrs: readonly RemediationPrRow[];
  readonly subscriptions: readonly SubscriptionRow[];
  readonly offboardingEvents: readonly OffboardingEventRow[];
  readonly recentAudit: readonly AuditLogRow[];
  readonly adminAuditLogs: readonly AdminAuditLogRow[];
  readonly canaryRuns: readonly CanaryRunRow[];
}

export function renderAdminDashboardHtml(vm: AdminDashboardViewModel): string {
  const k = vm.kpis;
  const anyBroken =
    k.brokenCheckpointsCount > 0 ||
    vm.orgSummaries.some((o) => o.auditCheckpoint && o.auditCheckpoint.ok !== 1);
  const anyVerified =
    k.verifiedCheckpointsCount > 0 ||
    vm.orgSummaries.some((o) => o.auditCheckpoint && o.auditCheckpoint.ok === 1);
  const chainBanner = anyBroken ? 'ALERT' : anyVerified ? 'VERIFIED' : 'PENDING';
  const chainColor = anyBroken
    ? 'var(--crimson-bright)'
    : anyVerified
      ? 'var(--emerald-bright)'
      : 'var(--amber-bright)';

  const latestCanary = vm.canaryRuns[0] ?? null;
  const latestCanarySteps = latestCanary ? parseCanarySteps(latestCanary.steps_json) : [];
  const missingConfigCount = vm.configChecks.filter((c) => c.status === 'missing').length;
  const canaryFailed = latestCanary !== null && latestCanary.ok !== 1;

  const statusPillHtml =
    canaryFailed || anyBroken || missingConfigCount > 0
      ? `<span class="pill pill-crimson"><span class="dot dot-crimson"></span>Attention (${escapeHtml(
          canaryFailed
            ? 'Canary Fail'
            : anyBroken
              ? 'Audit Chain Alert'
              : `${missingConfigCount} Config Missing`,
        )})</span>`
      : latestCanary === null
        ? '<span class="pill pill-amber"><span class="dot dot-amber"></span>Awaiting Canary</span>'
        : '<span class="pill pill-emerald"><span class="dot dot-emerald"></span>All Systems Nominal</span>';

  const installPct = Math.min(100, Math.round((k.activeInstallations / 100) * 100));
  const mrrDollars = k.mrrCents / 100;
  const mrrTargetPct = Math.min(100, Math.round((mrrDollars / 5000) * 100));
  const checklistDoneCount = vm.checklist.filter((c) => c.done).length;
  const launchItems = vm.checklist.filter((c) => c.category === 'launch');
  const launchDoneCount = launchItems.filter((c) => c.done).length;
  const launchReady =
    launchItems.length > 0 ? launchDoneCount === launchItems.length : checklistDoneCount > 0;

  const checklistHtml = `<ul class="checklist-list">
    ${vm.checklist
      .map((item) => {
        const nextDone = item.done ? '0' : '1';
        const actionHref = item.actionUrl ? safeUrl(item.actionUrl, '') : '';
        return `<li class="checklist-item${item.done ? ' is-done' : ''}">
          <form method="POST" action="/admin/checklist/toggle" style="margin:0;">
            <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}" />
            <input type="hidden" name="id" value="${escapeHtml(item.id)}" />
            <input type="hidden" name="done" value="${nextDone}" />
            <button
              type="submit"
              class="check-toggle"
              aria-label="${item.done ? 'Mark incomplete' : 'Mark complete'}: ${escapeHtml(item.title)}"
              title="${item.done ? 'Mark incomplete' : 'Mark complete'}"
            >${item.done ? '&#10003;' : ''}</button>
          </form>
          <div style="flex:1;min-width:0;">
            <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
              <span class="checklist-title">${escapeHtml(item.title)}</span>
              ${formatCategoryBadge(item.category)}
              ${item.updatedAt ? `<span class="mono subtle">Saved</span>` : ''}
            </div>
            <div class="muted" style="margin-top:0.2rem;font-size:0.81rem;">${escapeHtml(item.description)}</div>
            ${actionHref ? `<div style="margin-top:0.28rem;"><a class="mono" style="font-size:0.77rem;" href="${escapeHtml(actionHref)}" target="_blank" rel="noopener noreferrer">Open Action &nearr;</a></div>` : ''}
          </div>
        </li>`;
      })
      .join('\n')}
  </ul>`;

  const milestones: ReadonlyArray<{
    readonly title: string;
    readonly reached: boolean;
    readonly badge: string;
    readonly detail: string;
  }> = [
    {
      title: 'Launch & Marketplace Ready',
      reached: launchReady && missingConfigCount === 0,
      badge:
        launchReady && missingConfigCount === 0
          ? 'READY'
          : `${launchDoneCount}/${launchItems.length} Launch`,
      detail: 'Core bindings live, npm @nhiascode published, GitHub Marketplace v1.0.1 active.',
    },
    {
      title: 'First Paying Polar Org',
      reached: k.activeSubscriptions >= 1,
      badge: k.activeSubscriptions >= 1 ? 'UNLOCKED' : '0 PAID',
      detail: `${k.activeSubscriptions} active subscription(s) across Starter ($49), Team ($249), Growth ($599), Scale ($1,299).`,
    },
    {
      title: '100+ Installs · Verified Publisher',
      reached: k.activeInstallations >= 100,
      badge: `${k.activeInstallations}/100`,
      detail: 'Eligible for GitHub Marketplace Verified Publisher badge & enterprise procurement.',
    },
    {
      title: '$5k MRR · SOC 2 / E&O Review',
      reached: mrrDollars >= 5000,
      badge: `$${formatUsdFromCents(k.mrrCents)} / $5k`,
      detail: `Trigger formal SOC 2 Type II audit & cyber E&O policy (${mrrTargetPct}%).`,
    },
    {
      title: 'Audit Chain & Canary Health',
      reached: !anyBroken && latestCanary?.ok === 1,
      badge: latestCanary?.ok === 1 && !anyBroken ? 'NOMINAL' : chainBanner,
      detail: `${k.auditEntriesCount} hash-chained audit entries · ${k.verifiedCheckpointsCount} verified checkpoint(s).`,
    },
    {
      title: 'x402 M2M Attestation Toggle',
      reached: vm.x402Enabled,
      badge: vm.x402Enabled ? 'LIVE' : 'STANDBY',
      detail: 'Optional autonomous agent USDC micro-payment rail (/api/v1/x402/attest/:org).',
    },
  ];

  const milestonesHtml = milestones
    .map(
      (m) => `<div class="milestone-card${m.reached ? ' reached' : ''}">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.45rem;">
          <strong style="font-size:0.85rem;">${escapeHtml(m.title)}</strong>
          <span class="pill ${m.reached ? 'pill-emerald' : ''}">${escapeHtml(m.badge)}</span>
        </div>
        <p class="subtle" style="margin:0.35rem 0 0;">${escapeHtml(m.detail)}</p>
      </div>`,
    )
    .join('\n');

  const quickOpsLinks: ReadonlyArray<{ readonly label: string; readonly href: string }> = [
    { label: 'Workflow Scanner (/)', href: '/' },
    { label: 'Zero-Secret Architecture', href: '/security' },
    { label: 'Docs & CLI (/docs)', href: '/docs' },
    { label: 'Agent Docs (/llms.txt)', href: '/llms.txt' },
    { label: 'Live /api/health', href: '/api/health' },
    { label: 'Ed25519 JWKS', href: '/.well-known/nhi-jwks.json' },
    { label: 'security.txt', href: '/.well-known/security.txt' },
    { label: 'Polar Dashboard', href: 'https://polar.sh/dashboard/the-peripety-company-llc' },
    { label: 'Resend Domains', href: 'https://resend.com/domains' },
    { label: 'Cloudflare Workers', href: 'https://dash.cloudflare.com' },
    { label: 'GitHub App Settings', href: 'https://github.com/settings/apps/nhi-as-code/advanced' },
    {
      label: 'GitHub Marketplace Action',
      href: 'https://github.com/marketplace/actions/nhi-as-code-ci-supply-chain-non-human-identity-auditor',
    },
    { label: 'npm @nhiascode', href: 'https://www.npmjs.com/org/nhiascode' },
    { label: 'Monorepo (GitHub)', href: 'https://github.com/theperipetycompany/nhi-as-code' },
  ];

  const configRows = vm.configChecks
    .map((c) => {
      const pill =
        c.status === 'ready'
          ? '<span class="pill pill-emerald">READY</span>'
          : c.status === 'optional'
            ? '<span class="pill pill-cyan">OPTIONAL</span>'
            : '<span class="pill pill-crimson">MISSING</span>';
      return `<tr>
        <td><strong>${escapeHtml(c.label)}</strong></td>
        <td>${pill}</td>
        <td class="subtle wrap-anywhere">${escapeHtml(c.detail)}</td>
      </tr>`;
    })
    .join('\n');

  const canaryStepsRows =
    latestCanarySteps.length === 0
      ? '<tr><td colspan="3" class="subtle">No canary steps recorded yet. Click Run Canary Now.</td></tr>'
      : latestCanarySteps
          .map(
            (st) => `<tr>
              <td class="mono">${escapeHtml(st.name)}</td>
              <td>${st.ok ? '<span class="pill pill-emerald">PASS</span>' : '<span class="pill pill-crimson">FAIL</span>'}</td>
              <td class="subtle wrap-anywhere">${escapeHtml(st.detail || '—')}</td>
            </tr>`,
          )
          .join('\n');

  const canaryHistoryRows =
    vm.canaryRuns.length === 0
      ? '<tr><td colspan="4" class="subtle">No canary runs recorded yet.</td></tr>'
      : vm.canaryRuns
          .map(
            (c) => `<tr>
              <td class="mono">${escapeHtml(c.id)}</td>
              <td><span class="pill ${c.ok === 1 ? 'pill-emerald' : 'pill-crimson'}">${c.ok === 1 ? 'PASS' : 'FAIL'}</span></td>
              <td class="mono">${c.checks_passed} passed / ${c.checks_failed} failed</td>
              <td class="mono subtle">${escapeHtml(c.finished_at)}</td>
            </tr>`,
          )
          .join('\n');

  const orgRows =
    vm.orgSummaries.length === 0
      ? '<tr><td colspan="5" class="subtle">No organizations recorded yet.</td></tr>'
      : vm.orgSummaries
          .map(({ org, latestSnapshot, auditCheckpoint }) => {
            const nextEnable = org.trust_badge_public === 1 ? '0' : '1';
            const toggleLabel =
              org.trust_badge_public === 1 ? 'Disable Public Trust' : 'Enable Public Trust';
            const auditCell = auditCheckpoint
              ? `<span class="pill ${auditCheckpoint.ok === 1 ? 'pill-emerald' : 'pill-crimson'}">${
                  auditCheckpoint.ok === 1 ? 'VERIFIED' : 'ALERT'
                } (#${auditCheckpoint.last_seq})</span>`
              : '<span class="pill pill-amber">PENDING CRON</span>';
            const trustLink =
              org.trust_badge_public === 1
                ? ` <a class="mono" style="font-size:0.74rem;" href="/trust/${encodeURIComponent(org.slug)}" target="_blank" rel="noopener noreferrer">/trust &nearr;</a>`
                : '';
            return `<tr>
              <td><strong>${escapeHtml(org.name)}</strong><div class="mono subtle">${escapeHtml(org.slug)}${trustLink}</div></td>
              <td>${formatPlanBadge(org.plan_tier)}</td>
              <td>${
                latestSnapshot
                  ? `<strong class="mono">${latestSnapshot.posture_score}/100</strong> <span class="pill">${escapeHtml(latestSnapshot.grade)}</span><div class="subtle mono">${latestSnapshot.identity_count} NHIs &middot; ${latestSnapshot.static_key_count} static &middot; ${latestSnapshot.finding_count} findings</div>`
                  : '<span class="subtle">No snapshot</span>'
              }</td>
              <td>${auditCell}</td>
              <td>
                <form method="POST" action="/admin/orgs/toggle-trust" style="margin:0;">
                  <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}" />
                  <input type="hidden" name="org_id" value="${escapeHtml(org.id)}" />
                  <input type="hidden" name="enable" value="${nextEnable}" />
                  <button type="submit" class="btn btn-sm">${toggleLabel}</button>
                </form>
              </td>
            </tr>`;
          })
          .join('\n');

  const paginationHtml =
    vm.page > 1 || vm.hasMoreOrgs
      ? `<div style="display:flex;justify-content:space-between;align-items:center;margin-top:0.85rem;">
           <div>${vm.page > 1 ? `<a class="btn btn-sm" href="/admin?page=${vm.page - 1}">Previous Page</a>` : ''}</div>
           <div class="subtle mono">Page ${vm.page}</div>
           <div>${vm.hasMoreOrgs ? `<a class="btn btn-sm" href="/admin?page=${vm.page + 1}">Next Page</a>` : ''}</div>
         </div>`
      : '';

  const installRows =
    vm.installations.length === 0
      ? '<tr><td colspan="5" class="subtle">No GitHub App installations recorded yet.</td></tr>'
      : vm.installations
          .map(
            (inst) => `<tr>
              <td class="mono" style="font-weight:600;">${escapeHtml(inst.account_login)}</td>
              <td class="mono subtle">${escapeHtml(inst.account_type)}</td>
              <td class="mono">${escapeHtml(inst.repository_selection)}</td>
              <td>${
                inst.active === 1 && !inst.suspended_at
                  ? '<span class="pill pill-emerald">active</span>'
                  : '<span class="pill pill-crimson">inactive</span>'
              }</td>
              <td class="mono subtle">${escapeHtml(inst.external_installation_id)}</td>
            </tr>`,
          )
          .join('\n');

  const subRows =
    vm.subscriptions.length === 0
      ? '<tr><td colspan="5" class="subtle">No Polar subscriptions recorded yet.</td></tr>'
      : vm.subscriptions
          .map(
            (s) => `<tr>
              <td class="mono">${escapeHtml(s.org_id)}</td>
              <td>${formatPlanBadge(s.plan_tier)}</td>
              <td><span class="pill ${s.status === 'active' || s.status === 'trialing' ? 'pill-emerald' : 'pill-amber'}">${escapeHtml(s.status)}</span></td>
              <td class="mono">$${(s.amount_cents / 100).toFixed(2)} ${escapeHtml(s.currency)}</td>
              <td class="mono subtle wrap-anywhere">${escapeHtml(s.external_subscription_id)}</td>
            </tr>`,
          )
          .join('\n');

  const prRows =
    vm.remediationPrs.length === 0
      ? '<tr><td colspan="5" class="subtle">No remediation PRs recorded yet.</td></tr>'
      : vm.remediationPrs
          .map(
            (pr) => `<tr>
              <td class="mono">${escapeHtml(pr.repository)}</td>
              <td class="mono"><span class="pill pill-cyan">${escapeHtml(pr.migration_type)}</span></td>
              <td class="mono subtle">${escapeHtml(pr.head_branch)}</td>
              <td><span class="pill ${pr.status === 'merged' || pr.status === 'opened' ? 'pill-emerald' : 'pill-amber'}">${escapeHtml(pr.status)}</span></td>
              <td class="mono subtle">${escapeHtml(pr.patch_digest_sha256.slice(0, 14))}&hellip;</td>
            </tr>`,
          )
          .join('\n');

  const offboardRows =
    vm.offboardingEvents.length === 0
      ? '<tr><td colspan="5" class="subtle">No offboarding events recorded yet.</td></tr>'
      : vm.offboardingEvents
          .map(
            (ev) => `<tr>
              <td class="mono">${escapeHtml(ev.org_id)}</td>
              <td class="mono">${escapeHtml(ev.subject_handle)}</td>
              <td class="mono">${ev.affected_nhi_count} (${ev.critical_nhi_count} crit)</td>
              <td><span class="pill ${ev.status === 'completed' ? 'pill-emerald' : 'pill-amber'}">${escapeHtml(ev.status)}</span></td>
              <td class="mono subtle">${escapeHtml(ev.created_at)}</td>
            </tr>`,
          )
          .join('\n');

  const auditRows =
    vm.recentAudit.length === 0
      ? '<tr><td colspan="5" class="subtle">No customer audit events recorded yet.</td></tr>'
      : vm.recentAudit
          .map(
            (a) => `<tr>
              <td class="mono">#${a.seq}</td>
              <td class="mono">${escapeHtml(a.org_id)}</td>
              <td class="mono">${escapeHtml(a.action)}</td>
              <td class="mono subtle">${escapeHtml(a.actor_type)}:${escapeHtml(a.actor_id)}</td>
              <td class="mono subtle">${escapeHtml(a.entry_hash.slice(0, 14))}&hellip;</td>
            </tr>`,
          )
          .join('\n');

  const adminAuditRows =
    vm.adminAuditLogs.length === 0
      ? '<tr><td colspan="4" class="subtle">No platform operator events recorded yet.</td></tr>'
      : vm.adminAuditLogs
          .map(
            (a) => `<tr>
              <td class="mono">#${a.seq}</td>
              <td class="mono">${escapeHtml(a.action)}</td>
              <td class="mono subtle">${escapeHtml(a.actor_id)}</td>
              <td class="mono subtle">${escapeHtml(a.created_at)}</td>
            </tr>`,
          )
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <meta name="theme-color" content="#070b11" />
  <title>NHI-as-Code · CEO Command Center</title>
  <link rel="icon" type="image/svg+xml" href="${FAVICON_SVG}" />
  <style>${ADMIN_STYLES}</style>
</head>
<body>
  <header class="admin-header">
    <div class="container admin-header-inner">
      <div style="display:flex;align-items:center;gap:0.75rem;flex-wrap:wrap;">
        <a class="brand" href="/admin">
          ${renderBrandSvg()}
          <span>NHI-as-Code &middot; CEO Command Center</span>
        </a>
        ${statusPillHtml}
      </div>

      <div class="header-actions">
        <span class="mono subtle">Snapshot: ${escapeHtml(vm.generatedAt)}</span>
        <a class="btn btn-sm" href="/admin">Refresh</a>
        <form method="POST" action="/admin/canary" style="margin:0;">
          <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}" />
          <button type="submit" class="btn btn-primary btn-sm">Run Canary Now</button>
        </form>
        <form method="POST" action="/admin/logout" style="margin:0;">
          <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}" />
          <button type="submit" class="btn btn-danger btn-sm">Sign Out</button>
        </form>
      </div>
    </div>
  </header>

  <main>
    <div class="container">
      <div style="display:flex;align-items:baseline;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;margin-bottom:1rem;">
        <div>
          <h1 style="font-size:1.35rem;">NHI-as-Code Control-Plane Admin</h1>
          <div class="subtle">Zero-secret telemetry &middot; ${escapeHtml(vm.appBaseUrl)} &middot; Strict <code>script-src 'none'</code> CSP</div>
        </div>
        <span class="pill pill-emerald">Authenticated Operator Session</span>
      </div>

      ${
        vm.flashMessage
          ? `<div class="ops-banner ops-banner-ok" role="status">${escapeHtml(vm.flashMessage)}</div>`
          : ''
      }

      <!-- Executive KPI Strip -->
      <section class="grid-4" aria-label="Key Performance Indicators">
        <article class="card">
          <div class="kpi-label">Estimated MRR</div>
          <div class="kpi-value" style="color:var(--emerald-bright);">$${escapeHtml(formatUsdFromCents(k.mrrCents))}</div>
          <div class="kpi-sub mono">
            Starter ($49) &times; ${k.starterOrgs} &middot; Team ($249) &times; ${k.teamOrgs} &middot; Growth ($599) &times; ${k.growthOrgs} &middot; Scale ($1,299) &times; ${k.scaleOrgs}
          </div>
          <div class="subtle mono" style="margin-top:0.2rem;">
            ARR $${escapeHtml(formatUsdFromCents(k.arrCents))} &middot; ${k.activeSubscriptions} active sub(s)
          </div>
        </article>

        <article class="card">
          <div class="kpi-label">Orgs &amp; GitHub Installs</div>
          <div class="kpi-value">${k.totalOrgs} <span class="subtle" style="font-size:0.95rem;">orgs</span></div>
          <div class="kpi-sub mono">
            ${k.activeInstallations} active GitHub install(s) &middot; ${installPct}% to 100
          </div>
          <div class="progress-track" role="progressbar" aria-valuenow="${installPct}" aria-valuemin="0" aria-valuemax="100" aria-label="Progress toward 100 GitHub App installations">
            <div class="progress-fill" style="width:${installPct}%;"></div>
          </div>
        </article>

        <article class="card">
          <div class="kpi-label">NHI Posture &amp; Remediation</div>
          <div class="kpi-value" style="color:${k.criticalFindingsCount > 0 ? 'var(--crimson-bright)' : k.openFindingsCount > 0 ? 'var(--amber-bright)' : 'var(--cyan)'};">${k.totalIdentities} <span class="subtle" style="font-size:0.95rem;">NHIs</span></div>
          <div class="kpi-sub mono">
            Static keys: ${k.staticKeyCount} &middot; Open findings: ${k.openFindingsCount} (${k.criticalFindingsCount} crit)
          </div>
          <div class="subtle mono" style="margin-top:0.2rem;">
            Remediation PRs: ${k.remediationPrsTotal} (${k.remediationPrsMerged} merged) &middot; Snapshots: ${k.totalSnapshots}
          </div>
        </article>

        <article class="card">
          <div class="kpi-label">Integrity &amp; Canary</div>
          <div class="kpi-value" style="color:${chainColor};">${chainBanner}</div>
          <div class="kpi-sub mono">
            Canary: ${latestCanary ? (latestCanary.ok === 1 ? `PASS (${latestCanary.checks_passed}/${latestCanary.checks_passed + latestCanary.checks_failed})` : 'FAIL') : 'NONE'} &middot; Trust Portals: ${k.publicTrustOrgs}
          </div>
          <div class="subtle mono" style="margin-top:0.2rem;">
            Audit entries: ${k.auditEntriesCount} &middot; Webhooks deduped: ${k.webhookDeliveriesCount}
          </div>
        </article>
      </section>

      <!-- Founder Execution Checklist & Growth Milestones -->
      <section class="section grid-2">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Founder Execution Checklist</h2>
              <div class="subtle">Persisted live in Cloudflare D1 (<code>admin_checklist</code>)</div>
            </div>
            <span class="pill pill-emerald">${checklistDoneCount} / ${vm.checklist.length} Done</span>
          </div>
          ${checklistHtml}
        </article>

        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Growth &amp; Governance Milestones</h2>
              <div class="subtle">Auto-computed from live D1 orgs, Polar billing &amp; canary telemetry</div>
            </div>
            <span class="pill ${vm.x402Enabled ? 'pill-cyan' : ''}">x402: ${vm.x402Enabled ? 'ON' : 'OFF'}</span>
          </div>
          <div class="milestone-grid">
            ${milestonesHtml}
          </div>

          <div style="margin-top:1.15rem;padding-top:1rem;border-top:1px solid var(--border-subtle);">
            <div class="kpi-label" style="margin-bottom:0.55rem;">Quick Operator Links</div>
            <div class="ops-links">
              ${quickOpsLinks
                .map(
                  (link) =>
                    `<a class="btn btn-sm" href="${escapeHtml(safeUrl(link.href, '#'))}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.label)} &nearr;</a>`,
                )
                .join('\n')}
            </div>
          </div>
        </article>
      </section>

      <!-- Production Readiness & Synthetic Canary Detail -->
      <section class="section grid-2">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Production Configuration Readiness</h2>
              <div class="subtle">Boolean binding &amp; secret checks (zero secret material ever rendered)</div>
            </div>
            <span class="pill ${missingConfigCount === 0 ? 'pill-emerald' : 'pill-crimson'}">${
              missingConfigCount === 0 ? 'ALL CORE READY' : `${missingConfigCount} MISSING`
            }</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Subsystem</th><th>Status</th><th>Detail</th></tr>
              </thead>
              <tbody>${configRows}</tbody>
            </table>
          </div>
        </article>

        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Daily Synthetic Canary</h2>
              <div class="subtle">03:00 UTC + 6h housekeeping cron (D1, Ed25519, Zero-Secret 422, Audit Chain)</div>
            </div>
            <form method="POST" action="/admin/canary" style="margin:0;">
              <input type="hidden" name="_csrf" value="${escapeHtml(vm.csrfToken)}" />
              <button type="submit" class="btn btn-cyan btn-sm">Run Canary Now</button>
            </form>
          </div>
          ${
            latestCanary
              ? `<div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.7rem;">
                   <div style="display:flex;align-items:center;gap:0.5rem;">
                     <span class="pill ${latestCanary.ok === 1 ? 'pill-emerald' : 'pill-crimson'}">${latestCanary.ok === 1 ? 'PASS' : 'FAIL'}</span>
                     <span class="mono subtle">${escapeHtml(latestCanary.id)}</span>
                   </div>
                   <span class="mono subtle">Finished: ${escapeHtml(latestCanary.finished_at)}</span>
                 </div>`
              : ''
          }
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Step</th><th>Status</th><th>Detail</th></tr>
              </thead>
              <tbody>${canaryStepsRows}</tbody>
            </table>
          </div>
          <div style="margin-top:0.85rem;">
            <div class="kpi-label" style="margin-bottom:0.45rem;">Recent Canary Runs</div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr><th>Run ID</th><th>Status</th><th>Checks</th><th>Finished At</th></tr>
                </thead>
                <tbody>${canaryHistoryRows}</tbody>
              </table>
            </div>
          </div>
        </article>
      </section>

      <!-- Organizations & Posture -->
      <section class="section">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Organizations &amp; Posture</h2>
              <div class="subtle">Paginated single-query overview with cached Ed25519 audit checkpoints (Page ${vm.page})</div>
            </div>
            <span class="pill">${vm.orgSummaries.length} shown / ${k.totalOrgs} total</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Organization</th>
                  <th scope="col">Plan</th>
                  <th scope="col">Latest Snapshot</th>
                  <th scope="col">Audit Checkpoint</th>
                  <th scope="col">Public Trust</th>
                </tr>
              </thead>
              <tbody>${orgRows}</tbody>
            </table>
          </div>
          ${paginationHtml}
        </article>
      </section>

      <!-- GitHub Installations & Polar Subscriptions -->
      <section class="section grid-2">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>GitHub App Installations</h2>
              <div class="subtle">Connected organizations &amp; repositories authorized for OIDC/PR remediation</div>
            </div>
            <span class="pill">${vm.installations.length} shown</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Account</th><th>Type</th><th>Scope</th><th>Status</th><th>Install ID</th></tr>
              </thead>
              <tbody>${installRows}</tbody>
            </table>
          </div>
        </article>

        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Polar.sh Subscriptions</h2>
              <div class="subtle">Merchant-of-Record recurring billing ledger (Team / Growth / Scale)</div>
            </div>
            <span class="pill">${vm.subscriptions.length} shown</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Org ID</th><th>Tier</th><th>Status</th><th>Amount</th><th>External ID</th></tr>
              </thead>
              <tbody>${subRows}</tbody>
            </table>
          </div>
        </article>
      </section>

      <!-- Remediation PRs & Offboarding Events -->
      <section class="section grid-2">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Remediation Pull Requests</h2>
              <div class="subtle">Auto-OIDC, GitHub App token &amp; SHA-pinning PRs opened via GitHub App</div>
            </div>
            <span class="pill">${vm.remediationPrs.length} shown</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Repository</th><th>Migration</th><th>Branch</th><th>Status</th><th>Patch SHA</th></tr>
              </thead>
              <tbody>${prRows}</tbody>
            </table>
          </div>
        </article>

        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Offboarding Playbook Events</h2>
              <div class="subtle">Metadata-only employee departure blast-radius playbooks (zero plaintext email)</div>
            </div>
            <span class="pill">${vm.offboardingEvents.length} shown</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Org ID</th><th>Handle</th><th>Affected NHIs</th><th>Status</th><th>Created</th></tr>
              </thead>
              <tbody>${offboardRows}</tbody>
            </table>
          </div>
        </article>
      </section>

      <!-- Audit Logs -->
      <section class="section grid-2">
        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Customer Append-Only Audit Log</h2>
              <div class="subtle">Per-org SHA-256 hash-chained compliance ledger</div>
            </div>
            <span class="pill">${vm.recentAudit.length} recent</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Seq</th><th>Org</th><th>Action</th><th>Actor</th><th>Entry Hash</th></tr>
              </thead>
              <tbody>${auditRows}</tbody>
            </table>
          </div>
        </article>

        <article class="panel">
          <div class="section-top">
            <div>
              <h2>Platform Operator Audit Log</h2>
              <div class="subtle">Isolated <code>admin_audit_log</code> (never pollutes customer chains)</div>
            </div>
            <span class="pill">${vm.adminAuditLogs.length} recent</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Seq</th><th>Action</th><th>Session</th><th>Timestamp</th></tr>
              </thead>
              <tbody>${adminAuditRows}</tbody>
            </table>
          </div>
        </article>
      </section>
    </div>
  </main>
</body>
</html>`;
}
