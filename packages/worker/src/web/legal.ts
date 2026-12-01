/**
 * `/legal/terms`, `/legal/privacy`, and `/legal/security` Pages (CR-60).
 * Complete, honest terms & privacy disclosures aligned with actual control-plane storage
 * (zero plaintext email PII — CR-23 — and essential admin session cookie disclosure).
 */

import { escapeHtml } from '../security.ts';
import type { WorkerEnv } from '../types.ts';
import { renderLayout } from './layout.ts';

function resolveContactEmail(env: WorkerEnv): string {
  const candidate = env.OWNER_ALERT_EMAIL?.trim();
  if (candidate && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(candidate)) {
    return candidate;
  }
  return 'security@nhiascode.dev';
}

export function renderLegalPageHtml(
  page: 'terms' | 'privacy' | 'security',
  env: WorkerEnv,
): string {
  const contactEmail = escapeHtml(resolveContactEmail(env));
  const showcaseOrgSlug = env.PUBLIC_SHOWCASE_ORG_SLUG;

  if (page === 'terms') {
    return renderLayout({
      title: 'Terms of Service',
      activePath: '/legal/terms',
      showcaseOrgSlug,
      bodyHtml: `
<section class="card">
  <h1>Terms of Service</h1>
  <p class="muted">Effective Date: December 1, 2026 · Operator: The Peripety Company, LLC (a Maine limited liability company) · Contact: <code>${contactEmail}</code></p>

  <h2>1. Service Scope &amp; Non-Destructive Operation</h2>
  <p class="muted">NHI-as-Code is a free, frozen open-source security toolkit (<code>@nhiascode/cli</code>, <code>nhi-as-code-action</code>, <code>@nhiascode/mcp-server</code>, and the stateless browser scanner at <code>nhiascode.dev</code>) providing metadata-only Non-Human Identity auditing, Agentic CI runtime detonation, OIDC/GitHub App/SHA-pinning remediation previews, and offline Ed25519 verification. All generated patches and playbooks are advisory and require human review before applying.</p>

  <h2>2. Zero-Secret Submission Policy &amp; Acceptable Use</h2>
  <p class="muted">Users agree never to transmit raw credentials, private keys, or live secrets to <code>nhiascode.dev</code>. Our Raw-Secret Rejection Firewall automatically refuses detected raw secret payloads with HTTP 422. You may not attempt unauthorized access, abuse rate limits, scan systems you do not own or have authorization to assess, or interfere with site availability.</p>

  <h2>3. Free Open-Source Software (No Commercial Plans or SLAs)</h2>
  <p class="muted">Commercial SaaS subscriptions and paid billing have been discontinued. The CLI, GitHub Action, MCP server, and public source code are licensed free of charge under the MIT License with zero commercial fees, zero uptime guarantees, and zero service-level agreements (SLAs).</p>

  <h2>4. Availability &amp; Discontinuation</h2>
  <p class="muted">The hosted stateless scanner at <code>nhiascode.dev</code> is provided on a best-effort basis and may be modified, rate-limited, or discontinued at any time without notice. The open-source CLI and GitHub Action operate completely offline without requiring hosted infrastructure.</p>

  <h2>5. Warranty Disclaimer</h2>
  <p class="muted">THE SOFTWARE, HOSTED SCANNER, AND GENERATED REMEDIATION ARTIFACTS ARE PROVIDED "AS IS" AND "AS AVAILABLE" WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT. SECURITY AUDITING AND COMPLIANCE EVIDENCE DO NOT GUARANTEE ABSENCE OF VULNERABILITIES OR AUDIT CERTIFICATION.</p>

  <h2>6. Limitation of Liability</h2>
  <p class="muted">TO THE MAXIMUM EXTENT PERMITTED BY LAW, THE PERIPETY COMPANY, LLC SHALL NOT BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES, OR ANY LOSS OF PROFITS, DATA, OR REVENUE. AGGREGATE LIABILITY FOR ANY CLAIM ARISING OUT OF THE SOFTWARE OR SITE SHALL NOT EXCEED THE FEES PAID BY YOU IN THE TWELVE (12) MONTHS PRECEDING THE CLAIM (OR ZERO DOLLARS FOR FREE OPEN-SOURCE USE).</p>

  <h2>7. Governing Law &amp; Legal Contact</h2>
  <p class="muted">These Terms are governed by the laws of the State of Maine, United States, excluding its conflict-of-law principles. Direct legal or contractual inquiries to <code>${contactEmail}</code>.</p>
</section>`,
    });
  }

  if (page === 'privacy') {
    return renderLayout({
      title: 'Privacy Policy',
      activePath: '/legal/privacy',
      showcaseOrgSlug,
      bodyHtml: `
<section class="card">
  <h1>Privacy Policy</h1>
  <p class="muted">Effective Date: December 1, 2026 · Operator: The Peripety Company, LLC (a Maine limited liability company) · Privacy Contact: <code>${contactEmail}</code></p>

  <h2>1. Metadata-Only Storage &amp; Zero Plaintext Email PII</h2>
  <p class="muted">NHI-as-Code is designed for offline local execution via <code>@nhiascode/cli</code> and <code>nhi-as-code-action</code>. The hosted stateless workflow scanner processes pasted YAML strictly in memory and never persists repository source code or raw secrets. Any legacy organizational metadata stores only salted HMAC-SHA256 resource fingerprints and hashed identifiers (<code>ownerEmailHash</code>) — never raw credentials or plaintext email PII.</p>

  <h2>2. Privacy-Preserving Rate Limiting &amp; Essential Cookies</h2>
  <p class="muted">Client IP addresses used for abuse prevention are salted and hashed with SHA-256 prior to storage in D1 rate-limit counters. Public pages set zero tracking or advertising cookies. The operator admin console sets a single strictly necessary <code>HttpOnly; Secure; SameSite=Strict</code> session cookie (<code>__Host-nhi_admin</code>) solely for operator authentication.</p>

  <h2>3. Infrastructure Subprocessors</h2>
  <p class="muted">The static documentation and stateless workflow scanner at <code>nhiascode.dev</code> are hosted on <strong>Cloudflare, Inc.</strong> (Workers edge compute). Commercial SaaS billing via Polar has been retired.</p>

  <h2>4. Data Retention</h2>
  <p class="muted">Stateless browser workflow scans are not persisted. Any legacy control-plane operational tables enforce strict TTL ceilings: rate-limit windows expire after 1 hour, webhook deduplication records after 7 days, admin sessions after 2 hours, and canary health records after 90 days. You may request deletion of any legacy organizational metadata by emailing <code>${contactEmail}</code>.</p>

  <h2>5. Public Trust Portals (Opt-In Only)</h2>
  <p class="muted">Organization trust portals (<code>/trust/:org</code>) and SVG badges (<code>/badge/:org.svg</code>) are disabled by default and served only when explicitly opted in.</p>

  <h2>6. Your Privacy Rights (GDPR / CCPA)</h2>
  <p class="muted">Depending on your jurisdiction, you may request access to, export of, correction of, or deletion of organizational account metadata by emailing <code>${contactEmail}</code>. We do not sell or share personal information for cross-context behavioral advertising.</p>
</section>`,
    });
  }

  return renderLayout({
    title: 'Security & Vulnerability Disclosure Policy',
    activePath: '/legal/security',
    showcaseOrgSlug,
    bodyHtml: `
<section class="card">
  <h1>Security &amp; Vulnerability Disclosure Policy</h1>
  <p class="muted">Contact: <code>${contactEmail}</code> · RFC 9116: <a href="/.well-known/security.txt"><code>/.well-known/security.txt</code></a></p>
  <h2>1. Safe Harbor</h2>
  <p class="muted">We welcome good-faith security research against <code>nhiascode.dev</code>. Researchers who follow coordinated disclosure and avoid accessing other tenants' data or causing service disruption will receive full safe harbor.</p>
  <h2>2. Cryptographic Verification</h2>
  <p class="muted">All signed snapshots and evidence bundles can be independently verified against our Ed25519 JWKS at <a href="/.well-known/nhi-jwks.json"><code>/.well-known/nhi-jwks.json</code></a>.</p>
</section>`,
  });
}
