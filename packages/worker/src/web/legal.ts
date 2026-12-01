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
  <p class="muted">Effective Date: November 27, 2026 · Operator: The Peripety Company (NHI-as-Code) · Contact: <code>${contactEmail}</code></p>

  <h2>1. Service Scope &amp; Non-Destructive Operation</h2>
  <p class="muted">NHI-as-Code provides metadata-only Non-Human Identity governance, GhostAction workflow auditing, OIDC/GitHub App/SHA-pinning remediation Pull Requests, offboarding playbooks, and Ed25519-signed compliance evidence. All remediation PRs and offboarding playbooks are advisory and require customer review before merging or executing.</p>

  <h2>2. Zero-Secret Submission Policy &amp; Acceptable Use</h2>
  <p class="muted">Customers agree never to transmit raw credentials, private keys, or live secrets to the NHI-as-Code control plane. Our Raw-Secret Rejection Firewall automatically refuses detected raw secret payloads with HTTP 422. You may not attempt unauthorized cross-tenant access, abuse rate limits, scan systems you do not own or have authorization to assess, or interfere with service availability.</p>

  <h2>3. Billing, Plans &amp; Subscriptions</h2>
  <p class="muted">Paid Starter ($49/mo), Team ($249/mo), Growth ($599/mo), and Scale ($1,299/mo) subscriptions are processed by Polar as Merchant of Record, who handles invoicing, tax collection, and payment disputes. Subscriptions renew automatically unless cancelled prior to the renewal date, with paid plan access continuing through the end of the active billing period.</p>

  <h2>4. Suspension &amp; Termination</h2>
  <p class="muted">Either party may terminate access at any time. Upon cancellation or termination, customers may export their signed evidence bundles prior to account closure. We may suspend accounts that violate acceptable use or pose an active security risk.</p>

  <h2>5. Warranty Disclaimer</h2>
  <p class="muted">THE SERVICE AND GENERATED REMEDIATION ARTIFACTS ARE PROVIDED "AS IS" AND "AS AVAILABLE" WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT. SECURITY AUDITING AND COMPLIANCE EVIDENCE DO NOT GUARANTEE ABSENCE OF VULNERABILITIES OR AUDIT CERTIFICATION.</p>

  <h2>6. Limitation of Liability</h2>
  <p class="muted">TO THE MAXIMUM EXTENT PERMITTED BY LAW, THE PERIPETY COMPANY SHALL NOT BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES, OR ANY LOSS OF PROFITS, DATA, OR REVENUE. AGGREGATE LIABILITY FOR ANY CLAIM ARISING OUT OF THE SERVICE SHALL NOT EXCEED THE FEES PAID BY YOU FOR THE SERVICE IN THE TWELVE (12) MONTHS PRECEDING THE CLAIM.</p>

  <h2>7. Governing Law &amp; Legal Contact</h2>
  <p class="muted">These Terms are governed by the laws of the State of Delaware, United States, excluding its conflict-of-law principles. Direct legal or contractual inquiries to <code>${contactEmail}</code>.</p>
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
  <p class="muted">Effective Date: November 27, 2026 · Data Minimization by Design · Privacy Contact: <code>${contactEmail}</code></p>

  <h2>1. Metadata-Only Storage &amp; Zero Plaintext Email PII</h2>
  <p class="muted">NHI-as-Code stores strictly metadata-only machine identity records, salted HMAC-SHA256 resource fingerprints, compliance assessments, and hash-chained audit logs. Raw customer secrets and repository source code files are never stored. Owner emails referenced in inventory digests or offboarding playbooks are immediately stripped and stored solely as salted HMAC-SHA256 hashes (<code>ownerEmailHash</code>) in D1, R2, and audit logs.</p>

  <h2>2. Privacy-Preserving Rate Limiting &amp; Essential Cookies</h2>
  <p class="muted">Client IP addresses used for abuse prevention are salted and hashed with SHA-256 prior to storage in D1 rate-limit counters (1-hour retention window, pruned automatically every 6 hours). Public pages set zero tracking or advertising cookies. The operator admin console sets a single strictly necessary <code>HttpOnly; Secure; SameSite=Strict</code> session cookie (<code>__Host-nhi_admin</code>) solely for operator authentication.</p>

  <h2>3. Subprocessors</h2>
  <p class="muted">We use the following infrastructure subprocessors to operate the service: <strong>Cloudflare, Inc.</strong> (Workers edge compute, D1 database, R2 object storage), <strong>Polar Software, Inc.</strong> (Merchant of Record billing and subscription webhooks), <strong>GitHub, Inc.</strong> (GitHub App installation API and opt-in remediation PRs), and <strong>Resend, Inc.</strong> (optional operational alert emails).</p>

  <h2>4. Data Retention</h2>
  <p class="muted">Rate-limit counters expire after 1 hour (pruned every 6 hours); webhook delivery deduplication records expire after 7 days; GitHub App setup states expire after 15 minutes; admin sessions expire after 2 hours; canary health records are pruned after 90 days. Inventory snapshots, signed evidence bundles, and append-only audit logs are retained for the active lifetime of the customer organization or until deletion is requested.</p>

  <h2>5. Public Trust Portals (Opt-In Only)</h2>
  <p class="muted">Organization trust portals (<code>/trust/:org</code>) and SVG badges (<code>/badge/:org.svg</code>) are disabled by default and served only when explicitly opted in by the organization.</p>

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
