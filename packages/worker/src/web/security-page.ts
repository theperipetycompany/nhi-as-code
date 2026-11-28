/**
 * `/security` — Architecture & Zero-Secret Transparency Page.
 */

import { escapeHtml } from '../security.ts';
import { renderLayout } from './layout.ts';

export function renderSecurityPageHtml(
  showcaseOrgSlug?: string,
  contactEmail = 'security@nhiascode.dev',
): string {
  const safeContactEmail = escapeHtml(contactEmail);
  const bodyHtml = `
<section class="card">
  <span class="badge badge-emerald">NHI-SEC-TM-001 · Public Security Architecture</span>
  <h1 style="margin-top:10px;">Zero-Secret Control Plane &amp; Cryptographic Transparency</h1>
  <p class="muted">
    Security governance tools protect your highest-privilege machine identities. NHI-as-Code is engineered so that even a total control-plane compromise yields <strong>zero raw customer credentials</strong>.
  </p>
</section>

<section class="grid grid-2">
  <div class="card">
    <h2>INV-1: Zero External Dependencies</h2>
    <p class="muted">Every package (<code>@nhi-as-code/core</code>, <code>@nhiascode/cli</code>, <code>@nhiascode/mcp-server</code>, Cloudflare Worker, GitHub Action) ships with <code>dependencies: {}</code> and <code>devDependencies: {}</code>, eliminating transitive npm supply-chain attacks.</p>
  </div>
  <div class="card">
    <h2>INV-2: Raw-Secret Rejection Firewall (422)</h2>
    <p class="muted">All provider polling happens locally in your CLI or CI runner. Our API enforces linear-time (ReDoS-proof) recursive secret scanning before any D1/R2 write or log, returning <code>HTTP 422 RAW_SECRET_REJECTED</code> if any raw token crosses the wire.</p>
  </div>
  <div class="card">
    <h2>INV-3: RFC-8785 + Ed25519 + Hash-Chained Audit Log</h2>
    <p class="muted">Snapshots and SOC 2 / ISO 27001 evidence bundles are canonicalized (RFC 8785) and signed with Ed25519, with the signing <code>keyId</code> bound inside the signed payload. Public verification keys live at <a href="/.well-known/nhi-jwks.json"><code>/.well-known/nhi-jwks.json</code></a>. Every control-plane mutation is appended to a SHA-256 hash-chained <code>audit_log</code>.</p>
  </div>
  <div class="card">
    <h2>INV-4 &amp; INV-5: Confused-Deputy &amp; GhostAction Defense</h2>
    <p class="muted">Generated AWS IAM OIDC trust policies strictly enforce <code>StringEquals</code> on both <code>aud</code> and exact repo+branch/environment <code>sub</code> (zero wildcards). All generated GitHub Actions workflows pin every <code>uses:</code> directive to a 40-char commit SHA.</p>
  </div>
  <div class="card">
    <h2>INV-6: Edge Control-Plane Hardening</h2>
    <p class="muted">Every response carries strict CSP (with per-request nonces), HSTS preload, <code>X-Frame-Options: DENY</code>, streaming body byte caps (<code>413</code>), literal-IP and hostname/FQDN SSRF validation with <code>redirect: 'error'</code>, D1 fixed-window rate limiting (<code>429</code>), and strict tenant isolation (<code>403</code>).</p>
  </div>
  <div class="card">
    <h2>INV-7: Local CLI &amp; MCP Containment</h2>
    <p class="muted">Zero shell execution (<code>exec</code>/<code>spawn</code> prohibited), strict <code>realpathSync</code> workspace root containment against symlink/path traversal, HTTPS-only upload enforcement, and mandatory <code>redactSecrets()</code> output scrubbing.</p>
  </div>
</section>

<section class="card">
  <h2>Responsible Disclosure</h2>
  <p class="muted">Report security vulnerabilities to <code>${safeContactEmail}</code>. See <a href="/.well-known/security.txt"><code>/.well-known/security.txt</code></a> and our <a href="/legal/security">Security Disclosure Policy</a>.</p>
</section>
`;

  return renderLayout({
    title: 'Security Architecture',
    description: 'NHI-as-Code zero-secret threat model, cryptographic verification, and seven engineering security invariants.',
    activePath: '/security',
    bodyHtml,
    showcaseOrgSlug,
  });
}
