/**
 * `/docs` — CLI, GitHub Action, MCP Server & API Quickstart Documentation.
 */

import { renderLayout } from './layout.ts';

export function renderDocsPageHtml(showcaseOrgSlug?: string): string {
  const bodyHtml = `
<section class="card">
  <span class="badge">Documentation &amp; Quickstart</span>
  <h1 style="margin-top:10px;">CLI, GitHub Action, MCP Server &amp; Control-Plane API</h1>
  <p class="muted">Everything runs zero-dependency on Node 22+ and Cloudflare Workers.</p>
</section>

<section class="card">
  <h2>1. Zero-Secret Local CLI (<code>@nhiascode/cli</code>)</h2>
  <pre><code># Instant interactive GhostAction blast-radius demo (zero credentials needed)
npx @nhiascode/cli demo

# Scan local workflows, Terraform OIDC policies, and Dockerfiles
npx @nhiascode/cli scan . --format json

# Generate confused-deputy-proof AWS OIDC Terraform + SHA-pinned workflow
npx @nhiascode/cli fix-preview \\
  --org acme-saas --repo-name api --branch main \\
  --aws-account 123456789012 --aws-region us-east-1 --aws-role github-actions-deploy

# Verify an Ed25519-signed SOC 2 / ISO 27001 evidence bundle offline
npx @nhiascode/cli verify evidence.json --pubkey jwks.json</code></pre>
</section>

<section class="card">
  <h2>2. GitHub Action (SARIF + Optional Metadata-Only Upload)</h2>
  <pre><code>- name: NHI-as-Code GhostAction &amp; OIDC Audit
  uses: theperipetycompany/nhi-as-code-action@&lt;40-char-commit-sha&gt;
  with:
    repo-path: .
    fail-on: critical
    sarif-output: nhi-results.sarif</code></pre>
</section>

<section class="card">
  <h2>3. Read-Only MCP Server (<code>@nhiascode/mcp-server</code>)</h2>
  <p class="muted">Expose deterministic NHI auditing and OIDC remediation generation to AI coding assistants with strict workspace containment and zero shell execution:</p>
  <pre><code>{
  "mcpServers": {
    "nhi-as-code": {
      "command": "node",
      "args": ["--experimental-strip-types", "packages/mcp/src/index.ts"]
    }
  }
}</code></pre>
</section>

<section class="card" id="github-app">
  <h2>4. Control-Plane HTTP API &amp; GitHub App Installation Binding</h2>
  <p class="muted">To bind a GitHub App installation securely to your tenant without slug-squatting, mint a short-lived setup state token via <code>POST /api/v1/orgs/:org/github/setup-state</code> and pass it as <code>?state=...</code> when installing the GitHub App.</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th scope="col">Method &amp; Route</th><th scope="col">Auth</th><th scope="col">Description</th></tr>
      </thead>
      <tbody>
        <tr><td><code>GET /api/health</code></td><td>Public</td><td>D1 liveness, signing key readiness, latest canary status.</td></tr>
        <tr><td><code>GET /.well-known/nhi-jwks.json</code></td><td>Public</td><td>Ed25519 public verification JWK (<code>OKP / Ed25519</code>).</td></tr>
        <tr><td><code>POST /api/v1/scan/workflow</code></td><td>Public (Rate-Limited)</td><td>Stateless workflow scanner + Terraform OIDC preview (<code>422</code> on raw secrets).</td></tr>
        <tr><td><code>POST /api/v1/ingests/digest</code></td><td>Bearer API Key</td><td>Metadata-only snapshot ingestion (<code>422</code> raw-secret firewall, <code>403</code> cross-tenant guard).</td></tr>
        <tr><td><code>GET /api/v1/orgs/:org/inventory</code></td><td>Bearer API Key</td><td>Latest tenant-isolated NHI inventory, findings, and blast-radius posture.</td></tr>
        <tr><td><code>GET /api/v1/orgs/:org/evidence</code></td><td>Bearer API Key</td><td>Ed25519-signed SOC 2 &amp; ISO 27001 bundle + Vanta &amp; Drata custom evidence JSON (plan-gated).</td></tr>
        <tr><td><code>POST /api/v1/orgs/:org/remediate</code></td><td>Bearer API Key</td><td>Creates SHA-pinned OIDC, GitHub App, or action-pinning PR for a verified opted-in installation.</td></tr>
        <tr><td><code>POST /api/v1/orgs/:org/offboard</code></td><td>Bearer API Key</td><td>Generates prioritized, human-reviewed employee offboarding revocation playbook (HMAC-only owner hashing).</td></tr>
        <tr><td><code>POST /api/v1/orgs/:org/github/setup-state</code></td><td>Bearer API Key (Team+)</td><td>Issues a 15-minute single-use setup state token + GitHub App install URL bound to your tenant.</td></tr>
        <tr><td><code>GET /api/v1/github/setup-callback</code></td><td>State + OAuth Code</td><td>Exchanges GitHub OAuth <code>code</code>, verifies user ownership &amp; org admin role, and binds the installation to your tenant.</td></tr>
        <tr><td><code>POST /api/v1/orgs/:org/billing/checkout</code></td><td>Bearer API Key</td><td>Creates a signed Polar checkout session embedding an HMAC-SHA256 <code>org_binding_token</code> for your tenant.</td></tr>
      </tbody>
    </table>
  </div>
</section>

<section class="card" id="billing">
  <h2>5. Authenticated Polar Billing Checkout</h2>
  <p class="muted">Paid plans (Team $249/mo, Growth $599/mo, Scale $1,299/mo) are initiated exclusively via <code>POST /api/v1/orgs/:org/billing/checkout</code> with a valid organization API key so every Polar subscription carries a server-signed HMAC-SHA256 <code>org_binding_token</code> verified on webhook delivery.</p>
  <pre><code>curl -X POST https://nhiascode.dev/api/v1/orgs/YOUR_ORG/billing/checkout \\
  -H "Authorization: Bearer $NHI_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"planTier":"team"}'</code></pre>
</section>
`;

  return renderLayout({
    title: 'Docs & CLI Quickstart',
    description: 'CLI, GitHub Action, MCP server, and Control-Plane API documentation for NHI-as-Code.',
    activePath: '/docs',
    bodyHtml,
    showcaseOrgSlug,
  });
}
