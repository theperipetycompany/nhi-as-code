/**
 * `/` Landing Page with Live Interactive GhostAction Workflow & OIDC Scanner
 * (3 realistic presets, zero-secret 422 firewall, deterministic Terraform/OIDC/GitHub App/SHA-pinning preview).
 * Frozen as a free, zero-maintenance MIT open-source artifact (zero commercial SaaS billing or SLAs).
 */

import { escapeHtml, safeJsonForScript } from '../security.ts';
import type { WorkerEnv } from '../types.ts';
import { normalizeShowcaseOrgSlug, renderLayout } from './layout.ts';

const PRESETS = [
  {
    id: 'ghostaction-aws',
    label: 'Preset 1: Static AWS Keys + Unpinned Actions (GhostAction)',
    filePath: '.github/workflows/deploy.yml',
    yaml: `name: Production Deploy
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: \${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
      - run: aws s3 sync ./dist s3://prod-assets
`,
  },
  {
    id: 'pat-prt',
    label: 'Preset 2: Classic PAT + pull_request_target',
    filePath: '.github/workflows/pr-release.yml',
    yaml: `name: PR Automation
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          token: \${{ secrets.GH_PAT }}
      - run: echo "PR Title: \${{ github.event.pull_request.title }}"
`,
  },
  {
    id: 'clean-oidc',
    label: 'Preset 3: Clean OIDC + 40-Hex SHA-Pinned Workflow',
    filePath: '.github/workflows/deploy-oidc.yml',
    yaml: `name: Deploy (AWS OIDC)
on:
  push:
    branches: [main]

permissions:
  id-token: write
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-actions-deploy-oidc
          aws-region: us-east-1
      - run: aws sts get-caller-identity
`,
  },
] as const;

export function renderLandingHtml(env: WorkerEnv, nonce: string): string {
  const showcaseSlug = normalizeShowcaseOrgSlug(env.PUBLIC_SHOWCASE_ORG_SLUG);

  const presetButtons = PRESETS.map(
    (p, idx) =>
      `<button type="button" class="btn btn-sm" data-preset="${idx}">${escapeHtml(p.label)}</button>`,
  ).join('');

  const bodyHtml = `
<section class="card" style="padding:32px;background:linear-gradient(135deg,#0f172a 0%,#0b1325 100%);">
  <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px;">
    <span class="badge badge-emerald">Free Open-Source Artifact (MIT)</span>
    <span class="badge">Zero External Dependencies</span>
    <span class="badge">AWS OIDC StringEquals · Zero Wildcards</span>
    <span class="badge">Agentic CI Runtime Detonation</span>
  </div>
  <h1>Deterministic OIDC Remediation, Agentic CI Runtime Detonation &amp; Offline Ed25519 Evidence.</h1>
  <p class="muted" style="max-width:780px;font-size:1.03rem;">
    NHI-as-Code (<code>@nhiascode/cli</code>, <code>nhi-as-code-action</code>, <code>@nhiascode/mcp-server</code>) is a <strong>free, frozen open-source security toolkit</strong> (MIT License, zero commercial billing or SLAs). Generate confused-deputy-proof <code>StringEquals</code> AWS OIDC Terraform &amp; <code>create-github-app-token</code> migrations, detonate AI CI workflows (<code>claude-code-action</code>, <code>codex-action</code>, <code>run-gemini-cli</code>) against 3 orthogonal canary/taint/egress oracles, and verify Ed25519 compliance bundles offline.
  </p>
  <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:20px;">
    <a class="btn btn-primary" href="#scanner">Try Live OIDC &amp; GhostAction Scanner</a>
    <a class="btn" href="/docs">CLI &amp; Action Docs</a>
    <a class="btn" href="/llms.txt">llms.txt</a>
    <a class="btn" href="https://github.com/theperipetycompany/nhi-as-code">GitHub Source (MIT)</a>
    ${
      showcaseSlug
        ? `<a class="btn" href="/trust/${escapeHtml(showcaseSlug)}">Verify Live Trust Portal</a>`
        : ''
    }
  </div>
  <pre style="margin-top:20px;"><code># Zero-auth local call #1 (auto-JSON when piped / non-TTY)
npx -y @nhiascode/cli fix-preview --json --org acme --repo-name api --branch main --aws-account 123456789012 --repo .
npx -y @nhiascode/cli detonate . --json   # 3 canary/taint/egress oracles + 10 Agentic CI CVE probes</code></pre>
</section>

<section id="scanner" class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px;">
    <div>
      <h2>Interactive GhostAction Workflow &amp; OIDC Scanner</h2>
      <p class="muted" style="margin:0;">Paste a GitHub Actions workflow below. Our Zero-Secret Firewall (<code>HTTP 422</code>) automatically blocks accidentally pasted live tokens.</p>
    </div>
    <span class="badge badge-emerald">Stateless · Rate-Limited · 422 Secret Firewall</span>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
    ${presetButtons}
  </div>
  <div class="grid grid-2">
    <div>
      <label for="wf-input" class="muted" style="display:block;margin-bottom:6px;font-size:0.84rem;">Workflow YAML (<code id="wf-file-label">${escapeHtml(PRESETS[0].filePath)}</code>)</label>
      <textarea id="wf-input" class="code" rows="15">${escapeHtml(PRESETS[0].yaml)}</textarea>
      <div style="display:flex;gap:10px;align-items:center;margin-top:12px;">
        <button id="scan-btn" type="button" class="btn btn-primary">Scan &amp; Generate OIDC Fix</button>
        <span id="scan-status" class="muted" aria-live="polite" style="font-size:0.86rem;"></span>
      </div>
    </div>
    <div>
      <div class="muted" style="margin-bottom:6px;font-size:0.84rem;">Blast-Radius Assessment &amp; Zero-Wildcard Remediation Preview</div>
      <div id="scan-summary" class="card" aria-live="polite" style="background:#050811;padding:14px;margin-bottom:12px;">
        <div class="muted">Click <strong>Scan &amp; Generate OIDC Fix</strong> to inspect findings and deterministic remediation patches.</div>
      </div>
      <div id="scan-findings"></div>
      <div id="scan-patch-wrap" style="display:none;"></div>
    </div>
  </div>
</section>

<section class="grid grid-3">
  <div class="card">
    <span class="badge badge-emerald">OIDC &amp; GhostAction</span>
    <h3 style="margin-top:10px;">Zero-Wildcard OIDC &amp; App Token PRs</h3>
    <p class="muted">Replaces static AWS keys and <code>GH_PAT</code> with exact <code>StringEquals</code> Terraform trust policies (<code>aud</code> + repo/branch <code>sub</code>, never <code>StringLike</code> wildcards), <code>actions/create-github-app-token</code>, and 40-char SHA-pinned actions.</p>
  </div>
  <div class="card">
    <span class="badge badge-emerald">Runtime Detonation</span>
    <h3 style="margin-top:10px;">Agentic CI Canary / Taint / Egress Oracles</h3>
    <p class="muted">Goes beyond static config lint: runs a hard-abort zero-secret preflight + loopback proxy + 10 CVE/injection probes (<code>Clinejection</code>, <code>CVE-2026-54316</code>, <code>CVE-2026-25725</code>, <code>GitSpawn</code>, <code>GhostCommit</code>, <code>PromptPwnd</code>, <code>.mcp.json</code>) with 1-turn JSON patches.</p>
  </div>
  <div class="card">
    <span class="badge badge-emerald">INV-2 &amp; INV-3</span>
    <h3 style="margin-top:10px;">HTTP 422 Firewall &amp; Ed25519 Evidence</h3>
    <p class="muted">Hard-rejects raw credentials with <code>HTTP 422</code> before any write, and signs RFC-8785 SOC 2 CC6.1–CC6.3 / ISO 27001 / Vanta / Drata + Agentic CI Security Attestation bundles against our published JWKS.</p>
  </div>
</section>

<section id="open-source" class="card" style="margin-top:28px;border-color:#10b981;">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
    <div>
      <span class="badge badge-emerald">Free &amp; Frozen Open-Source Artifact</span>
      <h2 style="margin-top:10px;">100% Free MIT Open Source — No Paid Plans, Billing, or Commercial SLAs</h2>
      <p class="muted" style="max-width:780px;">
        NHI-as-Code has been retired as a commercial SaaS service and preserved as a <strong>free, zero-dependency, frozen open-source artifact</strong>. Use <code>npx @nhiascode/cli</code>, <code>theperipetycompany/nhi-as-code-action</code>, and <code>@nhiascode/mcp-server</code> locally or in your own CI pipelines with zero subscriptions, zero API keys, and zero external npm dependencies. Provided strictly "AS IS" under the MIT License with no commercial support or SLAs.
      </p>
    </div>
    <div style="display:flex;gap:10px;flex-wrap:wrap;">
      <a class="btn btn-primary" href="/docs">Run CLI &amp; GitHub Action Free</a>
      <a class="btn" href="https://github.com/theperipetycompany/nhi-as-code">View Source on GitHub</a>
    </div>
  </div>
</section>
`;

  const scriptJs = `
(function() {
  const presets = ${safeJsonForScript(PRESETS)};
  const input = document.getElementById('wf-input');
  const fileLabel = document.getElementById('wf-file-label');
  const btn = document.getElementById('scan-btn');
  const statusEl = document.getElementById('scan-status');
  const summaryEl = document.getElementById('scan-summary');
  const findingsEl = document.getElementById('scan-findings');
  const patchWrap = document.getElementById('scan-patch-wrap');
  let activeFilePath = presets[0].filePath;

  document.querySelectorAll('[data-preset]').forEach(function(el) {
    el.addEventListener('click', function() {
      const idx = Number(el.getAttribute('data-preset'));
      const p = presets[idx];
      if (!p) return;
      input.value = p.yaml;
      activeFilePath = p.filePath;
      if (fileLabel) fileLabel.textContent = p.filePath;
      statusEl.textContent = 'Loaded ' + p.filePath;
    });
  });

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function appendPatchBlock(title, content) {
    if (!content) return;
    const h = document.createElement('h3');
    h.style.marginTop = '14px';
    h.textContent = title;
    const pre = document.createElement('pre');
    pre.style.maxHeight = '260px';
    pre.textContent = content;
    patchWrap.appendChild(h);
    patchWrap.appendChild(pre);
  }

  btn.addEventListener('click', async function() {
    statusEl.textContent = 'Scanning...';
    btn.disabled = true;
    patchWrap.style.display = 'none';
    clearNode(patchWrap);
    clearNode(findingsEl);
    try {
      const res = await fetch('/api/v1/scan/workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: input.value, filePath: activeFilePath })
      });
      let data = null;
      try {
        data = await res.json();
      } catch (_parseErr) {
        data = null;
      }
      clearNode(summaryEl);
      if (!res.ok) {
        const msg = document.createElement('div');
        msg.style.color = '#fca5a5';
        const code = (data && data.error && data.error.code) || ('HTTP_' + res.status);
        const detail = (data && data.error && data.error.message) || ('Service returned HTTP ' + res.status);
        msg.textContent = 'HTTP ' + res.status + ' (' + code + '): ' + detail;
        summaryEl.appendChild(msg);
        statusEl.textContent = 'Blocked (' + res.status + ')';
        return;
      }
      if (!data || !data.report || !Array.isArray(data.findings)) {
        const msg = document.createElement('div');
        msg.style.color = '#fca5a5';
        msg.textContent = 'Unexpected response format from scanner.';
        summaryEl.appendChild(msg);
        statusEl.textContent = 'Error';
        return;
      }
      const r = data.report;
      const line = document.createElement('div');
      line.textContent = 'Posture Score: ' + r.postureScore + '/100 | Blast Radius: ' + r.blastRadiusScore + '/100 (' + String(r.grade).toUpperCase() + ') | Findings: ' + data.findings.length;
      line.style.fontFamily = 'var(--mono)';
      line.style.fontWeight = '700';
      summaryEl.appendChild(line);

      if (data.findings.length === 0) {
        const okDiv = document.createElement('div');
        okDiv.style.color = '#6ee7b7';
        okDiv.style.marginTop = '8px';
        okDiv.textContent = 'Clean workflow: zero static keys and all actions pinned to 40-char commit SHAs.';
        summaryEl.appendChild(okDiv);
      } else {
        data.findings.forEach(function(f) {
          const card = document.createElement('div');
          card.className = 'card';
          card.style.padding = '12px';
          card.style.marginBottom = '8px';
          const hdr = document.createElement('div');
          hdr.style.fontWeight = '700';
          hdr.textContent = '[' + String(f.severity).toUpperCase() + '] ' + f.ruleId + ' (L' + f.line + '): ' + f.title;
          const hint = document.createElement('div');
          hint.className = 'muted';
          hint.style.fontSize = '0.84rem';
          hint.style.marginTop = '4px';
          hint.textContent = f.remediationHint;
          card.appendChild(hdr);
          card.appendChild(hint);
          findingsEl.appendChild(card);
        });
      }

      if (data.terraformHcl) {
        appendPatchBlock('Generated Terraform OIDC Trust Policy (Strict StringEquals, Zero Wildcards)', data.terraformHcl);
      }
      if (data.oidcWorkflowYaml) {
        appendPatchBlock('Generated SHA-Pinned AWS OIDC Workflow YAML', data.oidcWorkflowYaml);
      }
      if (data.remediation && data.remediation.githubApp && Array.isArray(data.remediation.githubApp.files)) {
        data.remediation.githubApp.files.forEach(function(f) {
          appendPatchBlock('GitHub App Ephemeral Token Replacement (' + f.path + ')', f.content);
        });
      }
      if (data.remediation && data.remediation.actionPinning && Array.isArray(data.remediation.actionPinning.files)) {
        data.remediation.actionPinning.files.forEach(function(f) {
          appendPatchBlock('40-Char Commit SHA Pinning Preview (' + f.path + ')', f.content);
        });
      }
      if (patchWrap.childNodes.length > 0) {
        patchWrap.style.display = 'block';
      }
      statusEl.textContent = 'Scan complete';
    } catch (_e) {
      statusEl.textContent = 'Network error';
    } finally {
      btn.disabled = false;
    }
  });
})();
`;

  return renderLayout({
    title: 'Zero-Secret Non-Human Identity Governance',
    description:
      'Eliminate static AWS keys, offboarded PATs, and GhostAction CI blast radius with zero-dependency scanning, auto-OIDC Terraform PRs, and Ed25519-signed compliance evidence.',
    activePath: '/',
    bodyHtml,
    nonce,
    scriptJs,
    showcaseOrgSlug: showcaseSlug ?? undefined,
  });
}
