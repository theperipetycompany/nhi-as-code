# NHI-as-Code Go-To-Market (GTM) & Automated PLG Operations Playbook

**Product:** NHI-as-Code (`https://nhiascode.dev`)  
**Buyer Personas:** VP Engineering, Head of Security / DevSecOps Lead, Staff Infrastructure Engineer, Compliance Lead (Series A–C B2B SaaS, 25–350 engineers)  
**Pricing Tiers:** Free OSS ($0) → Team ($249/mo) → Growth ($599/mo) → Scale ($1,299/mo)  
**Motion:** 100% developer-led, zero-sales-call Product-Led Growth (PLG) anchored on zero-secret trust and instant remediation value.

---

## 1. Core PLG Acquisition Loops

### Loop A: Viral `npx @nhiascode/cli` CI Supply-Chain Blast-Radius Score (Primary Top-of-Funnel)
- **Hook:** Every developer can audit their repository in 5 seconds with **zero signup, zero credentials, and zero npm dependencies**:
  ```bash
  npx @nhiascode/cli demo
  npx @nhiascode/cli scan .
  ```
- **Viral Mechanism:** Terminal output renders a crisp **CI Supply-Chain Blast-Radius Score (0–100)**, flags unpinned `uses: @v4` (`tj-actions/changed-files` CVE-2025-30066 vector) + static `AWS_ACCESS_KEY_ID` / `GH_PAT` chains (GhostAction compromised-PAT exfiltration target), and prints an instant copy-paste Terraform OIDC + SHA-pinned GitHub Actions diff.
- **Upgrade Trigger:** Free CLI fixes 1 repo manually; **Team ($249/mo)** installs the minimal-permission GitHub App to open automated SHA-pinned OIDC/App migration PRs across up to 15 repos and generates Ed25519-signed SOC 2 / ISO 27001 evidence.

### Loop B: GitHub Action + GitHub Code Scanning SARIF Funnel
- **Hook:** Teams drop the SHA-pinned `nhi-as-code-action` into CI to block unpinned actions and static AWS/PAT secrets on every PR via native GitHub Code Scanning SARIF annotations (`fail-on: high`).
- **Conversion Trigger:** Every PR comment / SARIF summary shows the repo's Blast-Radius Score and links to `https://nhiascode.dev/docs` for automated OIDC PR remediation + continuous multi-provider monitoring (AWS, GitHub, Cloudflare, Stripe, OpenAI, Anthropic, Google Workspace).

### Loop C: Public Ed25519 Trust Center & README Badge Virality
- **Hook:** Opt-in organizations embed their live XSS-safe SVG Trust Badge in `README.md` and enterprise security questionnaires:
  ```markdown
  [![NHI-Verified](https://nhiascode.dev/badge/acme-saas.svg)](https://nhiascode.dev/trust/acme-saas)
  ```
- **Viral Loop:** Every enterprise customer security reviewer who clicks `NHI-Verified | Zero Static Keys` lands on `https://nhiascode.dev/trust/<org>`, sees live browser WebCrypto Ed25519 signature verification against `/.well-known/nhi-jwks.json`, and immediately discovers NHI-as-Code for their own SOC 2 / ISO 27001 audit prep.

### Loop D: MCP Registry & AI Coding Agent Distribution
- **Hook:** Publish `@nhiascode/mcp-server` (`dev.nhiascode/mcp-server`) to the Official MCP Registry, Smithery, and Cursor/Claude/Antigravity directories.
- **Trigger:** When engineers ask their AI assistant to *"migrate this GitHub Actions workflow from AWS access keys to OIDC"* or *"replace GH_PAT with a GitHub App token"*, the MCP server deterministically emits strict `StringEquals` Terraform + 40-char SHA-pinned YAML (never hallucinating wildcard `repo:*` policies or `@v4` tags!).

### Loop E: Programmatic OIDC & Static-Key Migration SEO
Publish concise, zero-fluff engineering guides at `nhiascode.dev/docs` and dev blogs targeting high-intent queries:
1. *"Migrate GitHub Actions from AWS_ACCESS_KEY_ID to OIDC Terraform (Zero Wildcards)"*
2. *"Prevent GhostAction & tj-actions Supply-Chain Attacks: 40-Char SHA Pinning Guide"*
3. *"Replace Static GH_PAT with actions/create-github-app-token"*
4. *"SOC 2 CC6.1–CC6.3 & ISO 27001 A.5.15–A.5.18 Evidence for Non-Human Identities (Vanta / Drata)"*
5. *"Offboarding an Engineer? Multi-Provider Machine Key Revocation Checklist (AWS, GitHub, Cloudflare, Stripe, OpenAI, Anthropic)"*

---

## 2. Launch Sequence (Show HN, Security Communities & Dev Channels)

### Day 1 — Show HN Launch (`Show HN: NHI-as-Code – Zero-dep GhostAction scanner & OIDC PR generator`)
- **Angle:** Lead with engineering craft and verifiability — **0 dependencies** (`dependencies: {}`), **zero-secret `HTTP 422` firewall** (live interactive demo on `/` where pasting a synthetic `ghp_` token proves it is rejected before storage), and **offline-verifiable Ed25519 SOC 2 evidence**.
- **Interactive Demo Proof:** Visitors try the 3 realistic presets on `https://nhiascode.dev/` (Vulnerable GhostAction AWS Deploy, Static PAT Release Pipeline, Hardened Zero-Static-Key OIDC) with zero signup wall.
- **First Comment (Technical Deep-Dive):** Explain the 7 binding invariants in `docs/THREAT_MODEL.md`, why we reject `StringLike` wildcards in AWS OIDC trust policies, and invite HN readers to try breaking our raw-secret `422` firewall or reading the zero-dep source.

### Week 1–2 — Targeted Developer Ecosystem Launches
- **r/netsec, r/devops, r/aws, r/cybersecurity:** Share technical writeup on AWS OIDC confused-deputy wildcards (`repo:org/*`) and GhostAction blast-radius mechanics — educational first, tool link in footer.
- **GitHub Marketplace & Awesome Lists:** Submit Action to GitHub Marketplace (`Security` category) and open PRs to curated DevSecOps / GitHub Actions security lists.
- **Vanta / Drata Partner Ecosystems:** Highlight native `VantaCustomEvidencePayload` and `DrataCustomEvidencePayload` exports with Ed25519 proofs for vCISOs and compliance consultants managing 10–50 B2B SaaS clients.

---

## 3. Automated Funnel Telemetry & Conversion Milestones

Track strictly aggregate, non-PII, zero-secret metrics via Cloudflare Worker observability and D1:

| Stage | Metric | Target (90 Days) |
| :--- | :--- | :---: |
| **Top-of-Funnel** | Weekly `npx @nhiascode/cli` downloads + `/` interactive scans | `2,500+/mo` |
| **Activation** | Repositories running `nhi-as-code-action` or MCP server | `300+` |
| **Trust Virality** | Organizations enabling `/badge/:org.svg` & `/trust/:org` | `100+` |
| **Revenue (Team $249)** | Self-serve Polar conversions (automated PRs + SOC 2 evidence) | `20` ($4,980 MRR) |
| **Revenue (Growth $599)** | Vanta/Drata export + multi-repo teams | `8` ($4,792 MRR) |
| **Revenue (Scale $1,299)** | High-scale / audit-retention upgrades | `2` ($2,598 MRR) |

---

## 4. Strict Anti-Spam & Ethical Security Outreach Guardrails

Because NHI-as-Code is a security vendor, reputation and trust are existential assets. The following rules are **hard operational constraints**:

1. **NEVER email `security@` or `security.txt` mailboxes for sales or marketing.** `security@` addresses exist exclusively for vulnerability disclosure. Cold outreach to security disclosure mailboxes is strictly prohibited.
2. **NEVER run unsolicited vulnerability scans against private infrastructure or open unsolicited PRs on third-party repositories.** All scans and remediation PRs MUST be explicitly initiated by the repository owner via CLI, Action, or opted-in GitHub App installation.
3. **NEVER use fear-mongering ("Your AWS account is about to be hacked!") or fabricated urgency in copy.** Present factual, reproducible findings (e.g., exact workflow line number, CVE/GhostAction mechanics, deterministic Terraform fix).
4. **Zero-Secret Marketing Hygiene:** Never use real customer repository names, screenshots, or findings without explicit written opt-in (`public_trust_enabled = 1`). All public demos exclusively use synthetic `acme-saas` fixtures.
5. **Opt-Out & Privacy:** Transactional emails via Resend (`alerts@nhiascode.dev`) are sent ONLY to explicitly verified organization alert recipients for active posture/offboarding alerts, with instant opt-out and minimal metadata.
