# NHI-as-Code Threat Model & Security Invariants

**Document ID:** `NHI-SEC-TM-001`  
**Status:** Enforced Governance Standard (Binding across `packages/core`, `packages/cli`, `packages/worker`, `packages/mcp`, and GitHub Action)  
**Scope:** NHI-as-Code (`nhiascode.dev`) — Zero-Secret Non-Human Identity (NHI) Governance, GhostAction Blast-Radius Auditing, Deterministic OIDC/PAT Remediation, and Ed25519-Signed Compliance Evidence  
**Methodology:** STRIDE + Software Supply-Chain Threat Modeling (SLSA / GhostAction / MCP Adversarial Vectors)

---

## 1. Security Philosophy & Core Mandate

NHI-as-Code is a security control plane for customers' highest-privilege machine identities (AWS IAM keys, GitHub PATs/Apps, Cloudflare tokens, Stripe restricted/secret keys, OpenAI/Anthropic API keys, Google Workspace service accounts, and CI/CD workflows). A vulnerability in an NHI governance tool becomes a force-multiplier for lateral movement across every customer environment.

Accordingly, NHI-as-Code is engineered around four foundational principles:

1. **Zero-Secret Architecture:** The NHI-as-Code control plane **never receives, stores, logs, or processes raw customer credentials**. All provider API polling and static repository scanning happen strictly inside the customer's trust boundary (local CLI or customer CI runner). Only metadata and salted one-way cryptographic fingerprints cross the wire—enforced both client-side and by a mandatory server-side **Raw-Secret Rejection Firewall (`HTTP 422`)**.
2. **Zero External Runtime Dependencies:** Every package in the monorepo ships with `dependencies: {}` and `devDependencies: {}`, relying exclusively on Node.js 22+ built-ins and standard WebCrypto APIs. This structurally eliminates npm transitive supply-chain attacks, typosquatting, and post-install script compromise.
3. **Cryptographic Verifiability:** Every inventory snapshot, compliance evidence bundle (SOC 2 CC6.1–CC6.3, ISO 27001 A.5.15–A.5.18), and audit log entry is deterministically canonicalized (RFC 8785 JCS) and signed with **Ed25519** or hash-chained with **SHA-256** so customers and third-party auditors can verify integrity offline.
4. **Action-First, Non-Destructive Remediation:** Automated remediation produces least-privilege, injection-proof Terraform OIDC policies and 40-character SHA-pinned GitHub Actions Pull Requests—never blind credential deletion or wildcard trust policies.

---

## 2. High-Value Assets

| Asset ID | Asset | Sensitivity | Confidentiality / Integrity Requirement |
| :--- | :--- | :--- | :--- |
| **A-1** | Customer Provider Read-Only Tokens (AWS, GitHub, Cloudflare, Stripe, OpenAI, Anthropic, GCP) | **Critical** | Must **never** leave customer execution boundary (TB-1); scrubbed from stdout/stderr/memory. |
| **A-2** | Customer Source Code & CI Workflows (`.github/workflows/*.yml`, `.tf`, `Dockerfile`) | **High** | Scanned locally in TB-1; raw source files never uploaded to control plane. |
| **A-3** | Tenant Inventory Metadata & Findings (D1 `inventory_snapshots`, `nhi_identities`, `findings`) | **High** | Strict tenant isolation (`org_id`); metadata-only; zero raw secrets. |
| **A-4** | Control Plane Ed25519 Private Signing Key | **Critical** | Stored exclusively in Cloudflare Workers Secrets; never logged, never returned in API responses. |
| **A-5** | Tenant API Keys & Admin Session Secrets | **Critical** | Stored only as salted SHA-256 hashes (`api_keys`); constant-time verification; `HttpOnly; Secure; SameSite=Strict` cookies for `/admin`. |
| **A-6** | GitHub App Private Key & Webhook Signing Secrets | **Critical** | Stored in Cloudflare Workers Secrets; least-privilege GitHub App permissions (`contents: write`, `pull_requests: write` only on explicitly installed repos). |
| **A-7** | Append-Only Audit Log (`audit_log`) & Signed R2 Evidence Artifacts | **High** | Hash-chained (`prev_hash` → `entry_hash`) and Ed25519-signed to guarantee non-repudiation and tamper evidence. |

---

## 3. Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph TB1["TB-1: Customer Environment (Local CLI / CI Runner / MCP)"]
        Creds["Customer Provider Tokens\n(Read-Only, Local Env Only)"]
        Repo["Local Git Repo\n(.github/workflows, .tf)"]
        CLI["NHI-as-Code CLI / Action / MCP\n(Zero-Dep, ReDoS-Proof Scanner,\nLocal Secret Guard + HMAC Fingerprint)"]
        Creds --> CLI
        Repo --> CLI
    end

    subgraph TB2["TB-2: Transport (TLS 1.3 / HTTPS Only)"]
        Digest["Metadata-Only Digest JSON\n(Zero Raw Secrets, Salted Fingerprints)"]
    end

    subgraph TB3["TB-3: Cloudflare Worker Control Plane"]
        Edge["Edge Router & Security Headers\n(CSP, HSTS, Streaming Body Cap)"]
        Firewall["Raw-Secret Rejection Firewall\n(Recursive Scan -> HTTP 422)"]
        Auth["Constant-Time Auth & Tenant Guard\n(Salted SHA-256 API Key / Admin CSRF)"]
        Engine["Scoring, Policy, Remediation &\nEd25519 Signing Engine"]
        Webhooks["Webhook Receiver\n(HMAC Verify + 5m Skew + Replay Dedup)"]
        Edge --> Auth --> Firewall --> Engine
        Edge --> Webhooks
    end

    subgraph TB4["TB-4: Cloudflare Storage"]
        D1[("D1 SQLite\n(Parameterized SQL,\nHash-Chained audit_log)")]
        R2[("R2 Object Store\n(Ed25519-Signed Evidence)")]
    end

    subgraph TB5["TB-5: External Integrations"]
        GH["GitHub App API\n(SHA-Pinned PRs & Webhooks)"]
        Polar["Polar Billing Webhooks"]
    end

    subgraph TB6["TB-6: Public Trust Surfaces"]
        Badge["XSS-Safe SVG Trust Badge\n(Sandboxed CSP)"]
        JWKS["Public Ed25519 Verification Key\n& Offline Auditor Verification"]
    end

    CLI -->|"HTTPS POST (No Loopback Except Dev)"| Digest --> Edge
    Engine --> D1
    Engine --> R2
    Engine -->|"SSRF-Guarded HTTPS"| GH
    GH -->|"Signed Webhook"| Webhooks
    Polar -->|"Signed Webhook"| Webhooks
    D1 --> Badge
    R2 --> JWKS
```

### Trust Boundary Definitions

| Boundary | Transition | Security Enforcement |
| :--- | :--- | :--- |
| **TB-1 → TB-2** | Customer CLI / CI Runner → Internet | Local secret redaction (`redactSecrets`), metadata-only `NhiRecord` construction, salted HMAC fingerprinting, mandatory HTTPS enforcement (except explicit `127.0.0.1` / `[::1]` / `localhost`). |
| **TB-2 → TB-3** | Untrusted Internet → Cloudflare Worker | Streaming body byte cap (`413`), strict header validation, constant-time API key / HMAC authentication, **Raw-Secret Rejection Firewall (`422`)**, per-tenant rate limiting. |
| **TB-3 → TB-4** | Worker Isolate → D1 & R2 | 100% parameterized SQL statements, mandatory `org_id` predicate scoping on every query, hash-chained `audit_log` writes, Ed25519 signing before R2 persistence. |
| **TB-3 ↔ TB-5** | Worker ↔ GitHub / Polar / Outbound URLs | Outbound SSRF validator (HTTPS only, private/metadata IP blocklist, `redirect: 'error'`, bounded timeouts). Inbound webhooks require constant-time HMAC-SHA256 over raw body, ≤5-minute timestamp window, and atomic `webhook_deliveries` replay deduplication. |
| **TB-3 → TB-6** | Worker → Public Badges / Verifiers | Zero tenant PII or secret metadata; strict XML escaping + `Content-Security-Policy: default-src 'none'; sandbox` on SVGs; public key published for independent offline verification. |

---

## 4. Non-Negotiable Engineering Security Invariants

All packages (`packages/core`, `packages/cli`, `packages/worker`, `packages/mcp`, `packages/action`) **MUST** enforce every invariant below. Any violation is an automatic release blocker during security reviews.

### INV-1: Zero External Dependencies
- **Requirement:** Root `package.json` and every workspace `packages/*/package.json` MUST declare `"dependencies": {}` and `"devDependencies": {}`. No third-party npm packages, runtime CDN imports, or dynamic remote module fetches are permitted.
- **Rationale:** Eliminates transitive npm supply-chain compromise (event-stream, ua-parser-js, colors, chalk/debug hijacks) and ensures every single line of executed code is directly auditable by customers.
- **Enforcement & Audit Check:** Automated check asserting zero entries in `dependencies`, `devDependencies`, `optionalDependencies`, and `peerDependencies` across all `package.json` files, plus verification that no `node_modules/` packages are imported anywhere in `packages/`.

### INV-2: Zero-Secret-Exfiltration Guarantee & Server-Side Raw-Secret Rejection Firewall (`422`)
- **Requirement:**
  1. `NhiRecord` and all persisted schemas MUST be strictly metadata-only (provider, kind, salted HMAC fingerprint, display label, owner handle, created/last-used timestamps, scope summary, risk grade). No raw credential, token, or private key field may exist in any TypeScript interface or SQL table.
  2. `packages/core` MUST export deterministic, **linear-time (ReDoS-proof)** `detectRawSecrets(input)`, `redactSecrets(text)`, and recursive `assertZeroRawSecrets(obj)` covering at minimum:
     - GitHub tokens: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`
     - AWS credentials: `AKIA`, `ASIA` access key IDs + 40-char secret access key assignments
     - Stripe keys: `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `whsec_`
     - OpenAI keys: `sk-proj-`, `sk-svcacct-`, `sk-admin-`, legacy `sk-`
     - Anthropic keys: `sk-ant-`
     - Google credentials: `AIza` API keys, service account `private_key` PEM JSON blocks
     - Cloudflare API token assignments (`CLOUDFLARE_API_TOKEN`, `CF_API_TOKEN`, 40-char bearer assignments)
     - Generic PEM private keys (`-----BEGIN ... PRIVATE KEY-----`)
     - Bearer JWTs (`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
  3. Every Cloudflare Worker ingestion endpoint MUST execute `assertZeroRawSecrets(payload)` on parsed JSON (and raw string scan on text inputs) **prior to any D1 write, R2 upload, or telemetry/error log**. If any secret pattern matches—even nested deeply inside arrays, object keys, or strings—the Worker MUST immediately reject the request with **`HTTP 422 Unprocessable Entity`** and a safe error code (`RAW_SECRET_REJECTED`) that **never echoes the matched secret value**.
- **Audit Check:** Adversarial unit and integration tests submitting deeply nested objects, object keys containing secrets, and pathological 100KB ReDoS strings (must complete in <25ms) verifying deterministic `422` rejection and zero persistence in D1/R2/logs.

### INV-3: Cryptographic Integrity & Replay Defense
- **Requirement:**
  1. **Canonical JSON (RFC 8785 JCS):** `canonicalJson(value)` MUST deterministically sort object keys by UTF-16 code units, handle nested objects/arrays/Unicode consistently, reject `NaN`, `Infinity`, `-Infinity`, `undefined` (at root), functions, symbols, circular references, and reject/strip prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
  2. **Ed25519 Signatures:** All Inventory Snapshots and Compliance Evidence Bundles MUST be signed using WebCrypto `Ed25519` over UTF-8 bytes of `canonicalJson(payload)`. Verification MUST re-canonicalize the payload and verify the signature via `crypto.subtle.verify`.
  3. **Constant-Time Verification:** All HMAC webhook signatures, API key hashes, admin tokens, and CSRF tokens MUST be verified in constant time using `crypto.subtle.verify` (HMAC-SHA256) or fixed-length constant-time byte XOR with timing-safe length check. Naive `===` / `!==` comparison of secrets or digests is strictly prohibited.
  4. **Salted API Key Storage:** Tenant API keys MUST be generated with ≥256 bits of CSPRNG entropy (`crypto.getRandomValues`), returned to the user once at creation, and stored in D1 `api_keys` solely as `(key_prefix, salt_hex, key_hash_hex)` where `key_hash_hex = SHA-256(salt || raw_key)` (or HMAC-SHA256 with server secret).
  5. **Hash-Chained Append-Only Audit Log:** Every row in `audit_log` MUST include `prev_hash` (referencing the immediately preceding row's `entry_hash` for the org/global chain, or `000...0` genesis hash) and `entry_hash = SHA-256(prev_hash + "\n" + canonicalJson(entryPayload))`. No `UPDATE` or `DELETE` SQL statements may exist against `audit_log`.
  6. **Webhook Replay Deduplication:** GitHub and Polar webhook handlers MUST:
     - Verify HMAC-SHA256 over the exact **raw request bytes** (`await request.arrayBuffer()`) before JSON parsing.
     - Enforce timestamp freshness (`|now - timestamp| <= 300` seconds / 5 minutes where timestamp header/payload is present).
     - Atomically deduplicate by provider + delivery ID in `webhook_deliveries` (`UNIQUE(provider, delivery_id)`) rejecting replayed deliveries.
- **Audit Check:** Tamper tests flipping 1 bit in signed payloads/canonical JSON, replay tests submitting duplicate delivery IDs and stale (>5m) timestamps, static grep verifying zero `===` comparisons on secret/MAC values, and audit chain integrity verification.

### INV-4: AWS OIDC Confused-Deputy Prevention & IaC/YAML Injection Immunity
- **Requirement:**
  1. **Exact OIDC Claims:** Every generated Terraform `aws_iam_role` trust policy for GitHub Actions MUST use `StringEquals` on BOTH:
     - `"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"`
     - `"token.actions.githubusercontent.com:sub": "repo:<org>/<repo>:ref:refs/heads/<branch>"` OR `"repo:<org>/<repo>:environment:<env>"`
  2. **Wildcard Prohibition:** Generated trust policies MUST **NEVER** emit `repo:<org>/*`, `repo:*`, or `StringLike` wildcards by default. Any wildcard claim MUST be rejected unless an explicit opt-in flag is set AND an explicit high-severity security warning is attached; in strict/default mode, wildcard inputs MUST throw a validation error.
  3. **Strict Identifier Validation (Zero HCL/YAML Injection):** Before interpolating ANY value into Terraform HCL, GitHub Actions YAML, or CLI playbooks, every input MUST pass strict allowlist regexes:
     - `org`: `/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/`
     - `repo`: `/^[A-Za-z0-9._-]{1,100}$/` (rejecting `.` and `..`)
     - `branch` / `environment`: strict safe charset rejecting whitespace, quotes (`"`, `'`), backticks, `$`, `{`, `}`, `\n`, `\r`, `#`, `:`, `*`, `?`, and `..`
     - `awsAccountId`: `/^[0-9]{12}$/`
     - `roleName`: `/^[A-Za-z0-9+=,.@_-]{1,64}$/`
     - `region`: `/^[a-z]{2}(?:-[a-z]+)+-[0-9]+$/`
- **Audit Check:** Adversarial tests passing `org: "acme/*"` or `branch: "main\"\n}\nresource \"aws_iam_user\" \"pwn\" {}"` or `roleName: "$(id)"` MUST fail closed with validation errors and produce zero output.

### INV-5: GitHub Actions & CI/CD Workflow Safety
- **Requirement:**
  1. **Mandatory 40-Hex Commit SHA Pinning:** Every `uses:` directive emitted by remediation generators or NHI-as-Code's own workflows MUST pin to an immutable 40-character lowercase hexadecimal commit SHA (`owner/repo@<40-hex-sha> # vX.Y.Z`). Tag-only references (`@v4`, `@main`) are strictly prohibited in generated output.
  2. **Least-Privilege `permissions:`:** Every generated workflow snippet MUST declare explicit minimal `permissions:` (e.g., `id-token: write` and `contents: read` for AWS OIDC; never `write-all`).
  3. **Zero Expression Shell Injection:** Generated workflows MUST NEVER interpolate `${{ github.event.* }}`, `${{ github.head_ref }}`, or other attacker-controlled GitHub contexts inside `run:` shell commands.
  4. **Safe Trigger Semantics:** Never generate `pull_request_target` paired with checking out untrusted PR head code or exposing secrets.
- **Audit Check:** Static validation of all generated YAML templates and `.github/workflows/` files verifying 40-hex SHA regex `/@[0-9a-f]{40}\b/`, presence of explicit `permissions:`, and absence of `${{ github.event.` inside `run:` blocks.

### INV-6: Cloudflare Worker Control-Plane Hardening
- **Requirement:**
  1. **Security Headers on Every Response:**
     - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
     - `Content-Security-Policy`: strict per-route policy (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` for HTML/admin; `default-src 'none'; style-src 'unsafe-inline'; sandbox` for SVG badges; `default-src 'none'` for JSON APIs).
     - `Cache-Control: no-store` on all authenticated API and `/admin` endpoints.
  2. **Streaming Body Size Limits:** Request bodies MUST be read via streaming chunk reader with a hard byte limit (configured via `MAX_PAYLOAD_BYTES` up to `2_097_152` bytes for snapshot ingest, `262_144` bytes for webhooks, `131_072` bytes for public workflow scans, `65_536` bytes for admin forms). Do NOT rely solely on `Content-Length` (which can be omitted via chunked encoding or spoofed). Exceeding the limit MUST immediately cancel the stream and return `413 Payload Too Large`.
  3. **Strict SSRF Protection:** Any outbound `fetch()` triggered by configuration or user-supplied URLs MUST validate the URL before dispatch:
     - Scheme MUST be `https:` (never `http:`, `file:`, `ftp:`, `data:`).
     - Reject userinfo (`https://user:pass@host`), non-standard ports unless allowlisted, localhost/loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`, `::`), IPv4-mapped IPv6 (`::ffff:*`), and internal TLDs (`.internal`, `.local`, `.localhost`).
     - Pass `redirect: 'error'` (never auto-follow redirects to unvalidated targets) and enforce `AbortSignal.timeout(...)`.
  4. **100% Parameterized SQL:** Every D1 query MUST use `.prepare(staticSql).bind(...params)`. Dynamic string interpolation of user input into SQL strings is strictly prohibited.
  5. **Strict Multi-Tenant Isolation (Zero IDOR):** Every tenant data read, update, or export MUST derive `org_id` exclusively from the verified auth context (`api_keys.org_id`) and enforce `WHERE ... AND org_id = ?` in SQL. Cross-tenant org routes MUST return `403 CROSS_TENANT_FORBIDDEN`, while cross-tenant `findingId` lookups and private trust portals MUST return `404` (never leaking resource existence).
  6. **Zero Module-Level Mutable Request State:** Cloudflare Worker isolates are shared across requests and tenants. Module-scope variables MUST be strictly immutable constants (`Object.freeze` / primitive `const`). No module-level caches, arrays, Maps, or counters storing per-request or per-tenant state.
  7. **`/admin` Console Hardening:**
     - Session cookie attributes: `__Host-nhi_admin` over HTTPS (`HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=...`) and `nhi_admin` on local HTTP dev (`HttpOnly; SameSite=Strict; Path=/admin; Max-Age=...`).
     - State-changing routes (`POST`, `PUT`, `DELETE`, `PATCH`) MUST enforce both `Origin` / `Sec-Fetch-Site: same-origin` verification AND constant-time CSRF token validation.
     - Authentication attempts rate-limited via D1 `rate_limits`.
  8. **XSS-Safe SVG & HTML Rendering:** All dynamic values rendered into SVG trust badges or HTML pages MUST pass strict XML/HTML entity escaping (`&`, `<`, `>`, `"`, `'`), with status labels drawn from closed enums and scores clamped to integers `0..100`.
- **Audit Check:** Full endpoint header verification, oversized streaming chunk test (`413`), SSRF test suite (IPv4/IPv6/mapped/metadata/redirect bypasses), cross-tenant IDOR test suite, static AST/grep check for module-level `let`/`Map`/`Set`, CSRF rejection test on `/admin`, and SVG XSS payload test.

### INV-7: Local CLI, GitHub Action & MCP Server Containment
- **Requirement:**
  1. **Zero Shell Execution:** `child_process.exec`, `execSync`, `execFile` with shell, `spawn` with `shell: true`, `eval`, and `new Function` are **strictly prohibited** across all packages. All filesystem inspection, git metadata reading (if any), and HTTP uploads MUST use native Node.js `node:fs`, `node:path`, `node:crypto`, and `fetch`.
  2. **Path-Traversal & Symlink Containment:** Local repository scans (CLI `scan`, `fix-preview`, and GitHub Action) MUST canonicalize paths via segment-by-segment `fs.lstatSync` and `fs.realpathSync` against the canonical workspace root (`resolved === root || resolved.startsWith(root + path.sep)`), rejecting NUL bytes (`\0`), `..` escapes, symlinks targeting outside the workspace or into ignored directories (`.git`, `node_modules`), special device files/FIFOs (`O_NOFOLLOW | O_NONBLOCK`), and files exceeding the bounded static-scan cap (`256 KiB`). The MCP server performs **zero disk reads** and validates virtual `filePath` labels strictly against traversal and NUL bytes. Explicit CLI operator-specified file flags (`--policy`, `--offboarded`, `--inventory`, `--pubkey`, `verify`) read user-specified local files with bounded size caps (`1–10 MiB`), prototype-pollution guards, and raw-secret validation.
  3. **HTTPS-Only Upload Enforcement:** CLI and Action uploaders MUST parse the target control-plane URL via `new URL(...)` and enforce `https:` by default (`allowInsecureLocalhost = false`). Explicit local loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) is disabled by default and restricted strictly to explicit local development opt-in.
  4. **Memory, Log & Stdout/Stderr Secret Scrubbing:** All CLI terminal output, JSON reports, error messages, and MCP tool responses MUST pass through `redactSecrets()`. Provider API tokens read from environment variables MUST never be written to disk, logged, or included in error diagnostics.
  5. **Non-Destructive Operations:** Offboarding playbooks and remediation tools MUST output auditable Pull Requests or explicit operator-reviewed CLI revocation commands—never silent destructive API mutations against customer production IAM/billing accounts.
- **Audit Check:** Symlink-escape test (`/tmp/outside` linked inside repo), `../../etc/passwd` traversal test, `http://evil.example.com` upload refusal test, `grep` confirming zero `child_process` / `eval` / `Function` usage, and stdout/stderr secret-leakage test with synthetic credentials in env and files.

---

## 5. STRIDE Threat Matrix

| Category | ID | Threat Scenario | Boundary | Severity | Controls & Invariants | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | **S-1** | Attacker forges GitHub or Polar webhook payload to trigger unauthorized PRs, offboarding alerts, or plan upgrades. | TB-5 → TB-3 | Critical | Constant-time HMAC-SHA256 over raw body (`crypto.subtle.verify`), ≤5m timestamp skew, `webhook_deliveries` replay dedup (**INV-3**). | Invalid signature, altered byte, stale timestamp, and duplicate delivery ID tests. |
| **Spoofing** | **S-2** | Attacker guesses or timing-attacks tenant API key or `/admin` token. | TB-2 → TB-3 | Critical | ≥256-bit CSPRNG keys, salted SHA-256 hash storage, constant-time verification, D1 `rate_limits` throttling (**INV-3, INV-6**). | Rate-limit burst test + static audit for constant-time comparison. |
| **Spoofing** | **S-3** | Attacker claims another GitHub org's repository in AWS OIDC trust policy (Confused Deputy). | TB-1 / TB-3 | Critical | Exact `StringEquals` on `aud: sts.amazonaws.com` AND `sub: repo:<org>/<repo>:ref:refs/heads/<branch>` or `environment:<env>`; zero wildcards (**INV-4**). | Terraform policy parser tests rejecting wildcards & `StringLike`. |
| **Tampering** | **T-1** | Compromised storage or MITM modifies a compliance Evidence Bundle or Inventory Snapshot after signing. | TB-4 → TB-6 | High | Ed25519 signature over RFC-8785 canonical JSON; offline auditor verification against published public key (**INV-3**). | 1-bit payload mutation & key-reordering tamper tests. |
| **Tampering** | **T-2** | Malicious repo name / branch name injects arbitrary Terraform HCL or GitHub Actions YAML into remediation PR. | TB-1 → TB-5 | Critical | Strict allowlist regex validation on all identifiers before template rendering (**INV-4, INV-5**). | HCL/YAML injection fuzz tests (`"`, `\n`, `${}`, backticks). |
| **Tampering** | **T-3** | Attacker modifies `audit_log` rows in D1 to conceal unauthorized access or remediation events. | TB-4 | High | Hash-chained append-only `audit_log` (`prev_hash` + `entry_hash`), zero UPDATE/DELETE code paths (**INV-3**). | Audit chain verifier detecting modified or deleted middle entries. |
| **Tampering** | **T-4** | Upstream GitHub Action tag (`@v4`) is hijacked (`tj-actions/changed-files` CVE-2025-30066 style) in a generated remediation PR. | TB-5 | Critical | All generated `uses:` pinned to full 40-char lowercase hex commit SHAs matched to compatible major versions + minimal `permissions:` (**INV-5**). | Regex assertion on every generated workflow line. |
| **Repudiation** | **R-1** | Operator or automated system disputes who triggered a snapshot ingestion, PR creation, API key rotation, or offboarding playbook. | TB-3 → TB-4 | Medium | Hash-chained `audit_log` capturing actor type/ID, org ID, action, resource type/ID, sanitized details JSON, and UTC timestamp (**INV-3**). *(Planned roadmap: per-request cryptographic hash binding.)* | Integration test confirming audit record creation on all state mutations. |
| **Info Disclosure** | **I-1** | Buggy scanner or misconfigured customer script accidentally includes raw AWS/GitHub/Stripe/OpenAI/Anthropic secrets in uploaded snapshot JSON. | TB-1 → TB-3 | **Critical** | Client-side metadata-only model + local `redactSecrets` + Server-side recursive `assertZeroRawSecrets` returning **`HTTP 422`** before D1/R2/logging (**INV-2**). | End-to-end canary secret injection test across nested JSON fields & keys. |
| **Info Disclosure** | **I-2** | Cross-tenant IDOR allows Tenant A to read Tenant B's findings, snapshots, or evidence bundles by guessing IDs. | TB-3 → TB-4 | Critical | Mandatory `org_id = ?` scoping from authenticated API key on every D1 query and R2 key prefix (`orgs/<org_id>/...`) (**INV-6**). | Cross-tenant negative access test on every endpoint. |
| **Info Disclosure** | **I-3** | Module-level mutable global variable leaks Tenant A's context/data to Tenant B in a reused Cloudflare Worker isolate. | TB-3 | Critical | Zero module-level mutable request state (**INV-6**). | Static audit of all Worker source modules. |
| **Info Disclosure** | **I-4** | Local CLI/MCP leaks provider tokens to stdout/stderr, crash logs, or unencrypted HTTP endpoint. | TB-1 → TB-2 | High | `redactSecrets()` on all output/errors; HTTPS-only upload check (**INV-7**). | CLI error/stdout scrubbing test & plain-HTTP refusal test. |
| **Denial of Service** | **D-1** | Attacker sends 100MB chunked POST body or pathological regex payload to exhaust Cloudflare Worker CPU/memory limits. | TB-2 → TB-3 | High | Streaming byte-cap body reader (`413`), linear-time ReDoS-proof regexes, 256 KiB per-file scan limit, D1 rate limiting (**INV-2, INV-6**). | Oversized chunked payload test + 100KB ReDoS timing benchmark (<25ms). |
| **Elevation of Privilege** | **E-1** | Malicious prompt or crafted repository file tricks MCP server / CLI into reading `/etc/passwd` or `~/.aws/credentials` via symlink or `../` traversal, or executing shell commands. | TB-1 | Critical | Zero shell execution (`exec`/`spawn` banned); `realpathSync` workspace root containment; symlink escape rejection (**INV-7**). | Path-traversal, symlink-escape, and NUL-byte unit tests. |
| **Elevation of Privilege** | **E-2** | Cross-Site Request Forgery (CSRF) or XSS on `/admin` or SVG Trust Badge executes privileged actions in an operator's browser. | TB-3 / TB-6 | High | `HttpOnly; Secure; SameSite=Strict` cookies, constant-time CSRF token + `Origin`/`Sec-Fetch-Site` check, strict CSP & XML escaping (**INV-6**). | CSRF missing/invalid token tests + SVG `<script>`/`onload` injection tests. |
| **Elevation of Privilege** | **E-3** | Server-Side Request Forgery (SSRF) tricks Worker into probing internal metadata endpoints (`169.254.169.254`) or private networks via webhook/callback URLs. | TB-3 → TB-5 | High | Strict HTTPS-only SSRF URL/IP validator blocking private/metadata/IPv4-mapped IPv6 ranges + `redirect: 'error'` (**INV-6**). | SSRF vector test matrix (IPv4, IPv6, decimal/hex IP, redirect). |

---

## 6. Supply-Chain & Agentic (MCP) Threat Analysis

| Supply-Chain Vector | Concrete Attack Mechanism | NHI-as-Code Structural Defense |
| :--- | :--- | :--- |
| **SC-1: npm Dependency Hijack** | Malicious maintainer update in transitive dependency exfiltrates `process.env` during `npm install` or CLI runtime. | **Zero external dependencies (`dependencies: {}`, `devDependencies: {}`).** Zero third-party code runs in CI, developer workstations, or Cloudflare Workers (**INV-1**). |
| **SC-2: GitHub Action Tag Mutation (`tj-actions/changed-files` CVE-2025-30066) & Compromised-PAT Workflow Injection (GhostAction)** | Attacker compromises a popular Action repo and retargets `@v4` to dump runner secrets (`tj-actions`), or abuses a compromised maintainer PAT to inject a malicious workflow exfiltrating static CI secrets (GhostAction). | Scanner flags every unpinned `uses:` and every static cloud/PAT secret in customer workflows; remediation generator emits **40-char commit SHAs**, strict zero-wildcard AWS OIDC trust policies, and short-lived GitHub App tokens (**INV-4, INV-5**). |
| **SC-3: Compromised CI Runner Uploading Fabricated Clean Attestation** | Attacker on a compromised runner attempts to upload a fake "0 findings" digest to turn the Trust Badge green. | Every ingested snapshot is attributed to an authenticated API key in the hash-chained `audit_log`, and `zeroStaticKeys` requires non-empty scanned coverage (`identities > 0` or `filesScanned > 0`). *(Planned roadmap: runner OIDC provenance / commit SHA persistence and automated inventory-drop anomaly alerting.)* |
| **SC-4: MCP Prompt Injection / Tool Poisoning** | Malicious workflow file or issue comment instructs an AI agent using the NHI-as-Code MCP server to read `~/.ssh/id_rsa`, exfiltrate secrets, or run shell commands. | MCP server has **zero shell execution**, performs **zero disk reads** (operates strictly in-memory on bounded JSON-RPC tool inputs with virtual-path validation and bounded stdio backpressure), performs **zero network egress**, rejects raw secrets (`RAW_SECRET_REJECTED`) and prototype pollution, and scrubs all tool responses via `redactSecrets()` (**INV-7**). |
| **SC-5: Prototype Pollution in JSON Ingest** | Attacker sends `{"__proto__": {"isAdmin": true}}` in API payload or canonical JSON input. | `canonicalJson` and request validators explicitly reject `__proto__`, `constructor`, and `prototype` keys; null-prototype objects (`Object.create(null)`) used for dynamic dictionaries (**INV-3**). |

---

## 7. Residual Risks & Shared Responsibility

NHI-as-Code is transparent about security boundaries that remain the customer's responsibility:

1. **Endpoint & CI Runner Integrity:** Because NHI-as-Code intentionally operates zero-secret on the customer side, the customer remains responsible for securing the CI runner or workstation where read-only provider tokens are present during a local scan.
2. **Pull Request & Playbook Review:** Automated OIDC/PAT remediation PRs and offboarding revocation playbooks require customer review and approval before merging or executing against production IAM.
3. **Public Key Pinning:** Customers relying on offline cryptographic verification of SOC 2 / ISO 27001 Evidence Bundles should pin NHI-as-Code's published Ed25519 public key fingerprint in their compliance repository.
4. **Cloudflare & GitHub Platform Availability:** Control-plane availability depends on Cloudflare Workers/D1/R2 and GitHub API uptime; local CLI scanning and offline policy evaluation continue to operate with zero network dependency.

---

## 8. Security Verification & Release Gates

Before any production release, the engineering team executes automated and manual verification against **INV-1 through INV-7**:

- **Automated Invariant & Test Gates:** `npm test` (unit, protocol, containment, and Worker integration tests), `npm run build` (`scripts/build-dist.mjs` + `scripts/build-worker.mjs` zero-dep & lexer-based static checks across `src/`, `dist/`, and `scripts/` + optional `wrangler deploy --dry-run`), `npm run canary` (8 end-to-end security & functional checks), and optional `npm run typecheck` (`tsc --noEmit`, an external CI/dev type-checking tool outside the zero-dependency runtime and `package.json` manifest under `INV-1`).
- **Internal Security Review Log:** Tracked transparently in [`docs/SECURITY_ASSURANCE.md`](SECURITY_ASSURANCE.md), with an independent external third-party penetration test planned prior to enterprise general availability.
