# NHI-as-Code Internal Security Engineering & Review Log

**Document ID:** `NHI-SEC-LOG-001`  
**Scope:** NHI-as-Code (`nhiascode.dev`) — `packages/core`, `packages/cli`, `packages/worker`, `packages/mcp`, `packages/action`, `migrations/0001_init.sql`, `wrangler.toml`, and `scripts/`  
**Reference Standard:** [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) (`INV-1`–`INV-7`), OWASP ASVS, RFC 8785 (JCS), RFC 9116, and Cloudflare Workers security guidance.

> **Transparency Notice:** This document is an **internal engineering security review log**, **not** an independent third-party penetration test or formal security certification. No software system can guarantee zero defects. An external third-party security assessment is planned prior to enterprise general availability, and all core code is intentionally zero-dependency and auditable directly in this repository (see [`SECURITY.md`](../SECURITY.md) for a 10-minute independent verification checklist).

---

## 1. Security Architecture Summary

NHI-as-Code is designed around verifiable, structural controls rather than opaque promises:

1. **Zero External Runtime Dependencies (`INV-1`):** Root and workspace `package.json` files declare `"dependencies": {}` and `"devDependencies": {}`. Every runtime module uses Node.js 22+ built-ins and standard WebCrypto APIs, enforced automatically by `scripts/build-worker.mjs`.
2. **Zero-Secret Control-Plane Boundary (`INV-2`):** Credential scanning and read-only provider metadata collection execute inside the customer's workstation or CI runner. Both client-side uploaders and Worker API ingestion routes enforce linear-time `assertZeroRawSecrets()` checks (returning `HTTP 422 RAW_SECRET_REJECTED` without echoing matched values).
3. **Cryptographic Evidence & Append-Only Audit Log (`INV-3`):**
   - Compliance evidence bundles (SOC 2 Type II `CC6.1–CC6.3`, ISO 27001:2022 `A.5.15–A.5.18`) are serialized with RFC-8785 canonical JSON (`canonicalJson`) and signed with WebCrypto Ed25519 over strict 86-character unpadded Base64URL signatures, with `keyId` bound inside the signed payload and envelope-to-payload verification enforced.
   - Public verification keys are served at `/.well-known/nhi-jwks.json` and verifiable offline via `npx @nhiascode/cli verify` or the zero-dependency script in [`SECURITY.md`](../SECURITY.md).
   - `audit_log` enforces hash chaining (`prev_hash` + `entry_hash`), `UNIQUE (org_id, prev_hash)`, `ON DELETE RESTRICT`, and SQLite `BEFORE UPDATE` / `BEFORE DELETE` abort triggers.
4. **Least-Privilege Remediation (`INV-4`, `INV-5`):**
   - AWS OIDC Terraform policies enforce `StringEquals` on both `token.actions.githubusercontent.com:aud = "sts.amazonaws.com"` and exact `sub` (`repo:<org>/<repo>:ref:refs/heads/<branch>` or `environment:<env>`), rejecting wildcards and HCL/YAML injection characters via allowlist regexes.
   - Generated GitHub Actions workflows pin actions to full 40-character lowercase hex commit SHAs matched to compatible major versions and declare explicit minimal `permissions:`.
5. **Edge, Containment & Packaging Controls (`INV-6`, `INV-7`):**
   - Cloudflare Worker responses apply baseline security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`), force `Cache-Control: private, no-store` on CSP-nonced HTML pages, bound streaming request bodies (`413`), validate outbound URLs via shared `validateOutboundUrl` (`redirect: 'error'`), and scope all D1/R2 tenant operations by authenticated `org_id`.
   - Local CLI and GitHub Action enforce segment-by-segment `lstatSync` containment and `O_NOFOLLOW` FD-level reads/writes against canonical workspace roots, neutralizing live and dangling symlink escapes.
   - Publishable packages (`@nhiascode/cli`, `@nhiascode/mcp-server`, and `@nhiascode/action`) compile to self-contained pure `.mjs` via `scripts/build-dist.mjs` (Node built-in `module.stripTypeScriptTypes()`), avoiding `node_modules/` TypeScript-stripping failures.

---

## 2. Internal Engineering Security Review History

During pre-launch engineering, the codebase underwent multiple structured internal security and code-quality review passes covering cryptography, secret detection, workflow/IaC parsing, CLI/Action containment, Worker auth/billing/webhooks, MCP framing, operational scripts, and documentation accuracy. Key remediation themes included:

- **Ship-Gate Hardening Pass (`SEC-01`–`SEC-46`):**
  - **GitHub App Installation Binding (`SEC-01`):** Enforced GitHub User-to-Server OAuth `code` exchange (`GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET`) and `GET /user/installations` ownership verification in `GET /api/v1/github/setup-callback`, failing closed (`503`) if App or OAuth credentials are unconfigured and verifying `meta.changes === 1` on binding upserts.
  - **Polar Billing Integrity (`SEC-02`):** Made `POLAR_{TEAM,GROWTH,SCALE}_PRODUCT_ID` mandatory (failing closed on unknown `product_id` with no metadata/price fallback), added HMAC-signed tenant-bound checkout tokens (`POLAR_CHECKOUT_SIGNING_SECRET`), and moved `orgs.plan_tier` updates atomically inside `env.DB.batch()`.
  - **Zero-Secret Firewall, Scanners, PII & Audit Isolation (`SEC-03`–`SEC-13`):** Restricted `[REDACTED:...]` markers to an explicit rule-ID allowlist, eliminated $O(N^2)$ PEM redaction DoS, closed truncated-PEM / JWK / escaped-boundary bypasses, hardened CI/Terraform/Dockerfile parsers and `action_pinning` PR generation, removed plaintext employee email PII from `ownerHandle`/`employeeHandle`/`appliedPolicy`, isolated platform admin events into `admin_audit_log`, and hardened incremental audit checkpoints.
  - **MCP, Action, CLI & Supply-Chain Tooling (`SEC-15`–`SEC-17`, `SEC-44`–`SEC-46`):** Replaced MCP stdio per-frame buffer copies with an $O(N)$ cursor, pre-decode `MAX_RPC_MESSAGE_BYTES` enforcement, and single-error coalesced backpressure; replaced ad-hoc build strippers with a shared JS/TS lexer (`scripts/js-lexer.mjs`) in `build-worker.mjs` (scanning `packages/*/dist/*.mjs` and banning `process.getBuiltinModule` / non-literal `import(...)`) and `build-dist.mjs`; defaulted GitHub Action `validateUploadUrl` / `uploadMetadataDigest` to `allowInsecureLocalhost = false` with `fetch()` error scrubbing and `O_NONBLOCK`/`ftruncateSync`/ignored-dir symlink TOCTOU hardening; hardened `deploy.sh` and `push-secrets.sh` (adding `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET`, and `POLAR_CHECKOUT_SIGNING_SECRET`); and tightened the offline `verify-evidence.mjs` script in `SECURITY.md`.
- **Core Cryptography & Secret Firewall (`packages/core`, `migrations/`):**
  - Eliminated O(K²) matching in `secret-guard.ts` via O(K log K) interval sweep and fail-closed `SecretScanLimitError` (`413`) on depth/node/string caps.
  - Closed object-valued forbidden-field bypasses (e.g., `privateKeyJwk` JWK objects), tightened false-positive rules (`AKIA`/`ASIA` only, non-generic `authorization`), and fixed truncated encrypted PEM redaction.
  - Hardened Ed25519 verification against non-canonical Base64URL trailing bits/padding, bound `keyId` inside signed `EvidencePayload`, and enforced `schemaVersion === 'nhi.evidence.v1'` to prevent cross-context signature confusion.
  - Fixed verified commit SHAs in `PINNED_ACTION_SHAS`, prevented cross-major-version action pinning, enforced AWS IAM `max_session_duration >= 3600` in generated Terraform, and fixed GitHub App workflow triggers/permission schemas.
- **CLI, MCP Server & GitHub Action (`packages/cli`, `packages/mcp`, `packages/action`):**
  - Replaced duplicated SSRF, prototype-pollution, and SARIF helpers with consolidated shared modules in `packages/core/src/security-utils.ts`.
  - Fixed npm/symlink execution (`fs.realpathSync` in entrypoints), added pure `.mjs` prebuilt `dist/` bundling (`scripts/build-dist.mjs`), switched Action to native `node24` JS execution (`dist/index.mjs`), and fixed workspace-relative SARIF URIs.
  - Hardened MCP stdio framing (EOF flushing, pre-cap frame draining, stream error handling, full nested tool schemas, JWKS + `{ bundle }` envelope support) and MCP Registry `server.json` schema compliance.
  - Fixed AWS IAM SigV4 global `us-east-1` signing, switched IAM Query requests to signed POST bodies, added bounded pagination across collectors, separated credential lifecycle state from owner offboarding status, and hardened path/symlink containment.
- **Control Plane, Storage & Operations (`packages/worker`, `scripts/`, `wrangler.toml`):**
  - Enforced `PLAN_LIMITS` entitlements, atomic `env.DB.batch()` persistence, strict Polar `subscription.*` event filtering + `cancel_at_period_end` handling, atomic webhook replay claims, GitHub Contents API `sha` handling on existing files, and incremental audit-chain verification.
  - Hardened `/admin` CSRF/origin checks, session revocation, per-IP rate limiting, and nonced HTML `Cache-Control: private, no-store`.
  - Hardened `scripts/push-secrets.sh` (strict secret allowlist, unexported loading, complete PEM validation, safe `~/` expansion), `scripts/deploy.sh` (blocking placeholder D1 IDs and placeholder Polar URLs), and `scripts/build-worker.mjs`.

---

## 3. Reproducible Verification Gates

Any developer or evaluator can run these checks locally on Node.js >= 22:

| Check | Command | What It Verifies |
| :--- | :--- | :--- |
| **Unit & Integration Tests** | `npm test` | All package unit, protocol, containment, and Worker integration tests |
| **Pure `.mjs` Build & Static Invariants** | `npm run build` | `scripts/build-dist.mjs` emission + `scripts/build-worker.mjs` (`INV-1` zero external deps, `INV-7` containment, `wrangler.toml` bindings, optional `wrangler deploy --dry-run`) |
| **Synthetic End-to-End Canary** | `npm run canary` | 8 end-to-end functional & security invariant checks against local Worker + SQLite |
| **Strict TypeScript Check** | `npm run typecheck` | Runs `tsc --noEmit -p tsconfig.base.json` (requires `tsc` installed in CI/dev toolchain) |
| **Offline Evidence Verification** | `npx @nhiascode/cli verify <evidence.json> --pubkey <nhi-jwks.json>` | Re-canonicalizes payload and verifies SHA-256 digest + Ed25519 signature offline |

---

## 4. Residual Risks, Known Limitations & Roadmap

We explicitly document boundaries that remain outside current software guarantees:

1. **No External Penetration Test Yet:** All reviews to date are internal engineering reviews and automated tests. An independent external human penetration test is planned before enterprise general availability.
2. **Customer Execution Environment (TB-1):** Because provider API tokens never leave the customer's machine or CI runner, customers remain responsible for runner/workstation integrity and secret handling outside NHI-as-Code.
3. **DNS Rebinding on Non-Workers Runtimes:** `validateOutboundUrl` validates literal IPs, non-canonical numeric encodings, IPv6 tunnel ranges, internal suffixes, and FQDNs, but does not perform pre-flight DNS resolution. Cloudflare Workers restricts egress to private IP ranges at the runtime layer; on Node.js self-hosted environments, operators should pair outbound URLs with explicit `allowedHosts` or an egress proxy.
4. **Planned Security Roadmap (Not Yet Implemented):**
   - Cryptographic provenance binding of CI runner OIDC / commit SHA metadata and automated inventory-drop anomaly alerting (`SC-3` roadmap).
   - Per-request hash recording on `audit_log` entries (`R-1` roadmap).
   - Real Cloudflare Workers runtime (`Miniflare` / `@cloudflare/vitest-plugin`) CI integration suite alongside Node `node:sqlite` tests.
   - Dedicated OpenPGP encryption key publication for `/.well-known/security.txt` `Encryption:` header.
