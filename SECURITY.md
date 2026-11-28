# Security Policy — NHI-as-Code

**Product:** NHI-as-Code (`nhiascode.dev`)  
**Maintainer:** The Peripety Company (`theperipetycompany`)  
**Security Contact:** `security@nhiascode.dev`  
**Threat Model Reference:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

NHI-as-Code governs non-human identities (NHIs) across cloud, CI/CD, payment, and AI providers. Because security teams trust NHI-as-Code alongside their most sensitive operational surfaces, our architecture is **zero-secret**, **zero-dependency**, and **cryptographically verifiable** from end to end.

---

## 1. Security Architecture at a Glance

| Property | Guarantee | How It Is Enforced |
| :--- | :--- | :--- |
| **Zero External Dependencies** | `dependencies: {}` and `devDependencies: {}` across every package. | Pure TypeScript on Node.js 22+ built-ins and standard WebCrypto APIs. Zero transitive npm supply-chain exposure. |
| **Zero-Secret-Exfiltration** | Raw customer credentials **never** leave your workstation or CI runner. | Local CLI/Action extracts metadata + salted HMAC fingerprints only. Control plane enforces a mandatory **Raw-Secret Rejection Firewall (`HTTP 422`)** that hard-rejects any payload matching credential patterns before storage or logging. |
| **Cryptographic Non-Repudiation** | Every Evidence Bundle and Inventory Snapshot is tamper-evident. | Signed with **Ed25519** over deterministic **RFC 8785 (JCS)** canonical JSON; control-plane actions recorded in a SHA-256 hash-chained append-only `audit_log`. |
| **Safe OIDC & CI Remediation** | Zero wildcard AWS trust policies; zero unpinned GitHub Actions. | Generated Terraform enforces exact `StringEquals` on `aud: sts.amazonaws.com` and exact `sub` (`repo:<org>/<repo>:ref:refs/heads/<branch>` or `environment:<env>`). Every generated `uses:` is pinned to a full 40-char commit SHA with minimal `permissions:`. |
| **Local Containment** | Zero shell execution; strict workspace sandboxing for repo scans. | No `exec`, `spawn`, or `eval`. Local repository scans (CLI `scan`/`fix-preview` and GitHub Action) enforce segment-by-segment `lstatSync` + `realpathSync` workspace containment, `O_NOFOLLOW` FD-level reads, and a 256 KiB per-file cap. The MCP server performs **zero disk reads** (in-memory JSON-RPC inputs only). Explicit CLI config/bundle flags (`--policy`, `--offboarded`, `--inventory`, `--pubkey`, `verify`) read user-specified local files with bounded size caps (1–10 MiB). |

---

## 2. Zero-Secret Data Flow

Raw provider tokens and source files remain strictly inside your environment. Only metadata digests and salted one-way fingerprints cross TLS 1.3 to the NHI-as-Code control plane—and even if a misconfigured caller accidentally embeds a raw credential, the edge firewall rejects it with `HTTP 422` before persistence.

```mermaid
flowchart LR
    subgraph Customer["Customer Trust Boundary (Workstation / CI Runner)"]
        Tokens["Provider Read-Only Tokens\n(AWS, GitHub, Cloudflare,\nStripe, OpenAI, Anthropic, GCP)"]
        Files["Local Workflows & IaC\n(.github/workflows/*.yml, .tf)"]
        CLI["NHI-as-Code CLI / Action\n1. Read metadata only\n2. Compute salted HMAC fingerprint\n3. Scrub & verify zero raw secrets"]
        Tokens -->|"In-Memory Only\n(Never Written or Uploaded)"| CLI
        Files -->|"Local Bounded Scan\n(<= 256 KiB/file)"| CLI
    end

    subgraph Wire["TLS 1.3 (HTTPS Enforced)"]
        Payload["Metadata-Only JSON Digest\n(Provider, Kind, Fingerprint, Age,\nLast Used, Scopes, Findings)"]
    end

    subgraph ControlPlane["NHI-as-Code Control Plane (Cloudflare Workers)"]
        FW{"Raw-Secret Rejection\nFirewall"}
        Reject["HTTP 422 Rejected\n(Zero D1/R2 Write,\nZero Secret Logged)"]
        Sign["Blast-Radius Scorer +\nEd25519 RFC-8785 Signer"]
        Store[("D1 Metadata + Hash-Chained Audit Log\nR2 Signed Evidence Bundles")]
    end

    subgraph Auditors["Customer CISOs & SOC 2 / ISO 27001 Auditors"]
        Verify["Offline Ed25519 Signature &\nAudit Chain Verification"]
    end

    CLI --> Payload --> FW
    FW -->|"Secret Pattern Detected"| Reject
    FW -->|"Verified Zero-Secret"| Sign --> Store --> Verify
```

---

## 3. Cryptographic Verification Guide

Every compliance Evidence Bundle (SOC 2 CC6.1–CC6.3, ISO 27001 A.5.15–A.5.18) and Inventory Snapshot produced by NHI-as-Code can be independently verified offline using standard WebCrypto without installing any third-party libraries.

### 3.1 Signature Construction
1. Extract the signed `payload` object, `digestSha256`, and `signatureB64Url` from the downloaded Evidence Bundle JSON (verifying that top-level envelope metadata matches `payload.*`).
2. Serialize `payload` to deterministic **RFC 8785 (JCS)** canonical JSON (UTF-16 sorted object keys, no insignificant whitespace, strict IEEE 754 number formatting) and confirm `SHA-256(UTF8(canonicalJson(payload))) === digestSha256`.
3. Verify the Base64URL **Ed25519** signature (`signatureB64Url`) over the UTF-8 bytes of the canonical JSON using the public Ed25519 JWK published at `https://<your-control-plane>/.well-known/nhi-jwks.json`.

### 3.2 Independent Offline Verification Script (Node.js 22+, Zero Dependencies)

Save the following script as `verify-evidence.mjs` and run `node verify-evidence.mjs evidence-bundle.json nhi-jwks.json`:

```javascript
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

/** Minimal RFC-8785 deterministic canonical JSON serializer */
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("Non-finite numbers are prohibited in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    pairs.push(JSON.stringify(key) + ":" + canonicalJson(value[key]));
  }
  return "{" + pairs.join(",") + "}";
}

const [bundlePath, jwksPath] = process.argv.slice(2);
if (!bundlePath || !jwksPath) {
  console.error("Usage: node verify-evidence.mjs <evidence.json> <nhi-jwks.json>");
  process.exit(2);
}

const rawDoc = JSON.parse(readFileSync(bundlePath, "utf8"));
const bundle = rawDoc.bundle ?? rawDoc;
const keyDoc = JSON.parse(readFileSync(jwksPath, "utf8"));

if (typeof bundle.keyId !== "string" || bundle.keyId.length === 0) {
  console.error("FAIL: Missing or empty bundle.keyId");
  process.exit(1);
}

const candidates = Array.isArray(keyDoc.keys) ? keyDoc.keys : [keyDoc];
const jwk =
  candidates.find((k) => k.kty === "OKP" && k.crv === "Ed25519" && k.kid === bundle.keyId) ??
  (candidates.length === 1 && candidates[0]?.kty === "OKP" && candidates[0]?.crv === "Ed25519" && !candidates[0]?.kid
    ? candidates[0]
    : null);

if (!jwk || typeof jwk.x !== "string" || "d" in jwk) {
  console.error("FAIL: No matching public Ed25519 JWK found for keyId:", bundle.keyId);
  process.exit(1);
}

if (!bundle.payload || typeof bundle.signatureB64Url !== "string" || typeof bundle.digestSha256 !== "string") {
  console.error("FAIL: Missing payload, digestSha256, or signatureB64Url");
  process.exit(1);
}

for (const field of ["schemaVersion", "bundleId", "orgId", "orgName", "keyId", "generatedAt", "periodStart", "periodEnd"]) {
  if (bundle[field] !== bundle.payload[field]) {
    console.error(`FAIL: Envelope field "${field}" does not match signed payload`);
    process.exit(1);
  }
}

if (!bundle.payload.report || bundle.payload.report.orgId !== bundle.payload.orgId) {
  console.error("FAIL: Signed payload.report.orgId does not match payload.orgId");
  process.exit(1);
}

if (bundle.payload.schemaVersion !== "nhi.evidence.v1") {
  console.error("FAIL: Unexpected payload schemaVersion:", bundle.payload.schemaVersion);
  process.exit(1);
}

if (bundle.signatureB64Url.length !== 86 || !/^[A-Za-z0-9_-]{85}[AQgw]$/.test(bundle.signatureB64Url)) {
  console.error("FAIL: Non-canonical Base64URL Ed25519 signature");
  process.exit(1);
}

const canonicalBytes = Buffer.from(canonicalJson(bundle.payload), "utf8");
const computedDigest = createHash("sha256").update(canonicalBytes).digest("hex");
const expectedDigest = bundle.digestSha256.toLowerCase();
if (
  computedDigest.length !== expectedDigest.length ||
  !timingSafeEqual(Buffer.from(computedDigest, "utf8"), Buffer.from(expectedDigest, "utf8"))
) {
  console.error("FAIL: Canonical SHA-256 digest mismatch");
  process.exit(1);
}

const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
const signatureBytes = Buffer.from(bundle.signatureB64Url, "base64url");
const ok = signatureBytes.byteLength === 64 && verify(null, canonicalBytes, publicKey, signatureBytes);
console.log(ok ? "PASS: Ed25519 signature & SHA-256 digest verified over RFC-8785 canonical JSON" : "FAIL: Invalid signature");
process.exit(ok ? 0 : 1);
```

### 3.3 Hash-Chained Audit Log Verification
Exported `audit_log` records form a sequential SHA-256 hash chain:
- Genesis entry: `prev_hash === "0000000000000000000000000000000000000000000000000000000000000000"`
- Every subsequent entry `i`: `entry[i].prev_hash === entry[i - 1].entry_hash`
- Every entry's `entry_hash === SHA-256(UTF8(prev_hash + "\n" + canonicalJson(entryPayload)))`

Any deletion, reordering, or modification of a historical audit entry breaks the hash chain immediately.

---

## 4. Supported Versions

| Version / Channel | Security Support Status |
| :--- | :--- |
| `main` / Current Production Release | Actively supported with immediate security patches |
| Prior Minor Releases | Upgrade to latest release required |

---

## 5. Vulnerability Disclosure Policy

We welcome responsible security research and treat every credible report as highest priority.

### How to Report a Vulnerability
- **Email:** `security@nhiascode.dev`
- **GitHub Security Advisories:** Use the repository's **Security → Advisories → Report a vulnerability** private form (preferred for code-level reports).
- **Do NOT** open public GitHub Issues, Discussions, or Pull Requests for unpatched security vulnerabilities.

Please include:
1. Affected component (`packages/core`, `packages/cli`, `packages/worker`, `packages/mcp`, or GitHub Action) and commit/version.
2. Clear reproduction steps or a minimal proof-of-concept (use **synthetic canary secrets** such as `AKIAIOSFODNN7EXAMPLE`—never real credentials).
3. Impact assessment (which security invariant in `docs/THREAT_MODEL.md` is bypassed).

### Response SLAs
| Milestone | Target SLA |
| :--- | :--- |
| Initial Acknowledgment | Within **24 hours** |
| Triage & Severity Classification | Within **72 hours** |
| Critical Vulnerability Fix & Advisory | Within **7 days** (target <48h for active exploitation) |
| High Vulnerability Fix | Within **14–30 days** |
| Coordinated Public Disclosure | **90 days** (or earlier upon mutual agreement once a fix is deployed) |

### Safe Harbor
We will not pursue legal action or restrict access against security researchers who:
- Act in good faith to avoid privacy violations, data destruction, and service degradation.
- Test exclusively against their own tenant/accounts or a local self-hosted instance.
- Do not exfiltrate, modify, or access another customer's data.
- Report findings promptly and refrain from public disclosure prior to coordinated remediation.

### Out of Scope
- Denial-of-service / volumetric flooding against shared production infrastructure.
- Social engineering, phishing, or physical attacks against personnel.
- Missing theoretical headers on static non-sensitive assets where no security impact exists.

---

## 6. Independent Verification Checklist for Customer CISOs & AppSec Teams

Any security team evaluating NHI-as-Code can independently verify every security claim in under 10 minutes directly from the repository and a staging deployment:

- [ ] **1. Verify Zero External Dependencies:**
  Inspect root `package.json` and all `packages/*/package.json`. Confirm `"dependencies": {}` and `"devDependencies": {}` with zero third-party packages installed or imported.
- [ ] **2. Verify Zero Shell Execution in Production Source & Built Distributions (`packages/*/src/`, `packages/*/dist/`):**
  Run `grep -rnE "child_process|execSync\(|spawn\(|spawnSync\(|eval\(|new Function\(|getBuiltinModule" packages/*/src/ packages/*/dist/` and confirm zero matches (or run `npm run build`, which runs the JS/TS lexer-based static invariant gate in `scripts/build-worker.mjs` across `packages/*/src/`, `packages/*/dist/`, and `scripts/` — checking external imports, `child_process`, `eval`, `Function`, `require`/`createRequire`, `process.getBuiltinModule`, and non-literal dynamic `import(...)` while handling regex literals and nested `${...}` template expressions).
- [ ] **3. Verify Raw-Secret Rejection Firewall (`HTTP 422`):**
  Submit a test snapshot containing a synthetic AWS canary key (`AKIAIOSFODNN7EXAMPLE`) or synthetic GitHub token (`ghp_` + 36 chars) nested inside a metadata field to the ingest API. Confirm the Worker returns **`422 Unprocessable Entity`**, does not echo the secret in the response body, and writes zero records to D1/R2.
- [ ] **4. Verify Constant-Time Auth & Webhook Replay Protection:**
  Send a valid signed webhook twice (same delivery ID) and once with a timestamp >5 minutes old. Confirm the replay and stale request are rejected and that signature verification uses `crypto.subtle.verify`.
- [ ] **5. Verify AWS OIDC Confused-Deputy Prevention:**
  Run the OIDC remediation generator for a test repository. Confirm the generated Terraform IAM trust policy uses `StringEquals` for BOTH `token.actions.githubusercontent.com:aud = "sts.amazonaws.com"` AND exact `sub` (`repo:<org>/<repo>:ref:refs/heads/<branch>` or `environment:<env>`). Attempt to pass wildcard `org/*` or HCL injection characters and confirm fail-closed rejection.
- [ ] **6. Verify 40-Character Commit SHA Pinning in Generated Workflows:**
  Inspect all generated GitHub Actions YAML snippets and confirm every `uses:` directive pins to an exact 40-char lowercase hexadecimal commit SHA and sets explicit minimal `permissions:`.
- [ ] **7. Verify Worker Security Headers & Tenant Isolation:**
  Inspect HTTP response headers on API, `/admin`, and SVG badge endpoints (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`). Confirm Tenant A's API key receives `403 CROSS_TENANT_FORBIDDEN` when targeting Tenant B's org routes, and `404` when referencing a cross-tenant `findingId` or private trust portal.
- [ ] **8. Verify Offline Cryptographic Evidence Integrity:**
  Download a signed SOC 2 / ISO 27001 Evidence Bundle and run the zero-dependency `verify-evidence.mjs` script in Section 3.2. Confirm `PASS`, then alter 1 character in the payload and confirm `FAIL`.
- [ ] **9. Run the Full Adversarial Test Suite Locally:**
  Execute `npm test` on Node.js 22+ with zero network access and confirm 100% of unit and adversarial security tests pass.
