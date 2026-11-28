# NHI-as-Code Human Launch Checklist (~60 Minutes)

This checklist walks a human operator through taking **NHI-as-Code (`nhiascode.dev`)** from verified local build to live production across Cloudflare Workers/D1/R2, GitHub App, Polar.sh billing, Resend transactional email, npm, and GitHub Marketplace.

---

## Phase 0: Pre-Flight Verification (~5 min)

Run locally from `/Users/christopherhamilton/Developer/nhi-as-code` with Node.js >= 22:

```bash
npm run build
npm test
npm run canary
```

Confirm:
- [ ] Zero external dependencies across all `package.json` files (`INV-1`).
- [ ] Pure `.mjs` distributions built cleanly in `packages/{cli,mcp,action}/dist/` (`scripts/build-dist.mjs`).
- [ ] All unit, integration, and security canary checks pass `100%`.
- [ ] `git status` is clean and `.env.local`, `.dev.vars.*`, `*.jwk*`, `*.sarif.json`, and `*.tgz` are listed in `.gitignore`.

---

## Phase 1: Cloudflare Domain, D1 Database & R2 Bucket (~10 min)

1. Authenticate Wrangler:
   ```bash
   wrangler login
   wrangler whoami
   ```
2. Add `nhiascode.dev` to your Cloudflare account (DNS active, SSL/TLS mode **Full (strict)**, Always Use HTTPS enabled, HSTS configured).
3. Create the production D1 database:
   ```bash
   wrangler d1 create nhi-as-code-db
   ```
   - [ ] Copy the returned `database_id` into `wrangler.toml` (replacing `00000000-0000-0000-0000-000000000000`).
4. Create the production R2 bucket for Ed25519-signed evidence artifacts:
   ```bash
   wrangler r2 bucket create nhi-as-code-artifacts
   ```
   - [ ] Verify bucket public access is **DISABLED** (private bucket; served only through authenticated Worker APIs).

---

## Phase 2: Cryptographic Keygen & Local Secret Staging (~8 min)

Generate fresh, high-entropy production keys locally and save ONLY into `.env.local` (NEVER commit):

```bash
cp .env.example .env.local
chmod 600 .env.local

# 1. Generate production Ed25519 signing keypair (JWK)
node --experimental-strip-types -e "
import { generateEd25519KeyPair } from './packages/core/src/index.ts';
const kp = await generateEd25519KeyPair('nhi-ed25519');
console.log('ED25519_KEY_ID=' + kp.keyId);
console.log('ED25519_PUBLIC_KEY_JWK=' + JSON.stringify(kp.publicKeyJwk));
console.log('ED25519_PRIVATE_KEY_JWK=' + JSON.stringify(kp.privateKeyJwk));
"

# 2. Generate 256-bit random secrets (run 5 times for SALT, PEPPER, ADMIN_DASHBOARD_TOKEN, GITHUB_WEBHOOK_SECRET, POLAR_CHECKOUT_SIGNING_SECRET)
node -e "for (const k of ['FINGERPRINT_HMAC_SALT','API_KEY_PEPPER','ADMIN_DASHBOARD_TOKEN','GITHUB_WEBHOOK_SECRET','POLAR_CHECKOUT_SIGNING_SECRET']) console.log(k + '=' + require('node:crypto').randomBytes(32).toString('hex'))"
```

Checklist:
- [ ] `ED25519_PRIVATE_KEY_JWK` & `ED25519_PUBLIC_KEY_JWK` populated in `.env.local` (and `ED25519_KEY_ID` updated in `wrangler.toml` if customized).
- [ ] `FINGERPRINT_HMAC_SALT` (64 hex chars), `API_KEY_PEPPER` (64 hex chars), `ADMIN_DASHBOARD_TOKEN` (>=64 hex chars), `GITHUB_WEBHOOK_SECRET`, and `POLAR_CHECKOUT_SIGNING_SECRET` saved to `.env.local` and backed up in your password manager.

---

## Phase 3: Minimal-Permission GitHub App (~10 min)

Create a GitHub App under `theperipetycompany` at **GitHub Settings → Developer settings → GitHub Apps → New GitHub App**:

- **App Name:** `NHI-as-Code` (`https://github.com/apps/nhi-as-code`)
- **Homepage URL:** `https://nhiascode.dev`
- **Callback URL:** `https://nhiascode.dev/api/v1/github/setup-callback`
- **Request user authorization (OAuth) during installation:** **ENABLED** (mandatory — prevents cross-tenant installation hijacking by verifying `GET /user/installations` ownership on setup callback)
- **Webhook URL:** `https://nhiascode.dev/webhooks/github`
- **Webhook Secret:** paste `GITHUB_WEBHOOK_SECRET` from `.env.local`
- **Repository Permissions (STRICT MINIMUM — INV-6 / A-6):**
  - `Contents`: **Read & write** (needed ONLY to commit SHA-pinned workflow & Terraform OIDC migration PRs on opted-in repos)
  - `Pull requests`: **Read & write** (to open non-destructive remediation PRs)
  - `Metadata`: **Read-only** (mandatory)
  - **DO NOT enable** `Secrets`, `Administration`, `Organization secrets`, or `Actions: write`.
- **Subscribe to events:** `installation`, `installation_repositories`, `push`, `pull_request`
- **Where can this GitHub App be installed?** `Any account`

After creation:
- [ ] Copy `App ID` into `.env.local` as `GITHUB_APP_ID`.
- [ ] Copy `Client ID` into `.env.local` as `GITHUB_OAUTH_CLIENT_ID` and generate a `Client secret` saved as `GITHUB_OAUTH_CLIENT_SECRET` (both required; setup callback fails closed with `503` if unset).
- [ ] Click **Generate a private key** (`.pem`), store securely outside the repo, and set `GITHUB_PRIVATE_KEY_PEM=/path/to/nhi-as-code.pem` in `.env.local`.

---

## Phase 4: Polar.sh Self-Serve Billing ($249 / $599 / $1,299) (~10 min)

In [Polar.sh](https://polar.sh) under your organization:

1. Create 3 recurring monthly SaaS products matching `PLAN_LIMITS` in `packages/core/src/types.ts`:
   - [ ] **NHI-as-Code Team** — `$249/month` (15 repos, 250 NHIs, 6 providers, 25 PRs/mo, Ed25519 SOC 2/ISO evidence, offboarding playbooks)
   - [ ] **NHI-as-Code Growth** — `$599/month` (75 repos, 1,500 NHIs, 8 providers, 150 PRs/mo, Vanta/Drata export, custom policies)
   - [ ] **NHI-as-Code Scale** — `$1,299/month` (Unlimited repos, 10,000 NHIs, 8 providers, unlimited PRs, 730d audit retention)
2. Create Checkout Links for each tier and paste the live URLs into `wrangler.toml` (replacing all `placeholder-*` / `replace-with-*` URLs — `scripts/deploy.sh` hard-blocks production deploys if any placeholder/replace-with Polar URL or zero/empty `database_id` remains!):
   - [ ] `POLAR_TEAM_CHECKOUT_URL`
   - [ ] `POLAR_GROWTH_CHECKOUT_URL`
   - [ ] `POLAR_SCALE_CHECKOUT_URL`
3. Record the **mandatory** exact Polar `product_id` for each tier AND `POLAR_CHECKOUT_SIGNING_SECRET` in `.env.local` (pushed via `./scripts/push-secrets.sh`) — `handlePolarWebhook` fails closed on unknown `product_id` and requires HMAC-signed tenant binding before activating new subscriptions:
   - [ ] `POLAR_TEAM_PRODUCT_ID` (mandatory)
   - [ ] `POLAR_GROWTH_PRODUCT_ID` (mandatory)
   - [ ] `POLAR_SCALE_PRODUCT_ID` (mandatory)
   - [ ] `POLAR_CHECKOUT_SIGNING_SECRET` (mandatory)
4. Configure Polar Webhook:
   - **Endpoint URL:** `https://nhiascode.dev/webhooks/polar`
   - **Events:** `subscription.created`, `subscription.updated`, `subscription.active`, `subscription.canceled`, `subscription.uncanceled`, `subscription.revoked`
   - [ ] Copy the Polar webhook signing secret into `.env.local` as `POLAR_WEBHOOK_SECRET`.
5. Optional Public Showcase Trust Portal:
   - [ ] If you want a live Trust Center link in the production navbar, seed your own dogfooded organization in D1 (`trust_badge_public = 1`) and set `PUBLIC_SHOWCASE_ORG_SLUG = "<your-org-slug>"` in `wrangler.toml` (leave `""` to hide the showcase link cleanly without 404s).

---

## Phase 5: Resend Transactional Email DNS (~5 min)

In [Resend](https://resend.com):
1. Add domain `nhiascode.dev` and publish the provided SPF, DKIM, and DMARC (`p=quarantine` or `p=reject`) records in Cloudflare DNS.
2. Verify domain status is **Verified**.
3. Create a sending-only API key scoped to `nhiascode.dev`.
   - [ ] Save key in `.env.local` as `RESEND_API_KEY`.
   - [ ] Confirm `ALERT_FROM_EMAIL = "alerts@nhiascode.dev"` and `OWNER_ALERT_EMAIL` in `wrangler.toml`.

---

## Phase 6: Push Secrets, Migrate D1 & Deploy Worker (~5 min)

```bash
# Push all non-empty secrets from .env.local without printing values
./scripts/push-secrets.sh

# Run full tests, zero-dep build check, synthetic canary, D1 migrations, and deploy
./scripts/deploy.sh
```

Post-deploy live smoke verification:
- [ ] `curl -sfI https://nhiascode.dev/api/health` returns `200` with `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
- [ ] `curl -sf https://nhiascode.dev/.well-known/nhi-jwks.json` returns your public Ed25519 JWK (`kty: "OKP"`, `crv: "Ed25519"`, NO `d` field!).
- [ ] `curl -sf https://nhiascode.dev/.well-known/security.txt` returns `security@nhiascode.dev`, `Policy: https://nhiascode.dev/legal/security`, and the pinned `SECURITY_TXT_EXPIRES` date from `wrangler.toml`.
- [ ] Open `https://nhiascode.dev/` in a browser and test all 3 interactive GhostAction workflow presets + verify raw `ghp_` paste returns `422 RAW_SECRET_REJECTED`.
- [ ] Open `https://nhiascode.dev/admin`, verify bad token fails closed (`401`), and valid `ADMIN_DASHBOARD_TOKEN` renders dashboard with hash-chain audit log status **VALID**.

---

## Phase 7: Publish npm Packages, MCP Registry & GitHub Marketplace (~7 min)

1. Build self-contained pure `.mjs` distributions and publish `@nhiascode/cli` and `@nhiascode/mcp-server` to npm (with npm provenance enabled):
   ```bash
   npm run build
   npm pack --dry-run --workspace=packages/cli
   npm pack --dry-run --workspace=packages/mcp
   npm login
   npm publish --workspace=packages/cli --access public --provenance
   npm publish --workspace=packages/mcp --access public --provenance
   ```
   - [ ] Confirm both tarballs contain ONLY `dist/**/*.mjs` (with vendored `dist/core/*.mjs`) and zero `.ts` or `test/` files.
   - [ ] Verify `npx @nhiascode/cli demo` runs cleanly in a fresh directory on Node >= 22.0.0.
   - [ ] Verify `npx @nhiascode/mcp-server` responds to `initialize` and `tools/list`.
2. Submit `packages/mcp/server.json` (`dev.nhiascode/mcp-server`) to the Official MCP Registry (`mcp-publisher publish`).
3. Release standalone GitHub Action repository (`theperipetycompany/nhi-as-code-action`):
   - [ ] Copy `packages/action/action.yml` (`runs.using: 'node24'`, `runs.main: 'dist/index.mjs'`) and built `packages/action/dist/` to the root of `theperipetycompany/nhi-as-code-action`.
   - [ ] Tag immutable release commit (e.g., `v1.0.0`) and publish to GitHub Marketplace under **Security** & **Code quality**.
   - [ ] Document the exact 40-char commit SHA in `README.md` and `https://nhiascode.dev/docs` (practice what we preach — INV-5!).
4. Enable Cloudflare Workers Cron observability alerts (optional `CANARY_WEBHOOK_URL` for daily 03:00 UTC canary failures).
