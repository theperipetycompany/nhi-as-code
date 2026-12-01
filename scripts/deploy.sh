#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

validate_wrangler_toml() {
  local toml_file="${1:-wrangler.toml}"
  if [[ ! -f "$toml_file" ]]; then
    echo "ERROR: Missing $toml_file"
    exit 1
  fi

  # SEC-45: Strip comment lines so commented examples never false-trigger or mask invalid config
  local active_toml
  active_toml="$(sed -E 's/^[[:space:]]*#.*$//' "$toml_file")"

  # Require a real non-zero UUID database_id
  local db_id
  db_id="$(printf '%s\n' "$active_toml" | sed -nE 's/^[[:space:]]*database_id[[:space:]]*=[[:space:]]*"([^"]*)"([[:space:]]*(#.*)?)?$/\1/p' | head -n 1)"
  if [[ -z "$db_id" ]] || [[ "$db_id" == "00000000-0000-0000-0000-000000000000" ]] || ! [[ "$db_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
    echo "ERROR: Replace placeholder/empty database_id in $toml_file with a real non-zero UUID (run: wrangler d1 create nhi-as-code-db)."
    exit 1
  fi

  # Reject placeholder-* AND replace-with-* Polar checkout URLs (and enforce https:// on active URLs)
  if printf '%s\n' "$active_toml" | grep -Eq '^[[:space:]]*POLAR_(STARTER|TEAM|GROWTH|SCALE)_CHECKOUT_URL[[:space:]]*=[[:space:]]*"[^"]*(placeholder-|replace-with-)'; then
    echo "ERROR: Replace placeholder/replace-with Polar checkout URLs in $toml_file before production deploy."
    exit 1
  fi

  local polar_key polar_url
  for polar_key in POLAR_STARTER_CHECKOUT_URL POLAR_TEAM_CHECKOUT_URL POLAR_GROWTH_CHECKOUT_URL POLAR_SCALE_CHECKOUT_URL; do
    polar_url="$(printf '%s\n' "$active_toml" | sed -nE "s/^[[:space:]]*${polar_key}[[:space:]]*=[[:space:]]*\"([^\"]*)\"([[:space:]]*(#.*)?)?\$/\\1/p" | head -n 1)"
    if [[ -n "$polar_url" ]] && ! [[ "$polar_url" =~ ^https://[^[:space:]]+ ]]; then
      echo "ERROR: ${polar_key} in $toml_file must be a valid https:// URL."
      exit 1
    fi
  done
}

if [[ "${1:-}" == "--check-config" ]]; then
  validate_wrangler_toml "${2:-wrangler.toml}"
  exit 0
fi

echo "==> [1/6] Running full test suite..."
npm test

echo "==> [2/6] Building zero-dependency distributions & verifying invariants..."
npm run build

echo "==> [3/6] Running synthetic end-to-end security & functional canary..."
npm run canary

echo "==> [4/6] Checking pre-installed Wrangler CLI & production wrangler.toml config..."
if ! command -v wrangler >/dev/null 2>&1; then
  echo "ERROR: pre-installed wrangler CLI not found on PATH."
  echo "Install a pinned version explicitly first (e.g. npm i -g wrangler@<version> && wrangler login)."
  exit 1
fi

validate_wrangler_toml "wrangler.toml"

echo "==> [5/6] Applying remote D1 migrations (nhi-as-code-db)..."
wrangler d1 migrations apply nhi-as-code-db --remote

echo "==> [6/6] Deploying Cloudflare Worker (nhiascode.dev)..."
wrangler deploy

echo "==> Deploy complete! Verify live health & JWKS:"
echo "    curl -sf https://nhiascode.dev/api/health"
echo "    curl -sf https://nhiascode.dev/.well-known/nhi-jwks.json"
