#!/usr/bin/env bash
set -euo pipefail
set +x

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="$ROOT_DIR/.env.local"

# Strict allowlist of Worker secret names permitted to be loaded or pushed.
# Prevents arbitrary env-var injection (NODE_OPTIONS, BASH_ENV, HTTPS_PROXY, etc.).
SECRETS=(
  "GITHUB_APP_ID"
  "GITHUB_PRIVATE_KEY_PEM"
  "GITHUB_WEBHOOK_SECRET"
  "GITHUB_OAUTH_CLIENT_ID"
  "GITHUB_OAUTH_CLIENT_SECRET"
  "POLAR_WEBHOOK_SECRET"
  "POLAR_CHECKOUT_SIGNING_SECRET"
  "POLAR_STARTER_PRODUCT_ID"
  "POLAR_TEAM_PRODUCT_ID"
  "POLAR_GROWTH_PRODUCT_ID"
  "POLAR_SCALE_PRODUCT_ID"
  "RESEND_API_KEY"
  "ED25519_PRIVATE_KEY_JWK"
  "ED25519_PUBLIC_KEY_JWK"
  "FINGERPRINT_HMAC_SALT"
  "API_KEY_PEPPER"
  "ADMIN_DASHBOARD_TOKEN"
  "CANARY_WEBHOOK_URL"
  "X402_PAY_TO_ADDRESS"
  "X402_FACILITATOR_URL"
)

is_allowed_secret() {
  local candidate="$1"
  local s
  for s in "${SECRETS[@]}"; do
    if [[ "$s" == "$candidate" ]]; then
      return 0
    fi
  done
  return 1
}

is_placeholder_value() {
  local v="$1"
  [[ -z "$v" || "$v" == replace-with-* || "$v" == https://hooks.example.invalid/* ]]
}

is_complete_pem() {
  local v="$1"
  [[ "$v" == *"-----BEGIN "*"PRIVATE KEY-----"* && "$v" == *"-----END "*"PRIVATE KEY-----"* ]]
}

expand_home_prefix() {
  local p="$1"
  # Expand ONLY leading ~/ (never mangle ~otheruser/path)
  printf '%s' "${p/#\~\//$HOME/}"
}

# Safely parse ONLY allowlisted secrets from .env.local into unexported local variables.
# Secrets are NEVER exported to child process environments and NEVER echoed to stdout.
if [[ -f "$ENV_FILE" ]]; then
  echo "==> Loading allowlisted secret values from .env.local (values hidden, unexported)..."
  while IFS= read -r line || [[ -n "$line" ]]; do
    # Strip trailing CR for CRLF files and leading whitespace
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue

    # Strip optional leading `export` followed by one or more spaces/tabs
    if [[ "$line" =~ ^export[[:space:]]+(.*)$ ]]; then
      line="${BASH_REMATCH[1]}"
    fi

    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"

      # Strictly enforce secret allowlist
      if ! is_allowed_secret "$key"; then
        continue
      fi

      if [[ "$val" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi

      # Ignore template placeholder values from .env.example
      if is_placeholder_value "$val"; then
        continue
      fi

      loaded_var="LOADED_SECRET_${key}"
      if [[ -z "${!loaded_var:-}" ]]; then
        printf -v "$loaded_var" '%s' "$val"
      fi
    fi
  done < "$ENV_FILE"
fi

# Require pre-installed wrangler binary (never auto-download unpinned packages via npx --yes)
if ! command -v wrangler >/dev/null 2>&1; then
  echo "ERROR: pre-installed wrangler CLI not found on PATH."
  echo "Install a pinned version explicitly first (e.g. npm i -g wrangler@<version> && wrangler login)."
  exit 1
fi

echo "==> Verifying Cloudflare Wrangler authentication..."
if ! wrangler whoami >/dev/null 2>&1; then
  echo "ERROR: Wrangler is not authenticated. Run: wrangler login"
  exit 1
fi
echo "    Wrangler authenticated."

pushed=0
skipped=0

echo ""
echo "==> Pushing non-empty secrets to Cloudflare Workers (values are never printed)..."

for name in "${SECRETS[@]}"; do
  loaded_var="LOADED_SECRET_${name}"
  val="${!name:-${!loaded_var:-}}"

  if is_placeholder_value "${val:-}"; then
    val=""
  fi

  if [[ -n "$val" ]]; then
    if [[ "$name" == "GITHUB_PRIVATE_KEY_PEM" ]]; then
      # Unescape single-line \n sequences when inline PEM is stored on one env line
      unescaped="${val//\\n/$'\n'}"
      if is_complete_pem "$unescaped"; then
        val="$unescaped"
        echo "  [loaded] $name (complete inline PEM)"
      else
        expanded_path="$(expand_home_prefix "$val")"
        if [[ -f "$expanded_path" && -r "$expanded_path" ]]; then
          pem_content="$(cat -- "$expanded_path")"
          if ! is_complete_pem "$pem_content"; then
            echo "  [error]  $name file is missing complete BEGIN/END PRIVATE KEY markers — skipping"
            skipped=$((skipped + 1))
            continue
          fi
          val="$pem_content"
          echo "  [loaded] $name (from PEM file)"
        else
          echo "  [error]  $name must be a complete PEM (with BEGIN & END markers) or a readable .pem file path — skipping"
          skipped=$((skipped + 1))
          continue
        fi
      fi
    else
      echo "  [loaded] $name"
    fi
  elif [[ -t 0 ]]; then
    if [[ "$name" == "GITHUB_PRIVATE_KEY_PEM" ]]; then
      read -r -p "  Path to GitHub App .pem file for $name (Enter to skip): " pem_path || true
      if [[ -n "${pem_path:-}" ]]; then
        expanded_path="$(expand_home_prefix "$pem_path")"
        if [[ ! -f "$expanded_path" || ! -r "$expanded_path" ]]; then
          echo "  [error]  File not found or unreadable — skipping $name"
          skipped=$((skipped + 1))
          continue
        fi
        pem_content="$(cat -- "$expanded_path")"
        if ! is_complete_pem "$pem_content"; then
          echo "  [error]  File does not contain complete BEGIN/END PRIVATE KEY markers — skipping $name"
          skipped=$((skipped + 1))
          continue
        fi
        val="$pem_content"
      fi
    elif [[ "$name" == "GITHUB_APP_ID" ]]; then
      read -r -p "  Enter $name (Enter to skip): " val || true
    else
      read -r -s -p "  Enter $name (hidden, Enter to skip): " val || true
      echo ""
    fi
  fi

  if is_placeholder_value "${val:-}"; then
    echo "  [skip]   $name"
    skipped=$((skipped + 1))
    continue
  fi

  echo "  [push]   $name -> Cloudflare Workers..."
  printf '%s' "$val" | wrangler secret put "$name" >/dev/null
  pushed=$((pushed + 1))
done

echo ""
echo "==> Complete. Pushed: $pushed secret(s), Skipped: $skipped secret(s)."
echo "==> Next: verify https://nhiascode.dev/api/health and https://nhiascode.dev/.well-known/nhi-jwks.json"
