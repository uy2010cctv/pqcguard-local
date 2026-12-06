#!/usr/bin/env bash
set -euo pipefail

WORKER_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$WORKER_DIR/../.." && pwd)"
PRIV_KEY_FILE="$ROOT_DIR/.secrets/ed25519_private.hex"

cd "$WORKER_DIR"

if [[ ! -f "$PRIV_KEY_FILE" ]]; then
  echo "ERROR: Missing $PRIV_KEY_FILE. Run ../../scripts/gen_keypair.sh first." >&2
  exit 1
fi

echo "=== [1/4] Checking Cloudflare Wrangler Auth ==="
if ! npx wrangler whoami >/dev/null 2>&1; then
  echo "Not logged in to Cloudflare yet. Run: cd $WORKER_DIR && npx wrangler login" >&2
  exit 2
fi
npx wrangler whoami

echo "=== [2/4] Deploying Worker ==="
DEPLOY_OUT="$(npx wrangler deploy 2>&1)"
echo "$DEPLOY_OUT"

echo "=== [3/4] Injecting Secrets (no values echoed) ==="
tr -d '\r\n' < "$PRIV_KEY_FILE" | npx wrangler secret put ED25519_PRIVATE_KEY_HEX

for var_name in CREEM_WEBHOOK_SECRET PADDLE_WEBHOOK_SECRET STRIPE_WEBHOOK_SECRET RESEND_API_KEY; do
  val="${!var_name:-}"
  if [[ -n "$val" ]]; then
    printf '%s' "$val" | npx wrangler secret put "$var_name"
    echo "Configured secret: $var_name"
  else
    echo "Skipped optional secret (env not set): $var_name"
  fi
done

echo "=== [4/4] Health Verification ==="
WORKER_URL="$(printf '%s\n' "$DEPLOY_OUT" | grep -Eo 'https://[a-zA-Z0-9.-]+\.workers\.dev' | head -n 1 || true)"
if [[ -n "$WORKER_URL" ]]; then
  curl -fsSL "$WORKER_URL/health"
  echo ""
  echo "LIVE WORKER READY: $WORKER_URL"
  echo "Webhook endpoints:"
  echo "  Creem:  $WORKER_URL/webhooks/creem"
  echo "  Paddle: $WORKER_URL/webhooks/paddle"
  echo "  Stripe: $WORKER_URL/webhooks/stripe"
fi
