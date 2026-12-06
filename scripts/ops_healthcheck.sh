#!/usr/bin/env bash
set -euo pipefail

# PQCGuard Local — Live Production Healthcheck & Organic Metrics Snapshot
# Usage: ./scripts/ops_healthcheck.sh

export HTTP_PROXY="${HTTP_PROXY:-http://127.0.0.1:7890}"
export HTTPS_PROXY="${HTTPS_PROXY:-http://127.0.0.1:7890}"

FAILURES=0
ok()   { printf "[PASS] %s\n" "$1"; }
warn() { printf "[WARN] %s\n" "$1"; }
fail() { printf "[FAIL] %s\n" "$1"; FAILURES=$((FAILURES + 1)); }

echo "=== PQCGuard Local Continuous Ops Healthcheck ($(date '+%Y-%m-%d %H:%M:%S %Z')) ==="

# 1. Website & Offline Wasm App
LANDING_HTML="$(curl -fsSL https://lichenagent.com/pqcguard/ 2>/dev/null || true)"
if [[ -n "$LANDING_HTML" ]]; then
  ok "Landing page https://lichenagent.com/pqcguard/ reachable (HTTP 200)"
else
  fail "Landing page https://lichenagent.com/pqcguard/ unreachable"
fi

if printf '%s' "$LANDING_HTML" | grep -q "prod_9yjVYZkzbsFd66lmtJZrH" && \
   printf '%s' "$LANDING_HTML" | grep -q "prod_2JpwHvnDxu3J0ZFQgOR9fI"; then
  ok "Live landing page contains both Creem Pro & Studio checkout links"
else
  fail "Live landing page missing Creem checkout link(s)"
fi

if printf '%s' "$LANDING_HTML" | grep -q "夏树科技（深圳）有限公司"; then
  ok "Live landing page displays legal operator name (夏树科技（深圳）有限公司)"
else
  fail "Live landing page missing legal operator name"
fi

APP_CODE="$(curl -sI -o /dev/null -w '%{http_code}' https://lichenagent.com/pqcguard/app/index.html || echo 000)"
if [[ "$APP_CODE" == "200" ]]; then
  ok "Offline Wasm app /pqcguard/app/index.html (HTTP 200)"
else
  fail "Offline Wasm app returned HTTP $APP_CODE"
fi

# 2. Cloudflare Worker /health & signature guard
HEALTH_JSON="$(curl -fsSL https://pqcguard-license-worker.lichenagent.workers.dev/health 2>/dev/null || true)"
if printf '%s' "$HEALTH_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True
assert d.get("signing_key_configured") is True
assert d.get("webhooks_configured", {}).get("creem") is True
assert d.get("email_configured") is True
' 2>/dev/null; then
  ok "Cloudflare Worker /health all green (signing_key + creem webhook + resend email)"
else
  fail "Cloudflare Worker /health degraded: $HEALTH_JSON"
fi

FORGED_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  -H 'creem-signature: 0000' \
  -d '{"eventType":"checkout.completed"}' \
  https://pqcguard-license-worker.lichenagent.workers.dev/webhooks/creem || echo 000)"
if [[ "$FORGED_CODE" == "401" ]]; then
  ok "Cloudflare Worker rejects forged Creem webhook signature (HTTP 401)"
else
  fail "Cloudflare Worker forged webhook returned HTTP $FORGED_CODE (expected 401)"
fi

# 3. Creem checkout URL reachability
for label_url in \
  "Creem Pro:https://www.creem.io/product/prod_9yjVYZkzbsFd66lmtJZrH" \
  "Creem Studio:https://www.creem.io/product/prod_2JpwHvnDxu3J0ZFQgOR9fI"; do
  label="${label_url%%:*}"
  url="${label_url#*:}"
  code="$(curl -sI -o /dev/null -w '%{http_code}' "$url" || echo 000)"
  if [[ "$code" == "200" || "$code" == "307" || "$code" == "302" ]]; then
    ok "$label link reachable (HTTP $code)"
  else
    fail "$label link returned HTTP $code"
  fi
done

# 4. Resend DKIM/SPF & Feishu MX integrity
if dig +short TXT resend._domainkey.lichenagent.com | grep -q "MIGf" && \
   dig +short MX send.lichenagent.com | grep -q "rmta.net" && \
   dig +short MX lichenagent.com | grep -q "feishu.cn"; then
  ok "DNS intact: Resend DKIM + send subdomain + Feishu root MX all live"
else
  fail "DNS verification issue on lichenagent.com / resend._domainkey / send"
fi

# 5. GitHub organic metrics snapshot
if command -v gh >/dev/null 2>&1; then
  echo ""
  echo "=== GitHub Organic Metrics (uy2010cctv/pqcguard-local) ==="
  gh api repos/uy2010cctv/pqcguard-local --jq '"Stars: \(.stargazers_count) | Forks: \(.forks_count) | Watchers: \(.subscribers_count) | Open Issues: \(.open_issues_count)"' || warn "Could not query GitHub repo stats"
  gh api repos/uy2010cctv/pqcguard-local/releases/tags/v1.2.0 --jq '.assets[] | "  - \(.name): \(.download_count) downloads"' || warn "Could not query Release v1.2.0 downloads"
fi

echo ""
if [[ "$FAILURES" -eq 0 ]]; then
  echo "RESULT: ALL CHECKS PASSED (0 failures)"
  exit 0
else
  echo "RESULT: $FAILURES CHECK(S) FAILED"
  exit 1
fi
