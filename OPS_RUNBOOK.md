# PQCGuard Local — Continuous Operations Runbook

Operated by 夏树科技（深圳）有限公司 (Xiatree Technology (Shenzhen) Co., Ltd.) · Brand: LichenAgent
Live Site: https://lichenagent.com/pqcguard/
Worker: https://pqcguard-license-worker.lichenagent.workers.dev
Repo & Releases: https://github.com/uy2010cctv/pqcguard-local

## 1. Current Production Baseline (Verified 2026-12-06)

- Core + 4 Platforms live: Rust 5-Crate (59/59 tests), 8/8 Release v1.2.0 cross-platform assets (macOS/Linux/Windows CLI, macOS DMG, Chrome/Edge/Firefox MV3 extensions, `SHA256SUMS.txt`).
- Website live: `https://lichenagent.com/pqcguard/` + embedded zero-fetch Wasm app `/pqcguard/app/index.html`, verified in Google Search Console, submitted via `sitemap-core.xml` + `sitemap.xml`, and queued for priority indexing.
- Billing + Auto-Fulfillment live:
  - Creem Live products: Pro `$9.90` (`prod_9yjVYZkzbsFd66lmtJZrH`), Studio `$29.90` (`prod_2JpwHvnDxu3J0ZFQgOR9fI`).
  - Creem Webhook (`checkout.completed`) -> `https://pqcguard-license-worker.lichenagent.workers.dev/webhooks/creem`.
  - Worker `/health`: `signing_key_configured: true`, `webhooks_configured.creem: true`, `email_configured: true`.
  - Resend DNS verified (`resend._domainkey.lichenagent.com` + `send.lichenagent.com`), smoke-tested HTTP 200 delivery from `licenses@lichenagent.com` without touching Feishu root MX/SPF.
- Automated Distribution (`100.69.56.99` Postiz): Wave 1 + Wave 2 English engineering posts scheduled across Bluesky, Telegram, and dev.to (canonical pointing back to `https://lichenagent.com/pqcguard/`).

## 2. Immediate Go-Live Checklist (Remaining Human-Gated Items)

1. **Creem Store Approval (24–48h) + Payout Account**:
   - Store `https://lichenagent.com/pqc/` is under re-review with matching legal entity `夏树科技（深圳）有限公司` live on 6/6 pages.
   - Click `+ 设置支付账户` under Creem Balances/Accounts so approved revenue can settle cleanly.
2. **Resend API Key Hygiene**:
   - Rotate the initial Resend key in https://resend.com/api-keys and overwrite via:
     `printf '%s' '<NEW_KEY>' | HTTP_PROXY=http://127.0.0.1:7890 HTTPS_PROXY=http://127.0.0.1:7890 npx wrangler secret put RESEND_API_KEY`
3. **Browser Store Organic Distribution ($0 Fee)**:
   - Submit `dist/pqcguard-edge-mv3.zip` to Microsoft Edge Partner Center and `dist/pqcguard-firefox-mv3.zip` to Firefox AMO using `apps/extension/STORE_SUBMISSION_KIT.md` and `apps/extension/store_assets/`.
4. **Post-Approval Launch Trigger (Day 0 after Creem turns Approved)**:
   - Manually publish Show HN (`launch_pack/02_show_hn_en.md`) during US morning hours (UTC 13:00–16:00).
   - Manually publish X thread (`launch_pack/04_x_thread_en.md`) from `@krisjdec`.

## 3. Weekly 30-Minute Continuous Operations Cadence (Zero Ad Spend)

| Day | Time | Task | Command / Entry |
|---|---|---|---|
| Monday | 10 min | Live healthcheck + GitHub downloads + GSC check | `./scripts/ops_healthcheck.sh` + check GSC impressions & `kris@lichenagent.com` |
| Monday | 5 min | Record any orders / refunds / hours in ledger & rebuild board | `python3 /Users/kris/搞钱/tracker/ledger.py add ...` + `python3 /Users/kris/搞钱/scripts/build_board.py` |
| Wednesday | 5 min | Verify `100.69.56.99` Postiz Wave posts landed cleanly (canonical intact, zero errors) | `ssh social-hub "postiz-safe posts:list ..."` |
| Friday | 10 min | Altruistic technical answers on Reddit (`u/Krisfang01` single authentic account only) in `r/netsec`, `r/devops`, `r/Bitcoin`, `r/selfhosted` — solve first, disclose authorship honestly, zero multi-account spam | Manual via `u/Krisfang01` |

## 4. Customer Support & License Reissue SOP

- **Lost license key**: Locate buyer email + Creem order ID, verify payment in Creem dashboard, regenerate signed `PQCG1...` offline key locally or resend receipt, reply within 24h from `kris@lichenagent.com`.
- **14-day refund**: Refund immediately in Creem dashboard with zero friction and log negative net amount in `ledger.py`.
- **Studio custom inquiry**: Use `kris@lichenagent.com` to provide invoice or 5-seat onboarding note.

## 5. 30-Day Decision Gate (2026-12-06 -> 2027-01-05)

- **Scale-Up Path** (if >= 3 paid orders OR >= 200 Release downloads OR >= 15 GitHub Stars):
  - Ship v1.3.0 with reusable GitHub Action wrapper for `scan-cbom`, updated BIP-360 / OpenSSL 3.6 rules, and Edge/Firefox store update.
- **Zero-Maintenance Autopilot Path** (if < 3 paid orders after 30 days):
  - Freeze new feature work to protect T1 focus. Keep live on zero-cost autopilot (GitHub Pages + Cloudflare Worker Free Tier + GitHub Releases + Edge/Firefox stores = $0/month fixed cost).
