#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SITE_STAGE_DIR="/Users/kris/搞钱/output/overseas/github_pages_site/pqcguard"

rm -rf "$SITE_STAGE_DIR"
mkdir -p "$SITE_STAGE_DIR"
cp -R "$ROOT_DIR/web/landing/." "$SITE_STAGE_DIR/"
echo "Staged bilingual landing page + offline Wasm app to: $SITE_STAGE_DIR"
ls -la "$SITE_STAGE_DIR" "$SITE_STAGE_DIR/app"
