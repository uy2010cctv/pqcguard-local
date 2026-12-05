#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [1/6] Rust Workspace Tests (Core + CBOM + PSBT + rust-bitcoin cross-checks) ==="
cargo test --workspace

echo "=== [2/6] Release Single-File CLI Build ==="
cargo build --release -p pqcguard-cli
ls -lh target/release/pqcguard

echo "=== [3/6] Wasm Build + Zero-Network Chrome/Edge/Firefox Extensions + Wasm E2E ==="
wasm-pack build crates/pqcguard-wasm --target web --release --out-dir ../../packages/ui-core/pkg
node apps/extension/build_extensions.mjs
node scripts/test_wasm_e2e.mjs

echo "=== [4/6] Cloudflare Worker HMAC & Ed25519 Tests + Cross-Verification in Rust CLI ==="
(cd web/worker && npm test)
WORKER_KEY="$(node --input-type=module -e '
import fs from "node:fs";
import { signOfflineLicense } from "./web/worker/src/license.js";
const priv = fs.readFileSync(".secrets/ed25519_private.hex", "utf8").trim();
const out = await signOfflineLicense({ privKeyHex: priv, tier: "pro", holder: "e2e@lichenagent.com", orderId: "PG-E2E-001" });
console.log(out.license_key);
')"
./target/release/pqcguard license verify "$WORKER_KEY"

echo "=== [5/6] Stage Landing Page + Run Compliance AI-Slop Gate ==="
./scripts/stage_to_site.sh
python3 /Users/kris/搞钱/pipelines/common/compliance.py --check-ai-slop --channel website --file "$ROOT_DIR/web/landing/index.html"

echo "=== [6/6] Generate SHA256SUMS.txt ==="
mkdir -p dist
cp target/release/pqcguard dist/pqcguard-macos-arm64
cp apps/extension/dist/pqcguard-*-mv3.zip dist/
for dmg in apps/desktop/src-tauri/target/release/bundle/dmg/*.dmg; do
  if [[ -f "$dmg" ]]; then
    cp "$dmg" dist/pqcguard-local-1.2.0-macos-arm64.dmg
  fi
done
(cd dist && shasum -a 256 pqcguard-* > SHA256SUMS.txt && cat SHA256SUMS.txt)
echo "ALL GATES PASSED."
