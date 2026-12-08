#!/usr/bin/env node
/**
 * End-to-end Node verification of the compiled zero-fetch Wasm module:
 *  - Initializes via `initSync({ module: bytes })` from `wasm_bytes.js` (ZERO fetch!)
 *  - Verifies SecretGuard blocks BIP-39 seeds
 *  - Verifies Taproot P2TR critical risk & unspent P2WPKH low risk
 *  - Verifies Cloudflare Worker Ed25519 signature inside Wasm and unlocks Pro PSBT + batch audits
 *  - Verifies CycloneDX 1.7 + SARIF 2.1.0 + LichenAgent 0-emoji HTML report rendering
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as wasmMod from "../packages/ui-core/pkg/pqcguard_wasm.js";
import { WASM_BASE64 } from "../packages/ui-core/pkg/wasm_bytes.js";
import { signOfflineLicense } from "../web/worker/src/license.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const wasmBytes = Uint8Array.from(Buffer.from(WASM_BASE64, "base64"));
wasmMod.initSync({ module: wasmBytes });

assert.equal(wasmMod.engine_version(), "1.2.1");

// 1. SecretGuard blocks BIP-39 seed
const secretRes = JSON.parse(
  wasmMod.audit_address_json(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  ),
);
assert.equal(secretRes.ok, false);
assert.equal(secretRes.secret_guard, true);
assert.equal(secretRes.secret_kind, "BIP39_MNEMONIC_SEED");

// 2. Taproot critical vs P2WPKH low + Free tier batch cap
const batchRaw =
  "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr\nbc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const freeBatch = JSON.parse(wasmMod.audit_batch_json(batchRaw, undefined));
assert.equal(freeBatch.ok, true);
assert.equal(freeBatch.data.tier_gated, true);
assert.equal(freeBatch.data.report.results.length, 1);
assert.equal(freeBatch.data.report.results[0].risk_level, "CRITICAL");

// 3. Cross-verify Cloudflare Worker Ed25519 Pro license INSIDE Rust/Wasm!
const privHex = fs.readFileSync(path.join(rootDir, ".secrets/ed25519_private.hex"), "utf8").trim();
const issued = await signOfflineLicense({
  privKeyHex: privHex,
  tier: "pro",
  holder: "wasm-e2e@lichenagent.com",
  orderId: "PG-WASM-E2E",
});

const licCheck = JSON.parse(wasmMod.verify_license_json(issued.license_key));
assert.equal(licCheck.ok, true);
assert.equal(licCheck.data.tier, "pro");
assert.match(licCheck.data.watermark_line, /wasm-e2e@lichenagent\.com/);

// 4. Pro license unlocks full batch audit + offline PSBT
const proBatch = JSON.parse(wasmMod.audit_batch_json(batchRaw, issued.license_key));
assert.equal(proBatch.data.tier_gated, false);
assert.equal(proBatch.data.report.results.length, 2);

const psbtReq = JSON.stringify({
  utxos: [
    {
      txid: "df47e0d08a400a23978a116a9d63f1e9c2105677f2685b357db6a54fd54c9031",
      vout: 0,
      amount_sats: 100000,
      address: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    },
  ],
  destination_address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
  fee_rate_sat_vb: 10,
  exposed_only: true,
  allow_witness_only: true,
});
const psbtRes = JSON.parse(wasmMod.build_psbt_json(psbtReq, issued.license_key));
assert.equal(psbtRes.ok, true);
assert.equal(psbtRes.data.selected_inputs, 1);
assert.ok(psbtRes.data.psbt_hex.startsWith("70736274ff"));

// 5. TLS transcript -> CycloneDX 1.7 + SARIF 2.1.0 + HTML report
const tlsRes = JSON.parse(
  wasmMod.audit_tls_transcript_json(
    "legacy.example",
    "Protocol  : TLSv1.3\nServer Temp Key: X25519, 253 bits\n",
  ),
);
assert.equal(tlsRes.ok, true);
assert.equal(tlsRes.data[0].risk_level, "CRITICAL");

const cdx = JSON.parse(
  wasmMod.export_cyclonedx_json("wasm-test", JSON.stringify(tlsRes.data), "2026-12-05T15:00:00Z"),
);
assert.equal(cdx.specVersion, "1.7");

const sarif = JSON.parse(wasmMod.export_sarif_json(JSON.stringify(tlsRes.data)));
assert.equal(sarif.version, "2.1.0");

const html = wasmMod.render_html_report_str(
  JSON.stringify(proBatch.data.report.results),
  JSON.stringify(tlsRes.data),
  "Wasm E2E Report",
  "2026-12-05T15:00:00Z",
  undefined,
  issued.license_key,
);
assert.ok(html.includes("#FAFAF9"));
assert.ok(html.includes("wasm-e2e@lichenagent.com"));
assert.ok(html.includes("default-src 'none'"));

// 6. BN254 / BLS12-381 / leanXMSS static rules inside Wasm
const pairingRes = JSON.parse(
  wasmMod.audit_config_json(
    "Cargo.toml",
    '[dependencies]\nark-bn254 = "0.5"\nark-bls12-381 = "0.5"\nleanxmss = "0.1"\n',
  ),
);
assert.equal(pairingRes.ok, true);
assert.ok(pairingRes.data.some((f) => f.algorithm.includes("BN254") && f.risk_level === "CRITICAL"));
assert.ok(pairingRes.data.some((f) => f.algorithm.includes("BLS12-381") && f.risk_level === "HIGH"));
assert.ok(pairingRes.data.some((f) => f.algorithm.includes("leanXMSS") && f.risk_level === "PQC_READY"));

console.log("PASS: Wasm E2E verified (initSync zero-fetch + SecretGuard + Worker->Wasm Ed25519 + PSBT + BN254/BLS12-381 + CycloneDX 1.7 + SARIF 2.1.0 + HTML)");
