# PQCGuard Local by LichenAgent

Pure-local, zero-network post-quantum cryptographic (PQC) audit and migration assistant built from one pure-Rust core (`pqcguard-core`) and delivered across four runtimes:

1. **Single-file CLI (`pqcguard`)**: Air-gapped BTC/EVM exposure checks, CSV history reuse audit, local directory CycloneDX 1.7 + SARIF 2.1.0 CBOM scanning, watch-only xpub/Descriptor derivation, hardware-wallet-safe unsigned BIP-174 PSBT planning, and an explicit opt-in `tls-probe` subcommand.
2. **Zero-Network Browser Extensions (`apps/extension`)**: Chrome MV3, Edge MV3, and Firefox MV3 bundles declaring only `"permissions": ["storage"]`, `"host_permissions": []`, `connect-src 'none'`, and loading WebAssembly via synchronous in-memory `initSync(bytes)` with zero `fetch()` calls.
3. **Offline WebAssembly App & Bilingual Landing Page (`web/landing`)**: Hosted static landing page and embedded offline Wasm workbench ready for `https://lichenagent.com/pqcguard/`.
4. **Native Desktop App (`apps/desktop`)**: Lightweight Tauri v2 macOS desktop shell reusing the exact same UI with native recursive directory CBOM scanning and offline `~/.config/pqcguard/license.key` activation.

## Policy & Cryptographic Baseline (V1.2)

- **NSA / CISA 2026-12-02 Advisory Alignment**: Flags non-CNSA 256-bit elliptic curves (`P-256`, `secp256k1`, `X25519`, `Ed25519`) as Priority-1 Critical separately from CNSA 1.0 interim transition buffers (`RSA-3072/4096`, `P-384`, `P-521`), checks `OpenSSL < 3.5` and `Go < 1.24`, and recognizes NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), and hybrid TLS groups (`X25519MLKEM768`, `SecP384r1MLKEM1024`).
- **Standard Outputs**: Schema-compliant **CycloneDX 1.7 JSON**, **SARIF 2.1.0**, and self-contained printable HTML/PDF audit reports.
- **Honest Bitcoin & EVM Boundaries**:
  - Clearly distinguishes static format analysis (`history_verified: false`) from history-verified audits (imported CSV/UTXO exports).
  - Separates 160-bit `P2SH` from 256-bit `P2WSH`; notes Bitcoin mainnet lacks an active post-quantum signature soft fork (tracks BIP-360 P2MR `bc1z...`); clarifies Ethereum post-quantum roadmap tracks Hegota + EIP-8141 (while EIP-7702 retains EOA secp256k1 authority).
  - Enforces full `PSBT_IN_NON_WITNESS_UTXO` (`prev_tx_hex`) by default for BIP-174 hardware-wallet compatibility and refuses to migrate into Taproot/P2PK/reused destinations.
- **Pre-Flight `SecretGuard`**: Blocks BIP-39 12-24 word seeds, Electrum seeds, SLIP-39 20/33-word shares, WIF, BIP-38, `xprv/yprv/zprv`, PEM/OpenSSH private keys, EVM Keystore JSON, and bare 64-hex private keys, zeroizing Rust buffers immediately. Browser mode displays an explicit notice that OS clipboard history and JS V8 heap strings cannot be physically wiped (use the air-gapped CLI for strict isolation).

## Reproducible Build & Verification

```bash
./scripts/build_all.sh
```

Or step-by-step:

```bash
# 1. Run full Rust test suite (including rust-bitcoin BIP-84/86/174 cross-checks and OpenSSL ML-DSA vectors)
cargo test --workspace

# 2. Build single-file native CLI
cargo build --release -p pqcguard-cli

# 3. Build Wasm & package zero-network Chrome / Edge / Firefox MV3 extensions
wasm-pack build crates/pqcguard-wasm --target web --release --out-dir ../../packages/ui-core/pkg
node apps/extension/build_extensions.mjs

# 4. Run Cloudflare Worker (Creem / Paddle / Stripe HMAC + Ed25519) tests
cd web/worker && npm test

# 5. Build Tauri v2 macOS Desktop bundle
cd apps/desktop && npm run build
```

## License

- Open-source audit core (`crates/pqcguard-core`, `crates/pqcguard-cbom`, `crates/pqcguard-psbt`): dual-licensed under MIT or Apache-2.0.
- Offline Ed25519 license keys (`PQCG1...`) activate Pro ($9.9) and Studio ($29.9) batch/PSBT/CBOM/watermark capabilities with zero telemetry and zero network calls.
