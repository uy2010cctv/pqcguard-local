# Show HN Draft (Manual Submit on news.ycombinator.com/submit once HN lifts new-account /showlim)

**Title (76 chars, <= 80 HN limit)**:
Show HN: PQCGuard Local – Zero-network Rust/Wasm PQC, CBOM, and PSBT auditor

**URL**:
https://lichenagent.com/pqcguard/

**First Comment (Author Technical Context)**:
Hi HN — I built PQCGuard Local (MIT/Apache-2.0 Rust core: https://github.com/uy2010cctv/pqcguard-local) to audit X.509 certificate chains, OpenSSH keys, ACME/Nginx/OpenSSL/Go configs, and Bitcoin/EVM self-custody exposure completely offline.

A few concrete engineering decisions and rough edges from this week's December 2026 PQC changes:

1. Chrome March 15, 2027 checks Intermediate/Root CA keys (not leaf keys) + Google Trust Services GTS Root R4 -> GTS Root R1: Following the Dec 2 NSA/CISA advisory and Dec 5 Anthropic/OpenAI statements accelerating internal PQC migration to H1 2027, Chrome's March 15, 2027 cutoff targets ECDSA P-256 CA keys (roots/intermediates such as GTS WE1/WE2 under GTS Root R4), not subscriber leaf keys. PQCGuard inspects X.509 BasicConstraints CA flags, `openssl s_client` chains, and certbot/acme.sh/cert-manager configs to catch `GTS Root R4` pins and emit exact `--preferred-chain "GTS Root R1"` (RSA-3072/4096) or Let's Encrypt P-384 remediation commands, while also doing read-only SM2/TLCP inventory without false Chrome WebPKI alerts.

2. Why not another single-file CLI script: Unlike script-only scanners that appeared this week, the same pure-Rust core compiles to native CLIs (macOS/Linux/Windows), a 283.6 KB gzipped zero-fetch Wasm app (`connect-src 'none'`, synchronous `initSync(bytes)`, runs in Airplane Mode or over `file://`), Chrome/Edge/Firefox MV3 extensions (`permissions: ["storage"]` only), and pairs with our live 74-site bilingual TLS/PQC benchmark (https://lichenagent.com/pqc/benchmark/) and pure-DevSecOps GitHub Action (https://lichenagent.com/pqc/).

3. Pure-Rust BIP-32/84/86 + BIP-174 PSBT: We skipped `secp256k1-sys` C FFI so the same crate runs natively and in `wasm32`, cross-verified byte-for-byte against `rust-bitcoin` (64/64 workspace tests passing). It enforces full `PSBT_IN_NON_WITNESS_UTXO` (`prev_tx_hex`) by default so Coldcard/Ledger/Trezor do not reject signing.

4. Explicit limitations: Static address checks cannot see chain history without a local CSV (Ledger Live accounting CSVs omit per-UTXO addresses and trigger a warning). Browser clipboard history and V8 heap strings cannot be physically zeroized even though Rust buffers use `zeroize` — use the standalone CLI for strict air-gapped memory hygiene. macOS DMG notarization CI is wired but unsigned in v1.2.0; verify `SHA256SUMS.txt`.

Happy to answer questions on GTS Root R4 -> R1 chain detection, CycloneDX 1.7 / SARIF 2.1.0 output, or Rust/Wasm build trade-offs.
