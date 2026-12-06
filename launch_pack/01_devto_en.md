---
title: "Building a Zero-Network Rust + WebAssembly Post-Quantum Auditor (And Six Cryptographic Bugs We Had to Fix First)"
published: true
description: "Why browser MV3 extensions cannot read live TLS groups under connect-src 'none', why BIP-174 hardware wallets reject witness-only PSBTs, and how we built an air-gapped Rust/Wasm auditor aligned with the Dec 2, 2026 NSA/CISA advisory."
tags: rust, webassembly, security, cryptography
canonical_url: https://lichenagent.com/pqcguard/
---

We shipped [PQCGuard Local v1.2.0](https://lichenagent.com/pqcguard/) (open-source pure-Rust core at [uy2010cctv/pqcguard-local](https://github.com/uy2010cctv/pqcguard-local)) to solve one narrow problem: checking X.509 certificates, OpenSSH keys, TLS configs, and Bitcoin/EVM self-custody exposure without uploading a single byte to a remote API.

When we audited our own first design against the December 2, 2026 NSA/CISA post-quantum advisory and tested real hardware-wallet constraints, six assumptions broke before we wrote a line of code.

## 1. The 2026-12-02 NSA 256-Bit ECC Inversion

Most generic CBOM scanners flag every RSA and ECDSA key with the same red warning. Under the December 2, 2026 NSA/CISA guidance, priority risk falls on non-CNSA 256-bit elliptic curves (`P-256`, `Ed25519`, `X25519`, `secp256k1`) alongside classically broken primitives (`RSA < 2048`, `SHA-1`, `DSA`), while `RSA-3072/4096` and `P-384/P-521` remain accepted CNSA 1.0 interim transition buffers.

In `pqcguard-core`, we separated these into distinct tiers and added runtime checks for `OpenSSL < 3.5` and `Go < 1.24`, emitting schema-valid **CycloneDX 1.7 JSON** (`cryptoProperties`) and **SARIF 2.1.0** for CI pipelines. We also verified real OpenSSL 3.6.5-generated NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` X.509 certificates directly in `cargo test` (59/59 vectors passing).

## 2. Loading WebAssembly Under Strict `connect-src 'none'`

Our Manifest V3 extension declares only:

```json
{
  "manifest_version": 3,
  "permissions": ["storage"],
  "host_permissions": [],
  "content_security_policy": {
    "extension_pages": "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none';"
  }
}
```

Two traps hit immediately:
- Chrome MV3 cannot inspect the active tab's live TLS handshake group without invasive permissions. Instead of adding network permissions, the extension parses pasted `openssl s_client -groups X25519MLKEM768` transcripts offline, while the standalone CLI (`pqcguard tls-probe`) keeps online probing strictly opt-in.
- Standard `wasm-pack --target web` glue calls `fetch()` to load `.wasm`, which Chromium blocks under `connect-src 'none'`. We base64-inlined the `283.6 KB` gzipped Wasm payload into a local JS module and initialized it synchronously via `initSync({ module: bytes })`, then stripped the unused `fetch()` loader during packaging. Zero network calls — it even opens via `file://`.

## 3. Honest Self-Custody & Hardware-Wallet BIP-174 Boundaries

Three details we refused to gloss over:
- **Static vs History**: Pasting one `bc1q...` or `0x...` address offline cannot prove zero prior spends. Every result returns `history_verified: false` until a local wallet CSV (Sparrow, Electrum, Bitcoin Core, Trezor, Etherscan) is loaded. When a Ledger Live accounting CSV is uploaded, the engine explicitly warns that Ledger Live omits per-UTXO change/receive addresses.
- **Protocol precision**: 160-bit `P2SH` is separated from 256-bit `P2WSH`. Taproot (`bc1p...`) is flagged as statically exposed (tracking BIP-360 P2MR `bc1z...`), and Ethereum guidance tracks Hegota + EIP-8141 while explicitly noting that EIP-7702 retains EOA secp256k1 authority.
- **Pure-Rust BIP-174 PSBT (`non_witness_utxo`)**: To compile identically on native and `wasm32-unknown-unknown` without C FFI (`secp256k1-sys` fails on Apple Clang wasm32 targets), we implemented BIP-32/84/86 derivation and BIP-174 PSBT v0 in pure Rust (`k256`), then cross-verified every derived address and serialized `.psbt` binary against `rust-bitcoin` in native dev-tests. By default, the planner refuses to emit PSBTs missing full `prev_tx_hex` (`PSBT_IN_NON_WITNESS_UTXO`) so Coldcard, Ledger, and Trezor do not reject signing.

## 4. What This Tool Cannot Do (Limitations)

- In browser/extension mode, our pre-flight `SecretGuard` blocks BIP-39, Electrum, SLIP-39, WIF, BIP-38, `xprv`, PEM private keys, and EVM Keystores and zeroizes Rust buffers, **but OS clipboard history and JS V8 heap strings cannot be physically wiped**. Use the single-file air-gapped CLI (`1.4 MB` on macOS arm64, also built for Linux x64 and Windows x64) when strict memory hygiene matters.
- Bitcoin mainnet has no active post-quantum signature soft fork yet; sweeping exposed UTXOs to fresh unspent `P2WPKH`/`P2WSH` mitigates long-exposure attacks only, not short mempool windows.
- macOS `.dmg` builds are currently unsigned until Apple notarization CI secrets are attached; verify all downloads against `SHA256SUMS.txt` on the [v1.2.0 Release](https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0) or compile from source.

Try the offline WebAssembly workbench directly in Airplane Mode: https://lichenagent.com/pqcguard/
