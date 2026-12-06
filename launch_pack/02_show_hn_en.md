# Show HN Draft (Manual Submit on news.ycombinator.com/submit)

**Title**:
Show HN: PQCGuard Local – Zero-network Rust/Wasm PQC auditor (NSA Dec 2026 + CycloneDX 1.7 + BIP-174)

**URL**:
https://lichenagent.com/pqcguard/

**First Comment (Author Technical Context)**:
Hi HN — I built PQCGuard Local (MIT/Apache-2.0 Rust core: https://github.com/uy2010cctv/pqcguard-local) to audit X.509 certificates, OpenSSH keys, Nginx/OpenSSL/Go configs, and Bitcoin/EVM self-custody exposure completely offline.

A few concrete engineering decisions and rough edges I ran into:

1. NSA Dec 2, 2026 256-bit ECC inversion: Instead of marking every classical key identically red, the engine flags non-CNSA 256-bit curves (P-256, Ed25519, X25519, secp256k1) as Priority-1 separately from CNSA 1.0 transition buffers (RSA-3072/4096, P-384/P-521), checks OpenSSL < 3.5 and Go < 1.24, verifies NIST FIPS 203/204/205 OIDs (tested against real OpenSSL 3.6.5 ML-DSA-65/87 certs), and exports CycloneDX 1.7 JSON and SARIF 2.1.0.

2. Zero-fetch Wasm under `connect-src 'none'`: Standard `wasm-pack --target web` calls `fetch()` for `.wasm`, which MV3 blocks under `connect-src 'none'`. We base64-inlined the 283.6 KB gzipped Wasm binary and loaded it synchronously with `initSync({ module: bytes })`, stripping `fetch()` completely so Chrome/Edge/Firefox MV3 extensions and the hosted web app run in Airplane Mode or over `file://`.

3. Pure-Rust BIP-32/84/86 + BIP-174 PSBT: We skipped `secp256k1-sys` C FFI so the same crate compiles to native CLI (1.4 MB macOS / Linux / Windows) and `wasm32`, then cross-verified derived addresses and `Psbt::deserialize` byte-for-byte against `rust-bitcoin` in dev-tests. It enforces full `PSBT_IN_NON_WITNESS_UTXO` (`prev_tx_hex`) by default so Coldcard/Ledger/Trezor do not reject signing.

4. Explicit limitations: Static address checks cannot see chain history (import a local CSV; Ledger Live accounting CSVs omit per-UTXO addresses and trigger a warning). Browser clipboard history and V8 heap strings cannot be physically zeroized even though Rust buffers use `zeroize` — use the standalone CLI for air-gapped memory hygiene. macOS DMG notarization CI is wired but unsigned in v1.2.0 until we attach Apple signing secrets.

Happy to answer questions on the Rust/Wasm build, CycloneDX 1.7 schema choices, or PSBT edge cases.
