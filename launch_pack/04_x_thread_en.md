# X Thread (@krisjdec, Manual Post, 0 Emoji, <= 270 chars per tweet)

## Tweet 1
We shipped PQCGuard Local v1.2.0: a 100% offline Rust + WebAssembly post-quantum auditor for X.509 certs, OpenSSH keys, CycloneDX 1.7 CBOMs, and BTC/EVM exposure.

59/59 tests pass (including real OpenSSL 3.6 ML-DSA certs and rust-bitcoin PSBT cross-checks).

https://lichenagent.com/pqcguard/

## Tweet 2
Most CBOM tools mark every classical key identically red.

Under the Dec 2, 2026 NSA/CISA advisory, we separated Priority-1 256-bit ECC (P-256, Ed25519, X25519, secp256k1) from CNSA 1.0 interim buffers (RSA-3072/4096, P-384/P-521) and added OpenSSL < 3.5 / Go < 1.24 checks.

## Tweet 3
One subtle browser trap: `wasm-pack --target web` calls `fetch()` for `.wasm`, which breaks under strict MV3 `connect-src 'none'`.

We base64-inlined the 283.6 KB gzipped Wasm binary and loaded it via `initSync(bytes)`. Zero `fetch()`, zero network permissions, works in Airplane Mode.

## Tweet 4
Honest limitations upfront:
- Static BTC/EVM checks cannot know prior spends without a local CSV (Ledger Live CSVs lack per-UTXO addresses)
- Browser clipboard & V8 strings cannot be physically zeroized (use the 1.4 MB air-gapped CLI)
- macOS DMG is unsigned in v1.2.0; verify SHA256SUMS.txt

https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0
