# Wave 2 Short-Form Posts (Bluesky & Telegram)

## Wave 2A: Zero-Fetch Wasm Browser Extension Architecture (Bluesky)
Most MV3 Wasm extensions still call fetch() on startup. PQCGuard Local base64-inlines its 283.6 KB gzip Rust core via initSync(bytes) under connect-src 'none' and storage-only permission. Caveat: JS heaps cannot be zeroized; use the CLI for air-gaps. https://lichenagent.com/pqcguard/

## Wave 2A: Telegram Engineering Note
Engineering note from building PQCGuard Local v1.2.0 (2026-12-06):

Standard wasm-pack browser bundles call `fetch()` on startup, which breaks strict `connect-src 'none'` CSP policies and fails under `file://`. We packaged our Rust cryptographic core (283.6 KB gzip) via base64-inlined synchronous `initSync({ module: bytes })` across Chrome, Edge, and Firefox MV3 with `permissions: ["storage"]` and `host_permissions: []`.

Limitation: browser clipboard history and JS V8 strings still cannot be physically wiped. For strict air-gapped infrastructure inventories, use the 1.4 MB single-file native CLI (`SHA256SUMS.txt` verified):
https://lichenagent.com/pqcguard/
https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0

## Wave 2B: NSA 2026-12-02 256-Bit ECC Priority and CBOM CI Gate (Bluesky)
The 2026-12-02 NSA/CISA advisory prioritizes 256-bit non-CNSA ECC (P-256, Ed25519) ahead of RSA-3072/P-384. PQCGuard Local scans repos, /etc/ssl, and ~/.ssh offline into CycloneDX 1.7 + SARIF 2.1.0 with --exit-code-on-high-risk. Static scan only. https://lichenagent.com/pqcguard/

## Wave 2B: Telegram Engineering Note
Update on post-quantum CBOM scanning after the 2026-12-02 NSA/CISA advisory:

Instead of marking every classical key red equally, PQCGuard Local separates Priority-1 256-bit curves (P-256 / Ed25519 / X25519) and weak RSA (<2048) from CNSA 1.0 interim buffers (RSA-3072+ / P-384), and flags OpenSSL <3.5 and Go <1.24 runtimes missing X25519MLKEM768.

One offline CLI command writes CycloneDX 1.7, SARIF 2.1.0, and printable HTML/PDF reports with `--exit-code-on-high-risk` for local pre-commit or private CI.

Boundary: directory scan is strictly offline static analysis and automatically skips private key headers (PEM/OpenSSH/WIF/BIP-39) without reading them.
https://lichenagent.com/pqcguard/
