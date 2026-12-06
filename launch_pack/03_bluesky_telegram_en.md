# Bluesky Post (<= 300 chars, 0 emoji)

Shipped PQCGuard Local v1.2.0 (MIT/Apache-2.0 Rust core): 100% offline post-quantum audit for X.509/OpenSSH/CycloneDX 1.7 CBOMs & BTC/EVM exposure. Zero-fetch 283 KB gzip Wasm (`connect-src 'none'`), 1.4 MB CLI (macOS/Linux/Win), tested on real OpenSSL 3.6 ML-DSA certs.

https://lichenagent.com/pqcguard/

---

# Telegram Channel Post (0 emoji)

PQCGuard Local v1.2.0 is live (open-source Rust core + zero-network Wasm + macOS/Linux/Windows CLI).

Key engineering notes:
- Aligned with the Dec 2, 2026 NSA/CISA advisory: flags non-CNSA 256-bit ECC (P-256, Ed25519, X25519, secp256k1) separately from RSA-3072/4096 and P-384/P-521 CNSA 1.0 transition buffers, plus OpenSSL < 3.5 and Go < 1.24 checks.
- Emits CycloneDX 1.7 JSON, SARIF 2.1.0, and printable HTML/PDF reports.
- Browser extensions & offline web app declare `connect-src 'none'` and initialize Wasm synchronously via `initSync(bytes)` with zero `fetch()` calls.
- Honest boundaries: static address checks never claim history verification without a local CSV; browser clipboard/V8 heap cannot be physically wiped (use the standalone CLI for strict isolation); macOS DMG is currently unsigned in v1.2.0 (verify via SHA256SUMS.txt).

Live offline app: https://lichenagent.com/pqcguard/
Source & v1.2.0 binaries: https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0
