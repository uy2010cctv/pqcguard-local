# Wave 2 Short-Form Posts (Bluesky & Telegram)

## Wave 2A: Zero-Fetch Wasm Browser Extension Architecture (Bluesky)
Most MV3 Wasm extensions still call fetch() on startup. PQCGuard Local base64-inlines its 283.6 KB gzip Rust core via initSync(bytes) under connect-src 'none' and storage-only permission. Caveat: JS heaps cannot be zeroized; use the CLI for air-gaps. https://lichenagent.com/pqcguard/

## Wave 2A: Telegram Engineering Note
Engineering note from building PQCGuard Local v1.2.0 (2026-12-06):

Standard wasm-pack browser bundles call `fetch()` on startup, which breaks strict `connect-src 'none'` CSP policies and fails under `file://`. We packaged our Rust cryptographic core (283.6 KB gzip) via base64-inlined synchronous `initSync({ module: bytes })` across Chrome, Edge, and Firefox MV3 with `permissions: ["storage"]` and `host_permissions: []`.

Limitation: browser clipboard history and JS V8 strings still cannot be physically wiped. For strict air-gapped infrastructure inventories, use the 1.4 MB single-file native CLI (`SHA256SUMS.txt` verified):
https://lichenagent.com/pqcguard/
https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0

## Wave 2B: GTS Root R4 to GTS Root R1 and Chrome 2027 Intermediate CA Rule (Bluesky)
Chrome's Mar 15, 2027 P-256 distrust checks Intermediate/Root CA keys (not leaf keys), and GTS halted WE1/WE2 under GTS Root R4. PQCGuard Local now flags GTS Root R4 pins with exact --preferred-chain "GTS Root R1" commands + 74-site benchmark. Static scan only. https://lichenagent.com/pqcguard/

## Wave 2B: Telegram Engineering Note
Update after the Dec 5 Anthropic/OpenAI H1 2027 PQC migration statement and Google Trust Services chain changes:

Chrome's March 15, 2027 cutoff targets ECDSA P-256 Intermediate and Root CA keys (not subscriber leaf keys), and Google Trust Services suspended WE1/WE2 P-256 intermediates under GTS Root R4 in favor of RSA under GTS Root R1.

PQCGuard Local (64/64 Rust tests) now detects GTS Root R4 / WE1-WE5 in X.509 chains, pasted `openssl s_client` transcripts, and certbot/cert-manager configs with exact `--preferred-chain "GTS Root R1"` commands, alongside read-only SM2/TLCP inventory, our zero-install browser Wasm app, GitHub Action v1.1.0, and live 74-site bilingual benchmark:
- Offline auditor (Crypto + CBOM): https://lichenagent.com/pqcguard/
- 74-site benchmark & pure-DevSecOps suite: https://lichenagent.com/pqc/benchmark/

Boundary: strictly offline static analysis and internal CBOM inventory; not a formal compliance certification.
