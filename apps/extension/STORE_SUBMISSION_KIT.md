# PQCGuard Local — Microsoft Edge Add-ons & Firefox AMO Store Submission Kit

## Package Files (Zero-Network Verified)
- **Microsoft Edge Add-ons**: `dist/pqcguard-edge-mv3.zip` (`~399 KB`)
- **Firefox Add-ons (AMO)**: `dist/pqcguard-firefox-mv3.zip` (`~399 KB`, includes `browser_specific_settings.gecko.id = "pqcguard-local@lichenagent.com"`)
- **Chrome MV3 (Unpacked / Sideload / Future Slot)**: `dist/pqcguard-chrome-mv3.zip` (`~399 KB`)
- **Promo Assets**:
  - `apps/extension/store_assets/promo_1280x800.png` (`1280x800` screenshot / hero)
  - `apps/extension/store_assets/tile_440x280.png` (`440x280` small store tile)
  - `apps/extension/icons/icon-128.png` (`128x128` store logo)

---

## Listing Copy (Ready to Paste — 0 Emoji, Compliance Verified)

- **Extension Name**: `PQCGuard Local by LichenAgent`
- **Category**: `Developer Tools`
- **Short Description (<= 132 chars)**:
  `100% offline post-quantum cryptographic audit for X.509 certificates, OpenSSH keys, CycloneDX 1.7 CBOMs, and BTC/EVM formats.`
- **Full Description**:
  ```text
  PQCGuard Local is a strictly offline cryptographic audit utility powered by Rust and WebAssembly. Every check runs locally inside browser memory with zero network access.

  What it audits offline:
  1. X.509 certificates (.pem, .crt, .cer, .der) and OpenSSH public keys (.pub, authorized_keys) aligned with the 2026-12-02 NSA/CISA advisory (flagging 256-bit ECC P-256/Ed25519/X25519 as Priority-1 separately from RSA-3072/4096 and P-384/P-521 CNSA 1.0 interim buffers, while recognizing NIST FIPS 203/204/205 ML-KEM, ML-DSA, and SLH-DSA).
  2. Nginx, Caddy, HAProxy, Envoy, OpenSSL (< 3.5), and Go (< 1.24) TLS configuration directives.
  3. Pasted `openssl s_client` transcripts to verify hybrid X25519MLKEM768 negotiation without granting the browser extension any network permissions.
  4. Public Bitcoin (P2PK, P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP-360 draft) and EVM address formats plus locally uploaded transaction history CSV files.
  5. Exports schema-valid CycloneDX 1.7 JSON, SARIF 2.1.0 JSON, and self-contained printable HTML/PDF reports.

  Security & Privacy Red Lines:
  - Manifest V3 declares ONLY `permissions: ["storage"]` and `host_permissions: []`.
  - Extension CSP enforces `connect-src 'none'`. Even the WebAssembly binary loads synchronously from bundled local bytes with zero `fetch()`, `XMLHttpRequest`, or `WebSocket` calls.
  - Pre-flight SecretGuard blocks accidental pasting of BIP-39/Electrum/SLIP-39 seed phrases, WIF/BIP-38/xprv keys, PEM/OpenSSH private keys, or EVM Keystore JSON and clears the input immediately.
  - Never accesses private keys, never injects `window.ethereum`, never signs, and never broadcasts transactions.
  ```

- **Homepage / Website URL**: `https://lichenagent.com/pqcguard/`
- **Support Email**: `kris@lichenagent.com`
- **Privacy Policy URL**: `https://lichenagent.com/privacy.html`
- **Source Code Repository (for Firefox AMO Review)**: `https://github.com/uy2010cctv/pqcguard-local`

---

## Single-Purpose & Permission Justification (Reviewer Form)

- **Single Purpose Statement**:
  `A strictly offline cryptographic audit utility for inspecting X.509 certificates, OpenSSH public keys, TLS configs, public address formats, and generating local CycloneDX 1.7 CBOM and HTML audit reports.`
- **`storage` Permission Justification**:
  `Used exclusively to store the user's optional offline Ed25519 license token (PQCG1...) locally in browser storage so Pro/Studio features stay enabled across browser restarts without any network call.`
- **Data Collection Disclosure**:
  `None. Zero analytics, zero telemetry, zero remote requests (`connect-src 'none'`).`

---

## Reviewer Verification Steps (Paste into Store Notes for Reviewer)

1. Open the extension popup and click **Open Offline Audit Workbench**.
2. Disconnect Wi-Fi / enable Airplane Mode (or inspect the DevTools Network tab) to verify zero outbound requests.
3. Click **Sample: Taproot (Critical)** and **Sample: Unspent P2WPKH** in Tab 1 to inspect static script disassembly.
4. Click **Test SecretGuard (12-word seed)** to verify immediate blocking and input clearing.
5. In Tab 3 (**Dev CBOM & Certificates**), click **Sample: X25519MLKEM768** or drop any local `.pem`/`.pub` file and export CycloneDX 1.7 JSON / SARIF 2.1.0 / HTML report.
6. Optional Firefox AMO source build note: run `wasm-pack build crates/pqcguard-wasm --target web --release --out-dir ../../packages/ui-core/pkg && node apps/extension/build_extensions.mjs` from the public GitHub repository (`Rust 1.98`, `Node 22`).
