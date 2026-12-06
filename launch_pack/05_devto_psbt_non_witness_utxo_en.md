---
title: "Why Offline Bitcoin PSBT Tools Fail on Coldcard and Ledger (and How PSBT_IN_NON_WITNESS_UTXO Fixes It)"
published: false
description: "Most browser-based Bitcoin migration scripts omit full previous transactions from BIP-174 PSBTs, causing hardware wallets to reject signing. Here is the pure-Rust fix and its real boundaries."
tags: bitcoin, rust, webassembly, cryptography
canonical_url: https://lichenagent.com/pqcguard/
---

Hardware wallets reject unsigned SegWit BIP-174 PSBTs that omit the full previous raw transaction (`PSBT_IN_NON_WITNESS_UTXO`, key type `0x00`), even when `witness_utxo` is present. After hitting this rejection pattern while building an offline post-quantum migration planner in Rust, we enforced `non_witness_utxo` by default and cross-checked every serialized binary against `rust-bitcoin`.

## The Bug Behind "Invalid PSBT" on Coldcard, Ledger, and Trezor

If you are sweeping long-exposure Bitcoin UTXOs (such as Taproot `bc1p...` outputs or reused `P2WPKH` addresses whose secp256k1 public keys are already visible on-chain) to fresh, never-spent `P2WPKH` or 256-bit `P2WSH` destinations, an offline planner has to emit a valid BIP-174 PSBT for your hardware wallet to sign.

Many lightweight JavaScript scripts populate only `PSBT_IN_WITNESS_UTXO` (`0x01`) because an explorer API returns the output value and scriptPubKey without the full funding transaction. That triggers the SegWit fee-spoofing vulnerability (CVE-2020-14199 / Ledger & Trezor firmware checks): a compromised host could lie about the input amount and trick a signer into burning funds to miner fees. Modern firmware on Coldcard, Trezor, and Ledger therefore refuses to sign unless the complete funding transaction is attached in `PSBT_IN_NON_WITNESS_UTXO` (`0x00`) and its double-SHA256 hash matches the input outpoint `txid`.

## Enforcing Strict Input Hygiene in Pure Rust (Native + Wasm32)

In `pqcguard-psbt` (part of [PQCGuard Local](https://lichenagent.com/pqcguard/), Apache-2.0 core on [GitHub](https://github.com/uy2010cctv/pqcguard-local)), we compiled the BIP-32/84/86 watch-only derivation and BIP-174 PSBT builder from pure Rust (`k256`, zero C FFI) so the exact same validation runs in our 1.4 MB CLI binary and our 283.6 KB gzip offline WebAssembly module:

- **Full previous transaction required by default**: Every input verifies `double_sha256(non_witness_utxo) == input.txid` and checks `vout` bounds before serializing key `0x00`. An explicit `--allow-witness-utxo-only` escape hatch exists only for custom testing and prints an upfront hardware-wallet rejection warning.
- **Destination safety check**: Rejects Taproot (`bc1p...`), legacy `P2PK`, and any destination address appearing in the input set so a sweep cannot accidentally move coins back onto an exposed public key.
- **Dust filter**: Drops outputs below 546 sats (or 294 sats for SegWit) instead of creating unspendable change outputs.
- **Cross-verification**: Our dev-dependency test suite deserializes every emitted PSBT using `rust-bitcoin`'s `Psbt::deserialize` and compares BIP-84/86 derived addresses byte-for-byte against `rust-bitcoin` (59/59 workspace tests passing as of 2026-12-06).

```bash
# Build a hardware-wallet-safe unsigned sweep PSBT offline
pqcguard build-psbt ./utxos_with_prev_tx.json \
  --dest bc1q...fresh_unspent_address... \
  --fee-rate 10 \
  --out sweep.psbt
```

## Explicit Engineering Limitations

An honest offline tool has hard boundaries that users should know before running it:

1. **Ledger Live CSV exports are insufficient for reuse detection**: Standard Ledger Live accounting CSVs omit per-UTXO receive and change address columns. PQCGuard explicitly flags Ledger Live CSV imports instead of silently reporting zero reuse; use Sparrow Wallet or Bitcoin Core `listunspent` exports for full UTXO history.
2. **Bitcoin mainnet has no native post-quantum signature soft fork yet**: Moving coins from Taproot or reused addresses into fresh, never-spent `P2WPKH` / `P2WSH` eliminates long-exposure pubkey risk under current consensus rules, while a brief mempool exposure window still exists at spend time until a proposal like BIP-360 (`P2MR`) is adopted.
3. **Browser memory is not air-gapped**: Our browser extension and offline Web app enforce `connect-src 'none'` and zero `fetch()` calls, but OS clipboard history and JavaScript V8 string heaps cannot be physically wiped. Use the single-file offline CLI on an air-gapped machine for high-value cold storage planning.

You can inspect the Rust PSBT implementation and reproducible `SHA256SUMS.txt` on [GitHub](https://github.com/uy2010cctv/pqcguard-local/releases/tag/v1.2.0) or try the zero-network Wasm workbench locally at [lichenagent.com/pqcguard](https://lichenagent.com/pqcguard/).
