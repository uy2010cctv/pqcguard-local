use base64::Engine;
use bech32::Hrp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use pqcguard_core::audit_address_auto;
use pqcguard_core::secret_guard::enforce_secret_guard;
use pqcguard_core::types::{PqcGuardError, RiskLevel};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoInputSpec {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub address: String,
    /// Optional explicit scriptPubKey hex; if omitted, derived deterministically from `address`.
    #[serde(default)]
    pub script_pubkey_hex: Option<String>,
    /// Full previous raw transaction hex required for BIP-174 `PSBT_IN_NON_WITNESS_UTXO`.
    /// Mandatory for Legacy inputs and default-mandatory for hardware-wallet SegWit safety.
    #[serde(default)]
    pub prev_tx_hex: Option<String>,
    /// Optional 4-byte master fingerprint hex (e.g. "d34db33f") for hardware wallet BIP-32 path hints.
    #[serde(default)]
    pub master_fingerprint_hex: Option<String>,
    /// Optional BIP-32 derivation path (e.g. "m/84'/0'/0'/0/0").
    #[serde(default)]
    pub derivation_path: Option<String>,
    /// Optional 33-byte compressed pubkey hex matching `derivation_path`.
    #[serde(default)]
    pub pubkey_hex: Option<String>,
    /// Mark true if imported history proved this UTXO's address was already reused/spent.
    #[serde(default)]
    pub is_reused_address: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsbtMigrationRequest {
    pub utxos: Vec<UtxoInputSpec>,
    pub destination_address: String,
    pub fee_rate_sat_vb: u64,
    /// Only sweep quantum-exposed UTXOs (P2PK / P2TR / reused addresses). Set false to sweep all supplied UTXOs.
    #[serde(default = "default_true")]
    pub exposed_only: bool,
    /// Hardware wallets (Coldcard/Ledger/Trezor) expect full `non_witness_utxo` prev-tx hex even for SegWit.
    /// Defaults to false (strict hardware-wallet safe). Setting true permits SegWit-only `witness_utxo` with a loud warning.
    /// Legacy inputs (P2PK/P2PKH) ALWAYS require `prev_tx_hex`.
    #[serde(default)]
    pub allow_witness_only: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsbtMigrationOutput {
    pub psbt_base64: String,
    pub psbt_hex: String,
    pub selected_inputs: usize,
    pub skipped_safe_inputs: usize,
    pub skipped_dust_inputs: usize,
    pub total_input_sats: u64,
    pub estimated_vbytes: u64,
    pub fee_sats: u64,
    pub output_sats: u64,
    pub destination_address: String,
    pub has_all_non_witness_utxo: bool,
    pub warnings: Vec<String>,
    pub security_notice: String,
}

/// Build an unsigned, BIP-174 v0 PSBT sweeping quantum-exposed UTXOs to a fresh P2WPKH or P2WSH destination.
/// Never touches private keys, never signs, never broadcasts.
pub fn build_migration_psbt(req: &PsbtMigrationRequest) -> Result<PsbtMigrationOutput, PqcGuardError> {
    // Run SecretGuard on serialized request (allow 64-hex because txids are 64-hex)
    let serialized_req = serde_json::to_string(req).unwrap_or_default();
    enforce_secret_guard(&serialized_req, true)?;

    if req.fee_rate_sat_vb == 0 || req.fee_rate_sat_vb > 10_000 {
        return Err(PqcGuardError::InvalidInput(
            "fee_rate_sat_vb must be between 1 and 10,000 sat/vB".into(),
        ));
    }
    if req.utxos.is_empty() {
        return Err(PqcGuardError::InvalidInput("No UTXOs provided".into()));
    }

    // 1. Validate destination address is strictly P2WPKH or P2WSH (block P2TR / P2PK / P2PKH / P2SH)
    let dest_audit = audit_address_auto(&req.destination_address)?;
    if !(dest_audit.address_type.starts_with("P2WPKH") || dest_audit.address_type.starts_with("P2WSH")) {
        return Err(PqcGuardError::InvalidInput(format!(
            "Migration destination must be a fresh native SegWit P2WPKH or P2WSH address; rejected {} ({})",
            req.destination_address, dest_audit.address_type
        )));
    }
    let dest_norm = dest_audit.normalized.clone();
    let dest_script = address_to_script_pubkey(&dest_norm)?;

    // Ensure destination does not match any input address (prevent self-reuse)
    if req.utxos.iter().any(|u| u.address.trim().eq_ignore_ascii_case(&dest_norm)) {
        return Err(PqcGuardError::InvalidInput(
            "Destination address matches an input address — refusing to construct an address-reusing migration PSBT".into(),
        ));
    }

    // 2. Select eligible UTXOs & filter economic dust
    let mut selected: Vec<(UtxoInputSpec, Vec<u8>, InputKind)> = Vec::new();
    let mut skipped_safe_inputs = 0usize;
    let mut skipped_dust_inputs = 0usize;
    let mut warnings = Vec::new();

    for utxo in &req.utxos {
        let audit = audit_address_auto(&utxo.address)?;
        let is_exposed = audit.pubkey_exposed_static
            || utxo.is_reused_address
            || audit.risk_level == RiskLevel::Critical;
        if req.exposed_only && !is_exposed {
            skipped_safe_inputs += 1;
            continue;
        }

        let spk = match &utxo.script_pubkey_hex {
            Some(h) if !h.trim().is_empty() => hex::decode(h.trim())
                .map_err(|e| PqcGuardError::ParseError(format!("Invalid script_pubkey_hex: {e}")))?,
            _ => address_to_script_pubkey(&audit.normalized)?,
        };
        let kind = classify_script_pubkey(&spk);
        let input_vbytes = kind.estimated_input_vbytes();
        let spend_cost = input_vbytes * req.fee_rate_sat_vb;
        if utxo.amount_sats <= spend_cost {
            skipped_dust_inputs += 1;
            warnings.push(format!(
                "Skipped uneconomical dust UTXO {}:{} ({} sats <= {} sat spend cost at {} sat/vB)",
                utxo.txid, utxo.vout, utxo.amount_sats, spend_cost, req.fee_rate_sat_vb
            ));
            continue;
        }
        selected.push((utxo.clone(), spk, kind));
    }

    if selected.is_empty() {
        return Err(PqcGuardError::InvalidInput(
            "No eligible non-dust quantum-exposed UTXOs to migrate".into(),
        ));
    }

    // 3. Enforce BIP-174 hardware-wallet non_witness_utxo safety
    let mut validated_prev_txs: Vec<Option<Vec<u8>>> = Vec::with_capacity(selected.len());
    let mut has_all_non_witness_utxo = true;

    for (utxo, _spk, kind) in &selected {
        let txid_bytes = parse_txid_display_hex(&utxo.txid)?;
        match &utxo.prev_tx_hex {
            Some(raw_hex) if !raw_hex.trim().is_empty() => {
                let raw = hex::decode(raw_hex.trim()).map_err(|e| {
                    PqcGuardError::ParseError(format!("Invalid prev_tx_hex for {}: {e}", utxo.txid))
                })?;
                let computed = compute_btc_txid_display(&raw)?;
                if computed != hex::encode(txid_bytes) {
                    return Err(PqcGuardError::InvalidInput(format!(
                        "prev_tx_hex double-SHA256 txid mismatch for input {} (computed {computed})",
                        utxo.txid
                    )));
                }
                validated_prev_txs.push(Some(raw));
            }
            _ => {
                has_all_non_witness_utxo = false;
                if matches!(kind, InputKind::LegacyP2pkh | InputKind::LegacyP2pk | InputKind::Other) {
                    return Err(PqcGuardError::InvalidInput(format!(
                        "Input {}:{} is a Legacy script ({kind:?}) which strictly requires full `prev_tx_hex` (PSBT_IN_NON_WITNESS_UTXO) per BIP-174. Export raw transactions from Sparrow / Bitcoin Core (`getrawtransaction`).",
                        utxo.txid, utxo.vout
                    )));
                }
                if !req.allow_witness_only {
                    return Err(PqcGuardError::InvalidInput(format!(
                        "Input {}:{} is missing `prev_tx_hex` (PSBT_IN_NON_WITNESS_UTXO). Coldcard/Ledger/Trezor firmware frequently rejects SegWit PSBTs lacking non_witness_utxo to mitigate fee-lying attacks. Supply `prev_tx_hex` or pass `allow_witness_only: true` explicitly.",
                        utxo.txid, utxo.vout
                    )));
                }
                validated_prev_txs.push(None);
            }
        }
    }

    if !has_all_non_witness_utxo {
        warnings.push(
            "WARNING: Built in `allow_witness_only` mode without full `PSBT_IN_NON_WITNESS_UTXO`. Some hardware wallets (Coldcard/Ledger/Trezor) may require full previous transactions or show a warning; verify fee and amounts carefully on-device."
                .into(),
        );
    }

    // 4. Compute exact vBytes, fee, and output value
    let total_input_sats: u64 = selected.iter().map(|(u, _, _)| u.amount_sats).sum();
    let overhead_vbytes: u64 = 11; // version(4) + segwit marker/flag(0.5->1) + counts(2) + locktime(4)
    let inputs_vbytes: u64 = selected.iter().map(|(_, _, k)| k.estimated_input_vbytes()).sum();
    let output_vbytes: u64 = if dest_script.len() == 22 { 31 } else { 43 }; // P2WPKH=31, P2WSH=43
    let estimated_vbytes = overhead_vbytes + inputs_vbytes + output_vbytes;
    let fee_sats = estimated_vbytes * req.fee_rate_sat_vb;

    let dust_limit = if dest_script.len() == 22 { 294 } else { 330 };
    if total_input_sats <= fee_sats + dust_limit {
        return Err(PqcGuardError::InvalidInput(format!(
            "Total input value ({total_input_sats} sats) cannot cover fee ({fee_sats} sats) plus dust threshold ({dust_limit} sats)"
        )));
    }
    let output_sats = total_input_sats - fee_sats;

    // 5. Serialize Unsigned Bitcoin Transaction (non-witness BIP-174 global tx)
    let mut unsigned_tx = Vec::new();
    unsigned_tx.extend_from_slice(&2u32.to_le_bytes()); // nVersion = 2
    write_varint(&mut unsigned_tx, selected.len() as u64);
    for (utxo, _, _) in &selected {
        let mut txid_le = parse_txid_display_hex(&utxo.txid)?;
        txid_le.reverse(); // Bitcoin wire order is little-endian
        unsigned_tx.extend_from_slice(&txid_le);
        unsigned_tx.extend_from_slice(&utxo.vout.to_le_bytes());
        unsigned_tx.push(0x00); // empty scriptSig for unsigned tx
        unsigned_tx.extend_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // BIP-125 RBF enabled
    }
    write_varint(&mut unsigned_tx, 1); // single consolidation destination output
    unsigned_tx.extend_from_slice(&output_sats.to_le_bytes());
    write_varint(&mut unsigned_tx, dest_script.len() as u64);
    unsigned_tx.extend_from_slice(&dest_script);
    unsigned_tx.extend_from_slice(&0u32.to_le_bytes()); // nLockTime = 0

    // 6. Assemble BIP-174 PSBT v0 binary stream
    let mut psbt = Vec::new();
    psbt.extend_from_slice(&[0x70, 0x73, 0x62, 0x74, 0xff]); // magic "psbt\xff"

    // Global map: PSBT_GLOBAL_UNSIGNED_TX (key type 0x00)
    write_kv(&mut psbt, &[0x00], &unsigned_tx);
    psbt.push(0x00); // end of global map

    // Input maps
    for ((utxo, spk, kind), prev_tx_opt) in selected.iter().zip(validated_prev_txs.iter()) {
        // PSBT_IN_NON_WITNESS_UTXO (key 0x00)
        if let Some(prev_tx) = prev_tx_opt {
            write_kv(&mut psbt, &[0x00], prev_tx);
        }
        // PSBT_IN_WITNESS_UTXO (key 0x01) for SegWit & Taproot inputs
        if matches!(kind, InputKind::SegwitP2wpkh | InputKind::SegwitP2wsh | InputKind::TaprootP2tr) {
            let mut wutxo = Vec::with_capacity(8 + 1 + spk.len());
            wutxo.extend_from_slice(&utxo.amount_sats.to_le_bytes());
            write_varint(&mut wutxo, spk.len() as u64);
            wutxo.extend_from_slice(spk);
            write_kv(&mut psbt, &[0x01], &wutxo);
        }
        // PSBT_IN_BIP32_DERIVATION (key 0x06 || 33B pubkey) if supplied
        if let (Some(fp_hex), Some(path_str), Some(pk_hex)) = (
            &utxo.master_fingerprint_hex,
            &utxo.derivation_path,
            &utxo.pubkey_hex,
        ) {
            if let (Ok(fp), Ok(pk), Ok(path_elems)) = (
                hex::decode(fp_hex.trim()),
                hex::decode(pk_hex.trim()),
                parse_bip32_path_u32(path_str),
            ) {
                if fp.len() == 4 && pk.len() == 33 {
                    let mut key = Vec::with_capacity(34);
                    key.push(0x06);
                    key.extend_from_slice(&pk);
                    let mut val = Vec::with_capacity(4 + path_elems.len() * 4);
                    val.extend_from_slice(&fp);
                    for elem in path_elems {
                        val.extend_from_slice(&elem.to_le_bytes());
                    }
                    write_kv(&mut psbt, &key, &val);
                }
            }
        }
        psbt.push(0x00); // end of input map
    }

    // Output map (single output, empty map)
    psbt.push(0x00);

    let psbt_base64 = base64::engine::general_purpose::STANDARD.encode(&psbt);
    let psbt_hex = hex::encode(&psbt);

    Ok(PsbtMigrationOutput {
        psbt_base64,
        psbt_hex,
        selected_inputs: selected.len(),
        skipped_safe_inputs,
        skipped_dust_inputs,
        total_input_sats,
        estimated_vbytes,
        fee_sats,
        output_sats,
        destination_address: dest_norm,
        has_all_non_witness_utxo,
        warnings,
        security_notice: "Unsigned BIP-174 PSBT generated offline. PQCGuard Local never accesses private keys, never signs, and never broadcasts. Transfer via SD card/USB to your air-gapped hardware wallet (Coldcard/Sparrow/Trezor/Ledger) and verify every address and amount on the device screen before signing. Note: this eliminates long-exposure quantum risk under current Bitcoin consensus; monitor BIP-360 for future native PQC upgrades.".into(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    LegacyP2pk,
    LegacyP2pkh,
    SegwitP2wpkh,
    SegwitP2wsh,
    TaprootP2tr,
    Other,
}

impl InputKind {
    fn estimated_input_vbytes(self) -> u64 {
        match self {
            InputKind::LegacyP2pk => 114,
            InputKind::LegacyP2pkh => 148,
            InputKind::SegwitP2wpkh => 68,
            InputKind::SegwitP2wsh => 105,
            InputKind::TaprootP2tr => 58,
            InputKind::Other => 148,
        }
    }
}

fn classify_script_pubkey(spk: &[u8]) -> InputKind {
    if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
        InputKind::SegwitP2wpkh
    } else if spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20 {
        InputKind::SegwitP2wsh
    } else if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
        InputKind::TaprootP2tr
    } else if spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 {
        InputKind::LegacyP2pkh
    } else if (spk.len() == 35 || spk.len() == 67) && *spk.last().unwrap_or(&0) == 0xac {
        InputKind::LegacyP2pk
    } else {
        InputKind::Other
    }
}

/// Convert a Bitcoin address (Bech32/Bech32m/Base58Check) or raw P2PK hex to `scriptPubKey` bytes.
pub fn address_to_script_pubkey(address: &str) -> Result<Vec<u8>, PqcGuardError> {
    let trimmed = address.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        let (_hrp, ver, prog) = bech32::segwit::decode(trimmed)
            .map_err(|e| PqcGuardError::ParseError(format!("Invalid SegWit address: {e}")))?;
        let ver_u8 = ver.to_u8();
        let op_ver = if ver_u8 == 0 { 0x00u8 } else { 0x50 + ver_u8 };
        let mut spk = Vec::with_capacity(2 + prog.len());
        spk.push(op_ver);
        spk.push(prog.len() as u8);
        spk.extend_from_slice(&prog);
        return Ok(spk);
    }

    if let Ok(decoded) = bs58::decode(trimmed).with_check(None).into_vec() {
        if decoded.len() == 21 {
            let ver = decoded[0];
            let h = &decoded[1..];
            if ver == 0x00 || ver == 0x6F {
                // P2PKH: OP_DUP OP_HASH160 PUSH20 <h> OP_EQUALVERIFY OP_CHECKSIG
                let mut spk = Vec::with_capacity(25);
                spk.extend_from_slice(&[0x76, 0xa9, 0x14]);
                spk.extend_from_slice(h);
                spk.extend_from_slice(&[0x88, 0xac]);
                return Ok(spk);
            } else if ver == 0x05 || ver == 0xC4 {
                // P2SH: OP_HASH160 PUSH20 <h> OP_EQUAL
                let mut spk = Vec::with_capacity(23);
                spk.extend_from_slice(&[0xa9, 0x14]);
                spk.extend_from_slice(h);
                spk.push(0x87);
                return Ok(spk);
            }
        }
    }

    // Raw script hex fallback (e.g. P2PK)
    let stripped = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if stripped.len() >= 68 && stripped.len() % 2 == 0 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex::decode(stripped)
            .map_err(|e| PqcGuardError::ParseError(format!("Invalid script hex: {e}")));
    }

    let _ = Hrp::parse("bc");
    Err(PqcGuardError::ParseError(format!(
        "Cannot derive scriptPubKey from address: {address}"
    )))
}

fn parse_txid_display_hex(txid: &str) -> Result<[u8; 32], PqcGuardError> {
    let raw = hex::decode(txid.trim())
        .map_err(|e| PqcGuardError::ParseError(format!("Invalid txid hex: {e}")))?;
    raw.try_into()
        .map_err(|_| PqcGuardError::ParseError("txid must be exactly 32 bytes (64 hex chars)".into()))
}

/// Compute Bitcoin display txid (big-endian hex) from a raw serialized transaction (handles both
/// Legacy and SegWit BIP-144 witness transactions by stripping marker/flag/witness stack).
pub fn compute_btc_txid_display(raw_tx: &[u8]) -> Result<String, PqcGuardError> {
    if raw_tx.len() < 10 {
        return Err(PqcGuardError::ParseError("Raw transaction too short".into()));
    }
    let mut cursor = 0usize;
    let version = &raw_tx[0..4];
    cursor += 4;

    let is_segwit = raw_tx.get(cursor) == Some(&0x00) && raw_tx.get(cursor + 1) == Some(&0x01);
    if is_segwit {
        cursor += 2;
    }

    let in_start = cursor;
    let in_count = read_varint(raw_tx, &mut cursor)?;
    for _ in 0..in_count {
        cursor = cursor.checked_add(36).ok_or_else(|| PqcGuardError::ParseError("Overflow".into()))?;
        let script_len = read_varint(raw_tx, &mut cursor)? as usize;
        cursor = cursor.checked_add(script_len + 4).ok_or_else(|| PqcGuardError::ParseError("Overflow".into()))?;
        if cursor > raw_tx.len() {
            return Err(PqcGuardError::ParseError("Truncated raw tx input".into()));
        }
    }
    let out_count = read_varint(raw_tx, &mut cursor)?;
    for _ in 0..out_count {
        cursor = cursor.checked_add(8).ok_or_else(|| PqcGuardError::ParseError("Overflow".into()))?;
        let spk_len = read_varint(raw_tx, &mut cursor)? as usize;
        cursor = cursor.checked_add(spk_len).ok_or_else(|| PqcGuardError::ParseError("Overflow".into()))?;
        if cursor > raw_tx.len() {
            return Err(PqcGuardError::ParseError("Truncated raw tx output".into()));
        }
    }
    let body_end = cursor;

    if is_segwit {
        for _ in 0..in_count {
            let stack_items = read_varint(raw_tx, &mut cursor)?;
            for _ in 0..stack_items {
                let item_len = read_varint(raw_tx, &mut cursor)? as usize;
                cursor = cursor.checked_add(item_len).ok_or_else(|| PqcGuardError::ParseError("Overflow".into()))?;
                if cursor > raw_tx.len() {
                    return Err(PqcGuardError::ParseError("Truncated raw tx witness".into()));
                }
            }
        }
    }

    if cursor + 4 != raw_tx.len() {
        return Err(PqcGuardError::ParseError(
            "Malformed raw transaction trailing bytes".into(),
        ));
    }
    let locktime = &raw_tx[cursor..cursor + 4];

    // Reassemble non-witness serialization for txid hash
    let mut non_witness = Vec::with_capacity(4 + (body_end - in_start) + 4);
    non_witness.extend_from_slice(version);
    non_witness.extend_from_slice(&raw_tx[in_start..body_end]);
    non_witness.extend_from_slice(locktime);

    let first = Sha256::digest(&non_witness);
    let mut second: [u8; 32] = Sha256::digest(first).into();
    second.reverse();
    Ok(hex::encode(second))
}

fn parse_bip32_path_u32(path: &str) -> Result<Vec<u32>, PqcGuardError> {
    let mut out = Vec::new();
    for seg in path.trim().trim_start_matches('m').trim_start_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        let hardened = seg.ends_with('\'') || seg.ends_with('h') || seg.ends_with('H');
        let num_str = seg.trim_end_matches(|c| matches!(c, '\'' | 'h' | 'H'));
        let val: u32 = num_str
            .parse()
            .map_err(|_| PqcGuardError::ParseError(format!("Invalid BIP-32 path segment: {seg}")))?;
        out.push(if hardened { val | 0x8000_0000 } else { val });
    }
    Ok(out)
}

fn write_kv(buf: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    write_varint(buf, key.len() as u64);
    buf.extend_from_slice(key);
    write_varint(buf, val.len() as u64);
    buf.extend_from_slice(val);
}

fn write_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xFD {
        buf.push(n as u8);
    } else if n <= 0xFFFF {
        buf.push(0xFD);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xFFFF_FFFF {
        buf.push(0xFE);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xFF);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn read_varint(buf: &[u8], cursor: &mut usize) -> Result<u64, PqcGuardError> {
    if *cursor >= buf.len() {
        return Err(PqcGuardError::ParseError("Unexpected EOF reading varint".into()));
    }
    let b = buf[*cursor];
    *cursor += 1;
    match b {
        0..=0xFC => Ok(b as u64),
        0xFD => {
            if *cursor + 2 > buf.len() {
                return Err(PqcGuardError::ParseError("Truncated u16 varint".into()));
            }
            let v = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]) as u64;
            *cursor += 2;
            Ok(v)
        }
        0xFE => {
            if *cursor + 4 > buf.len() {
                return Err(PqcGuardError::ParseError("Truncated u32 varint".into()));
            }
            let v = u32::from_le_bytes(buf[*cursor..*cursor + 4].try_into().unwrap()) as u64;
            *cursor += 4;
            Ok(v)
        }
        0xFF => {
            if *cursor + 8 > buf.len() {
                return Err(PqcGuardError::ParseError("Truncated u64 varint".into()));
            }
            let v = u64::from_le_bytes(buf[*cursor..*cursor + 8].try_into().unwrap());
            *cursor += 8;
            Ok(v)
        }
    }
}
