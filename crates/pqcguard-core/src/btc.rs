use bech32::Hrp;

use crate::secret_guard::enforce_secret_guard;
use crate::types::{AddressAuditResult, AssetChain, AuditMode, PqcGuardError, RiskLevel};

const STATIC_BOUNDARY_NOTE: &str = "Static format analysis only: an offline check cannot observe blockchain spend history. Import a local wallet transaction CSV or UTXO JSON export to verify whether this address has ever spent funds.";
const SHORT_EXPOSURE_NOTE: &str = "Bitcoin mainnet currently has no active post-quantum signature soft fork. Unspent hash-locked outputs (P2WPKH/P2WSH) mitigate long-exposure quantum attacks, but remain subject to short-exposure risk during mempool confirmation when spending. Track BIP-360 (Pay-to-Merkle-Root / P2MR bc1z...) for future consensus upgrades.";

/// Analyze a Bitcoin address or raw scriptPubKey hex (e.g., legacy P2PK / Bare Multisig).
pub fn audit_btc_static(input: &str) -> Result<AddressAuditResult, PqcGuardError> {
    enforce_secret_guard(input, false)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PqcGuardError::InvalidInput("Empty input".into()));
    }

    // 1. Check raw Bitcoin scriptPubKey hex (P2PK / Bare Multisig)
    if let Some(script_res) = try_parse_raw_btc_script(trimmed) {
        return Ok(script_res);
    }

    // 2. Check Bech32 / Bech32m (SegWit v0, Taproot v1, BIP-360 P2MR v2 draft)
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        return parse_bech32_address(trimmed);
    }

    // 3. Check Base58Check (P2PKH / P2SH mainnet & testnet)
    parse_base58_address(trimmed)
}

/// Apply verified local history (whether the address has any outbound spend or reuse).
pub fn audit_btc_with_history(
    input: &str,
    has_spent: bool,
    has_remaining_balance: bool,
) -> Result<AddressAuditResult, PqcGuardError> {
    let mut res = audit_btc_static(input)?;
    res.audit_mode = AuditMode::HistoryVerified;
    res.history_verified = true;

    let exposed = res.pubkey_exposed_static || has_spent;
    res.pubkey_exposed_history = Some(exposed);

    if res.pubkey_exposed_static {
        res.risk_level = RiskLevel::Critical;
        res.honest_boundary =
            "History imported. This script type exposes its public key on-chain even before spending."
                .into();
    } else if has_spent && has_remaining_balance {
        res.risk_level = RiskLevel::Critical;
        res.rationale = format!(
            "Address has prior outbound spend history and still holds funds (address reuse). Public key was revealed in scriptSig/witness on first spend. ({})",
            res.address_type
        );
        res.recommendation =
            "Immediately sweep remaining UTXOs to a brand-new, never-spent P2WPKH or P2WSH address via offline cold-wallet PSBT.".into();
        res.honest_boundary =
            "Verified from locally imported transaction history; no network calls were made.".into();
    } else if has_spent {
        res.risk_level = RiskLevel::High;
        res.rationale = format!(
            "Address has prior outbound spend history (public key already revealed on-chain), though imported history indicates zero remaining balance. ({})",
            res.address_type
        );
        res.recommendation =
            "Do not receive any future funds to this address (permanently retire from reuse).".into();
        res.honest_boundary =
            "Verified from locally imported transaction history; confirm balance is truly zero in your local wallet.".into();
    } else {
        res.honest_boundary =
            "Locally imported history shows zero prior outbound spends for this address.".into();
    }

    Ok(res)
}

fn try_parse_raw_btc_script(input: &str) -> Option<AddressAuditResult> {
    let stripped = input.strip_prefix("0x").unwrap_or(input);
    // Must be even-length hex and longer than standard 40-char EVM address
    if stripped.len() < 68 || stripped.len() % 2 != 0 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(stripped).ok()?;

    // P2PK compressed: 0x21 (33 bytes) <02/03 + 32B> 0xac (OP_CHECKSIG) => 35 bytes
    if bytes.len() == 35 && bytes[0] == 0x21 && (bytes[1] == 0x02 || bytes[1] == 0x03) && bytes[34] == 0xac {
        return Some(AddressAuditResult {
            input: input.to_string(),
            normalized: stripped.to_ascii_lowercase(),
            chain: AssetChain::BitcoinMainnet,
            address_type: "P2PK (Compressed Raw Script)".into(),
            script_summary: "OP_PUSHBYTES_33 <33-byte compressed secp256k1 pubkey> OP_CHECKSIG".into(),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: true,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::Critical,
            rationale: "P2PK embeds the raw secp256k1 public key directly inside scriptPubKey. It is permanently exposed to long-exposure quantum attacks (Shor's algorithm) even if unspent.".into(),
            recommendation: "Sweep all P2PK UTXOs immediately to a fresh, never-spent P2WPKH or P2WSH address.".into(),
            honest_boundary: "Static script disassembly confirms direct public key exposure regardless of spend history.".into(),
            protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
        });
    }

    // P2PK uncompressed: 0x41 (65 bytes) <04 + 64B> 0xac (OP_CHECKSIG) => 67 bytes
    if bytes.len() == 67 && bytes[0] == 0x41 && bytes[1] == 0x04 && bytes[66] == 0xac {
        return Some(AddressAuditResult {
            input: input.to_string(),
            normalized: stripped.to_ascii_lowercase(),
            chain: AssetChain::BitcoinMainnet,
            address_type: "P2PK (Uncompressed Early-Era Raw Script)".into(),
            script_summary: "OP_PUSHBYTES_65 <65-byte uncompressed secp256k1 pubkey> OP_CHECKSIG".into(),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: true,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::Critical,
            rationale: "Early-era uncompressed P2PK script embeds the full 65-byte secp256k1 public key directly on-chain, placing it in the highest long-exposure quantum risk tier.".into(),
            recommendation: "Sweep all P2PK UTXOs immediately to a fresh, never-spent P2WPKH or P2WSH address using an offline cold-wallet PSBT (requires full non_witness_utxo raw prev-tx).".into(),
            honest_boundary: "Static script disassembly confirms direct public key exposure regardless of spend history.".into(),
            protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
        });
    }

    // Bare Multisig: OP_m (0x51..=0x60) [pubkey pushes...] OP_n (0x51..=0x60) OP_CHECKMULTISIG (0xae)
    if bytes.len() >= 38
        && (0x51..=0x60).contains(&bytes[0])
        && bytes[bytes.len() - 1] == 0xae
        && (0x51..=0x60).contains(&bytes[bytes.len() - 2])
    {
        let m = bytes[0] - 0x50;
        let n = bytes[bytes.len() - 2] - 0x50;
        if m <= n && verify_bare_multisig_pubkeys(&bytes[1..bytes.len() - 2], n as usize) {
            return Some(AddressAuditResult {
                input: input.to_string(),
                normalized: stripped.to_ascii_lowercase(),
                chain: AssetChain::BitcoinMainnet,
                address_type: format!("Bare Multisig ({m}-of-{n})"),
                script_summary: format!("OP_{m} <{n} raw secp256k1 pubkeys> OP_{n} OP_CHECKMULTISIG"),
                audit_mode: AuditMode::StaticOnly,
                history_verified: false,
                pubkey_exposed_static: true,
                pubkey_exposed_history: None,
                risk_level: RiskLevel::Critical,
                rationale: format!(
                    "Bare {m}-of-{n} multisig writes all {n} secp256k1 public keys directly in scriptPubKey without hashing."
                ),
                recommendation: "Migrate funds to a fresh P2WSH (256-bit SHA256 script hash) multisig wallet.".into(),
                honest_boundary: "Static script disassembly confirms all participant public keys are exposed on-chain.".into(),
                protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
            });
        }
    }

    None
}

fn verify_bare_multisig_pubkeys(mut slice: &[u8], expected_n: usize) -> bool {
    let mut count = 0usize;
    while !slice.is_empty() {
        let push_len = slice[0] as usize;
        if push_len != 33 && push_len != 65 {
            return false;
        }
        if slice.len() < 1 + push_len {
            return false;
        }
        let pk = &slice[1..1 + push_len];
        let valid_prefix = (push_len == 33 && (pk[0] == 0x02 || pk[0] == 0x03))
            || (push_len == 65 && pk[0] == 0x04);
        if !valid_prefix {
            return false;
        }
        slice = &slice[1 + push_len..];
        count += 1;
    }
    count == expected_n
}

fn parse_bech32_address(input: &str) -> Result<AddressAuditResult, PqcGuardError> {
    let (hrp, witness_ver, program) = bech32::segwit::decode(input)
        .map_err(|e| PqcGuardError::ParseError(format!("Invalid Bech32/Bech32m Bitcoin address: {e}")))?;

    let chain = classify_hrp(hrp)?;
    let ver = witness_ver.to_u8();
    let prog_len = program.len();

    match (ver, prog_len) {
        (0, 20) => Ok(AddressAuditResult {
            input: input.to_string(),
            normalized: input.to_ascii_lowercase(),
            chain,
            address_type: "P2WPKH (Native SegWit v0, 160-bit HASH160)".into(),
            script_summary: format!("OP_0 OP_PUSHBYTES_20 <{}>", hex::encode(&program)),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: false,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::LowLongExposure,
            rationale: "Unspent P2WPKH hides the secp256k1 public key behind RIPEMD160(SHA256(pubkey)). It is currently the standard single-sig best practice against long-exposure quantum attacks, provided the address is never reused.".into(),
            recommendation: "Keep funds in fresh, never-spent P2WPKH (or 256-bit P2WSH for maximum hash-collision margin). Never send funds back to any address that has ever made an outbound spend.".into(),
            honest_boundary: STATIC_BOUNDARY_NOTE.into(),
            protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
        }),
        (0, 32) => Ok(AddressAuditResult {
            input: input.to_string(),
            normalized: input.to_ascii_lowercase(),
            chain,
            address_type: "P2WSH (Native SegWit v0, 256-bit SHA256)".into(),
            script_summary: format!("OP_0 OP_PUSHBYTES_32 <{}>", hex::encode(&program)),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: false,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::LowLongExposure,
            rationale: "Unspent P2WSH commits to a 256-bit SHA256 witness script hash — providing stronger hash collision resistance than 160-bit P2SH/P2PKH while hiding all public keys until first spend.".into(),
            recommendation: "Strongest hash-protected output template currently active on Bitcoin mainnet. Strictly avoid address reuse after any spend.".into(),
            honest_boundary: STATIC_BOUNDARY_NOTE.into(),
            protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
        }),
        (1, 32) => Ok(AddressAuditResult {
            input: input.to_string(),
            normalized: input.to_ascii_lowercase(),
            chain,
            address_type: "P2TR (Taproot v1, 32-byte x-only pubkey)".into(),
            script_summary: format!("OP_1 OP_PUSHBYTES_32 <tweaked_xonly_pubkey:{}>", hex::encode(&program)),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: true,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::Critical,
            rationale: "Taproot (BIP-341) commits directly to a 32-byte tweaked secp256k1 x-only public key in the output script itself. Unlike P2WPKH, the public key is exposed on-chain immediately upon funding (long-exposure target), even for unspent cold storage.".into(),
            recommendation: "For long-term cold storage, migrate UTXOs out of P2TR to a fresh, never-spent P2WPKH or P2WSH address via offline PSBT, and monitor BIP-360 (P2MR bc1z...) for future quantum-resistant Taproot alternatives.".into(),
            honest_boundary: "Static format inspection is conclusive: P2TR exposes the tweaked public key even with zero prior spends.".into(),
            protocol_notes: vec![
                SHORT_EXPOSURE_NOTE.into(),
                "BIP-360 (Pay-to-Merkle-Root / P2MR) removes the Taproot key-path spend to prevent pre-spend pubkey exposure while preserving script trees.".into(),
            ],
        }),
        (2, 32) => Ok(AddressAuditResult {
            input: input.to_string(),
            normalized: input.to_ascii_lowercase(),
            chain,
            address_type: "Witness v2 / BIP-360 P2MR Draft (bc1z...)".into(),
            script_summary: format!("OP_2 OP_PUSHBYTES_32 <merkle_root:{}>", hex::encode(&program)),
            audit_mode: AuditMode::StaticOnly,
            history_verified: false,
            pubkey_exposed_static: false,
            pubkey_exposed_history: None,
            risk_level: RiskLevel::Conditional,
            rationale: "Witness version 2 (32-byte program, bc1z...) matches the BIP-360 Pay-to-Merkle-Root (P2MR) draft specification, which eliminates Taproot's exposed key-path pubkey.".into(),
            recommendation: "Verify mainnet soft-fork activation status before sending real funds; sending to an unactivated witness version on mainnet creates an anyone-can-spend output.".into(),
            honest_boundary: "BIP-360 is a proposed consensus upgrade; confirm wallet and node activation before production use.".into(),
            protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
        }),
        _ => Err(PqcGuardError::ParseError(format!(
            "Unsupported SegWit witness version {ver} with {prog_len}-byte program"
        ))),
    }
}

fn classify_hrp(hrp: Hrp) -> Result<AssetChain, PqcGuardError> {
    match hrp.as_str() {
        "bc" => Ok(AssetChain::BitcoinMainnet),
        "tb" => Ok(AssetChain::BitcoinTestnet),
        "bcrt" => Ok(AssetChain::BitcoinRegtest),
        other => Err(PqcGuardError::ParseError(format!(
            "Unrecognized Bitcoin Bech32 HRP: {other}"
        ))),
    }
}

fn parse_base58_address(input: &str) -> Result<AddressAuditResult, PqcGuardError> {
    let decoded = bs58::decode(input)
        .with_check(None)
        .into_vec()
        .map_err(|e| PqcGuardError::ParseError(format!("Invalid Base58Check Bitcoin address: {e}")))?;

    if decoded.len() != 21 {
        return Err(PqcGuardError::ParseError(format!(
            "Unexpected Base58Check payload length {} (expected 21)",
            decoded.len()
        )));
    }

    let version = decoded[0];
    let hash160 = &decoded[1..];

    match version {
        0x00 | 0x6F => {
            let chain = if version == 0x00 {
                AssetChain::BitcoinMainnet
            } else {
                AssetChain::BitcoinTestnet
            };
            Ok(AddressAuditResult {
                input: input.to_string(),
                normalized: input.to_string(),
                chain,
                address_type: "P2PKH (Legacy Base58, 160-bit HASH160)".into(),
                script_summary: format!(
                    "OP_DUP OP_HASH160 OP_PUSHBYTES_20 <{}> OP_EQUALVERIFY OP_CHECKSIG",
                    hex::encode(hash160)
                ),
                audit_mode: AuditMode::StaticOnly,
                history_verified: false,
                pubkey_exposed_static: false,
                pubkey_exposed_history: None,
                risk_level: RiskLevel::ModerateHashProtected,
                rationale: "Unspent P2PKH hides the public key behind 160-bit RIPEMD160(SHA256(pubkey)), but exposes the full public key in scriptSig on the first outbound spend and pays higher transaction fees than SegWit.".into(),
                recommendation: "Verify via local transaction history that this address has never spent funds. Prefer migrating active cold storage to fresh P2WPKH or 256-bit P2WSH.".into(),
                honest_boundary: STATIC_BOUNDARY_NOTE.into(),
                protocol_notes: vec![SHORT_EXPOSURE_NOTE.into()],
            })
        }
        0x05 | 0xC4 => {
            let chain = if version == 0x05 {
                AssetChain::BitcoinMainnet
            } else {
                AssetChain::BitcoinTestnet
            };
            Ok(AddressAuditResult {
                input: input.to_string(),
                normalized: input.to_string(),
                chain,
                address_type: "P2SH (Script Hash, 160-bit HASH160)".into(),
                script_summary: format!(
                    "OP_HASH160 OP_PUSHBYTES_20 <{}> OP_EQUAL",
                    hex::encode(hash160)
                ),
                audit_mode: AuditMode::StaticOnly,
                history_verified: false,
                pubkey_exposed_static: false,
                pubkey_exposed_history: None,
                risk_level: RiskLevel::ModerateHashProtected,
                rationale: "Unspent P2SH hashes the redeemScript with 160-bit HASH160 (RIPEMD160(SHA256)). Note: 160-bit P2SH has significantly weaker collision resistance (~80-bit classical / lower quantum margin) than 256-bit P2WSH, and reveals the underlying script/pubkeys upon first spend.".into(),
                recommendation: "Do not equate P2SH with P2WSH for high-value multisig. Verify zero prior spend via local history, and plan migration to native 256-bit P2WSH (bc1q... 62-char) or fresh P2WPKH.".into(),
                honest_boundary: STATIC_BOUNDARY_NOTE.into(),
                protocol_notes: vec![
                    SHORT_EXPOSURE_NOTE.into(),
                    "P2SH uses 160-bit HASH160; P2WSH uses 256-bit SHA256. High-value multisig cold storage should prefer P2WSH.".into(),
                ],
            })
        }
        other => Err(PqcGuardError::ParseError(format!(
            "Unsupported Base58Check version byte 0x{other:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_p2wpkh_mainnet_and_testnet() {
        let res = audit_btc_static("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(res.chain, AssetChain::BitcoinMainnet);
        assert_eq!(res.risk_level, RiskLevel::LowLongExposure);
        assert!(!res.pubkey_exposed_static);
        assert!(!res.history_verified);

        let tres = audit_btc_static("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap();
        assert_eq!(tres.chain, AssetChain::BitcoinTestnet);
        assert_eq!(tres.risk_level, RiskLevel::LowLongExposure);
    }

    #[test]
    fn classifies_p2wsh_256bit_stronger_than_p2sh_160bit() {
        let p2wsh = audit_btc_static(
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        )
        .unwrap();
        assert!(p2wsh.address_type.contains("P2WSH"));
        assert_eq!(p2wsh.risk_level, RiskLevel::LowLongExposure);

        let p2sh = audit_btc_static("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap();
        assert!(p2sh.address_type.contains("P2SH"));
        assert_eq!(p2sh.risk_level, RiskLevel::ModerateHashProtected);
        assert!(p2sh.rationale.contains("160-bit"));
    }

    #[test]
    fn classifies_p2tr_as_critical_static_exposure() {
        let res = audit_btc_static(
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        )
        .unwrap();
        assert!(res.address_type.contains("P2TR"));
        assert!(res.pubkey_exposed_static);
        assert_eq!(res.risk_level, RiskLevel::Critical);
        assert!(res.recommendation.contains("BIP-360"));
    }

    #[test]
    fn classifies_p2pkh_static_vs_reused_history() {
        let static_res = audit_btc_static("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        assert_eq!(static_res.risk_level, RiskLevel::ModerateHashProtected);
        assert!(!static_res.history_verified);

        let reused = audit_btc_with_history("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", true, true).unwrap();
        assert_eq!(reused.risk_level, RiskLevel::Critical);
        assert_eq!(reused.pubkey_exposed_history, Some(true));
        assert!(reused.history_verified);
    }

    #[test]
    fn classifies_raw_p2pk_uncompressed_and_compressed() {
        // Genesis block coinbase P2PK (uncompressed 65B pubkey + OP_CHECKSIG)
        let genesis_p2pk = "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac";
        let res = audit_btc_static(genesis_p2pk).unwrap();
        assert!(res.address_type.contains("P2PK"));
        assert!(res.pubkey_exposed_static);
        assert_eq!(res.risk_level, RiskLevel::Critical);

        // Compressed P2PK: 0x21 + 0x02 + 32 bytes + 0xac
        let compressed = format!("2102{}ac", "11".repeat(32));
        let cres = audit_btc_static(&compressed).unwrap();
        assert!(cres.address_type.contains("P2PK"));
        assert_eq!(cres.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn classifies_bare_multisig() {
        // 1-of-2 compressed bare multisig: 51 21 02<32B> 21 03<32B> 52 ae
        let msig = format!("512102{}2103{}52ae", "aa".repeat(32), "bb".repeat(32));
        let res = audit_btc_static(&msig).unwrap();
        assert!(res.address_type.contains("Bare Multisig (1-of-2)"));
        assert_eq!(res.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn classifies_bip360_p2mr_draft_witness_v2() {
        let hrp = Hrp::parse("bc").unwrap();
        let prog = [0x42u8; 32];
        let addr = bech32::segwit::encode(hrp, bech32::Fe32::Z, &prog).unwrap(); // Fe32::Z == 2
        assert!(addr.starts_with("bc1z"));
        let res = audit_btc_static(&addr).unwrap();
        assert!(res.address_type.contains("BIP-360"));
        assert_eq!(res.risk_level, RiskLevel::Conditional);
    }
}
