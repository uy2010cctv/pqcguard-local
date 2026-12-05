use tiny_keccak::{Hasher, Keccak};

use crate::secret_guard::enforce_secret_guard;
use crate::types::{AddressAuditResult, AssetChain, AuditMode, PqcGuardError, RiskLevel};

const EVM_ROADMAP_NOTE: &str = "Ethereum post-quantum account migration tracks the Hegota upgrade and EIP-8141 native account abstraction / PQC signature verification. Note: EIP-7702 retains the underlying EOA secp256k1 key authority and reveals the EOA public key when signing an authorization tuple — EIP-7702 alone does not make an EOA quantum-resistant.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvmAccountKind {
    UnknownStatic,
    Eoa,
    ContractOrSafe,
}

/// Compute standard EIP-55 checksummed hex address from 20 raw bytes.
pub fn to_eip55_checksum(addr_hex_lower: &str) -> String {
    let mut keccak = Keccak::v256();
    keccak.update(addr_hex_lower.as_bytes());
    let mut hash = [0u8; 32];
    keccak.finalize(&mut hash);
    let hash_hex = hex::encode(hash);

    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, hch) in addr_hex_lower.chars().zip(hash_hex.chars()) {
        if ch.is_ascii_alphabetic() && hch >= '8' {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Validate an EVM address (`0x` + 40 hex chars). Returns `(checksummed, checksum_valid_or_uncased)`.
pub fn parse_evm_address(input: &str) -> Result<(String, bool), PqcGuardError> {
    let trimmed = input.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| PqcGuardError::ParseError("EVM address must start with 0x".into()))?;
    if body.len() != 40 || !body.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PqcGuardError::ParseError(
            "EVM address must be 0x followed by 40 hex characters".into(),
        ));
    }
    let lower = body.to_ascii_lowercase();
    let checksummed = to_eip55_checksum(&lower);
    let is_all_lower = body == lower;
    let is_all_upper = body == body.to_ascii_uppercase();
    let checksum_ok = is_all_lower || is_all_upper || trimmed == checksummed;
    Ok((checksummed, checksum_ok))
}

/// Static offline EVM address audit (cannot know nonce or contract bytecode offline).
pub fn audit_evm_static(input: &str) -> Result<AddressAuditResult, PqcGuardError> {
    enforce_secret_guard(input, false)?;
    let (checksummed, checksum_ok) = parse_evm_address(input)?;
    let mut notes = vec![EVM_ROADMAP_NOTE.to_string()];
    if !checksum_ok {
        notes.push(format!(
            "EIP-55 mixed-case checksum mismatch. Canonical checksummed form is {checksummed}."
        ));
    }
    Ok(AddressAuditResult {
        input: input.trim().to_string(),
        normalized: checksummed,
        chain: AssetChain::Evm,
        address_type: "EVM Address (EOA or Smart Contract — Unverified Offline)".into(),
        script_summary: "Keccak-256(uncompressed_secp256k1_pubkey)[12..32] (if EOA)".into(),
        audit_mode: AuditMode::StaticOnly,
        history_verified: false,
        pubkey_exposed_static: false,
        pubkey_exposed_history: None,
        risk_level: RiskLevel::HistoryRequired,
        rationale: "An EVM address is the last 20 bytes of Keccak-256(pubkey) for an EOA, so its public key is hidden while nonce == 0. However, ANY single outbound transaction (nonce >= 1) publishes an ECDSA (v, r, s) signature from which the secp256k1 public key is mathematically recoverable.".into(),
        recommendation: "Import your local Etherscan/explorer transaction CSV to verify whether outbound_tx_count == 0. If this address has ever sent a transaction, rotate long-term cold storage to a fresh receive-only EOA (nonce == 0) or audited multisig.".into(),
        honest_boundary: "Static offline analysis cannot distinguish an unspent EOA (nonce 0), a spent EOA (nonce >= 1), or a smart contract (e.g., Safe) without local history export.".into(),
        protocol_notes: notes,
    })
}

/// History-aware EVM audit (using locally exported Etherscan CSV or known account metadata).
pub fn audit_evm_with_history(
    input: &str,
    account_kind: EvmAccountKind,
    outbound_tx_count: u64,
) -> Result<AddressAuditResult, PqcGuardError> {
    let mut res = audit_evm_static(input)?;
    res.audit_mode = AuditMode::HistoryVerified;
    res.history_verified = true;

    match account_kind {
        EvmAccountKind::ContractOrSafe => {
            res.address_type = "EVM Smart Contract / Multisig (e.g., Safe)".into();
            res.pubkey_exposed_history = Some(false);
            res.risk_level = RiskLevel::Conditional;
            res.rationale = "Smart contract accounts do not hold a single secp256k1 private key directly; their quantum exposure depends on every Owner/Signer EOA that has signed transactions or EIP-712/ECDSA messages.".into();
            res.recommendation = "Audit every Owner EOA's spend history individually, rotate any spent owner keys to fresh cold-storage signers when upgrading, and track Ethereum Hegota + EIP-8141 for native post-quantum signature validators.".into();
            res.honest_boundary = "Contract classification supplied locally; verify each owner EOA independently.".into();
        }
        EvmAccountKind::Eoa | EvmAccountKind::UnknownStatic => {
            if outbound_tx_count >= 1 {
                res.address_type = format!("EVM EOA (Spent: {outbound_tx_count} outbound tx)");
                res.pubkey_exposed_history = Some(true);
                res.risk_level = RiskLevel::Critical;
                res.rationale = format!(
                    "Imported local history shows {outbound_tx_count} outbound transaction(s) (nonce >= 1). Every signed Ethereum transaction allows exact mathematical recovery of the secp256k1 public key via ecrecover."
                );
                res.recommendation = "Migrate long-term cold holdings to a brand-new, never-spent EOA (nonce == 0, receive-only) or a multisig wallet with a clear upgrade path to Hegota/EIP-8141 post-quantum validators.".into();
                res.honest_boundary = "Verified from locally imported transaction history; zero network calls made.".into();
            } else {
                res.address_type = "EVM EOA (Unspent: 0 outbound tx in imported CSV)".into();
                res.pubkey_exposed_history = Some(false);
                res.risk_level = RiskLevel::LowLongExposure;
                res.rationale = "Imported local history shows zero outbound transactions (nonce == 0), meaning no ECDSA signature has revealed the secp256k1 public key on-chain.".into();
                res.recommendation = "Keep this cold-storage EOA receive-only (do not sign outbound transactions or EIP-7702 delegations until ready to sweep fully).".into();
                res.honest_boundary = "Verified against locally imported history only; ensure CSV covers all EVM chains (mainnet + L2s) where this address may have transacted.".into();
            }
        }
    }

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_checksum_matches_official_vector() {
        let lower = "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        assert_eq!(
            to_eip55_checksum(lower),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
        let (_, ok) = parse_evm_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        assert!(ok);
        let (_, bad) = parse_evm_address("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        assert!(!bad);
    }

    #[test]
    fn evm_static_requires_history_and_clarifies_eip7702() {
        let res = audit_evm_static("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045").unwrap();
        assert_eq!(res.risk_level, RiskLevel::HistoryRequired);
        assert!(!res.history_verified);
        assert!(res.protocol_notes.iter().any(|n| n.contains("EIP-8141") && n.contains("EIP-7702")));
    }

    #[test]
    fn evm_spent_eoa_is_critical_unspent_is_low() {
        let spent = audit_evm_with_history(
            "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
            EvmAccountKind::Eoa,
            3,
        )
        .unwrap();
        assert_eq!(spent.risk_level, RiskLevel::Critical);
        assert_eq!(spent.pubkey_exposed_history, Some(true));

        let unspent = audit_evm_with_history(
            "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
            EvmAccountKind::Eoa,
            0,
        )
        .unwrap();
        assert_eq!(unspent.risk_level, RiskLevel::LowLongExposure);
        assert_eq!(unspent.pubkey_exposed_history, Some(false));
    }

    #[test]
    fn evm_contract_safe_is_conditional() {
        let safe = audit_evm_with_history(
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            EvmAccountKind::ContractOrSafe,
            0,
        )
        .unwrap();
        assert_eq!(safe.risk_level, RiskLevel::Conditional);
    }
}
