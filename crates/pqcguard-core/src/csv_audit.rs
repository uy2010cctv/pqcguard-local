use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::btc::audit_btc_with_history;
use crate::evm::{audit_evm_with_history, parse_evm_address, EvmAccountKind};
use crate::secret_guard::enforce_secret_guard;
use crate::types::{AddressAuditResult, PqcGuardError, RiskLevel};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvWalletFormat {
    Sparrow,
    Electrum,
    BitcoinCore,
    TrezorSuite,
    Etherscan,
    LedgerLiveAccounting,
    GenericAuto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsvColumnMapping {
    pub address_col: Option<String>,
    pub from_col: Option<String>,
    pub to_col: Option<String>,
    pub amount_col: Option<String>,
    pub direction_col: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsvAuditSummary {
    pub detected_format: CsvWalletFormat,
    pub rows_parsed: usize,
    pub unique_addresses: usize,
    pub exposed_reused_count: usize,
    pub exposed_spent_count: usize,
    pub unspent_hash_protected_count: usize,
    pub warnings: Vec<String>,
    pub addresses: Vec<AddressAuditResult>,
}

#[derive(Default)]
struct AddrStats {
    in_count: u64,
    out_count: u64,
    net_amount: f64,
    is_evm: bool,
}

/// Offline transaction history CSV audit supporting Sparrow, Electrum, Bitcoin Core,
/// Trezor Suite, Etherscan, generic custom mappings, and explicit Ledger Live honesty detection.
pub fn audit_csv_history(
    csv_text: &str,
    custom_mapping: Option<&CsvColumnMapping>,
) -> Result<CsvAuditSummary, PqcGuardError> {
    enforce_secret_guard(csv_text, true)?;

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(csv_text.as_bytes());

    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| PqcGuardError::ParseError(format!("Invalid CSV header: {e}")))?
        .iter()
        .map(|h| h.trim().to_string())
        .collect();

    if headers.is_empty() {
        return Err(PqcGuardError::ParseError("CSV has no header row".into()));
    }

    let headers_lower: Vec<String> = headers.iter().map(|h| h.to_ascii_lowercase()).collect();
    let detected = detect_format(&headers_lower);
    let mut warnings = Vec::new();

    if detected == CsvWalletFormat::LedgerLiveAccounting {
        warnings.push(
            "Ledger Live accounting CSV detected: Ledger Live exports omit per-UTXO receive/change Bitcoin address breakdowns (LedgerHQ/ledger-live-desktop#3506). Account-level rows were parsed where addresses appear, but for exact Bitcoin UTXO exposure and PSBT generation, export from Sparrow Wallet, Electrum, or a watch-only xpub/Descriptor."
                .into(),
        );
    }

    let col_idx = |candidates: &[&str], custom: Option<&str>| -> Option<usize> {
        if let Some(name) = custom {
            let needle = name.trim().to_ascii_lowercase();
            if let Some(pos) = headers_lower.iter().position(|h| h == &needle) {
                return Some(pos);
            }
        }
        for c in candidates {
            if let Some(pos) = headers_lower.iter().position(|h| h == c || h.contains(c)) {
                return Some(pos);
            }
        }
        None
    };

    let from_i = col_idx(&["from", "sender", "source address"], custom_mapping.and_then(|m| m.from_col.as_deref()));
    let to_i = col_idx(&["to", "recipient", "destination address"], custom_mapping.and_then(|m| m.to_col.as_deref()));
    let addr_i = col_idx(
        &["address", "addresses", "account xpub", "receiving address"],
        custom_mapping.and_then(|m| m.address_col.as_deref()),
    );
    let amt_i = col_idx(
        &["value", "amount", "operation amount", "value_in", "net"],
        custom_mapping.and_then(|m| m.amount_col.as_deref()),
    );
    let dir_i = col_idx(
        &["type", "operation type", "category", "direction", "status"],
        custom_mapping.and_then(|m| m.direction_col.as_deref()),
    );

    let mut stats: BTreeMap<String, AddrStats> = BTreeMap::new();
    let mut rows_parsed = 0usize;

    for record in rdr.records().flatten() {
        rows_parsed += 1;

        // Pattern A: Etherscan / From+To dual-column ledger
        if let (Some(fi), Some(ti)) = (from_i, to_i) {
            let from_val = record.get(fi).unwrap_or("").trim();
            let to_val = record.get(ti).unwrap_or("").trim();
            let amount = amt_i
                .and_then(|i| record.get(i))
                .and_then(parse_float_amount)
                .unwrap_or(0.0);

            if is_candidate_address(from_val) {
                let entry = stats.entry(normalize_key(from_val)).or_default();
                entry.out_count += 1;
                entry.net_amount -= amount.abs();
                entry.is_evm = parse_evm_address(from_val).is_ok();
            }
            if is_candidate_address(to_val) {
                let entry = stats.entry(normalize_key(to_val)).or_default();
                entry.in_count += 1;
                entry.net_amount += amount.abs();
                entry.is_evm = parse_evm_address(to_val).is_ok();
            }
            continue;
        }

        // Pattern B: Single address column (Sparrow, Electrum, Bitcoin Core, Trezor, Generic)
        let raw_addr = addr_i.and_then(|i| record.get(i)).unwrap_or("").trim();
        let amount = amt_i
            .and_then(|i| record.get(i))
            .and_then(parse_float_amount)
            .unwrap_or(0.0);
        let dir_str = dir_i
            .and_then(|i| record.get(i))
            .unwrap_or("")
            .to_ascii_lowercase();

        // Sparrow/Electrum sometimes put multiple addresses separated by spaces or semicolons
        for token in raw_addr.split(|c: char| c.is_whitespace() || c == ';') {
            let candidate = token.trim();
            if !is_candidate_address(candidate) {
                continue;
            }
            let entry = stats.entry(normalize_key(candidate)).or_default();
            entry.is_evm = parse_evm_address(candidate).is_ok();

            let is_outbound = amount < 0.0
                || dir_str.contains("send")
                || dir_str.contains("sent")
                || dir_str.contains("out")
                || dir_str.contains("withdraw");
            if is_outbound {
                entry.out_count += 1;
                entry.net_amount -= amount.abs();
            } else {
                entry.in_count += 1;
                entry.net_amount += amount.abs();
            }
        }
    }

    if stats.is_empty() && detected != CsvWalletFormat::LedgerLiveAccounting {
        warnings.push(
            "No valid Bitcoin or EVM addresses were found in standard columns. Try providing explicit column names via custom column mapping."
                .into(),
        );
    }

    let mut addresses = Vec::new();
    let mut exposed_reused_count = 0usize;
    let mut exposed_spent_count = 0usize;
    let mut unspent_hash_protected_count = 0usize;

    for (addr, st) in stats {
        let res = if st.is_evm {
            audit_evm_with_history(&addr, EvmAccountKind::Eoa, st.out_count)
        } else {
            let has_spent = st.out_count > 0;
            // Reused if it spent AND still received more / holds positive net balance
            let has_remaining = st.net_amount > 1e-12 || (has_spent && st.in_count > st.out_count);
            audit_btc_with_history(&addr, has_spent, has_remaining)
        };

        if let Ok(item) = res {
            match item.risk_level {
                RiskLevel::Critical => {
                    if st.out_count > 0 && (st.net_amount > 1e-12 || st.in_count > st.out_count) {
                        exposed_reused_count += 1;
                    } else {
                        exposed_spent_count += 1;
                    }
                }
                RiskLevel::High => exposed_spent_count += 1,
                RiskLevel::LowLongExposure | RiskLevel::ModerateHashProtected => {
                    unspent_hash_protected_count += 1;
                }
                _ => {}
            }
            addresses.push(item);
        }
    }

    Ok(CsvAuditSummary {
        detected_format: detected,
        rows_parsed,
        unique_addresses: addresses.len(),
        exposed_reused_count,
        exposed_spent_count,
        unspent_hash_protected_count,
        warnings,
        addresses,
    })
}

fn detect_format(headers_lower: &[String]) -> CsvWalletFormat {
    let has = |needle: &str| headers_lower.iter().any(|h| h == needle || h.contains(needle));
    if has("operation date") && has("currency ticker") && has("operation type") {
        return CsvWalletFormat::LedgerLiveAccounting;
    }
    if has("txhash") && has("from") && has("to") {
        return CsvWalletFormat::Etherscan;
    }
    if has("date (utc)") && has("value") && has("balance") && has("txid") {
        return CsvWalletFormat::Sparrow;
    }
    if has("transaction_hash") && has("confirmations") {
        return CsvWalletFormat::Electrum;
    }
    if has("confirmed") && has("type") && has("address") && has("id") {
        return CsvWalletFormat::BitcoinCore;
    }
    if has("timestamp") && has("transaction id") && has("total") {
        return CsvWalletFormat::TrezorSuite;
    }
    CsvWalletFormat::GenericAuto
}

fn parse_float_amount(raw: &str) -> Option<f64> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+'))
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        cleaned.parse::<f64>().ok()
    }
}

fn is_candidate_address(s: &str) -> bool {
    if s.len() < 26 || s.len() > 90 {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("0x") && s.len() == 42 {
        return parse_evm_address(s).is_ok();
    }
    lower.starts_with("bc1")
        || lower.starts_with("tb1")
        || lower.starts_with("bcrt1")
        || s.starts_with('1')
        || s.starts_with('3')
        || s.starts_with('m')
        || s.starts_with('n')
        || s.starts_with('2')
}

fn normalize_key(s: &str) -> String {
    if let Ok((checksummed, _)) = parse_evm_address(s) {
        return checksummed;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        lower
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_btc_reused_address_with_remaining_balance() {
        let csv = "\
Date (UTC),Label,Value,Balance,Fee,Txid,Address
2025-01-01,Deposit,1.50,1.50,0,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
2025-02-01,Spend,-0.50,1.00,0.0001,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
2025-03-01,Fresh Cold,2.00,2.00,0,cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3
";
        let summary = audit_csv_history(csv, None).unwrap();
        assert_eq!(summary.detected_format, CsvWalletFormat::Sparrow);
        assert_eq!(summary.unique_addresses, 2);
        assert_eq!(summary.exposed_reused_count, 1);
        assert_eq!(summary.unspent_hash_protected_count, 1);
    }

    #[test]
    fn detects_etherscan_spent_eoa_vs_receive_only_eoa() {
        let csv = "\
Txhash,Blockno,UnixTimestamp,DateTime,From,To,Value_IN(ETH),Value_OUT(ETH)
0x1111,100,1700000000,2026-01-01,0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045,0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed,1.5,0
";
        let summary = audit_csv_history(csv, None).unwrap();
        assert_eq!(summary.detected_format, CsvWalletFormat::Etherscan);
        assert_eq!(summary.unique_addresses, 2);
        let sender = summary
            .addresses
            .iter()
            .find(|a| a.normalized == "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")
            .unwrap();
        assert_eq!(sender.risk_level, RiskLevel::Critical);
        let receiver = summary
            .addresses
            .iter()
            .find(|a| a.normalized == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
            .unwrap();
        assert_eq!(receiver.risk_level, RiskLevel::LowLongExposure);
    }

    #[test]
    fn ledger_live_csv_triggers_honest_limitation_warning() {
        let csv = "\
Operation Date,Currency Ticker,Operation Type,Operation Amount,Operation Fees,Operation Hash,Account Name,Account xpub
2026-01-01T00:00:00Z,BTC,IN,0.5,0.0001,aaaa,Bitcoin 1,zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs
";
        let summary = audit_csv_history(csv, None).unwrap();
        assert_eq!(summary.detected_format, CsvWalletFormat::LedgerLiveAccounting);
        assert!(!summary.warnings.is_empty());
        assert!(summary.warnings[0].contains("omit per-UTXO"));
    }
}
