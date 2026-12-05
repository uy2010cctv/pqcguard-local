pub mod btc;
pub mod cbom_export;
pub mod crypto_audit;
pub mod csv_audit;
pub mod evm;
pub mod license;
pub mod report;
pub mod secret_guard;
pub mod types;

use crate::btc::audit_btc_static;
use crate::evm::audit_evm_static;
use crate::secret_guard::enforce_secret_guard;
use crate::types::{AddressAuditResult, BatchAddressReport, PqcGuardError, RiskLevel};

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Automatically detect whether an input is an EVM address, Bitcoin address, or raw Bitcoin scriptPubKey
/// and return an honest static quantum-exposure audit.
pub fn audit_address_auto(input: &str) -> Result<AddressAuditResult, PqcGuardError> {
    enforce_secret_guard(input, false)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PqcGuardError::InvalidInput("Input is empty".into()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("0x") && trimmed.len() == 42 {
        return audit_evm_static(trimmed);
    }
    audit_btc_static(trimmed)
}

/// Audit a newline- or comma-separated batch of public addresses.
pub fn audit_address_batch(raw_batch: &str) -> Result<BatchAddressReport, PqcGuardError> {
    enforce_secret_guard(raw_batch, false)?;
    let mut results = Vec::new();
    for line in raw_batch.lines() {
        for token in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let trimmed = token.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            results.push(audit_address_auto(trimmed)?);
        }
    }
    if results.is_empty() {
        return Err(PqcGuardError::InvalidInput(
            "No addresses found in batch input".into(),
        ));
    }

    let critical_count = results
        .iter()
        .filter(|r| r.risk_level == RiskLevel::Critical)
        .count();
    let high_count = results
        .iter()
        .filter(|r| r.risk_level == RiskLevel::High)
        .count();
    let low_or_ready_count = results
        .iter()
        .filter(|r| {
            matches!(
                r.risk_level,
                RiskLevel::LowLongExposure | RiskLevel::PqcReady
            )
        })
        .count();
    let review_count = results.len() - critical_count - high_count - low_or_ready_count;

    Ok(BatchAddressReport {
        total: results.len(),
        critical_count,
        high_count,
        review_count,
        low_or_ready_count,
        results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_audit_handles_mixed_btc_and_evm() {
        let batch = "\
bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr
0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045
";
        let report = audit_address_batch(batch).unwrap();
        assert_eq!(report.total, 3);
        assert_eq!(report.critical_count, 1);
        assert_eq!(report.low_or_ready_count, 1);
        assert_eq!(report.review_count, 1);
    }
}
