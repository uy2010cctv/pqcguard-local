use serde::{Deserialize, Serialize};

/// Four-tier post-quantum risk classification aligned with the 2026-12-02 NSA/CISA advisory
/// (prioritizing non-CNSA 256-bit ECC alongside classically broken primitives, while distinguishing
/// CNSA 1.0 transition buffers such as RSA-3072/4096 and P-384/P-521).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    PqcReady,
    LowLongExposure,
    TransitionBuffer,
    ModerateHashProtected,
    Conditional,
    HistoryRequired,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_badge(&self) -> &'static str {
        match self {
            RiskLevel::PqcReady => "PQC-READY",
            RiskLevel::LowLongExposure => "LOW (HASH-PROTECTED)",
            RiskLevel::TransitionBuffer => "TRANSITION (CNSA 1.0 BUFFER)",
            RiskLevel::ModerateHashProtected => "MODERATE (160-BIT HASH)",
            RiskLevel::Conditional => "CONDITIONAL",
            RiskLevel::HistoryRequired => "HISTORY REQUIRED",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }

    pub fn is_high_or_critical(&self) -> bool {
        matches!(self, RiskLevel::High | RiskLevel::Critical)
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            RiskLevel::PqcReady | RiskLevel::LowLongExposure => "badge-ok",
            RiskLevel::TransitionBuffer
            | RiskLevel::ModerateHashProtected
            | RiskLevel::Conditional
            | RiskLevel::HistoryRequired => "badge-warn",
            RiskLevel::High | RiskLevel::Critical => "badge-crit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    StaticOnly,
    HistoryVerified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetChain {
    BitcoinMainnet,
    BitcoinTestnet,
    BitcoinRegtest,
    Evm,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressAuditResult {
    pub input: String,
    pub normalized: String,
    pub chain: AssetChain,
    pub address_type: String,
    pub script_summary: String,
    pub audit_mode: AuditMode,
    pub history_verified: bool,
    pub pubkey_exposed_static: bool,
    pub pubkey_exposed_history: Option<bool>,
    pub risk_level: RiskLevel,
    pub rationale: String,
    pub recommendation: String,
    pub honest_boundary: String,
    pub protocol_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchAddressReport {
    pub total: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub review_count: usize,
    pub low_or_ready_count: usize,
    pub results: Vec<AddressAuditResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoAssetKind {
    X509Certificate,
    OpenSshPublicKey,
    TlsTranscript,
    ConfigDirective,
    RuntimeVersion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoFinding {
    pub id: String,
    pub kind: CryptoAssetKind,
    pub source: String,
    pub subject: String,
    pub algorithm: String,
    pub oid: Option<String>,
    pub key_bits: Option<u32>,
    pub risk_level: RiskLevel,
    pub nsa_dec2_category: String,
    pub rationale: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGuardAlert {
    pub triggered: bool,
    pub secret_kind: String,
    pub detail: String,
    pub platform_boundary_note: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PqcGuardError {
    #[error("SECRET_GUARD_TRIGGERED ({secret_kind}): {detail}")]
    SecretDetected {
        secret_kind: String,
        detail: String,
        platform_boundary_note: String,
    },
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Parse error: {0}")]
    ParseError(String),
    #[error("License error: {0}")]
    LicenseError(String),
}
