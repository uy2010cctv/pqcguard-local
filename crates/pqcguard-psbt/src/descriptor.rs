use serde::{Deserialize, Serialize};

use pqcguard_core::audit_address_auto;
use pqcguard_core::secret_guard::enforce_secret_guard;
use pqcguard_core::types::{PqcGuardError, RiskLevel};

use crate::bip32::{BtcNetwork, ScriptTemplate, WatchOnlyXpub};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedDescriptor {
    pub raw_input: String,
    pub template: ScriptTemplate,
    pub network: BtcNetwork,
    pub master_fingerprint_hex: Option<String>,
    pub origin_path: Option<String>,
    pub xpub_str: String,
    pub change_branch: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedAddressEntry {
    pub chain: u32, // 0 = receive, 1 = change
    pub index: u32,
    pub derivation_path: String,
    pub address: String,
    pub pubkey_hex: String,
    pub risk_level: RiskLevel,
    pub pubkey_exposed_static: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivationAuditReport {
    pub descriptor: ParsedDescriptor,
    pub receive_count: u32,
    pub change_count: u32,
    pub statically_exposed_count: usize,
    pub entries: Vec<DerivedAddressEntry>,
}

/// Parse either a bare `xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub` OR a standard Output Descriptor
/// such as `wpkh([d34db33f/84h/0h/0h]xpub.../0/*)` or `tr([fp/86'/0'/0']xpub.../<0;1>/*)#checksum`.
pub fn parse_watch_only_descriptor(input: &str) -> Result<(ParsedDescriptor, WatchOnlyXpub), PqcGuardError> {
    enforce_secret_guard(input, false)?;
    let trimmed = input.trim();
    // Strip optional `#checksum`
    let no_chk = trimmed.split('#').next().unwrap_or(trimmed).trim();

    let (explicit_template, inner) = if let Some(rest) = no_chk.strip_prefix("wpkh(").and_then(|s| s.strip_suffix(')')) {
        (Some(ScriptTemplate::P2wpkh), rest)
    } else if let Some(rest) = no_chk.strip_prefix("tr(").and_then(|s| s.strip_suffix(')')) {
        (Some(ScriptTemplate::P2tr), rest)
    } else if let Some(rest) = no_chk.strip_prefix("pkh(").and_then(|s| s.strip_suffix(')')) {
        (Some(ScriptTemplate::P2pkh), rest)
    } else if let Some(rest) = no_chk.strip_prefix("sh(wpkh(").and_then(|s| s.strip_suffix("))")) {
        (Some(ScriptTemplate::P2shP2wpkh), rest)
    } else {
        (None, no_chk)
    };

    let (master_fingerprint_hex, origin_path, key_part) = if inner.starts_with('[') {
        if let Some(end_bracket) = inner.find(']') {
            let origin = &inner[1..end_bracket];
            let after = &inner[end_bracket + 1..];
            let mut segs = origin.splitn(2, '/');
            let fp = segs.next().unwrap_or("").trim().to_ascii_lowercase();
            let path = segs.next().map(|p| format!("m/{}", p.replace('h', "'")));
            let fp_opt = if fp.len() == 8 && fp.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(fp)
            } else {
                None
            };
            (fp_opt, path, after)
        } else {
            return Err(PqcGuardError::ParseError(
                "Malformed origin bracket '[' without closing ']'".into(),
            ));
        }
    } else {
        (None, None, inner)
    };

    // Split key_part at first '/' to extract xpub and optional trailing `/0/*` or `/<0;1>/*`
    let mut parts = key_part.splitn(2, '/');
    let xpub_str = parts.next().unwrap_or("").trim();
    let suffix = parts.next().unwrap_or("");
    let change_branch = if suffix.starts_with("0/") {
        Some(0)
    } else if suffix.starts_with("1/") {
        Some(1)
    } else {
        None
    };

    let xpub = WatchOnlyXpub::parse(xpub_str)?;
    let template = explicit_template.unwrap_or(xpub.default_template);

    let parsed = ParsedDescriptor {
        raw_input: trimmed.to_string(),
        template,
        network: xpub.network,
        master_fingerprint_hex,
        origin_path,
        xpub_str: xpub_str.to_string(),
        change_branch,
    };
    Ok((parsed, xpub))
}

/// Derive receive (`0/0..receive_count`) and change (`1/0..change_count`) watch-only addresses
/// and classify their static quantum exposure risk.
pub fn derive_and_audit_watch_only(
    descriptor_or_xpub: &str,
    receive_count: u32,
    change_count: u32,
) -> Result<DerivationAuditReport, PqcGuardError> {
    if receive_count > 10_000 || change_count > 10_000 {
        return Err(PqcGuardError::InvalidInput(
            "Derivation count capped at 10,000 per chain to protect local memory".into(),
        ));
    }

    let (parsed, account_xpub) = parse_watch_only_descriptor(descriptor_or_xpub)?;
    let mut entries = Vec::with_capacity((receive_count + change_count) as usize);

    let origin_prefix = parsed
        .origin_path
        .clone()
        .unwrap_or_else(|| match parsed.template {
            ScriptTemplate::P2wpkh => "m/84'/0'/0'".into(),
            ScriptTemplate::P2tr => "m/86'/0'/0'".into(),
            ScriptTemplate::P2shP2wpkh => "m/49'/0'/0'".into(),
            ScriptTemplate::P2pkh => "m/44'/0'/0'".into(),
        });

    let derive_chain = |branch: u32, count: u32, out: &mut Vec<DerivedAddressEntry>| -> Result<(), PqcGuardError> {
        if count == 0 {
            return Ok(());
        }
        let branch_key = account_xpub.derive_child(branch)?;
        for idx in 0..count {
            let child = branch_key.derive_child(idx)?;
            let address = child.encode_address(parsed.template)?;
            let audit = audit_address_auto(&address)?;
            out.push(DerivedAddressEntry {
                chain: branch,
                index: idx,
                derivation_path: format!("{origin_prefix}/{branch}/{idx}"),
                address,
                pubkey_hex: hex::encode(child.pubkey_bytes),
                risk_level: audit.risk_level,
                pubkey_exposed_static: audit.pubkey_exposed_static,
            });
        }
        Ok(())
    };

    derive_chain(0, receive_count, &mut entries)?;
    derive_chain(1, change_count, &mut entries)?;

    let statically_exposed_count = entries.iter().filter(|e| e.pubkey_exposed_static).count();

    Ok(DerivationAuditReport {
        descriptor: parsed,
        receive_count,
        change_count,
        statically_exposed_count,
        entries,
    })
}
