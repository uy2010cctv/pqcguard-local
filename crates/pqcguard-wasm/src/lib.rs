use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use pqcguard_core::cbom_export::{to_cyclonedx_1_7, to_sarif_2_1_0};
use pqcguard_core::crypto_audit::{
    audit_config_text, audit_openssh_pubkeys, audit_openssl_sclient_transcript, audit_x509_bytes,
};
use pqcguard_core::csv_audit::audit_csv_history;
use pqcguard_core::license::{verify_license, LicenseTier, VerifiedLicense};
use pqcguard_core::report::{render_html_report, ReportOptions};
use pqcguard_core::secret_guard::inspect_for_secrets;
use pqcguard_core::types::{AddressAuditResult, CryptoFinding, PqcGuardError};
use pqcguard_core::{audit_address_auto, audit_address_batch, ENGINE_VERSION};
use pqcguard_psbt::descriptor::derive_and_audit_watch_only;
use pqcguard_psbt::psbt::{build_migration_psbt, PsbtMigrationRequest};

fn ok_json<T: serde::Serialize>(data: T) -> String {
    serde_json::to_string(&json!({ "ok": true, "data": data }))
        .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"Serialization error: {e}\"}}"))
}

fn err_json(err: PqcGuardError) -> String {
    match err {
        PqcGuardError::SecretDetected {
            secret_kind,
            detail,
            platform_boundary_note,
        } => serde_json::to_string(&json!({
            "ok": false,
            "secret_guard": true,
            "secret_kind": secret_kind,
            "error": detail,
            "platform_boundary_note": platform_boundary_note
        }))
        .unwrap(),
        other => serde_json::to_string(&json!({
            "ok": false,
            "secret_guard": false,
            "error": other.to_string()
        }))
        .unwrap(),
    }
}

fn resolve_license(token: Option<String>) -> Option<VerifiedLicense> {
    token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .and_then(|t| verify_license(t).ok())
}

#[wasm_bindgen]
pub fn engine_version() -> String {
    ENGINE_VERSION.to_string()
}

#[wasm_bindgen]
pub fn check_secrets_json(input: &str, allow_txid_hex: bool) -> String {
    ok_json(inspect_for_secrets(input, allow_txid_hex))
}

#[wasm_bindgen]
pub fn verify_license_json(token: &str) -> String {
    match verify_license(token) {
        Ok(lic) => ok_json(lic),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_address_json(input: &str) -> String {
    match audit_address_auto(input) {
        Ok(res) => ok_json(res),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_batch_json(raw_batch: &str, license_token: Option<String>) -> String {
    let lic = resolve_license(license_token);
    let is_pro = lic.as_ref().map(|l| l.tier.unlocks_pro()).unwrap_or(false);
    match audit_address_batch(raw_batch) {
        Ok(mut report) => {
            let mut gated = false;
            if !is_pro && report.results.len() > 1 {
                gated = true;
                report.results.truncate(1);
            }
            ok_json(json!({
                "tier_gated": gated,
                "free_limit": 1,
                "report": report
            }))
        }
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_csv_json(csv_text: &str, license_token: Option<String>) -> String {
    let lic = resolve_license(license_token);
    let is_pro = lic.as_ref().map(|l| l.tier.unlocks_pro()).unwrap_or(false);
    match audit_csv_history(csv_text, None) {
        Ok(mut summary) => {
            let mut gated = false;
            if !is_pro && summary.addresses.len() > 3 {
                gated = true;
                summary.addresses.truncate(3);
                summary.warnings.push(
                    "Free tier displays first 3 addresses from CSV history. Activate a $9.9 Lifetime Pro offline license to unlock unlimited CSV history auditing.".into(),
                );
            }
            ok_json(json!({
                "tier_gated": gated,
                "summary": summary
            }))
        }
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_cert_bytes_json(source: &str, bytes: &[u8]) -> String {
    match audit_x509_bytes(source, bytes) {
        Ok(findings) => ok_json(findings),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_openssh_json(source: &str, content: &str) -> String {
    match audit_openssh_pubkeys(source, content) {
        Ok(findings) => ok_json(findings),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_config_json(source: &str, content: &str) -> String {
    match audit_config_text(source, content) {
        Ok(findings) => ok_json(findings),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn audit_tls_transcript_json(source: &str, transcript: &str) -> String {
    match audit_openssl_sclient_transcript(source, transcript) {
        Ok(findings) => ok_json(findings),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn derive_watch_only_json(
    descriptor_or_xpub: &str,
    receive_count: u32,
    change_count: u32,
    license_token: Option<String>,
) -> String {
    let lic = resolve_license(license_token);
    let is_pro = lic.as_ref().map(|l| l.tier.unlocks_pro()).unwrap_or(false);
    let capped_recv = if is_pro { receive_count } else { receive_count.min(5) };
    let capped_chg = if is_pro { change_count } else { change_count.min(2) };
    match derive_and_audit_watch_only(descriptor_or_xpub, capped_recv, capped_chg) {
        Ok(report) => ok_json(json!({
            "tier_gated": !is_pro && (receive_count > 5 || change_count > 2),
            "report": report
        })),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn build_psbt_json(request_json: &str, license_token: Option<String>) -> String {
    let lic = resolve_license(license_token);
    let is_pro = lic.as_ref().map(|l| l.tier.unlocks_pro()).unwrap_or(false);
    if !is_pro {
        return err_json(PqcGuardError::LicenseError(
            "Offline BIP-174 PSBT migration planning requires a Pro ($9.9) or Studio ($29.9) offline Ed25519 license key.".into(),
        ));
    }
    let req: PsbtMigrationRequest = match serde_json::from_str(request_json) {
        Ok(r) => r,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("Invalid PSBT request JSON: {e}"))),
    };
    match build_migration_psbt(&req) {
        Ok(out) => ok_json(out),
        Err(e) => err_json(e),
    }
}

#[wasm_bindgen]
pub fn export_cyclonedx_json(target_label: &str, findings_json: &str, timestamp_utc: &str) -> String {
    let findings: Vec<CryptoFinding> = match serde_json::from_str(findings_json) {
        Ok(f) => f,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("Invalid findings JSON: {e}"))),
    };
    let doc: Value = to_cyclonedx_1_7(target_label, &findings, timestamp_utc);
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

#[wasm_bindgen]
pub fn export_sarif_json(findings_json: &str) -> String {
    let findings: Vec<CryptoFinding> = match serde_json::from_str(findings_json) {
        Ok(f) => f,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("Invalid findings JSON: {e}"))),
    };
    let doc: Value = to_sarif_2_1_0(&findings);
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

#[wasm_bindgen]
pub fn render_html_report_str(
    addresses_json: &str,
    findings_json: &str,
    title: &str,
    timestamp_utc: &str,
    auditor_org: Option<String>,
    license_token: Option<String>,
) -> String {
    let addresses: Vec<AddressAuditResult> = serde_json::from_str(addresses_json).unwrap_or_default();
    let findings: Vec<CryptoFinding> = serde_json::from_str(findings_json).unwrap_or_default();
    let lic = resolve_license(license_token);
    let org = match (&lic, auditor_org) {
        (Some(l), Some(custom)) if l.tier == LicenseTier::Studio && !custom.trim().is_empty() => Some(custom),
        (Some(l), _) => l.org.clone(),
        _ => None,
    };
    render_html_report(
        &addresses,
        &findings,
        &ReportOptions {
            title: title.to_string(),
            generated_at_utc: timestamp_utc.to_string(),
            auditor_org: org,
            license: lic,
        },
    )
}
