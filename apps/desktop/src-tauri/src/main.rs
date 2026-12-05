#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;

use pqcguard_cbom::scan_directory;
use pqcguard_core::audit_address_batch;
use pqcguard_core::cbom_export::{to_cyclonedx_1_7, to_sarif_2_1_0};
use pqcguard_core::crypto_audit::{
    audit_config_text, audit_openssh_pubkeys, audit_openssl_sclient_transcript, audit_x509_bytes,
};
use pqcguard_core::csv_audit::audit_csv_history;
use pqcguard_core::license::{verify_license, LicenseTier, VerifiedLicense};
use pqcguard_core::report::{render_html_report, ReportOptions};
use pqcguard_core::secret_guard::inspect_for_secrets;
use pqcguard_core::types::{AddressAuditResult, CryptoFinding, PqcGuardError};
use pqcguard_core::ENGINE_VERSION;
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

fn license_file_path() -> Option<PathBuf> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    Some(Path::new(&home).join(".config").join("pqcguard").join("license.key"))
}

#[tauri::command]
fn engine_version() -> String {
    ENGINE_VERSION.to_string()
}

#[tauri::command]
fn load_saved_license_token() -> String {
    license_file_path()
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[tauri::command]
fn save_license_token(token: String) -> Result<(), String> {
    let path = license_file_path().ok_or_else(|| "Unable to locate HOME directory".to_string())?;
    if token.trim().is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    verify_license(&token).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, token.trim()).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_license_cmd(token: String) -> String {
    match verify_license(&token) {
        Ok(lic) => ok_json(lic),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn check_secrets_cmd(input: String, allow_txid_hex: bool) -> String {
    ok_json(inspect_for_secrets(&input, allow_txid_hex))
}

#[tauri::command]
fn audit_batch_cmd(raw_batch: String, license_token: Option<String>) -> String {
    let is_pro = resolve_license(license_token)
        .map(|l| l.tier.unlocks_pro())
        .unwrap_or(false);
    match audit_address_batch(&raw_batch) {
        Ok(mut report) => {
            let mut gated = false;
            if !is_pro && report.results.len() > 1 {
                gated = true;
                report.results.truncate(1);
            }
            ok_json(json!({ "tier_gated": gated, "free_limit": 1, "report": report }))
        }
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn audit_csv_cmd(csv_text: String, license_token: Option<String>) -> String {
    let is_pro = resolve_license(license_token)
        .map(|l| l.tier.unlocks_pro())
        .unwrap_or(false);
    match audit_csv_history(&csv_text, None) {
        Ok(mut summary) => {
            let mut gated = false;
            if !is_pro && summary.addresses.len() > 3 {
                gated = true;
                summary.addresses.truncate(3);
                summary.warnings.push(
                    "Free tier displays first 3 addresses from CSV history. Activate a $9.9 Pro offline license to unlock full CSV history auditing.".into(),
                );
            }
            ok_json(json!({ "tier_gated": gated, "summary": summary }))
        }
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn audit_cert_bytes_cmd(source: String, bytes: Vec<u8>) -> String {
    match audit_x509_bytes(&source, &bytes) {
        Ok(f) => ok_json(f),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn audit_openssh_cmd(source: String, content: String) -> String {
    match audit_openssh_pubkeys(&source, &content) {
        Ok(f) => ok_json(f),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn audit_config_cmd(source: String, content: String) -> String {
    match audit_config_text(&source, &content) {
        Ok(f) => ok_json(f),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn audit_tls_transcript_cmd(source: String, transcript: String) -> String {
    match audit_openssl_sclient_transcript(&source, &transcript) {
        Ok(f) => ok_json(f),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn derive_watch_only_cmd(
    descriptor_or_xpub: String,
    receive_count: u32,
    change_count: u32,
    license_token: Option<String>,
) -> String {
    let is_pro = resolve_license(license_token)
        .map(|l| l.tier.unlocks_pro())
        .unwrap_or(false);
    let r = if is_pro { receive_count } else { receive_count.min(5) };
    let c = if is_pro { change_count } else { change_count.min(2) };
    match derive_and_audit_watch_only(&descriptor_or_xpub, r, c) {
        Ok(report) => ok_json(json!({
            "tier_gated": !is_pro && (receive_count > 5 || change_count > 2),
            "report": report
        })),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn build_psbt_cmd(request_json: String, license_token: Option<String>) -> String {
    let is_pro = resolve_license(license_token)
        .map(|l| l.tier.unlocks_pro())
        .unwrap_or(false);
    if !is_pro {
        return err_json(PqcGuardError::LicenseError(
            "Offline BIP-174 PSBT migration planning requires a Pro ($9.9) or Studio ($29.9) offline license key.".into(),
        ));
    }
    let req: PsbtMigrationRequest = match serde_json::from_str(&request_json) {
        Ok(r) => r,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("Invalid PSBT JSON: {e}"))),
    };
    match build_migration_psbt(&req) {
        Ok(out) => ok_json(out),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn scan_directory_cmd(dir_path: String, license_token: Option<String>) -> String {
    let is_pro = resolve_license(license_token)
        .map(|l| l.tier.unlocks_pro())
        .unwrap_or(false);
    if !is_pro {
        return err_json(PqcGuardError::LicenseError(
            "Full recursive directory CBOM scanning requires a Pro ($9.9) or Studio ($29.9) offline license key (single file drag-and-drop is free).".into(),
        ));
    }
    match scan_directory(Path::new(&dir_path)) {
        Ok(rep) => ok_json(rep),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn online_tls_probe_cmd(target: String) -> String {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.starts_with('-') {
        return err_json(PqcGuardError::InvalidInput("Invalid target host".into()));
    }
    let (host, host_port) = if trimmed.contains(':') {
        (trimmed.split(':').next().unwrap_or(trimmed).to_string(), trimmed.to_string())
    } else {
        (trimmed.to_string(), format!("{trimmed}:443"))
    };
    let child = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            &host_port,
            "-servername",
            &host,
            "-groups",
            "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1",
            "-showcerts",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("openssl spawn failed: {e}"))),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"Q\n");
    }
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return err_json(PqcGuardError::ParseError(format!("openssl wait failed: {e}"))),
    };
    let transcript = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    match audit_openssl_sclient_transcript(&host_port, &transcript) {
        Ok(findings) => ok_json(json!({ "host_port": host_port, "findings": findings })),
        Err(e) => err_json(e),
    }
}

#[tauri::command]
fn export_cyclonedx_cmd(target_label: String, findings_json: String, timestamp_utc: String) -> String {
    let findings: Vec<CryptoFinding> = serde_json::from_str(&findings_json).unwrap_or_default();
    serde_json::to_string_pretty(&to_cyclonedx_1_7(&target_label, &findings, &timestamp_utc))
        .unwrap_or_else(|_| "{}".into())
}

#[tauri::command]
fn export_sarif_cmd(findings_json: String) -> String {
    let findings: Vec<CryptoFinding> = serde_json::from_str(&findings_json).unwrap_or_default();
    serde_json::to_string_pretty(&to_sarif_2_1_0(&findings)).unwrap_or_else(|_| "{}".into())
}

#[tauri::command]
fn render_html_report_cmd(
    addresses_json: String,
    findings_json: String,
    title: String,
    timestamp_utc: String,
    auditor_org: Option<String>,
    license_token: Option<String>,
) -> String {
    let addresses: Vec<AddressAuditResult> = serde_json::from_str(&addresses_json).unwrap_or_default();
    let findings: Vec<CryptoFinding> = serde_json::from_str(&findings_json).unwrap_or_default();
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
            title,
            generated_at_utc: timestamp_utc,
            auditor_org: org,
            license: lic,
        },
    )
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            engine_version,
            load_saved_license_token,
            save_license_token,
            verify_license_cmd,
            check_secrets_cmd,
            audit_batch_cmd,
            audit_csv_cmd,
            audit_cert_bytes_cmd,
            audit_openssh_cmd,
            audit_config_cmd,
            audit_tls_transcript_cmd,
            derive_watch_only_cmd,
            build_psbt_cmd,
            scan_directory_cmd,
            online_tls_probe_cmd,
            export_cyclonedx_cmd,
            export_sarif_cmd,
            render_html_report_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PQCGuard Local Desktop");
}
