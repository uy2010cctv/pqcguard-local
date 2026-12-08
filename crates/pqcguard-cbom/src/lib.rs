pub mod cyclonedx;
pub mod sarif;

use std::fs;
use std::path::Path;

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use pqcguard_core::crypto_audit::{audit_config_text, audit_openssh_pubkeys, audit_x509_bytes};
use pqcguard_core::types::{CryptoFinding, PqcGuardError, RiskLevel};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomScanReport {
    pub root_path: String,
    pub files_scanned: usize,
    pub private_key_files_skipped: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub transition_count: usize,
    pub pqc_ready_count: usize,
    pub findings: Vec<CryptoFinding>,
    pub skipped_notices: Vec<String>,
}

/// Recursively scan a local directory (completely offline) for X.509 certs, OpenSSH public keys,
/// TLS configs, and runtime descriptors (`go.mod`, `Dockerfile`). Never reads private key files.
pub fn scan_directory(root: &Path) -> Result<CbomScanReport, PqcGuardError> {
    if !root.exists() {
        return Err(PqcGuardError::InvalidInput(format!(
            "Scan target does not exist: {}",
            root.display()
        )));
    }

    let mut findings = Vec::new();
    let mut skipped_notices = Vec::new();
    let mut files_scanned = 0usize;
    let mut private_key_files_skipped = 0usize;

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "node_modules" | "target" | ".secrets" | "dist" | "build" | "out" | "artifacts" | "cache" | "__pycache__" | ".venv" | "vendor"
            )
        })
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        // Hard safety guard: skip private key filenames without touching their contents
        if is_likely_private_key_filename(&file_name, &ext) {
            private_key_files_skipped += 1;
            skipped_notices.push(format!(
                "Skipped potential private key file without reading: {rel}"
            ));
            continue;
        }

        // Skip very large binaries (> 2 MB)
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() > 2 * 1024 * 1024 {
                continue;
            }
        }

        if matches!(ext.as_str(), "pem" | "crt" | "cer" | "der") {
            files_scanned += 1;
            if let Ok(bytes) = fs::read(path) {
                match audit_x509_bytes(&rel, &bytes) {
                    Ok(mut f) => findings.append(&mut f),
                    Err(PqcGuardError::SecretDetected { secret_kind, .. }) => {
                        private_key_files_skipped += 1;
                        skipped_notices.push(format!(
                            "SecretGuard skipped {rel} ({secret_kind}) — private material zeroized"
                        ));
                    }
                    Err(_) => {}
                }
            }
        } else if ext == "pub" || file_name == "authorized_keys" || file_name == "known_hosts" {
            files_scanned += 1;
            if let Ok(text) = fs::read_to_string(path) {
                match audit_openssh_pubkeys(&rel, &text) {
                    Ok(mut f) => findings.append(&mut f),
                    Err(PqcGuardError::SecretDetected { secret_kind, .. }) => {
                        private_key_files_skipped += 1;
                        skipped_notices.push(format!(
                            "SecretGuard skipped {rel} ({secret_kind}) — private material zeroized"
                        ));
                    }
                    Err(_) => {}
                }
            }
        } else if is_supported_config_file(&file_name, &ext) {
            files_scanned += 1;
            if let Ok(text) = fs::read_to_string(path) {
                match audit_config_text(&rel, &text) {
                    Ok(mut f) => findings.append(&mut f),
                    Err(PqcGuardError::SecretDetected { secret_kind, .. }) => {
                        private_key_files_skipped += 1;
                        skipped_notices.push(format!(
                            "SecretGuard skipped {rel} ({secret_kind}) — private material zeroized"
                        ));
                    }
                    Err(_) => {}
                }
            }
        }
    }

    let critical_count = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::High)
        .count();
    let transition_count = findings
        .iter()
        .filter(|f| {
            matches!(
                f.risk_level,
                RiskLevel::TransitionBuffer | RiskLevel::Conditional
            )
        })
        .count();
    let pqc_ready_count = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::PqcReady)
        .count();

    Ok(CbomScanReport {
        root_path: root.display().to_string(),
        files_scanned,
        private_key_files_skipped,
        critical_count,
        high_count,
        transition_count,
        pqc_ready_count,
        findings,
        skipped_notices,
    })
}

fn is_likely_private_key_filename(name: &str, ext: &str) -> bool {
    matches!(ext, "key" | "p12" | "pfx" | "jks" | "kdbx")
        || matches!(
            name,
            "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "privkey.pem" | "private.pem"
        )
        || name.ends_with("_key.pem")
        || name.ends_with(".priv")
}

fn is_supported_config_file(name: &str, ext: &str) -> bool {
    if matches!(name, "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "cargo.lock") {
        return false;
    }
    name == "go.mod"
        || name == "cargo.toml"
        || name == "package.json"
        || name == "requirements.txt"
        || name == "pyproject.toml"
        || name == "foundry.toml"
        || name == "remappings.txt"
        || name == "caddyfile"
        || name.starts_with("dockerfile")
        || name.contains("nginx")
        || name.contains("haproxy")
        || name.contains("envoy")
        || name.contains("openssl")
        || matches!(
            ext,
            "conf" | "cfg" | "cnf" | "yaml" | "yml" | "toml" | "ini" | "sol" | "circom" | "rs" | "go" | "ts" | "js" | "mjs" | "py"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn scans_directory_emits_cyclonedx_1_7_and_sarif_and_skips_private_keys() {
        let tmp = std::env::temp_dir().join("pqcguard_cbom_test_fixture");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Generate a real P-256 cert and a real RSA-3072 cert using system OpenSSL
        let _ = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", tmp.join("server.key").to_str().unwrap(),
                "-out", tmp.join("p256.pem").to_str().unwrap(),
                "-days", "1", "-subj", "/CN=p256.test",
            ])
            .output();
        let _ = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:3072",
                "-nodes", "-keyout", tmp.join("rsa.key").to_str().unwrap(),
                "-out", tmp.join("rsa3072.pem").to_str().unwrap(),
                "-days", "1", "-subj", "/CN=rsa3072.test",
            ])
            .output();

        fs::write(
            tmp.join("authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@box\n",
        )
        .unwrap();
        fs::write(tmp.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
        fs::write(
            tmp.join("nginx.conf"),
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n",
        )
        .unwrap();
        fs::write(
            tmp.join("Groth16Verifier.sol"),
            "pragma solidity ^0.8.20;\ncontract V { function f() external view { assembly { pop(staticcall(gas(), 0x08, 0, 0, 0, 0)) } } }\n",
        )
        .unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[dependencies]\nark-bls12-381 = \"0.5\"\n",
        )
        .unwrap();

        let report = scan_directory(&tmp).unwrap();
        assert!(report.private_key_files_skipped >= 2);
        assert!(report.critical_count >= 3); // P-256 cert + Ed25519 SSH key + BN254 precompile
        assert!(report.high_count >= 2); // go 1.21 + BLS12-381 dep
        assert!(report.transition_count >= 1); // RSA-3072 CNSA 1.0 buffer
        assert!(report.pqc_ready_count >= 1); // X25519MLKEM768 nginx directive
        assert!(report.findings.iter().any(|f| f.algorithm.contains("BN254")));
        assert!(report.findings.iter().any(|f| f.algorithm.contains("BLS12-381")));

        let cdx = cyclonedx::to_cyclonedx_1_7("demo", &report.findings, "2026-12-05T00:00:00Z");
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], "1.7");
        assert!(!cdx["components"].as_array().unwrap().is_empty());

        let sarif = sarif::to_sarif_2_1_0(&report.findings);
        assert_eq!(sarif["version"], "2.1.0");
        assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
