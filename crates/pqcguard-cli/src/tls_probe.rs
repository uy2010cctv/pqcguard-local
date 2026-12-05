use std::io::Write;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use pqcguard_core::crypto_audit::audit_openssl_sclient_transcript;
use pqcguard_core::types::{CryptoFinding, PqcGuardError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineTlsProbeResult {
    pub host_port: String,
    pub mode: String,
    pub openssl_version: String,
    pub findings: Vec<CryptoFinding>,
}

/// EXPLICIT OPT-IN ONLINE SUBCOMMAND ONLY (`pqcguard tls-probe <host[:port]>`).
/// All other PQCGuard commands are 100% air-gapped and perform zero network I/O.
pub fn run_online_tls_probe(target: &str) -> Result<OnlineTlsProbeResult, PqcGuardError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.starts_with('-') {
        return Err(PqcGuardError::InvalidInput(
            "Provide a valid hostname or host:port (e.g. cloudflare.com:443)".into(),
        ));
    }
    let (host, host_port) = if trimmed.contains(':') {
        let h = trimmed.split(':').next().unwrap_or(trimmed);
        (h.to_string(), trimmed.to_string())
    } else {
        (trimmed.to_string(), format!("{trimmed}:443"))
    };

    let ver_out = Command::new("openssl")
        .arg("version")
        .output()
        .map_err(|e| PqcGuardError::ParseError(format!("openssl binary not available for online tls-probe: {e}")))?;
    let openssl_version = String::from_utf8_lossy(&ver_out.stdout).trim().to_string();

    // Try PQC hybrid group first, falling back to default TLS 1.3 groups if local OpenSSL < 3.5
    let mut child = Command::new("openssl")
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
        .spawn()
        .map_err(|e| PqcGuardError::ParseError(format!("Failed to launch openssl s_client: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"Q\n");
    }
    let output = child
        .wait_with_output()
        .map_err(|e| PqcGuardError::ParseError(format!("openssl s_client failed: {e}")))?;

    let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(&output.stderr));

    // Retry without -groups if an older OpenSSL rejects X25519MLKEM768
    let transcript = if combined.contains("Error setting groups") || combined.contains("unknown group") {
        let mut fallback = Command::new("openssl")
            .args(["s_client", "-connect", &host_port, "-servername", &host, "-showcerts"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| PqcGuardError::ParseError(format!("Fallback openssl s_client failed: {e}")))?;
        if let Some(mut stdin) = fallback.stdin.take() {
            let _ = stdin.write_all(b"Q\n");
        }
        let fb_out = fallback
            .wait_with_output()
            .map_err(|e| PqcGuardError::ParseError(format!("Fallback openssl wait failed: {e}")))?;
        let mut s = String::from_utf8_lossy(&fb_out.stdout).to_string();
        s.push('\n');
        s.push_str(&String::from_utf8_lossy(&fb_out.stderr));
        s
    } else {
        combined
    };

    let findings = audit_openssl_sclient_transcript(&host_port, &transcript)?;
    Ok(OnlineTlsProbeResult {
        host_port,
        mode: "explicit_online_probe".into(),
        openssl_version,
        findings,
    })
}
