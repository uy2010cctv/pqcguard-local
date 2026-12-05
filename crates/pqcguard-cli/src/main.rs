mod tls_probe;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

use pqcguard_cbom::scan_directory;
use pqcguard_core::cbom_export::{to_cyclonedx_1_7, to_sarif_2_1_0};
use pqcguard_core::crypto_audit::{
    audit_config_text, audit_openssh_pubkeys, audit_openssl_sclient_transcript, audit_x509_bytes,
};
use pqcguard_core::csv_audit::audit_csv_history;
use pqcguard_core::license::{
    sign_license_with_privkey_hex, verify_license, LicensePayload, LicenseTier, VerifiedLicense,
};
use pqcguard_core::report::{render_html_report, ReportOptions};
use pqcguard_core::{audit_address_auto, audit_address_batch, ENGINE_VERSION};
use pqcguard_psbt::descriptor::derive_and_audit_watch_only;
use pqcguard_psbt::psbt::{build_migration_psbt, PsbtMigrationRequest, UtxoInputSpec};

#[derive(Parser)]
#[command(
    name = "pqcguard",
    version = ENGINE_VERSION,
    about = "PQCGuard Local by LichenAgent — Offline Post-Quantum Cryptographic Audit & Migration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Offline static quantum-exposure check for a BTC/EVM address, raw P2PK script, or batch file
    CheckAddress {
        /// Single Bitcoin/EVM address or raw scriptPubKey hex
        input: Option<String>,
        /// Optional path to newline/comma-separated batch file
        #[arg(long)]
        batch_file: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Write self-contained printable HTML report
        #[arg(long)]
        html: Option<PathBuf>,
        /// Exit with code 2 if any HIGH or CRITICAL finding is detected
        #[arg(long)]
        exit_code_on_high_risk: bool,
    },
    /// Offline transaction history CSV reuse audit (Sparrow/Electrum/Bitcoin Core/Trezor/Etherscan)
    AuditCsv {
        /// Path to exported CSV file
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        exit_code_on_high_risk: bool,
    },
    /// Offline X.509 certificate (.pem/.crt/.der), OpenSSH (.pub), or config audit
    CheckCert {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        cyclonedx: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        exit_code_on_high_risk: bool,
    },
    /// Offline parser for pasted `openssl s_client` diagnostic output (file path or `-` for stdin)
    ParseTlsText {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Recursive offline directory CBOM scanner (CycloneDX 1.7 + SARIF 2.1.0 + HTML)
    ScanCbom {
        /// Directory to scan offline
        dir: PathBuf,
        #[arg(long)]
        cyclonedx: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        exit_code_on_high_risk: bool,
    },
    /// Watch-only BIP-32/44/49/84/86 xpub or Output Descriptor derivation & exposure audit
    DeriveXpub {
        descriptor_or_xpub: String,
        #[arg(long, default_value_t = 20)]
        receive: u32,
        #[arg(long, default_value_t = 10)]
        change: u32,
        #[arg(long)]
        json: bool,
    },
    /// Offline unsigned BIP-174 PSBT migration planner (never touches private keys or signs)
    BuildPsbt {
        /// Path to UTXO JSON array file
        utxo_json: PathBuf,
        /// Fresh destination P2WPKH or P2WSH address
        #[arg(long)]
        dest: String,
        /// Manual fee rate in sat/vB
        #[arg(long)]
        fee_rate: u64,
        /// Optional path to write raw binary .psbt file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Sweep all UTXOs instead of only quantum-exposed ones
        #[arg(long)]
        all_utxos: bool,
        /// Explicitly allow witness_utxo without full prev_tx_hex (SegWit only; emits warning)
        #[arg(long)]
        allow_witness_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// EXPLICIT OPT-IN ONLINE PROBE: inspect live TLS hybrid group (X25519MLKEM768) & cert chain
    TlsProbe {
        /// Target hostname or host:port (e.g. cloudflare.com:443)
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Manage offline Ed25519 license keys (`~/.config/pqcguard/license.key`)
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
}

#[derive(Subcommand)]
enum LicenseAction {
    /// Verify a PQCG1 offline license key
    Verify { token: String },
    /// Verify and persist a PQCG1 license key to ~/.config/pqcguard/license.key
    Activate { token: String },
    /// Show currently activated offline license status
    Status,
    /// Developer/ops helper: sign a PQCG1 license key from a local 32-byte hex seed file
    SignDev {
        #[arg(long)]
        privkey_file: PathBuf,
        #[arg(long, default_value = "pro")]
        tier: String,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        id: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let active_license = load_saved_license();

    match cli.command {
        Commands::CheckAddress {
            input,
            batch_file,
            json,
            html,
            exit_code_on_high_risk,
        } => {
            let results = if let Some(path) = batch_file {
                let raw = fs::read_to_string(&path).map_err(|e| format!("Read failed: {e}"))?;
                audit_address_batch(&raw).map_err(|e| e.to_string())?.results
            } else if let Some(addr) = input {
                vec![audit_address_auto(&addr).map_err(|e| e.to_string())?]
            } else {
                return Err("Provide either an address/script argument or --batch-file <path>".into());
            };

            if let Some(html_path) = html {
                let rendered = render_html_report(
                    &results,
                    &[],
                    &ReportOptions {
                        title: "PQCGuard Local — Address Exposure Audit".into(),
                        generated_at_utc: now_iso_utc(),
                        auditor_org: None,
                        license: active_license.clone(),
                    },
                );
                fs::write(&html_path, rendered).map_err(|e| format!("Write HTML failed: {e}"))?;
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?
                );
            } else {
                for r in &results {
                    println!(
                        "[{}] {} | {} | history_verified={}",
                        r.risk_level.as_badge(),
                        r.normalized,
                        r.address_type,
                        r.history_verified
                    );
                    println!("  Basis: {}", r.rationale);
                    println!("  Boundary: {}", r.honest_boundary);
                    println!("  Action: {}", r.recommendation);
                }
            }

            let has_high = results.iter().any(|r| r.risk_level.is_high_or_critical());
            if exit_code_on_high_risk && has_high {
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::AuditCsv {
            path,
            json,
            html,
            exit_code_on_high_risk,
        } => {
            let text = fs::read_to_string(&path).map_err(|e| format!("Read CSV failed: {e}"))?;
            let summary = audit_csv_history(&text, None).map_err(|e| e.to_string())?;
            if let Some(html_path) = html {
                let rendered = render_html_report(
                    &summary.addresses,
                    &[],
                    &ReportOptions {
                        title: format!("PQCGuard Local — CSV History Audit ({})", path.display()),
                        generated_at_utc: now_iso_utc(),
                        auditor_org: None,
                        license: active_license.clone(),
                    },
                );
                fs::write(&html_path, rendered).map_err(|e| format!("Write HTML failed: {e}"))?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Format: {:?} | Rows: {} | Unique addresses: {} | Exposed/Reused: {} | Unspent Hash-Protected: {}",
                    summary.detected_format,
                    summary.rows_parsed,
                    summary.unique_addresses,
                    summary.exposed_reused_count + summary.exposed_spent_count,
                    summary.unspent_hash_protected_count
                );
                for w in &summary.warnings {
                    println!("WARNING: {w}");
                }
                for a in &summary.addresses {
                    println!("  [{}] {} — {}", a.risk_level.as_badge(), a.normalized, a.address_type);
                }
            }
            let has_high = summary
                .addresses
                .iter()
                .any(|a| a.risk_level.is_high_or_critical());
            if exit_code_on_high_risk && has_high {
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::CheckCert {
            path,
            json,
            cyclonedx,
            html,
            exit_code_on_high_risk,
        } => {
            let src = path.display().to_string();
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let findings = if ext == "pub" || src.ends_with("authorized_keys") {
                let text = fs::read_to_string(&path).map_err(|e| format!("Read failed: {e}"))?;
                audit_openssh_pubkeys(&src, &text).map_err(|e| e.to_string())?
            } else if matches!(ext.as_str(), "conf" | "cfg" | "cnf") || src.ends_with("go.mod") {
                let text = fs::read_to_string(&path).map_err(|e| format!("Read failed: {e}"))?;
                audit_config_text(&src, &text).map_err(|e| e.to_string())?
            } else {
                let bytes = fs::read(&path).map_err(|e| format!("Read failed: {e}"))?;
                audit_x509_bytes(&src, &bytes).map_err(|e| e.to_string())?
            };

            if let Some(cdx_path) = cyclonedx {
                let doc = to_cyclonedx_1_7(&src, &findings, &now_iso_utc());
                fs::write(
                    &cdx_path,
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
                )
                .map_err(|e| format!("Write CycloneDX failed: {e}"))?;
            }
            if let Some(html_path) = html {
                let rendered = render_html_report(
                    &[],
                    &findings,
                    &ReportOptions {
                        title: format!("PQCGuard Local — Cryptographic Artifact Audit ({src})"),
                        generated_at_utc: now_iso_utc(),
                        auditor_org: None,
                        license: active_license.clone(),
                    },
                );
                fs::write(&html_path, rendered).map_err(|e| format!("Write HTML failed: {e}"))?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&findings).map_err(|e| e.to_string())?
                );
            } else {
                for f in &findings {
                    println!(
                        "[{}] {} | {} | {}",
                        f.risk_level.as_badge(),
                        f.algorithm,
                        f.subject,
                        f.nsa_dec2_category
                    );
                    println!("  Action: {}", f.recommendation);
                }
            }
            let has_high = findings.iter().any(|f| f.risk_level.is_high_or_critical());
            if exit_code_on_high_risk && has_high {
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::ParseTlsText { path, json } => {
            let text = if path == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("Read stdin failed: {e}"))?;
                buf
            } else {
                fs::read_to_string(&path).map_err(|e| format!("Read file failed: {e}"))?
            };
            let findings = audit_openssl_sclient_transcript(&path, &text).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&findings).map_err(|e| e.to_string())?
                );
            } else {
                for f in &findings {
                    println!("[{}] {} — {}", f.risk_level.as_badge(), f.algorithm, f.rationale);
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::ScanCbom {
            dir,
            cyclonedx,
            sarif,
            html,
            json,
            exit_code_on_high_risk,
        } => {
            let report = scan_directory(&dir).map_err(|e| e.to_string())?;
            let ts = now_iso_utc();
            if let Some(cdx_path) = cyclonedx {
                let doc = to_cyclonedx_1_7(&report.root_path, &report.findings, &ts);
                fs::write(
                    &cdx_path,
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
                )
                .map_err(|e| format!("Write CycloneDX failed: {e}"))?;
            }
            if let Some(sarif_path) = sarif {
                let doc = to_sarif_2_1_0(&report.findings);
                fs::write(
                    &sarif_path,
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
                )
                .map_err(|e| format!("Write SARIF failed: {e}"))?;
            }
            if let Some(html_path) = html {
                let rendered = render_html_report(
                    &[],
                    &report.findings,
                    &ReportOptions {
                        title: format!("PQCGuard Local — CBOM Audit ({})", report.root_path),
                        generated_at_utc: ts,
                        auditor_org: None,
                        license: active_license.clone(),
                    },
                );
                fs::write(&html_path, rendered).map_err(|e| format!("Write HTML failed: {e}"))?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Scanned {} files (skipped {} private key files) | Critical: {} | High: {} | Transition: {} | PQC-Ready: {}",
                    report.files_scanned,
                    report.private_key_files_skipped,
                    report.critical_count,
                    report.high_count,
                    report.transition_count,
                    report.pqc_ready_count
                );
                for f in &report.findings {
                    println!(
                        "  [{}] {} @ {} — {}",
                        f.risk_level.as_badge(),
                        f.algorithm,
                        f.source,
                        f.nsa_dec2_category
                    );
                }
            }
            let has_high = report.critical_count > 0 || report.high_count > 0;
            if exit_code_on_high_risk && has_high {
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::DeriveXpub {
            descriptor_or_xpub,
            receive,
            change,
            json,
        } => {
            let report = derive_and_audit_watch_only(&descriptor_or_xpub, receive, change)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Template: {:?} | Network: {:?} | Derived: {} | Statically Exposed: {}",
                    report.descriptor.template,
                    report.descriptor.network,
                    report.entries.len(),
                    report.statically_exposed_count
                );
                for e in &report.entries {
                    println!(
                        "  {} | {} | [{}]",
                        e.derivation_path,
                        e.address,
                        e.risk_level.as_badge()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::BuildPsbt {
            utxo_json,
            dest,
            fee_rate,
            out,
            all_utxos,
            allow_witness_only,
            json,
        } => {
            let raw = fs::read_to_string(&utxo_json).map_err(|e| format!("Read UTXO JSON failed: {e}"))?;
            let utxos: Vec<UtxoInputSpec> =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid UTXO JSON array: {e}"))?;
            let req = PsbtMigrationRequest {
                utxos,
                destination_address: dest,
                fee_rate_sat_vb: fee_rate,
                exposed_only: !all_utxos,
                allow_witness_only,
            };
            let result = build_migration_psbt(&req).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                let bytes = hex::decode(&result.psbt_hex).map_err(|e| e.to_string())?;
                fs::write(&out_path, bytes).map_err(|e| format!("Write .psbt failed: {e}"))?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Unsigned BIP-174 PSBT Ready | Inputs: {} | Total: {} sats | Fee: {} sats ({} vB) | Output: {} sats -> {}",
                    result.selected_inputs,
                    result.total_input_sats,
                    result.fee_sats,
                    result.estimated_vbytes,
                    result.output_sats,
                    result.destination_address
                );
                for w in &result.warnings {
                    println!("WARNING: {w}");
                }
                println!("PSBT Base64:\n{}", result.psbt_base64);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::TlsProbe { target, json } => {
            let res = tls_probe::run_online_tls_probe(&target).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Online TLS Probe ({}) via {}",
                    res.host_port, res.openssl_version
                );
                for f in &res.findings {
                    println!("  [{}] {} — {}", f.risk_level.as_badge(), f.algorithm, f.rationale);
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::License { action } => match action {
            LicenseAction::Verify { token } => {
                let lic = verify_license(&token).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&lic).map_err(|e| e.to_string())?
                );
                Ok(ExitCode::SUCCESS)
            }
            LicenseAction::Activate { token } => {
                let lic = verify_license(&token).map_err(|e| e.to_string())?;
                let path = default_license_path()?;
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("Create config dir failed: {e}"))?;
                }
                fs::write(&path, token.trim()).map_err(|e| format!("Save license failed: {e}"))?;
                println!("Activated offline license at {}", path.display());
                println!("{}", lic.watermark_line);
                Ok(ExitCode::SUCCESS)
            }
            LicenseAction::Status => {
                if let Some(lic) = active_license {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&lic).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Tier: Free (no offline license activated at ~/.config/pqcguard/license.key)");
                }
                Ok(ExitCode::SUCCESS)
            }
            LicenseAction::SignDev {
                privkey_file,
                tier,
                holder,
                org,
                id,
            } => {
                let seed_hex = fs::read_to_string(&privkey_file)
                    .map_err(|e| format!("Read private seed failed: {e}"))?;
                let parsed_tier = match tier.to_ascii_lowercase().as_str() {
                    "studio" => LicenseTier::Studio,
                    "pro" => LicenseTier::Pro,
                    other => return Err(format!("Unsupported tier '{other}' (use 'pro' or 'studio')")),
                };
                let seats = if parsed_tier == LicenseTier::Studio { 5 } else { 1 };
                let iat = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1796428800);
                let payload = LicensePayload {
                    v: 1,
                    tier: parsed_tier,
                    seats,
                    id: id.unwrap_or_else(|| format!("PG-2026-{:06X}", iat & 0xFF_FFFF)),
                    holder,
                    iat,
                    org,
                };
                let token = sign_license_with_privkey_hex(&payload, &seed_hex)
                    .map_err(|e| e.to_string())?;
                println!("{token}");
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn default_license_path() -> Result<PathBuf, String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "Could not determine HOME directory".to_string())?;
    Ok(Path::new(&home).join(".config").join("pqcguard").join("license.key"))
}

fn load_saved_license() -> Option<VerifiedLicense> {
    let path = default_license_path().ok()?;
    let token = fs::read_to_string(path).ok()?;
    verify_license(&token).ok()
}

fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
