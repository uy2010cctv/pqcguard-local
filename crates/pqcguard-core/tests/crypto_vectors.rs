use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use pqcguard_core::audit_address_auto;
use pqcguard_core::btc::audit_btc_with_history;
use pqcguard_core::cbom_export::{to_cyclonedx_1_7, to_sarif_2_1_0};
use pqcguard_core::crypto_audit::{
    audit_config_text, audit_openssh_pubkeys, audit_openssl_sclient_transcript, audit_x509_bytes,
};
use pqcguard_core::csv_audit::{audit_csv_history, CsvWalletFormat};
use pqcguard_core::evm::{audit_evm_with_history, EvmAccountKind};
use pqcguard_core::license::{
    sign_license_with_privkey_hex, verify_license_with_pubkey_hex, LicensePayload, LicenseTier,
};
use pqcguard_core::report::{render_html_report, ReportOptions};
use pqcguard_core::secret_guard::enforce_secret_guard;
use pqcguard_core::types::{AssetChain, RiskLevel};

fn openssl_make_cert(args: &[&str]) -> Option<Vec<u8>> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pqc_vec_{}_{}_{}",
        std::process::id(),
        seq,
        args.join("_").replace([':', '/', '-'], "_")
    ));
    let _ = std::fs::create_dir_all(&dir);
    let key = dir.join("k.key");
    let cert = dir.join("c.pem");
    let mut cmd = Command::new("openssl");
    cmd.arg("req")
        .arg("-x509")
        .args(args)
        .arg("-nodes")
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .arg("-days")
        .arg("1")
        .arg("-subj")
        .arg("/CN=vector.pqcguard.local");
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let bytes = std::fs::read(&cert).ok();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

#[test]
fn x509_p256_is_priority1_critical() {
    let pem = openssl_make_cert(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]).unwrap();
    let f = audit_x509_bytes("p256.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::Critical);
    assert!(f[0].algorithm.contains("P-256"));
}

#[test]
fn x509_p384_is_cnsa_transition_buffer() {
    let pem = openssl_make_cert(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"]).unwrap();
    let f = audit_x509_bytes("p384.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::TransitionBuffer);
    assert!(f[0].algorithm.contains("P-384"));
}

#[test]
fn x509_p521_is_cnsa_transition_buffer() {
    let pem = openssl_make_cert(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp521r1"]).unwrap();
    let f = audit_x509_bytes("p521.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::TransitionBuffer);
    assert!(f[0].algorithm.contains("P-521"));
}

#[test]
fn x509_ed25519_is_priority1_critical() {
    let pem = openssl_make_cert(&["-newkey", "ed25519"]).unwrap();
    let f = audit_x509_bytes("ed25519.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::Critical);
    assert_eq!(f[0].algorithm, "Ed25519");
}

#[test]
fn x509_rsa_1024_is_critical_classical_weak() {
    let pem = openssl_make_cert(&["-newkey", "rsa:1024"]).unwrap();
    let f = audit_x509_bytes("rsa1024.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::Critical);
    assert_eq!(f[0].key_bits, Some(1024));
}

#[test]
fn x509_rsa_2048_is_high_below_cnsa_floor() {
    let pem = openssl_make_cert(&["-newkey", "rsa:2048"]).unwrap();
    let f = audit_x509_bytes("rsa2048.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::High);
    assert_eq!(f[0].key_bits, Some(2048));
}

#[test]
fn x509_rsa_3072_is_cnsa_transition_buffer() {
    let pem = openssl_make_cert(&["-newkey", "rsa:3072"]).unwrap();
    let f = audit_x509_bytes("rsa3072.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::TransitionBuffer);
    assert_eq!(f[0].key_bits, Some(3072));
}

#[test]
fn x509_rsa_4096_is_cnsa_transition_buffer() {
    let pem = openssl_make_cert(&["-newkey", "rsa:4096"]).unwrap();
    let f = audit_x509_bytes("rsa4096.pem", &pem).unwrap();
    assert_eq!(f[0].risk_level, RiskLevel::TransitionBuffer);
    assert_eq!(f[0].key_bits, Some(4096));
}

#[test]
fn x509_mldsa65_fips204_real_openssl_cert_is_pqc_ready() {
    // OpenSSL 3.5+ supports generating native FIPS 204 ML-DSA-65 X.509 certificates!
    if let Some(pem) = openssl_make_cert(&["-newkey", "ML-DSA-65"]) {
        let f = audit_x509_bytes("mldsa65.pem", &pem).unwrap();
        assert_eq!(f[0].risk_level, RiskLevel::PqcReady);
        assert!(f[0].algorithm.contains("ML-DSA-65"));
    }
}

#[test]
fn x509_mldsa87_fips204_real_openssl_cert_is_pqc_ready() {
    if let Some(pem) = openssl_make_cert(&["-newkey", "ML-DSA-87"]) {
        let f = audit_x509_bytes("mldsa87.pem", &pem).unwrap();
        assert_eq!(f[0].risk_level, RiskLevel::PqcReady);
        assert!(f[0].algorithm.contains("ML-DSA-87"));
    }
}

#[test]
fn x509_rejects_accidental_private_key_pem() {
    let priv_pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----";
    assert!(audit_x509_bytes("leak.pem", priv_pem.as_bytes()).is_err());
}

#[test]
fn btc_testnet_and_regtest_vectors() {
    let tb_tr = audit_address_auto("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c").unwrap();
    assert_eq!(tb_tr.chain, AssetChain::BitcoinTestnet);
    assert_eq!(tb_tr.risk_level, RiskLevel::Critical);

    let tb_p2pkh = audit_address_auto("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn").unwrap();
    assert_eq!(tb_p2pkh.chain, AssetChain::BitcoinTestnet);
    assert_eq!(tb_p2pkh.risk_level, RiskLevel::ModerateHashProtected);

    let tb_p2sh = audit_address_auto("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc").unwrap();
    assert_eq!(tb_p2sh.chain, AssetChain::BitcoinTestnet);
    assert_eq!(tb_p2sh.risk_level, RiskLevel::ModerateHashProtected);
}

#[test]
fn btc_spent_zero_balance_is_high_do_not_reuse() {
    let res = audit_btc_with_history("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", true, false).unwrap();
    assert_eq!(res.risk_level, RiskLevel::High);
    assert!(res.recommendation.contains("permanently retire"));
}

#[test]
fn btc_rejects_corrupted_checksums() {
    assert!(audit_address_auto("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_err());
    assert!(audit_address_auto("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());
    assert!(audit_address_auto("0x12345").is_err());
}

#[test]
fn evm_lowercase_and_uppercase_addresses_normalize_to_eip55() {
    let res = audit_address_auto("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
    assert_eq!(res.normalized, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    let spent = audit_evm_with_history("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", EvmAccountKind::Eoa, 1).unwrap();
    assert_eq!(spent.risk_level, RiskLevel::Critical);
}

#[test]
fn openssh_dsa_and_p256_critical_p521_transition() {
    let text = "\
ssh-dss AAAAB3NzaC1kc3MAAACB legacy@host
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= p256@host
ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjE= p521@host
";
    let res = audit_openssh_pubkeys("id.pub", text).unwrap();
    assert_eq!(res.len(), 3);
    assert_eq!(res[0].risk_level, RiskLevel::Critical);
    assert_eq!(res[1].risk_level, RiskLevel::Critical);
    assert_eq!(res[2].risk_level, RiskLevel::TransitionBuffer);
}

#[test]
fn config_audit_handles_go_124_ready_aes128_transition_and_rc4_critical() {
    let go124 = audit_config_text("go.mod", "module x\n\ngo 1.24.1\n").unwrap();
    assert_eq!(go124[0].risk_level, RiskLevel::PqcReady);

    let cfg = audit_config_text(
        "haproxy.cfg",
        "ssl-default-bind-options TLSv1.1\nssl-default-bind-ciphers AES128-GCM-SHA256:RC4-SHA\n",
    )
    .unwrap();
    assert!(cfg.iter().any(|f| f.risk_level == RiskLevel::Critical && f.algorithm.contains("TLS 1.0")));
    assert!(cfg.iter().any(|f| f.risk_level == RiskLevel::Critical && f.algorithm.contains("RC4")));
}

#[test]
fn tls_transcript_flags_tls12_and_secp384mlkem1024() {
    let legacy = audit_openssl_sclient_transcript(
        "old.example",
        "Protocol  : TLSv1.2\nServer Temp Key: ECDH, P-256, 256 bits\n",
    )
    .unwrap();
    assert!(legacy.iter().any(|f| f.risk_level == RiskLevel::Critical));
    assert!(legacy.iter().any(|f| f.algorithm.contains("TLS 1.2")));

    let hybrid = audit_openssl_sclient_transcript(
        "pqc.example",
        "Protocol  : TLSv1.3\nPeer Temp Key: SecP384r1MLKEM1024, 1568 bits\n",
    )
    .unwrap();
    assert_eq!(hybrid[0].risk_level, RiskLevel::PqcReady);
}

#[test]
fn csv_supports_bitcoin_core_and_electrum_and_generic_formats() {
    let core_csv = "\
Confirmed,Date,Type,Label,Address,Amount (BTC),ID
true,2026-01-01,Received with,Cold,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4,1.0,tx1
true,2026-01-02,Sent to,Spend,bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4,-0.2,tx2
";
    let res = audit_csv_history(core_csv, None).unwrap();
    assert_eq!(res.detected_format, CsvWalletFormat::BitcoinCore);
    assert_eq!(res.exposed_reused_count, 1);

    let elec_csv = "\
transaction_hash,label,confirmations,value,timestamp,address
aaaa,recv,10,0.5,2026-01-01,bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3
";
    let eres = audit_csv_history(elec_csv, None).unwrap();
    assert_eq!(eres.detected_format, CsvWalletFormat::Electrum);
    assert_eq!(eres.unspent_hash_protected_count, 1);
}

#[test]
fn secret_guard_catches_24_word_bip39_and_zprv_and_pgp_key() {
    let seed24 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    assert!(enforce_secret_guard(seed24, false).is_err());

    let zprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
    assert!(enforce_secret_guard(zprv, false).is_err());

    let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----";
    assert!(enforce_secret_guard(pgp, true).is_err());
}

#[test]
fn cyclonedx_1_7_sarif_2_1_0_and_studio_watermarked_html_report() {
    let pem = openssl_make_cert(&["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]).unwrap();
    let findings = audit_x509_bytes("edge.pem", &pem).unwrap();
    let cdx = to_cyclonedx_1_7("edge-gateway", &findings, "2026-12-05T15:00:00Z");
    assert_eq!(cdx["specVersion"], "1.7");
    assert_eq!(cdx["components"][0]["type"], "cryptographic-asset");

    let sarif = to_sarif_2_1_0(&findings);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "PQC-CRIT-ECC256");

    let seed = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let seed_arr: [u8; 32] = hex::decode(seed).unwrap().try_into().unwrap();
    let pub_hex = hex::encode(ed25519_dalek::SigningKey::from_bytes(&seed_arr).verifying_key().to_bytes());
    let tok = sign_license_with_privkey_hex(
        &LicensePayload {
            v: 1,
            tier: LicenseTier::Studio,
            seats: 5,
            id: "PG-2026-STUDIO1".into(),
            holder: "lead@auditfirm.io".into(),
            iat: 1796428800,
            org: Some("Alpine Security Audit".into()),
        },
        seed,
    )
    .unwrap();
    let lic = verify_license_with_pubkey_hex(&tok, &pub_hex).unwrap();
    let html = render_html_report(
        &[],
        &findings,
        &ReportOptions {
            title: "Q4 PQC Readiness".into(),
            generated_at_utc: "2026-12-05T15:00:00Z".into(),
            auditor_org: Some("Alpine Security Audit".into()),
            license: Some(lic),
        },
    );
    assert!(html.contains("Alpine Security Audit"));
    assert!(html.contains("PG-2026-STUDIO1"));
    assert!(html.contains("CRITICAL"));
}

fn openssl_make_cert_with_subj_and_ext(args: &[&str], subj: &str, ext: &str) -> Option<Vec<u8>> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pqc_ext_{}_{}", std::process::id(), seq));
    let _ = std::fs::create_dir_all(&dir);
    let key = dir.join("k.key");
    let cert = dir.join("c.pem");
    let mut cmd = Command::new("openssl");
    cmd.arg("req")
        .arg("-x509")
        .args(args)
        .arg("-nodes")
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .arg("-days")
        .arg("1")
        .arg("-subj")
        .arg(subj)
        .arg("-addext")
        .arg(ext);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    let bytes = std::fs::read(&cert).ok();
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

#[test]
fn x509_distinguishes_chrome_2027_p256_intermediate_ca_vs_leaf_cert() {
    let ca_pem = openssl_make_cert_with_subj_and_ext(
        &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
        "/O=Example CA/CN=Example P256 Intermediate",
        "basicConstraints=critical,CA:TRUE",
    )
    .unwrap();
    let ca_findings = audit_x509_bytes("p256-ca.pem", &ca_pem).unwrap();
    assert_eq!(ca_findings[0].risk_level, RiskLevel::Critical);
    assert!(ca_findings[0].nsa_dec2_category.contains("Chrome 2027-03-15 ECDSA P-256 CA Distrust"));
    assert!(ca_findings[0].recommendation.contains("GTS Root R1"));

    let leaf_pem = openssl_make_cert_with_subj_and_ext(
        &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
        "/CN=leaf.example.com",
        "basicConstraints=critical,CA:FALSE",
    )
    .unwrap();
    let leaf_findings = audit_x509_bytes("p256-leaf.pem", &leaf_pem).unwrap();
    assert_eq!(leaf_findings[0].risk_level, RiskLevel::Critical);
    assert!(!leaf_findings[0].nsa_dec2_category.contains("Chrome 2027-03-15"));
    assert!(leaf_findings[0].rationale.contains("not subscriber leaf keys"));
}

#[test]
fn x509_detects_gts_root_r4_and_recommends_gts_root_r1() {
    let gts_r4_pem = openssl_make_cert_with_subj_and_ext(
        &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
        "/O=Google Trust Services LLC/CN=GTS Root R4",
        "basicConstraints=critical,CA:TRUE",
    )
    .unwrap();
    let findings = audit_x509_bytes("gts-r4.pem", &gts_r4_pem).unwrap();
    assert!(findings
        .iter()
        .any(|f| f.id.starts_with("x509-gts-r4-") && f.risk_level == RiskLevel::Critical && f.recommendation.contains("GTS Root R1")));
}

#[test]
fn tls_transcript_detects_gts_root_r4_we1_and_accepts_gts_root_r1() {
    let r4_tx = "\
Certificate chain
 0 s:CN = app.example.com
   i:C = US, O = Google Trust Services, CN = WE1
 1 s:C = US, O = Google Trust Services, CN = WE1
   i:C = US, O = Google Trust Services LLC, CN = GTS Root R4
Protocol  : TLSv1.3
Server Temp Key: X25519MLKEM768, 1216 bits
";
    let f_r4 = audit_openssl_sclient_transcript("gts-r4.example", r4_tx).unwrap();
    assert!(f_r4.iter().any(|f| f.id.starts_with("tls-gts-r4-") && f.recommendation.contains("GTS Root R1")));

    let r1_tx = "\
Certificate chain
 0 s:CN = app.example.com
   i:C = US, O = Google Trust Services, CN = WR1
 1 s:C = US, O = Google Trust Services, CN = WR1
   i:C = US, O = Google Trust Services LLC, CN = GTS Root R1
Protocol  : TLSv1.3
Server Temp Key: X25519MLKEM768, 1216 bits
";
    let f_r1 = audit_openssl_sclient_transcript("gts-r1.example", r1_tx).unwrap();
    assert!(!f_r1.iter().any(|f| f.id.starts_with("tls-gts-r4-")));
    assert!(f_r1.iter().any(|f| f.id.starts_with("tls-gts-r1-") && f.risk_level == RiskLevel::TransitionBuffer));
}

#[test]
fn config_audit_detects_gts_root_r4_pin_sm2_tlcp_and_ignores_gts_root_r1() {
    let certbot_r4 = "server = https://dv.acme-v02.api.pki.goog/directory\npreferred_chain = GTS Root R4\n";
    let f1 = audit_config_text("renewal.conf", certbot_r4).unwrap();
    assert!(f1.iter().any(|f| f.id.starts_with("cfg-gts-r4-") && f.recommendation.contains("GTS Root R1")));

    let k8s_r4 = "spec:\n  acme:\n    preferredChain: \"GTS Root R4\"\n";
    let f2 = audit_config_text("issuer.yaml", k8s_r4).unwrap();
    assert!(f2.iter().any(|f| f.id.starts_with("cfg-gts-r4-")));

    let clean_r1 = "preferred_chain = GTS Root R1\n";
    let f3 = audit_config_text("clean.conf", clean_r1).unwrap();
    assert!(!f3.iter().any(|f| f.id.starts_with("cfg-gts-r4-")));

    let gm_nginx = "enable_ntls on;\nssl_ciphers ECC-SM2-SM4-CBC-SM3:ECDHE-SM2-SM4-GCM-SM3;\n";
    let f4 = audit_config_text("tongsuo.conf", gm_nginx).unwrap();
    assert!(f4.iter().any(|f| f.id.starts_with("cfg-gm-sm2-") && f.rationale.contains("Not affected by Chrome")));
}

#[test]
fn x509_sm2_real_openssl_cert_inventoried_read_only() {
    if let Some(pem) = openssl_make_cert(&["-newkey", "SM2"]) {
        let f = audit_x509_bytes("sm2.pem", &pem).unwrap();
        assert_eq!(f[0].risk_level, RiskLevel::High);
        assert!(f[0].algorithm.contains("SM2"));
        assert!(!f[0].nsa_dec2_category.contains("Chrome 2027-03-15 ECDSA P-256 CA Distrust"));
    }
}
