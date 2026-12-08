use base64::Engine;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::secret_guard::enforce_secret_guard;
use crate::types::{CryptoAssetKind, CryptoFinding, PqcGuardError, RiskLevel};

// Standard OIDs for ECC curves & NIST FIPS 203/204/205 PQC algorithms
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7"; // NIST P-256
const OID_SECP256K1: &str = "1.3.132.0.10";
const OID_SECP384R1: &str = "1.3.132.0.34"; // NIST P-384
const OID_SECP521R1: &str = "1.3.132.0.35"; // NIST P-521
const OID_SM2: &str = "1.2.156.10197.1.301"; // Chinese National Crypto GM/T 0003 SM2 (sm2p256v1)
const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_X25519: &str = "1.3.101.110";
const OID_X448: &str = "1.3.101.111";
const OID_DSA: &str = "1.2.840.10040.4.1";

// NIST FIPS 204 ML-DSA
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";

// NIST FIPS 203 ML-KEM
const OID_ML_KEM_512: &str = "2.16.840.1.101.3.4.4.1";
const OID_ML_KEM_768: &str = "2.16.840.1.101.3.4.4.2";
const OID_ML_KEM_1024: &str = "2.16.840.1.101.3.4.4.3";

/// Parse X.509 PEM or DER certificate bytes and classify under the NSA 2026-12-02 PQC policy.
pub fn audit_x509_bytes(source: &str, raw: &[u8]) -> Result<Vec<CryptoFinding>, PqcGuardError> {
    // Check UTF-8 text inputs for accidental private keys
    if let Ok(as_str) = std::str::from_utf8(raw) {
        enforce_secret_guard(as_str, true)?;
    }

    let mut der_blobs: Vec<Vec<u8>> = Vec::new();
    if let Ok(text) = std::str::from_utf8(raw) {
        if text.contains("-----BEGIN") {
            let pems = ::pem::parse_many(text)
                .map_err(|e| PqcGuardError::ParseError(format!("Invalid PEM block: {e}")))?;
            for block in pems {
                if block.tag().contains("CERTIFICATE") {
                    der_blobs.push(block.into_contents());
                }
            }
        }
    }
    if der_blobs.is_empty() {
        der_blobs.push(raw.to_vec());
    }

    let mut findings = Vec::new();
    for (idx, der) in der_blobs.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| PqcGuardError::ParseError(format!("Invalid X.509 DER certificate: {e}")))?;
        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();
        let is_ca = cert
            .basic_constraints()
            .ok()
            .flatten()
            .map(|bc| bc.value.ca)
            .unwrap_or(false);
        let spki = cert.public_key();
        let alg_oid = spki.algorithm.algorithm.to_id_string();
        let param_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string());

        let (alg_name, bits, risk, mut nsa_cat, mut rationale, mut rec) =
            classify_x509_key(&alg_oid, param_oid.as_deref(), spki);

        // Distinguish Chrome 2027-03-15 ECDSA P-256 CA distrust (Intermediate/Root CA keys, NOT leaf keys)
        if alg_oid == OID_EC_PUBLIC_KEY && param_oid.as_deref() == Some(OID_PRIME256V1) {
            if is_ca {
                nsa_cat = "Chrome 2027-03-15 ECDSA P-256 CA Distrust + Priority-1 256-bit ECC";
                rationale = "Intermediate or Root CA certificate uses ECDSA P-256 (secp256r1). Starting March 15, 2027 (Chrome 164+), Chrome stops trusting certificate chains with ECDSA P-256 at the CA level (roots/intermediates, not leaf keys), triggering full-page browser interstitials.".into();
                rec = "Replace this P-256 CA chain immediately: reissue under RSA-3072/4096 (e.g., Google Trust Services --preferred-chain \"GTS Root R1\") or ECDSA P-384 (e.g., Let's Encrypt P-384), and track NIST FIPS 204 ML-DSA / Merkle Tree Certificates.".into();
            } else {
                rationale.push_str(" Note: Chrome's March 15, 2027 P-256 distrust checks Intermediate and Root CA keys in the chain (not subscriber leaf keys); inspect the full chain with `openssl s_client -showcerts` to confirm the issuing CA is not P-256 or GTS Root R4/WE1.");
            }
        }

        if is_gts_root_r1_chain(&subject, &issuer) && !is_gts_root_r4_or_ecdsa_intermediate(&subject, &issuer) {
            rationale.push_str(" Chain uses Google Trust Services GTS Root R1 (RSA-4096), which is GTS's recommended interim chain avoiding Chrome's 2027-03-15 ECDSA P-256 CA distrust.");
        }

        findings.push(CryptoFinding {
            id: format!("x509-{idx}-{}", sanitize_id(source)),
            kind: CryptoAssetKind::X509Certificate,
            source: source.to_string(),
            subject: if subject.is_empty() {
                format!("Certificate #{idx}")
            } else {
                subject.clone()
            },
            algorithm: alg_name,
            oid: Some(param_oid.unwrap_or_else(|| alg_oid.clone())),
            key_bits: bits,
            risk_level: risk,
            nsa_dec2_category: nsa_cat.into(),
            rationale,
            recommendation: rec,
        });

        // Flag Google Trust Services GTS Root R4 / WE1-WE5 ECDSA chains with GTS Root R1 migration advice
        if is_gts_root_r4_or_ecdsa_intermediate(&subject, &issuer) {
            findings.push(CryptoFinding {
                id: format!("x509-gts-r4-{idx}-{}", sanitize_id(source)),
                kind: CryptoAssetKind::X509Certificate,
                source: source.to_string(),
                subject: format!("{} (Issuer: {})", if subject.is_empty() { format!("Certificate #{idx}") } else { subject.clone() }, issuer),
                algorithm: "Google Trust Services GTS Root R4 / WE1–WE5 Chain".into(),
                oid: None,
                key_bits: bits,
                risk_level: RiskLevel::Critical,
                nsa_dec2_category: "GTS Root R4 Deprecation & Chrome 2027-03-15 P-256 CA Cutoff".into(),
                rationale: "Certificate chains through Google Trust Services GTS Root R4 (or GlobalSign ECC Root CA - R4 / WE1–WE5 ECDSA intermediates). In Dec 2026 GTS halted ECDSA P-256 intermediate issuance under GTS Root R4 and shifted default ACME issuance to RSA under GTS Root R1 ahead of Chrome's March 15, 2027 ECDSA P-256 CA distrust.".into(),
                recommendation: "Migrate ACME issuance to GTS Root R1 (RSA-3072/4096): `certbot certonly --server https://dv.acme-v02.api.pki.goog/directory --key-type rsa --rsa-key-size 3072 --preferred-chain \"GTS Root R1\" -d yourdomain.com` or `acme.sh --issue -d yourdomain.com --server google --keylength 3072 --preferred-chain \"GTS Root R1\"` (or switch to Let's Encrypt ECDSA P-384).".into(),
            });
        }

        // Also check signature algorithm for classically broken SHA-1 / MD5
        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
        if matches!(
            sig_oid.as_str(),
            "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1"
        ) {
            findings.push(CryptoFinding {
                id: format!("x509-sig-{idx}-{}", sanitize_id(source)),
                kind: CryptoAssetKind::X509Certificate,
                source: source.to_string(),
                subject: format!("{subject} (signature)"),
                algorithm: format!("Legacy Weak Signature ({sig_oid})"),
                oid: Some(sig_oid),
                key_bits: None,
                risk_level: RiskLevel::Critical,
                nsa_dec2_category: "Classically Broken Signature Hash".into(),
                rationale: "Certificate is signed with MD5 or SHA-1, which is classically broken today.".into(),
                recommendation: "Reissue certificate immediately with SHA-384+ or NIST FIPS 204 ML-DSA.".into(),
            });
        }
    }

    Ok(findings)
}

fn classify_x509_key(
    alg_oid: &str,
    param_oid: Option<&str>,
    spki: &SubjectPublicKeyInfo<'_>,
) -> (String, Option<u32>, RiskLevel, &'static str, String, String) {
    // NIST PQC OIDs first
    match alg_oid {
        OID_ML_DSA_44 => return (
            "ML-DSA-44 (FIPS 204)".into(),
            Some(1312 * 8),
            RiskLevel::PqcReady,
            "NIST FIPS 204 PQC Signature",
            "Certificate uses NIST FIPS 204 ML-DSA-44 lattice-based post-quantum signature.".into(),
            "No classical replacement needed; ensure peer trust stores support FIPS 204.".into(),
        ),
        OID_ML_DSA_65 => return (
            "ML-DSA-65 (FIPS 204)".into(),
            Some(1952 * 8),
            RiskLevel::PqcReady,
            "NIST FIPS 204 PQC Signature",
            "Certificate uses NIST FIPS 204 ML-DSA-65 (CNSA 2.0 target parameter set).".into(),
            "Compliant with NIST post-quantum migration targets.".into(),
        ),
        OID_ML_DSA_87 => return (
            "ML-DSA-87 (FIPS 204)".into(),
            Some(2592 * 8),
            RiskLevel::PqcReady,
            "NIST FIPS 204 PQC Signature",
            "Certificate uses NIST FIPS 204 ML-DSA-87 (highest NIST security level 5).".into(),
            "Compliant with CNSA 2.0 and NIST FIPS 204.".into(),
        ),
        OID_ML_KEM_512 | OID_ML_KEM_768 | OID_ML_KEM_1024 => {
            let name = match alg_oid {
                OID_ML_KEM_512 => "ML-KEM-512 (FIPS 203)",
                OID_ML_KEM_768 => "ML-KEM-768 (FIPS 203)",
                _ => "ML-KEM-1024 (FIPS 203)",
            };
            return (
                name.into(),
                None,
                RiskLevel::PqcReady,
                "NIST FIPS 203 PQC KEM",
                format!("Certificate key uses NIST FIPS 203 {name}."),
                "Compliant with NIST PQC key encapsulation standards.".into(),
            );
        }
        s if s.starts_with("2.16.840.1.101.3.4.3.2") || s.starts_with("2.16.840.1.101.3.4.3.3") => {
            return (
                "SLH-DSA (FIPS 205)".into(),
                None,
                RiskLevel::PqcReady,
                "NIST FIPS 205 Stateless Hash-Based Signature",
                "Certificate uses NIST FIPS 205 SLH-DSA stateless hash-based post-quantum signature.".into(),
                "Compliant with NIST FIPS 205.".into(),
            );
        }
        OID_ED25519 => return (
            "Ed25519".into(),
            Some(256),
            RiskLevel::Critical,
            "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
            "Ed25519 is a 256-bit elliptic curve outside the CNSA 1.0 interim transition set; prioritized for immediate replacement under the 2026-12-02 NSA/CISA advisory.".into(),
            "Rotate to P-384 / RSA-3072+ immediately as an interim CNSA 1.0 buffer, and plan migration to FIPS 204 ML-DSA.".into(),
        ),
        OID_X25519 => return (
            "X25519".into(),
            Some(256),
            RiskLevel::Critical,
            "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
            "Standalone X25519 is a 256-bit non-CNSA elliptic curve prioritized under the 2026-12-02 advisory.".into(),
            "Upgrade key agreement to hybrid X25519MLKEM768 or SecP384r1MLKEM1024.".into(),
        ),
        OID_ED448 | OID_X448 => return (
            if alg_oid == OID_ED448 { "Ed448".into() } else { "X448".into() },
            Some(448),
            RiskLevel::TransitionBuffer,
            "Higher-Bit Classical Curve (Still Quantum-Vulnerable)",
            "448-bit curve avoids 256-bit priority-1 alert but remains vulnerable to Shor's algorithm.".into(),
            "Plan migration to NIST FIPS 203/204 PQC equivalents.".into(),
        ),
        OID_DSA => return (
            "DSA".into(),
            None,
            RiskLevel::Critical,
            "Deprecated Classical DSA",
            "DSA is deprecated and classically/quantum weak.".into(),
            "Replace immediately with ML-DSA or interim RSA-3072+/P-384.".into(),
        ),
        OID_SM2 => return (
            "SM2 (GM/T 0003 sm2p256v1)".into(),
            Some(256),
            RiskLevel::High,
            "Chinese National Crypto SM2 (Read-Only Inventory · Not Chrome WebPKI P-256)",
            "Certificate uses Chinese National Cryptography SM2 (256-bit elliptic curve). SM2 is not impacted by Chrome's March 15, 2027 WebPKI P-256 CA cutoff, but remains a classical 256-bit curve to inventory for future China NGCC PQC standards. Read-only CBOM inventory only; not a statutory GB/T 39786 assessment.".into(),
            "Retain compliant SM2/TLCP certificates where domestically mandated, keep public international browsers on separate TLS 1.3 (P-384 / GTS Root R1 + X25519MLKEM768) listeners, and track Tongsuo/GmSSL NGCC updates.".into(),
        ),
        _ => {}
    }

    // ECDSA curves
    if alg_oid == OID_EC_PUBLIC_KEY {
        return match param_oid {
            Some(OID_SM2) => (
                "SM2 (GM/T 0003 sm2p256v1)".into(),
                Some(256),
                RiskLevel::High,
                "Chinese National Crypto SM2 (Read-Only Inventory · Not Chrome WebPKI P-256)",
                "Certificate uses Chinese National Cryptography SM2 (256-bit elliptic curve). Not impacted by Chrome's March 15, 2027 WebPKI P-256 CA cutoff; logged read-only for future NGCC PQC migration tracking (not a statutory GB/T 39786 report).".into(),
                "Maintain compliant SM2/TLCP listener separately from public WebPKI TLS 1.3 (P-384 / GTS Root R1 + X25519MLKEM768) and track Tongsuo/GmSSL NGCC PQC milestones.".into(),
            ),
            Some(OID_PRIME256V1) => (
                "ECDSA P-256 (secp256r1)".into(),
                Some(256),
                RiskLevel::Critical,
                "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
                "NIST P-256 (256-bit ECC) falls outside CNSA 1.0's P-384 floor and is prioritized for accelerated replacement in the 2026-12-02 NSA/CISA advisory.".into(),
                "Rotate immediately to P-384 / RSA-3072+ as interim CNSA 1.0 buffer, and target FIPS 204 ML-DSA.".into(),
            ),
            Some(OID_SECP256K1) => (
                "ECDSA secp256k1".into(),
                Some(256),
                RiskLevel::Critical,
                "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
                "secp256k1 is a 256-bit elliptic curve prioritized alongside P-256/Curve25519.".into(),
                "Replace certificate/TLS usage with P-384 interim or FIPS 204 ML-DSA.".into(),
            ),
            Some(OID_SECP384R1) => (
                "ECDSA P-384 (secp384r1)".into(),
                Some(384),
                RiskLevel::TransitionBuffer,
                "CNSA 1.0 Interim Transition Buffer",
                "P-384 is retained as an interim CNSA 1.0 transition buffer per the 2026-12-02 NSA guidance, though still vulnerable to future large-scale quantum computers.".into(),
                "Maintain in CBOM inventory; prioritize replacing 256-bit ECC first, then migrate P-384 to FIPS 204 ML-DSA.".into(),
            ),
            Some(OID_SECP521R1) => (
                "ECDSA P-521 (secp521r1)".into(),
                Some(521),
                RiskLevel::TransitionBuffer,
                "CNSA 1.0 Interim Transition Buffer",
                "P-521 exceeds the 256-bit priority alert threshold and acts as an interim transition buffer.".into(),
                "Track in CBOM for scheduled migration to FIPS 204 ML-DSA.".into(),
            ),
            _ => (
                format!("ECDSA (curve OID: {})", param_oid.unwrap_or("unknown")),
                None,
                RiskLevel::High,
                "Classical Elliptic Curve",
                "Elliptic curve public key is vulnerable to Shor's algorithm.".into(),
                "Inventory and plan migration to FIPS 204 ML-DSA.".into(),
            ),
        };
    }

    // RSA keys
    if alg_oid == OID_RSA_ENCRYPTION {
        let bits = match spki.parsed() {
            Ok(PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
            _ => None,
        };
        return match bits {
            Some(b) if b < 2048 => (
                format!("RSA-{b}"),
                Some(b),
                RiskLevel::Critical,
                "Classically Weak RSA (< 2048-bit)",
                format!("RSA-{b} is weak even against classical adversaries today."),
                "Replace immediately with RSA-3072+/P-384 interim or FIPS 204 ML-DSA.".into(),
            ),
            Some(b) if b < 3072 => (
                format!("RSA-{b}"),
                Some(b),
                RiskLevel::High,
                "Below CNSA 1.0 Floor (RSA-2048)",
                format!("RSA-{b} falls below the CNSA 1.0 3072-bit transition floor and is vulnerable to Shor's algorithm."),
                "Upgrade interim certificates to RSA-3072/4096 or P-384 now while planning ML-DSA rollout.".into(),
            ),
            Some(b) => (
                format!("RSA-{b}"),
                Some(b),
                RiskLevel::TransitionBuffer,
                "CNSA 1.0 Interim Transition Buffer (RSA >= 3072)",
                format!("RSA-{b} meets the CNSA 1.0 interim transition floor noted in the 2026-12-02 NSA advisory (lower urgency than 256-bit ECC, but still Shor-vulnerable long term)."),
                "Keep as interim buffer while eliminating 256-bit ECC first; schedule FIPS 204 ML-DSA migration.".into(),
            ),
            None => (
                "RSA (unknown key size)".into(),
                None,
                RiskLevel::High,
                "Classical RSA",
                "RSA public key is vulnerable to Shor's algorithm.".into(),
                "Inspect key length and plan migration to FIPS 204 ML-DSA.".into(),
            ),
        };
    }

    (
        format!("Unknown Public Key OID ({alg_oid})"),
        None,
        RiskLevel::Conditional,
        "Unclassified OID",
        format!("Unrecognized SPKI algorithm OID {alg_oid}."),
        "Verify whether this OID corresponds to a custom or newer PQC draft algorithm.".into(),
    )
}

/// Audit OpenSSH `.pub` or `authorized_keys` content.
pub fn audit_openssh_pubkeys(source: &str, content: &str) -> Result<Vec<CryptoFinding>, PqcGuardError> {
    enforce_secret_guard(content, true)?;
    let mut findings = Vec::new();
    for (line_no, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Handle authorized_keys options before the key type
        let Some(key_idx) = tokens.iter().position(|t| {
            t.starts_with("ssh-")
                || t.starts_with("ecdsa-sha2-")
                || t.starts_with("sk-ssh-")
                || t.starts_with("sk-ecdsa-")
                || t.starts_with("mldsa")
        }) else {
            continue;
        };
        let key_type = tokens[key_idx];
        let b64 = tokens.get(key_idx + 1).copied().unwrap_or("");
        let comment = tokens
            .get(key_idx + 2)
            .map(|_| tokens[key_idx + 2..].join(" "))
            .unwrap_or_else(|| format!("line {}", line_no + 1));

        let (alg, bits, risk, cat, rationale, rec) = match key_type {
            "ssh-mldsa87-p384" | "mldsa87-p384" | "ssh-mldsa44-ed25519" | "ssh-mldsa65-p256" => (
                format!("OpenSSH {key_type} (Composite ML-DSA)"),
                None,
                RiskLevel::PqcReady,
                "OpenSSH Composite ML-DSA Post-Quantum Auth Key (Dec 2026)",
                format!("SSH key uses OpenSSH composite post-quantum signature algorithm {key_type} (NIST FIPS 204 ML-DSA paired with classical ECC)."),
                "Verify remote sshd versions support this composite key type and keep hybrid KEX (mlkem768x25519-sha256) active.".into(),
            ),
            "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => (
                format!("OpenSSH {key_type}"),
                Some(256),
                RiskLevel::Critical,
                "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
                "SSH Ed25519 authentication key uses a 256-bit Curve25519 key (prioritized under 2026-12-02 NSA advisory; note OpenSSH 9.9+ already protects session key exchange with sntrup761/mlkem768x25519-sha256, but host/user auth keys remain classical).".into(),
                "Ensure OpenSSH >= 10.0 with mlkem768x25519-sha256 KEX enabled; inventory Ed25519 auth keys for PQC auth migration and prefer interim RSA-4096/P-384 where CNSA 1.0 compliance is required.".into(),
            ),
            "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => (
                format!("OpenSSH {key_type}"),
                Some(256),
                RiskLevel::Critical,
                "Priority-1 Non-CNSA 256-bit ECC (2026-12-02 Advisory)",
                "SSH NIST P-256 key falls into the 256-bit ECC priority-1 category.".into(),
                "Rotate to P-384 / RSA-4096 interim and track OpenSSH ML-DSA user/host key support.".into(),
            ),
            "ecdsa-sha2-nistp384" => (
                "OpenSSH ecdsa-sha2-nistp384".into(),
                Some(384),
                RiskLevel::TransitionBuffer,
                "CNSA 1.0 Interim Transition Buffer",
                "SSH P-384 key meets CNSA 1.0 interim transition floor; still quantum-vulnerable long term.".into(),
                "Verify OpenSSH >= 10.0 hybrid KEX (mlkem768x25519-sha256) and track PQC auth rollout.".into(),
            ),
            "ecdsa-sha2-nistp521" => (
                "OpenSSH ecdsa-sha2-nistp521".into(),
                Some(521),
                RiskLevel::TransitionBuffer,
                "CNSA 1.0 Interim Transition Buffer",
                "SSH P-521 key serves as interim buffer; still vulnerable to Shor's algorithm.".into(),
                "Verify OpenSSH hybrid KEX and inventory for PQC signature migration.".into(),
            ),
            "ssh-dss" => (
                "OpenSSH ssh-dss (DSA-1024)".into(),
                Some(1024),
                RiskLevel::Critical,
                "Classically Broken DSA",
                "SSH DSA-1024 is classically broken and removed in modern OpenSSH.".into(),
                "Revoke and replace immediately.".into(),
            ),
            "ssh-rsa" => {
                let rsa_bits = parse_openssh_rsa_bits(b64);
                match rsa_bits {
                    Some(b) if b < 2048 => (
                        format!("OpenSSH ssh-rsa ({b}-bit)"),
                        Some(b),
                        RiskLevel::Critical,
                        "Classically Weak RSA (< 2048-bit)",
                        format!("OpenSSH RSA-{b} is classically insecure."),
                        "Revoke immediately and regenerate with RSA-4096 interim + OpenSSH >= 10.0 PQC KEX.".into(),
                    ),
                    Some(b) if b < 3072 => (
                        format!("OpenSSH ssh-rsa ({b}-bit)"),
                        Some(b),
                        RiskLevel::High,
                        "Below CNSA 1.0 Floor (RSA-2048)",
                        format!("OpenSSH RSA-{b} is below CNSA 1.0 3072-bit transition floor."),
                        "Rotate to RSA-4096 or P-384 interim and ensure rsa-sha2-512 (not SHA-1) is enforced.".into(),
                    ),
                    Some(b) => (
                        format!("OpenSSH ssh-rsa ({b}-bit)"),
                        Some(b),
                        RiskLevel::TransitionBuffer,
                        "CNSA 1.0 Interim Transition Buffer (RSA >= 3072)",
                        format!("OpenSSH RSA-{b} meets the CNSA 1.0 interim floor; still Shor-vulnerable long term."),
                        "Ensure OpenSSH >= 10.0 PQC hybrid KEX is active and track PQC SSH auth standards.".into(),
                    ),
                    None => (
                        "OpenSSH ssh-rsa (unparsed modulus)".into(),
                        None,
                        RiskLevel::High,
                        "Classical RSA",
                        "OpenSSH RSA public key (modulus length could not be decoded).".into(),
                        "Inspect key size (`ssh-keygen -lf`) and ensure >= 3072 bits interim.".into(),
                    ),
                }
            }
            other => (
                format!("OpenSSH {other}"),
                None,
                RiskLevel::Conditional,
                "Unclassified SSH Key",
                format!("Encountered SSH key type {other}."),
                "Review against NIST FIPS 203/204 guidance.".into(),
            ),
        };

        findings.push(CryptoFinding {
            id: format!("ssh-{}-{}", line_no + 1, sanitize_id(source)),
            kind: CryptoAssetKind::OpenSshPublicKey,
            source: format!("{source}:{}", line_no + 1),
            subject: comment,
            algorithm: alg,
            oid: None,
            key_bits: bits,
            risk_level: risk,
            nsa_dec2_category: cat.into(),
            rationale,
            recommendation: rec,
        });
    }
    Ok(findings)
}

fn parse_openssh_rsa_bits(b64: &str) -> Option<u32> {
    fn read_slice<'a>(buf: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
        if *cursor + 4 > buf.len() {
            return None;
        }
        let len = u32::from_be_bytes(buf[*cursor..*cursor + 4].try_into().ok()?) as usize;
        *cursor += 4;
        if *cursor + len > buf.len() {
            return None;
        }
        let out = &buf[*cursor..*cursor + len];
        *cursor += len;
        Some(out)
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let mut pos = 0usize;
    let kt = read_slice(&raw, &mut pos)?;
    if kt != b"ssh-rsa" {
        return None;
    }
    let _e = read_slice(&raw, &mut pos)?;
    let n = read_slice(&raw, &mut pos)?;
    // Strip leading zero sign byte from SSH mpint
    let trimmed = if n.first() == Some(&0) && n.len() > 1 {
        &n[1..]
    } else {
        n
    };
    if trimmed.is_empty() {
        return None;
    }
    let leading_zeros = trimmed[0].leading_zeros();
    Some((trimmed.len() as u32) * 8 - leading_zeros)
}

/// Offline parser for user-pasted `openssl s_client -connect host:443 -groups X25519MLKEM768` output.
/// Preserves zero-network Chrome/Edge/Firefox extension guarantees while auditing real TLS endpoints.
pub fn audit_openssl_sclient_transcript(
    source: &str,
    transcript: &str,
) -> Result<Vec<CryptoFinding>, PqcGuardError> {
    enforce_secret_guard(transcript, true)?;
    let mut findings = Vec::new();
    let lower = transcript.to_ascii_lowercase();

    // 1. Check negotiated key exchange / peer temp key
    let has_hybrid_kex = lower.contains("x25519mlkem768")
        || lower.contains("secp256r1mlkem768")
        || lower.contains("secp384r1mlkem1024")
        || lower.contains("mlkem768")
        || lower.contains("mlkem1024")
        || lower.contains("x25519kyber768");

    if has_hybrid_kex {
        let group = if lower.contains("x25519mlkem768") {
            "X25519MLKEM768 (FIPS 203 Hybrid)"
        } else if lower.contains("secp384r1mlkem1024") {
            "SecP384r1MLKEM1024 (FIPS 203 Hybrid)"
        } else if lower.contains("secp256r1mlkem768") {
            "SecP256r1MLKEM768 (FIPS 203 Hybrid)"
        } else {
            "ML-KEM Hybrid Key Exchange"
        };
        findings.push(CryptoFinding {
            id: format!("tls-kex-{}", sanitize_id(source)),
            kind: CryptoAssetKind::TlsTranscript,
            source: source.to_string(),
            subject: "Negotiated TLS Key Exchange".into(),
            algorithm: group.into(),
            oid: None,
            key_bits: None,
            risk_level: RiskLevel::PqcReady,
            nsa_dec2_category: "NIST FIPS 203 Hybrid TLS Key Exchange".into(),
            rationale: format!("Transcript confirms endpoint negotiated post-quantum hybrid key exchange ({group}), mitigating Harvest-Now-Decrypt-Later interception."),
            recommendation: "Verify leaf certificate signature roadmap (ML-DSA) and ensure TLS 1.2 fallback is restricted where possible.".into(),
        });
    } else if lower.contains("server temp key:")
        || lower.contains("peer temp key:")
        || lower.contains("negotiated tls1.3 group:")
        || lower.contains("protocol  :")
        || lower.contains("protocol:")
    {
        let negotiated = extract_line_value(transcript, "Server Temp Key:")
            .or_else(|| extract_line_value(transcript, "Peer Temp Key:"))
            .or_else(|| extract_line_value(transcript, "Negotiated TLS1.3 group:"))
            .unwrap_or_else(|| "Classical Key Exchange (No ML-KEM Hybrid)".into());

        let is_256_ecc = negotiated.to_ascii_lowercase().contains("x25519")
            || negotiated.to_ascii_lowercase().contains("p-256")
            || negotiated.to_ascii_lowercase().contains("prime256v1")
            || negotiated.to_ascii_lowercase().contains("256 bits");

        findings.push(CryptoFinding {
            id: format!("tls-kex-{}", sanitize_id(source)),
            kind: CryptoAssetKind::TlsTranscript,
            source: source.to_string(),
            subject: "Negotiated TLS Key Exchange".into(),
            algorithm: negotiated.clone(),
            oid: None,
            key_bits: if is_256_ecc { Some(256) } else { None },
            risk_level: if is_256_ecc {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            },
            nsa_dec2_category: if is_256_ecc {
                "Priority-1 Non-CNSA 256-bit ECC Key Exchange (HNDL Risk)".into()
            } else {
                "Classical TLS Key Exchange (HNDL Risk)".into()
            },
            rationale: format!(
                "Endpoint negotiated classical key exchange ({negotiated}) without ML-KEM hybrid protection. Recorded TLS traffic is exposed to Harvest-Now-Decrypt-Later."
            ),
            recommendation: "Enable TLS 1.3 hybrid group X25519MLKEM768 (requires OpenSSL >= 3.5, Go >= 1.24, BoringSSL, or Cloudflare/CDN PQC edge termination).".into(),
        });
    }

    // 2. Check TLS protocol version
    if lower.contains("tlsv1.0") || lower.contains("tlsv1.1") || lower.contains("tlsv1.2") {
        let is_legacy = lower.contains("tlsv1.0") || lower.contains("tlsv1.1");
        findings.push(CryptoFinding {
            id: format!("tls-proto-{}", sanitize_id(source)),
            kind: CryptoAssetKind::TlsTranscript,
            source: source.to_string(),
            subject: "Negotiated TLS Protocol Version".into(),
            algorithm: if is_legacy { "TLS 1.0/1.1" } else { "TLS 1.2" }.into(),
            oid: None,
            key_bits: None,
            risk_level: if is_legacy {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            },
            nsa_dec2_category: "Pre-TLS 1.3 Protocol".into(),
            rationale: "PQC hybrid key exchange (X25519MLKEM768) requires TLS 1.3.".into(),
            recommendation: "Upgrade server configuration to TLS 1.3 with X25519MLKEM768 preferred.".into(),
        });
    }

    // 3. Parse any embedded PEM certificates in the s_client transcript (`-showcerts`)
    if transcript.contains("-----BEGIN CERTIFICATE-----") {
        if let Ok(cert_findings) = audit_x509_bytes(source, transcript.as_bytes()) {
            findings.extend(cert_findings);
        }
    }

    // 4. Detect Google Trust Services GTS Root R4 / WE1-WE5 chains directly in text transcript lines
    let already_flagged_gts_r4 = findings.iter().any(|f| f.id.starts_with("x509-gts-r4-"));
    if !already_flagged_gts_r4 && text_mentions_gts_r4_chain(&lower) {
        findings.push(CryptoFinding {
            id: format!("tls-gts-r4-{}", sanitize_id(source)),
            kind: CryptoAssetKind::TlsTranscript,
            source: source.to_string(),
            subject: "Certificate Chain (Google Trust Services GTS Root R4 / WE1–WE5)".into(),
            algorithm: "GTS Root R4 / ECDSA Intermediate Chain".into(),
            oid: None,
            key_bits: None,
            risk_level: RiskLevel::Critical,
            nsa_dec2_category: "GTS Root R4 Deprecation & Chrome 2027-03-15 P-256 CA Cutoff".into(),
            rationale: "TLS transcript chains through Google Trust Services GTS Root R4 (or WE1–WE5 / GTS CA 1P5 ECDSA intermediates). GTS suspended P-256 intermediate issuance under GTS Root R4 and shifted default ACME issuance to RSA under GTS Root R1 ahead of Chrome's March 15, 2027 P-256 CA distrust (note Chrome checks Intermediate/Root CA keys, not leaf keys).".into(),
            recommendation: "Reissue with `--preferred-chain \"GTS Root R1\"` (RSA-3072/4096) via certbot (`--server https://dv.acme-v02.api.pki.goog/directory --key-type rsa --rsa-key-size 3072 --preferred-chain \"GTS Root R1\"`) or acme.sh (`--server google --keylength 3072 --preferred-chain \"GTS Root R1\"`), or migrate to Let's Encrypt ECDSA P-384.".into(),
        });
    } else if !already_flagged_gts_r4 && lower.contains("gts root r1") {
        findings.push(CryptoFinding {
            id: format!("tls-gts-r1-{}", sanitize_id(source)),
            kind: CryptoAssetKind::TlsTranscript,
            source: source.to_string(),
            subject: "Certificate Chain (Google Trust Services GTS Root R1)".into(),
            algorithm: "GTS Root R1 (RSA-4096 Interim Chain)".into(),
            oid: None,
            key_bits: Some(4096),
            risk_level: RiskLevel::TransitionBuffer,
            nsa_dec2_category: "CNSA 1.0 Interim RSA Root (Avoids Chrome 2027-03-15 P-256 CA Cutoff)".into(),
            rationale: "Transcript chains to Google Trust Services GTS Root R1 (RSA-4096), which avoids Chrome's March 15, 2027 ECDSA P-256 CA distrust while serving as GTS's recommended interim transition root.".into(),
            recommendation: "Ensure TLS 1.3 hybrid X25519MLKEM768 is active alongside GTS Root R1 and track Merkle Tree Certificates / ML-DSA.".into(),
        });
    }

    if findings.is_empty() {
        return Err(PqcGuardError::ParseError(
            "No recognizable OpenSSL s_client fields or PEM certificate found in pasted text.".into(),
        ));
    }

    Ok(findings)
}

/// Audit TLS/service configuration, smart contracts, ZK circuits, and dependency manifests
/// (Nginx, Caddy, HAProxy, Envoy, OpenSSL, `go.mod`, `Dockerfile`, `Cargo.toml`, `package.json`, `.sol`, `.circom`, etc.).
pub fn audit_config_text(source: &str, content: &str) -> Result<Vec<CryptoFinding>, PqcGuardError> {
    enforce_secret_guard(content, true)?;
    let mut findings = Vec::new();
    let lower_src = source.to_ascii_lowercase();
    let is_code_or_manifest = lower_src.ends_with(".sol")
        || lower_src.ends_with(".circom")
        || lower_src.ends_with(".rs")
        || lower_src.ends_with(".go")
        || lower_src.ends_with(".ts")
        || lower_src.ends_with(".js")
        || lower_src.ends_with(".mjs")
        || lower_src.ends_with(".py")
        || lower_src.ends_with("cargo.toml")
        || lower_src.ends_with("package.json")
        || lower_src.ends_with("requirements.txt")
        || lower_src.ends_with("pyproject.toml")
        || lower_src.ends_with("foundry.toml")
        || lower_src.ends_with("remappings.txt");
    let mut bn254_hits = 0usize;
    let mut bls12_hits = 0usize;
    let mut leanxmss_hits = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Pairing-curve & Web3 PQ rules (BN254 classical break, BLS12-381 downgrade, leanXMSS/ERC-8517/8519)
        if bn254_hits < 5 && line_references_bn254(&lower) {
            bn254_hits += 1;
            findings.push(CryptoFinding {
                id: format!("cfg-bn254-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::RuntimeVersion,
                source: format!("{source}:{}", idx + 1),
                subject: truncate_subject(line, 120),
                algorithm: "BN254 / alt_bn128 Pairing Curve (~78-bit classical)".into(),
                oid: None,
                key_bits: Some(254),
                risk_level: RiskLevel::Critical,
                nsa_dec2_category: "Classically Weak Pairing Curve (EF 2026-12-06 BN254 Warning)".into(),
                rationale: "Detected BN254 / alt_bn128 pairing-curve or EVM ecPairing (0x08) reference. On 2026-12-06 the Ethereum Foundation warned that BN254 (~78-bit security) can no longer be trusted against well-resourced classical adversaries (accelerated by AI-assisted cryptanalysis). Immutable contracts hardcoding BN254 cannot be upgraded in place.".into(),
                recommendation: "Verify whether this BN254 verifier protects funds or unguarded ZK withdrawals; migrate upgradeable verifiers toward hash-based STARKs or higher-margin curves and confirm fallback safeguards.".into(),
            });
        }

        if bls12_hits < 5 && line_references_bls12_381(&lower) {
            bls12_hits += 1;
            findings.push(CryptoFinding {
                id: format!("cfg-bls12-381-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::RuntimeVersion,
                source: format!("{source}:{}", idx + 1),
                subject: truncate_subject(line, 120),
                algorithm: "BLS12-381 Pairing Curve (~117–120-bit classical)".into(),
                oid: None,
                key_bits: Some(381),
                risk_level: RiskLevel::High,
                nsa_dec2_category: "Downgraded Pairing Curve (2026-12-06 Revision · pq-devnet-2 Replacement Track)".into(),
                rationale: "Detected BLS12-381 pairing-curve dependency. Effective classical security estimates were revised down to ~117–120 bits (flagged on 2026-12-06 as no longer comfortably safe against nation-state/AI-assisted attacks, alongside Shor's quantum vulnerability); Ethereum consensus is prototyping hash-based leanXMSS replacements in pq-devnet-2.".into(),
                recommendation: "Inventory all BLS12-381 validator, bridge, and threshold-signature paths in CycloneDX CBOM and track hash-based / STARK PQ replacements (leanXMSS, ERC-8517, ERC-8519).".into(),
            });
        }

        if leanxmss_hits < 5 && line_references_leanxmss(&lower) {
            leanxmss_hits += 1;
            findings.push(CryptoFinding {
                id: format!("cfg-leanxmss-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::RuntimeVersion,
                source: format!("{source}:{}", idx + 1),
                subject: truncate_subject(line, 120),
                algorithm: "leanXMSS / Hash-Based PQ Consensus Track".into(),
                oid: None,
                key_bits: None,
                risk_level: RiskLevel::PqcReady,
                nsa_dec2_category: "Post-Quantum Hash-Based Signature Track (ERC-8517 / ERC-8519)".into(),
                rationale: "Detected hash-based post-quantum signature or keystore reference (leanXMSS / ERC-8517 / ERC-8519 / pq-devnet-2).".into(),
                recommendation: "Keep parameter sets aligned with current pq-devnet-2 client specs and enforce strict stateful XMSS key-index management.".into(),
            });
        }

        // Detect Go runtime version in go.mod (< 1.24 lacks default X25519MLKEM768)
        if lower_src.ends_with("go.mod") && lower.starts_with("go ") {
            let ver_str = line.split_whitespace().nth(1).unwrap_or("");
            if let Some((maj, min)) = parse_major_minor(ver_str) {
                if maj == 1 && min < 24 {
                    findings.push(CryptoFinding {
                        id: format!("go-ver-{}-{}", idx + 1, sanitize_id(source)),
                        kind: CryptoAssetKind::RuntimeVersion,
                        source: format!("{source}:{}", idx + 1),
                        subject: format!("Go toolchain {ver_str}"),
                        algorithm: format!("Go {ver_str} crypto/tls"),
                        oid: None,
                        key_bits: None,
                        risk_level: RiskLevel::High,
                        nsa_dec2_category: "Runtime Missing Default FIPS 203 Hybrid TLS (Go < 1.24)".into(),
                        rationale: format!("Go {ver_str} predates Go 1.24's built-in X25519MLKEM768 TLS 1.3 hybrid key exchange and crypto/mlkem standard library."),
                        recommendation: "Upgrade Go toolchain to >= 1.24 (and verify GODEBUG does not disable tlsmlkem).".into(),
                    });
                } else {
                    findings.push(CryptoFinding {
                        id: format!("go-ver-{}-{}", idx + 1, sanitize_id(source)),
                        kind: CryptoAssetKind::RuntimeVersion,
                        source: format!("{source}:{}", idx + 1),
                        subject: format!("Go toolchain {ver_str}"),
                        algorithm: format!("Go {ver_str} crypto/tls (X25519MLKEM768 default)"),
                        oid: None,
                        key_bits: None,
                        risk_level: RiskLevel::PqcReady,
                        nsa_dec2_category: "PQC-Capable TLS Runtime (Go >= 1.24)".into(),
                        rationale: format!("Go {ver_str} includes native FIPS 203 ML-KEM and enables X25519MLKEM768 by default in crypto/tls."),
                        recommendation: "Verify custom CurvePreferences overrides do not inadvertently drop X25519MLKEM768.".into(),
                    });
                }
            }
        }

        // Detect OpenSSL version pinned in Dockerfile / configs (< 3.5 lacks native ML-KEM/ML-DSA)
        if lower.contains("openssl") {
            if let Some(ver) = extract_openssl_version(&lower) {
                if let Some((maj, min)) = parse_major_minor(&ver) {
                    if maj < 3 || (maj == 3 && min < 5) {
                        findings.push(CryptoFinding {
                            id: format!("openssl-ver-{}-{}", idx + 1, sanitize_id(source)),
                            kind: CryptoAssetKind::RuntimeVersion,
                            source: format!("{source}:{}", idx + 1),
                            subject: format!("OpenSSL {ver}"),
                            algorithm: format!("OpenSSL {ver}"),
                            oid: None,
                            key_bits: None,
                            risk_level: RiskLevel::High,
                            nsa_dec2_category: "Runtime Missing Native FIPS 203/204/205 (OpenSSL < 3.5)".into(),
                            rationale: format!("OpenSSL {ver} lacks native NIST FIPS 203/204/205 support (introduced in OpenSSL 3.5)."),
                            recommendation: "Upgrade base image/runtime to OpenSSL >= 3.5 and enable X25519MLKEM768 in TLS group configuration.".into(),
                        });
                    }
                }
            }
        }

        // Detect legacy TLS directives (Nginx, HAProxy, Caddy, Apache, OpenSSL)
        if lower.contains("ssl_protocols") || lower.contains("ssl-default-bind-options") || lower.contains("minprotocol") {
            if lower.contains("tlsv1 ") || lower.contains("tlsv1;") || lower.contains("tlsv1.1") {
                findings.push(CryptoFinding {
                    id: format!("cfg-tls-{}-{}", idx + 1, sanitize_id(source)),
                    kind: CryptoAssetKind::ConfigDirective,
                    source: format!("{source}:{}", idx + 1),
                    subject: line.to_string(),
                    algorithm: "TLS 1.0 / TLS 1.1 Enabled".into(),
                    oid: None,
                    key_bits: None,
                    risk_level: RiskLevel::Critical,
                    nsa_dec2_category: "Deprecated TLS Protocol".into(),
                    rationale: "Configuration enables deprecated TLS 1.0/1.1 protocols.".into(),
                    recommendation: "Restrict protocol configuration to TLSv1.3 (with TLSv1.2 only if strictly required for legacy clients).".into(),
                });
            } else if lower.contains("tlsv1.2") && !lower.contains("tlsv1.3") {
                findings.push(CryptoFinding {
                    id: format!("cfg-tls12-{}-{}", idx + 1, sanitize_id(source)),
                    kind: CryptoAssetKind::ConfigDirective,
                    source: format!("{source}:{}", idx + 1),
                    subject: line.to_string(),
                    algorithm: "TLS 1.2 Only (No TLS 1.3)".into(),
                    oid: None,
                    key_bits: None,
                    risk_level: RiskLevel::High,
                    nsa_dec2_category: "Missing TLS 1.3 PQC Prerequisite".into(),
                    rationale: "TLS 1.3 is required to negotiate X25519MLKEM768 hybrid key exchange.".into(),
                    recommendation: "Enable TLSv1.3 and configure ssl_ecdh_curve / Groups with X25519MLKEM768.".into(),
                });
            }
        }

        // Detect curve / group directives (ssl_ecdh_curve, Groups, curves)
        if lower.contains("ssl_ecdh_curve")
            || lower.starts_with("groups")
            || lower.contains("ecdh_curves")
            || lower.contains("curvepreferences")
        {
            if lower.contains("x25519mlkem768") || lower.contains("secp384r1mlkem1024") || lower.contains("mlkem") {
                findings.push(CryptoFinding {
                    id: format!("cfg-pqc-grp-{}-{}", idx + 1, sanitize_id(source)),
                    kind: CryptoAssetKind::ConfigDirective,
                    source: format!("{source}:{}", idx + 1),
                    subject: line.to_string(),
                    algorithm: "PQC Hybrid TLS Group Configured".into(),
                    oid: None,
                    key_bits: None,
                    risk_level: RiskLevel::PqcReady,
                    nsa_dec2_category: "NIST FIPS 203 Hybrid TLS Group".into(),
                    rationale: "Configuration explicitly includes ML-KEM hybrid TLS key exchange.".into(),
                    recommendation: "Verify active negotiation against live OpenSSL 3.5+ runtime.".into(),
                });
            } else if lower.contains("prime256v1") || lower.contains("secp256r1") || lower.contains("x25519") || lower.contains("p-256") {
                findings.push(CryptoFinding {
                    id: format!("cfg-ecc256-{}-{}", idx + 1, sanitize_id(source)),
                    kind: CryptoAssetKind::ConfigDirective,
                    source: format!("{source}:{}", idx + 1),
                    subject: line.to_string(),
                    algorithm: "Classical 256-bit ECC TLS Groups Only".into(),
                    oid: None,
                    key_bits: Some(256),
                    risk_level: RiskLevel::Critical,
                    nsa_dec2_category: "Priority-1 Non-CNSA 256-bit ECC Group (2026-12-02 Advisory)".into(),
                    rationale: "TLS curve configuration pins classical 256-bit curves without ML-KEM hybrid fallback.".into(),
                    recommendation: "Prepend X25519MLKEM768 (and SecP384r1MLKEM1024 / secp384r1) on OpenSSL >= 3.5.".into(),
                });
            }
        }

        // Detect hardcoded Google Trust Services GTS Root R4 / GlobalSign ECC R4 pinning in ACME/K8s/Caddy configs
        if line_pins_gts_root_r4(&lower) {
            findings.push(CryptoFinding {
                id: format!("cfg-gts-r4-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::ConfigDirective,
                source: format!("{source}:{}", idx + 1),
                subject: line.to_string(),
                algorithm: "Pinned GTS Root R4 / ECDSA Intermediate Chain".into(),
                oid: None,
                key_bits: None,
                risk_level: RiskLevel::Critical,
                nsa_dec2_category: "GTS Root R4 Deprecation & Chrome 2027-03-15 P-256 CA Cutoff".into(),
                rationale: "Configuration explicitly pins Google Trust Services GTS Root R4 (GTSR4) or GlobalSign ECC Root CA - R4. In Dec 2026 GTS halted ECDSA P-256 intermediate issuance (WE1/WE2) under GTS Root R4 and shifted default ACME chains to RSA under GTS Root R1.".into(),
                recommendation: "Remove the GTS Root R4 pin and reissue with `--preferred-chain \"GTS Root R1\"` (RSA-3072) in certbot/acme.sh/cert-manager, or switch ACME CA to Let's Encrypt ECDSA P-384.".into(),
            });
        }

        // Read-only inventory for Chinese National Cryptography SM2 / TLCP (NTLS) directives
        if (lower.contains("sm2") || lower.contains("tlcp") || lower.contains("ntls"))
            && (lower.contains("cipher") || lower.contains("ssl_") || lower.contains("protocol") || lower.contains("curve") || lower.contains("enable_ntls"))
        {
            findings.push(CryptoFinding {
                id: format!("cfg-gm-sm2-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::ConfigDirective,
                source: format!("{source}:{}", idx + 1),
                subject: line.to_string(),
                algorithm: "GM SM2 / TLCP (Read-Only Inventory)".into(),
                oid: Some(OID_SM2.into()),
                key_bits: Some(256),
                risk_level: RiskLevel::High,
                nsa_dec2_category: "Chinese National Crypto SM2 / TLCP (Not Chrome WebPKI P-256)".into(),
                rationale: "Detected Chinese National Cryptography SM2 / TLCP (NTLS) configuration. Not affected by Chrome's March 15, 2027 WebPKI P-256 CA cutoff; inventoried read-only for future China NGCC PQC planning (not a statutory GB/T 39786 report).".into(),
                recommendation: "Keep compliant SM2/TLCP listener separate from public international TLS 1.3 (P-384 / GTS Root R1 + X25519MLKEM768) endpoints and track Tongsuo/GmSSL NGCC updates.".into(),
            });
        }

        // Skip server-config-specific weak-cipher heuristics on general source/manifest files to avoid false positives
        if is_code_or_manifest {
            continue;
        }

        // Detect weak symmetric/hash ciphers (AES-128, SHA1, RC4, 3DES)
        if lower.contains("rc4") || lower.contains("3des") || lower.contains("des-cbc3") || lower.contains("md5") {
            findings.push(CryptoFinding {
                id: format!("cfg-weak-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::ConfigDirective,
                source: format!("{source}:{}", idx + 1),
                subject: line.to_string(),
                algorithm: "Deprecated Cipher / Hash (RC4 / 3DES / MD5)".into(),
                oid: None,
                key_bits: None,
                risk_level: RiskLevel::Critical,
                nsa_dec2_category: "Classically Broken Cipher".into(),
                rationale: "Line references a classically broken symmetric cipher or digest.".into(),
                recommendation: "Remove immediately and enforce TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256.".into(),
            });
        } else if lower.contains("aes128") || lower.contains("aes-128") || lower.contains("aes_128") {
            findings.push(CryptoFinding {
                id: format!("cfg-aes128-{}-{}", idx + 1, sanitize_id(source)),
                kind: CryptoAssetKind::ConfigDirective,
                source: format!("{source}:{}", idx + 1),
                subject: line.to_string(),
                algorithm: "AES-128 (Grover Margin Note)".into(),
                oid: None,
                key_bits: Some(128),
                risk_level: RiskLevel::TransitionBuffer,
                nsa_dec2_category: "Symmetric Key Length Transition (CNSA 2.0 Prefers AES-256)".into(),
                rationale: "AES-128 remains classically strong, but CNSA 2.0 mandates AES-256 for long-term post-quantum confidentiality margins.".into(),
                recommendation: "Prefer AES-256-GCM with SHA-384 for long-lived sensitive data.".into(),
            });
        }
    }

    Ok(findings)
}

fn extract_line_value(text: &str, prefix: &str) -> Option<String> {
    let prefix_low = prefix.to_ascii_lowercase();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with(&prefix_low) {
            return Some(trimmed[prefix.len()..].trim().to_string());
        }
    }
    None
}

fn parse_major_minor(s: &str) -> Option<(u32, u32)> {
    let mut parts = s.trim().split('.');
    let maj: u32 = parts.next()?.parse().ok()?;
    let min_raw = parts.next()?;
    let min_digits: String = min_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    let min: u32 = min_digits.parse().ok()?;
    Some((maj, min))
}

fn extract_openssl_version(lower_line: &str) -> Option<String> {
    let idx = lower_line.find("openssl")?;
    let rest = &lower_line[idx + 7..];
    // Find first digit sequence like 3.0.13 or 1.1.1w
    let start = rest.find(|c: char| c.is_ascii_digit())?;
    let candidate: String = rest[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if candidate.contains('.') {
        Some(candidate)
    } else {
        None
    }
}

fn is_gts_root_r4_or_ecdsa_intermediate(subject: &str, issuer: &str) -> bool {
    let combined = format!("{} {}", subject, issuer).to_ascii_lowercase();
    combined.contains("gts root r4")
        || combined.contains("globalsign ecc root ca - r4")
        || (combined.contains("google trust services")
            && (combined.contains("cn=we1")
                || combined.contains("cn = we1")
                || combined.contains("cn=we2")
                || combined.contains("cn = we2")
                || combined.contains("cn=we3")
                || combined.contains("cn = we3")
                || combined.contains("cn=we4")
                || combined.contains("cn = we4")
                || combined.contains("cn=we5")
                || combined.contains("cn = we5")
                || combined.contains("gts ca 1p5")
                || combined.contains("gts ca 1d4")
                || combined.contains("gts ca 2p2")))
}

fn is_gts_root_r1_chain(subject: &str, issuer: &str) -> bool {
    let combined = format!("{} {}", subject, issuer).to_ascii_lowercase();
    combined.contains("gts root r1")
}

fn text_mentions_gts_r4_chain(lower: &str) -> bool {
    lower.contains("gts root r4")
        || lower.contains("globalsign ecc root ca - r4")
        || (lower.contains("google trust services")
            && (lower.contains("cn = we1")
                || lower.contains("cn=we1")
                || lower.contains("cn = we2")
                || lower.contains("cn=we2")
                || lower.contains("cn = we3")
                || lower.contains("cn=we3")
                || lower.contains("cn = we4")
                || lower.contains("cn=we4")
                || lower.contains("cn = we5")
                || lower.contains("cn=we5")
                || lower.contains("gts ca 1p5")
                || lower.contains("gts ca 1d4")
                || lower.contains("gts ca 2p2")))
}

fn line_pins_gts_root_r4(lower: &str) -> bool {
    if lower.contains("gts root r1") && !lower.contains("gts root r4") && !lower.contains("gtsr4") {
        return false;
    }
    lower.contains("gts root r4")
        || lower.contains("gtsr4")
        || lower.contains("globalsign ecc root ca - r4")
}

fn line_references_bn254(lower: &str) -> bool {
    if lower.contains("bn254")
        || lower.contains("alt_bn128")
        || lower.contains("bn128")
        || lower.contains("ecpairing")
        || lower.contains("staticcall(gas(), 0x08")
        || lower.contains("staticcall(gas(), 8,")
    {
        return true;
    }
    if lower.contains("bn256")
        && (lower.contains("crypto")
            || lower.contains("ethereum")
            || lower.contains("gnark")
            || lower.contains("cloudflare")
            || lower.contains("pairing")
            || lower.contains("curve")
            || lower.contains("halo2")
            || lower.contains("ark")
            || lower.contains("snark")
            || lower.contains("groth16")
            || lower.contains("plonk"))
    {
        return true;
    }
    false
}

fn line_references_bls12_381(lower: &str) -> bool {
    if lower.contains("bls12-381")
        || lower.contains("bls12_381")
        || lower.contains("bls12381")
        || lower.contains("eip-2537")
        || lower.contains("eip2537")
        || lower.contains("supranational/blst")
        || lower.contains("chainsafe/blst")
        || lower.contains("blst-ts")
        || lower.contains("py_ecc.bls")
    {
        return true;
    }
    if lower.contains("blst")
        && (lower.contains("\"blst\"")
            || lower.contains("'blst'")
            || lower.contains("blst =")
            || lower.contains("blst=")
            || lower.contains("blst::")
            || lower.contains("blst/"))
    {
        return true;
    }
    false
}

fn line_references_leanxmss(lower: &str) -> bool {
    lower.contains("leanxmss")
        || lower.contains("lean_xmss")
        || lower.contains("erc-8517")
        || lower.contains("erc8517")
        || lower.contains("erc-8519")
        || lower.contains("erc8519")
        || lower.contains("pq-devnet-2")
}

fn truncate_subject(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openshh_ed25519_is_critical_p384_is_transition_buffer() {
        let keys = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop
ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhB test@cnsa
";
        let res = audit_openssh_pubkeys("authorized_keys", keys).unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].risk_level, RiskLevel::Critical);
        assert!(res[0].nsa_dec2_category.contains("256-bit ECC"));
        assert_eq!(res[1].risk_level, RiskLevel::TransitionBuffer);
        assert!(res[1].nsa_dec2_category.contains("CNSA 1.0"));
    }

    #[test]
    fn openssl_sclient_detects_x25519mlkem768_vs_classical_x25519() {
        let pqc_out = "\
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
Server Temp Key: X25519MLKEM768, 1216 bits
";
        let ok = audit_openssl_sclient_transcript("example.com", pqc_out).unwrap();
        assert_eq!(ok[0].risk_level, RiskLevel::PqcReady);

        let classical_out = "\
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
Server Temp Key: X25519, 253 bits
";
        let crit = audit_openssl_sclient_transcript("legacy.example", classical_out).unwrap();
        assert_eq!(crit[0].risk_level, RiskLevel::Critical);
    }

    #[test]
    fn config_audit_catches_go_lt_124_openssl_lt_35_and_256bit_curves() {
        let gomod = "module example.com/svc\n\ngo 1.22.5\n";
        let go_findings = audit_config_text("go.mod", gomod).unwrap();
        assert_eq!(go_findings.len(), 1);
        assert_eq!(go_findings[0].risk_level, RiskLevel::High);

        let nginx = "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1:X25519;\n# OpenSSL 3.0.13\n";
        let nx_findings = audit_config_text("nginx.conf", nginx).unwrap();
        assert!(nx_findings.iter().any(|f| f.risk_level == RiskLevel::Critical));
        assert!(nx_findings.iter().any(|f| f.algorithm.contains("TLS 1.2 Only")));

        let docker = "FROM debian:bookworm\nRUN apt-get install -y openssl=3.0.13\n";
        let dk_findings = audit_config_text("Dockerfile", docker).unwrap();
        assert!(dk_findings.iter().any(|f| f.algorithm.contains("OpenSSL 3.0.13")));
    }

    #[test]
    fn bn254_bls12_381_and_leanxmss_rules_work_without_noise() {
        let sol = "\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Verifier {
    function verifyProof() internal view returns (bool ok) {
        // calls EVM alt_bn128 ecPairing precompile 0x08
        assembly { ok := staticcall(gas(), 0x08, 0, 0x180, 0, 0x20) }
    }
}
";
        let sol_findings = audit_config_text("Groth16Verifier.sol", sol).unwrap();
        assert_eq!(sol_findings.len(), 1);
        assert_eq!(sol_findings[0].risk_level, RiskLevel::Critical);
        assert!(sol_findings[0].algorithm.contains("BN254"));

        let cargo = "\
[dependencies]
ark-bn254 = \"0.5\"
ark-bls12-381 = \"0.5\"
blst = \"0.3\"
leanxmss = \"0.1\"
# unrelated normal dep with md5 in name should not trigger config weak-hash rule on Cargo.toml
md5-compat = \"0.1\"
";
        let cargo_findings = audit_config_text("Cargo.toml", cargo).unwrap();
        assert!(cargo_findings.iter().any(|f| f.algorithm.contains("BN254") && f.risk_level == RiskLevel::Critical));
        assert!(cargo_findings.iter().any(|f| f.algorithm.contains("BLS12-381") && f.risk_level == RiskLevel::High));
        assert!(cargo_findings.iter().any(|f| f.algorithm.contains("leanXMSS") && f.risk_level == RiskLevel::PqcReady));
        assert!(!cargo_findings.iter().any(|f| f.algorithm.contains("RC4")));
    }

    #[test]
    fn openssh_mldsa87_p384_is_pqc_ready() {
        let key = "ssh-mldsa87-p384 AAAATESTCOMPOSITEKEY ops@pqc-host\n";
        let res = audit_openssh_pubkeys("authorized_keys", key).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].risk_level, RiskLevel::PqcReady);
        assert!(res[0].algorithm.contains("mldsa87-p384"));
    }
}
