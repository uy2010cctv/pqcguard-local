use serde_json::{json, Value};

use crate::types::{CryptoAssetKind, CryptoFinding, RiskLevel};
use crate::ENGINE_VERSION;

/// Build a schema-compliant CycloneDX 1.7 JSON CBOM document (native + wasm32).
pub fn to_cyclonedx_1_7(target_label: &str, findings: &[CryptoFinding], timestamp_utc: &str) -> Value {
    let components: Vec<Value> = findings
        .iter()
        .map(|f| {
            let asset_type = match f.kind {
                CryptoAssetKind::X509Certificate => "certificate",
                CryptoAssetKind::OpenSshPublicKey => "related-crypto-material",
                CryptoAssetKind::TlsTranscript => "protocol",
                CryptoAssetKind::ConfigDirective | CryptoAssetKind::RuntimeVersion => "algorithm",
            };

            let mut crypto_props = json!({
                "assetType": asset_type,
                "algorithmProperties": {
                    "primitive": infer_primitive(&f.algorithm),
                    "parameterSetIdentifier": f.key_bits.map(|b| b.to_string()).unwrap_or_else(|| f.algorithm.clone()),
                    "classicalSecurityLevel": infer_classical_security_bits(&f.algorithm, f.key_bits),
                    "nistQuantumSecurityLevel": infer_nist_quantum_level(&f.algorithm)
                }
            });
            if let Some(oid) = &f.oid {
                crypto_props["oid"] = json!(oid);
            }

            json!({
                "type": "cryptographic-asset",
                "bom-ref": f.id,
                "name": format!("{} ({})", f.algorithm, f.subject),
                "description": f.rationale,
                "evidence": {
                    "occurrences": [{ "location": f.source }]
                },
                "cryptoProperties": crypto_props,
                "properties": [
                    { "name": "pqcguard:risk_level", "value": f.risk_level.as_badge() },
                    { "name": "pqcguard:nsa_2026_12_02_category", "value": f.nsa_dec2_category },
                    { "name": "pqcguard:recommendation", "value": f.recommendation }
                ]
            })
        })
        .collect();

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_utc,
            "tools": {
                "components": [{
                    "type": "application",
                    "author": "LichenAgent",
                    "name": "pqcguard-local",
                    "version": ENGINE_VERSION
                }]
            },
            "component": {
                "type": "application",
                "name": target_label
            }
        },
        "components": components
    })
}

/// Emit SARIF 2.1.0 JSON for CI / GitHub Code Scanning (native + wasm32).
pub fn to_sarif_2_1_0(findings: &[CryptoFinding]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .filter(|f| f.risk_level != RiskLevel::PqcReady)
        .map(|f| {
            let level = match f.risk_level {
                RiskLevel::Critical | RiskLevel::High => "error",
                RiskLevel::TransitionBuffer | RiskLevel::Conditional => "warning",
                _ => "note",
            };
            let (uri, line) = split_source_line(&f.source);
            json!({
                "ruleId": match f.risk_level {
                    RiskLevel::Critical => "PQC-CRIT-ECC256",
                    RiskLevel::High => "PQC-HIGH-CLASSICAL",
                    _ => "PQC-WARN-TRANSITION",
                },
                "level": level,
                "message": {
                    "text": format!("{} [{}]: {} Action: {}", f.algorithm, f.nsa_dec2_category, f.rationale, f.recommendation)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": line }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PQCGuard Local",
                    "informationUri": "https://lichenagent.com/pqcguard/",
                    "version": ENGINE_VERSION,
                    "rules": [
                        {
                            "id": "PQC-CRIT-ECC256",
                            "name": "PriorityNonCnsa256BitEccOrBrokenPrimitive",
                            "shortDescription": { "text": "Priority-1 256-bit ECC (NSA 2026-12-02) or classically broken primitive" }
                        },
                        {
                            "id": "PQC-HIGH-CLASSICAL",
                            "name": "ClassicalQuantumVulnerableOrOutdatedRuntime",
                            "shortDescription": { "text": "Quantum-vulnerable classical key below CNSA 1.0 floor or runtime missing FIPS 203/204" }
                        },
                        {
                            "id": "PQC-WARN-TRANSITION",
                            "name": "CnsaTransitionBufferInventory",
                            "shortDescription": { "text": "Interim CNSA 1.0 transition buffer tracked for planned PQC migration" }
                        }
                    ]
                }
            },
            "results": results
        }]
    })
}

fn infer_primitive(alg: &str) -> &'static str {
    let low = alg.to_ascii_lowercase();
    if low.contains("ml-kem") || low.contains("mlkem") {
        "kem"
    } else if low.contains("ml-dsa")
        || low.contains("slh-dsa")
        || low.contains("ecdsa")
        || low.contains("ed25519")
        || low.contains("ed448")
        || low.contains("dsa")
    {
        "signature"
    } else if low.contains("rsa") {
        "pke"
    } else if low.contains("x25519") || low.contains("x448") || low.contains("ecdh") {
        "key-agree"
    } else if low.contains("aes") || low.contains("rc4") || low.contains("3des") {
        "block-cipher"
    } else if low.contains("sha") || low.contains("md5") {
        "hash"
    } else {
        "other"
    }
}

fn infer_classical_security_bits(alg: &str, key_bits: Option<u32>) -> u32 {
    let low = alg.to_ascii_lowercase();
    if low.contains("ml-kem-1024") || low.contains("ml-dsa-87") || low.contains("p-521") || low.contains("aes-256") {
        256
    } else if low.contains("ml-kem-768") || low.contains("ml-dsa-65") || low.contains("p-384") || low.contains("384") {
        192
    } else if low.contains("ml-kem-512")
        || low.contains("ml-dsa-44")
        || low.contains("p-256")
        || low.contains("ed25519")
        || low.contains("x25519")
        || low.contains("secp256k1")
    {
        128
    } else if low.contains("rsa") {
        match key_bits.unwrap_or(2048) {
            0..=1024 => 80,
            1025..=2048 => 112,
            2049..=3072 => 128,
            _ => 140,
        }
    } else {
        0
    }
}

fn infer_nist_quantum_level(alg: &str) -> u32 {
    let low = alg.to_ascii_lowercase();
    if low.contains("ml-kem-1024") || low.contains("ml-dsa-87") {
        5
    } else if low.contains("ml-kem-768") || low.contains("ml-dsa-65") || low.contains("x25519mlkem768") {
        3
    } else if low.contains("ml-kem-512") || low.contains("ml-dsa-44") || low.contains("slh-dsa") {
        1
    } else {
        0
    }
}

fn split_source_line(src: &str) -> (&str, usize) {
    if let Some((path, num)) = src.rsplit_once(':') {
        if let Ok(line) = num.parse::<usize>() {
            return (path, line.max(1));
        }
    }
    (src, 1)
}
