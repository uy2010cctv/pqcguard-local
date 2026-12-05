use serde_json::{json, Value};

use pqcguard_core::types::{CryptoAssetKind, CryptoFinding};
use pqcguard_core::ENGINE_VERSION;

/// Build a schema-compliant CycloneDX 1.7 JSON CBOM document containing `cryptographic-asset`
/// components with `cryptoProperties` and NSA 2026-12-02 migration tags.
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

fn infer_primitive(alg: &str) -> &'static str {
    let low = alg.to_ascii_lowercase();
    if low.contains("ml-kem") || low.contains("x25519mlkem") || low.contains("secp") && low.contains("mlkem") {
        "kem"
    } else if low.contains("ml-dsa") || low.contains("slh-dsa") || low.contains("ecdsa") || low.contains("ed25519") || low.contains("ed448") || low.contains("dsa") {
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
    } else if low.contains("ml-kem-512") || low.contains("ml-dsa-44") || low.contains("p-256") || low.contains("ed25519") || low.contains("x25519") || low.contains("secp256k1") {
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
