use serde_json::{json, Value};

use pqcguard_core::types::{CryptoFinding, RiskLevel};
use pqcguard_core::ENGINE_VERSION;

/// Emit SARIF 2.1.0 JSON for CI / GitHub Code Scanning integration.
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
                "ruleId": rule_id_for(f.risk_level),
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

fn rule_id_for(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Critical => "PQC-CRIT-ECC256",
        RiskLevel::High => "PQC-HIGH-CLASSICAL",
        _ => "PQC-WARN-TRANSITION",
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
