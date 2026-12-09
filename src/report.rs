//! Output formats: a terminal summary, a CycloneDX 1.6 CBOM and SARIF 2.1.0.

use crate::detect::{Finding, Status};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const RULE_ID: &str = "PQ001";
const ADVICE: &str = "is not quantum-safe: NIST IR 8547 deprecates it after 2030 and disallows it after 2035; \
CNSA 2.0 asks for ML-KEM-1024 and ML-DSA-87";

pub(crate) fn status_label(s: Status) -> &'static str {
    match s {
        Status::Vulnerable => "VULNERABLE",
        Status::PostQuantum => "PQ-SAFE",
    }
}

pub fn text(findings: &[Finding], files: usize, hosts: usize) -> String {
    let mut out = String::new();
    for f in findings {
        let what = f.material.unwrap_or("use");
        // Line 0 marks a network finding: the path is the server.
        let place = if f.line == 0 {
            f.path.clone()
        } else {
            format!("{}:{}", f.path, f.line)
        };
        out += &format!(
            "{:<11} {:<7} {:<12} {place}  {}\n",
            status_label(f.algorithm.status),
            f.algorithm.name,
            what,
            f.context
        );
    }
    let mut by_alg: BTreeMap<(Status, &str), usize> = BTreeMap::new();
    for f in findings {
        *by_alg
            .entry((f.algorithm.status, f.algorithm.name))
            .or_default() += 1;
    }
    let vulnerable: usize = findings
        .iter()
        .filter(|f| f.algorithm.status == Status::Vulnerable)
        .count();
    let scanned = match hosts {
        0 => format!("{files} files"),
        _ => format!("{files} files and {hosts} servers"),
    };
    out += &format!(
        "\n{scanned} scanned, {} findings, {} quantum-vulnerable\n",
        findings.len(),
        vulnerable
    );
    for ((status, name), n) in by_alg {
        out += &format!("  {:<11} {:<7} {n}\n", status_label(status), name);
    }
    out
}

/// One `cryptographic-asset` per algorithm and primitive, and one per piece of key
/// material, each with the places it was found.
pub fn cbom(findings: &[Finding]) -> Value {
    let mut algorithms: BTreeMap<String, Value> = BTreeMap::new();
    let mut materials = Vec::new();
    for f in findings {
        let a = &f.algorithm;
        let algo_ref = format!("crypto/algorithm/{}@{}", a.name.to_lowercase(), a.primitive);
        let occurrence =
            json!({ "location": f.path, "line": f.line, "additionalContext": f.context });
        let algo = algorithms.entry(algo_ref.clone()).or_insert_with(|| {
            let mut props = json!({ "primitive": a.primitive });
            if a.status == Status::Vulnerable {
                props["nistQuantumSecurityLevel"] = json!(0);
            }
            json!({
                "type": "cryptographic-asset",
                "bom-ref": algo_ref,
                "name": a.name,
                "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props },
                "evidence": { "occurrences": [] },
            })
        });
        algo["evidence"]["occurrences"]
            .as_array_mut()
            .expect("array")
            .push(occurrence.clone());

        if let Some(material) = f.material {
            let props = if material == "certificate" {
                json!({ "assetType": "certificate", "certificateProperties": { "subjectPublicKeyRef": algo_ref } })
            } else {
                json!({ "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": { "type": material, "algorithmRef": algo_ref } })
            };
            materials.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypto/{material}/{}:{}", f.path, f.line),
                "name": format!("{} {material}", a.name),
                "cryptoProperties": props,
                "evidence": { "occurrences": [occurrence] },
            }));
        }
    }
    let components: Vec<Value> = algorithms.into_values().chain(materials).collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": { "tools": { "components": [{ "type": "application", "name": "pqscan", "version": VERSION }] } },
        "components": components,
    })
}

/// Quantum-vulnerable findings as SARIF results, for GitHub code scanning.
pub fn sarif(findings: &[Finding]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .filter(|f| f.algorithm.status == Status::Vulnerable)
        .map(|f| {
            json!({
                "ruleId": RULE_ID,
                "level": "warning",
                "message": { "text": format!("{} ({}) {ADVICE}.", f.algorithm.name, f.material.unwrap_or(f.algorithm.primitive)) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": f.path.replace('\\', "/") },
                    "region": { "startLine": f.line.max(1) },
                }}],
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "pqscan",
                "version": VERSION,
                "informationUri": "https://github.com/ma7bor/pqscan",
                "rules": [{
                    "id": RULE_ID,
                    "name": "QuantumVulnerableCryptography",
                    "shortDescription": { "text": "Quantum-vulnerable public-key cryptography" },
                    "helpUri": "https://csrc.nist.gov/pubs/ir/8547/ipd",
                }],
            }},
            "results": results,
        }],
    })
}
