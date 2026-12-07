use std::process::Command;

fn pqscan(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqscan"))
        .args(args)
        .output()
        .expect("pqscan runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).expect("utf-8"),
    )
}

fn fixtures(sub: &str) -> String {
    format!("{}/tests/fixtures/{sub}", env!("CARGO_MANIFEST_DIR"))
}

/// Every (status, algorithm, kind, file) the scanner reports, without line or context.
fn rows(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text
        .lines()
        .take_while(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let file = f[3]
                .rsplit_once(':')
                .expect("path:line")
                .0
                .replace('\\', "/");
            format!("{} {} {} {}", f[0], f[1], f[2], file)
        })
        .collect();
    v.sort();
    v
}

#[test]
fn source_files() {
    let (code, out) = pqscan(&[&fixtures("src")]);
    assert_eq!(code, 0);
    assert_eq!(
        rows(&out),
        [
            "PQ-SAFE ML-KEM use Keys.cs",
            "PQ-SAFE ML-KEM use Keys.java",
            "PQ-SAFE ML-KEM use keys.go",
            "PQ-SAFE ML-KEM use keys.ts",
            "VULNERABLE EC use keys.py",
            "VULNERABLE ECDSA use Keys.java",
            "VULNERABLE EdDSA use keys.py",
            "VULNERABLE RSA use Keys.cs",
            "VULNERABLE RSA use Keys.java",
            "VULNERABLE RSA use keys.go",
            "VULNERABLE RSA use keys.py",
            "VULNERABLE RSA use keys.ts",
            "VULNERABLE X25519 use keys.go",
        ]
    );
}

#[test]
fn key_files() {
    let (_, out) = pqscan(&[&fixtures("keys")]);
    assert_eq!(
        rows(&out),
        [
            "PQ-SAFE ML-DSA public-key mldsa65-public.pem",
            "VULNERABLE EC private-key ec-pkcs8.pem",
            "VULNERABLE EdDSA private-key ed25519",
            "VULNERABLE EdDSA public-key ed25519.pub",
            "VULNERABLE RSA certificate rsa-cert.pem",
            "VULNERABLE RSA private-key rsa-legacy.pem",
            "VULNERABLE RSA private-key rsa.pem",
        ]
    );
}

#[test]
fn cbom_and_sarif_are_valid_shapes() {
    let (_, cbom) = pqscan(&["--format", "cbom", &fixtures("")]);
    let cbom: serde_json::Value = serde_json::from_str(&cbom).expect("CBOM is JSON");
    assert_eq!(cbom["specVersion"], "1.6");
    let rsa = cbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["bom-ref"] == "crypto/algorithm/rsa@pke")
        .expect("an RSA algorithm component");
    assert_eq!(
        rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        0
    );

    let (_, sarif) = pqscan(&["--format", "sarif", &fixtures("")]);
    let sarif: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF is JSON");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert!(results.iter().all(|r| r["ruleId"] == "PQ001"));
    assert!(!results.is_empty());
}

#[test]
fn fail_on_vulnerable_exit_code() {
    assert_eq!(pqscan(&["--fail-on-vulnerable", &fixtures("src")]).0, 2);
}

#[test]
fn bad_host_target_fails_without_output() {
    let (code, out) = pqscan(&["--host", "ftp://example.com"]);
    assert_eq!(code, 1);
    assert!(out.contains("0 files and 1 servers scanned"));
}
