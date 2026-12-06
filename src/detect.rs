//! Finds cryptography in source files and key material.

use base64::Engine;
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Broken by a large quantum computer (Shor): RSA, elliptic curves, DH, DSA.
    Vulnerable,
    /// A NIST post-quantum algorithm (FIPS 203, 204, 205).
    PostQuantum,
}

#[derive(Debug, Clone)]
pub struct Algorithm {
    pub name: &'static str,
    /// CycloneDX `algorithmProperties.primitive`.
    pub primitive: &'static str,
    pub status: Status,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub algorithm: Algorithm,
    /// `None` for a use in code, `Some("private-key")` etc. for key material.
    pub material: Option<&'static str>,
    pub context: String,
}

const fn alg(name: &'static str, primitive: &'static str, status: Status) -> Algorithm {
    Algorithm {
        name,
        primitive,
        status,
    }
}

/// Maps an algorithm name as written in code (`"SHA256withRSA"`, `"ML-KEM-768"`,
/// `"ec"`) to an algorithm. Order matters: `ML-DSA` and `ECDSA` both contain `DSA`.
pub fn classify(raw: &str) -> Option<Algorithm> {
    use Status::*;
    let n = raw.to_ascii_uppercase().replace('_', "-");
    let n = n.as_str();
    let has = |s: &str| n.contains(s);
    Some(if has("ML-KEM") || has("MLKEM") || has("KYBER") {
        alg("ML-KEM", "kem", PostQuantum)
    } else if has("ML-DSA") || has("MLDSA") || has("DILITHIUM") {
        alg("ML-DSA", "signature", PostQuantum)
    } else if has("SLH-DSA") || has("SLHDSA") || has("SPHINCS") {
        alg("SLH-DSA", "signature", PostQuantum)
    } else if has("ECDSA") {
        alg("ECDSA", "signature", Vulnerable)
    } else if has("ECDH") || has("ECDIFFIE") {
        alg("ECDH", "key-agree", Vulnerable)
    } else if has("ED25519") || has("ED448") || has("EDDSA") {
        alg("EdDSA", "signature", Vulnerable)
    } else if has("X25519") || has("X448") || n == "XDH" {
        alg("X25519", "key-agree", Vulnerable)
    } else if has("RSA") {
        if has("WITH") || has("PSS") {
            alg("RSA", "signature", Vulnerable)
        } else {
            alg("RSA", "pke", Vulnerable)
        }
    } else if n == "EC" || n == "ECC" {
        alg("EC", "pke", Vulnerable)
    } else if has("DSA") || n == "DSS" {
        alg("DSA", "signature", Vulnerable)
    } else if n == "DH" || has("DIFFIEHELLMAN") || has("DIFFIE-HELLMAN") {
        alg("DH", "key-agree", Vulnerable)
    } else {
        return None;
    })
}

/// A pattern for one language. Group 1, if any, is the algorithm name; otherwise
/// `fixed` names it.
struct Rule {
    exts: &'static [&'static str],
    re: Regex,
    fixed: Option<&'static str>,
}

fn rule(exts: &'static [&'static str], re: &str, fixed: Option<&'static str>) -> Rule {
    Rule {
        exts,
        re: Regex::new(re).expect("valid rule regex"),
        fixed,
    }
}

const JAVA: &[&str] = &["java", "kt", "scala", "groovy"];
const GO: &[&str] = &["go"];
const PY: &[&str] = &["py"];
const JS: &[&str] = &["js", "mjs", "cjs", "ts", "mts", "cts"];
const CS: &[&str] = &["cs"];
const RS: &[&str] = &["rs"];

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // JCA: the algorithm is the first string argument; Cipher's is "RSA/ECB/...".
        rule(
            JAVA,
            r#"\b(?:KeyPairGenerator|Signature|KeyAgreement|KEM|Cipher|KeyFactory)\s*\.\s*getInstance\s*\(\s*"([^"/]+)"#,
            None,
        ),
        rule(
            GO,
            r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey|SignPKCS1v15|SignPSS|EncryptOAEP|EncryptPKCS1v15)\b",
            Some("RSA"),
        ),
        rule(
            GO,
            r"\becdsa\.(?:GenerateKey|Sign|SignASN1)\b",
            Some("ECDSA"),
        ),
        rule(
            GO,
            r"\bed25519\.(?:GenerateKey|NewKeyFromSeed|Sign)\b",
            Some("Ed25519"),
        ),
        rule(GO, r"\becdh\.(?:P256|P384|P521)\(\)", Some("ECDH")),
        rule(GO, r"\becdh\.X25519\(\)", Some("X25519")),
        rule(GO, r"\bdsa\.GenerateKey\b", Some("DSA")),
        rule(
            GO,
            r"\bmlkem\.(?:GenerateKey768|GenerateKey1024|NewDecapsulationKey768|NewDecapsulationKey1024)\b",
            Some("ML-KEM"),
        ),
        rule(PY, r"\b(rsa|ec|dsa)\.generate_private_key\s*\(", None),
        rule(
            PY,
            r"\b(ed25519|ed448|x25519|x448)\.\w+PrivateKey\.generate\s*\(",
            None,
        ),
        rule(PY, r"\bdh\.generate_parameters\s*\(", Some("DH")),
        rule(PY, r"\b(RSA|ECC|DSA)\.generate\s*\(", None),
        rule(
            PY,
            r"\bparamiko\.(RSA|ECDSA|DSS|Ed25519)Key\.generate\b",
            None,
        ),
        rule(
            JS,
            r#"\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]([\w-]+)['"]"#,
            None,
        ),
        rule(JS, r#"\bcreateECDH\s*\("#, Some("ECDH")),
        rule(JS, r#"\bcreateDiffieHellman\s*\("#, Some("DH")),
        rule(
            CS,
            r"\b(RSA|ECDsa|ECDiffieHellman|DSA|MLKem|MLDsa|SlhDsa)\.(?:Create|GenerateKey)\s*\(",
            None,
        ),
        rule(RS, r"\bRsaPrivateKey::new\b", Some("RSA")),
        rule(
            RS,
            r"\bp(?:256|384|521)::ecdsa::SigningKey::random\b",
            Some("ECDSA"),
        ),
        rule(
            RS,
            r"\bed25519_dalek::SigningKey::generate\b",
            Some("Ed25519"),
        ),
        rule(
            RS,
            r"\b(?:StaticSecret|EphemeralSecret)::random",
            Some("X25519"),
        ),
        rule(RS, r"\bml_kem::", Some("ML-KEM")),
        rule(RS, r"\bml_dsa::", Some("ML-DSA")),
    ]
});

static SSH_PUBLIC_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(?:\S+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+|ssh-mldsa[\w-]*|sk-[\w@.-]+)\s+AAAA").expect("valid regex")
});
static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s:,-]*?)-----END")
        .expect("valid regex")
});

/// Scans one file's text. `ext` is its lowercase extension.
pub fn scan(path: &str, ext: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in RULES.iter().filter(|r| r.exts.contains(&ext)) {
        for m in r.re.captures_iter(text) {
            let name = r
                .fixed
                .map(str::to_owned)
                .or_else(|| m.get(1).map(|g| g.as_str().to_owned()));
            let Some(algorithm) = name.as_deref().and_then(classify) else {
                continue;
            };
            let whole = m.get(0).expect("match");
            out.push(Finding {
                path: path.to_owned(),
                line: line_of(text, whole.start()),
                algorithm,
                material: None,
                context: whole.as_str().trim().to_owned(),
            });
        }
    }
    scan_key_material(path, text, &mut out);
    out
}

fn scan_key_material(path: &str, text: &str, out: &mut Vec<Finding>) {
    for m in SSH_PUBLIC_KEY.captures_iter(text) {
        let ty = &m[1];
        let Some(algorithm) = classify(ssh_type(ty)) else {
            continue;
        };
        out.push(Finding {
            path: path.to_owned(),
            line: line_of(text, m.get(0).expect("match").start()),
            algorithm,
            material: Some("public-key"),
            context: ty.to_owned(),
        });
    }
    for m in PEM.captures_iter(text) {
        let label = &m[1];
        let der = base64::engine::general_purpose::STANDARD
            .decode(
                m[2].lines()
                    .filter(|l| !l.contains(':'))
                    .collect::<String>()
                    .trim(),
            )
            .unwrap_or_default();
        let (algorithm, material) = match label {
            "RSA PRIVATE KEY" => (classify("RSA"), "private-key"),
            "EC PRIVATE KEY" => (classify("EC"), "private-key"),
            "DSA PRIVATE KEY" => (classify("DSA"), "private-key"),
            "OPENSSH PRIVATE KEY" => (openssh_key_type(&der).and_then(classify), "private-key"),
            "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY" => (oid_algorithm(&der), "private-key"),
            "PUBLIC KEY" | "RSA PUBLIC KEY" => (
                oid_algorithm(&der).or_else(|| classify("RSA")),
                "public-key",
            ),
            "CERTIFICATE" => (oid_algorithm(&der), "certificate"),
            _ => continue,
        };
        let Some(algorithm) = algorithm else { continue };
        out.push(Finding {
            path: path.to_owned(),
            line: line_of(text, m.get(0).expect("match").start()),
            algorithm,
            material: Some(material),
            context: format!("-----BEGIN {label}-----"),
        });
    }
}

/// `ssh-ed25519` -> `ED25519`, `ecdsa-sha2-nistp256` -> `ECDSA`, `ssh-dss` -> `DSA`.
fn ssh_type(ty: &str) -> &str {
    match ty {
        "ssh-dss" => "DSA",
        t if t.starts_with("ecdsa") || t.starts_with("sk-ecdsa") => "ECDSA",
        t if t.contains("mldsa") => "ML-DSA",
        t => t,
    }
}

/// The key type string inside an unencrypted openssh-key-v1 public key blob.
fn openssh_key_type(der: &[u8]) -> Option<&'static str> {
    const TYPES: &[(&[u8], &str)] = &[
        (b"ssh-mldsa", "ML-DSA"),
        (b"ssh-ed25519", "ED25519"),
        (b"ecdsa-sha2-", "ECDSA"),
        (b"ssh-rsa", "RSA"),
        (b"ssh-dss", "DSA"),
    ];
    TYPES
        .iter()
        .find(|(needle, _)| der.windows(needle.len()).any(|w| w == *needle))
        .map(|(_, t)| *t)
}

/// The public key algorithm of a DER structure, found by its OID. The key OIDs are
/// checked before the signature OIDs, so a certificate reports its subject key.
fn oid_algorithm(der: &[u8]) -> Option<Algorithm> {
    const OIDS: &[(&[u8], &str)] = &[
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01],
            "ML-KEM",
        ),
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02],
            "ML-KEM",
        ),
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03],
            "ML-KEM",
        ),
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
            "ML-DSA",
        ),
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
            "ML-DSA",
        ),
        (
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
            "ML-DSA",
        ),
        (
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            "RSA",
        ),
        (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01], "EC"),
        (&[0x2b, 0x65, 0x70], "ED25519"),
        (&[0x2b, 0x65, 0x71], "ED448"),
        (&[0x2b, 0x65, 0x6e], "X25519"),
        (&[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01], "DSA"),
    ];
    OIDS.iter()
        .find(|(oid, _)| {
            let mut tagged = vec![0x06, oid.len() as u8];
            tagged.extend_from_slice(oid);
            der.windows(tagged.len()).any(|w| w == tagged)
        })
        .and_then(|(_, name)| classify(name))
}

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset].bytes().filter(|&b| b == b'\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_is_specific_first() {
        assert_eq!(classify("ML-DSA-65").unwrap().name, "ML-DSA");
        assert_eq!(classify("SHA256withECDSA").unwrap().name, "ECDSA");
        assert_eq!(classify("SHA256withRSA").unwrap().primitive, "signature");
        assert_eq!(classify("RSA").unwrap().primitive, "pke");
        assert_eq!(classify("ECDH").unwrap().name, "ECDH");
        assert_eq!(classify("DH").unwrap().name, "DH");
        assert_eq!(classify("ec").unwrap().name, "EC");
        assert!(classify("AES").is_none());
        assert!(classify("ECB").is_none());
    }

    #[test]
    fn java_get_instance() {
        let f = scan(
            "A.java",
            "java",
            "var k = KeyPairGenerator.getInstance(\"RSA\");\nCipher.getInstance(\"RSA/ECB/OAEPPadding\");\nKeyGenerator.getInstance(\"AES\");\nKEM.getInstance(\"ML-KEM\");",
        );
        let names: Vec<_> = f.iter().map(|f| (f.algorithm.name, f.line)).collect();
        assert_eq!(names, [("RSA", 1), ("RSA", 2), ("ML-KEM", 4)]);
    }
}
