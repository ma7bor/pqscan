//! Asks TLS and SSH servers which key exchange they offer, without completing
//! a handshake: one ClientHello for TLS, the server's KEXINIT for SSH.

use crate::detect::{Algorithm, Finding, Status, classify};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(8);

const X25519MLKEM768: u16 = 0x11ec;
const SECP256R1MLKEM768: u16 = 0x11eb;
const SECP384R1MLKEM1024: u16 = 0x11ed;
const MLKEM768: u16 = 0x0201;
const MLKEM1024: u16 = 0x0202;
const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

/// ServerHello.random of a HelloRetryRequest (RFC 8446, section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Probes `target`: `host`, `host:port`, `tls://host:port` or `ssh://host:port`.
/// Port 22 and `ssh://` mean SSH; anything else is TLS, on port 443 by default.
pub fn probe(target: &str) -> io::Result<Vec<Finding>> {
    let (scheme, rest) = match target.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, target),
    };
    let (host, port) = split_host_port(rest)?;
    let ssh = match scheme {
        Some("ssh") => true,
        Some("tls" | "https") => false,
        Some(s) => return Err(invalid(format!("unknown scheme {s}://"))),
        None => port == Some(22),
    };
    let port = port.unwrap_or(if ssh { 22 } else { 443 });
    let shown = format!("{}://{host}:{port}", if ssh { "ssh" } else { "tls" });
    let addr = (host.as_str(), port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| invalid(format!("{host} has no address")))?;
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    if ssh {
        let kexinit = ssh_kexinit(&mut stream)?;
        Ok(ssh_findings(&shown, &kexinit))
    } else {
        stream.write_all(&client_hello(&host))?;
        Ok(vec![tls_finding(&shown, read_tls_answer(&mut stream)?)])
    }
}

fn split_host_port(s: &str) -> io::Result<(String, Option<u16>)> {
    let s = s.trim_end_matches('/');
    if let Some(v6) = s.strip_prefix('[') {
        let (host, rest) = v6
            .split_once(']')
            .ok_or_else(|| invalid(format!("bad address {s}")))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None => None,
        };
        return Ok((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((host, p)) if !host.contains(':') => Ok((host.to_string(), Some(parse_port(p)?))),
        _ => Ok((s.to_string(), None)),
    }
}

fn parse_port(p: &str) -> io::Result<u16> {
    p.parse().map_err(|_| invalid(format!("bad port {p}")))
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

// ---------------------------------------------------------------- TLS

/// What the server answered to a ClientHello that offers X25519MLKEM768 with a
/// key share, and classical groups without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAnswer {
    /// TLS 1.3 ServerHello with a key share for this group.
    Tls13(u16),
    /// HelloRetryRequest asking for this group instead.
    Retry(u16),
    /// A TLS 1.2 (or older) ServerHello: classical key exchange.
    Tls12,
    /// A fatal alert with this description code.
    Alert(u8),
}

fn tls_finding(target: &str, answer: TlsAnswer) -> Finding {
    let (algorithm, context) = match answer {
        TlsAnswer::Tls13(g) | TlsAnswer::Retry(g) => match pq_group(g) {
            Some(name) => (
                alg("ML-KEM", "kem", Status::PostQuantum),
                format!("TLS 1.3 key exchange {name}"),
            ),
            None => (
                group_algorithm(g),
                format!(
                    "TLS 1.3 key exchange: the server chose {} over the post-quantum groups",
                    group_name(g)
                ),
            ),
        },
        TlsAnswer::Tls12 => (
            alg("ECDH", "key-agree", Status::Vulnerable),
            "TLS 1.2 only: classical key exchange".to_string(),
        ),
        TlsAnswer::Alert(code) => (
            alg("ECDH", "key-agree", Status::Vulnerable),
            format!(
                "no post-quantum key exchange: the server refused the handshake (alert {code})"
            ),
        ),
    };
    Finding {
        path: target.to_string(),
        line: 0,
        algorithm,
        material: Some("tls-key-exchange"),
        context,
    }
}

/// The ML-KEM groups pqscan offers (draft-ietf-tls-ecdhe-mlkem, draft-ietf-tls-mlkem).
pub(crate) fn pq_group(g: u16) -> Option<&'static str> {
    match g {
        X25519MLKEM768 => Some("X25519MLKEM768 (hybrid ML-KEM-768 + X25519)"),
        SECP256R1MLKEM768 => Some("SecP256r1MLKEM768 (hybrid ML-KEM-768 + P-256)"),
        SECP384R1MLKEM1024 => Some("SecP384r1MLKEM1024 (hybrid ML-KEM-1024 + P-384)"),
        MLKEM768 => Some("MLKEM768 (ML-KEM-768 alone)"),
        MLKEM1024 => Some("MLKEM1024 (ML-KEM-1024 alone)"),
        _ => None,
    }
}

pub(crate) fn group_algorithm(g: u16) -> Algorithm {
    match g {
        X25519 | 0x001e => alg("X25519", "key-agree", Status::Vulnerable),
        0x0100..=0x01ff => alg("DH", "key-agree", Status::Vulnerable),
        _ => alg("ECDH", "key-agree", Status::Vulnerable),
    }
}

pub(crate) fn group_name(g: u16) -> String {
    match g {
        X25519 => "x25519".into(),
        0x001e => "x448".into(),
        SECP256R1 => "secp256r1".into(),
        SECP384R1 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        _ => format!("group 0x{g:04x}"),
    }
}

pub(crate) fn alg(name: &'static str, primitive: &'static str, status: Status) -> Algorithm {
    Algorithm {
        name,
        primitive,
        status,
    }
}

/// A ClientHello for TLS 1.3 and 1.2. Its only key share is X25519MLKEM768;
/// the server never gets to use it, but it must be well formed: an all-zero
/// ML-KEM-768 encapsulation key (every coefficient below q) and the X25519 base
/// point.
pub fn client_hello(host: &str) -> Vec<u8> {
    let mut ext = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        put_u16(&mut sni, (name.len() + 3) as u16);
        sni.push(0); // host_name
        put_u16(&mut sni, name.len() as u16);
        sni.extend_from_slice(name);
        extension(&mut ext, 0x0000, &sni);
    }
    let groups = [
        X25519MLKEM768,
        SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
        MLKEM768,
        MLKEM1024,
        X25519,
        SECP256R1,
        SECP384R1,
    ];
    let mut list = Vec::new();
    put_u16(&mut list, (groups.len() * 2) as u16);
    groups.iter().for_each(|g| put_u16(&mut list, *g));
    extension(&mut ext, 0x000a, &list); // supported_groups
    extension(&mut ext, 0x000b, &[1, 0]); // ec_point_formats: uncompressed
    let sigs: [u16; 9] = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501,
    ];
    let mut s = Vec::new();
    put_u16(&mut s, (sigs.len() * 2) as u16);
    sigs.iter().for_each(|a| put_u16(&mut s, *a));
    extension(&mut ext, 0x000d, &s); // signature_algorithms
    extension(&mut ext, 0x002b, &[4, 0x03, 0x04, 0x03, 0x03]); // supported_versions: 1.3, 1.2
    extension(&mut ext, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    let mut share = vec![0u8; 1184 + 32];
    share[1184] = 9; // X25519 base point u = 9
    let mut ks = Vec::new();
    put_u16(&mut ks, (share.len() + 4) as u16);
    put_u16(&mut ks, X25519MLKEM768);
    put_u16(&mut ks, share.len() as u16);
    ks.extend_from_slice(&share);
    extension(&mut ext, 0x0033, &ks); // key_share

    let suites: [u16; 9] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
    ];
    let mut body = vec![0x03, 0x03];
    body.extend((0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11))); // random
    body.push(32);
    body.extend((0..32u8).map(|i| i ^ 0x5a)); // legacy_session_id, for middleboxes
    put_u16(&mut body, (suites.len() * 2) as u16);
    suites.iter().for_each(|c| put_u16(&mut body, *c));
    body.extend_from_slice(&[1, 0]); // compression: null
    put_u16(&mut body, ext.len() as u16);
    body.extend_from_slice(&ext);

    let mut hs = vec![1]; // client_hello
    put_u24(&mut hs, body.len());
    hs.extend_from_slice(&body);
    let mut record = vec![22, 0x03, 0x01];
    put_u16(&mut record, hs.len() as u16);
    record.extend_from_slice(&hs);
    record
}

fn extension(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    put_u16(out, typ);
    put_u16(out, data.len() as u16);
    out.extend_from_slice(data);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u32).to_be_bytes()[1..]);
}

fn read_tls_answer(stream: &mut impl Read) -> io::Result<TlsAnswer> {
    // The ServerHello can span records; collect handshake bytes until it is whole.
    let mut hs = Vec::new();
    loop {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head)?;
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;
        match head[0] {
            21 if body.len() >= 2 => return Ok(TlsAnswer::Alert(body[1])),
            22 => hs.extend_from_slice(&body),
            t => return Err(bad(format!("unexpected TLS record type {t}"))),
        }
        if hs.len() >= 4 {
            let need = 4 + u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if hs.len() >= need {
                return parse_server_hello(&hs[..need]);
            }
        }
    }
}

/// Parses a ServerHello handshake message (type, length and body). It may be
/// cut short after the key_share group, as when `--watch` sees one TCP segment.
pub fn parse_server_hello(msg: &[u8]) -> io::Result<TlsAnswer> {
    let mut r = Reader(msg);
    if r.u8()? != 2 {
        return Err(bad("the server did not answer with a ServerHello".into()));
    }
    r.take(3)?;
    let legacy_version = r.u16()?;
    let random = r.take(32)?;
    let sid_len = r.u8()? as usize;
    r.take(sid_len)?;
    r.take(3)?; // cipher suite, compression
    let mut version = legacy_version;
    let mut group = None;
    if !r.0.is_empty() {
        let ext_len = r.u16()? as usize;
        let mut e = Reader(r.take(ext_len.min(r.0.len()))?);
        while !e.0.is_empty() {
            let typ = e.u16()?;
            let len = e.u16()? as usize;
            if typ == 0x0033 {
                // Read the group before the (large) key, which may be cut off.
                group = Some(e.u16()?);
                break;
            }
            let mut data = Reader(e.take(len)?);
            if typ == 0x002b {
                version = data.u16()?;
            }
        }
    }
    // Only TLS 1.3 has key_share, so it decides even if supported_versions was cut off.
    if version != 0x0304 && group.is_none() {
        return Ok(TlsAnswer::Tls12);
    }
    let group = group.ok_or_else(|| bad("TLS 1.3 ServerHello without key_share".into()))?;
    Ok(if random == HRR_RANDOM {
        TlsAnswer::Retry(group)
    } else {
        TlsAnswer::Tls13(group)
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("truncated message".into()));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn name_list(&mut self) -> io::Result<Vec<String>> {
        let len = self.u32()? as usize;
        let s = String::from_utf8_lossy(self.take(len)?).into_owned();
        Ok(s.split(',')
            .filter(|n| !n.is_empty())
            .map(String::from)
            .collect())
    }
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// ---------------------------------------------------------------- SSH

/// The server's key exchange and host key algorithm lists.
#[derive(Debug, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
}

fn ssh_kexinit(stream: &mut TcpStream) -> io::Result<KexInit> {
    stream.write_all(format!("SSH-2.0-pqscan_{}\r\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
    // Skip any lines before the version line, then the version line itself.
    let mut line = Vec::new();
    loop {
        let mut b = [0u8; 1];
        stream.read_exact(&mut b)?;
        line.push(b[0]);
        if b[0] == b'\n' {
            if line.starts_with(b"SSH-") {
                break;
            }
            line.clear();
        } else if line.len() > 8192 {
            return Err(bad("no SSH version line".into()));
        }
    }
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=256 * 1024).contains(&len) {
        return Err(bad(format!("bad SSH packet length {len}")));
    }
    let mut packet = vec![0u8; len];
    stream.read_exact(&mut packet)?;
    parse_kexinit(&packet)
}

/// Parses an unencrypted SSH packet (padding length, payload, padding) that
/// carries SSH_MSG_KEXINIT.
pub fn parse_kexinit(packet: &[u8]) -> io::Result<KexInit> {
    let mut r = Reader(packet);
    r.u8()?; // padding length
    if r.u8()? != 20 {
        return Err(bad("the server's first packet is not KEXINIT".into()));
    }
    r.take(16)?; // cookie
    Ok(KexInit {
        kex: r.name_list()?,
        host_keys: r.name_list()?,
    })
}

/// The algorithm behind one SSH key exchange name.
pub(crate) fn ssh_kex_algorithm(name: &str) -> Algorithm {
    if name.starts_with("mlkem") {
        alg("ML-KEM", "kem", Status::PostQuantum)
    } else if name.starts_with("sntrup") {
        // Post-quantum, but not a NIST standard.
        alg("sntrup761", "kem", Status::PostQuantum)
    } else if name.contains("25519") {
        alg("X25519", "key-agree", Status::Vulnerable)
    } else if name.starts_with("diffie-hellman") {
        alg("DH", "key-agree", Status::Vulnerable)
    } else {
        alg("ECDH", "key-agree", Status::Vulnerable)
    }
}

fn ssh_findings(target: &str, k: &KexInit) -> Vec<Finding> {
    let mut out = Vec::new();
    let pq: Vec<&str> = k
        .kex
        .iter()
        .map(String::as_str)
        .filter(|n| n.starts_with("mlkem") || n.starts_with("sntrup"))
        .collect();
    let finding = |algorithm, material, context| Finding {
        path: target.to_string(),
        line: 0,
        algorithm,
        material: Some(material),
        context,
    };
    if pq.is_empty() {
        let first = k.kex.first().map(String::as_str).unwrap_or("none");
        out.push(finding(
            ssh_kex_algorithm(first),
            "ssh-key-exchange",
            format!("no post-quantum key exchange offered; preferred: {first}"),
        ));
    } else {
        // sntrup761 is post-quantum but not a NIST standard; ML-KEM is.
        let name = if pq.iter().any(|n| n.starts_with("mlkem")) {
            "ML-KEM"
        } else {
            "sntrup761"
        };
        out.push(finding(
            alg(name, "kem", Status::PostQuantum),
            "ssh-key-exchange",
            format!("post-quantum key exchange offered: {}", pq.join(", ")),
        ));
    }
    let mut seen = Vec::new();
    for hk in &k.host_keys {
        if let Some(a) = classify(hk)
            && !seen.contains(&a.name)
        {
            seen.push(a.name);
            out.push(finding(
                a,
                "ssh-host-key",
                format!("host key algorithm {hk}"),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_forms() {
        let hp = |s| split_host_port(s).unwrap();
        assert_eq!(hp("example.com"), ("example.com".into(), None));
        assert_eq!(hp("example.com:8443"), ("example.com".into(), Some(8443)));
        assert_eq!(hp("[::1]:22"), ("::1".into(), Some(22)));
        assert_eq!(hp("::1"), ("::1".into(), None));
        assert!(split_host_port("example.com:x").is_err());
    }

    #[test]
    fn client_hello_is_well_formed() {
        let ch = client_hello("example.com");
        let record_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(ch.len(), 5 + record_len);
        let hs_len = u32::from_be_bytes([0, ch[6], ch[7], ch[8]]) as usize;
        assert_eq!(record_len, 4 + hs_len);
        // The key share carries X25519MLKEM768 with a 1216-byte key.
        let needle = [0x11, 0xec, 0x04, 0xc0];
        assert!(ch.windows(4).any(|w| w == needle));
        assert!(client_hello("192.0.2.1").len() < ch.len()); // no SNI for an IP
    }

    fn server_hello(random: [u8; 32], exts: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        put_u16(&mut body, exts.len() as u16);
        body.extend_from_slice(exts);
        let mut msg = vec![2];
        put_u24(&mut msg, body.len());
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn server_hello_answers() {
        let tls13 = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let mut pq = tls13.to_vec();
        pq.extend_from_slice(&[0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00]);
        assert_eq!(
            parse_server_hello(&server_hello([7; 32], &pq)).unwrap(),
            TlsAnswer::Tls13(X25519MLKEM768)
        );
        let mut hrr = tls13.to_vec();
        hrr.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x1d]);
        assert_eq!(
            parse_server_hello(&server_hello(HRR_RANDOM, &hrr)).unwrap(),
            TlsAnswer::Retry(X25519)
        );
        assert_eq!(
            parse_server_hello(&server_hello([7; 32], &[])).unwrap(),
            TlsAnswer::Tls12
        );
    }

    #[test]
    fn tls_findings() {
        let f = tls_finding("tls://h:443", TlsAnswer::Tls13(X25519MLKEM768));
        assert_eq!(
            (f.algorithm.name, f.algorithm.status),
            ("ML-KEM", Status::PostQuantum)
        );
        let f = tls_finding("tls://h:443", TlsAnswer::Retry(SECP256R1));
        assert_eq!(
            (f.algorithm.name, f.algorithm.status),
            ("ECDH", Status::Vulnerable)
        );
        assert!(f.context.contains("secp256r1"));
        // A server without X25519MLKEM768 that asks for another ML-KEM group is post-quantum too.
        for g in [SECP256R1MLKEM768, SECP384R1MLKEM1024, MLKEM768, MLKEM1024] {
            let f = tls_finding("tls://h:443", TlsAnswer::Retry(g));
            assert_eq!(f.algorithm.status, Status::PostQuantum, "group 0x{g:04x}");
        }
    }

    #[test]
    fn client_hello_offers_every_ml_kem_group() {
        let hello = client_hello("example.com");
        for g in [
            X25519MLKEM768,
            SECP256R1MLKEM768,
            SECP384R1MLKEM1024,
            MLKEM768,
            MLKEM1024,
        ] {
            assert!(
                hello.windows(2).any(|w| w == g.to_be_bytes()),
                "group 0x{g:04x}"
            );
        }
    }

    fn kexinit_packet(kex: &str, host_keys: &str) -> Vec<u8> {
        let mut p = vec![4, 20];
        p.extend_from_slice(&[0; 16]);
        for list in [kex, host_keys] {
            p.extend_from_slice(&(list.len() as u32).to_be_bytes());
            p.extend_from_slice(list.as_bytes());
        }
        p
    }

    #[test]
    fn ssh_kexinit_findings() {
        let k = parse_kexinit(&kexinit_packet(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
            "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
        ))
        .unwrap();
        let f = ssh_findings("ssh://h:22", &k);
        let got: Vec<_> = f.iter().map(|f| f.algorithm.name).collect();
        assert_eq!(got, ["ML-KEM", "EdDSA", "ECDSA", "RSA"]);
        assert_eq!(f[0].algorithm.status, Status::PostQuantum);

        let k = parse_kexinit(&kexinit_packet("curve25519-sha256,ecdh-sha2-nistp256", "")).unwrap();
        let f = ssh_findings("ssh://h:22", &k);
        assert_eq!(
            (f[0].algorithm.name, f[0].algorithm.status),
            ("X25519", Status::Vulnerable)
        );
    }
}
