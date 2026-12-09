//! `pqscan --watch`: report the key exchange of the TLS and SSH handshakes
//! happening on this host, and which processes made them. An eBPF socket
//! filter (bpf/watch.bpf.c) passes only handshake packets up from the kernel.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::detect::{Algorithm, Finding, Status};
use crate::net::{self, KexInit, TlsAnswer};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How long a half-seen handshake is kept.
const FLOW_TTL: Duration = Duration::from_secs(120);

/// One handshake whose key exchange is known.
#[derive(Debug, Clone, PartialEq)]
pub struct Handshake {
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Tls(TlsAnswer),
    Ssh { kex: String, host_key: String },
}

impl Kind {
    fn describe(&self) -> (Algorithm, &'static str, String) {
        match self {
            Kind::Tls(TlsAnswer::Tls13(g) | TlsAnswer::Retry(g)) => match net::pq_group(*g) {
                Some(name) => (
                    net::alg("ML-KEM", "kem", Status::PostQuantum),
                    "tls-key-exchange",
                    format!("TLS 1.3 key exchange {name}"),
                ),
                None => (
                    net::group_algorithm(*g),
                    "tls-key-exchange",
                    format!("TLS 1.3 key exchange {}", net::group_name(*g)),
                ),
            },
            Kind::Tls(_) => (
                net::alg("ECDH", "key-agree", Status::Vulnerable),
                "tls-key-exchange",
                "TLS 1.2: classical key exchange".into(),
            ),
            Kind::Ssh { kex, host_key } => (
                net::ssh_kex_algorithm(kex),
                "ssh-key-exchange",
                format!("SSH key exchange {kex}, host key {host_key}"),
            ),
        }
    }
}

#[derive(Default)]
struct Flow {
    seen: Option<Instant>,
    done: bool,
    retry: Option<Handshake>,
    kexinit: Vec<(SocketAddr, KexInit)>,
}

/// Handshake state per TCP connection.
#[derive(Default)]
pub struct Flows(HashMap<(SocketAddr, SocketAddr), Flow>);

impl Flows {
    fn flow(&mut self, a: SocketAddr, b: SocketAddr, now: Instant) -> &mut Flow {
        let f = self.0.entry((a.min(b), a.max(b))).or_default();
        f.seen = Some(now);
        f
    }

    /// Feeds one TCP payload from `src` to `dst`. Returns the handshake once
    /// its key exchange is known; each connection is reported once.
    /// `is_server` tells which side of an SSH connection is the server.
    pub fn feed(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        now: Instant,
        is_server: &dyn Fn(SocketAddr) -> bool,
    ) -> Option<Handshake> {
        if payload.len() > 9 && payload[0] == 0x16 && payload[5] == 2 {
            let record = &payload[5..(5 + be16(&payload[3..5])).min(payload.len())];
            let msg_len = 4 + u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
            let answer = net::parse_server_hello(&record[..msg_len.min(record.len())]).ok()?;
            let flow = self.flow(src, dst, now);
            if flow.done {
                return None;
            }
            let h = Handshake {
                client: dst,
                server: src,
                kind: Kind::Tls(answer),
            };
            if let TlsAnswer::Retry(_) = answer {
                flow.retry = Some(h); // wait for the ServerHello that follows
                return None;
            }
            flow.done = true;
            return Some(h);
        }

        let mut p = payload;
        if p.starts_with(b"SSH-") {
            let nl = p.iter().position(|&b| b == b'\n')?;
            p = &p[nl + 1..];
        }
        if p.len() < 6 || p[0] != 0 || p[5] != 20 {
            return None;
        }
        let k = net::parse_kexinit(&p[4..]).ok()?;
        let flow = self.flow(src, dst, now);
        if flow.done {
            return None;
        }
        flow.kexinit.retain(|(a, _)| *a != src);
        flow.kexinit.push((src, k));
        let [a, b] = &flow.kexinit[..] else {
            return None;
        };
        let (server, client) = if is_server(a.0) && !is_server(b.0) {
            (a, b)
        } else if is_server(b.0) && !is_server(a.0) {
            (b, a)
        } else if a.0.port() < b.0.port() {
            (a, b) // shortcut: neither or both listen here; guess the lower port
        } else {
            (b, a)
        };
        let pick = |c: &[String], s: &[String]| c.iter().find(|n| s.contains(n)).cloned();
        let kind = match (
            pick(&client.1.kex, &server.1.kex),
            pick(&client.1.host_keys, &server.1.host_keys),
        ) {
            (Some(kex), Some(host_key)) => Some(Kind::Ssh { kex, host_key }),
            _ => None, // no algorithm in common: the connection fails before any key exchange
        };
        let h = kind.map(|kind| Handshake {
            client: client.0,
            server: server.0,
            kind,
        });
        flow.done = true;
        flow.kexinit.clear();
        h
    }

    /// Forgets connections idle for longer than `ttl` (all of them if `ttl`
    /// is zero), returning HelloRetryRequests never followed by a ServerHello.
    pub fn expire(&mut self, now: Instant, ttl: Duration) -> Vec<Handshake> {
        let mut out = Vec::new();
        self.0.retain(|_, f| {
            let keep = !ttl.is_zero() && f.seen.is_some_and(|t| now.duration_since(t) < ttl);
            if !keep && !f.done {
                out.extend(f.retry.take());
            }
            keep
        });
        out
    }
}

fn be16(b: &[u8]) -> usize {
    u16::from_be_bytes([b[0], b[1]]) as usize
}

/// Source, destination and TCP payload of an IPv4 or IPv6 packet.
pub fn tcp_payload(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let (src, dst, seg): (IpAddr, IpAddr, &[u8]) = match pkt.first()? >> 4 {
        4 => {
            let ihl = (pkt[0] & 0xf) as usize * 4;
            if ihl < 20 || pkt.len() < ihl || pkt[9] != 6 {
                return None;
            }
            let end = be16(&pkt[2..4]).clamp(ihl, pkt.len());
            let v4 = |o: usize| IpAddr::from(<[u8; 4]>::try_from(&pkt[o..o + 4]).unwrap());
            (v4(12), v4(16), &pkt[ihl..end])
        }
        6 => {
            // shortcut: extension headers are not followed (nor are they by the filter)
            if pkt.len() < 40 || pkt[6] != 6 {
                return None;
            }
            let end = (40 + be16(&pkt[4..6])).min(pkt.len());
            let v6 = |o: usize| IpAddr::from(<[u8; 16]>::try_from(&pkt[o..o + 16]).unwrap());
            (v6(8), v6(24), &pkt[40..end])
        }
        _ => return None,
    };
    if seg.len() < 20 {
        return None;
    }
    let off = (seg[12] >> 4) as usize * 4;
    if off < 20 || seg.len() < off {
        return None;
    }
    Some((
        SocketAddr::new(src, be16(&seg[0..2]) as u16),
        SocketAddr::new(dst, be16(&seg[2..4]) as u16),
        &seg[off..],
    ))
}

/// One line of /proc/net/tcp or tcp6.
#[derive(Debug, PartialEq)]
pub struct Socket {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub listening: bool,
    pub inode: u64,
}

/// Parses /proc/net/tcp or /proc/net/tcp6. Addresses are printed as
/// native-endian 32-bit words; IPv4-mapped IPv6 addresses become IPv4.
pub fn parse_proc_net(text: &str) -> Vec<Socket> {
    let addr = |s: &str| -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let mut bytes = Vec::new();
        for i in (0..ip.len()).step_by(8) {
            let word = u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?;
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        let ip = match bytes.len() {
            4 => IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..]).ok()?)),
            16 => Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?).to_canonical(),
            _ => return None,
        };
        Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
    };
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some(Socket {
                local: addr(f.get(1)?)?,
                remote: addr(f.get(2)?)?,
                listening: *f.get(3)? == "0A",
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// Turns the handshakes seen into findings, one per client, server and
/// outcome, with the number of connections.
pub fn findings(seen: &[(Handshake, Option<String>, Option<String>)]) -> Vec<Finding> {
    let mut groups: BTreeMap<(String, String, String), (Algorithm, &'static str, usize)> =
        BTreeMap::new();
    for (h, client_proc, server_proc) in seen {
        let (algorithm, material, context) = h.kind.describe();
        let client = client_proc
            .as_deref()
            .map(strip_pid)
            .map_or_else(|| h.client.ip().to_string(), str::to_string);
        let server = match server_proc {
            Some(p) => format!("{} ({})", h.server, strip_pid(p)),
            None => h.server.to_string(),
        };
        groups
            .entry((format!("{client} -> {server}"), context, material.into()))
            .or_insert((algorithm, material, 0))
            .2 += 1;
    }
    groups
        .into_iter()
        .map(|((path, context, _), (algorithm, material, n))| Finding {
            path,
            line: 0,
            algorithm,
            material: Some(material),
            context: if n == 1 {
                context
            } else {
                format!("{context} ({n} connections)")
            },
        })
        .collect()
}

fn strip_pid(p: &str) -> &str {
    p.split('[').next().unwrap_or(p)
}

/// One line per handshake, as it happens.
fn live_line(h: &Handshake, client_proc: &Option<String>, server_proc: &Option<String>) -> String {
    let (algorithm, _, context) = h.kind.describe();
    let side = |addr: SocketAddr, p: &Option<String>| match p {
        Some(p) => format!("{p} {addr}"),
        None => addr.to_string(),
    };
    format!(
        "{:<11} {:<9} {} -> {}  {context}",
        crate::report::status_label(algorithm.status),
        algorithm.name,
        side(h.client, client_proc),
        side(h.server, server_proc),
    )
}

/// Watches for `seconds` (0: until killed), printing each handshake to stderr,
/// and returns the findings.
#[cfg(target_os = "linux")]
pub fn run(seconds: u64) -> io::Result<Vec<Finding>> {
    let mut cap = sys::Capture::open()?;
    let mut flows = Flows::default();
    let mut seen = Vec::new();
    let mut last_expiry = Instant::now();
    let record = |cap: &sys::Capture, h: Handshake, seen: &mut Vec<_>| {
        let sockets = sys::sockets();
        let client = cap
            .connected_by(h.client, h.server)
            .or_else(|| sys::owner(&sockets, h.client, h.server));
        let server =
            sys::owner(&sockets, h.server, h.client).or_else(|| sys::listener(&sockets, h.server));
        eprintln!("{}", live_line(&h, &client, &server));
        seen.push((h, client, server));
    };
    eprintln!("pqscan: watching TLS and SSH handshakes on all interfaces");
    let deadline = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds));
    let mut buf = vec![0u8; 65536];
    while deadline.is_none_or(|d| Instant::now() < d) {
        let n = cap.recv(&mut buf)?;
        let now = Instant::now();
        if let Some((src, dst, payload)) = tcp_payload(&buf[..n]) {
            let is_server = |a: SocketAddr| sys::listener(&sys::sockets(), a).is_some();
            if let Some(h) = flows.feed(src, dst, payload, now, &is_server) {
                record(&cap, h, &mut seen);
            }
        }
        if now.duration_since(last_expiry) > Duration::from_secs(10) {
            last_expiry = now;
            for h in flows.expire(now, FLOW_TTL) {
                record(&cap, h, &mut seen);
            }
        }
    }
    for h in flows.expire(Instant::now(), Duration::ZERO) {
        record(&cap, h, &mut seen);
    }
    Ok(findings(&seen))
}

#[cfg(not(target_os = "linux"))]
pub fn run(_seconds: u64) -> io::Result<Vec<Finding>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "--watch needs Linux: it uses an eBPF socket filter",
    ))
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{Socket, parse_proc_net};
    use aya::maps::{HashMap, MapData};
    use aya::programs::{SocketFilter, TracePoint};
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub fn sockets() -> Vec<Socket> {
        ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .flat_map(|t| parse_proc_net(&t))
            .collect()
    }

    /// `comm[pid]` of the process holding the socket `local` -> `remote`.
    pub fn owner(sockets: &[Socket], local: SocketAddr, remote: SocketAddr) -> Option<String> {
        let s = sockets
            .iter()
            .find(|s| s.local == local && s.remote == remote)?;
        process_of(s.inode)
    }

    /// `comm[pid]` of the process listening on `a`. Listening sockets outlive
    /// the connections they accept, so this works when `owner` is too late.
    pub fn listener(sockets: &[Socket], a: SocketAddr) -> Option<String> {
        let s = sockets.iter().find(|s| {
            s.listening
                && s.local.port() == a.port()
                && (s.local.ip().is_unspecified() || s.local.ip() == a.ip())
        })?;
        process_of(s.inode).or_else(|| Some("?".into()))
    }

    fn process_of(inode: u64) -> Option<String> {
        if inode == 0 {
            return None; // TIME_WAIT: no process holds it any more
        }
        let target = format!("socket:[{inode}]");
        for proc in std::fs::read_dir("/proc").ok()?.flatten() {
            let pid = proc.file_name();
            let Some(pid) = pid
                .to_str()
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == target.as_str()) {
                    let comm =
                        std::fs::read_to_string(proc.path().join("comm")).unwrap_or_default();
                    return Some(format!("{}[{pid}]", comm.trim()));
                }
            }
        }
        None
    }

    /// Key of the OWNERS map: `struct conn` in bpf/watch.bpf.c.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Conn {
        local: [u8; 16],
        remote: [u8; 16],
        lport: u16,
        rport: u16,
    }
    // SAFETY: plain old data with no padding.
    unsafe impl aya::Pod for Conn {}

    /// Value of the OWNERS map: `struct owner` in bpf/watch.bpf.c.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Owner {
        pid: u32,
        comm: [u8; 16],
    }
    // SAFETY: plain old data with no padding.
    unsafe impl aya::Pod for Owner {}

    fn v6(ip: IpAddr) -> [u8; 16] {
        match ip {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        }
    }

    fn os_err(what: &str, e: impl std::fmt::Display) -> io::Error {
        io::Error::other(format!("{what}: {e}"))
    }

    /// A packet socket with the eBPF filter attached, and the map of which
    /// process opened each outgoing connection.
    pub struct Capture {
        sock: OwnedFd,
        owners: Option<HashMap<MapData, Conn, Owner>>,
        _ebpf: aya::Ebpf, // keeps the programs attached
    }

    impl Capture {
        pub fn open() -> io::Result<Capture> {
            let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
            // SAFETY: plain socket(2) call; the fd is owned right below.
            let fd = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    proto,
                )
            };
            if fd < 0 {
                let e = io::Error::last_os_error();
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot open a packet socket ({e}); --watch needs root (CAP_NET_RAW and CAP_BPF)"
                    ),
                ));
            }
            // SAFETY: fd is a new, valid descriptor that nothing else owns.
            let sock = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!("watch.bpf.o"))
                .map_err(|e| os_err("cannot load the eBPF object", e))?;
            let filter: &mut SocketFilter = ebpf
                .program_mut("pq_handshakes")
                .ok_or_else(|| os_err("eBPF object", "no pq_handshakes program"))?
                .try_into()
                .map_err(|e| os_err("eBPF program", e))?;
            filter
                .load()
                .map_err(|e| os_err("cannot load the eBPF filter", e))?;
            filter
                .attach(&sock)
                .map_err(|e| os_err("cannot attach the eBPF filter", e))?;

            // Process names for short connections; without them, /proc alone.
            let owners = (|| -> Result<_, Box<dyn std::error::Error>> {
                let tp: &mut TracePoint = ebpf
                    .program_mut("pq_owners")
                    .ok_or("no pq_owners program")?
                    .try_into()?;
                tp.load()?;
                tp.attach("sock", "inet_sock_set_state")?;
                Ok(HashMap::try_from(
                    ebpf.take_map("OWNERS").ok_or("no OWNERS map")?,
                )?)
            })();
            let owners = owners
                .inspect_err(|e| {
                    eprintln!("pqscan: warning: short connections may show no process: {e}")
                })
                .ok();

            let tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            // SAFETY: tv outlives the call and its size is passed.
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    size_of::<libc::timeval>() as u32,
                )
            };
            Ok(Capture {
                sock,
                owners,
                _ebpf: ebpf,
            })
        }

        /// Reads one packet (from its network header) that the filter passed;
        /// 0 bytes after a second without one.
        pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: buf is valid for buf.len() bytes.
            let n =
                unsafe { libc::recv(self.sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => Ok(0),
                _ => Err(e),
            }
        }

        /// `comm[pid]` of the process that connected `local` to `remote`.
        pub fn connected_by(&self, local: SocketAddr, remote: SocketAddr) -> Option<String> {
            let key = Conn {
                local: v6(local.ip()),
                remote: v6(remote.ip()),
                lport: local.port(),
                rport: remote.port(),
            };
            let o = self.owners.as_ref()?.get(&key, 0).ok()?;
            let len = o.comm.iter().position(|&b| b == 0).unwrap_or(16);
            Some(format!(
                "{}[{}]",
                String::from_utf8_lossy(&o.comm[..len]),
                o.pid
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        let (s, d): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let mut seg = vec![0u8; 20];
        seg[0..2].copy_from_slice(&s.port().to_be_bytes());
        seg[2..4].copy_from_slice(&d.port().to_be_bytes());
        seg[12] = 5 << 4;
        seg.extend_from_slice(payload);
        let mut pkt = match (s.ip(), d.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0];
                h[2..4].copy_from_slice(&((20 + seg.len()) as u16).to_be_bytes());
                h.extend_from_slice(&a.octets());
                h.extend_from_slice(&b.octets());
                h
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mut h = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
                h[4..6].copy_from_slice(&(seg.len() as u16).to_be_bytes());
                h.extend_from_slice(&a.octets());
                h.extend_from_slice(&b.octets());
                h
            }
            _ => unreachable!(),
        };
        pkt.extend_from_slice(&seg);
        pkt.extend_from_slice(&[0; 6]); // Ethernet padding past the IP length
        pkt
    }

    fn server_hello_record(group: u16, key_len: usize) -> Vec<u8> {
        let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
        exts.extend_from_slice(&((4 + key_len) as u16).to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&(key_len as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0xab, key_len));
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0x13, 0x01, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg = vec![2, 0];
        msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
        msg.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        rec.extend_from_slice(&msg);
        rec
    }

    fn kexinit(kex: &str, host_keys: &str) -> Vec<u8> {
        let mut body = vec![4, 20];
        body.extend_from_slice(&[0; 16]);
        for list in [kex, host_keys] {
            body.extend_from_slice(&(list.len() as u32).to_be_bytes());
            body.extend_from_slice(list.as_bytes());
        }
        let mut p = (body.len() as u32).to_be_bytes().to_vec();
        p.extend_from_slice(&body);
        p
    }

    fn feed(flows: &mut Flows, pkt: &[u8], listening: u16) -> Option<Handshake> {
        let (s, d, p) = tcp_payload(pkt).expect("a TCP packet");
        flows.feed(s, d, p, Instant::now(), &|a: SocketAddr| {
            a.port() == listening
        })
    }

    #[test]
    fn tls_server_hello_over_ipv4_and_ipv6() {
        for (server, client) in [
            ("10.0.0.1:443", "10.0.0.2:40000"),
            ("[::1]:8443", "[::1]:40001"),
        ] {
            let mut flows = Flows::default();
            let pkt = tcp(server, client, &server_hello_record(0x11ec, 1120));
            let h = feed(&mut flows, &pkt, 0).unwrap();
            assert_eq!(
                (h.server, h.client),
                (server.parse().unwrap(), client.parse().unwrap())
            );
            assert_eq!(h.kind, Kind::Tls(TlsAnswer::Tls13(0x11ec)));
            // Loopback shows every packet twice; the connection is reported once.
            assert_eq!(feed(&mut flows, &pkt, 0), None);
        }
    }

    #[test]
    fn server_hello_cut_off_inside_the_key_share() {
        let mut rec = server_hello_record(0x11ed, 1600);
        rec.truncate(1400); // one TCP segment of a longer ServerHello
        let h = feed(
            &mut Flows::default(),
            &tcp("10.0.0.1:443", "10.0.0.2:4", &rec),
            0,
        )
        .unwrap();
        assert_eq!(h.kind, Kind::Tls(TlsAnswer::Tls13(0x11ed)));
        let f = findings(&[(h, None, None)]);
        assert_eq!(f[0].algorithm.status, Status::PostQuantum);
    }

    #[test]
    fn hello_retry_waits_for_the_server_hello() {
        let mut flows = Flows::default();
        let mut hrr = server_hello_record(0x001d, 0);
        // An all-0x07 random is not the HRR one; patch it in.
        let random = &mut hrr[11..43];
        random.copy_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        assert_eq!(
            feed(&mut flows, &tcp("10.0.0.1:443", "10.0.0.2:4", &hrr), 0),
            None
        );
        let h = feed(
            &mut flows,
            &tcp(
                "10.0.0.1:443",
                "10.0.0.2:4",
                &server_hello_record(0x001d, 32),
            ),
            0,
        );
        assert_eq!(h.unwrap().kind, Kind::Tls(TlsAnswer::Tls13(0x001d)));

        // An HRR with no ServerHello after it is reported when it expires.
        let mut flows = Flows::default();
        feed(&mut flows, &tcp("10.0.0.1:443", "10.0.0.2:5", &hrr), 0);
        let left = flows.expire(Instant::now(), Duration::ZERO);
        assert_eq!(left[0].kind, Kind::Tls(TlsAnswer::Retry(0x001d)));
    }

    #[test]
    fn ssh_negotiation_follows_the_client_preference() {
        let mut flows = Flows::default();
        let server = "10.0.0.1:22";
        let client = "10.0.0.2:50000";
        assert_eq!(
            feed(
                &mut flows,
                &tcp(server, client, b"SSH-2.0-OpenSSH_10.0\r\n"),
                22
            ),
            None
        );
        let s = kexinit(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s",
            "ssh-ed25519,rsa-sha2-512",
        );
        assert_eq!(feed(&mut flows, &tcp(server, client, &s), 22), None);
        // The client sends its version line and KEXINIT in one segment.
        let mut c = b"SSH-2.0-Paramiko\r\n".to_vec();
        c.extend(kexinit(
            "curve25519-sha256,mlkem768x25519-sha256,ext-info-c",
            "rsa-sha2-512",
        ));
        let h = feed(&mut flows, &tcp(client, server, &c), 22).unwrap();
        assert_eq!(
            (h.client, h.server),
            (client.parse().unwrap(), server.parse().unwrap())
        );
        assert_eq!(
            h.kind,
            Kind::Ssh {
                kex: "curve25519-sha256".into(),
                host_key: "rsa-sha2-512".into()
            }
        );
        let f = findings(&[(h, Some("paramiko[7]".into()), None)]);
        assert_eq!(
            (f[0].algorithm.name, f[0].algorithm.status),
            ("X25519", Status::Vulnerable)
        );
        assert_eq!(f[0].path, "paramiko -> 10.0.0.1:22");
    }

    #[test]
    fn ssh_without_a_common_algorithm_is_not_a_key_exchange() {
        let mut flows = Flows::default();
        let (server, client) = ("10.0.0.1:22", "10.0.0.2:50000");
        let s = kexinit("mlkem768x25519-sha256", "ssh-ed25519");
        feed(&mut flows, &tcp(server, client, &s), 22);
        let c = kexinit("curve25519-sha256", "ssh-ed25519");
        assert_eq!(feed(&mut flows, &tcp(client, server, &c), 22), None);
    }

    #[test]
    fn other_traffic_is_ignored() {
        let mut flows = Flows::default();
        for payload in [
            &b"GET / HTTP/1.1\r\n"[..],
            &[0x17, 0x03, 0x03, 0, 2, 1, 2],
            &[],
        ] {
            assert_eq!(
                feed(&mut flows, &tcp("10.0.0.1:443", "10.0.0.2:4", payload), 0),
                None
            );
        }
        assert_eq!(tcp_payload(&[0x45, 0, 0]), None);
    }

    #[test]
    fn findings_group_connections() {
        let h = |port| Handshake {
            client: SocketAddr::from(([10, 0, 0, 2], port)),
            server: "10.0.0.1:443".parse().unwrap(),
            kind: Kind::Tls(TlsAnswer::Tls13(0x001d)),
        };
        let f = findings(&[
            (h(1), Some("curl[10]".into()), Some("nginx[3]".into())),
            (h(2), Some("curl[11]".into()), Some("nginx[3]".into())),
        ]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].path, "curl -> 10.0.0.1:443 (nginx)");
        assert_eq!(f[0].context, "TLS 1.3 key exchange x25519 (2 connections)");
    }

    #[test]
    fn proc_net_tcp_lines() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0\n\
           1: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 4243 1 0 20 4 30 10 -1\n";
        let s = parse_proc_net(v4);
        assert_eq!(s.len(), 2);
        if cfg!(target_endian = "little") {
            assert_eq!(s[0].local, "127.0.0.1:8080".parse().unwrap());
            assert_eq!(s[1].remote, "127.0.0.1:8080".parse().unwrap());
        }
        assert!(s[0].listening && !s[1].listening);
        assert_eq!(s[1].inode, 4243);

        // An IPv4-mapped address in tcp6 is reported as IPv4.
        let v6 = "header\n   0: 0000000000000000FFFF00000100007F:0016 00000000000000000000000000000000:0000 0A 0 0 0 0 0 9\n";
        if cfg!(target_endian = "little") {
            assert_eq!(parse_proc_net(v6)[0].local, "127.0.0.1:22".parse().unwrap());
        }
    }
}
