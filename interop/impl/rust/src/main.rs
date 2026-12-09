//! Rust side of the interop matrix: rustls (aws-lc-rs provider) and russh.
//!
//! Usage: rust-impl {tls,ssh}-{server,client} <alg> <port> <keydir>
//! <alg> is "default", "group:<TLS group>", "cert:mldsa65", "kex:<SSH kex>" or "hostkey:<SSH host key>".
//! Exits 3 when this implementation does not know <alg>.

use std::borrow::Cow;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::exit;
use std::sync::Arc;

use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        fail("usage: rust-impl {tls,ssh}-{server,client} <alg> <port> <keydir>");
    }
    let (mode, alg, addr, dir) = (&args[1], &args[2], format!("127.0.0.1:{}", args[3]), Path::new(&args[4]));
    let result = match mode.as_str() {
        "tls-server" => tls_server(alg, &addr, dir),
        "tls-client" => tls_client(alg, &addr, dir),
        "ssh-server" => ssh_server(alg, &addr, dir),
        "ssh-client" => ssh_client(alg, &addr, dir),
        _ => Err(format!("unknown mode {mode}").into()),
    };
    if let Err(e) = result {
        fail(&e.to_string());
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1)
}

fn unsupported(alg: &str) -> ! {
    eprintln!("unsupported: {alg}");
    exit(3)
}

/// Lower-case letters and digits only, so "SecP256r1MLKEM768" matches rustls's "secp256r1MLKEM768".
fn norm(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase()
}

/// The aws-lc-rs provider, limited to one group when `alg` names one; and the key file prefix.
fn tls_provider(alg: &str) -> (CryptoProvider, &'static str) {
    let mut provider = aws_lc_rs::default_provider();
    if let Some(group) = alg.strip_prefix("group:") {
        let found = aws_lc_rs::ALL_KX_GROUPS.iter().find(|g| norm(&format!("{:?}", g.name())) == norm(group));
        match found {
            Some(g) => provider.kx_groups = vec![*g],
            None => unsupported(alg),
        }
        (provider, "")
    } else if alg == "cert:mldsa65" {
        (provider, "mldsa-")
    } else if alg == "default" {
        (provider, "")
    } else {
        unsupported(alg)
    }
}

fn tls_server(alg: &str, addr: &str, dir: &Path) -> Result<()> {
    let (provider, prefix) = tls_provider(alg);
    let certs = CertificateDer::pem_file_iter(dir.join(format!("{prefix}server.pem")))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(dir.join(format!("{prefix}server.key")))?;
    let config = match rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)
    {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("{e}");
            unsupported(alg)
        }
    };
    let listener = TcpListener::bind(addr)?;
    for sock in listener.incoming() {
        let mut sock = sock?;
        let mut conn = rustls::ServerConnection::new(config.clone())?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                eprintln!("handshake: {e}");
                break;
            }
        }
        let _ = conn.complete_io(&mut sock);
    }
    Ok(())
}

fn tls_client(alg: &str, addr: &str, dir: &Path) -> Result<()> {
    let (provider, prefix) = tls_provider(alg);
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(dir.join(format!("{prefix}ca.pem")))? {
        roots.add(cert?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let mut sock = TcpStream::connect(addr)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.read(&mut [0u8; 1]);
    Ok(())
}

/// The kex list or host key algorithm `alg` asks for, or exits 3.
fn ssh_preferred(alg: &str) -> russh::Preferred {
    let mut preferred = russh::Preferred::default();
    if let Some(kex) = alg.strip_prefix("kex:") {
        match russh::kex::Name::try_from(kex) {
            Ok(name) => preferred.kex = Cow::Owned(vec![name]),
            Err(_) => unsupported(alg),
        }
    } else if let Some(key) = alg.strip_prefix("hostkey:") {
        match Algorithm::new(key) {
            Ok(a) => preferred.key = Cow::Owned(vec![a]),
            Err(_) => unsupported(alg),
        }
    } else if alg != "default" {
        unsupported(alg)
    }
    preferred
}

fn load_key(path: &Path) -> Result<PrivateKey> {
    Ok(russh::keys::load_secret_key(path, None)?)
}

struct Server {
    user: PublicKey,
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<russh::server::Auth, Self::Error> {
        Ok(if key.public_key.key_data() == self.user.key_data() {
            russh::server::Auth::Accept
        } else {
            russh::server::Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    /// Every command "succeeds": OpenSSH and Dropbear clients report success through the exit status.
    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        _: &[u8],
        session: &mut russh::server::Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

#[tokio::main]
async fn ssh_server(alg: &str, addr: &str, dir: &Path) -> Result<()> {
    let preferred = ssh_preferred(alg);
    let host = match alg.strip_prefix("hostkey:") {
        Some(name) if name != "ssh-ed25519" => {
            match Algorithm::new(name).map(|a| PrivateKey::random(&mut rand::rng(), a)) {
                Ok(Ok(k)) => k,
                _ => unsupported(alg),
            }
        }
        _ => load_key(&dir.join("host_ed25519"))?,
    };
    std::fs::write(dir.join("hostpub"), host.public_key().to_openssh()? + "\n")?;
    let config = Arc::new(russh::server::Config { keys: vec![host], preferred, ..Default::default() });
    let user = load_key(&dir.join("user_ed25519"))?.public_key().clone();
    let listener = tokio::net::TcpListener::bind(addr).await?;
    loop {
        let (sock, _) = listener.accept().await?;
        let handler = Server { user: user.clone() };
        let config = config.clone();
        tokio::spawn(async move {
            match russh::server::run_stream(config, sock, handler).await {
                Ok(session) => {
                    let _ = session.await;
                }
                Err(e) => eprintln!("handshake: {e}"),
            }
        });
    }
}

struct Client {
    host: PublicKey,
}

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(matches!(key, russh::keys::PublicKeyOrCertificate::PublicKey { key, .. }
            if key.key_data() == self.host.key_data()))
    }
}

#[tokio::main]
async fn ssh_client(alg: &str, addr: &str, dir: &Path) -> Result<()> {
    let config = Arc::new(russh::client::Config { preferred: ssh_preferred(alg), ..Default::default() });
    let host = PublicKey::from_openssh(std::fs::read_to_string(dir.join("hostpub"))?.trim())?;
    let mut session = russh::client::connect(config, addr, Client { host }).await?;
    let key = PrivateKeyWithHashAlg::new(Arc::new(load_key(&dir.join("user_ed25519"))?), None);
    let user = std::env::var("USER").unwrap_or_default();
    if !session.authenticate_publickey(user, key).await?.success() {
        return Err("authentication failed".into());
    }
    session.disconnect(russh::Disconnect::ByApplication, "", "").await?;
    Ok(())
}
