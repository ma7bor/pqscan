<h1 align="center">pqscan</h1>

<p align="center">
  <b>Find quantum-vulnerable cryptography before attackers with a quantum computer do.</b><br>
  In your code, key files, TLS/SSH servers and live traffic, with a CBOM at the end.
</p>

<p align="center">
  <a href="https://github.com/ma7bor/pqscan/actions/workflows/ci.yml"><img src="https://github.com/ma7bor/pqscan/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ma7bor/pqscan/actions/workflows/interop.yml"><img src="https://github.com/ma7bor/pqscan/actions/workflows/interop.yml/badge.svg" alt="Interop matrix"></a>
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT or Apache-2.0">
  <img src="https://img.shields.io/badge/rust-2024-orange?logo=rust" alt="Rust 2024">
  <img src="https://img.shields.io/badge/output-CycloneDX%20CBOM%20%7C%20SARIF-informational" alt="Output: CycloneDX CBOM, SARIF">
</p>

<p align="center">
  <img src="demo/pqscan-demo.gif" alt="pqscan scans a small app in four languages, asks Cloudflare and GitHub which key exchange they use, then watches curl, OpenSSL 3.5 and ssh connect out and reports which ones are still quantum-vulnerable" width="900">
</p>

| | |
|---|---|
| **Code and key files** | Java, Kotlin, Scala, Go, Python, JavaScript/TypeScript, C#, Rust; PEM keys and certificates (ML-DSA and ML-KEM included), OpenSSH keys |
| **Servers** (`--host`) | which TLS group and SSH key exchange a server picks, and its host keys |
| **Live traffic** (`--watch`) | every TLS and SSH handshake on a Linux host, with the processes on both ends, via eBPF |
| **Reports** | terminal, CycloneDX 1.6 CBOM, SARIF for GitHub code scanning, `--fail-on-vulnerable` for CI |
| **Tested** | against 14 TLS and SSH implementations in a weekly [interop matrix](#interop-matrix) |

```console
$ pqscan examples/demo-app
VULNERABLE  RSA     use          billing/InvoiceSigner.java:11  KeyPairGenerator.getInstance("RSA
VULNERABLE  RSA     use          billing/InvoiceSigner.java:17  Signature.getInstance("SHA256withRSA
VULNERABLE  RSA     certificate  certs/api.crt:1  -----BEGIN CERTIFICATE-----
PQ-SAFE     ML-DSA  certificate  certs/pq-api.crt:1  -----BEGIN CERTIFICATE-----
VULNERABLE  EdDSA   public-key   deploy/id_ed25519.pub:1  ssh-ed25519
VULNERABLE  X25519  use          gateway/handshake.go:11  ecdh.X25519()
PQ-SAFE     ML-KEM  use          gateway/handshake.go:15  mlkem.GenerateKey768
VULNERABLE  RSA     use          web/session.ts:3  generateKeyPairSync("rsa"
VULNERABLE  ECDH    use          web/session.ts:6  createECDH(
VULNERABLE  EdDSA   use          worker/tokens.py:5  ed25519.Ed25519PrivateKey.generate(
VULNERABLE  EC      use          worker/tokens.py:9  ec.generate_private_key(

8 files scanned, 11 findings, 9 quantum-vulnerable
```

A large quantum computer breaks RSA, elliptic curves (ECDSA, ECDH, EdDSA, X25519), DH and
DSA. NIST IR 8547 deprecates them after 2030 and disallows them after 2035, and NSA's CNSA 2.0
moves national security systems to ML-KEM and ML-DSA. The first step of a migration is an
inventory: where does this code create keys, sign, encrypt or agree on keys with them, and
which key files and certificates does it carry? `pqscan` answers that in one command, as a
single binary with no server.

## What it finds

| Where | How |
|---|---|
| Java, Kotlin, Scala | `KeyPairGenerator`, `Signature`, `KeyAgreement`, `KEM`, `Cipher`, `KeyFactory` `.getInstance("…")` |
| Go | `crypto/rsa`, `ecdsa`, `ed25519`, `ecdh`, `dsa`, `mlkem` |
| Python | `cryptography` (`rsa`, `ec`, `dsa`, `dh`, `ed25519`, `x25519`, …), PyCryptodome, Paramiko |
| JavaScript, TypeScript | `generateKeyPair(Sync)`, `createECDH`, `createDiffieHellman` |
| C# | `RSA`, `ECDsa`, `ECDiffieHellman`, `DSA`, `MLKem`, `MLDsa`, `SlhDsa` |
| Rust | `rsa`, `p256`/`p384`/`p521`, `ed25519-dalek`, `x25519-dalek`, `ml-kem`, `ml-dsa` |
| Key files | PEM private and public keys and certificates (by OID, including ML-DSA and ML-KEM), OpenSSH private keys, SSH public keys |

Symmetric algorithms and hashes (AES, SHA-2, HMAC) are not reported: Grover's algorithm only
halves their strength.

## Output

```sh
pqscan .                                  # summary in the terminal
pqscan . -f cbom -o cbom.json             # CycloneDX 1.6 CBOM
pqscan . -f sarif -o pqscan.sarif         # SARIF, for GitHub code scanning
pqscan . --fail-on-vulnerable             # exit 2 if anything is vulnerable (CI)
```

`.gitignore` is respected, binary files and files over 4 MiB are skipped.

## Servers

`--host` asks a running TLS or SSH server which key exchange it uses. It can be given
several times, alone or with a path, and the findings go into every output format.

```console
$ pqscan --host cloudflare.com --host github.com:443 --host github.com:22
PQ-SAFE     ML-KEM  tls-key-exchange tls://cloudflare.com:443  TLS 1.3 key exchange X25519MLKEM768 (hybrid ML-KEM-768 + X25519)
VULNERABLE  X25519  tls-key-exchange tls://github.com:443  TLS 1.3 key exchange: the server chose x25519 over the post-quantum groups
PQ-SAFE     ML-KEM  ssh-key-exchange ssh://github.com:22  post-quantum key exchange offered: mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com
VULNERABLE  EdDSA   ssh-host-key ssh://github.com:22  host key algorithm ssh-ed25519
VULNERABLE  ECDSA   ssh-host-key ssh://github.com:22  host key algorithm ecdsa-sha2-nistp256
VULNERABLE  RSA     ssh-host-key ssh://github.com:22  host key algorithm rsa-sha2-512

0 files and 3 servers scanned, 6 findings, 4 quantum-vulnerable
```

- **TLS** (default port 443, or `tls://host:port`): pqscan sends a TLS 1.3 ClientHello that
  offers every ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768,
  MLKEM1024) with an X25519MLKEM768 key share, and reads the ServerHello. A server that picks,
  or asks with a HelloRetryRequest for, an ML-KEM group is post-quantum; one that picks a
  classical group, or answers with TLS 1.2, is reported as quantum-vulnerable.
- **SSH** (port 22, or `ssh://host:port`): pqscan reads the server's KEXINIT and reports
  the post-quantum key exchanges it offers (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`,
  `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`) and its host key types, ML-DSA
  included.

Only the first messages are exchanged: no handshake is completed and no certificate is
checked. A server that can't be reached makes pqscan exit 1.

## Live traffic (`--watch`, Linux)

`--host` asks one server what it offers. `--watch` shows what the machine actually
negotiates: every TLS and SSH handshake on every interface, which key exchange it used, and
which processes made it. It's the readiness map for a host: which programs still agree on keys
a future quantum computer could recover from recorded traffic ("harvest now, decrypt later").

```console
$ sudo pqscan --watch 60
pqscan: watching TLS and SSH handshakes on all interfaces
VULNERABLE  X25519    python3[705] 127.0.0.1:35772 -> openssl[3172] 127.0.0.1:33021  TLS 1.3 key exchange x25519
PQ-SAFE     ML-KEM    java[741] 127.0.0.1:53174 -> python3[415] 127.0.0.1:49441  TLS 1.3 key exchange X25519MLKEM768 (hybrid ML-KEM-768 + X25519)
PQ-SAFE     sntrup761 python3[705] 127.0.0.1:37690 -> sshd-session[4399] 127.0.0.1:43105  SSH key exchange sntrup761x25519-sha512, host key ssh-ed25519
VULNERABLE  X25519    java[4731] 127.0.0.1:41258 -> python3[415] 127.0.0.1:53557  SSH key exchange curve25519-sha256, host key ssh-ed25519
```

(An excerpt from the interop matrix, where a Python proxy sits between each client and server.)
Each line appears as the handshake happens. When the time is up (`0` watches until killed),
the usual report follows, with connections grouped by client, server and key exchange, so
`-f cbom` and `-f sarif` work too.

How it works:

- An **eBPF socket filter** ([`bpf/watch.bpf.c`](bpf/watch.bpf.c), loaded with
  [aya](https://aya-rs.dev)) passes up only the TCP segments that start with a TLS ServerHello,
  an SSH version line or an SSH KEXINIT. Bulk traffic never leaves the kernel.
- **TLS**: the group comes from the ServerHello, even when its ML-KEM key share runs into the
  next segment. After a HelloRetryRequest, the ServerHello that follows decides.
- **SSH**: both KEXINITs are read and the key exchange is worked out the way the protocol does
  (the client's first choice that the server supports), so it is what was used, not just what
  was offered. Connections with no algorithm in common fail before any key exchange and are
  left out.
- **Processes**: an eBPF program on the `sock/inet_sock_set_state` tracepoint records which
  process called `connect()`, so even connections that close within milliseconds are named.
  Servers are found through their listening socket.

Tested against the interop matrix: run alongside it, `--watch` reported all 818 handshakes
that reached a key exchange with the same group or key exchange the matrix's proxy recorded,
and named the client and server process of every one.

Needs Linux 4.16 or newer and root (CAP_NET_RAW and CAP_BPF). Not covered yet: the group of
a TLS 1.2 key exchange (it's in a later message; TLS 1.2 is reported as classical), QUIC, and
IPv6 extension headers. Traffic the host only forwards has no local process to name.

## Interop matrix

[`interop/`](interop) builds 7 TLS and 7 SSH implementations from pinned releases, runs every
client against every server with each post-quantum algorithm, and records what the handshake
actually negotiated. It also runs `pqscan --host` against each server, restricted to one
algorithm at a time, and checks the verdict. Full tables: [interop/RESULTS.md](interop/RESULTS.md).
A weekly workflow reruns it.

- TLS 1.3: OpenSSL 3.5 and 4.1, Go crypto/tls, rustls, Java 25 and 27, Node.js.
- SSH: OpenSSH 10.6, Dropbear, Go x/crypto/ssh, russh, sshj, AsyncSSH, Paramiko.

What it found (December 2026):

- At their defaults, every TLS pair agrees on X25519MLKEM768. Every SSH pair that connects agrees
  on a post-quantum key exchange, except with sshj 0.41.2, which has none.
- Java 25 and 27 support X25519MLKEM768 only: no other ML-KEM group and no ML-DSA certificates.
- A Go 1.27 client can't connect to an OpenSSL or Node.js server with an ML-DSA certificate
  chain. Go leaves ML-DSA out of `signature_algorithms_cert` to get past TLS-inspecting
  middleboxes ([golang/go#82536](https://github.com/golang/go/issues/82536)), and OpenSSL
  enforces that list.
- Go can't load ML-DSA private keys in OpenSSL's default format (seed and expanded key). It
  needs `openssl pkey -provparam ml-dsa.output_formats=seed-only`.
- A Paramiko server can't talk to a Dropbear client. Dropbear sends a guessed key exchange
  packet, and Paramiko doesn't discard it when the guess is wrong
  ([paramiko/paramiko#418](https://github.com/paramiko/paramiko/issues/418)).
- Dropbear's client prefers sntrup761x25519 and so picks it over ML-KEM whenever the server
  supports both.

The matrix also found a pqscan bug, fixed in the same change. pqscan offered only
X25519MLKEM768, so it reported a server that supports only SecP256r1MLKEM768,
SecP384r1MLKEM1024 or MLKEM768 as quantum-vulnerable.

```sh
interop/build.sh   # slow the first time; cached in ~/.cache/pqscan-interop
cargo build --release
python3 interop/run.py --out out --pqscan target/release/pqscan
```

## Install

```sh
cargo install --git https://github.com/ma7bor/pqscan
```

The GIF at the top is `demo/run-demo.sh`, recorded by `demo/record.sh` (needs asciinema,
agg and sudo for the `--watch` part).

## Limits

Detection is pattern-based, not a full data-flow analysis: an algorithm name passed through
a variable (`getInstance(alg)`) is missed, and a call in a comment is reported. Key sizes are
not read yet. For data-flow precision on Java, Python, Go and C#, see
[sonar-cryptography](https://github.com/cbomkit/sonar-cryptography).

## License

MIT or Apache-2.0, at your option.
