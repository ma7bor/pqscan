# pqscan

[![CI](https://github.com/ma7bor/pqscan/actions/workflows/ci.yml/badge.svg)](https://github.com/ma7bor/pqscan/actions/workflows/ci.yml)

Find quantum-vulnerable cryptography in your code and key files, and get a CBOM.

```console
$ pqscan .
VULNERABLE  RSA     use          src/Keys.java:6  KeyPairGenerator.getInstance("RSA"
VULNERABLE  EdDSA   private-key  deploy/id_ed25519:1  -----BEGIN OPENSSH PRIVATE KEY-----
PQ-SAFE     ML-KEM  use          src/keys.go:13  mlkem.GenerateKey768

1876 files scanned, 258 findings, 228 quantum-vulnerable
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
VULNERABLE  X25519  tls-key-exchange tls://github.com:443  TLS 1.3 key exchange: the server chose x25519 over X25519MLKEM768
PQ-SAFE     ML-KEM  ssh-key-exchange ssh://github.com:22  post-quantum key exchange offered: mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com
VULNERABLE  EdDSA   ssh-host-key ssh://github.com:22  host key algorithm ssh-ed25519
VULNERABLE  ECDSA   ssh-host-key ssh://github.com:22  host key algorithm ecdsa-sha2-nistp256
VULNERABLE  RSA     ssh-host-key ssh://github.com:22  host key algorithm rsa-sha2-512

0 files and 3 servers scanned, 6 findings, 4 quantum-vulnerable
```

- **TLS** (default port 443, or `tls://host:port`): pqscan sends a TLS 1.3 ClientHello whose
  only key share is X25519MLKEM768, and reads the ServerHello. A server that answers with a
  HelloRetryRequest for another group, or with TLS 1.2, is reported as quantum-vulnerable.
- **SSH** (port 22, or `ssh://host:port`): pqscan reads the server's KEXINIT and reports
  the post-quantum key exchanges it offers (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`)
  and its host key types.

Only the first messages are exchanged: no handshake is completed and no certificate is
checked. A server that can't be reached makes pqscan exit 1.

## Install

```sh
cargo install --git https://github.com/ma7bor/pqscan
```

## Limits

Detection is pattern-based, not a full data-flow analysis: an algorithm name passed through
a variable (`getInstance(alg)`) is missed, and a call in a comment is reported. Key sizes are
not read yet. For data-flow precision on Java, Python, Go and C#, see
[sonar-cryptography](https://github.com/cbomkit/sonar-cryptography).

## License

MIT or Apache-2.0, at your option.
