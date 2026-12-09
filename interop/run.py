#!/usr/bin/env python3
"""Runs the post-quantum interop matrix and writes results.json and RESULTS.md.

Every client is run against every server, through a small proxy that reads the handshake: the
TLS ServerHello (and HelloRetryRequest) for the group, the two SSH KEXINITs for the key exchange
and host key algorithm. A cell is ok when the client exits 0 after verifying the server (CA
certificate or pinned host key) and, for SSH, authenticating with an Ed25519 user key.

Usage: run.py [--cache DIR] [--out DIR] [--pqscan PATH] [--only tls|ssh]
"""

import argparse
import datetime
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
UNSUPPORTED = 3

TLS_ALGS = [
    "default",
    "group:X25519MLKEM768",
    "group:SecP256r1MLKEM768",
    "group:SecP384r1MLKEM1024",
    "group:MLKEM768",
    "group:X25519",
    "cert:mldsa65",
]
SSH_ALGS = [
    "default",
    "kex:mlkem768x25519-sha256",
    "kex:mlkem768nistp256-sha256",
    "kex:mlkem1024nistp384-sha384",
    "kex:sntrup761x25519-sha512",
    "kex:curve25519-sha256",
    "hostkey:ssh-mldsa-65",
    "hostkey:ssh-mldsa44-ed25519",
    "hostkey:ssh-ed25519",
]
# Names an implementation may know an algorithm by instead; tried when the first is unsupported.
ALIASES = {"kex:sntrup761x25519-sha512": ["kex:sntrup761x25519-sha512@openssh.com"]}
CONTROLS = {"group:X25519", "kex:curve25519-sha256", "hostkey:ssh-ed25519"}

TLS_GROUPS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
              0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x11EB: "SecP256r1MLKEM768",
              0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
PQ_TLS = {"MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"}


class Impl:
    """One implementation: how to start its server and client for an algorithm."""

    def __init__(self, name, server=None, client=None, env=None, restricts=True, setup=None):
        self.name, self.server, self.client = name, server, client
        self.env, self.restricts, self.setup = env or {}, restricts, setup


def impls(c, keys):
    """The implementations, given the build cache `c` and the key directory `keys`."""
    def ossl(v):
        b = f"{c}/openssl-{v}/bin/openssl"
        env = {"LD_LIBRARY_PATH": f"{c}/openssl-{v}/lib"}

        def opts(alg):
            if alg.startswith("group:"):
                return ["-groups", alg[6:]], ""
            if alg == "cert:mldsa65":
                return [], "mldsa-"
            if alg == "default":
                return [], ""
            return None, None

        def server(alg, port):
            o, p = opts(alg)
            return o is not None and [b, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", f"{keys}/{p}server.pem",
                                      "-key", f"{keys}/{p}server.key", "-tls1_3", "-quiet"] + o

        def client(alg, port):
            o, p = opts(alg)
            return o is not None and [b, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
                                      "-verify_hostname", "localhost", "-CAfile", f"{keys}/{p}ca.pem",
                                      "-verify_return_error", "-tls1_3", "-brief"] + o
        return Impl(f"OpenSSL {v}", server, client, env)

    tls = [ossl(os.environ["OPENSSL_LTS"]), ossl(os.environ["OPENSSL_LATEST"])]
    tls.append(Impl("Go crypto/tls", lambda a, p: [f"{c}/bin/go-impl", "tls-server", a, str(p), keys],
                    lambda a, p: [f"{c}/bin/go-impl", "tls-client", a, str(p), keys]))
    tls.append(Impl("rustls", lambda a, p: [f"{c}/bin/rust-impl", "tls-server", a, str(p), keys],
                    lambda a, p: [f"{c}/bin/rust-impl", "tls-client", a, str(p), keys]))
    for v in os.environ["TEMURIN"].split():
        java = [f"{c}/jdk-{v}/bin/java", f"{HERE}/impl/java/Tls.java"]
        tls.append(Impl(f"Java {v} (JSSE)", lambda a, p, j=java: j + ["server", a, str(p), keys],
                        lambda a, p, j=java: j + ["client", a, str(p), keys]))
    node = [f"{c}/node-{os.environ['NODE']}/bin/node", f"{HERE}/impl/node/tls.js"]
    tls.append(Impl(f"Node.js {os.environ['NODE'].split('.')[0]}", lambda a, p: node + ["server", a, str(p), keys],
                    lambda a, p: node + ["client", a, str(p), keys]))

    sshd = f"{c}/openssh-{os.environ['OPENSSH']}"

    def openssh_opts(alg):
        if alg.startswith("kex:"):
            return ["-o", f"KexAlgorithms={alg[4:]}"]
        if alg.startswith("hostkey:"):
            return ["-o", f"HostKeyAlgorithms={alg[8:]}"]
        return [] if alg == "default" else None

    def openssh_server(alg, port):
        o = openssh_opts(alg)
        if o is None:
            return False
        hostkey = f"{keys}/host_ed25519"
        if alg.startswith("hostkey:") and alg != "hostkey:ssh-ed25519":
            hostkey = f"{keys}/openssh_{alg[8:]}"
            if not os.path.exists(hostkey):
                return False
        shutil.copy(hostkey + ".pub", f"{keys}/hostpub")
        return [f"{sshd}/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-o", f"ListenAddress=127.0.0.1:{port}",
                "-o", f"HostKey={hostkey}", "-o", f"AuthorizedKeysFile={keys}/authorized_keys",
                "-o", "StrictModes=no", "-o", "PidFile=none", "-o", "PerSourcePenalties=no",
                "-o", "LogLevel=ERROR"] + o

    def openssh_client(alg, port):
        o = openssh_opts(alg)
        if o is None:
            return False
        with open(f"{keys}/hostpub") as f:
            line = f.read().split()
        with open(f"{keys}/known_hosts", "w") as f:
            f.write(f"[127.0.0.1]:{port} {line[0]} {line[1]}\n")
        return [f"{sshd}/bin/ssh", "-F", "/dev/null", "-p", str(port), "-i", f"{keys}/user_ed25519",
                "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={keys}/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "CheckHostIP=no", "-o", "LogLevel=ERROR"] + o + ["127.0.0.1", "true"]

    db = f"{c}/dropbear-{os.environ['DROPBEAR']}"

    def dropbear_server(alg, port):
        shutil.copy(f"{keys}/host_ed25519.pub", f"{keys}/hostpub")
        return [f"{db}/sbin/dropbear", "-F", "-E", "-s", "-p", f"127.0.0.1:{port}", "-r",
                f"{keys}/host_ed25519.dropbear", "-D", f"{keys}/dbauth"]

    def dropbear_client(alg, port):
        with open(f"{keys}/hostpub") as f:
            line = f.read().split()
        os.makedirs(f"{keys}/dbhome/.ssh", exist_ok=True)
        with open(f"{keys}/dbhome/.ssh/known_hosts", "w") as f:
            f.write(f"127.0.0.1 {line[0]} {line[1]}\n")  # dbclient matches the host name, not the port
        return [f"{db}/bin/dbclient", "-p", str(port), "-i", f"{keys}/user_ed25519.dropbear",
                f"{os.environ.get('USER', 'test')}@127.0.0.1", "true"]

    py = [f"{c}/venv/bin/python", f"{HERE}/impl/python/pyssh.py"]
    sshj = [f"{c}/jdk-25/bin/java", "-cp", f"{c}/jars/*", f"{HERE}/impl/java/Sshj.java"]
    ssh = [
        Impl(f"OpenSSH {os.environ['OPENSSH']}", openssh_server, openssh_client),
        Impl(f"Dropbear {os.environ['DROPBEAR']}", dropbear_server, dropbear_client,
             env={"HOME": f"{keys}/dbhome"}, restricts=False),
        Impl("Go x/crypto/ssh", lambda a, p: [f"{c}/bin/go-impl", "ssh-server", a, str(p), keys],
             lambda a, p: [f"{c}/bin/go-impl", "ssh-client", a, str(p), keys]),
        Impl("russh", lambda a, p: [f"{c}/bin/rust-impl", "ssh-server", a, str(p), keys],
             lambda a, p: [f"{c}/bin/rust-impl", "ssh-client", a, str(p), keys]),
        Impl(f"sshj {os.environ['SSHJ']}", None, lambda a, p: sshj + ["client", a, str(p), keys]),
        Impl("AsyncSSH", lambda a, p: py + ["asyncssh", "server", a, str(p), keys],
             lambda a, p: py + ["asyncssh", "client", a, str(p), keys]),
        Impl("Paramiko", lambda a, p: py + ["paramiko", "server", a, str(p), keys],
             lambda a, p: py + ["paramiko", "client", a, str(p), keys]),
    ]
    return tls, ssh


# --- keys -------------------------------------------------------------------------------------

def make_keys(c, keys):
    ossl = f"{c}/openssl-{os.environ['OPENSSL_LTS']}/bin/openssl"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{c}/openssl-{os.environ['OPENSSL_LTS']}/lib")

    def run(*argv, **kw):
        subprocess.run(argv, check=True, env=kw.get("env", env), cwd=keys, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    with open(f"{keys}/san.ext", "w") as f:
        f.write("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
    for prefix, newkey in (("", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                           ("mldsa-", ["-newkey", "ML-DSA-65"])):
        run(ossl, "req", "-x509", *newkey, "-nodes", "-keyout", f"{prefix}ca.key", "-out", f"{prefix}ca.pem",
            "-days", "2", "-subj", "/CN=pqscan interop CA")
        run(ossl, "req", *newkey, "-nodes", "-keyout", f"{prefix}server.key", "-out", f"{prefix}server.csr",
            "-subj", "/CN=localhost")
        run(ossl, "x509", "-req", "-in", f"{prefix}server.csr", "-CA", f"{prefix}ca.pem", "-CAkey", f"{prefix}ca.key",
            "-out", f"{prefix}server.pem", "-days", "2", "-extfile", "san.ext")
        run(ossl, "pkcs12", "-export", "-in", f"{prefix}server.pem", "-inkey", f"{prefix}server.key",
            "-certfile", f"{prefix}ca.pem", "-out", f"{prefix}server.p12", "-passout", "pass:test")
    # OpenSSL writes ML-DSA keys as seed and expanded key; Go reads only the seed form (RFC 9881 allows both).
    run(ossl, "pkey", "-in", "mldsa-server.key", "-out", "mldsa-server.seed.key",
        "-provparam", "ml-dsa.output_formats=seed-only")
    keygen = f"{c}/openssh-{os.environ['OPENSSH']}/bin/ssh-keygen"
    for name in ("host_ed25519", "user_ed25519"):
        run(keygen, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", name)
    for alg in SSH_ALGS:
        # OpenSSH host keys for the ML-DSA algorithms it can generate.
        if alg.startswith("hostkey:") and alg != "hostkey:ssh-ed25519":
            name = alg[8:]
            for t in (name, name.removeprefix("ssh-")):
                if subprocess.run([keygen, "-q", "-t", t, "-N", "", "-f", f"openssh_{name}"], cwd=keys,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                    break
    shutil.copy(f"{keys}/user_ed25519.pub", f"{keys}/authorized_keys")
    os.makedirs(f"{keys}/dbauth", exist_ok=True)
    shutil.copy(f"{keys}/user_ed25519.pub", f"{keys}/dbauth/authorized_keys")
    conv = f"{c}/dropbear-{os.environ['DROPBEAR']}/bin/dropbearconvert"
    for name in ("host_ed25519", "user_ed25519"):
        run(conv, "openssh", "dropbear", name, f"{name}.dropbear")


# --- proxy ------------------------------------------------------------------------------------

class Proxy:
    """Forwards one port to another and keeps the first bytes each way."""

    LIMIT = 1 << 17

    def __init__(self, target):
        self.target = target
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.up, self.down = bytearray(), bytearray()
        self.connected = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            client, _ = self.sock.accept()
        except OSError:
            return
        self.connected = True
        try:
            server = socket.create_connection(("127.0.0.1", self.target))
        except OSError:
            client.close()
            return
        threading.Thread(target=self._pipe, args=(client, server, self.up), daemon=True).start()
        self._pipe(server, client, self.down)

    def _pipe(self, src, dst, buf):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if len(buf) < self.LIMIT:
                    buf.extend(data[: self.LIMIT - len(buf)])
                dst.sendall(data)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        self.sock.close()


def tls_handshakes(data):
    """The plaintext handshake messages at the start of a TLS byte stream."""
    hs, i = bytearray(), 0
    while i + 5 <= len(data):
        ctype, length = data[i], struct.unpack(">H", data[i + 3:i + 5])[0]
        if ctype == 23:
            break
        if ctype == 22:
            hs.extend(data[i + 5:i + 5 + length])
        i += 5 + length
    msgs, j = [], 0
    while j + 4 <= len(hs):
        mtype, mlen = hs[j], int.from_bytes(hs[j + 1:j + 4], "big")
        msgs.append((mtype, bytes(hs[j + 4:j + 4 + mlen])))
        j += 4 + mlen
    return msgs


def tls_extensions(body, offset):
    exts, end = {}, offset + 2 + struct.unpack(">H", body[offset:offset + 2])[0]
    k = offset + 2
    while k + 4 <= end:
        typ, ln = struct.unpack(">HH", body[k:k + 4])
        exts[typ] = body[k + 4:k + 4 + ln]
        k += 4 + ln
    return exts


def parse_tls(up, down):
    """(negotiated group, hello retry happened, groups the client sent key shares for)."""
    group, hrr, shares = None, False, []
    for mtype, body in tls_handshakes(down):
        if mtype != 2 or len(body) < 38:
            continue
        sid = body[34]
        exts = tls_extensions(body, 35 + sid + 3)
        ks = exts.get(0x0033, b"")
        if len(ks) >= 2:
            g = struct.unpack(">H", ks[:2])[0]
            if body[2:34] == HRR_RANDOM:
                hrr = True
            else:
                group = TLS_GROUPS.get(g, f"0x{g:04x}")
    for mtype, body in tls_handshakes(up)[:1]:
        if mtype != 1:
            break
        sid = body[34]
        cs = struct.unpack(">H", body[35 + sid:37 + sid])[0]
        comp = body[37 + sid + cs]
        exts = tls_extensions(body, 38 + sid + cs + comp)
        ks, k = exts.get(0x0033, b""), 2
        while k + 4 <= len(ks):
            g, ln = struct.unpack(">HH", ks[k:k + 4])
            shares.append(TLS_GROUPS.get(g, f"0x{g:04x}"))
            k += 4 + ln
    return group, hrr, shares


def ssh_kexinit(data):
    """The name-lists of the first KEXINIT in an SSH byte stream."""
    i = 0
    while True:  # skip the version line and any lines before it
        nl = data.find(b"\n", i)
        if nl < 0:
            return None
        line, i = data[i:nl], nl + 1
        if line.startswith(b"SSH-"):
            break
    if len(data) < i + 6 or data[i + 5] != 20:
        return None
    k, lists = i + 6 + 16, []
    for _ in range(10):
        if k + 4 > len(data):
            return None
        ln = struct.unpack(">I", data[k:k + 4])[0]
        lists.append(data[k + 4:k + 4 + ln].decode(errors="replace").split(","))
        k += 4 + ln
    return lists


def parse_ssh(up, down):
    """(negotiated kex, negotiated host key algorithm, client's kex list)."""
    c, s = ssh_kexinit(up), ssh_kexinit(down)
    if not c or not s:
        return None, None, []
    markers = ("ext-info-", "kex-strict-")
    kex = next((a for a in c[0] if a in s[0] and not a.startswith(markers)), None)
    key = next((a for a in c[1] if a in s[1]), None)
    return kex, key, [a for a in c[0] if not a.startswith(markers)]


# --- running ----------------------------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port):
    """True when something listens on 127.0.0.1:port, also through an IPv6 socket (as Java opens)."""
    wants = {f"0100007F:{port:04X}", f"0000000000000000FFFF00000100007F:{port:04X}",
             f"00000000000000000000000000000000:{port:04X}", f"00000000:{port:04X}"}
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        with open(table) as f:
            if any(l.split()[1] in wants and l.split()[3] == "0A" for l in f.readlines()[1:]):
                return True
    return False


def start(argv, env, log):
    return subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                            start_new_session=True)


def stop(proc):
    try:
        os.killpg(proc.pid, 9)
    except ProcessLookupError:
        pass
    proc.wait()


def start_server(impl, alg, logdir):
    """(process, port) for a server of `impl` with `alg`, or (None, reason)."""
    for name in [alg] + ALIASES.get(alg, []):
        port = free_port()
        argv = impl.server(name if impl.restricts else "default", port)
        if not argv:
            continue
        log = open(f"{logdir}/server.log", "w")
        proc = start(argv, dict(os.environ, **impl.env), log)
        deadline = time.time() + 30
        while time.time() < deadline and proc.poll() is None and not listening(port):
            time.sleep(0.05)
        if proc.poll() is None and listening(port):
            return proc, port, name
        stop(proc)
    return None, None, None


def run_client(impl, alg, port, env_extra, logdir):
    """(status, stdout+stderr tail, the proxy) for one client run against `port`."""
    for name in [alg] + ALIASES.get(alg, []):
        proxy = Proxy(port)
        argv = impl.client(name if impl.restricts else "default", proxy.port)
        if not argv:
            proxy.close()
            continue
        try:
            r = subprocess.run(argv, env=dict(os.environ, **impl.env, **env_extra), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            code, out = r.returncode, r.stdout.decode(errors="replace")
        except subprocess.TimeoutExpired as e:
            code, out = -1, (e.stdout or b"").decode(errors="replace") + "\ntimeout"
        time.sleep(0.05)
        proxy.close()
        if code == UNSUPPORTED or (code != 0 and not proxy.connected):
            continue
        return ("ok" if code == 0 else "fail"), out.strip().splitlines()[-3:], proxy
    return "unsupported", [], None


def run_matrix(proto, algs, impls_, logdir):
    results = []
    servers = [i for i in impls_ if i.server]
    clients = [i for i in impls_ if i.client]
    for alg in algs:
        for srv in servers:
            proc, port, srv_alg = start_server(srv, alg, logdir)
            for cli in clients:
                row = {"proto": proto, "alg": alg, "server": srv.name, "client": cli.name}
                if proc is None:
                    row["status"] = "server-unsupported"
                    results.append(row)
                    continue
                status, tail, proxy = run_client(cli, alg, port, {}, logdir)
                row["status"] = status
                if proxy is not None:
                    if proto == "tls":
                        group, hrr, shares = parse_tls(bytes(proxy.up), bytes(proxy.down))
                        row.update(negotiated=group, hrr=hrr, client_shares=shares)
                    else:
                        kex, key, kexes = parse_ssh(bytes(proxy.up), bytes(proxy.down))
                        row.update(negotiated=kex, hostkey=key, client_kex=kexes)
                if status == "fail" and proto == "ssh" and proxy is not None:
                    # An implementation that cannot be limited to alg ran with its defaults: if it does not
                    # even offer alg, it does not support it.
                    lists = (ssh_kexinit(bytes(proxy.down)), ssh_kexinit(bytes(proxy.up)))
                    for impl, offered in ((srv, lists[0]), (cli, lists[1])):
                        if not impl.restricts and offered and alg != "default" and not offers(alg, offered):
                            status = row["status"] = "unsupported"
                if status != "ok":
                    row["detail"] = tail
                elif alg != "default" and not srv.restricts and not cli.restricts:
                    row["status"] = "untested"  # neither side could be limited to alg
                elif alg != "default" and not matches(proto, alg, row):
                    row["status"] = "mismatch"
                results.append(row)
                print(f"{proto} {alg:32} {srv.name:22} {cli.name:22} {row['status']:12} "
                      f"{row.get('negotiated') or ''} {row.get('hostkey') or ''}", flush=True)
            if proc is not None:
                stop(proc)
    return results


def offers(alg, lists):
    kind, _, name = alg.partition(":")
    return any(o.split("@")[0] == name.split("@")[0] for o in lists[0 if kind == "kex" else 1])


def matches(proto, alg, row):
    kind, _, name = alg.partition(":")
    if kind == "cert":
        return True
    if kind == "hostkey":
        return row.get("hostkey") == name
    got = row.get("negotiated") or ""
    if kind == "kex":
        return got == name or got.split("@")[0] == name.split("@")[0]
    return got.lower() == name.lower()


def pqscan_probe(pqscan, impls_, proto, algs, logdir):
    """What pqscan --host reports for each server, at its defaults and restricted to each algorithm.

    For a restricted server the verdict on that algorithm's line is checked: PQ-SAFE expected,
    VULNERABLE for the classical controls.
    """
    out = {}
    for srv in impls_:
        if not srv.server:
            continue
        for alg in algs:
            if alg.startswith("cert:") or (alg != "default" and not srv.restricts):
                continue  # pqscan reads no certificate; an unrestricted server only has its defaults
            proc, port, _ = start_server(srv, alg, logdir)
            if proc is None:
                continue
            r = subprocess.run([pqscan, "--host", f"{proto}://127.0.0.1:{port}"], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=30)
            stop(proc)
            # "STATUS ALGORITHM KIND TARGET DESCRIPTION": keep the status and description, the port varies
            lines = [" ".join(p for i, p in enumerate(l.split(None, 4)) if i in (0, 4))
                     for l in r.stdout.decode().splitlines() if f"{proto}-" in l]
            probe = {"lines": lines}
            if alg != "default":
                topic = "host key" if alg.startswith("hostkey:") else "key exchange"
                verdict = next((l.split()[0] for l in lines if topic in l), None)
                probe["expected"] = "VULNERABLE" if alg in CONTROLS else "PQ-SAFE"
                probe["verdict"] = verdict
            out.setdefault(srv.name, {})[alg] = probe
    return out


def versions(c):
    def cmd(*argv, env=None):
        try:
            r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=30)
            return r.stdout.decode(errors="replace").strip().splitlines()[0]
        except Exception as e:  # report what failed rather than stop the run
            return f"? ({e})"
    v = {}
    for o in (os.environ["OPENSSL_LTS"], os.environ["OPENSSL_LATEST"]):
        v[f"OpenSSL {o}"] = cmd(f"{c}/openssl-{o}/bin/openssl", "version",
                                env=dict(os.environ, LD_LIBRARY_PATH=f"{c}/openssl-{o}/lib"))
    v["OpenSSH"] = cmd(f"{c}/openssh-{os.environ['OPENSSH']}/bin/ssh", "-V")
    v["Dropbear"] = cmd(f"{c}/dropbear-{os.environ['DROPBEAR']}/sbin/dropbear", "-V")
    v["Go"] = cmd(f"{c}/go-{os.environ['GO']}/bin/go", "version") + f", x/crypto {os.environ['GO_XCRYPTO']}"
    for t in os.environ["TEMURIN"].split():
        r = subprocess.run([f"{c}/jdk-{t}/bin/java", "-version"], stderr=subprocess.PIPE)
        v[f"Java {t}"] = r.stderr.decode().splitlines()[1]
    v["Node.js"] = cmd(f"{c}/node-{os.environ['NODE']}/bin/node", "-p",
                       "process.version + ', OpenSSL ' + process.versions.openssl")
    lock = open(f"{HERE}/impl/rust/Cargo.lock").read()
    for crate in ("rustls", "russh", "aws-lc-rs"):
        i = lock.find(f'name = "{crate}"\nversion = "')
        v[crate] = lock[i:].split('"')[3] if i >= 0 else "?"
    v["sshj"] = os.environ["SSHJ"]
    v["AsyncSSH"] = os.environ["ASYNCSSH"]
    v["Paramiko"] = os.environ["PARAMIKO"]
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=os.environ.get("PQI_CACHE", os.path.expanduser("~/.cache/pqscan-interop")))
    ap.add_argument("--out", default=HERE)
    ap.add_argument("--pqscan")
    ap.add_argument("--only", choices=["tls", "ssh"])
    args = ap.parse_args()
    for line in open(f"{HERE}/versions.env"):
        line = line.strip()
        if line and not line.startswith("#"):
            k, _, val = line.partition("=")
            os.environ.setdefault(k, val.strip('"'))
    # Under the cache, not /tmp: Dropbear refuses an authorized_keys file below a world-writable directory.
    keys = tempfile.mkdtemp(prefix="keys-", dir=args.cache)
    logdir = tempfile.mkdtemp(prefix="logs-", dir=args.cache)
    make_keys(args.cache, keys)
    tls, ssh = impls(args.cache, keys)
    results, probes = [], {}
    if args.only in (None, "tls"):
        results += run_matrix("tls", TLS_ALGS, tls, logdir)
        if args.pqscan:
            probes["tls"] = pqscan_probe(args.pqscan, tls, "tls", TLS_ALGS, logdir)
    if args.only in (None, "ssh"):
        results += run_matrix("ssh", SSH_ALGS, ssh, logdir)
        if args.pqscan:
            probes["ssh"] = pqscan_probe(args.pqscan, ssh, "ssh", SSH_ALGS, logdir)
    doc = {"date": datetime.date.today().isoformat(), "versions": versions(args.cache), "results": results,
           "pqscan": probes}
    with open(f"{args.out}/results.json", "w") as f:
        json.dump(doc, f, indent=1)
    sys.path.insert(0, HERE)
    import report
    with open(f"{args.out}/RESULTS.md", "w") as f:
        f.write(report.markdown(doc))
    shutil.rmtree(keys, ignore_errors=True)
    shutil.rmtree(logdir, ignore_errors=True)  # under the cache dir, which CI saves
    print(f"wrote {args.out}/results.json and RESULTS.md")


if __name__ == "__main__":
    main()
