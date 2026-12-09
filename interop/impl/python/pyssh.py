"""Python side of the SSH interop matrix: AsyncSSH and Paramiko.

Usage: python pyssh.py {asyncssh,paramiko} {server,client} <alg> <port> <keydir>
<alg> is "default", "kex:<SSH kex>" or "hostkey:<SSH host key>". Exits 3 when the library does not know
<alg>. Servers accept the test user key and answer every exec request with exit status 0.
"""

import asyncio
import os
import socket
import sys
import threading


def unsupported(alg):
    print("unsupported: " + alg, file=sys.stderr)
    sys.exit(3)


def split(alg):
    kind, _, name = alg.partition(":")
    if alg != "default" and kind not in ("kex", "hostkey"):
        unsupported(alg)
    return kind, name


def run_asyncssh(role, alg, port, keydir):
    import asyncssh

    kind, name = split(alg)
    opts = {}
    if kind == "kex":
        if name.encode() not in asyncssh.kex.get_kex_algs():
            unsupported(alg)
        opts["kex_algs"] = [name]
    if kind == "hostkey":
        if name.encode() not in asyncssh.public_key.get_public_key_algs():
            unsupported(alg)
        if role == "client":  # a server's host key algorithm is set by the key it is given
            opts["server_host_key_algs"] = [name]

    async def server():
        if kind == "hostkey" and name != "ssh-ed25519":
            host = asyncssh.generate_private_key(name)
        else:
            host = asyncssh.read_private_key(os.path.join(keydir, "host_ed25519"))
        with open(os.path.join(keydir, "hostpub"), "w") as f:
            f.write(host.export_public_key().decode())
        user = asyncssh.read_public_key(os.path.join(keydir, "user_ed25519.pub"))
        await asyncssh.create_server(
            asyncssh.SSHServer, "127.0.0.1", port, server_host_keys=[host],
            authorized_client_keys=asyncssh.import_authorized_keys(user.export_public_key().decode()),
            process_factory=lambda process: process.exit(0), **opts)
        await asyncio.Event().wait()

    async def client():
        host = asyncssh.read_public_key(os.path.join(keydir, "hostpub"))
        async with asyncssh.connect(
                "127.0.0.1", port, username=os.environ.get("USER", "test"),
                client_keys=[os.path.join(keydir, "user_ed25519")], known_hosts=([host], [], []),
                **opts) as conn:
            result = await conn.run("true")
            if result.exit_status != 0:
                sys.exit(1)

    asyncio.run(server() if role == "server" else client())


def run_paramiko(role, alg, port, keydir):
    import paramiko

    kind, name = split(alg)
    if kind == "kex" and name not in paramiko.Transport._preferred_kex:
        unsupported(alg)
    if kind == "hostkey" and name not in paramiko.Transport._preferred_keys:
        unsupported(alg)
    user = paramiko.Ed25519Key(filename=os.path.join(keydir, "user_ed25519"))

    def restrict(t):
        opts = t.get_security_options()
        if kind == "kex":
            opts.kex = (name,)
        if kind == "hostkey":
            opts.key_types = (name,)

    if role == "client":
        line = open(os.path.join(keydir, "hostpub")).read().split()
        sock = socket.create_connection(("127.0.0.1", port))
        t = paramiko.Transport(sock)
        restrict(t)
        t.start_client(timeout=10)
        if t.get_remote_server_key().get_base64() != line[1]:
            sys.exit("host key mismatch")
        t.auth_publickey(os.environ.get("USER", "test"), user)
        chan = t.open_session()
        chan.exec_command("true")
        status = chan.recv_exit_status()
        t.close()
        sys.exit(status)

    if kind == "hostkey" and name != "ssh-ed25519":
        unsupported(alg)
    host = paramiko.Ed25519Key(filename=os.path.join(keydir, "host_ed25519"))
    with open(os.path.join(keydir, "hostpub"), "w") as f:
        f.write("%s %s\n" % (host.get_name(), host.get_base64()))

    class Server(paramiko.ServerInterface):
        def get_allowed_auths(self, username):
            return "publickey"

        def check_auth_publickey(self, username, key):
            ok = key.get_base64() == user.get_base64()
            return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

        def check_channel_request(self, kind_, chanid):
            return paramiko.OPEN_SUCCEEDED

        def check_channel_exec_request(self, channel, command):
            def finish():
                channel.send_exit_status(0)
                channel.close()
            threading.Timer(0.05, finish).start()
            return True

    def serve(conn):
        t = paramiko.Transport(conn)
        restrict(t)
        t.add_server_key(host)
        try:
            t.start_server(server=Server())
            chan = t.accept(10)  # keep a reference: a collected Channel closes itself
            while t.is_active() and chan is not None:
                t.join(0.2)
        except Exception as e:
            print("handshake:", e, file=sys.stderr)

    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen()
    while True:
        conn, _ = lsock.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    lib, role, alg, port, keydir = sys.argv[1:6]
    {"asyncssh": run_asyncssh, "paramiko": run_paramiko}[lib](role, alg, int(port), keydir)
