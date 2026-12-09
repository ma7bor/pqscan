// Go side of the interop matrix: crypto/tls and golang.org/x/crypto/ssh.
//
// Usage: go-impl {tls,ssh}-{server,client} <alg> <port> <keydir>
// <alg> is "default", "group:<TLS group>", "cert:mldsa65", "kex:<SSH kex>" or "hostkey:<SSH host key>".
// Exits 3 when this implementation does not know <alg>.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) != 5 {
		fail("usage: go-impl {tls,ssh}-{server,client} <alg> <port> <keydir>")
	}
	mode, alg, port, dir := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	addr := "127.0.0.1:" + port
	switch mode {
	case "tls-server":
		tlsServer(alg, addr, dir)
	case "tls-client":
		tlsClient(alg, addr, dir)
	case "ssh-server":
		sshServer(alg, addr, dir)
	case "ssh-client":
		sshClient(alg, addr, dir)
	default:
		fail("unknown mode " + mode)
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func unsupported(alg string) {
	fmt.Fprintln(os.Stderr, "unsupported: "+alg)
	os.Exit(3)
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

// curve finds the CurveID crypto/tls gives this name, so groups that a newer Go adds need no code change.
func curve(name string) (tls.CurveID, bool) {
	for id := 0; id <= 0xffff; id++ {
		if tls.CurveID(id).String() == name {
			return tls.CurveID(id), true
		}
	}
	return 0, false
}

func tlsConfig(alg, dir string) (*tls.Config, string) {
	c := &tls.Config{MinVersion: tls.VersionTLS13}
	prefix := ""
	switch {
	case alg == "default":
	case strings.HasPrefix(alg, "group:"):
		id, ok := curve(strings.TrimPrefix(alg, "group:"))
		if !ok {
			unsupported(alg)
		}
		c.CurvePreferences = []tls.CurveID{id}
	case alg == "cert:mldsa65":
		prefix = "mldsa-"
	default:
		unsupported(alg)
	}
	return c, prefix
}

func tlsServer(alg, addr, dir string) {
	c, prefix := tlsConfig(alg, dir)
	key := prefix + "server.key"
	if prefix == "mldsa-" {
		key = "mldsa-server.seed.key" // Go rejects OpenSSL's default seed-and-expanded ML-DSA key
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, prefix+"server.pem"), filepath.Join(dir, key))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		unsupported(alg)
	}
	c.Certificates = []tls.Certificate{cert}
	l, err := tls.Listen("tcp", addr, c)
	check(err)
	for {
		conn, err := l.Accept()
		check(err)
		go func() {
			defer conn.Close()
			if err := conn.(*tls.Conn).Handshake(); err != nil {
				fmt.Fprintln(os.Stderr, "handshake:", err)
			}
		}()
	}
}

func tlsClient(alg, addr, dir string) {
	c, prefix := tlsConfig(alg, dir)
	pem, err := os.ReadFile(filepath.Join(dir, prefix+"ca.pem"))
	check(err)
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AppendCertsFromPEM(pem)
	c.ServerName = "localhost"
	conn, err := tls.Dial("tcp", addr, c)
	check(err)
	conn.Close()
}

func sshConfig(alg string) ssh.Config {
	var c ssh.Config
	if strings.HasPrefix(alg, "kex:") {
		kex := strings.TrimPrefix(alg, "kex:")
		if !slices.Contains(ssh.SupportedAlgorithms().KeyExchanges, kex) &&
			!slices.Contains(ssh.InsecureAlgorithms().KeyExchanges, kex) {
			unsupported(alg)
		}
		c.KeyExchanges = []string{kex}
	} else if alg != "default" && !strings.HasPrefix(alg, "hostkey:") {
		unsupported(alg)
	}
	return c
}

func readSigner(path string) ssh.Signer {
	b, err := os.ReadFile(path)
	check(err)
	s, err := ssh.ParsePrivateKey(b)
	check(err)
	return s
}

func sshServer(alg, addr, dir string) {
	config := &ssh.ServerConfig{Config: sshConfig(alg)}
	user := readSigner(filepath.Join(dir, "user_ed25519")).PublicKey()
	config.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), user.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, fmt.Errorf("unknown user key")
	}
	host := readSigner(filepath.Join(dir, "host_ed25519"))
	if strings.HasPrefix(alg, "hostkey:") {
		name := strings.TrimPrefix(alg, "hostkey:")
		params, ok := map[string]mldsa.Parameters{
			"ssh-mldsa-44": mldsa.MLDSA44(), "ssh-mldsa-65": mldsa.MLDSA65(), "ssh-mldsa-87": mldsa.MLDSA87(),
		}[name]
		if !ok && name != "ssh-ed25519" {
			unsupported(alg)
		}
		if ok {
			key, err := mldsa.GenerateKey(params)
			check(err)
			host, err = ssh.NewSignerFromKey(key)
			check(err)
		}
	}
	config.AddHostKey(host)
	check(os.WriteFile(filepath.Join(dir, "hostpub"), ssh.MarshalAuthorizedKey(host.PublicKey()), 0o644))
	l, err := net.Listen("tcp", addr)
	check(err)
	for {
		nc, err := l.Accept()
		check(err)
		go func() {
			conn, chans, reqs, err := ssh.NewServerConn(nc, config)
			if err != nil {
				fmt.Fprintln(os.Stderr, "handshake:", err)
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				for nch := range chans {
					go session(nch)
				}
			}()
			conn.Wait()
		}()
	}
}

// session answers every exec request with exit status 0, which is all an OpenSSH or Dropbear client needs.
func session(nch ssh.NewChannel) {
	if nch.ChannelType() != "session" {
		nch.Reject(ssh.UnknownChannelType, "session only")
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}
	for req := range reqs {
		req.Reply(req.Type == "exec", nil)
		if req.Type == "exec" {
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			ch.Close()
			return
		}
	}
}

func sshClient(alg, addr, dir string) {
	b, err := os.ReadFile(filepath.Join(dir, "hostpub"))
	check(err)
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey(b)
	check(err)
	config := &ssh.ClientConfig{
		Config:          sshConfig(alg),
		User:            os.Getenv("USER"),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(readSigner(filepath.Join(dir, "user_ed25519")))},
		HostKeyCallback: ssh.FixedHostKey(hostKey),
	}
	if strings.HasPrefix(alg, "hostkey:") {
		config.HostKeyAlgorithms = []string{strings.TrimPrefix(alg, "hostkey:")}
	}
	conn, err := ssh.Dial("tcp", addr, config)
	check(err)
	conn.Close()
}
