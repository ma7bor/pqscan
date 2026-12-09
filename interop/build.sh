#!/bin/bash
# Fetches or builds every implementation of the interop matrix into $PQI_CACHE, at the versions in
# versions.env. Each step is skipped when its output already exists, so a second run is quick.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/versions.env"
C=${PQI_CACHE:-$HOME/.cache/pqscan-interop}
mkdir -p "$C/src"
JOBS=$(nproc)

# shortcut: only OpenSSL's tarball is checked against a published sha256; the rest rely on HTTPS from the
# project's own site. Pin hashes here if the matrix ever feeds a release decision.
fetch() { # url file
  [ -f "$C/src/$2" ] || { curl -fsSL "$1" -o "$C/src/$2.part" && mv "$C/src/$2.part" "$C/src/$2"; }
}

openssl() { # version
  local v=$1 p=$C/openssl-$1
  [ -x "$p/bin/openssl" ] && return
  local url=https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz
  fetch "$url" "openssl-$v.tar.gz"
  (cd "$C/src" && echo "$(curl -fsSL "$url.sha256" | awk '{print $1}')  openssl-$v.tar.gz" | sha256sum -c --quiet)
  rm -rf "$C/src/openssl-$v" && tar xzf "$C/src/openssl-$v.tar.gz" -C "$C/src"
  (cd "$C/src/openssl-$v" && ./Configure --prefix="$p" --libdir=lib no-docs no-tests >/dev/null \
    && make -j"$JOBS" >/dev/null && make install_sw install_ssldirs >/dev/null)
}

openssh() {
  local p=$C/openssh-$OPENSSH
  [ -x "$p/sbin/sshd" ] && return
  fetch "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$OPENSSH.tar.gz" "openssh-$OPENSSH.tar.gz"
  rm -rf "$C/src/openssh-$OPENSSH" && tar xzf "$C/src/openssh-$OPENSSH.tar.gz" -C "$C/src"
  (cd "$C/src/openssh-$OPENSSH" \
    && LDFLAGS="-Wl,-rpath,$C/openssl-$OPENSSL_LTS/lib" \
       ./configure --prefix="$p" --with-ssl-dir="$C/openssl-$OPENSSL_LTS" --with-privsep-path="$p/empty" \
         --with-privsep-user="$(id -un)" --without-pam >/dev/null \
    && make -j"$JOBS" >/dev/null && make install-nokeys >/dev/null)
}

dropbear() {
  local p=$C/dropbear-$DROPBEAR
  [ -x "$p/sbin/dropbear" ] && return
  fetch "https://matt.ucc.asn.au/dropbear/releases/dropbear-$DROPBEAR.tar.bz2" "dropbear-$DROPBEAR.tar.bz2"
  rm -rf "$C/src/dropbear-$DROPBEAR" && tar xjf "$C/src/dropbear-$DROPBEAR.tar.bz2" -C "$C/src"
  (cd "$C/src/dropbear-$DROPBEAR" && ./configure --prefix="$p" --disable-pam --disable-zlib >/dev/null \
    && make -j"$JOBS" PROGRAMS="dropbear dbclient dropbearkey dropbearconvert" >/dev/null \
    && make PROGRAMS="dropbear dbclient dropbearkey dropbearconvert" install >/dev/null)
}

golang() {
  [ -x "$C/go-$GO/bin/go" ] && return
  fetch "https://go.dev/dl/go$GO.linux-amd64.tar.gz" "go$GO.tar.gz"
  mkdir -p "$C/go-$GO" && tar xzf "$C/src/go$GO.tar.gz" -C "$C/go-$GO" --strip-components=1
}

node() {
  [ -x "$C/node-$NODE/bin/node" ] && return
  fetch "https://nodejs.org/dist/v$NODE/node-v$NODE-linux-x64.tar.xz" "node-$NODE.tar.xz"
  mkdir -p "$C/node-$NODE" && tar xJf "$C/src/node-$NODE.tar.xz" -C "$C/node-$NODE" --strip-components=1
}

temurin() { # feature version
  [ -x "$C/jdk-$1/bin/java" ] && return
  fetch "https://api.adoptium.net/v3/binary/latest/$1/ga/linux/x64/jdk/hotspot/normal/eclipse" "jdk-$1.tar.gz"
  mkdir -p "$C/jdk-$1" && tar xzf "$C/src/jdk-$1.tar.gz" -C "$C/jdk-$1" --strip-components=1
}

maven() {
  mkdir -p "$C/jars"
  local d
  for d in "com/hierynomus/sshj/$SSHJ" $SSHJ_DEPS; do
    local a=${d%/*} v=${d##*/}
    local n=${a##*/}-$v.jar
    [ -f "$C/jars/$n" ] || curl -fsSL "https://repo1.maven.org/maven2/$a/$v/$n" -o "$C/jars/$n"
  done
}

python() {
  [ -x "$C/venv/bin/python" ] || python3 -m venv "$C/venv"
  "$C/venv/bin/pip" install -q "asyncssh==$ASYNCSSH" "paramiko==$PARAMIKO"
}

go_impl() {
  (cd "$HERE/impl/go" && PATH=$C/go-$GO/bin:$PATH GOPATH=$C/gopath GOFLAGS=-mod=mod \
    go build -o "$C/bin/go-impl" .)
}

rust_impl() {
  (cd "$HERE/impl/rust" && CARGO_TARGET_DIR=$C/rust-target cargo build -q --release \
    && cp "$C/rust-target/release/rust-impl" "$C/bin/rust-impl")
}

[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
mkdir -p "$C/bin"
step() { echo "== $1"; "$@"; }
step openssl "$OPENSSL_LTS"
step openssl "$OPENSSL_LATEST"
step openssh
step dropbear
step golang
step node
for v in $TEMURIN; do step temurin "$v"; done
step maven
step python
step go_impl
step rust_impl
# set -e does not stop at a failure inside a && chain, so check the outputs.
for f in "$C/bin/go-impl" "$C/bin/rust-impl" "$C/openssh-$OPENSSH/sbin/sshd" "$C/dropbear-$DROPBEAR/sbin/dropbear"; do
  [ -x "$f" ] || { echo "missing $f" >&2; exit 1; }
done
echo "built into $C"
