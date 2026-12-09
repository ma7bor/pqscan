#!/usr/bin/env bash
# The README demo: scan code and key files, ask live servers, then watch this
# machine's own connections. The last part needs sudo and network access.
#
#   PQSCAN       pqscan binary (default: target/release/pqscan)
#   OPENSSL_PQ   an OpenSSL 3.5+ binary, to show a post-quantum client next to
#                the system's curl (default: the one interop/build.sh builds)
#   DEMO_PAUSE   seconds between steps (record.sh sets it)
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
bin=${PQSCAN:-$root/target/release/pqscan}
ossl=${OPENSSL_PQ:-$(ls -d "$HOME"/.cache/pqscan-interop/openssl-3.5.*/bin/openssl 2>/dev/null | head -1)}
pause() { sleep "${DEMO_PAUSE:-0}"; }
say() { printf '\n\033[1;36m# %s\033[0m\n' "$*"; pause; }
show() { printf '\033[1;32m$\033[0m %s\n' "$*"; sleep 0.6; }
pqscan() { "$bin" "$@"; }
cd "$root"

say "1. Find quantum-vulnerable crypto in code and key files"
show "pqscan examples/demo-app"
pqscan examples/demo-app
pause

say "2. Ask live servers which key exchange they use"
show "pqscan --host cloudflare.com --host github.com --host github.com:22"
pqscan --host cloudflare.com --host github.com --host github.com:22
pause

say "3. Watch this machine's real connections (eBPF): curl, OpenSSL 3.5 and ssh connect out"
show "sudo pqscan --watch 8"
(
  sleep 1.5
  curl -s -o /dev/null https://cloudflare.com || true
  if [ -n "$ossl" ]; then
    LD_LIBRARY_PATH=$(dirname "$(dirname "$ossl")")/lib64:$(dirname "$(dirname "$ossl")")/lib \
      "$ossl" s_client -connect cloudflare.com:443 -brief </dev/null >/dev/null 2>&1 || true
  fi
  ssh -T -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR git@github.com >/dev/null 2>&1 || true
) &
sudo "$bin" --watch 8
wait
