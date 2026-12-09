#!/usr/bin/env bash
# Records demo/run-demo.sh as an asciinema cast and, with agg, the README GIF.
# Needs asciinema (pipx or uv tool install asciinema) and agg
# (https://github.com/asciinema/agg/releases).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/.local/bin:$PATH"
out=${1:-$here/pqscan-demo}
export DEMO_PAUSE=${DEMO_PAUSE:-2}
command -v asciinema >/dev/null || { echo "asciinema is not installed (see the top of this script)" >&2; exit 1; }
# sudo asks inside the recording's terminal; the clear afterwards marks where
# trim-cast.py cuts, so the prompt is not in the recording.
asciinema rec --overwrite --cols 150 --rows 36 \
  --title "pqscan: quantum-vulnerable crypto in code, servers and live traffic" \
  -c "sudo -v && clear && bash $here/run-demo.sh && sleep 5" "$out.cast"
python3 "$here/trim-cast.py" "$out.cast"
command -v agg >/dev/null && agg --font-size 14 "$out.cast" "$out.gif" && echo "wrote $out.gif"
