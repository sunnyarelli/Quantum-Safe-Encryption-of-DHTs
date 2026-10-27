#!/usr/bin/env bash
# Build the probe in each provider configuration and record RUNS handshakes per case.
#     bash transport-probe/run.sh      (inside WSL or Linux)
# Then, from the repository root:
#     python transport-probe/analyse.py transport-probe/captures/*.txt
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$HOME/kxprobe-target"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
BIN="$HOME/kxprobe-bin"
RUNS="${RUNS:-5}"
mkdir -p "$BIN" captures
rm -f captures/*.txt

for feats in "ring,awslc" "awslc"; do
    "$CARGO" build --quiet --release --features "$feats"
    name="${feats/,/-}"
    cp "$CARGO_TARGET_DIR/release/kx-probe" "$BIN/kx-$name"
    if "$CARGO" tree --features "$feats" -e features -i rustls 2>/dev/null | grep -q 'prefer-post-quantum'; then
        pq=on; else pq=off; fi
    echo "build $feats: $("$CARGO" tree --features "$feats" -i rustls --depth 0 2>/dev/null | head -1), prefer-post-quantum $pq"
    for i in $(seq 1 "$RUNS"); do
        timeout 60 "$BIN/kx-$name" "captures/$name-minimal-$i.txt"
        timeout 60 "$BIN/kx-$name" "captures/$name-fix-$i.txt" --fix
    done
done
