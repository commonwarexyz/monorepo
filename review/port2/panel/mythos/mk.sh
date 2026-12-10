#!/bin/bash
# mk.sh NAME REV [PATCH...]: archive REV into v/NAME/src, apply patches, add panel-bench, build it
# (release) into v/NAME/target on CPUs 20-31 at -j 4, niced.
set -euo pipefail
M=/workspace/review/port2/panel/mythos; N=$1; REV=$2; shift 2
PATCHES=(); for p in "$@"; do PATCHES+=("$(realpath "$p")"); done
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
D=$M/v/$N; rm -rf "$D"; mkdir -p "$D/src"
git -C /workspace archive "$REV" | tar -x -C "$D/src"
cd "$D/src"
for p in "${PATCHES[@]}"; do patch -p1 --no-backup-if-mismatch < "$p" > "$D/patch-$(basename "$p").log"; done
mkdir -p panel-bench/src
cp "$M/bench/Cargo.toml" panel-bench/Cargo.toml
cp "$M/bench/main.rs" panel-bench/src/main.rs
python3 -I - "$D/src/Cargo.toml" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
assert 'members = [\n' in s
s = s.replace('members = [\n', 'members = [\n    "panel-bench",\n', 1)
open(p, 'w').write(s)
EOF
export CARGO_TARGET_DIR=$D/target CARGO_INCREMENTAL=0
nice -n 10 taskset -c 20-31 rustup run stable cargo build -j 4 --release --offline --bins -p panel-bench > "$D/build.log" 2>&1
echo "built $N ($REV)"
