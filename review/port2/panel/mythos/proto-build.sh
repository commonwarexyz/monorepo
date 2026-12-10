#!/bin/bash
# proto-build.sh NAME BASE REV: restore BASE's iouring sources from REV, apply prototype NAME in
# place, rebuild panel-bench incrementally, copy it to bin/NAME, and restore the sources.
set -euo pipefail
M=/workspace/review/port2/panel/mythos; N=$1; B=$2; REV=$3
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
S=$M/v/$B/src
restore() { rm -rf "$S/runtime/src/iouring"; git -C /workspace archive "$REV" runtime/src/iouring | tar -x -C "$S"; }
# A restore brings back the archive's old mtimes, which cargo would take for an unchanged crate, so
# the runtime is always marked changed before a build.
build() { (cd "$S" && touch runtime/src/lib.rs && cp "$M/bench/main.rs" panel-bench/src/main.rs && CARGO_TARGET_DIR=$M/v/$B/target CARGO_INCREMENTAL=0 nice -n 10 taskset -c 20-31 rustup run stable cargo build -j 4 --release --offline --bins -p panel-bench > "$M/v/$B/build-$1.log" 2>&1); }
restore
if [ "$N" != "$B" ]; then python3 -I "$M/proto.py" "$N" "$S"; fi
build "$N"
mkdir -p "$M/bin"; cp "$M/v/$B/target/release/panel-bench" "$M/bin/$N"
if [ "$N" != "$B" ]; then restore; fi
echo "built $N on $B ($REV)"
