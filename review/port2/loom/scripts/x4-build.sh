#!/bin/bash
set -euo pipefail
cd /tmp/port2-astra-loom/x4
unset RUSTC_WRAPPER LOOM_MAX_PREEMPTIONS
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup CARGO_TARGET_DIR=/tmp/port2-astra-loom/target-x4
L=/tmp/port2-astra-loom/log-x4
BIN=$CARGO_TARGET_DIR/release/build/commonware-runtime/8b03a77023e1df84/out/commonware_runtime-8b03a77023e1df84
TIMEFORMAT='build wall=%R'
test "$(git rev-parse HEAD)" = "$(git rev-parse loom-x4)"
git diff --quiet && git diff --cached --quiet
{ time taskset -c 20-31 nice -n 10 cargo test -j 4 -p commonware-runtime --release --features loom --lib --no-run ; } > $L/park-port-build.log 2>&1
grep -q 'Compiling commonware-runtime' $L/park-port-build.log
cp $BIN $L/$(git rev-parse --short=10 HEAD)-bin
python3 -I /tmp/port2-astra-loom/log-x1/control.py
git diff > $L/controls.diff
git diff --check
trap 'git restore -- runtime/src/iouring/sched/idle.rs runtime/src/iouring/sched/queues.rs' EXIT
{ time taskset -c 20-31 nice -n 10 cargo test -j 4 -p commonware-runtime --release --features loom --lib --no-run ; } > $L/controls-build.log 2>&1
grep -q 'Compiling commonware-runtime' $L/controls-build.log
cp $BIN $L/controlled-bin
git restore -- runtime/src/iouring/sched/idle.rs runtime/src/iouring/sched/queues.rs
trap - EXIT
git status --short
echo done

