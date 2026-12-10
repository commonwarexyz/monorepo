#!/bin/bash
# Usage: run-bin.sh <log-dir> <tag> <binary> [libtest args...]
# Runs a prebuilt loom test binary under taskset/nice with LOOM_MAX_PREEMPTIONS unset
# (each model sets its own bound, as CI does). Extra env (e.g. PORT2_*) is inherited.
set -u
logdir=$1 tag=$2 bin=$3
shift 3
unset RUSTC_WRAPPER LOOM_MAX_PREEMPTIONS LOOM_MAX_BRANCHES LOOM_CHECKPOINT_FILE
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
ulimit -c 0
log="$logdir/$tag.log"
{
  echo "tag=$tag bin=$bin sha256=$(sha256sum "$bin" | cut -c1-16)"
  echo "args=$*"
  env | grep -E '^PORT2_' || true
  date -u -Iseconds
} > "$log"
start=$(date +%s%N)
taskset -c 20-31 nice -n 10 "$bin" "$@" >> "$log" 2>&1
status=$?
end=$(date +%s%N)
wall=$(python3 -c "print((${end}-${start})/1e9)")
echo "exit=$status wall=$wall" >> "$log"
date -u -Iseconds >> "$log"
printf '%s exit=%s wall=%.2fs ' "$tag" "$status" "$wall"
grep -E '^test result:' "$log" | tail -1
grep -E -m3 'deadlock;|panicked at|FAILED$|Causality|Park::Run entered' "$log" | cut -c1-240

