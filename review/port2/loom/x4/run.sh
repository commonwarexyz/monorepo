#!/usr/bin/env bash
set -euo pipefail
log=$1
shift
cd /tmp/port2-astra-loom/x4
{
  git rev-parse HEAD
  printf '%s\n' 'CI-default Loom preemption settings'
  env | rg '^LOOM_' || true
  time -p env -u RUSTC_WRAPPER PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup CARGO_TARGET_DIR=/tmp/port2-astra-loom/target-x4 taskset -c 20-31 nice -n 10 cargo test -j 4 -p commonware-runtime --release --features loom --lib "$@"
} > "/tmp/port2-astra-loom/log-x4/$log.log" 2>&1
