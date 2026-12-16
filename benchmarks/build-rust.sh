#!/usr/bin/env bash
set -euo pipefail
H=$(cd "$(dirname "$0")"/harnesses && pwd)
work=$(realpath -m "${BENCH_ROOT:-$HOME/bench}")
mkdir -p "$work"/{out,builds}
export RUSTUP_TOOLCHAIN=1.100.1 RUSTFLAGS="--cfg commonware_stability_WIP" CARGO_TARGET_DIR="$work/builds"
if [[ ${TUNE:-portable} == native ]];then export RUSTFLAGS="$RUSTFLAGS -C target-cpu=native" CARGO_TARGET_DIR="$work/native"; fi
if [[ -f "$HOME/.cargo/env" ]]; then . "$HOME/.cargo/env";fi
if [[ $# -eq 0 ]];then set -- pqc_suite stream_bench keccak_bench crc_bench sha512_bench sha256_bench sha3_bench b3_bench;fi
fail=0
for x in "$@";do
 echo "$(date -u +%FT%TZ) build $x"
 if (cd "$H/$x" && cargo build --locked --release --bins -j11) >"$work/$x-${TUNE:-portable}.log" 2>&1;then echo "built $x";else tail -40 "$work/$x-${TUNE:-portable}.log"; fail=1;fi
done
exit "$fail"
