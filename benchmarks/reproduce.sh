#!/usr/bin/env bash
# Build and measure the same Commonware revision on each host.
set -euo pipefail

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
workspace=$(realpath -m "${1:?Pass a new directory for this run}")
revision=80893a69810b70720f2f46b30d4f0c07b61e8b38
manifest="$repo/benchmarks/drivers.sha256"

# Stage only the measured files. A new directory keeps the timing scripts from
# treating partial output from a different build as a completed run.
mkdir -- "$workspace"
mkdir "$workspace/main"
git -C "$repo" archive "$revision" | tar -x -C "$workspace/main"
cd "$workspace/main"
while read -r _ path; do
    install -D -m 644 "$repo/$path" "$path"
done < "$manifest"
sha256sum -c --quiet "$manifest"

# Build the references first, then time each release binary in isolation.
export BENCH_ROOT="$workspace/bench"
unset TUNE ONLY CARGO_ENCODED_RUSTFLAGS
bash benchmarks/build-refs.sh "$BENCH_ROOT"
bash benchmarks/build-rust.sh
bash benchmarks/measure.sh | tee "$BENCH_ROOT/out/timings.txt"
HOME="$workspace" bash benchmarks/replica.sh | tee "$BENCH_ROOT/repeats.txt"

# The native control uses a separate build directory and a subset of the drivers.
export TUNE=native
bash benchmarks/build-rust.sh pqc_suite keccak_bench b3_bench sha256_bench sha512_bench sha3_bench
export ONLY='^(mldsa|mlkem|fndsa_rust|aes_rust|keccak|b3_single|b3_parallel|sha256_single|sha256_parallel|sha512_single|sha512_parallel|sha3_single|sha3_parallel)\.json$'
bash benchmarks/measure.sh | tee "$BENCH_ROOT/out/controls.txt"
bash benchmarks/repeat-crc.sh
