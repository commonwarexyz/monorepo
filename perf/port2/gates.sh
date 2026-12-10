#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
export CARGO_INCREMENTAL=0 LC_ALL=C
jobs=${PORT2_GATE_JOBS:-10}
config=/workspace/plan/scratch/impl-a/nextest-gate.toml
repo=/tmp/cand/repo

gate() (
    arm=$1 revision=$2
    out="$here/gates/$arm"
    mkdir -p -- "$out" /tmp/gsnap2
    tmp=$(mktemp -d -- "$here/gate-$arm.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    git -C "$repo" archive "$revision" > "$tmp/archive.tar"
    git get-tar-commit-id < "$tmp/archive.tar" > "$out/revision.txt"
    [[ $(cat "$out/revision.txt") == "$revision" ]]
    mkdir -- "$tmp/src"
    tar -xf "$tmp/archive.tar" -C "$tmp/src"
    rm -- "$tmp/archive.tar"
    export CARGO_TARGET_DIR="$tmp/target"
    cd -- "$tmp/src"
    for variant in plain loom; do
        flags=()
        if [[ "$variant" == loom ]]; then flags+=(--features loom); fi
        printf '[%(%T)T] %s clippy %s\n' -1 "$arm" "$variant"
        rustup run 1.100.0 cargo clippy --offline -p commonware-runtime --all-targets -j "$jobs" "${flags[@]}" -- -D warnings > "$out/clippy-$variant.log" 2>&1
        printf 'clippy %s PASS\n' "$variant" >> "$out/results.txt"
    done
    rustup run stable cargo nextest run --offline -p commonware-runtime --lib --no-run -j "$jobs" > "$out/tests-build.log" 2>&1
    printf '[%(%T)T] %s native lib suite\n' -1 "$arm"
    flock /tmp/gsnap2/tests.lock rustup run stable cargo nextest run --offline -j "$jobs" -p commonware-runtime --lib --no-fail-fast --final-status-level all --status-level none --success-output never --failure-output final --tool-config-file "tool:$config" > "$out/tests.log" 2>&1
    awk '/^[[:space:]]+PASS / {sub(/.* commonware-runtime /, ""); print}' "$out/tests.log" | sort -u > "$out/pass.txt"
    awk '/^[[:space:]]+SKIP / {sub(/.* commonware-runtime /, ""); print}' "$out/tests.log" | sort -u > "$out/skip.txt"
    diff -u "/tmp/cand/gates/$arm/pass.txt" "$out/pass.txt" > "$out/prior-pass.diff"
    rg 'Summary' "$out/tests.log" >> "$out/results.txt"
    printf '0\n' > "$out/status"
    printf '[%(%T)T] %s gates passed\n' -1 "$arm"
)

while IFS=$'\t' read -r arm _repo revision; do
    case "$arm" in
        X1|X2|X3|X3c|X4|X6|X8|X9)
            if (( $# )) && [[ " $* " != *" $arm "* ]]; then continue; fi
            gate "$arm" "$revision"
            ;;
    esac
done < "$here/arms.tsv"
