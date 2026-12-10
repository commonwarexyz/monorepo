#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
here=$PWD
harness="$here/../../R7/harness"
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only LC_ALL=C
rustup run stable rustc -vV | tee "$here/rustc.txt"
rg -q '^release: 1\.100\.1$' "$here/rustc.txt"
for arm in "$@"; do
    case "$arm" in
        K) repo=/workspace; revision=fd7d2b62b290a99fd6b26dcdfa9fc47425f17595 ;;
        t1-noc) repo=/tmp/cand/repo; revision=24b286b54966623ba135bb1256566f8f63a3cb8d ;;
        *) exit 2 ;;
    esac
    dir="$here/$arm"
    rm -rf -- "$dir/src" "$dir/target"
    mkdir -p -- "$dir/src"
    git -C "$repo" archive --format tar "$revision" > "$dir/base.tar"
    git get-tar-commit-id < "$dir/base.tar" > "$dir/sha"
    [[ $(cat "$dir/sha") == "$revision" ]]
    tar -xf "$dir/base.tar" -C "$dir/src"
    rm -- "$dir/base.tar"
    python3 "$harness/install-harness.py" "$harness" "$dir/src" pressure
    python3 "$harness/install-harness.py" "$harness" "$dir/src" pressure --verify
    python3 "$here/instrument.py" "$arm"
    (
        cd -- "$dir/src"
        CARGO_TARGET_DIR="$dir/target" rustup run stable cargo build --release --offline -j 15 \
            --bin perf-pressure -p perf-pressure
    ) > "$dir/build.log" 2>&1 || { tail -50 "$dir/build.log" >&2; exit 1; }
    install -m 0755 -- "$dir/target/release/perf-pressure" "$dir/perf-pressure"
    (cd -- "$dir" && sha256sum perf-pressure > binary-sha256.txt)
    rm -rf -- "$dir/target"
done
