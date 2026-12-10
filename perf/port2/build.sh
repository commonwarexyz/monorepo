#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
persist=${PERF_BUILD_ROOT:-"$here/build"}
out=${PERF_HARNESS_DIR:-"$here/harness"}
arms_file=${PERF_ARMS_FILE:-"$here/arms.tsv"}
packages=(perf-micro perf-pressure)
if [[ ${PERF_PRESSURE_ONLY:-0} == 1 ]]; then
    packages=(perf-pressure)
fi
package_flags=()
for package in "${packages[@]}"; do
    package_flags+=(-p "$package")
done
mkdir -p -- "$persist"
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only LC_ALL=C
toolchain=${PERF_TOOLCHAIN:-stable}
jobs=${PERF_BUILD_JOBS:-16}
rustc_version=$(rustup run "$toolchain" rustc -vV)
[[ "$rustc_version" == *$'\nrelease: 1.100.1\n'* ]]
extra=("$@")
if [[ ! -e "$out" ]]; then
    mkdir -p -- "$out"/{micro,pressure}
    for harness in micro pressure; do
        cp -r -- "$here/../$harness"/{Cargo.toml,src} "$out/$harness/"
    done
    cp -- "$here/../install-harness.py" "$out/"
fi

build_arm() (
    local arm=$1 repo=$2 revision=$3
    local dir="$persist/$arm"
    local tmp
    tmp=$(mktemp -d -- "$here/archive-$arm.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    if [[ -e "$dir/status" && $(cat "$dir/status") == 0 ]]; then
        test "$revision" = "$(cat "$dir/archive-sha.txt")"
        (cd -- "$dir/bin" && sha256sum -c ../binary-sha256.txt)
        printf '[%(%T)T] %s already built\n' -1 "$arm"
        return
    fi
    mkdir -p -- "$dir" "$dir/bin" "$tmp/src"
    [[ $(git -C "$repo" rev-parse --verify "$revision^{commit}") == "$revision" ]]
    printf '[%(%T)T] %s archive %s\n' -1 "$arm" "$revision"
    git -C "$repo" archive --format tar "$revision" > "$tmp/archive.tar"
    git get-tar-commit-id < "$tmp/archive.tar" > "$dir/archive-sha.txt"
    [[ $(cat "$dir/archive-sha.txt") == "$revision" ]]
    git -C "$repo" rev-parse "$revision^{tree}" > "$dir/archive-tree.txt"
    sha256sum "$tmp/archive.tar" | cut -d ' ' -f 1 > "$dir/archive-sha256.txt"
    tar -xf "$tmp/archive.tar" -C "$tmp/src"
    rm -- "$tmp/archive.tar"
    export CARGO_TARGET_DIR="$tmp/target"
    cd -- "$tmp/src"
    sha256sum Cargo.lock > "$dir/original-lock-sha256.txt"
    python3 "$out/install-harness.py" "$out" "$tmp/src" micro pressure
    python3 "$out/install-harness.py" "$out" "$tmp/src" micro pressure --verify
    mv -- "$tmp/harness-sha256.txt" "$dir/"
    {
        printf 'repository=%s\nrevision=%s\nPATH=%s\nCARGO_TARGET_DIR=%s\n' "$repo" "$revision" "$PATH" "$CARGO_TARGET_DIR"
        printf 'RUSTC_WRAPPER=%s\nRUSTFLAGS=%s\nRELEASE_DEBUG=%s\nINCREMENTAL=%s\njobs=%s\n' "${RUSTC_WRAPPER-unset}" "${RUSTFLAGS-unset}" "$CARGO_PROFILE_RELEASE_DEBUG" "$CARGO_INCREMENTAL" "$jobs"
        taskset -pc "$$"
        uname -a
        printf '%s\n' "$rustc_version"
        rustup run "$toolchain" cargo -V
    } > "$dir/environment.txt"
    printf '[%(%T)T] %s build\n' -1 "$arm"
    if ! rustup run "$toolchain" cargo build --release --offline -j "$jobs" --bins "${package_flags[@]}" > "$dir/build.log" 2>&1; then
        tail -40 "$dir/build.log" >&2
        return 1
    fi
    sha256sum Cargo.lock > "$dir/build-lock-sha256.txt"
    for package in "${packages[@]}"; do
        install -m 0755 -- "$CARGO_TARGET_DIR/release/$package" "$dir/bin/"
    done
    (cd -- "$dir/bin" && sha256sum "${packages[@]}" > "$dir/binary-sha256.txt")
    if [[ -x "$dir/bin/perf-micro" ]]; then
        "$dir/bin/perf-micro" --list > "$dir/micro.list"
    fi
    "$dir/bin/perf-pressure" --list > "$dir/pressure.list"
    "$dir/bin/perf-pressure" --list-scheduler > "$dir/scheduler.list"
    rm -rf -- "$CARGO_TARGET_DIR"
    mkdir -p -- "$tmp/smoke"
    cd -- "$tmp/smoke"
    if ! BENCH_DIR="$tmp/smoke" TMPDIR="$tmp/smoke" timeout --kill-after=5 60 "$dir/bin/perf-pressure" spawn --workers 2 > "$dir/smoke.stdout" 2> "$dir/smoke.stderr"; then
        tail -40 "$dir/smoke.stderr" >&2
        return 1
    fi
    python3 - "$dir/smoke.stdout" <<'PY'
import json
import math
import pathlib
import sys

[record] = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.startswith('{')]
assert record["case"] == "spawn" and record["workers"] == 2, record
assert record["operations"] > 0 and math.isfinite(record["value"]) and record["value"] > 0, record
PY
    printf '0\n' > "$dir/status"
    printf '[%(%T)T] %s built and smoke-tested\n' -1 "$arm"
)

while IFS=$'\t' read -r arm repo revision; do
    if (( ${#extra[@]} )) && [[ " ${extra[*]} " != *" $arm "* ]]; then
        continue
    fi
    build_arm "$arm" "$repo" "$revision"
done < "$arms_file"
