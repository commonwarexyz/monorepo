#!/usr/bin/env bash
set -euo pipefail

perf_dir=$(cd -- "$(dirname -- "$0")" && pwd)
repo=${PERF_REPO:-/workspace}
revision=$(git -C "$repo" rev-parse --verify "$1^{commit}")
slot=$2
mode=${3:-bench}
[[ "$slot" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'invalid build slot' >&2; exit 2; }
[[ "$mode" =~ ^(warm|bench|micro|pressure|storage)$ ]] || { echo 'invalid build mode' >&2; exit 2; }
arm="$perf_dir/build/$slot-$revision"
src="$arm/src"

IFS=: read -ra path_entries <<< "$PATH"
clean_path=()
for entry in "${path_entries[@]}"; do
    if [[ "$entry" != *kache* ]]; then clean_path+=("$entry"); fi
done
PATH=$(IFS=:; printf '%s' "${clean_path[*]}")
export PATH
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
export CARGO_TARGET_DIR="$arm/target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
toolchain=${PERF_TOOLCHAIN:-stable}
rust_version=$(rustup run "$toolchain" rustc -vV)
[[ "$rust_version" == *$'\nrelease: 1.100.1\n'* ]] || { printf '%s\n' "$rust_version" >&2; exit 2; }
cargo=(rustup run "$toolchain" cargo)
jobs=${PERF_BUILD_JOBS:-10}

mkdir -p -- "$arm"
exec 9> "$arm/build.lock"
flock 9
if [[ ! -f "$arm/archive-sha" ]]; then
    unpack=$(mktemp -d "$arm/source.XXXXXXXX")
    trap 'rm -rf -- "$unpack"' EXIT
    git -C "$repo" archive "$revision" | tar -xf - -C "$unpack"
    mv -- "$unpack" "$src"
    printf '%s\n' "$revision" > "$arm/archive-sha"
fi

cd -- "$src"
{
    printf 'revision=%s\nPATH=%s\nmode=%s\n' "$revision" "$PATH" "$mode"
    printf '%s\n' "$rust_version"
    "${cargo[@]}" --version
    printf 'RUSTC_WRAPPER=%s\nCARGO_TARGET_DIR=%s\nCARGO_PROFILE_RELEASE_DEBUG=%s\n' \
        "${RUSTC_WRAPPER-unset}" "$CARGO_TARGET_DIR" "$CARGO_PROFILE_RELEASE_DEBUG"
} > "$arm/$mode-environment.txt"

if [[ "$mode" == warm ]]; then
    "${cargo[@]}" build -j "$jobs" --release --offline --locked -p commonware-runtime --lib > "$arm/warm.log" 2>&1
elif [[ "$mode" != storage ]]; then
    selected=()
    if [[ "$mode" == bench || "$mode" == micro ]]; then selected+=(micro); fi
    if [[ "$mode" == bench || "$mode" == pressure ]]; then selected+=(pressure); fi
    python3 "$perf_dir/install-harness.py" "$perf_dir" "$src" "${selected[@]}"
    packages=()
    for name in "${selected[@]}"; do packages+=(-p "perf-$name"); done
    "${cargo[@]}" build -j "$jobs" --release --offline --bins "${packages[@]}" > "$arm/$mode-build.log" 2>&1
    python3 "$perf_dir/install-harness.py" "$perf_dir" "$src" "${selected[@]}" --verify
    for name in "${selected[@]}"; do
        name="perf-$name"
        test -x "$CARGO_TARGET_DIR/release/$name"
        sha256sum "$CARGO_TARGET_DIR/release/$name"
    done > "$arm/$mode-binary-sha256.txt"
fi
if [[ "$mode" == bench || "$mode" == storage ]]; then
    "${cargo[@]}" build -j "$jobs" --release --offline -p commonware-runtime --bench storage \
        --message-format json > "$arm/storage-build.jsonl" 2> "$arm/storage-build.log"
    storage=$(python3 - "$arm/storage-build.jsonl" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    objects = [json.loads(line) for line in stream]
    [exe] = [o["executable"] for o in objects if o.get("reason") == "compiler-artifact" and
             o.get("executable") and o["target"]["name"] == "storage" and o["target"]["kind"] == ["bench"]]
print(exe)
PY
)
    cp -- "$storage" "$CARGO_TARGET_DIR/release/perf-storage"
    sha256sum "$CARGO_TARGET_DIR/release/perf-storage" > "$arm/storage-binary-sha256.txt"
    if [[ "$mode" == bench ]]; then
        cat "$arm/storage-binary-sha256.txt" >> "$arm/bench-binary-sha256.txt"
    fi
fi
printf '%s\n' "$arm"
