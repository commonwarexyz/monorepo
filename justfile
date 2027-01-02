set positional-arguments := true

clippy_version := `sed -n 's/^clippy = "\(.*\)"/\1/p' .github/toolchains.toml`
rustfmt_version := `sed -n 's/^rustfmt = "\(.*\)"/\1/p' .github/toolchains.toml`
tools_nightly_version := `sed -n 's/^nightly = "\(.*\)"/\1/p' .github/toolchains.toml`
dylint_version := `sed -n 's/^channel = "\(.*\)"/\1/p' .github/toolchains.toml`

env_nightly_version := env("NIGHTLY_VERSION", tools_nightly_version)
use_rustup := if env("COMMONWARE_NO_RUSTUP", "") == "" { "true" } else { "false" }
nightly_version := if use_rustup == "true" { if env_nightly_version != "" { "+" + env_nightly_version } else { "" } } else { "" }
rustfmt := env("RUSTFMT", "rustfmt")
clippy_toolchain := if use_rustup == "true" { "+" + clippy_version } else { "" }
rustfmt_toolchain := if use_rustup == "true" { if env("RUSTFMT", "") == "" { "+" + rustfmt_version } else { "" } } else { "" }
dylint_toolchain := if use_rustup == "true" { "+" + dylint_version } else { "" }
partition := "1/1"
fuzz_jobs := "1"

alias f := fix-fmt
alias l := lint
alias b := build
alias t := test
alias pr := pre-pr

# default recipe to display help information
default:
    @just --list

# Build the workspace
build *args='':
    cargo build $@

# Runs pre-flight lints + tests before making a pull-request
pre-pr: lint test-docs test

# Install the pinned tools used by CI and local lint checks
install-lint-toolchains:
    if [ "{{ use_rustup }}" = "true" ]; then rustup toolchain install {{ clippy_version }} --profile minimal --component clippy; fi
    if [ "{{ use_rustup }}" = "true" ]; then rustup toolchain install {{ rustfmt_version }} --profile minimal --component rustfmt; fi

# Fixes the formatting of the workspace
fix-fmt *args='':
    find . -path ./target -prune -o -name '*.rs' -type f -print0 | xargs -0 {{ rustfmt }} {{ rustfmt_toolchain }} --edition 2024 {{ args }}

# Fixes the formatting of the `Cargo.toml` files in the workspace
fix-toml-fmt:
    find . -name Cargo.toml -type f -print0 | xargs -0 -n1 ./.github/scripts/lint_cargo_toml.py

# Check Cargo.toml formatting without keeping modifications
check-toml-fmt:
    find . -name Cargo.toml -type f -print0 | xargs -0 -n1 ./.github/scripts/lint_cargo_toml.py --check

# Check the formatting of the workspace
check-fmt:
    just fix-fmt --check

# Run clippy lints
clippy *args='':
    cargo {{ clippy_toolchain }} clippy --all-targets $@ -- -D warnings

# Fix clippy lints
fix-clippy *args='':
    cargo {{ clippy_toolchain }} clippy --all-targets --fix --allow-dirty $@

# Runs all lints (fmt, clippy, docs, features, toml, custom, publish order, lawful, and stability)
lint: check-fmt check-toml-fmt clippy check-docs check-features dylint check-publish-order check-lawful-lint check-stability

# Fixes all lint issues in the workspace
fix: fix-clippy fix-fmt fix-toml-fmt fix-features

# Tests benchmarks in a given crate.
#
# `partition` is "N/M", run partition N of M, where bench binaries are hash-distributed across M jobs.
test-benches crate test_flags='':
    #!/usr/bin/env bash
    set -euo pipefail
    build=$(cargo test --color never --message-format=json-render-diagnostics --benches -p {{ crate }} {{ test_flags }} --no-run)
    all=$(echo "$build" | jq -r 'select(.reason == "compiler-artifact") | select(.target.kind | index("bench")) | select(.executable != null) | .target.name')
    if [ -z "$all" ]; then
        echo "error: no benchmark binaries found for {{ crate }}" >&2
        exit 1
    fi
    binaries=$(echo "$all" | python3 .github/scripts/hash_partition.py {{ partition }})
    output=$(mktemp)
    for bench in $binaries; do
        cargo test --bench "$bench" -p {{ crate }} {{ test_flags }} -- --verbose | tee -a "$output"
    done
    # A partition can hold only binaries that print no benchmark names, such as size reports.
    if grep -q '^Testing ' "$output"; then
        python3 .github/scripts/lint_benchmark_names.py "$output"
    fi

# Run benchmarks with their large inputs (e.g. just bench-full -p commonware-storage --bench index)
bench-full *args:
    COMMONWARE_BENCH_FULL=1 cargo bench "$@"

# Run the Gungraun benchmark tracking suite
benchmark-tracking mode='generate' *args='':
    #!/usr/bin/env bash
    set -euo pipefail

    tracking_command=(
        cargo run -p commonware-bench --bin benchmark-tracker --
        --config .github/benchmark-tracking.toml
        --output-dir benchmark-tracking-results
        {{ args }}
        {{ mode }}
    )

    run_tracking() {
        "${tracking_command[@]}"
    }

    case "$(uname -s)" in
        Linux)
            run_tracking
            ;;
        Darwin)
            image="commonware-gungraun:local"
            arch="$(uname -m)"
            if [ "$arch" = "arm64" ]; then
                platform="linux/arm64"
            else
                platform="linux/amd64"
            fi
            DEFAULT_TAG="$image" PLATFORMS="$platform" docker buildx bake \
                --load \
                --progress plain \
                -f docker/docker-bake.hcl \
                gungraun
            docker run --rm \
                --platform "$platform" \
                --security-opt seccomp=unconfined \
                --user "$(id -u):$(id -g)" \
                --volume "$PWD:/workspace" \
                --workdir /workspace \
                --env CARGO_HOME=/tmp/cargo \
                --env CARGO_TARGET_DIR=/workspace/target/gungraun-docker \
                "$image" \
                "${tracking_command[@]}"
            ;;
        *)
            echo "unsupported platform: $(uname -s)" >&2
            exit 1
            ;;
    esac

# Run tests
test *args:
    #!/usr/bin/env bash
    set -euo pipefail
    # Outside CI, skip the io_uring tests when io_uring is unavailable, as in
    # containers with the default seccomp profile or under QEMU user emulation.
    if [ "$(uname -s)" = Linux ] && [ -z "${CI:-}" ] && ! error=$(python3 .github/scripts/check_io_uring.py); then
        # The check prints why io_uring is unavailable, so no output means python3 itself failed.
        [ -n "$error" ] || exit 1
        echo "warning: io_uring is unavailable ($error), skipping tests whose names contain 'iouring'" >&2
        echo "warning: to run them in a container, allow io_uring_setup, io_uring_enter, and io_uring_register in its seccomp profile" >&2
        separator=false
        for arg in "$@"; do
            if [ "$arg" = -- ]; then separator=true; fi
        done
        if $separator; then set -- "$@" --skip iouring; else set -- "$@" -- --skip iouring; fi
    fi
    cargo nextest run "$@"

# Run loom tests
test-loom *args='':
    #!/usr/bin/env bash
    set -euo pipefail
    packages=$(cargo metadata --format-version 1 --no-deps | jq -r '.packages[] | select(.features | has("loom")) | "-p " + .name')
    cargo nextest run --release --features loom --lib $packages {{ args }} loom_tests

# Run tests without std, one package at a time so other packages cannot re-enable it
test-no-std *args:
    #!/usr/bin/env bash
    set -euo pipefail
    packages=$(cargo metadata --format-version 1 --no-deps | jq -r '.packages[] | select(.features | has("std")) | .name')
    for package in $packages; do
        features=$(cargo tree --locked -p "$package" --no-default-features -e features -i "$package" --prefix none)
        if grep -q "^$package feature \"std\"" <<< "$features"; then
            echo "$package: a dependency re-enables std" >&2
            exit 1
        fi
        cargo nextest run -p "$package" --no-default-features "$@"
        cargo test --doc --locked -p "$package" --no-default-features
    done

# Test the Rust documentation
test-docs *args='--all':
    cargo test --doc --locked $@

# Lint the Rust documentation
check-docs *args='':
    RUSTDOCFLAGS="-D warnings --cfg commonware_stability_WIP" cargo doc --no-deps --document-private-items $@

# Check publish workflow ordering against workspace dependencies
check-publish-order:
    python3 .github/scripts/check_publish_order.py

# Check the layout of lawful modules, and that production code matches the upstream baseline of lawful.toml
check-lawful-lint:
    @cargo lawful --version >/dev/null 2>&1 || { echo "install cargo lawful (https://github.com/vicsn/cargo-lawful): put its checkout on PATH"; exit 1; }
    cargo lawful lint

# Run the laws against production, including the in-process fuzz tests.
test-lawful:
    cargo test --locked -p commonware-storage --features fuzzing --lib -- metadata::lawful interfaces::lawful merkle::lawful index::lawful qmdb::floor::lawful qmdb::current::ordered::lawful qmdb::lawful
    cargo test --locked -p commonware-cryptography --lib -- handshake::sake reed_solomon::lawful blake3::tree::lawful
    cargo test --locked -p commonware-cryptography-blake3 --lib lawful
    cargo test --locked -p commonware-coding --lib reed_solomon
    cargo test --locked -p commonware-parallel --lib lawful

# Run each storage fuzz target for the given number of seconds.
fuzz-lawful seconds=env("FUZZ_SECONDS", "60"):
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg commonware_stability_WIP"
    cd storage/fuzz
    for target in proofs_malleability qmdb_keyless_operations qmdb_any_unordered_operations qmdb_any_ordered_operations qmdb_lawful storage_lawful; do
        cargo {{nightly_version}} fuzz run "$target" --fuzz-dir . -- -max_total_time={{quote(seconds)}} -rss_limit_mb=4000
    done

# Run all lawful checks. For proofs alone, use cargo lawful check.
check-lawful: test-lawful fuzz-lawful
    cargo lawful check

# Report what each law trusts and how it is linked to production, from the current extraction.
audit-lawful:
    cargo lawful audit

# Check that locked dependencies are at least 7 days old
cooldown:
    ./.github/scripts/check_dependency_cooldown.sh

# Run custom Dylint lints
#
# Enables `commonware-utils/analysis`, which a benchmark requires, so that `benchmark_allocator` checks it.
dylint: install-dylint-toolchain
    cargo {{ dylint_toolchain }} dylint --all --workspace -- --all-targets --features commonware-utils/analysis

# Scan generic bounds with rustc's trait elaboration. Pass --fix to apply suggestions.
implied-bounds *args: install-dylint-toolchain
    cargo {{ dylint_toolchain }} dylint --lib implied_bounds --workspace {{ args }} -- --all-targets --features commonware-utils/analysis

# Install the compiler and components pinned for the custom lints (skipped when COMMONWARE_NO_RUSTUP is set)
install-dylint-toolchain:
    if [ "{{ use_rustup }}" = "true" ]; then rustup toolchain install {{ dylint_version }} --profile minimal --component rustc-dev --component llvm-tools-preview; fi

# Run all fuzz tests in a given directory.
#
# `partition` is "N/M", run partition N of M, where targets are hash-distributed across M jobs.
# `fuzz_jobs` sets how many fuzz targets run concurrently within this partition (default 1).
fuzz fuzz_dir max_time='60' max_mem='4000':
    #!/usr/bin/env bash
    set -euo pipefail
    jobs="{{fuzz_jobs}}"
    if ! [[ "$jobs" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: fuzz_jobs must be a positive integer, got '$jobs'" >&2
        exit 1
    fi
    # cargo-fuzz sets RUSTFLAGS itself, which takes precedence over .cargo/config.toml.
    export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg commonware_stability_WIP"
    targets=$(cargo {{nightly_version}} fuzz list --fuzz-dir {{fuzz_dir}} | python3 .github/scripts/hash_partition.py {{partition}})
    if [ -z "$targets" ]; then
        exit 0
    fi
    # Build this partition's targets in one cargo invocation before fuzzing. Each target is
    # its own sanitizer-instrumented binary, so building inside the run loop
    # serializes the links against the fuzz sessions while most cores sit idle.
    # cargo-fuzz builds one target or all of them, so until this recipe exits the
    # manifest lists only this partition's targets.
    manifest={{fuzz_dir}}/Cargo.toml
    cp "$manifest" "$manifest.orig"
    trap 'mv "$manifest.orig" "$manifest"' EXIT
    python3 .github/scripts/keep_fuzz_targets.py "$manifest" $targets
    cargo {{nightly_version}} fuzz build --fuzz-dir {{fuzz_dir}}
    target_list=()
    while IFS= read -r target; do
        [ -n "$target" ] && target_list+=("$target")
    done <<< "$targets"
    if [ "$jobs" -eq 1 ] || [ "${#target_list[@]}" -le 1 ]; then
        for target in "${target_list[@]}"; do
            cargo {{nightly_version}} fuzz run "$target" --fuzz-dir {{fuzz_dir}} -- -max_total_time={{max_time}} -rss_limit_mb={{max_mem}}
        done
    else
        python3 .github/scripts/run_fuzz_targets.py \
            --jobs "$jobs" \
            --fuzz-dir {{fuzz_dir}} \
            --max-time {{max_time}} \
            --max-mem {{max_mem}} \
            --toolchain "{{nightly_version}}" \
            "${target_list[@]}"
    fi

# Run cargo-hack with feature powerset
hack *args='':
    cargo hack --feature-powerset --no-dev-deps $@

# Check for unused dependencies
udeps:
    cargo {{ nightly_version }} udeps --all-targets

# Run the tests in the `miri` test group under Miri (optionally filtered: just miri -p commonware-runtime iobuf::)
miri *args='':
    MIRIFLAGS="-Zmiri-disable-isolation" cargo {{ nightly_version }} miri nextest run --profile miri --lib --no-tests=warn {{ args }}

# Like `miri`, under Tree Borrows with the leak check off, for crates whose dependencies fail `miri` (crossbeam-epoch)
miri-lenient *args='':
    MIRIFLAGS="-Zmiri-disable-isolation -Zmiri-tree-borrows -Zmiri-ignore-leaks" cargo {{ nightly_version }} miri nextest run --profile miri --lib --no-tests=warn {{ args }}

# Run zepter feature checks
check-features:
    zepter run check && zepter format features

# Fix feature propagation and formatting
fix-features:
    zepter && zepter format features --fix

# Test conformance (optionally for specific crates: just test-conformance -p commonware-codec)
test-conformance *args='':
    just check-conformance-fixtures {{ args }}
    just test --features arbitrary --profile conformance {{ args }}

# Check that every conformance fixture still has a test (optionally for specific crates: just check-conformance-fixtures -p commonware-codec)
check-conformance-fixtures *args='':
    just _conformance-fixtures check {{ args }}

# Regenerate conformance fixtures (optionally for specific crates: just regenerate-conformance -p commonware-codec)
regenerate-conformance *args='':
    RUSTFLAGS="--cfg generate_conformance_tests --cfg commonware_stability_WIP" just test --features arbitrary --profile conformance {{ args }}
    RUSTFLAGS="--cfg generate_conformance_tests --cfg commonware_stability_WIP" just _conformance-fixtures prune {{ args }}

[private]
_conformance-fixtures mode *args='':
    #!/usr/bin/env bash
    set -euo pipefail

    inventory="$(mktemp)"
    trap 'rm -f "$inventory"' EXIT

    cargo nextest list --features arbitrary --profile conformance --message-format json {{ args }} > "$inventory"
    cargo run --quiet -p commonware-conformance-macros --features fixtures --bin fixtures -- {{ mode }} < "$inventory"

# Find public items missing stability annotations.
unstable-public *args='':
    NIGHTLY_VERSION="{{ env_nightly_version }}" ./scripts/find_unstable_public.sh {{ args }}

# Check stability builds. Optionally specify level (WIP/ALPHA/BETA/GAMMA/DELTA/EPSILON) and/or crate (-p <crate>).
# The monorepo compiles WIP by default (see .cargo/config.toml). Each check replaces that default with its
# level, so ALPHA matches the build consumers get with no stability cfg.
# Examples: just check-stability, just check-stability DELTA, just check-stability GAMMA -p commonware-cryptography
check-stability *args='':
    #!/usr/bin/env bash
    all_args="{{ args }}"
    level=""
    extra_args="$all_args"
    # Build exclude flags from shared config
    source scripts/stability_helpers.sh
    excludes=$(stability_exclude_flags)
    # Level names in order of increasing stability
    LEVEL_NAMES=(WIP ALPHA BETA GAMMA DELTA EPSILON)
    # Check if first arg is a level name
    first_arg="${all_args%% *}"
    for name in "${LEVEL_NAMES[@]}"; do
        if [ "$name" = "$first_arg" ]; then
            level="$name"
            extra_args="${all_args#* }"
            if [ "$extra_args" = "$first_arg" ]; then extra_args=""; fi
        fi
    done
    # Create level-specific wrapper symlinks so Cargo sees different fingerprints
    mkdir -p target/stability-wrappers
    for name in "${LEVEL_NAMES[@]}"; do
        ln -sf "$(pwd)/scripts/rustc_stability_wrapper.sh" "target/stability-wrappers/wrapper_${name}"
    done
    # Save and clear RUSTC_WRAPPER so Cargo doesn't nest it outside the workspace
    # wrapper (which breaks sccache). The wrapper script invokes it internally.
    export COMMONWARE_RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"
    export NIGHTLY_VERSION="{{ env_nightly_version }}"
    has_pkg=false
    for arg in $extra_args; do
        case "$arg" in
            -p|--package|--package=*) has_pkg=true ;;
        esac
    done
    if [ "$has_pkg" = true ]; then
        scope_args="$extra_args"
    else
        scope_args="--workspace $excludes $extra_args"
    fi
    if [ -z "$level" ]; then
        for name in "${LEVEL_NAMES[@]}"; do
            echo "Checking commonware_stability_${name}..."
            COMMONWARE_STABILITY_LEVEL="${name}" RUSTC_WRAPPER="" RUSTC_WORKSPACE_WRAPPER="target/stability-wrappers/wrapper_${name}" cargo check --lib $scope_args || exit 1
        done
        echo "All stability levels pass!"
        echo "Checking for unmarked public items..."
        ./scripts/find_unstable_public.sh $extra_args
    else
        echo "Checking commonware_stability_${level}..."
        COMMONWARE_STABILITY_LEVEL="${level}" RUSTC_WRAPPER="" RUSTC_WORKSPACE_WRAPPER="target/stability-wrappers/wrapper_${level}" cargo check --lib $scope_args
    fi
