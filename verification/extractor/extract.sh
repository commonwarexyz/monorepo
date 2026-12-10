#!/usr/bin/env bash
# Regenerates verification/lean/Commonware/Extracted from the crates named in targets.toml.
#
# Usage: verification/extractor/extract.sh [cargo package ...]
# CARGO_TARGET_DIR may point at a shared target directory. COMMONWARE_EXTRACT_DEST names a
# directory that receives lean/Commonware/Extracted, extractor/COVERAGE.md,
# extractor/TRUSTED-RULES.md and extractor/survey in place of verification/ (check.sh uses it).
set -euo pipefail

# The output must not depend on the caller's locale or compiler flags: file lists are sorted
# bytewise, and flags that change what rustc builds or which driver options it gets are cleared.
# So is every COMMONWARE_EXTRACT_* variable except COMMONWARE_EXTRACT_DEST, an input of this
# script that the driver does not read. The runs below set the ones the driver needs.
export LC_ALL=C
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_TARGET RUSTC RUSTC_WORKSPACE_WRAPPER
unset COMMONWARE_DROPS2_WRITE COMMONWARE_DROPS2_GEN
for var in $(compgen -e); do
    case "$var" in
        COMMONWARE_EXTRACT_DEST) ;;
        COMMONWARE_EXTRACT_*) unset "$var" ;;
    esac
done

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dest="${COMMONWARE_EXTRACT_DEST:-$repo/verification}"
out="$dest/lean/Commonware/Extracted"
coverage="$dest/extractor/COVERAGE.md"
survey_out="$dest/extractor/survey"
mkdir -p "$out" "$(dirname "$coverage")"
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$here/rust-toolchain.toml")"
target="${CARGO_TARGET_DIR:-$repo/target/verification}"
packages=("$@")
if [ ${#packages[@]} -eq 0 ]; then
    packages=(commonware-codec commonware-utils commonware-formatting commonware-cryptography commonware-storage commonware-runtime)
fi

# A caching wrapper would skip the driver on a hit, so it is disabled for both builds.
(cd "$here" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/extractor" cargo build --quiet)
driver="$target/extractor/debug/commonware-extractor"
# The counts of the run below (stats.rs), for the page of what the extractor trusts.
stats="$(mktemp)"
tables="$(mktemp -d)"
trap 'rm -rf "$stats" "$tables"' EXIT

flags=()
for p in "${packages[@]}"; do flags+=(-p "$p"); done
# Files of an earlier run that this run no longer writes must not survive it.
for p in "${packages[@]}"; do rm -rf "$out/${p//-/_}"; done
cd "$repo"
# A first compiler session writes rustc's own drop elaboration of every body of the crates
# (drops_table.rs). The extraction below takes every drop and every await cleanup from it
# (drops_gen.rs).
RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" cargo "+$toolchain" clean --quiet "${flags[@]}"
RUSTC_WRAPPER= \
RUSTC_WORKSPACE_WRAPPER="$driver" \
COMMONWARE_EXTRACT_TARGETS="$repo/verification/targets.toml" \
COMMONWARE_EXTRACT_OUT="$tables" \
COMMONWARE_DROPS2_WRITE="$tables" \
CARGO_TARGET_DIR="$target" \
    cargo "+$toolchain" check --lib "${flags[@]}"
# The driver only runs when rustc runs, so the extracted crates are rebuilt every time.
RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" cargo "+$toolchain" clean --quiet "${flags[@]}"
RUSTC_WRAPPER= \
RUSTC_WORKSPACE_WRAPPER="$driver" \
COMMONWARE_EXTRACT_TARGETS="$repo/verification/targets.toml" \
COMMONWARE_EXTRACT_FIELDS="$repo/verification/fields.toml" \
COMMONWARE_EXTRACT_MODELS="$repo/verification/lean/Commonware/Std" \
COMMONWARE_EXTRACT_OUT="$out" \
COMMONWARE_EXTRACT_STATS="$stats" \
COMMONWARE_DROPS2_GEN="$tables" \
CARGO_TARGET_DIR="$target" \
    cargo "+$toolchain" check --lib "${flags[@]}"
# The page of what the extractor trusts, from its own tables, targets.toml and the counts of the
# run (trust.rs).
"$driver" --trusted-rules "$repo/verification/targets.toml" "$stats" > "$dest/extractor/TRUSTED-RULES.md"
# The survey below builds no Lean: its bodies are not checked.

# Targets that extract but do not build in Lean yet. Only their coverage table is used. The run
# reads the effects of the functions of the crates below it from the counts of the run above
# (config_check.rs). Code of a dependency without a model is declared there, uninterpreted,
# where the run above refuses it (stubgen.rs no_model): its output is never built.
survey_files=(runtime/src/utils/buffer/paged/cache.rs runtime/src/utils/handle.rs)
if [ -f "$repo/verification/targets-survey.toml" ]; then
    spkgs=($(sed -n 's/^\[\(.*\)\]$/\1/p' "$repo/verification/targets-survey.toml" | tr '_' '-'))
    sflags=()
    for p in "${spkgs[@]}"; do sflags+=(-p "$p"); done
    rm -rf "$survey_out"
    stables="$tables/survey"
    mkdir -p "$stables" "$survey_out"
    # The survey imports the crates extracted above, as the run above does: the output of each
    # crate it does not extract itself is linked into its output directories while it runs.
    links=()
    for d in "$out"/*/; do
        k="$(basename "$d")"
        case " ${spkgs[*]//-/_} " in *" $k "*) continue ;; esac
        for s in "$stables" "$survey_out"; do ln -s "$d" "$s/$k" && links+=("$s/$k"); done
    done
    trap 'rm -f "${links[@]}"; rm -rf "$stats" "$tables"' EXIT
    RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" cargo "+$toolchain" clean --quiet "${sflags[@]}"
    RUSTC_WRAPPER= \
    RUSTC_WORKSPACE_WRAPPER="$driver" \
    COMMONWARE_EXTRACT_TARGETS="$repo/verification/targets-survey.toml" \
    COMMONWARE_EXTRACT_UNMODELLED=declare \
    COMMONWARE_EXTRACT_OUT="$stables" \
    COMMONWARE_DROPS2_WRITE="$stables" \
    CARGO_TARGET_DIR="$target" \
        cargo "+$toolchain" check --lib "${sflags[@]}"
    RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" cargo "+$toolchain" clean --quiet "${sflags[@]}"
    RUSTC_WRAPPER= \
    RUSTC_WORKSPACE_WRAPPER="$driver" \
    COMMONWARE_EXTRACT_TARGETS="$repo/verification/targets-survey.toml" \
    COMMONWARE_EXTRACT_UNMODELLED=declare \
    COMMONWARE_EXTRACT_MODELS="$repo/verification/lean/Commonware/Std" \
    COMMONWARE_EXTRACT_OUT="$survey_out" \
    COMMONWARE_EXTRACT_STATS="$stats" \
    COMMONWARE_DROPS2_GEN="$stables" \
    CARGO_TARGET_DIR="$target" \
        cargo "+$toolchain" check --lib "${sflags[@]}"
    rm -f "${links[@]}"
fi

# Each run writes the coverage table of its crate. Together they are COVERAGE.md, under the
# provenance line of the first one.
provenance() { grep -m1 '^<!-- Provenance: ' "$1"; }
body() { grep -v '^<!-- Provenance: ' "$1"; }
{
    echo "# Extraction coverage"
    echo
    provenance "$(ls "$out"/*/coverage.md | head -1)"
    echo
    echo "Generated by verification/extractor/extract.sh. Do not edit."
    echo "Each function of every source file that an extraction touched, with its status."
    echo "A function that was not extracted is tried on its own, so a blocked entry shows the"
    echo "hard error that stops it today."
    for dir in "$out"/*/; do
        echo
        body "$dir/coverage.md"
    done
    echo
    echo "## Items that are not generated"
    echo
    echo "What the extracted code of each crate uses and that is not generated from its Rust"
    echo "source. Written directly: a hand model in Std defines it. Declared: a generated"
    echo "declaration with the right shape and no behaviour. Each one is an assumption to remove."
    echo "Generated class: the class of a trait of the crate, generated from the trait definition."
    echo "Every Commonware item has a row. Items of dependencies and of core, alloc and std are"
    echo "counted per crate. An item that an imported extracted crate defines is not listed."
    for list in "$out"/*/unextracted.md; do
        echo
        body "$list"
    done
    echo
    echo "Commonware items by the crate that defines them, each counted once:"
    echo "An item that an imported extracted crate generates is not counted, nor is a generated class."
    echo
    echo "| crate | written directly | declared |"
    echo "| --- | --- | --- |"
    cat "$out"/*/unextracted.md \
        | awk -F' [|] ' '/^[|] commonware_/ && $4 !~ /imported crate/ && $4 !~ /^generated class/ {
            key = $1 "|" $2
            if (!(key in seen)) {
                seen[key] = 1; c = $1; sub(/^[|] /, "", c); crates[c] = 1
                if ($4 ~ /^written/) w[c]++; else d[c]++
            }
        } END { for (c in crates) printf "| %s | %d | %d |\n", c, w[c], d[c] }' | sort
    # The files of the survey run, which the runs above list as opaque.
    for cov in "$survey_out"/*/coverage.md; do
        [ -f "$cov" ] || continue
        echo
        echo "## $(basename "$(dirname "$cov")") (survey: these files extract as listed, their Lean output is not built)"
        for f in "${survey_files[@]}"; do
            echo
            awk -v f="### $f" '$0 == f {p=1; print; next} /^### / {p=0} p' "$cov"
        done
    done
} > "$coverage"
