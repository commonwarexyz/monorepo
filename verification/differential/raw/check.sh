#!/usr/bin/env bash
# Semantic check of the raw memory rows (extractor/src/raw.rs). Extracts raw/programs.rs with
# memory = ["raw"], runs the generated Lean on the cases of <dir>/raw.txt that the Rust side
# wrote (commonware-differential raw), and fails on any mismatch. Then runs wrong translations of
# the same programs and fails unless the cases catch each one: its run finishes the runner's
# report, which counts a mismatch. A wrong translation whose run fails otherwise is broken. The
# result of each case goes to <dir>/raw-lean.txt, which raw/miri.py sets beside Miri's verdict.
#
# Usage: verification/differential/raw/check.sh <dir with raw.txt>
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="$1"
repo="$(cd "$here/../../.." && pwd)"
lean="$repo/verification/lean"
ext="$repo/verification/extractor"
target="${EXTRACTOR_TARGET_DIR:-$repo/target/verification}"
export PATH="$HOME/.elan/bin:$PATH"
read -r -a lake <<< "${LAKE:-lake}"

(cd "$ext" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/extractor" cargo build --quiet)
driver="$target/extractor/debug/commonware-extractor"
printf '[raw_programs]\nroots = ["raw_programs::*"]\ncells = ["core::sync::atomic::* | atomics are cells of the world (Core/Sync.lean)"]\nmemory = ["raw"]\n' > "$dir/targets.toml"
rm -rf "$dir/out" "$dir/tables" && mkdir -p "$dir/tables"
# A first run writes rustc's drop elaboration, which the extraction takes its drops from.
(cd "$here" && COMMONWARE_EXTRACT_TARGETS="$dir/targets.toml" COMMONWARE_EXTRACT_OUT="$dir/out" \
    COMMONWARE_DROPS2_WRITE="$dir/tables" \
    "$driver" --edition 2021 --crate-type lib --crate-name raw_programs -C overflow-checks=on \
    -C debug-assertions=on --emit=metadata --out-dir "$dir" "$here/programs.rs") > "$dir/tables.log" 2>&1 \
    || { echo "the table run of raw/programs.rs failed:"; grep 'commonware-extractor' "$dir/tables.log" | head -5; exit 1; }
(cd "$here" && COMMONWARE_EXTRACT_TARGETS="$dir/targets.toml" COMMONWARE_EXTRACT_OUT="$dir/out" \
    COMMONWARE_EXTRACT_MODELS="$lean/Commonware/Std" COMMONWARE_DROPS2_GEN="$dir/tables" \
    "$driver" --edition 2021 --crate-type lib --crate-name raw_programs -C overflow-checks=on \
    -C debug-assertions=on --emit=metadata --out-dir "$dir" "$here/programs.rs") > "$dir/extract.log" 2>&1 \
    || { echo "extraction of raw/programs.rs failed:"; grep 'commonware-extractor' "$dir/extract.log" | head -5; exit 1; }

# One Lean file: the imports, the generated modules without their imports, the runner, and the
# theorems about the generated programs (theorems.lean). The guard of a generated file
# (Core/ExtractedGuard.lean) hides instances for the rest of the file it runs in, so the joined
# text leaves it out: the runner after it needs Lean's search. The build of verification/lean
# and the landing check the guard on generated files.
gen="$dir/out/raw_programs"
assemble() {
    printf 'import Commonware.Core.Prelude\nimport Commonware.Std.Prelude\nimport Commonware.Std.BytesRaw\nimport Commonware.Core.Run\nimport Commonware.Core.CellRules\nimport Commonware.Differential.Pure\n'
    for f in Stubs Base Types Decls Funs; do
        [ -f "$gen/$f.lean" ] && grep -v -E '^(import |extracted_no_search|extracted_end$|attribute \[-instance\] )' "$gen/$f.lean"
    done
    cat "$here/runner.lean"
}
assemble > "$dir/RawCases.lean"
cat "$dir/RawCases.lean" "$here/theorems.lean" > "$dir/RawCheck.lean"
(cd "$lean" && "${lake[@]}" env lean --run "$dir/RawCheck.lean" "$dir/raw.txt" "$dir/raw-lean.txt")

# Wrong translations must be caught by the cases: a zeroed allocation made uninitialised, a
# pointer moved back by add instead of sub, an adopting function that reads the capacity again
# instead of taking its caller's answer, and a slice made from a raw pointer whose writes are lost.
# Each runs without the theorems, so no proof stands in for a case. Caught means the runner
# finished its report and counted a mismatch. A run that ends otherwise (the edit does not
# elaborate, the run dies, the report counts only lines it could not read) is broken.
mutant() {
    sed "$1" "$dir/RawCases.lean" > "$dir/Mutant.lean"
    if cmp -s "$dir/RawCases.lean" "$dir/Mutant.lean"; then
        echo "mutation $1 changed nothing"; exit 1
    fi
    if (cd "$lean" && "${lake[@]}" env lean --run "$dir/Mutant.lean" "$dir/raw.txt") > "$dir/mutant.log" 2>&1; then
        echo "mutation $1 was not caught"; exit 1
    fi
    report="$(grep -E '^  raw programs: [0-9]+ cases, [0-9]+ mismatches, [0-9]+ errors$' "$dir/mutant.log" | tail -n 1)"
    seen="$(printf '%s' "$report" | sed -n 's/.* cases, \([0-9]*\) mismatches.*/\1/p')"
    if [ -z "$report" ] || [ "${seen:-0}" -eq 0 ]; then
        echo "mutation $1 is broken: its run ended without a report that counts a mismatch:"
        grep -m 3 -E 'error|raw programs' "$dir/mutant.log"; exit 1
    fi
    echo "  mutation caught: $1 ($report)"
}
mutant 's/Commonware.Raw.alloc \([a-z0-9_]*\) true/Commonware.Raw.alloc \1 false/'
mutant 's/Commonware.Raw.sub /Commonware.Raw.add /'
mutant 's/let cap : Usize := vec_cap/let cap : Usize ← (letI : Commonware.Std.MemSize U8 := ⟨1⟩; alloc.vec.Vec.capacity) vec_2_/'
mutant 's/← Commonware.Raw.fromRawPartsMut \(.*\)$/← (fun (r : Array U8 × (Array U8 → M Unit)) => (r.1, fun (_ : Array U8) => (pure () : M Unit))) <$> Commonware.Raw.fromRawPartsMut \1/'
