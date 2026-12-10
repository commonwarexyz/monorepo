#!/usr/bin/env bash
# Record seeded traces from the deterministic runtime and replay them through the Lean model.
# Then compare extracted functions with the production Rust on random inputs, async storage
# functions with the production Rust on the deterministic runtime, and the std
# collection models with Rust std on random operation sequences. Check the classes of broken
# promises that the crash search shows on the production Rust (search.expected: none in scope),
# and that it finds each known regression of fixtures/ (selftest.sh). Then check that each
# harness catches a list of wrong translations (mutants.py), trace which generated code the
# cases run, and print which generated functions the harnesses run (coverage.sh, which writes
# COVERAGE.md). The raw memory programs run natively, in the Lean
# that the extractor generates for them, and under Miri as an independent judge (raw/miri.py).
# Fails on any mismatch, on any other class of the crash search, on a regression of fixtures/
# the search misses, on any wrong translation that passes, and on any raw case that Miri does not
# judge as the expected result says.
# Usage: run.sh [count] [first-seed] [pure-count] [jobs]
#   jobs: parallel runs of the mutation check (default MUTANTS_JOBS, else 3). 0 skips it.
#   DIFF_COVERAGE=0 skips the coverage stage, for a machine that runs coverage.sh apart.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
lean="$here/../lean"
count="${1:-2000}"
first="${2:-1}"
pure="${3:-100000}"
jobs="${4:-${MUTANTS_JOBS:-3}}"
export PATH="$HOME/.elan/bin:$PATH"
export RUSTC_WRAPPER=
# The command that runs lake. A machine that limits concurrent builds sets it to its wrapper.
export LAKE="${LAKE:-lake}"
read -r -a lake <<< "$LAKE"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/target}"
driver="$CARGO_TARGET_DIR/release/commonware-differential"

# Every mutant's text is still in its definition, once, and the clause table names mutants that
# exist (mutants.py --check, seconds, no Lean): a stale pattern fails here, before the case
# stages. A rehearsal that extracts without this suite runs the same check.
python3 -B "$here/mutants.py" --check

# Build both sides.
cargo build --release --quiet --manifest-path "$here/Cargo.toml"
(cd "$lean" && "${lake[@]}" build differential differential-pure differential-std \
  differential-handle differential-join >/dev/null)

# Record and replay, in both modes: edges adds operations near the limits and invalid
# partition names. Traces are kept only when a replay fails.
traces="$(mktemp -d)"
"$driver" "$traces/main" "$first" "$count" main
"$driver" "$traces/edges" "$first" "$count" edges
# The regression traces once failed and must pass now.
if "$lean/.lake/build/bin/differential" "$traces/main" "$traces/edges" "$here/regressions"; then
  rm -rf "$traces"
else
  echo "failing traces kept in $traces" >&2
  exit 1
fi
# Traces of behaviour the Storage docs forbid. The replay must reject each one, at the line and
# for the reason that its first line names.
for f in "$here/rejected"/*.txt; do
  want="$(sed -n '1s/^# rejected: //p' "$f")"
  got="$("$lean/.lake/build/bin/differential" "$f" || true)"
  if [ -z "$want" ] || [[ "$got" != *"FAIL $f: $want"* ]]; then
    echo "replay of $f: expected the failure \"$want\", got: $got" >&2
    exit 1
  fi
done

# Pure functions: `pure` random cases per function plus the edge cases, seeded by the first seed.
forward="$(mktemp -d)"
"$driver" forward "$forward" "$first" "$((pure / 10 + 1))"
if (cd "$lean" && "${lake[@]}" env lean --run Commonware/Differential/Forward.lean "$forward/forward.txt"); then
  rm -rf "$forward"
else
  echo "failing cases kept in $forward" >&2
  exit 1
fi

# The check also counts the public functions of the buffers that the programs call (lines
# "tally"), which count the rows of Buf.Spec in CLAUSES.md.
cases="$(mktemp -d)"
pureout="$(mktemp)"
"$driver" pure "$cases" "$first" "$pure"
if "$lean/.lake/build/bin/differential-pure" "$cases" > "$pureout"; then
  grep -v '^tally ' "$pureout"
  rm -rf "$cases"
else
  cat "$pureout"
  echo "failing cases kept in $cases" >&2
  exit 1
fi

# Async storage functions: the metadata store and the journal checkpoint on the deterministic
# runtime against their generated Lean on the storage model, every pair of copy kinds plus
# `pure` / 100 random cases.
# The check also counts, per case function, step and outcome, the cases that reached it. With
# the counts of the buffer programs they replace clauses-tally.txt, from which
# Differential/ClausesPage.lean writes CLAUSES.md: per clause of the interface specifications,
# the matching cases that reached each outcome. It fails when an outcome has neither a case nor a
# reason, or keeps a reason for an outcome a case reaches, and then the old tally stays.
async="$(mktemp -d)"
"$driver" async "$async" "$first" "$((pure / 100 + 1))"
if "$lean/.lake/build/bin/differential-pure" async "$async/async.txt" > "$async/check.out"; then
  grep -v '^tally ' "$async/check.out"
  tally="$here/clauses-tally.txt"
  [ -f "$tally" ] && cp "$tally" "$async/tally.old"
  {
    echo "# Written by run.sh: per case function, step and outcome, the cases of its last run that"
    echo "# reached it. Commonware/Differential/ClausesPage.lean counts the clauses of CLAUSES.md"
    echo "# from it. Do not edit."
    sed -n 's/^tally //p' "$async/check.out" "$pureout" | LC_ALL=C sort
  } > "$tally"
  if ! (cd "$lean" && "${lake[@]}" build Commonware.Differential.Clauses Commonware.Core.BundleCheck \
      >/dev/null && COMMONWARE_WRITE_REPORTS=1 "${lake[@]}" env lean \
      Commonware/Differential/ClausesPage.lean >&2); then
    cp "$tally" "$async/tally.new"
    if [ -f "$async/tally.old" ]; then cp "$async/tally.old" "$tally"; else rm -f "$tally"; fi
    echo "CLAUSES.md: the tally of this run, kept in $async/tally.new, leaves an outcome with" \
      "neither a case nor a reason, or a stale reason" >&2
    exit 1
  fi
  rm -rf "$async" "$pureout"
else
  cat "$async/check.out"
  echo "failing cases kept in $async" >&2
  exit 1
fi

# The crash search as a standing check, on the production Rust alone: the bounded searches that
# search.expected names must show exactly the classes of broken promises it lists, no new class
# and none less (README, "The crash search"). Then the same search against each known regression
# of fixtures/, built in a tree of links that carries the regression: it must find each one.
"$driver" search-check "$here/search.expected"
"$here/selftest.sh"

# Raw memory: programs over raw pointers, run natively and through the Lean that the extractor
# generates for them with raw memory on (raw/check.sh), `pure` / 100 cases. Then Miri judges the
# first cases of each program beside the expected and the Lean results (raw/miri.py), in a stage
# of its own. Its table goes to the end of COVERAGE.md.
(cd "$lean" && "${lake[@]}" build Commonware.Std.BytesRaw Commonware.Core.Run Commonware.Differential.Pure >/dev/null)
raw="$(mktemp -d)"
rawmiri="$(mktemp)"
"$driver" raw "$raw" "$first" "$((pure / 100 + 1))"
if "$here/raw/check.sh" "$raw" && python3 -B "$here/raw/miri.py" "$raw"; then
  cp "$raw/miri.md" "$rawmiri"
  rm -rf "$raw"
else
  echo "failing raw cases kept in $raw" >&2
  exit 1
fi

# Std collections: `pure` / 10 random operation sequences, seeded by the first seed, and as
# many operations on a runtime Handle and calls of the generated try_join_all of utils.
std="$(mktemp -d)"
"$driver" std "$std" "$first" "$((pure / 10 + 1))"
if "$lean/.lake/build/bin/differential-std" "$std/std.txt" &&
    "$lean/.lake/build/bin/differential-handle" "$std/handle.txt" &&
    "$lean/.lake/build/bin/differential-join" "$std/join.txt"; then
  rm -rf "$std"
else
  echo "failing sequences kept in $std" >&2
  exit 1
fi

# Known mismatches: cases where the generated Lean calls a declaration that has no model, so the
# model panics where the Rust returns (README, "Known mismatches"). Each file holds one case after a
# line with the model's output. The check must still report that output, so a model of the
# declaration shows here and its case can move back into the random cases.
for f in "$here/known"/*.txt; do
  [ -e "$f" ] || continue
  want="$(sed -n '1s/^# model: //p' "$f")"
  k="$(mktemp -d)"
  sed 1d "$f" > "$k/case.txt"
  got="$("$lean/.lake/build/bin/differential-pure" "$k/case.txt" || true)"
  rm -rf "$k"
  if [ -z "$want" ] || [[ "$got" != *"model:   $want"* ]]; then
    echo "known mismatch $f: expected the model output \"$want\", got: $got" >&2
    exit 1
  fi
done

# Small inputs for the mutation check and the traces of executed code.
work="$(mktemp -d)"
"$driver" pure "$work/cases" "$first" 100
"$driver" forward "$work" "$first" 200
"$driver" std "$work" "$first" 300
"$driver" async "$work" "$first" 100
"$driver" "$work/traces/main" "$first" 100 main
"$driver" "$work/traces/edges" "$first" 100 edges

# Wrong translations: each harness on small inputs, once per mutant of mutants.py. A mutant whose
# joined file, imported modules and inputs are those of a verdict in its cache does not run
# again (MUTANTS_CACHE, MUTANTS_NO_CACHE: mutants.py).
if [ "$jobs" -gt 0 ] && ! python3 -B "$here/mutants.py" -j "$jobs" "$work"; then
  echo "mutation check inputs kept in $work" >&2
  exit 1
fi

# Which generated code the cases run and which generated functions the harnesses run, with the
# Miri table at the end of COVERAGE.md (coverage.sh). DIFF_COVERAGE=0 skips it.
if [ "${DIFF_COVERAGE:-1}" != 0 ]; then
  "$here/coverage.sh" "$work" "$rawmiri"
fi
rm -rf "$work" "$rawmiri"
