#!/usr/bin/env bash
# The refactor test: what a refactor of the Rust that keeps its pub API and documented
# behaviour costs the proofs, and whether it leaves every interface statement as it is. Each
# case has a directory verification/refactor/<case> with two patches:
#
#   rust.patch     the refactor of the Rust, with a line "# refactor: <what>" per refactor. It
#                  also changes verification/fields.toml when the refactor renames a field
#                  that the table lists (the proof-side names of struct fields)
#   repair.patch   the proof repair that makes the library build again after it
#
# For each case, run.sh copies the tree to a scratch directory and there:
#
#   1. builds the interface modules and writes the fingerprint of the interface statements
#      (#interface_fingerprint, lean/Commonware/Proofs/Interface/StatementGuard.lean)
#   2. applies rust.patch and extracts (no extraction when the patch changes no file), and
#      counts the lines of generated Lean that changed
#   3. applies repair.patch, writes the generated reports and builds the whole proof library
#   4. writes the fingerprint again: a statement whose line differs is an interface
#      statement that changed. The fingerprint reads what the interface guard reads. Its K
#      lines, statements kept apart from the guard, are counted apart, named in the result
#      and do not fail the run. The guard keeps none, so every line is an S line
#
# It appends one row per case to verification/refactor/RUNS.tsv, which the status page prints
# (lean/Commonware/Core/RefactorCost.lean): the result, the accepted interface statements that
# changed and the kept ones ("-" when the run stopped before the second fingerprint), the
# changed lines of verification/fields.toml, the changed lines (added and removed) and files of
# repair.patch, the changed lines of generated Lean, and the wall time.
#
# Usage, from anywhere in the repository:
#   verification/refactor/run.sh [case ...]        default: every case
#   verification/refactor/run.sh --selftest [name ...]
#                                                  the tests of this script (default: all): each
#                                                  directory tests/<name> is run as a case
#                                                  and must end with the status in
#                                                  tests/<name>/expect. RUNS.tsv is not written
# Exit status: 0 when every case built and changed no accepted interface statement, otherwise
# the status of the last case that did not:
#   3 rust.patch does not apply        6 the build after the repair failed
#   4 the extraction failed            7 an accepted interface statement changed
#   5 repair.patch does not apply      8 the tree before the refactor does not build
# With --selftest: 0 when every test ends with its expected status, 1 otherwise.
#
# HEAVY and LAKE name wrappers that throttle heavy commands (default: none, and lake). A
# case with a Rust change takes a full extraction and a rebuild of the proofs that read the
# generated code. The extractions of all cases share CARGO_TARGET_DIR (default: target/verification
# of this tree), so the dependencies of the crates are compiled once. A target directory serves
# one tree: cargo may keep there a driver built from the extractor of another tree. KEEP_FAILED
# names a directory where a case that fails leaves its scratch tree for the repair (default: none,
# the tree is removed).
set -u
root=$(git rev-parse --show-toplevel)
cd "$root"
HEAVY=${HEAVY:-}
LAKE=${LAKE:-lake}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target/verification}
here=verification/refactor
runs=$here/RUNS.tsv

selftest=0
comps=()
if [ "${1:-}" = "--selftest" ]; then
  selftest=1
  shift
  if [ $# -gt 0 ]; then
    for t in "$@"; do comps+=("tests/$t"); done
  else
    for d in $here/tests/*/; do comps+=("tests/$(basename "$d")"); done
  fi
else
  comps=("$@")
  if [ ${#comps[@]} -eq 0 ]; then
    for d in $here/*/; do
      [ "$(basename "$d")" = tests ] || comps+=("$(basename "$d")")
    done
  fi
fi

# The proofs a run was made on: a digest of every Lean file under Proofs, 12 hex digits.
base=$(find verification/lean/Commonware/Proofs -name '*.lean' | LC_ALL=C sort | xargs cat \
  | sha256sum | cut -c1-12)

# Writes the fingerprint of the interface statements of the tree in the current directory
# (verification/lean) to file $1.
fingerprint() {
  local src=.refactor-fingerprint.lean f m
  {
    for f in Commonware/Proofs/Interface/*.lean; do
      m=${f%.lean}
      echo "import ${m//\//.}"
    done
    echo "#interface_fingerprint \"$1\""
  } > "$src"
  $LAKE env lean "$src"
}

# The statements whose line differs between the two fingerprints of scratch directory $1, of
# the kinds in $2 (S accepted, K kept for now; default both), one per line.
statements_changed() {
  diff "$1/before.tsv" "$1/after.tsv" | awk -F'\t' -v k="${2:-SK}" \
    '/^[<>] / { kind = substr($1, 3); if (index(k, kind)) print $2 }' | LC_ALL=C sort -u
}

# Runs component $1 in scratch directory $2. Its exit status is the status above.
run_one() {
  local dir=$root/$here/$1 scratch=$2 mods
  git worktree add --detach "$scratch/tree" HEAD > /dev/null 2>&1 || return 8
  rm -rf "$scratch/tree/verification"
  tar cf - --exclude=./verification/lean/.lake --exclude=target ./verification ./Cargo.toml \
    | (cd "$scratch/tree" && tar xf -)
  git diff HEAD --binary -- . ':!verification' | (cd "$scratch/tree" && git apply --allow-empty)
  cp -a --reflink=auto verification/lean/.lake "$scratch/tree/verification/lean/.lake"
  (
    cd "$scratch/tree/verification/lean"
    mods=$(ls Commonware/Proofs/Interface/*.lean | sed -e 's|/|.|g' -e 's|\.lean$||')

    # 1. The statements before the refactor.
    { $LAKE build $mods && fingerprint "$scratch/before.tsv"; } > "$scratch/before.log" 2>&1 \
      || exit 8

    # 2. The refactor of the Rust. git apply decides what the patch changes, in any header
    # style: a patch that changes no file (comments only) skips the extraction. The changed
    # lines of generated Lean are counted against a copy taken before the extraction.
    cd "$scratch/tree"
    changed=$(git apply --numstat --allow-empty "$dir/rust.patch") || exit 3
    echo 0 > "$scratch/generated.n"
    if [ -n "$changed" ]; then
      git apply "$dir/rust.patch" || exit 3
      gen=verification/lean/Commonware/Extracted
      cp -a --reflink=auto "$gen" "$scratch/extracted.before"
      $HEAVY verification/extractor/extract.sh > "$scratch/extract.log" 2>&1 || exit 4
      git diff --no-index --numstat "$scratch/extracted.before" "$gen" \
        | awk '{ n += $1 + $2 } END { print n + 0 }' > "$scratch/generated.n"
      rm -rf "$scratch/extracted.before"
    fi

    # 3. The repair, the generated reports (they follow the generated code, and the build
    # compares them: written in the order of lean/reports.sh), the whole proof library.
    if [ -s "$dir/repair.patch" ]; then git apply "$dir/repair.patch" || exit 5; fi
    cd verification/lean
    {
      $LAKE build $mods Commonware.Proofs.Headlines Commonware.Proofs.BundleRegistry
      COMMONWARE_WRITE_REPORTS=1 $LAKE env lean Commonware/Proofs/BundleRegistry.lean
      $LAKE build Commonware.Proofs.BundleRegistry
      COMMONWARE_WRITE_REPORTS=1 $LAKE env lean Commonware/Proofs/Headlines.lean
    } > "$scratch/reports.log" 2>&1
    $LAKE build $mods Commonware.Proofs.Headlines Commonware.Proofs.BundleRegistry \
      > "$scratch/build.log" 2>&1 || exit 6

    # 4. The statements after the repair. Only an accepted statement that changed fails.
    fingerprint "$scratch/after.tsv" >> "$scratch/build.log" 2>&1 || exit 6
    [ -z "$(statements_changed "$scratch" S)" ] || exit 7
  )
}

worst=0
failed=0
for c in "${comps[@]}"; do
  [ -f "$here/$c/rust.patch" ] || { echo "no $here/$c/rust.patch" >&2; exit 2; }
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/refactor-${c//\//-}.XXXX")
  start=$(date -u +%s)
  run_one "$c" "$scratch"
  rc=$?
  seen=$(grep -o -m1 '[0-9]* statements, [0-9]* kept for now, [0-9]* constants read' \
    "$scratch/before.log" 2> /dev/null)
  kept=
  if [ -f "$scratch/after.tsv" ]; then kept=$(statements_changed "$scratch" K); fi
  case $rc in
    0)
      result="green, no accepted interface statement changed ($seen)"
      if [ -n "$kept" ]; then
        result="$result; $(echo "$kept" | grep -c .) kept for now changed: $(echo $kept | cut -c1-400)"
      fi ;;
    3) result="rust.patch does not apply" ;;
    4) result="extraction failed: $(grep -m1 -E '^error' "$scratch/extract.log" | cut -c1-160)" ;;
    5) result="repair.patch does not apply" ;;
    6) result="build failed: $(grep -m1 -E '^error' "$scratch/build.log" | cut -c1-120)" ;;
    7)
      changed=$(statements_changed "$scratch" S)
      result="INTERFACE CHANGED, $(echo "$changed" | grep -c .) accepted statements differ"
      result="$result ($seen): $(echo $changed | cut -c1-400)"
      if [ -n "$kept" ]; then
        result="$result; $(echo "$kept" | grep -c .) kept for now changed too"
      fi ;;
    *) result="the tree before the refactor does not build: $(grep -m1 -E '^error' \
      "$scratch/before.log" | cut -c1-120)" ;;
  esac
  secs=$(( $(date -u +%s) - start ))
  # What the run measured: the accepted and the kept interface statements whose fingerprint
  # changed, the changed lines of the field table, the changed lines (added and removed) and
  # files of the repair, the changed lines of generated Lean.
  accepted=- kcount=-
  if [ -f "$scratch/after.tsv" ]; then
    accepted=$(statements_changed "$scratch" S | grep -c .)
    kcount=$(echo -n "$kept" | grep -c .)
  fi
  tlines=$(git apply --numstat "$here/$c/rust.patch" 2> /dev/null \
    | awk '$3 == "verification/fields.toml" { n += $1 + $2 } END { print n + 0 }')
  rlines=0 rfiles=0
  if [ -s "$here/$c/repair.patch" ]; then
    read -r rlines rfiles < <(git apply --numstat "$here/$c/repair.patch" \
      | awk '{ n += $1 + $2; f++ } END { print n + 0, f + 0 }')
  fi
  gen=$(cat "$scratch/generated.n" 2> /dev/null || echo -)
  if [ $selftest -eq 1 ]; then
    want=$(cat "$here/$c/expect")
    if [ "$rc" = "$want" ]; then echo "PASS $c: status $rc, $result"
    else echo "FAIL $c: status $rc, expected $want: $result"; failed=1; fi
  else
    [ -f "$runs" ] || printf '# %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' case date proofs \
      result 'accepted statements changed' 'kept statements changed' 'table lines' \
      'repair lines' 'repair files' 'generated lines' 'wall seconds' > "$runs"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$(date -u +%Y-%m-%dT%H:%MZ)" \
      "$base" "$result" "$accepted" "$kcount" "$tlines" "$rlines" "$rfiles" "$gen" "$secs" >> "$runs"
    echo "$c: $result; accepted statements changed $accepted, kept $kcount, table $tlines" \
      "lines, repair $rlines lines in $rfiles files, generated $gen lines (logs in $scratch)"
    [ $rc -eq 0 ] || worst=$rc
  fi
  rm -rf "$scratch/tree/target"
  # A case that failed keeps its tree for the repair when KEEP_FAILED names a directory: the
  # refactored Rust, its generated Lean, the repair as far as it applied, and the build.
  if [ $rc -ne 0 ] && [ -n "${KEEP_FAILED:-}" ] && [ -d "$scratch/tree" ]; then
    mkdir -p "$KEEP_FAILED"
    git worktree move "$scratch/tree" "$KEEP_FAILED/$(basename "$scratch")" \
      && echo "$c: tree kept in $KEEP_FAILED/$(basename "$scratch")"
  else
    git worktree remove --force "$scratch/tree" 2> /dev/null
  fi
done
if [ $selftest -eq 1 ]; then exit $failed; fi
exit $worst
