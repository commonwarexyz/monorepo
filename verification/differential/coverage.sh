#!/usr/bin/env bash
# The coverage stage of the differential suite: which generated code the cases of run.sh's small
# inputs run (Commonware/Differential/Executed.lean), and which generated functions the
# harnesses run (coverage.lean, which writes COVERAGE.md). run.sh calls it last. A machine whose
# cycle skips it (run.sh with DIFF_COVERAGE=0) runs it apart, on a copy of the same tree.
# Usage: coverage.sh <work dir> [Miri table]
#   work dir: run.sh's small inputs: cases/, forward.txt, std.txt, join.txt, async.txt
#   Miri table: the table of raw/miri.py, which goes to the end of COVERAGE.md
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
lean="$here/../lean"
work="$1"
miri="${2:-}"
export PATH="$HOME/.elan/bin:$PATH"
# The command that runs lake. A machine that limits concurrent builds sets it to its wrapper.
export LAKE="${LAKE:-lake}"
read -r -a lake <<< "$LAKE"

# Which generated code the cases run: each harness again on the small inputs, with every
# generated function of its cone instrumented (Commonware/Differential/Executed.lean). The marks
# of a run go to exec-<harness>.trace, the distinct ones to exec-<harness>.marks, the arm counts
# to exec-<harness>.arms.
(cd "$lean" && "${lake[@]}" build Commonware.Differential.Executed >/dev/null)
# The copies of a large cone take the compiler longer than the default heartbeat limit.
executed() {
  printf 'import %s\nimport Commonware.Differential.Executed\nset_option maxHeartbeats 4000000\n#executed_run main [%s] "%s" "%s"\n' \
    "$2" "$3" "$work/exec-$1.arms" "$work/exec-$1.trace" > "$work/exec-$1.lean"
  (cd "$lean" && "${lake[@]}" env lean "$work/exec-$1.lean") > "$work/exec-$1.out" || {
    tail -20 "$work/exec-$1.out" >&2
    grep -v '^exec ' "$work/exec-$1.trace" 2>/dev/null | tail -20 >&2 || true
    echo "the $1 harness failed under the instrumented copies, inputs kept in $work" >&2
    exit 1
  }
  grep '^exec ' "$work/exec-$1.trace" | sort -u > "$work/exec-$1.marks" || true
  rm -f "$work/exec-$1.trace"
}
executed pure Commonware.Differential.PureMain "\"$work/cases\""
executed async Commonware.Differential.PureMain "\"async\", \"$work/async.txt\""
executed forward Commonware.Differential.Forward "\"$work/forward.txt\""
executed std Commonware.Differential.StdCollMain "\"$work/std.txt\""
executed join Commonware.Differential.JoinCollMain "\"$work/join.txt\""

# Which generated functions the harnesses run.
(cd "$lean" && "${lake[@]}" build Commonware.Proofs.Headlines Commonware.Differential.Async \
  Commonware.Differential.Forward \
  Commonware.Differential.Replay Commonware.Differential.StdColl Commonware.Differential.JoinColl \
  >/dev/null)
(cd "$lean" && EXEC_DIR="$work" COVERAGE_OUT="$here/COVERAGE.md" "${lake[@]}" env lean "$here/coverage.lean")
if [ -n "$miri" ]; then
  cat "$miri" >> "$here/COVERAGE.md"
fi
