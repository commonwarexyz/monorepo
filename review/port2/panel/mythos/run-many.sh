#!/bin/bash
# run-many.sh OUT REPS VARIANT...: the spawn-then-await pattern on many drivers at once, interleaved.
set -euo pipefail
M=/workspace/review/port2/panel/mythos; OUT=$1; REPS=$2; shift 2
for rep in $(seq 1 "$REPS"); do for c in "8 8 40000" "8 32 10000" "4 4 40000" "2 2 40000"; do for v in "$@"; do
  echo "{\"variant\":\"$v\",\"case\":\"spawnmany $c\",\"res\":$(nice -n 10 taskset -c 20-31 timeout 120 "$M/bin/$v" spawnmany $c 2>/dev/null || echo null)}" >> "$OUT"
done; done; done; echo done
