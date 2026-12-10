#!/bin/bash
# run5.sh OUT REPS VARIANT...: spawn placement cases, interleaved, with the syscall interposer.
set -euo pipefail
M=/workspace/review/port2/panel/mythos; OUT=$1; REPS=$2; shift 2
SYSC=/workspace/perf/opt2/mythos/tools/sysc.so
CASES=("spawn17 8 20000" "spawn17 4 20000" "spawn17 8 5000 17 20000" "spawn17 8 2000 17 100000" "skewed 8 20000 108" "skewed 4 20000 108" "spawn17 8 60000 1")
for rep in $(seq 1 "$REPS"); do
  for c in "${CASES[@]}"; do
    for v in "$@"; do
      tmp=$(mktemp)
      res=$(SYSC_OUT=$tmp LD_PRELOAD=$SYSC nice -n 10 taskset -c 20-31 timeout 120 "$M/bin/$v" $c 2>/dev/null || echo '{"failed":true}')
      sysc=$(cat "$tmp" 2>/dev/null || true); rm -f "$tmp"
      echo "{\"variant\":\"$v\",\"case\":\"$c\",\"rep\":$rep,\"res\":$res,\"sysc\":${sysc:-null}}" >> "$OUT"
    done
  done
done
echo done
