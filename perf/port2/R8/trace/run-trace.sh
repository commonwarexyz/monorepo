#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
here=$PWD
if [[ $(taskset -pc "$$") != *": 0-15" ]]; then
    exec taskset -c 0-15 "$0" "$@"
fi
runs=${1:-3}
for run in $(seq "$runs"); do
    if (( run % 2 )); then arms=(K t1-noc); else arms=(t1-noc K); fi
    for workers in 2 4 8; do
        for arm in "${arms[@]}"; do
            work="$here/raw/$arm/$workers/$run"
            mkdir -p -- "$work"
            if [[ -e "$work/status" ]]; then continue; fi
            (
                cd -- "$work"
                export PERF_TRACE_DIR="$work" BENCH_DIR="$work" TMPDIR="$work" LC_ALL=C
                unset LD_PRELOAD
                timeout --kill-after=5 60 "$here/$arm/perf-pressure" offload-burst-j --workers "$workers"
            ) > "$work/fixture.json" 2> "$work/stderr"
            printf '0\n' > "$work/status"
        done
    done
done
