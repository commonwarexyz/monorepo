#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
export LC_ALL=C
unset LD_PRELOAD
if (( $# )); then rounds=("$@"); else rounds=(R1 R2 R3 R4); fi
for round in "${rounds[@]}"; do
    case "$round" in R1|R2|R3|R4) ;; *) printf 'Unknown round %s\n' "$round" >&2; exit 2 ;; esac
    mkdir -p -- "$here/$round"
    printf '[%(%FT%TZ)T] Starting %s\n' -1 "$round" | tee -a "$here/$round/progress.log"
    taskset -c 16-31 python3 "$here/campaign.py" "$round" | tee -a "$here/$round/progress.log"
    taskset -c 0-7 python3 "$here/report.py" "$round" | tee -a "$here/$round/progress.log"
done
