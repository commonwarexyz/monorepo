#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")"
here=$PWD
round=$1
shift
export LC_ALL=C
unset LD_PRELOAD
case "$round" in
    R5|R6|R8) out="$here/$round" ;;
    R5-ping4-v2) out="$here/R5/ping4-v2" ;;
    R6-supplement) out="$here/R6/supplement" ;;
    R7-Q[234]) out="$here/R7/${round#R7-}" ;;
    *) printf 'Unknown follow-up %s\n' "$round" >&2; exit 2 ;;
esac
mkdir -p -- "$out"
prefix=()
if [[ "$round" == R5-ping4-v2 || "$round" == R6-supplement ]]; then
    prefix=(--build-dir "$out/build" --provenance "$out/build-provenance.json")
elif [[ "$round" == R7-Q[234] ]]; then
    prefix=(--build-dir "$here/R7/build" --provenance "$here/R7/build-provenance.json" --blocks 12 --extra-blocks 6)
elif [[ "$round" == R8 ]]; then
    prefix=(--build-dir "$here/R7/build" --provenance "$here/R7/build-provenance.json")
elif [[ "$round" == R6 ]]; then
    prefix=(--provenance "$out/build-provenance.json")
fi
printf '[%(%FT%TZ)T] Starting %s\n' -1 "$round" | tee -a "$out/progress.log"
taskset -c 16-31 python3 "$here/campaign.py" "$round" "${prefix[@]}" "$@" | tee -a "$out/progress.log"
for arg in "$@"; do
    [[ "$arg" != --plan ]] || exit 0
done
taskset -c 0-7 python3 "$here/report.py" "$round" | tee -a "$out/progress.log"
