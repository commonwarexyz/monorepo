#!/usr/bin/env bash
set -euo pipefail

perf_dir=$(cd -- "$(dirname -- "$0")" && pwd)
if (( $# < 3 )); then
    printf 'usage: %s MAIN_REV STACK_REV RUN_DIRECTORY [measure.py options]\n' "$0" >&2
    exit 2
fi
left=$1
right=$2
output=$(realpath -m -- "$3")
shift 3
mkdir -p -- "$output"
exec 9> "$perf_dir/pair.lock"
flock -n 9 || { echo 'a benchmark pair already owns the runner' >&2; exit 2; }
for phase in control ab; do
    [[ ! -e "$output/$phase" ]] || { echo "already exists: $output/$phase" >&2; exit 2; }
done

bash "$perf_dir/build-arm.sh" "$left" A bench > "$output/A.path" &
a_pid=$!
bash "$perf_dir/build-arm.sh" "$left" A2 bench > "$output/A2.path" &
a2_pid=$!
bash "$perf_dir/build-arm.sh" "$right" B bench > "$output/B.path" &
b_pid=$!
failed=0
for pid in "$a_pid" "$a2_pid" "$b_pid"; do
    wait "$pid" || failed=1
done
(( failed == 0 )) || { echo 'build failed; inspect build/*/*-build.log' >&2; exit 1; }

args=("$(cat "$output/A.path")" "$(cat "$output/A2.path")" "$(cat "$output/B.path")")
python3 "$perf_dir/measure.py" "${args[@]}" "$output/control" "$@" --phase control
python3 "$perf_dir/analyze.py" "$output/control" --csv "$output/control.csv" > "$output/control.md"
selected=$(python3 - "$output/control.csv" <<'PY'
import csv
from collections import defaultdict
import sys

cases = defaultdict(list)
with open(sys.argv[1]) as stream:
    for row in csv.DictReader(stream):
        cases[row["case"]].append(row["verdict"])
print(",".join(case for case, verdicts in cases.items()
               if all(verdict == "control accepted" for verdict in verdicts)))
PY
)
[[ -n "$selected" ]] || { echo 'no cases with accepted controls; inspect control.md' >&2; exit 1; }
python3 "$perf_dir/measure.py" "${args[@]}" "$output/ab" "$@" --phase ab --cases "$selected"
python3 "$perf_dir/analyze.py" "$output/control" "$output/ab" --csv "$output/ratios.csv" > "$output/summary.md"
cpus=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["options"]["cpus"])' "$output/ab/metadata.json")
if [[ "${PERF_PROFILE:-1}" != 0 ]]; then
    python3 "$perf_dir/profile-regressions.py" "$output/ratios.csv" "${args[0]}" "${args[2]}" \
        --cpus "$cpus" --tag "pair-$(basename -- "$output")" > "$output/profiles.log"
fi
