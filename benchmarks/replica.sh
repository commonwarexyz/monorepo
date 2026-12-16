#!/usr/bin/env bash
set -euo pipefail
cd "$HOME/bench"
ulimit -s 65536
export RAYON_NUM_THREADS=8 LC_ALL=C
exec 9>measure.lock
flock -n 9 || exit 1
mkdir -p out/repeats
for n in 2 3;do
  for task in mlkem aes; do
    name="out/repeats/${task}-$n.json"
    [[ -s $name ]] && continue
    echo "$(date -u +%FT%TZ) start $task $n"
    taskset -c 0 builds/release/bench_$task > "$name.tmp"
    mv "$name.tmp" "$name"
  done
done
echo "$(date -u +%FT%TZ) done controls"
