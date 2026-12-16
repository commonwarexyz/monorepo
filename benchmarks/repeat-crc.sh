#!/usr/bin/env bash
set -euo pipefail
cd "${BENCH_ROOT:-$HOME/bench}"
mkdir -p out/repeats
exec 9>measure.lock
flock -n 9 || exit 1
for cpu in 2 4 7 9;do
  file="out/repeats/crc-$cpu.csv"
  taskset -c "$cpu" builds/release/crc_bench >"$file.tmp" 2>"$file.log"
  test "$(wc -l < "$file.tmp")" = 265
  mv "$file.tmp" "$file"
done
