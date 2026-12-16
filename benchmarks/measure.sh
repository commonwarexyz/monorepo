#!/usr/bin/env bash
set -euo pipefail
work=$(realpath "${BENCH_ROOT:-$HOME/bench}")
cd "$work"
exec 9>"$work/measure.lock"
flock -n 9 || exit 1
tune=${TUNE:-portable}
B="$work/builds/release"
dest="$work/out"
if [[ $tune == native ]]; then B="$work/native/release"; dest="$dest/native";fi
mkdir -p "$dest"
ulimit -s 65536
export RAYON_NUM_THREADS=8 LC_ALL=C
if [[ $(uname -m) == aarch64 ]]; then machine=c8g;else machine=c8a;fi
run() {
  local name=$1 cpus=$2
  shift 2
  if [[ -n ${ONLY:-} && ! "$name" =~ $ONLY ]];then return 0;fi
  if [[ -s "$dest/$name" ]];then return 0;fi
  echo "$(date -u +%FT%TZ) start $tune $name on $cpus"
  if taskset -c "$cpus" "$@" >"$dest/$name.tmp" 2>"$dest/$name.log" && test -s "$dest/$name.tmp";then
    mv "$dest/$name.tmp" "$dest/$name"
    if [[ ! -s "$dest/$name.log" ]];then rm "$dest/$name.log";fi
    echo "$(date -u +%FT%TZ) done $name"
  else
    tail -c 1200 "$dest/$name.log"
    echo "$(date -u +%FT%TZ) FAILED $name"
    fail=1
  fi
}
fail=0
if [[ -z ${ONLY:-} && ! -s "$dest/verify.txt" ]];then taskset -c 0 "$B/sha512_bench" verify >"$dest/verify.txt" 2>&1;fi
run mldsa.json 0 "$B/bench_mldsa"
run mlkem.json 0 "$B/bench_mlkem"
run fndsa_rust.json 0 "$B/bench_fndsa"
if [[ $tune == portable ]];then run fndsa_pqclean.jsonl 0 "$work/bench_pqclean_falcon";fi
run aes_rust.json 0 "$B/bench_aes"
if [[ $tune == portable ]];then run aes_openssl.json 0 "$work/bench_openssl_aes";fi
run keccak.json 0 "$B/keccak_bench"
if [[ $tune == portable ]];then run keccak_openssl.jsonl 0 "$work/bench_openssl_keccak";fi
run faest_cw.json 0 "$B/bench_faest"
if [[ $tune == portable ]];then
  run faest_opt.jsonl 0 "$work/bench_faest_opt"
  run faest_ref.jsonl 0 "$work/bench_faest_ref"
fi
run wotsc.json 0 "$B/bench_wotsc"
run b3_single.json 0 "$B/b3_bench" single
run b3_parallel.json 0-7 "$B/b3_bench" parallel
for n in 256 512 3;do
 run "sha${n}_single.json" 0 "$B/sha${n}_bench" single 6 75
 run "sha${n}_parallel.json" 0-7 "$B/sha${n}_bench" parallel 6 75
done
for cpu in 2 4 7 9;do run "suite-$machine-$cpu.csv" "$cpu" "$B/crc_bench";done
run stream.jsonl 0 "$B/stream_bench"
run slhdsa_rust.json 0 "$B/bench_slhdsa"
if [[ $tune == portable ]];then
  run slhdsa_pqclean.jsonl 0 "$work/bench_pqclean_slh"
  for i in 2 3; do run "b3_parallel_$i.json" 0-7 "$B/b3_bench" parallel;done
fi
echo "$(date -u +%FT%TZ) Complete, failures=$fail"
exit "$fail"
