# R7 — Global queue pacing and re-timed service turns

The campaign uses fresh source archives and release executables from `arms.tsv`. Every arm gets the same micro harness and the same pressure harness with [seven seeded jittered workloads](harness/pressure/README.md#jittered-cases). `build-provenance.json` verifies the archive commits, trees, harness, lock and executable hashes. K and K2 are independent builds with matching `.text` sections.

| Question | Scope | Initial process count | Estimated measurement time |
| --- | --- | ---: | ---: |
| Q1 | Yield and self-wake hardware counters, eleven arms, ten runs | 220 | 2 min |
| Q2 | Global queue pacing, 26 cells, nine arms | 3,042 | 85–95 min |
| Q3 | Re-timing deadline-capped batches, 20 cells, four arms | 1,040 | 26–32 min |
| Q4 | Jittered offload, two cells, six arms | 156 | 5 min |

Build time is about eight minutes. The timing cells use one discarded warmup per arm, then 12 measured blocks. The runner adds six blocks when the initial K/K2 floor exceeds 10%, the control appears shifted or validity is too low. All timed runs are serialized and pinned to CPUs 16–31, with no hardware counters. The Q1 counter runs are separate from timed runs. For Q2 yield the analysis divides the harness's elapsed nanoseconds by the exact operation count to preserve sub-nanosecond differences.

The Q2 contrasts pair t1 with X3c, t1-noc with t1, t2-noc with S2, and t2 with t2-noc. S2 is the exact parent of t2-noc, so their paired ratio measures T on the same S, cap and re-timing code. In Q3, x7c/X7b isolates re-timing on K. Q4 compares policy combinations with jittered load.

## Rerun

Run from `/workspace/perf/port2` while the machine is quiet. Both build lanes archive and smoke their assigned arms and remove their temporary targets.

```sh
export PERF_ARMS_FILE="$PWD/R7/arms.tsv" PERF_HARNESS_DIR="$PWD/R7/harness"
export PERF_BUILD_ROOT="$PWD/R7/build" PERF_BUILD_JOBS=15
taskset -c 0-15 ./build.sh K P X3 X5 x7c t1 t2 &
lane1=$!
taskset -c 16-31 ./build.sh K2 X2 X3c X7b t1-noc t2-noc S2 &
lane2=$!
wait "$lane1" && wait "$lane2"
python3 verify-follow-up.py --arms R7/arms.tsv --harness R7/harness --build R7/build \
  --output R7/build-provenance.json --new-case timerlat-j-p10
taskset -c 16-31 python3 -u r7-counts.py
./run-follow-up.sh R7-Q2
./run-follow-up.sh R7-Q3
./run-follow-up.sh R7-Q4
```

Each question's directory holds its summary, raw samples and exact source and executable identities. Q1 has `counters.csv`, and Q2–Q4 have `ratios.csv` and `secondary.csv`.
