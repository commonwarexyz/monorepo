# Follow-up campaign

The first three questions use the existing port2 benchmark binaries and the fixed D-arm revisions from `../build-provenance.json`. The runner compares each candidate with K/K2 from fresh matched randomized process blocks on CPUs 16–31. Timings use no perf events. The 2,000-arrival, 1 μs codec cell uses 16 measured blocks at each width, as do yield and self-wake. Other Q1/Q2 cells use 10 measured blocks with two additional blocks for a wide or shifted calibration. The first process per cell and arm is a warmup.

Run from `/workspace/perf/port2` when the machine is quiet.

```sh
./run-follow-up.sh R5
python3 r5-focus.py
```

The timing runner resumes only with the same archive, binary and tool hashes. The complete ratio and secondary tables are `summary.md`, `ratios.csv`, `secondary.csv` and `decision-tables.md`. Each Q2 p99 interval uses the p99-specific K/K2 floor even where wall time per operation is the primary measurement. The arm subsets differ by question and are recorded for every cell in `metadata.json`.

## Ping4 follow-up

The earlier binaries and samples remain intact. `ping4-v2/harness/` has a pressure fixture that adds sampled worker and CPU locations to the original protocol and adds a version that starts the four client lanes on distinct pool workers and runs continuously over a common warmup and measurement clock. No runtime changes or private runtime APIs are needed. This is four ordinary pool pairs at both widths. The startup rendezvous happens before timing and records the lane's first poll worker. There is no end-of-warmup root gate that wakes and requeues all four clients.

```sh
case_dir=$PWD/R5/ping4-v2
PERF_BUILD_ROOT="$case_dir/build" PERF_HARNESS_DIR="$case_dir/harness" \
  PERF_ARMS_FILE="$case_dir/arms.tsv" PERF_PRESSURE_ONLY=1 \
  taskset -c 0-31 ./build.sh
python3 verify-follow-up.py --arms "$case_dir/arms.tsv" --harness "$case_dir/harness" \
  --build "$case_dir/build" --output "$case_dir/build-provenance.json" --new-case ping4-v2
taskset -c 16-31 python3 ping4-trace.py
./run-follow-up.sh R5-ping4-v2
```

`historical-controls.csv` extracts the uninstrumented K/K2 processes from R1–R3 and the independent R3 four-worker recheck. The diagnostic fixture samples each endpoint once every 2,048 operations. `trace/samples.jsonl` retains the paired original-protocol runs with those samples. The v2 comparison has separate provenance and calibration.
