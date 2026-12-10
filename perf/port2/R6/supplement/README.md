# Sleeper periods and placement-controlled ping

The supplement uses the same six R6 source commits. The pressure harness is the R5 ping4-v2 harness with the requested timer sleep exposed as a parameter for two additional cases. The three timer cells each use four workers, eight self-requeuing load tasks and 10 μs load polls. Each timer result reports p99 lateness beyond the requested sleep. Retiming the original 1,000 μs period under the same executable gives the 750 and 1,250 μs measurements a common reference. The ping cases use four fixed channel pairs on four and eight workers and report nanoseconds per round trip across the four concurrent lanes.

Build from `/workspace/perf/port2`. Each arm uses a fresh archive and target. The build keeps the pressure executable and removes the target artifacts.

```sh
export PERF_ARMS_FILE="$PWD/R6/arms.tsv"
export PERF_HARNESS_DIR="$PWD/R6/supplement/harness"
export PERF_BUILD_ROOT="$PWD/R6/supplement/build"
export PERF_PRESSURE_ONLY=1 PERF_BUILD_JOBS=15
taskset -c 0-15 ./build.sh K X7 X7b &
lane1=$!
taskset -c 16-31 ./build.sh K2 X3c X8b &
lane2=$!
wait "$lane1" && wait "$lane2"
python3 verify-follow-up.py --arms "$PERF_ARMS_FILE" --harness "$PERF_HARNESS_DIR" \
  --build "$PERF_BUILD_ROOT" --output R6/supplement/build-provenance.json --new-case ping4-v2
```

Run on an otherwise quiet host. The campaign measures on CPUs 16–31 without hardware counters and calibrates the floor with independent K/K2 executables in each randomized block.

```sh
./run-follow-up.sh R6-supplement
```
