# Deadline-capped service turns

R6 uses the post-liveness-fix candidate branches. X7b is X7 with the deadline cap. X8b adds time-paced scheduling batches and the deadline cap to X3c. The cap estimates how many polls fit before the worker's cached next sleep or I/O deadline using the last timed, full polling batch. Opus gated each tip in a fresh archive. X7b passed 1,648 native runtime tests and X8b passed 1,665, with nine skipped on each. See `/workspace/review/port2/cand/ARMS.md` for the gate evidence and the original phase-lock diagnosis.

The round runs timer lateness at 10, 30 and 100 μs polls, echo under saturation, and foreign17 at 2, 4 and 8 workers. It uses the frozen R1–R5 harness, the K/K2 cloned-source control, CPUs 16–31, and no hardware counters. Each cell starts with 10 measured blocks after warmup. The runner adds two when calibration is unusually wide or shifted or validity is too low.

Run from `/workspace/perf/port2` with the machine otherwise quiet.

```sh
PERF_ARMS_FILE="$PWD/R6/arms.tsv" taskset -c 0-31 ./build.sh X7b X8b
python3 verify-follow-up.py --arms R6/arms.tsv --harness harness --build build \
  --output R6/build-provenance.json
./run-follow-up.sh R6
```

The timing evidence is in `summary.md`, `ratios.csv`, `secondary.csv` and `samples.jsonl`. X7b/X7 isolates the deadline cap on K. X8b/X3c measures both the revised service turn and its cap on the time-paced, busy-share scheduler.

The [supplement](supplement/findings.md) covers additional sleeper periods and the placement-controlled ping4 fixture. Its [rerun commands](supplement/README.md) use the same six source commits and a separate set of executables.
