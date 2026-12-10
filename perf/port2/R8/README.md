# R8 — Jittered offload attribution

[Findings](findings.md) summarizes the timed attribution and scratch traces.

The timing run uses the exact [R7 build provenance](../R7/build-provenance.json) and eight unchanged release executables. It interleaves K, K2, P, X5, t1-noc, t1, S2 and x7c at each of 2, 4 and 8 workers. There is one discarded block and 18 measured blocks per width, for 456 serialized process invocations pinned to CPUs 16–31. The harness draws each background spin from 0.5–5 ms, with two spins per leader loop and a 6 ms sleep. Two native hash threads serve one codec task. At 1,000 arrivals per second, the measured phase has 1,500 jobs per process. Its primary result is p99 from native job completion to the codec's await resume.

[summary.md](summary.md), [ratios.csv](ratios.csv) and [secondary.csv](secondary.csv) contain paired comparisons, latency quantiles, CPU and switches per job. The 95% intervals bootstrap matched process blocks. The control is the independent K2 build paired against K, with a minimum floor of 1%. A verdict outside the floor requires the entire interval to clear it. [samples.jsonl](samples.jsonl) and the raw directory retain all invocations.

The exact intervention for old T is X5/K. t1/t1-noc checks the incremental busy-share commit on the revised paced base. x7c/K checks the re-timed, deadline-capped service-turn change by itself. S2 combines the X2 scheduler and busy-share revert with the same service-turn changes, and has no T. P is the owner's original candidate.

## Scratch traces

The tracer builds K and t1-noc from fresh archives with a separate copy of the R7 pressure harness. It records runtime and benchmark events into per-thread buffers, writing after thread exit. All scratch builds and trace runs are on CPUs 0–15 after the plain timing finishes. These runs can reveal where a job waited. They are excluded from the paired-bootstrap comparison and are sensitive to hook overhead and CPU placement.

Each arrival, dispatch, completion and resume has a phase and sequence ID. A resume identifies the codec poll by its task address and worker. The fixture has multiple rotating background leaders with no job-to-leader mapping. The trace records exact dispatch, preceding codec poll and resume workers, and lists all background leader spins in progress when the native reply was produced. A global queue entry belongs to a codec runnable. Multiple jobs can share one take or resume in a poll already running at completion. Full queue residence uses insertion and removal under the global lock. The job's overlap with that interval measures queue wait after completion. The trace tracks subsequent local waiting separately and labels extraction by the actual forced or empty-mirror branch, with separate markers for an idle claim and a successful native futex wake on the taking worker's turn.

The scratch [event hooks](trace/instrument.py), [buffer implementation](trace/trace.rs), [per-job join](trace/analyze-trace.py) and per-process logs can be used to reproduce or audit the trace. The output is [trace-summary.md](trace/trace-summary.md) and [jobs.csv](trace/jobs.csv).

Run in a quiet environment from /workspace/perf/port2. Each trace binary has its own fresh archive and target. The build script preserves SHA and toolchain records and removes the targets after copying the binaries. The timing driver can resume an interrupted round with the same metadata.

```sh
./run-follow-up.sh R8
cd R8/trace
taskset -c 0-15 ./build-trace.sh K t1-noc
./run-trace.sh 3
taskset -c 0-15 python3 analyze-trace.py
```
