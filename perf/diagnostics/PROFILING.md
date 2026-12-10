# Userspace leaf sampling for the exact benchmark binaries

`profile.py` runs the existing executables with identical arguments and affinity. It loads `sample-preload.c` in the sampled runs and alternates the order of the revisions and the paired plain/sampled controls. It captures the benchmark's own metric and the process wall, user and system times. It resolves symbols after all timed processes exit.

```bash
cd /workspace
python3 -B perf/diagnostics/profile.py \
  --bin perf/frozen-micro/A-7d01f03b8f3859e2a17ac214a5a1aa7f460c2b85/target/release/perf-micro \
  --bin perf/frozen-micro/B-3f287b97a39f13f99e1389ad46f2a239439f6b38/target/release/perf-micro \
  --cpu 20-31 --symbol-cpu 0-7 --period-us 20000 --rounds 5 \
  --out perf/diagnostics/profile-foreign-wake -- foreign_wake_64
```

Each sampled run records raw binary PC samples by TID, pthread names at clean exit, executable ELF ranges and each module's load bias. The symbolizer subtracts that per-process load bias before calling `addr2line`. It keeps counts by main, named io_uring pool worker, and other thread, and retains unresolved PCs separately. To re-symbolize one run, pass its file prefix to `python3 -B perf/diagnostics/symbolize.py`.

The preload uses a separate CPU-time timer for main and each pthread it wraps. Targeted `SIGEV_THREAD_ID` delivery makes each timer interrupt its own thread. Timer overruns are recorded independently of leaf counts. The benchmark's main thread may be its runtime worker, as it is in the one-thread microbenchmarks. The main group still contains harness code. Unnamed helper threads and any startup-only threads may be reported as other. The collector resolves modules present at startup and reports PCs from unmapped modules as unresolved. It assumes the benchmark does not replace the `SIGPROF` handler. The handler writes one 16-byte record per sample and preserves `errno`.

The captured PC describes where userspace was interrupted or resumes from a syscall. Counts describe CPU-time samples, including return sites for syscalls. They give no kernel stack, PMU count, blocking latency or wall-time attribution. Sampler results are separate from formal benchmark timing. Compare sampled and plain controls before interpreting a profile of a latency-sensitive workload. Delivery of the signal can alter syscall retry behavior and scheduling in the benchmark.

For the stock storage binary, set `--stock-direction read` or `--stock-direction write` before the command separator. The profile runner preserves that lane's operation count and p99 and reports reciprocal throughput in ns/op. A standalone `{work}` argument expands to the isolated work directory for that process, such as `--root '{work}'`.

Run `python3 -B perf/diagnostics/summarize-pair.py <profile-directory>` to pool the captured PCs and calculate per-million-operation symbol deltas by thread role. Process user and system ns/operation come from resource accounting of the full process, including setup and teardown. Leaf counts are normalized by the benchmark's own number of operations. A low-count delta is descriptive.

## Validation

The two-thread PIE probe resolved 44 of 44 PCs, with 22 in `main_hot` and 22 in `worker_hot` on the named pool thread. Both threads reported zero timer overruns.

Five alternating plain/sampled pairs per revision ran the exact frozen `foreign_wake_64` executables on CPUs 20–31 at a 20 ms CPU timer period. The baseline resolved 140 of 140 leaf PCs (71 main, 69 helper). The tip resolved 146 of 146 (73 main, 73 helper). Both reported zero overruns. The paired median sampled change in the benchmark's own ns/op was −1.81% for the baseline and +2.78% for the tip. The opposite directions make these samples unsuitable for estimating the formal A/B timing difference. The validation used the prior subprocess wait, which quantized the wrapper's wall times. These figures use the benchmark's internal timing. The runner now uses a pidfd when available to avoid that wait granularity.

The captured baseline and tip build hashes match the original microbenchmark executables. See [paired results](profile-foreign-wake.summary.json), [raw runner log](profile-foreign-wake.log), and [PIE probe log](profile-pie-validation.log).
