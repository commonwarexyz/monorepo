# Reproduce an A/B pair

Run from this scratch directory on the same type of runner, with other builds and workloads stopped. Use a new output directory for each pair.

```sh
cd /workspace/perf
bash run-pair.sh 7d01f03b8 3f287b97a39f /workspace/perf/rerun-01
```

`build-arm.sh` builds A, a second copy of A, and B in independent Git archives and Cargo target directories. It requires installed Rust 1.100.1 and a populated Cargo cache. Set `PERF_TOOLCHAIN` if that exact release is installed under a rustup alias other than `stable`, and `PERF_BUILD_JOBS` to set each build's parallelism. The wrapper disables compiler caches. No tracked files are changed.

The runner executes A/A and then runs A/B for cases with accepted controls. `control.md` lists any excluded case. Investigate and repeat its control with a corrected measurement before comparing it. `summary.md` and `ratios.csv` contain the final result. `control/` and `ab/` retain all first-attempt stdout, stderr, samples, executable hashes and CPU accounting. The runner profiles every case labeled slower using the recorded CPU set. Set `PERF_PROFILE=0` when reproducing timings only. Diagnostic outputs will be under `diagnostics/pair-<output-name>-<case>/`.

The default uses CPUs 20–31 and 12 process pairs in each phase. Set `--cpus` for a different fixed CPU set. Run only the owner-port microbenchmarks with `--suite micro`, the pressure and scheduler workloads with `--suite pressure`, or the stock storage cases with `--suite storage`. `--cases` accepts a comma-separated subset, and `measure.py --list` provides the case names given the built paths. Run the same mask, worker counts, filesystem and sample settings for the control and comparison. Sufficient free local storage and a descriptor limit over 16,000 are needed for the full matrix.

The pressure storage benchmark uses each process's `BENCH_DIR`. The stock storage benchmark uses the same parent through its `--root` argument. To compare on a different device, place the new output directory on that device and record the mount. Results and OS snapshots are small. Per-process work files are removed after the process exits.

Where process-scoped hardware counters are available, add `--perf-stat` to either the pair wrapper or `measure.py`. Both arms collect grouped cycles and instructions on the child process and its threads, including startup and teardown. The analyzer adds instructions/op and cycles/op to the timing table. Each attempt retains the raw counter file. Multiplexed or missing counts mark the observation invalid. Select `--perf-stat=A2 --phase=control --alternate-order` on `measure.py` to quantify instrumentation overhead with the same build on both sides and counters on the second arm.

On the native-futex runner, the counted A/A arm measured 4.27 times the parked-wake latency of the plain arm. Use plain runs for parked-wake timing and separate runs for its counters. [Counting overhead](prof/COUNTING-OVERHEAD.md)

To check the wait and profiling capabilities of a new runner:

```sh
bash diagnostics/run.sh
```
