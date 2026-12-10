# io_uring stack performance

A is `7d01f03b8f3859e2a17ac214a5a1aa7f460c2b85`, the stack's base including #5880. B is `3f287b97a39f13f99e1389ad46f2a239439f6b38` (`tonvnokn`, #5961), the last production change. The next PR changes tests only. A2 is a second, independently compiled archive of A. The measurement left all PR branches and workspaces untouched.

Across 26 workloads and 32 reported metrics, no confidence interval cleared its A/A noise floor in either direction. Both arms completed all 8,000-idle-connection and 4,096-timeout runs without stalls. The native idle-thread wake comparison remains unmeasured because the runner denies its wait syscall.

## Method

- Compiled the two public-API scratch binaries and the repository's stock storage binary from independent Git archives and target directories. All binaries used Rust 1.100.1 (`20ddd0171`, LLVM 23.1.5), Cargo release with line tables, incremental compilation disabled, and no compiler wrapper. The custom benchmark sources and dependency lock were identical across the arms in each suite. The stock storage source was unchanged between the revisions.
- Bound each benchmark process and its threads to CPUs 20–31 on the same 32-core, single-NUMA-node Neoverse-V2 host. Worker counts are fixed in each workload. Linux may place or migrate threads within the CPU set. Builds and benchmark timings are serial phases. Workload processes run one at a time. The timing launcher checks for other compiler processes and records load, `/proc/stat`, cgroup CPU accounting and process CPU times. The workspace is ext4 on `/dev/nvme1n1`.
- Used 12 fresh process pairs per case per phase after one warm-up pair. A/A precedes A/B. Within a phase, process order is A–A2 throughout calibration and A–B throughout comparison. Each process has a separate working directory and a 100 ms settling interval. Reported ranges are p10–p90 across timed process results. For a latency case with an internal p99, its table row therefore summarizes the process-level p99s.
- Ratios divide the B median by the A median, with lower better for every row, including inverse stock throughput. The 95% interval resamples entire adjacent pairs 20,000 times, with a deterministic seed. The practical floor is the larger of 1% and the 90th percentile of the absolute paired A/A log ratios, back-transformed for display. A case is labeled faster or slower only when the entire B/A interval lies beyond that floor in the relevant direction. “Same within measured noise” means this experiment did not resolve a difference beyond its floor. Reported intervals are per metric.
- An A/A shift blocks a directional A/B verdict until calibration is resolved. A shift requires the A/A interval to lie outside the symmetric 1% band, or exclude 1 with the point estimate reaching half the log floor. A censored stall has no observed p99 and is counted separately. Continuous comparisons need at least ten complete pairs.

## Workloads

- [Owner's microbench port](micro/README.md). All io_uring widths for spawn/join, self-wake and foreign wake, plus parked wake, timer cancellation, timer latency, contiguous and vectored ping/pong, and connect/accept. Ported from owner commit `70a2bf018d59b7e9e923c09586b40564635fab12`. Criterion and the unrelated backend rows are omitted. Each process holds the owner's timed boundaries and uses the public API with fixed repetitions.
- [Pressure workloads](pressure/README.md). #5880-inspired idle connections, simultaneous receive timeouts, and 4,096 cold-ish 4 KiB blob reads. Public-API versions run with loopback and no RTT shaping. On both arms, ring size and storage depth are 1,024. The cold-read setup syncs its prepared file then requests per-inode eviction. Actual device cache residency is unknown. Process and worker CPU counts include work charged to those clocks, including benchmark work, and exclude CPU charged to kernel workers outside the workload process. These are comparisons of two builds that already contain #5880. The owner's #5880 machine, network, workload lifetimes and pre-#5880 baseline differ.
- [Scheduler workloads](pressure/README.md). The owner's micro rows supply spawn, ping and the parked-wake harness. Separate public workloads cover yield, fan-out, foreign injection through the global queue, and timer-heavy batches. Global transfer exercises foreign injection but the public API exposes no queue-batch pickup or steal counts.
- Stock storage uses the repository's unmodified benchmark with `--backend iouring`, one worker, a 1,024-entry ring, storage depth 1,024, 4 KiB operations on a 64 MiB file, and one second timed per process. The selected cases are cached random read and sequential write with 64 in flight, and split and combined write/sync with one in flight. The ratios on throughput rows use nanoseconds per operation and the p99 rows use the stock histogram. This matrix samples read, write and both durable-write paths. It omits stock sequential read, random overwrite, append, mixed append, vectored storage buffers and other queue, file and block sizes.

## Runner limits

Linux `7.2.13-18.154.amzn2027.aarch64` supports the runtime's io_uring setup flags and `IORING_OP_FUTEX_WAIT`. The independent ring-wait probe saw the expected masked wake and a successful CQE. Native futex2 syscalls 449, 454, 455 and 456 return `ENOSYS`, including matching and mismatching thread waits. The legacy masked wake works. Both revisions attempt native syscall 455 once a worker is fully idle with no kernel work. On `ENOSYS`, they return to the scheduler and recheck without a futex sleep. When unfinished I/O leads to ring parking, the kernel ring wait works. The parked-wake row measures the fully idle retry path on this runner. Normal-host parked wake and native wait CPU costs are unverified. Foreign wake, workers with gaps in I/O, and timers that take the thread-wait path can also see this behavior. [Raw syscall and source evidence](diagnostics/README.md)

`perf` is unavailable. Direct `perf_event_open` probes for userspace software time and hardware cycles/instructions all returned `EPERM`. Consequently kernel stacks, PMU counts and blocked-time attribution are unavailable. The regression follow-up uses matched per-thread CPU-time signal profiles of userspace leaf PCs, with ordinary runs checking sampler perturbation. A leaf at a syscall return site can include kernel time charged to that thread. Profiles are separate from formal timing. [Profiler method](diagnostics/PROFILING.md)

## Results

### Owner's microbenchmarks

All 14 workloads completed all 12 timed pairs in each phase. None resolved a difference past its A/A floor. The width-one foreign handoff was particularly noisy. Its 101.94% A/A floor leaves even fairly large changes unresolved on this runner. The parked-wake row reports the thread-wait failure/recheck path described above.

| Case | Unit | A median [p10, p90] | B median [p10, p90] | B/A [95% CI] | A2/A [95% CI] | Noise floor | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| spawn_join_1 | ns/op | 1236.155 [1231.978, 1255.388] | 1251.589 [1247.700, 1261.765] | 1.0125 [1.0064, 1.0198] | 0.9988 [0.9921, 1.0055] | 1.72% | same within measured noise |
| spawn_join_64 | ns/op | 1509.719 [1506.302, 1512.888] | 1517.900 [1514.393, 1524.129] | 1.0054 [1.0031, 1.0087] | 1.0026 [0.9994, 1.0155] | 2.21% | same within measured noise |
| spawn_join_1024 | ns/op | 1559.281 [1555.585, 1567.406] | 1565.195 [1560.430, 1586.006] | 1.0038 [1.0001, 1.0060] | 1.0007 [0.9957, 1.0082] | 2.46% | same within measured noise |
| self_wake_1 | ns/op | 37.922 [37.804, 37.927] | 38.028 [38.007, 38.067] | 1.0028 [1.0023, 1.0036] | 1.0000 [0.9997, 1.0001] | 1.00% | same within measured noise |
| self_wake_64 | ns/op | 39.278 [39.179, 39.302] | 39.511 [39.396, 39.600] | 1.0059 [1.0028, 1.0094] | 1.0003 [1.0000, 1.0020] | 1.00% | same within measured noise |
| self_wake_1024 | ns/op | 67.142 [67.003, 67.704] | 67.554 [67.448, 67.695] | 1.0061 [1.0017, 1.0077] | 0.9997 [0.9953, 1.0038] | 1.00% | same within measured noise |
| foreign_wake_1 | ns/op | 3450.697 [2490.121, 3578.039] | 3670.206 [3486.742, 3827.335] | 1.0636 [1.0108, 1.2449] | 0.9814 [0.9155, 1.0205] | 101.94% | same within measured noise |
| foreign_wake_64 | ns/op | 389.634 [362.998, 413.563] | 381.030 [358.504, 413.734] | 0.9779 [0.9234, 1.0372] | 0.9973 [0.9657, 1.0239] | 5.03% | same within measured noise |
| parked_wake | ns/op | 667.391 [617.501, 741.556] | 689.539 [678.264, 712.133] | 1.0332 [0.9698, 1.0789] | 0.9541 [0.8889, 1.0164] | 14.68% | same within measured noise |
| timer_cancel | ns/op | 99.293 [98.756, 100.281] | 99.704 [98.824, 100.059] | 1.0041 [0.9968, 1.0089] | 1.0019 [0.9921, 1.0091] | 1.74% | same within measured noise |
| timer_latency | ns/op | 1035336.994 [1024978.331, 1061082.429] | 1051537.912 [1034031.802, 1058327.887] | 1.0156 [1.0009, 1.0255] | 0.9976 [0.9874, 1.0100] | 2.65% | same within measured noise |
| ping_pong_contiguous | ns/op | 7847.809 [7817.168, 7855.124] | 7814.843 [7770.539, 7872.901] | 0.9958 [0.9928, 0.9996] | 0.9972 [0.9936, 1.0008] | 1.68% | same within measured noise |
| ping_pong_vectored | ns/op | 8292.291 [8253.919, 8330.668] | 8273.031 [8238.052, 8326.828] | 0.9977 [0.9926, 1.0024] | 0.9996 [0.9966, 1.0038] | 1.00% | same within measured noise |
| connect_accept | ns/op | 13751.924 [13567.913, 14008.547] | 13826.149 [13614.277, 14008.229] | 1.0054 [0.9859, 1.0171] | 0.9967 [0.9810, 1.0098] | 2.52% | same within measured noise |

### Pressure and scheduler

Both arms completed all 12 timed runs at 2,000 and 8,000 idle receives. Every run completed all 512 or 1,024 request-response probes, respectively. There were no setup or request stalls. In the storm, the median within-run first-poll spread was 0.703 ms on A and 0.746 ms on B. Both arms completed all 4,096 timed receives on all runs. Cold-read p99 was about 1.2 s on this volume for both arms, with process CPU about 5.0 µs per completed read. The measured cold-read device and cache conditions differ from the #5880 machine. All eight workloads stayed within their A/A floors.

| Case | Unit | A median [p10, p90] | B median [p10, p90] | B/A [95% CI] | A2/A [95% CI] | Noise floor | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| idle-conns-2000 | ns (p99) | 39498.000 [34335.100, 42879.800] | 34622.000 [27027.700, 40247.500] | 0.8766 [0.7299, 1.0039] | 0.9774 [0.8520, 1.1775] | 28.38% | same within measured noise |
| idle-conns-8000 | ns (p99) | 54594.500 [52318.400, 64825.000] | 51985.500 [48230.400, 61471.300] | 0.9522 [0.8737, 1.1256] | 1.0731 [0.8064, 1.2292] | 40.32% | same within measured noise |
| io-storm-4096 | ns (p99) | 11711039.500 [11224298.100, 12052039.500] | 11864492.000 [11490788.900, 12246869.800] | 1.0131 [0.9918, 1.0397] | 0.9980 [0.9711, 1.0279] | 7.12% | same within measured noise |
| storage-cold-4096 | ns (p99) | 1207667702.500 [1155716337.400, 1224541616.500] | 1205046380.000 [1157531812.800, 1224656692.300] | 0.9978 [0.9904, 1.0229] | 0.9834 [0.9771, 1.0002] | 2.77% | same within measured noise |
| storage-cold-4096 · cpu_ns_per_read | ns/read | 5011.000 [4946.200, 5146.700] | 5040.000 [5005.200, 5184.600] | 1.0058 [0.9940, 1.0240] | 1.0002 [0.9895, 1.0164] | 2.66% | same within measured noise |
| storage-cold-4096 · worker_cpu_ns_per_read | ns/read | 5010.000 [4945.300, 5146.600] | 5039.500 [5005.200, 5184.500] | 1.0059 [0.9936, 1.0239] | 1.0003 [0.9896, 1.0167] | 2.66% | same within measured noise |
| fan-out | ns/op | 1132.500 [1115.300, 1152.300] | 1137.000 [1104.800, 1169.800] | 1.0040 [0.9921, 1.0146] | 0.9879 [0.9702, 1.0178] | 5.20% | same within measured noise |
| yield | ns/op | 46.500 [46.000, 47.000] | 46.000 [45.100, 46.000] | 0.9892 [0.9787, 1.0000] | 1.0000 [1.0000, 1.0000] | 1.00% | same within measured noise |
| global-transfer | ns/op | 1165.500 [1147.400, 1202.300] | 1157.500 [1132.100, 1204.000] | 0.9931 [0.9722, 1.0241] | 1.0106 [0.9775, 1.0345] | 6.03% | same within measured noise |
| timer-heavy | ns (p99) | 236309.500 [235816.400, 238897.200] | 235360.500 [234725.900, 235999.400] | 0.9960 [0.9908, 0.9989] | 1.0046 [0.9998, 1.0063] | 1.00% | same within measured noise |

### Stock storage

The four cases and their four p99 metrics stayed within their A/A floors. Warm random-read inverse throughput had a B/A median of 0.9863. The 95% interval reaches 0.9900, inside its calibrated 1.24% band.

| Case | Unit | A median [p10, p90] | B median [p10, p90] | B/A [95% CI] | A2/A [95% CI] | Noise floor | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| stock-read-rand | ns/op | 1058.825 [1050.677, 1063.359] | 1044.306 [1035.848, 1048.365] | 0.9863 [0.9800, 0.9900] | 1.0023 [0.9968, 1.0075] | 1.24% | same within measured noise |
| stock-read-rand · stock_p99_ns | ns | 81302.000 [80557.200, 83421.500] | 80959.000 [79584.600, 83180.300] | 0.9958 [0.9787, 1.0144] | 0.9916 [0.9802, 1.0114] | 3.28% | same within measured noise |
| stock-write-seq | ns/op | 1137.141 [1107.946, 1192.830] | 1130.195 [1117.046, 1157.029] | 0.9939 [0.9690, 1.0109] | 1.0031 [0.9862, 1.0152] | 3.50% | same within measured noise |
| stock-write-seq · stock_p99_ns | ns | 107317.000 [105320.100, 108490.600] | 106859.000 [104760.100, 108724.000] | 0.9957 [0.9831, 1.0128] | 1.0016 [0.9795, 1.0218] | 3.95% | same within measured noise |
| stock-sync-split | ns/op | 2653045.719 [2649414.415, 2657794.752] | 2653317.715 [2650501.497, 2660045.650] | 1.0001 [0.9980, 1.0024] | 0.9999 [0.9989, 1.0017] | 1.00% | same within measured noise |
| stock-sync-split · stock_p99_ns | ns | 2752580.500 [2713610.200, 2864198.300] | 2780429.000 [2724967.800, 2851516.300] | 1.0101 [0.9906, 1.0245] | 0.9967 [0.9825, 1.0056] | 2.77% | same within measured noise |
| stock-sync-combined | ns/op | 2652368.947 [2649753.737, 2658301.055] | 2654020.477 [2649590.621, 2660289.252] | 1.0006 [0.9984, 1.0022] | 0.9991 [0.9986, 1.0017] | 1.00% | same within measured noise |
| stock-sync-combined · stock_p99_ns | ns | 2754708.500 [2715418.000, 2845697.600] | 2769730.500 [2729093.400, 2826895.100] | 1.0055 [0.9916, 1.0284] | 0.9906 [0.9792, 1.0028] | 2.32% | same within measured noise |

## Regression evidence

There were no B regressions beyond the A/A floor to profile or assign to a commit. The fallback profiler produced 140 of 140 resolved A samples and 146 of 146 resolved B samples in a separate exact-binary `foreign_wake_64` validation. Instrumented versus ordinary paired latency shifted by −1.81% on A and +2.78% on B, enough to reverse the exploratory A/B direction. That exercise validated capture and symbol resolution. It supplies no trustworthy cost attribution for that handoff. [Profiler validation](diagnostics/profile-foreign-wake.summary.json)

## Reproduction and raw evidence

```sh
cd /workspace/perf
bash run-pair.sh 7d01f03b8 3f287b97a39f /workspace/perf/rerun-01
```

All 1,248 formal timed processes returned a valid observation. One further warm-up pair per phase and case was recorded and excluded from the estimates. The reproduction command also completed an independent 10-pair-per-phase smoke run on one case. [Reproduction instructions](REPRODUCE.md), [Wrapper smoke results](results/wrapper-smoke/summary.md)

| Suite | A/A runs | A/B runs | Analysis |
| --- | --- | --- | --- |
| Microbenchmarks | [Raw pairs](results/micro-control/samples.jsonl) | [Raw pairs](results/micro-ab/samples.jsonl) | [Summary](results/micro-summary.md), [CSV](results/micro-ratios.csv) |
| Pressure and stock storage | [Raw pairs](results/pressure-stock-control/samples.jsonl) | [Raw pairs](results/pressure-stock-ab/samples.jsonl) | [Summary](results/pressure-stock-summary.md), [CSV](results/pressure-stock-ratios.csv) |
