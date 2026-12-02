# Benchmarks

bcmalloc against the system allocator, mimalloc, jemalloc and snmalloc on three sets of programs. The development suite of 52 synthetic workloads is what the allocator is tuned against. The held-out Rust programs and the C programs of [mimalloc-bench](https://github.com/daanx/mimalloc-bench) are never tuned against, and show whether the gains carry over to code written for other purposes.

![For every suite and every other allocator, one dot per workload showing how much faster bcmalloc is](assets/benchmarks.svg)

Every number on this page, and the figure, comes from [benchmarks.json](benchmarks.json). The benchmark commands record their results there, and `just bcmalloc-bench-render` renders this page's tables, the table in the README and the figure from it. CI fails when they are out of date.

## Method

- **Machine.** An idle 32-core AMD EPYC 9354P with Ubuntu 24.04, glibc 2.39, transparent huge pages set to `madvise` and CPU boost on. The [machines table](#machines) gives the exact system. Every result on this page is from Linux. A laptop under other load is too noisy to tell allocators apart, so there are no macOS results.
- **Versions.** Every suite runs mimalloc as `commonware-allocator` vendors it, at the release in [`allocator/mimalloc/VERSION`](../mimalloc/VERSION), which was 3.5.3 for these results. The Rust suites use it with `Config::DEFAULT`, because the workspace cannot link a second copy of mimalloc, next to tikv-jemallocator 0.7.0 (jemalloc 5.3.1) and snmalloc-rs 0.7.6. mimalloc-bench pins mimalloc 1.8.2, so its mimalloc was built from the same vendored sources, next to jemalloc 5.4.0 and snmalloc 0.7.6. Rust is 1.100. bcmalloc's C library for mimalloc-bench is built with every function aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`), because where the linker happened to put malloc, calloc and free within a cache line moved sh6bench and mstress by 4% to 8% from one build to the next. The other allocators are built with the flags of their own build systems, and the vendored mimalloc as before.
- **Runs.** Every Rust workload runs ten times per allocator, in a fresh process each time, with the allocators taking turns in a rotating order. The tables show medians, and bold marks the best median and every median whose 95% bootstrap interval overlaps it. The cold rows are the first pass of each workload and the others the steady state. Each mimalloc-bench program ran ten times per allocator through `scripts/mbrun.py`, which runs the suite's own binaries with their arguments but times them in nanoseconds, rotates the allocators within every run, and repeats a program that finishes in a fraction of a second several times within one sample, so that a timer tick does not decide it. Its table shows the median time of one repetition and the median peak resident memory. The programs that report their own throughput, larson, rptest, xmalloc-test, glibc-thread and redis, are scored by it and converted to a time as mimalloc-bench's `bench.sh` converts it.
- **Reproducing.** The recipes are in [`allocator/justfile`](../justfile). `just bcmalloc-bench`, `just bcmalloc-bench-apps` and `just bcmalloc-mbrun` run the three sets, and `just bcmalloc-mimalloc-bench` runs mimalloc-bench's own driver. `just bcmalloc-bench --save PATH` keeps the raw samples, `just bcmalloc-bench --load PATH` prints their report again, and `just bcmalloc-bench-compare OLD NEW` compares two of them.

## Summary

<!-- generated:overview -->
| Compared with mimalloc             | system | bcmalloc | jemalloc | snmalloc |
| ---------------------------------- | ------ | -------- | -------- | -------- |
| development suite, Linux, speed    | 0.56   | 1.64     | 0.79     | 1.03     |
| Rust programs, Linux, speed        | 0.74   | 1.17     | 1.05     | 1.06     |
| mimalloc-bench, Linux, speed       | -      | 1.01     | 0.82     | 0.93     |
| mimalloc-bench, Linux, peak memory | -      | 1.47     | 1.36     | 1.38     |
<!-- /generated:overview -->

Each figure is mimalloc's time or peak memory divided by the other allocator's, so above 1.00 means faster or smaller. It is the geometric mean over the suite's speed workloads, or over its programs for memory.

bcmalloc is the fastest allocator on the development suite. It leads seven of the eight groups and ties the eighth, false sharing: by a quarter or more in pair, bulk, churn and sharing, and by 5% to 15% in collections, resizing and large. Within the sharing group jemalloc is faster on the ring and channel workloads, and mimalloc starts a pool of workers faster. In the first pass of `worker start`, where twice as many threads as cores start together, mimalloc hands out 23.8 million blocks a second and bcmalloc 14.0 million, whose threads stop there for the steps that commit its region, which section 3 of [DESIGN.md](DESIGN.md) describes. bcmalloc is the fastest on the Rust programs, and has the best median on six of the eight: jemalloc is 5% faster on tokio channels and mimalloc 5% on the key-value store. On mimalloc-bench it is 1% ahead of mimalloc, both of them ahead of snmalloc and jemalloc, and holds two thirds of mimalloc's peak memory, the least of the four. It has the best median on 12 of the 27 programs there. mimalloc is faster on sh6bench by 11%, mstress by 8%, glibc-simple by 3%, mleak by 2% to 3%, and alloc-testN by 1%. snmalloc is faster on glibc-thread by 4%, glibc-simple and redis by 3%, mleak10 by 2%, and alloc-testN, cfrac and espresso by about 1%. jemalloc is faster on xmalloc-test by 11%. sh6bench is the start of a pool of workers again: it runs for 70 ms, in which 64 threads start together and allocate 280 MiB.

## Machines

<!-- generated:machines -->
| Suite                    | Machine                                                           | Runs | Date       |
| ------------------------ | ----------------------------------------------------------------- | ---- | ---------- |
| development suite, Linux | AMD EPYC 9354P 32-Core Processor, Ubuntu 24.04.5 LTS, Linux 6.8.0 | 10   | 2026-12-02 |
| Rust programs, Linux     | AMD EPYC 9354P 32-Core Processor, Ubuntu 24.04.5 LTS, Linux 6.8.0 | 10   | 2026-12-02 |
| mimalloc-bench, Linux    | AMD EPYC 9354P 32-Core Processor, Ubuntu 24.04.5 LTS, Linux 6.8.0 | 10   | 2026-12-02 |
<!-- /generated:machines -->

## mimalloc-bench

The geometric means, then the wall time in seconds and the peak resident memory in MiB of every program, as `time / memory`, with the best of each in bold. Two programs of the suite are left out: lua, because its sources are not part of the suite as built, and linux, because building it needs flex, bison and libelf, which the machine does not have.

<!-- generated:mimalloc-bench:linux -->
| Compared with mimalloc | bcmalloc | mimalloc | snmalloc | jemalloc |
| ---------------------- | -------- | -------- | -------- | -------- |
| speed                  | 1.01     | 1.00     | 0.93     | 0.82     |
| peak resident memory   | 1.47     | 1.00     | 1.38     | 1.36     |

| Program        | bcmalloc              | mimalloc              | snmalloc            | jemalloc           |
| -------------- | --------------------- | --------------------- | ------------------- | ------------------ |
| cfrac          | 3.199 / **3.2**       | 3.196 / 4.4           | **3.169** / 3.5     | 3.304 / 5.2        |
| espresso       | 3.455 / **3.9**       | 3.501 / 10.2          | **3.438** / 4.5     | 3.558 / 6.2        |
| barnes         | **2.183** / 63.5      | 2.221 / 65.7          | 2.271 / **58.0**    | 2.271 / 59.6       |
| redis          | 3.380 / 11.0          | 3.600 / 19.8          | **3.290** / **7.5** | 3.900 / 9.8        |
| larsonN        | **1.070** / 365.9     | 1.160 / 318.5         | 1.227 / 410.5       | 1.346 / **270.8**  |
| larsonN-sized  | **1.017** / 372.3     | 1.133 / 320.1         | 1.199 / 412.4       | 1.200 / **281.9**  |
| mstressN       | 0.703 / 611.3         | **0.653** / 955.6     | 0.824 / 812.9       | 1.241 / **524.3**  |
| rptestN        | **0.260** / 304.7     | 0.275 / 285.7         | 0.267 / 264.5       | 0.492 / **217.4**  |
| gs             | **0.244** / 35.3      | 0.245 / 46.6          | 0.259 / **30.1**    | 0.263 / 33.8       |
| alloc-test1    | **2.548** / 16.5      | 2.567 / 16.0          | 2.613 / 13.5        | 2.606 / **12.8**   |
| alloc-testN    | 2.342 / **15.8**      | **2.309** / 60.3      | 2.311 / 16.0        | 2.337 / 16.2       |
| sh6benchN      | 0.067 / 281.3         | **0.060** / **226.4** | 0.093 / 275.8       | 0.106 / 227.1      |
| sh8benchN      | **0.144** / 270.6     | 0.150 / 503.5         | 0.190 / 206.9       | 0.278 / **171.9**  |
| xmalloc-testN  | 0.193 / 74.4          | 0.204 / **66.3**      | 0.193 / 133.9       | **0.173** / 136.8  |
| cache-scratch1 | **1.062** / **4.2**   | **1.062** / 6.2       | **1.062** / **4.2** | 1.063 / 4.5        |
| cache-scratchN | 0.037 / 4.0           | 0.037 / 6.3           | **0.037** / **3.8** | 0.038 / 4.5        |
| cache-thrash1  | 1.062 / **4.2**       | 1.062 / 6.2           | **1.061** / **4.2** | 1.062 / 4.5        |
| cache-thrashN  | 0.037 / **4.0**       | 0.037 / 6.2           | **0.037** / **4.0** | 0.038 / 4.5        |
| glibc-simple   | 1.635 / **2.2**       | **1.588** / 3.9       | **1.588** / 2.5     | 1.925 / 4.5        |
| glibc-thread   | 0.199 / **10.8**      | 0.206 / 88.1          | **0.193** / 21.0    | 0.208 / 15.2       |
| rocksdb        | **4.795** / 99.5      | 4.809 / 144.3         | 4.971 / 106.3       | 4.987 / **99.4**   |
| leanN          | 9.097 / 258.9         | 9.089 / 328.7         | **9.066** / 238.4   | 9.200 / **220.5**  |
| malloc-large   | **1.403** / 579.8     | 1.410 / 592.1         | 3.552 / 662.1       | 14.830 / **429.4** |
| mleak10        | 0.159 / **2.0**       | **0.156** / 3.9       | 0.157 / 2.5         | 0.165 / 4.5        |
| mleak100       | 1.564 / **2.0**       | **1.524** / 3.9       | 1.550 / 2.5         | 1.593 / 4.5        |
| rbstress1      | **2.884** / 118.9     | 2.895 / 126.7         | 2.920 / **118.5**   | 2.887 / 119.1      |
| rbstressN      | **3.106** / **158.6** | 3.119 / 183.5         | 3.177 / 205.9       | 3.112 / 195.5      |
<!-- /generated:mimalloc-bench:linux -->

## Rust programs

Each program is a crate written for its own purpose and driven with a fixed input. They are built on serde_json, regex, syn, a hyper server with eight clients and one with 256, tokio channels, a fjall key-value store and a rayon pipeline.

<!-- generated:apps:linux:summary -->
| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, all workloads   | 0.74   | 1.17     | 1.00     | 1.05     | 1.06     |
| peak resident memory   | 1.99   | 1.55     | 1.00     | 1.55     | 1.49     |
| speed, cold            | 0.76   | 1.18     | 1.00     | 1.03     | 1.06     |
| latency, p99           | 0.46   | 1.11     | 1.00     | 1.05     | 1.09     |
<!-- /generated:apps:linux:summary -->

<!-- generated:apps:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### apps

| Workload                | system   | bcmalloc      | mimalloc    | jemalloc  | snmalloc   |
| ----------------------- | -------- | ------------- | ----------- | --------- | ---------- |
| json (MB/s)             | 127.7    | **189.2**     | 177.6       | 168.6     | 179.0      |
| regex (MB/s)            | 1005.0   | **1069.0**    | 1060.0      | 1046.0    | **1066.0** |
| syn (MB/s)              | 7.10     | **10.7**      | 9.94        | 9.02      | 9.55       |
| http (kreq/s)           | 95.3     | **114.8**     | 107.8       | 113.1     | 111.5      |
| tokio channels (Mmsg/s) | 1.22     | 1.84          | 1.36        | **1.93**  | 1.73       |
| kv store (ops/s)        | 85250.0  | 86780.0       | **90830.0** | 87800.0   | 87070.0    |
| http many (req/s)       | 139300.0 | **309000.0**  | 277700.0    | 292400.0  | 301000.0   |
| rayon (records/s)       | 691000.0 | **2681000.0** | 1377000.0   | 1569000.0 | 1704000.0  |

### apps, cold

| Workload                | system   | bcmalloc      | mimalloc  | jemalloc  | snmalloc  |
| ----------------------- | -------- | ------------- | --------- | --------- | --------- |
| json (MB/s)             | 124.3    | **188.3**     | 177.4     | 164.1     | 174.1     |
| regex (MB/s)            | 997.1    | **1067.0**    | 1058.0    | 1035.0    | 1055.0    |
| syn (MB/s)              | 6.95     | **10.6**      | 9.83      | 8.78      | 9.31      |
| http (kreq/s)           | 96.2     | **114.6**     | 107.4     | 113.0     | 111.3     |
| tokio channels (Mmsg/s) | 1.22     | 1.84          | 1.36      | **1.93**  | 1.74      |
| kv store (ops/s)        | 77020.0  | **88930.0**   | 87300.0   | 81680.0   | 83170.0   |
| http many (req/s)       | 137300.0 | **308700.0**  | 279200.0  | 294000.0  | 297900.0  |
| rayon (records/s)       | 907600.0 | **2590000.0** | 1331000.0 | 1449000.0 | 1631000.0 |

### apps, latency (p50 / p99 / p999)

| Workload       | system         | bcmalloc       | mimalloc       | jemalloc       | snmalloc       |
| -------------- | -------------- | -------------- | -------------- | -------------- | -------------- |
| http many (us) | - / 3468.0 / - | - / 1447.0 / - | - / 1600.0 / - | - / 1527.0 / - | - / 1465.0 / - |

### Summary

| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, all workloads   | 0.74   | 1.17     | 1.00     | 1.05     | 1.06     |
| peak resident memory   | 1.99   | 1.55     | 1.00     | 1.55     | 1.49     |
| speed, cold            | 0.76   | 1.18     | 1.00     | 1.03     | 1.06     |
| latency, p99           | 0.46   | 1.11     | 1.00     | 1.05     | 1.09     |

</details>
<!-- /generated:apps:linux -->

## Development suite

Eight groups of synthetic workloads, from single-thread loops to producer and consumer rings, Larson, a pool of workers that starts at once, false sharing, standard collections, resizing, large blocks, latency percentiles and memory after a burst.

<!-- generated:dev:linux:summary -->
| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, pair            | 1.02   | 3.28     | 1.00     | 0.64     | 1.61     |
| speed, bulk            | 0.16   | 1.42     | 1.00     | 0.45     | 0.74     |
| speed, churn           | 0.58   | 1.62     | 1.00     | 1.24     | 1.23     |
| speed, sharing         | 0.28   | 1.80     | 1.00     | 1.44     | 0.90     |
| speed, false sharing   | 0.89   | 1.00     | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.05     | 1.00     | 0.69     | 0.91     |
| speed, resizing        | 1.05   | 1.12     | 1.00     | 0.61     | 0.93     |
| speed, large           | 0.45   | 1.15     | 1.00     | 0.08     | 0.28     |
| speed, all workloads   | 0.56   | 1.64     | 1.00     | 0.79     | 1.03     |
| memory held afterwards | 11.51  | 2.89     | 1.00     | 1.04     | 1.08     |
| peak resident memory   | 1.74   | 1.49     | 1.00     | 1.52     | 1.24     |
| speed, mean of groups  | 0.54   | 1.44     | 1.00     | 0.60     | 0.87     |
| speed, cold            | 0.55   | 1.63     | 1.00     | 0.79     | 0.99     |
| latency, p99           | 0.64   | 1.87     | 1.00     | 1.11     | 1.29     |
<!-- /generated:dev:linux:summary -->

<!-- generated:dev:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### pair

| Workload              | system | bcmalloc  | mimalloc | jemalloc | snmalloc  |
| --------------------- | ------ | --------- | -------- | -------- | --------- |
| pair 16 B (Mops/s)    | 126.0  | **345.8** | 288.7    | 251.3    | 300.0     |
| pair 64 B (Mops/s)    | 126.0  | **344.8** | 245.2    | 249.2    | 308.6     |
| pair 256 B (Mops/s)   | 129.8  | **344.6** | 234.6    | 241.0    | 280.5     |
| pair 1 KiB (Mops/s)   | 130.3  | **343.3** | 195.5    | 217.8    | **260.7** |
| pair 4 KiB (Mops/s)   | 55.6   | **343.4** | 79.7     | 158.3    | 183.6     |
| pair 16 KiB (Mops/s)  | 54.8   | **251.8** | 57.6     | 55.2     | 192.9     |
| pair 64 KiB (Mops/s)  | 54.0   | **252.0** | 57.7     | 4.24     | 196.4     |
| pair 256 KiB (Mops/s) | 57.3   | **130.1** | 57.7     | 4.17     | 20.2      |
| pair 1 MiB (Mops/s)   | 57.0   | **130.3** | 2.41     | 4.21     | 9.31      |

### pair, cold

| Workload              | system | bcmalloc  | mimalloc | jemalloc | snmalloc  |
| --------------------- | ------ | --------- | -------- | -------- | --------- |
| pair 16 B (Mops/s)    | 126.0  | **345.6** | 288.6    | 251.1    | 313.8     |
| pair 64 B (Mops/s)    | 126.0  | **344.1** | 260.7    | 249.0    | 308.6     |
| pair 256 B (Mops/s)   | 130.3  | **344.6** | 235.0    | 241.0    | 280.3     |
| pair 1 KiB (Mops/s)   | 130.3  | **343.2** | 195.4    | 217.8    | **260.6** |
| pair 4 KiB (Mops/s)   | 55.6   | **344.2** | 79.8     | 158.4    | 183.6     |
| pair 16 KiB (Mops/s)  | 54.8   | **250.4** | 57.6     | 55.2     | 192.4     |
| pair 64 KiB (Mops/s)  | 54.0   | **250.8** | 57.6     | 4.21     | 195.9     |
| pair 256 KiB (Mops/s) | 57.1   | **136.6** | 57.5     | 4.07     | 20.2      |
| pair 1 MiB (Mops/s)   | 56.7   | **128.1** | 2.41     | 4.19     | 9.29      |

### bulk

| Workload                     | system | bcmalloc | mimalloc  | jemalloc | snmalloc |
| ---------------------------- | ------ | -------- | --------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 21.1   | 156.8    | **192.3** | 51.6     | 123.8    |
| bulk 32 B shuffled (Mops/s)  | 8.47   | **95.0** | 52.0      | 43.9     | 57.8     |
| bulk 512 B shuffled (Mops/s) | 6.78   | **53.5** | 28.1      | 11.2     | 15.8     |

### bulk, cold

| Workload                     | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | --------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 24.8   | **140.8** | **134.6** | 40.6     | 65.8     |
| bulk 32 B shuffled (Mops/s)  | 9.17   | **89.1**  | 45.2      | 36.2     | 40.4     |
| bulk 512 B shuffled (Mops/s) | 4.60   | **33.8**  | 21.8      | 6.14     | 7.47     |

### churn

| Workload                            | system | bcmalloc   | mimalloc   | jemalloc   | snmalloc   |
| ----------------------------------- | ------ | ---------- | ---------- | ---------- | ---------- |
| churn small (Mops/s)                | 61.2   | **120.6**  | 71.2       | 108.6      | **124.4**  |
| churn medium (Mops/s)               | 36.6   | **118.8**  | 70.9       | 82.1       | 82.1       |
| churn mixed (Mops/s)                | 39.1   | **117.6**  | 70.7       | 86.9       | 88.4       |
| churn skewed (Mops/s)               | 51.5   | **135.3**  | 74.0       | 118.8      | 122.8      |
| churn mixed 4 threads (Mops/s)      | 151.5  | **477.3**  | 318.8      | 338.9      | 344.8      |
| churn mixed 8 threads (Mops/s)      | 302.2  | **937.2**  | 609.2      | 672.7      | 681.4      |
| churn mixed 16 threads (Mops/s)     | 600.7  | **1833.0** | 1146.0     | **1328.0** | **1366.0** |
| churn skewed 8 threads (Mops/s)     | 384.9  | **1049.0** | 810.4      | 929.1      | 957.4      |
| churn mixed oversubscribed (Mops/s) | 953.8  | **3324.0** | **2289.0** | **3618.0** | **2327.0** |
| churn large set (Mops/s)            | 4.81   | **22.5**   | 6.91       | 9.30       | 10.3       |
| churn with work (Mops/s)            | 1.88   | **2.09**   | **2.06**   | 1.94       | 1.94       |

### churn, cold

| Workload                            | system | bcmalloc   | mimalloc   | jemalloc   | snmalloc   |
| ----------------------------------- | ------ | ---------- | ---------- | ---------- | ---------- |
| churn small (Mops/s)                | 61.1   | **120.4**  | 71.1       | 108.4      | **124.4**  |
| churn medium (Mops/s)               | 36.5   | **117.8**  | 71.1       | 81.1       | 81.0       |
| churn mixed (Mops/s)                | 38.9   | **116.2**  | 68.5       | 85.9       | 87.6       |
| churn skewed (Mops/s)               | 50.6   | **133.7**  | 73.5       | 117.5      | 121.6      |
| churn mixed 4 threads (Mops/s)      | 149.3  | **463.6**  | 308.8      | 338.4      | 341.3      |
| churn mixed 8 threads (Mops/s)      | 292.3  | **915.2**  | 600.1      | 670.3      | 670.2      |
| churn mixed 16 threads (Mops/s)     | 559.5  | **1621.0** | 1096.0     | **1317.0** | **1330.0** |
| churn skewed 8 threads (Mops/s)     | 382.1  | **1034.0** | 752.6      | 923.3      | 957.9      |
| churn mixed oversubscribed (Mops/s) | 793.5  | **3015.0** | **2352.0** | 2278.0     | 2313.0     |
| churn large set (Mops/s)            | 3.69   | **17.8**   | 6.45       | 6.16       | 6.03       |
| churn with work (Mops/s)            | 1.89   | **2.09**   | 2.08       | 1.94       | 1.96       |

### sharing

| Workload                        | system | bcmalloc  | mimalloc | jemalloc  | snmalloc |
| ------------------------------- | ------ | --------- | -------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 144.2  | **797.1** | 510.9    | 601.7     | 550.3    |
| ring 4 threads (Mops/s)         | 9.79   | 74.2      | 22.0     | **117.5** | 33.7     |
| ring 8 threads (Mops/s)         | 17.4   | 147.2     | 43.5     | **229.0** | 66.8     |
| channel 1 pair (Mops/s)         | 1.24   | 9.41      | 5.65     | **10.7**  | 5.46     |
| channel 4 pairs (Mops/s)        | 4.78   | 32.5      | 21.2     | **39.3**  | 21.9     |
| shared table 8 threads (Mops/s) | 4.27   | **78.6**  | 30.7     | 68.1      | 21.5     |
| thread lifecycle (Mops/s)       | 69.9   | **75.3**  | 69.9     | 50.3      | 66.2     |
| worker start (Mops/s)           | 6.93   | **52.4**  | **58.5** | 5.89      | 15.7     |

### sharing, cold

| Workload                        | system | bcmalloc  | mimalloc | jemalloc  | snmalloc |
| ------------------------------- | ------ | --------- | -------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 142.4  | **789.3** | 494.5    | 584.6     | 542.3    |
| ring 4 threads (Mops/s)         | 9.72   | 73.9      | 22.0     | **116.1** | 33.9     |
| ring 8 threads (Mops/s)         | 17.3   | 144.9     | 43.8     | **222.9** | 67.2     |
| channel 1 pair (Mops/s)         | 1.22   | 9.23      | 5.68     | **10.5**  | 5.59     |
| channel 4 pairs (Mops/s)        | 4.74   | 32.4      | 21.4     | **38.4**  | 21.8     |
| shared table 8 threads (Mops/s) | 4.25   | **77.3**  | 30.8     | 67.7      | 21.3     |
| thread lifecycle (Mops/s)       | 69.1   | **73.4**  | 68.5     | 49.8      | 66.3     |
| worker start (Mops/s)           | 1.24   | 14.0      | **23.8** | 4.73      | 6.52     |

### false sharing

| Workload                         | system  | bcmalloc    | mimalloc    | jemalloc    | snmalloc    |
| -------------------------------- | ------- | ----------- | ----------- | ----------- | ----------- |
| cache scratch 8 threads (Mops/s) | 47460.0 | **59790.0** | **59810.0** | **59790.0** | **59800.0** |
| cache thrash 8 threads (Mops/s)  | 59640.0 | 59790.0     | 59800.0     | 59780.0     | **59850.0** |

### false sharing, cold

| Workload                         | system  | bcmalloc | mimalloc    | jemalloc | snmalloc    |
| -------------------------------- | ------- | -------- | ----------- | -------- | ----------- |
| cache scratch 8 threads (Mops/s) | 42340.0 | 59770.0  | **59820.0** | 59610.0  | 59770.0     |
| cache thrash 8 threads (Mops/s)  | 59650.0 | 59760.0  | **59770.0** | 59610.0  | **59800.0** |

### collections

| Workload                        | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | --------- | -------- | -------- |
| hash map (Mops/s)               | 3.90   | **8.92**  | 7.11      | 6.62     | 7.28     |
| btree map (Mops/s)              | 2.82   | **5.34**  | 4.66      | 4.75     | 4.42     |
| strings (Mops/s)                | 6.00   | **7.18**  | 6.82      | 6.03     | **7.19** |
| linked list (Mops/s)            | 89.0   | 157.0     | **173.1** | 77.6     | 129.9    |
| binary trees (Mops/s)           | 63.7   | 100.1     | **108.5** | 58.8     | 89.8     |
| tree rewrite (Mops/s)           | 37.2   | **119.8** | 110.3     | 55.9     | 106.7    |
| binary trees with work (Mops/s) | 45.6   | **50.3**  | 49.0      | 35.1     | 42.0     |

### collections, cold

| Workload                        | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | --------- | -------- | -------- |
| hash map (Mops/s)               | 4.29   | **8.68**  | 6.84      | 6.09     | 5.87     |
| btree map (Mops/s)              | 3.56   | **5.23**  | 4.55      | 4.41     | 4.08     |
| strings (Mops/s)                | 5.68   | **7.17**  | 6.80      | 5.93     | 7.03     |
| linked list (Mops/s)            | 73.9   | **147.3** | **150.6** | 67.1     | 99.1     |
| binary trees (Mops/s)           | 57.6   | 93.1      | **106.5** | 56.0     | 85.2     |
| tree rewrite (Mops/s)           | 45.3   | **119.1** | 110.7     | 55.7     | 106.3    |
| binary trees with work (Mops/s) | 45.0   | **50.1**  | 49.2      | 36.2     | 40.6     |

### resizing

| Workload                | system     | bcmalloc | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | -------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | **1816.0** | 1552.0   | 1334.0   | 268.5    | 1008.0   |
| string growth (Mops/s)  | **1871.0** | 1788.0   | 1782.0   | 1810.0   | 1693.0   |
| many vectors (Mops/s)   | **328.5**  | 272.4    | 264.4    | 268.7    | 294.7    |
| realloc random (Mops/s) | 5.36       | **10.3** | 7.82     | 5.34     | 7.45     |

### resizing, cold

| Workload                | system     | bcmalloc   | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | ---------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | 1418.0     | **1468.0** | 1215.0   | 262.3    | 800.9    |
| string growth (Mops/s)  | **1805.0** | 1761.0     | 1755.0   | 1755.0   | 1630.0   |
| many vectors (Mops/s)   | **324.1**  | 267.2      | 259.9    | 244.2    | 269.7    |
| realloc random (Mops/s) | 5.34       | **10.2**   | 7.77     | 5.31     | 7.40     |

### large

| Workload               | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.21   | **1.19** | 0.96     | 0.64     | 0.59     |
| large blocks (Mops/s)  | 0.10   | **0.11** | 0.10     | 0.00     | 0.01     |

### large, cold

| Workload               | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.21   | **1.16** | 0.91     | 0.53     | 0.54     |
| large blocks (Mops/s)  | 0.04   | **0.09** | 0.06     | 0.00     | 0.01     |

### memory

| Workload              | system    | bcmalloc | mimalloc | jemalloc | snmalloc  |
| --------------------- | --------- | -------- | -------- | -------- | --------- |
| burst retention (MiB) | **0.20**  | 10.7     | 264.1    | 269.0    | 261.3     |
| half freed (MiB)      | 183.2     | 157.4    | 156.0    | 157.0    | **153.4** |
| phase churn (MiB)     | **138.1** | 185.3    | 182.7    | 156.8    | 149.8     |

### latency

| Workload                     | system | bcmalloc | mimalloc | jemalloc  | snmalloc |
| ---------------------------- | ------ | -------- | -------- | --------- | -------- |
| latency churn 1 thread (ns)  | 19.4   | **7.12** | 10.9     | 18.4      | 7.66     |
| latency churn 8 threads (ns) | 20.3   | **7.19** | 9.46     | 18.6      | 8.91     |
| latency remote frees (ns)    | 503.1  | 158.6    | 511.1    | **112.3** | 364.7    |

### latency, latency (p50 / p99 / p999)

| Workload                     | system               | bcmalloc             | mimalloc             | jemalloc             | snmalloc             |
| ---------------------------- | -------------------- | -------------------- | -------------------- | -------------------- | -------------------- |
| latency churn 1 thread (ns)  | 11.6 / 19.4 / 70.1   | 4.06 / 7.12 / 9.69   | 7.88 / 10.9 / 17.7   | 5.16 / 18.4 / 23.4   | 5.00 / 7.66 / 16.1   |
| latency churn 8 threads (ns) | 12.0 / 20.3 / 69.2   | 4.06 / 7.19 / 10.6   | 5.94 / 9.46 / 15.2   | 5.16 / 18.6 / 23.8   | 5.00 / 8.91 / 20.6   |
| latency remote frees (ns)    | 80.3 / 503.1 / 731.9 | 21.2 / 158.6 / 216.3 | 71.7 / 511.1 / 720.9 | 41.6 / 112.3 / 193.8 | 26.6 / 364.7 / 496.3 |

### Summary

| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, pair            | 1.02   | 3.28     | 1.00     | 0.64     | 1.61     |
| speed, bulk            | 0.16   | 1.42     | 1.00     | 0.45     | 0.74     |
| speed, churn           | 0.58   | 1.62     | 1.00     | 1.24     | 1.23     |
| speed, sharing         | 0.28   | 1.80     | 1.00     | 1.44     | 0.90     |
| speed, false sharing   | 0.89   | 1.00     | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.05     | 1.00     | 0.69     | 0.91     |
| speed, resizing        | 1.05   | 1.12     | 1.00     | 0.61     | 0.93     |
| speed, large           | 0.45   | 1.15     | 1.00     | 0.08     | 0.28     |
| speed, all workloads   | 0.56   | 1.64     | 1.00     | 0.79     | 1.03     |
| memory held afterwards | 11.51  | 2.89     | 1.00     | 1.04     | 1.08     |
| peak resident memory   | 1.74   | 1.49     | 1.00     | 1.52     | 1.24     |
| speed, mean of groups  | 0.54   | 1.44     | 1.00     | 0.60     | 0.87     |
| speed, cold            | 0.55   | 1.63     | 1.00     | 0.79     | 0.99     |
| latency, p99           | 0.64   | 1.87     | 1.00     | 1.11     | 1.29     |

</details>
<!-- /generated:dev:linux -->
