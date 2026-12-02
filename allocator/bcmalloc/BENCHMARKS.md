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
| development suite, Linux, speed    | 0.57   | 1.66     | 0.79     | 1.04     |
| Rust programs, Linux, speed        | 0.74   | 1.17     | 1.05     | 1.06     |
| mimalloc-bench, Linux, speed       | -      | 1.02     | 0.82     | 0.94     |
| mimalloc-bench, Linux, peak memory | -      | 1.45     | 1.37     | 1.39     |
<!-- /generated:overview -->

Each figure is mimalloc's time or peak memory divided by the other allocator's, so above 1.00 means faster or smaller. It is the geometric mean over the suite's speed workloads, or over its programs for memory.

bcmalloc is the fastest allocator on the development suite. It leads seven of the eight groups and ties the eighth, false sharing: by a quarter or more in pair, bulk, churn and sharing, and by 5% to 15% in collections, resizing and large. Within the sharing group jemalloc is faster on the ring and channel workloads. In the first pass of `worker start`, where twice as many threads as cores start together, mimalloc hands out 23.5 million blocks a second and bcmalloc 17.8 million, with intervals that overlap, and in the passes after it the two are level. The threads of bcmalloc stop in that first pass for the steps that commit its region, 64 MiB at a time, which section 3 of [DESIGN.md](DESIGN.md) describes. bcmalloc is the fastest on the Rust programs, and has the best median on six of the eight: jemalloc is 6% faster on tokio channels and mimalloc 5% on the key-value store. On mimalloc-bench it is 2% ahead of mimalloc, both of them ahead of snmalloc and jemalloc, and holds 69% of mimalloc's peak memory, the least of the four. It has the best median on 13 of the 27 programs there. mimalloc is faster on mstress and sh6bench by 5%, on mleak by 3%, and on glibc-simple, cache-scratchN, leanN and cfrac by half a percent or less. snmalloc is faster on glibc-simple by 6%, redis, glibc-thread and mleak10 by 2%, mleak100 and cfrac by 1%, and cache-scratchN, espresso, cache-thrashN and leanN by less. jemalloc is faster on xmalloc-test by 9% and on rbstress1 by 0.3%. For mstress, sh6bench, glibc-simple and glibc-thread the intervals of bcmalloc and of the allocator ahead of it overlap. sh6bench is the start of a pool of workers again: it runs for 64 ms, in which 64 threads start together and allocate 280 MiB.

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
| speed                  | 1.02     | 1.00     | 0.94     | 0.82     |
| peak resident memory   | 1.45     | 1.00     | 1.39     | 1.37     |

| Program        | bcmalloc              | mimalloc              | snmalloc            | jemalloc           |
| -------------- | --------------------- | --------------------- | ------------------- | ------------------ |
| cfrac          | 3.199 / 3.5           | 3.193 / 4.4           | **3.172** / **3.2** | 3.302 / 5.2        |
| espresso       | 3.451 / **4.0**       | 3.499 / 10.2          | **3.434** / 4.5     | 3.558 / 6.1        |
| barnes         | **2.184** / 63.5      | 2.221 / 65.7          | 2.273 / **58.0**    | 2.273 / 59.8       |
| redis          | 3.380 / 11.0          | 3.560 / 20.1          | **3.300** / **7.8** | 3.880 / 9.6        |
| larsonN        | **1.058** / 367.5     | 1.163 / 322.5         | 1.223 / 405.5       | 1.350 / **269.0**  |
| larsonN-sized  | **1.022** / 373.8     | 1.108 / 323.7         | 1.199 / 410.6       | 1.203 / **282.1**  |
| mstressN       | 0.693 / 615.7         | **0.657** / 955.3     | 0.833 / 810.0       | 1.246 / **526.3**  |
| rptestN        | **0.242** / 316.8     | 0.277 / 301.0         | 0.252 / 252.4       | 0.486 / **211.9**  |
| gs             | **0.244** / 35.3      | 0.246 / 46.6          | 0.258 / **30.0**    | 0.261 / 33.5       |
| alloc-test1    | **2.555** / 16.2      | 2.561 / 16.0          | 2.615 / 13.5        | 2.599 / **13.0**   |
| alloc-testN    | **2.345** / **15.8**  | 2.368 / 62.1          | 2.366 / 16.1        | 2.348 / 16.2       |
| sh6benchN      | 0.064 / 281.0         | **0.061** / **226.4** | 0.095 / 275.8       | 0.108 / 227.3      |
| sh8benchN      | **0.145** / 273.1     | 0.150 / 506.5         | 0.191 / 206.6       | 0.278 / **172.2**  |
| xmalloc-testN  | 0.187 / 75.8          | 0.205 / **66.3**      | 0.193 / 135.8       | **0.172** / 139.6  |
| cache-scratch1 | **1.062** / **4.2**   | **1.062** / 6.2       | **1.062** / **4.2** | 1.063 / 4.5        |
| cache-scratchN | 0.038 / 4.2           | 0.037 / 6.2           | **0.037** / **3.8** | 0.038 / 4.5        |
| cache-thrash1  | **1.062** / **4.2**   | **1.062** / 6.2       | **1.062** / **4.2** | 1.063 / 4.5        |
| cache-thrashN  | 0.037 / 4.2           | 0.037 / 6.2           | **0.037** / **4.0** | 0.038 / 4.5        |
| glibc-simple   | 1.625 / **2.2**       | 1.617 / 3.9           | **1.526** / 2.5     | 1.927 / 4.5        |
| glibc-thread   | 0.198 / **10.5**      | 0.207 / 88.1          | **0.194** / 21.0    | 0.206 / 14.9       |
| rocksdb        | **4.819** / 99.5      | 4.840 / 142.5         | 4.989 / 106.5       | 4.988 / **99.3**   |
| leanN          | 9.100 / 256.9         | **9.075** / 339.3     | 9.080 / 239.0       | 9.222 / **216.5**  |
| malloc-large   | **1.420** / 579.8     | 1.425 / 592.1         | 3.595 / 658.8       | 15.200 / **429.4** |
| mleak10        | 0.159 / **2.2**       | **0.155** / 3.9       | 0.156 / 2.5         | 0.165 / 4.5        |
| mleak100       | 1.566 / **2.0**       | **1.523** / 3.9       | 1.544 / 2.5         | 1.602 / 4.5        |
| rbstress1      | 2.904 / **118.9**     | 2.914 / 126.5         | 2.932 / 120.0       | **2.894** / 119.1  |
| rbstressN      | **3.105** / **159.1** | 3.127 / 180.5         | 3.131 / 209.4       | 3.129 / 197.5      |
<!-- /generated:mimalloc-bench:linux -->

## Rust programs

Each program is a crate written for its own purpose and driven with a fixed input. They are built on serde_json, regex, syn, a hyper server with eight clients and one with 256, tokio channels, a fjall key-value store and a rayon pipeline.

<!-- generated:apps:linux:summary -->
| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, all workloads   | 0.74   | 1.17     | 1.00     | 1.05     | 1.06     |
| peak resident memory   | 2.01   | 1.56     | 1.00     | 1.56     | 1.47     |
| speed, cold            | 0.76   | 1.18     | 1.00     | 1.03     | 1.05     |
| latency, p99           | 0.46   | 1.13     | 1.00     | 1.06     | 1.08     |
<!-- /generated:apps:linux:summary -->

<!-- generated:apps:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### apps

| Workload                | system   | bcmalloc      | mimalloc    | jemalloc  | snmalloc   |
| ----------------------- | -------- | ------------- | ----------- | --------- | ---------- |
| json (MB/s)             | 127.5    | **191.7**     | 178.2       | 167.2     | 179.1      |
| regex (MB/s)            | 1004.0   | **1067.0**    | 1061.0      | 1044.0    | **1067.0** |
| syn (MB/s)              | 7.08     | **10.6**      | 9.91        | 8.98      | 9.53       |
| http (kreq/s)           | 95.2     | **115.6**     | 107.1       | 112.4     | 111.4      |
| tokio channels (Mmsg/s) | 1.21     | 1.84          | 1.36        | **1.96**  | 1.73       |
| kv store (ops/s)        | 85200.0  | 86880.0       | **90850.0** | 86210.0   | 87060.0    |
| http many (req/s)       | 140900.0 | **313200.0**  | 277300.0    | 294600.0  | 300000.0   |
| rayon (records/s)       | 693700.0 | **2681000.0** | 1374000.0   | 1567000.0 | 1705000.0  |

### apps, cold

| Workload                | system   | bcmalloc      | mimalloc  | jemalloc  | snmalloc    |
| ----------------------- | -------- | ------------- | --------- | --------- | ----------- |
| json (MB/s)             | 123.7    | **190.9**     | 176.6     | 162.7     | 173.9       |
| regex (MB/s)            | 998.2    | **1064.0**    | 1059.0    | 1033.0    | 1055.0      |
| syn (MB/s)              | 6.92     | **10.5**      | 9.85      | 8.72      | 9.25        |
| http (kreq/s)           | 95.8     | **115.2**     | 106.8     | 112.5     | 111.5       |
| tokio channels (Mmsg/s) | 1.21     | 1.84          | 1.36      | **1.96**  | 1.72        |
| kv store (ops/s)        | 76810.0  | **88940.0**   | 87340.0   | 81480.0   | **83010.0** |
| http many (req/s)       | 136500.0 | **313400.0**  | 276800.0  | 295100.0  | 298500.0    |
| rayon (records/s)       | 903700.0 | **2612000.0** | 1332000.0 | 1445000.0 | 1623000.0   |

### apps, latency (p50 / p99 / p999)

| Workload       | system         | bcmalloc       | mimalloc       | jemalloc       | snmalloc       |
| -------------- | -------------- | -------------- | -------------- | -------------- | -------------- |
| http many (us) | - / 3428.0 / - | - / 1409.0 / - | - / 1590.0 / - | - / 1506.0 / - | - / 1467.0 / - |

### Summary

| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, all workloads   | 0.74   | 1.17     | 1.00     | 1.05     | 1.06     |
| peak resident memory   | 2.01   | 1.56     | 1.00     | 1.56     | 1.47     |
| speed, cold            | 0.76   | 1.18     | 1.00     | 1.03     | 1.05     |
| latency, p99           | 0.46   | 1.13     | 1.00     | 1.06     | 1.08     |

</details>
<!-- /generated:apps:linux -->

## Development suite

Eight groups of synthetic workloads, from single-thread loops to producer and consumer rings, Larson, a pool of workers that starts at once, false sharing, standard collections, resizing, large blocks, latency percentiles and memory after a burst.

<!-- generated:dev:linux:summary -->
| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, pair            | 1.02   | 3.31     | 1.00     | 0.63     | 1.58     |
| speed, bulk            | 0.17   | 1.46     | 1.00     | 0.46     | 0.76     |
| speed, churn           | 0.59   | 1.65     | 1.00     | 1.21     | 1.26     |
| speed, sharing         | 0.28   | 1.81     | 1.00     | 1.47     | 0.94     |
| speed, false sharing   | 0.89   | 1.00     | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.06     | 1.00     | 0.70     | 0.92     |
| speed, resizing        | 1.05   | 1.12     | 1.00     | 0.61     | 0.94     |
| speed, large           | 0.45   | 1.13     | 1.00     | 0.08     | 0.28     |
| speed, all workloads   | 0.57   | 1.66     | 1.00     | 0.79     | 1.04     |
| memory held afterwards | 11.51  | 2.89     | 1.00     | 1.05     | 1.08     |
| peak resident memory   | 1.79   | 1.53     | 1.00     | 1.54     | 1.27     |
| speed, mean of groups  | 0.54   | 1.45     | 1.00     | 0.60     | 0.87     |
| speed, cold            | 0.55   | 1.65     | 1.00     | 0.79     | 0.99     |
| latency, p99           | 0.65   | 1.85     | 1.00     | 1.10     | 1.29     |
<!-- /generated:dev:linux:summary -->

<!-- generated:dev:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### pair

| Workload              | system | bcmalloc  | mimalloc | jemalloc | snmalloc  |
| --------------------- | ------ | --------- | -------- | -------- | --------- |
| pair 16 B (Mops/s)    | 126.0  | **345.5** | 288.6    | 251.3    | 296.3     |
| pair 64 B (Mops/s)    | 130.2  | **345.2** | 245.9    | 249.2    | **285.4** |
| pair 256 B (Mops/s)   | 126.0  | **344.9** | 236.3    | 240.9    | 280.5     |
| pair 1 KiB (Mops/s)   | 128.6  | **343.1** | 200.7    | 217.8    | 260.7     |
| pair 4 KiB (Mops/s)   | 55.6   | **343.3** | 79.3     | 158.5    | 183.8     |
| pair 16 KiB (Mops/s)  | 54.8   | **252.0** | 57.5     | 55.2     | 196.3     |
| pair 64 KiB (Mops/s)  | 54.0   | **252.0** | 57.5     | 4.13     | 184.1     |
| pair 256 KiB (Mops/s) | 57.3   | **139.3** | 57.4     | 4.16     | 20.1      |
| pair 1 MiB (Mops/s)   | 57.0   | **139.5** | 2.46     | 4.17     | 9.26      |

### pair, cold

| Workload              | system | bcmalloc  | mimalloc | jemalloc | snmalloc  |
| --------------------- | ------ | --------- | -------- | -------- | --------- |
| pair 16 B (Mops/s)    | 126.0  | **345.4** | 288.6    | 251.1    | 313.8     |
| pair 64 B (Mops/s)    | 130.3  | **344.4** | 254.4    | 249.0    | **308.6** |
| pair 256 B (Mops/s)   | 130.3  | **344.9** | 236.3    | 241.0    | 280.3     |
| pair 1 KiB (Mops/s)   | 130.3  | **344.5** | 200.5    | 217.8    | 260.5     |
| pair 4 KiB (Mops/s)   | 55.6   | **344.3** | 79.4     | 158.6    | 183.5     |
| pair 16 KiB (Mops/s)  | 54.8   | **250.1** | 57.5     | 55.1     | 196.0     |
| pair 64 KiB (Mops/s)  | 54.0   | **250.6** | 57.5     | 4.14     | 183.8     |
| pair 256 KiB (Mops/s) | 57.1   | **138.3** | 57.3     | 4.16     | 20.2      |
| pair 1 MiB (Mops/s)   | 56.6   | **131.7** | 2.46     | 4.17     | 9.24      |

### bulk

| Workload                     | system | bcmalloc | mimalloc  | jemalloc | snmalloc |
| ---------------------------- | ------ | -------- | --------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 21.1   | 158.4    | **177.4** | 51.5     | 123.2    |
| bulk 32 B shuffled (Mops/s)  | 8.42   | **96.2** | 52.0      | 43.6     | 57.7     |
| bulk 512 B shuffled (Mops/s) | 6.76   | **53.1** | 28.1      | 11.2     | 15.8     |

### bulk, cold

| Workload                     | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | --------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 24.7   | **142.9** | **134.7** | 40.6     | 66.0     |
| bulk 32 B shuffled (Mops/s)  | 9.25   | **89.5**  | 46.2      | 36.0     | 40.3     |
| bulk 512 B shuffled (Mops/s) | 4.54   | **33.8**  | 21.8      | 6.05     | 7.38     |

### churn

| Workload                            | system | bcmalloc   | mimalloc   | jemalloc | snmalloc  |
| ----------------------------------- | ------ | ---------- | ---------- | -------- | --------- |
| churn small (Mops/s)                | 60.6   | **122.9**  | 71.8       | 107.5    | **124.8** |
| churn medium (Mops/s)               | 36.6   | **120.2**  | 69.3       | 82.2     | 81.4      |
| churn mixed (Mops/s)                | 39.1   | **119.9**  | 69.3       | 87.0     | 87.9      |
| churn skewed (Mops/s)               | 51.2   | **133.7**  | 74.0       | 119.7    | 121.3     |
| churn mixed 4 threads (Mops/s)      | 151.6  | **484.4**  | 319.7      | 337.7    | 343.7     |
| churn mixed 8 threads (Mops/s)      | 301.6  | **956.6**  | 596.4      | 667.9    | 680.1     |
| churn mixed 16 threads (Mops/s)     | 599.4  | **1872.0** | 1116.0     | 1327.0   | 1353.0    |
| churn skewed 8 threads (Mops/s)     | 384.9  | **1046.0** | 744.6      | 926.1    | 953.2     |
| churn mixed oversubscribed (Mops/s) | 971.7  | **3113.0** | **2166.0** | 2243.0   | 2307.0    |
| churn large set (Mops/s)            | 4.77   | **22.5**   | 6.98       | 9.26     | 10.2      |
| churn with work (Mops/s)            | 1.88   | **2.09**   | **2.07**   | **1.94** | **2.01**  |

### churn, cold

| Workload                            | system | bcmalloc   | mimalloc | jemalloc | snmalloc  |
| ----------------------------------- | ------ | ---------- | -------- | -------- | --------- |
| churn small (Mops/s)                | 60.9   | 121.7      | 71.5     | 107.2    | **125.0** |
| churn medium (Mops/s)               | 36.5   | **118.7**  | 69.4     | 81.2     | 80.2      |
| churn mixed (Mops/s)                | 39.0   | **118.4**  | 67.2     | 85.9     | 86.8      |
| churn skewed (Mops/s)               | 50.4   | **132.0**  | 73.5     | 118.4    | 119.9     |
| churn mixed 4 threads (Mops/s)      | 149.1  | **474.6**  | 292.8    | 337.3    | 337.9     |
| churn mixed 8 threads (Mops/s)      | 291.9  | **926.0**  | 613.8    | 664.3    | 674.7     |
| churn mixed 16 threads (Mops/s)     | 558.4  | **1768.0** | 1176.0   | 1325.0   | 1318.0    |
| churn skewed 8 threads (Mops/s)     | 382.1  | **1031.0** | 753.3    | 919.9    | 942.2     |
| churn mixed oversubscribed (Mops/s) | 789.0  | **3099.0** | 2193.0   | 2310.0   | 2242.0    |
| churn large set (Mops/s)            | 3.67   | **17.8**   | 6.49     | 6.07     | 5.98      |
| churn with work (Mops/s)            | 1.89   | **2.09**   | **2.07** | 1.94     | **2.03**  |

### sharing

| Workload                        | system | bcmalloc  | mimalloc | jemalloc  | snmalloc |
| ------------------------------- | ------ | --------- | -------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 143.9  | **767.5** | 513.6    | 603.7     | 542.5    |
| ring 4 threads (Mops/s)         | 9.77   | 74.1      | 22.2     | **117.6** | 33.7     |
| ring 8 threads (Mops/s)         | 17.4   | 146.1     | 44.0     | **228.7** | 66.9     |
| channel 1 pair (Mops/s)         | 1.24   | 9.02      | 5.71     | **10.5**  | 5.50     |
| channel 4 pairs (Mops/s)        | 4.76   | 33.7      | 21.5     | **39.2**  | 21.9     |
| shared table 8 threads (Mops/s) | 4.26   | **78.6**  | 30.9     | 68.1      | 21.3     |
| thread lifecycle (Mops/s)       | 69.2   | **74.2**  | 69.7     | 50.4      | 67.0     |
| worker start (Mops/s)           | 6.80   | **51.2**  | **50.4** | 6.25      | 19.5     |

### sharing, cold

| Workload                        | system | bcmalloc  | mimalloc | jemalloc  | snmalloc |
| ------------------------------- | ------ | --------- | -------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 141.6  | **751.7** | 491.7    | 585.3     | 540.5    |
| ring 4 threads (Mops/s)         | 9.74   | 73.9      | 22.1     | **115.9** | 33.8     |
| ring 8 threads (Mops/s)         | 17.4   | 144.8     | 43.6     | **223.2** | 67.2     |
| channel 1 pair (Mops/s)         | 1.21   | 9.49      | 5.69     | **10.2**  | 5.48     |
| channel 4 pairs (Mops/s)        | 4.77   | 32.7      | 21.4     | **37.8**  | 21.9     |
| shared table 8 threads (Mops/s) | 4.26   | **77.8**  | 31.0     | 67.3      | 21.3     |
| thread lifecycle (Mops/s)       | 69.1   | **73.9**  | 69.1     | 49.9      | 65.9     |
| worker start (Mops/s)           | 1.24   | **17.8**  | **23.5** | 4.67      | 6.47     |

### false sharing

| Workload                         | system  | bcmalloc    | mimalloc | jemalloc    | snmalloc    |
| -------------------------------- | ------- | ----------- | -------- | ----------- | ----------- |
| cache scratch 8 threads (Mops/s) | 47660.0 | **59790.0** | 59760.0  | **59770.0** | **59800.0** |
| cache thrash 8 threads (Mops/s)  | 59640.0 | 59780.0     | 59720.0  | 59780.0     | **59850.0** |

### false sharing, cold

| Workload                         | system  | bcmalloc    | mimalloc | jemalloc | snmalloc    |
| -------------------------------- | ------- | ----------- | -------- | -------- | ----------- |
| cache scratch 8 threads (Mops/s) | 42130.0 | **59770.0** | 59740.0  | 59590.0  | **59780.0** |
| cache thrash 8 threads (Mops/s)  | 59630.0 | 59760.0     | 59690.0  | 59600.0  | **59810.0** |

### collections

| Workload                        | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | --------- | -------- | -------- |
| hash map (Mops/s)               | 3.87   | **8.83**  | 7.12      | 6.62     | 7.22     |
| btree map (Mops/s)              | 2.79   | **5.33**  | 4.52      | 4.66     | 4.42     |
| strings (Mops/s)                | 6.01   | **7.14**  | 6.83      | 6.02     | **7.14** |
| linked list (Mops/s)            | 88.6   | 157.3     | **169.2** | 76.5     | 129.8    |
| binary trees (Mops/s)           | 63.9   | 101.9     | **106.3** | 59.1     | 91.7     |
| tree rewrite (Mops/s)           | 37.0   | **119.8** | 109.4     | 55.9     | 106.7    |
| binary trees with work (Mops/s) | 45.8   | **50.4**  | 49.0      | 37.4     | 42.4     |

### collections, cold

| Workload                        | system | bcmalloc  | mimalloc  | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | --------- | -------- | -------- |
| hash map (Mops/s)               | 4.29   | **8.66**  | 6.82      | 6.07     | 5.79     |
| btree map (Mops/s)              | 3.50   | **5.26**  | 4.39      | 4.35     | 4.12     |
| strings (Mops/s)                | 5.68   | **7.12**  | 6.80      | 5.92     | 7.02     |
| linked list (Mops/s)            | 73.5   | **148.5** | **154.4** | 66.6     | 100.9    |
| binary trees (Mops/s)           | 58.1   | 94.4      | **105.5** | 56.6     | 85.4     |
| tree rewrite (Mops/s)           | 45.2   | **119.5** | 110.2     | 55.7     | 106.8    |
| binary trees with work (Mops/s) | 44.9   | **50.3**  | **49.3**  | 37.2     | 40.1     |

### resizing

| Workload                | system     | bcmalloc | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | -------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | **1815.0** | 1555.0   | 1335.0   | 267.7    | 1006.0   |
| string growth (Mops/s)  | **1871.0** | 1790.0   | 1781.0   | 1810.0   | 1692.0   |
| many vectors (Mops/s)   | **326.7**  | 271.0    | 264.1    | 271.0    | 295.4    |
| realloc random (Mops/s) | 5.36       | **10.1** | 7.79     | 5.26     | 7.46     |

### resizing, cold

| Workload                | system     | bcmalloc   | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | ---------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | 1421.0     | **1467.0** | 1237.0   | 261.0    | 810.6    |
| string growth (Mops/s)  | **1806.0** | 1763.0     | 1755.0   | 1754.0   | 1629.0   |
| many vectors (Mops/s)   | **322.1**  | 267.3      | 260.5    | 244.3    | 269.9    |
| realloc random (Mops/s) | 5.36       | **10.1**   | 7.76     | 5.24     | 7.41     |

### large

| Workload               | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.21   | **1.18** | 0.97     | 0.64     | 0.58     |
| large blocks (Mops/s)  | 0.10   | **0.11** | 0.10     | 0.00     | 0.01     |

### large, cold

| Workload               | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.21   | **1.15** | 0.92     | 0.54     | 0.54     |
| large blocks (Mops/s)  | 0.03   | **0.09** | 0.06     | 0.00     | 0.01     |

### memory

| Workload              | system    | bcmalloc | mimalloc | jemalloc | snmalloc  |
| --------------------- | --------- | -------- | -------- | -------- | --------- |
| burst retention (MiB) | **0.20**  | 10.7     | 264.0    | 269.0    | 261.3     |
| half freed (MiB)      | 183.2     | 157.4    | 156.0    | 157.0    | **153.4** |
| phase churn (MiB)     | **138.1** | 185.3    | 182.7    | 155.9    | 149.7     |

### latency

| Workload                     | system | bcmalloc | mimalloc | jemalloc  | snmalloc |
| ---------------------------- | ------ | -------- | -------- | --------- | -------- |
| latency churn 1 thread (ns)  | 19.4   | **7.03** | 10.9     | 18.5      | 7.50     |
| latency churn 8 threads (ns) | 20.3   | **7.19** | 9.45     | 18.8      | 8.91     |
| latency remote frees (ns)    | 488.1  | 161.9    | 498.8    | **112.2** | 358.0    |

### latency, latency (p50 / p99 / p999)

| Workload                     | system               | bcmalloc             | mimalloc             | jemalloc             | snmalloc             |
| ---------------------------- | -------------------- | -------------------- | -------------------- | -------------------- | -------------------- |
| latency churn 1 thread (ns)  | 11.6 / 19.4 / 70.8   | 4.06 / 7.03 / 9.61   | 7.81 / 10.9 / 17.8   | 5.16 / 18.5 / 23.4   | 5.00 / 7.50 / 15.6   |
| latency churn 8 threads (ns) | 12.0 / 20.3 / 70.2   | 4.06 / 7.19 / 10.5   | 6.01 / 9.45 / 15.2   | 5.16 / 18.8 / 23.9   | 5.00 / 8.91 / 20.4   |
| latency remote frees (ns)    | 74.2 / 488.1 / 707.0 | 20.9 / 161.9 / 218.9 | 57.2 / 498.8 / 707.3 | 41.2 / 112.2 / 193.1 | 26.7 / 358.0 / 489.9 |

### Summary

| Compared with mimalloc | system | bcmalloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| speed, pair            | 1.02   | 3.31     | 1.00     | 0.63     | 1.58     |
| speed, bulk            | 0.17   | 1.46     | 1.00     | 0.46     | 0.76     |
| speed, churn           | 0.59   | 1.65     | 1.00     | 1.21     | 1.26     |
| speed, sharing         | 0.28   | 1.81     | 1.00     | 1.47     | 0.94     |
| speed, false sharing   | 0.89   | 1.00     | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.06     | 1.00     | 0.70     | 0.92     |
| speed, resizing        | 1.05   | 1.12     | 1.00     | 0.61     | 0.94     |
| speed, large           | 0.45   | 1.13     | 1.00     | 0.08     | 0.28     |
| speed, all workloads   | 0.57   | 1.66     | 1.00     | 0.79     | 1.04     |
| memory held afterwards | 11.51  | 2.89     | 1.00     | 1.05     | 1.08     |
| peak resident memory   | 1.79   | 1.53     | 1.00     | 1.54     | 1.27     |
| speed, mean of groups  | 0.54   | 1.45     | 1.00     | 0.60     | 0.87     |
| speed, cold            | 0.55   | 1.65     | 1.00     | 0.79     | 0.99     |
| latency, p99           | 0.65   | 1.85     | 1.00     | 1.10     | 1.29     |

</details>
<!-- /generated:dev:linux -->
