# Benchmarks

mailloc against the system allocator, mimalloc, jemalloc and snmalloc on three sets of programs. The development suite of 52 synthetic workloads is the primary tuning suite. The eight Rust programs and the C and C++ programs of [mimalloc-bench](https://github.com/daanx/mimalloc-bench) are separate evaluation suites that show whether the gains carry over to code written for other purposes (two choices were informed by mimalloc-bench: `sh8bench` informed the 1 MiB spill budget, and linker code-placement noise on `sh6bench` and `mstress` motivated aligning functions in the C library to 64 bytes).

![For every suite and every other allocator, one dot per workload showing how much faster mailloc is](assets/benchmarks.svg)

Every number on this page, and the figure, comes from [benchmarks.json](benchmarks.json). The benchmark commands record their results there, and `just mailloc-bench-render` renders this page's tables, the table in the README and the figure from it. CI fails when they are out of date.

## Method

- **Machine.** All three suites ran on dedicated 16-core AMD EPYC 9R45 virtual machines (`c8a.4xlarge`, one per suite) with Ubuntu 24.04.5 LTS, Linux 7.0.0, glibc 2.39 and transparent huge pages set to `madvise`. The [machines table](#machines) gives the exact systems. Every result on this page is from Linux. A laptop under other load is too noisy to tell allocators apart, so there are no macOS results.
- **Versions.** Every suite runs mimalloc as `commonware-allocator` vendors it, at the release in [`allocator/mimalloc/VERSION`](../mimalloc/VERSION), which was 3.5.3 for these results. The Rust suites use it with `Config::DEFAULT`, because the workspace cannot link a second copy of mimalloc, next to tikv-jemallocator 0.7.0 (jemalloc 5.3.1) and snmalloc-rs 0.7.6. mimalloc-bench pins mimalloc 1.8.2, so its mimalloc was built from the same vendored sources, next to jemalloc 5.4.0 and snmalloc 0.7.6. Rust is 1.100.1 (with `nightly-2026-11-26` for mailloc's C library). The Rust benchmark suites and mailloc's C library are built with Cargo's `mailloc` profile (`lto = "fat"`, `codegen-units = 1`, `overflow-checks = false`, with debug info disabled on `snmalloc-sys` so CMake builds it optimized). mailloc's C library for mimalloc-bench is additionally built with `-Z tls-model=initial-exec`, `-C panic=abort`, and every function aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`), because where the linker happened to put malloc, calloc and free within a cache line moved sh6bench and mstress by 4% to 8% from one build to the next. The other allocators are built with the flags of their own build systems, and the vendored mimalloc as before.
- **Runs.** Every Rust workload runs ten times per allocator, in a fresh process each time, with the allocators taking turns in a rotating order. The tables show medians, and bold marks the best median and every median whose 95% bootstrap interval overlaps it. The cold rows are the first pass of each workload and the others the steady state. Each mimalloc-bench program ran ten times per allocator through `scripts/mbrun.py`, which runs the suite's own binaries with their arguments but times them in nanoseconds, rotates the allocators within every run, and repeats a program that finishes in a fraction of a second several times within one sample, so that a timer tick does not decide it. Its table shows the median time of one repetition and the median peak resident memory. The programs that report their own throughput, larson, rptest, xmalloc-test, glibc-thread and redis, are scored by it and converted to a time as mimalloc-bench's `bench.sh` converts it.
- **Reproducing.** The recipes are in [`allocator/justfile`](../justfile). `just mailloc-bench`, `just mailloc-bench-apps` and `just mailloc-mbrun` run the three sets, and `just mailloc-mimalloc-bench` runs mimalloc-bench's own driver. `just mailloc-bench --save PATH` keeps the raw samples, `just mailloc-bench --load PATH` prints their report again, and `just mailloc-bench-compare OLD NEW` compares two of them.

## Summary

<!-- generated:overview -->
| Compared with mimalloc             | system | mailloc | jemalloc | snmalloc |
| ---------------------------------- | ------ | ------- | -------- | -------- |
| development suite, Linux, speed    | 0.58   | 1.81    | 0.80     | 1.00     |
| Rust programs, Linux, speed        | 0.69   | 1.18    | 1.07     | 1.06     |
| mimalloc-bench, Linux, speed       | -      | 1.04    | 0.80     | 0.95     |
| mimalloc-bench, Linux, peak memory | -      | 1.41    | 1.31     | 1.35     |
<!-- /generated:overview -->

Each figure is mimalloc's time or peak memory divided by the other allocator's, so above 1.00 means faster or smaller. It is the geometric mean over the suite's speed workloads, or over its programs for memory.

mailloc is the fastest allocator on the development suite. It leads six of the eight groups, by 47% or more over the next allocator in pair, bulk, churn and sharing, and by 15% in collections and 9% in large. In false sharing the four custom allocators tie, with the system allocator 4% behind. The system allocator leads resizing, where mailloc is 1% ahead of mimalloc. System is the fastest there on vec growth, string growth and many vectors, on the last 4.4 times as fast as any other, and mimalloc is 74% faster than mailloc on string growth. That workload spends nearly all of its time in a loop of eight instructions that appends one byte, and a binary runs the loop at about 2130 or about 3710 million bytes a second by where its build placed it, whichever the allocator. With the loop placed alike, mailloc and mimalloc are level. Within the sharing group mailloc leads mimalloc on every warm workload (including channel 1 pair at 12.2 to 5.51 million ops a second); jemalloc is 13% faster than mailloc on channel 1 pair, with overlapping intervals, and 23% faster on channel 4 pairs. In the first pass of `worker start`, where twice as many threads as cores start together, mimalloc hands out 29.7 million blocks a second and mailloc 17.6 million, with intervals that slightly overlap. In the passes after it mailloc has the higher median, 66.9 million to 57.7 million, with intervals that overlap. The threads of mailloc stop in that first pass for the steps that commit its region, 64 MiB at a time, which section 3 of [DESIGN.md](DESIGN.md) describes. mailloc is the fastest on the Rust programs, has the lowest peak resident memory among the four custom allocators, and has the best median on six of the eight: jemalloc is 4% faster on tokio channels and 3% faster on the key-value store. On mimalloc-bench it is 4% ahead of mimalloc, both of them ahead of snmalloc and jemalloc, and holds 71% of mimalloc's peak memory, the least of the four. It has the best median on 16 of the 27 programs there, including mstressN, sh6benchN, sh8benchN, xmalloc-testN, leanN, mleak10 and mleak100. snmalloc is faster on glibc-thread by 10%, redis by 6%, and glibc-simple and cfrac by 2% (all with non-overlapping 95% bootstrap intervals), plus cache-scratchN by 2% and espresso, cache-scratch1 and cache-thrash1 by less than 0.2%. mimalloc is faster on cfrac by 1% (non-overlapping), and on cache-scratchN, glibc-thread, rocksdb, rbstress1, gs, cache-thrash1 and cache-scratch1 with overlapping intervals. jemalloc is faster on cache-scratchN by 2% and rbstress1 by 1%, both with overlapping intervals.

## Machines

<!-- generated:machines -->
| Suite                    | Machine                                        | Runs | Date       |
| ------------------------ | ---------------------------------------------- | ---- | ---------- |
| development suite, Linux | AMD EPYC 9R45, Ubuntu 24.04.5 LTS, Linux 7.0.0 | 10   | 2026-12-18 |
| Rust programs, Linux     | AMD EPYC 9R45, Ubuntu 24.04.5 LTS, Linux 7.0.0 | 10   | 2026-12-18 |
| mimalloc-bench, Linux    | AMD EPYC 9R45, Ubuntu 24.04.5 LTS, Linux 7.0.0 | 10   | 2026-12-18 |
<!-- /generated:machines -->

## mimalloc-bench

The geometric means, then the wall time in seconds and the peak resident memory in MiB of every program, as `time / memory`, with the best of each in bold. Two programs of the suite are left out: lua, because its sources are not part of the suite as built, and linux, because building it needs flex, bison and libelf, which the machine does not have.

<!-- generated:mimalloc-bench:linux -->
| Compared with mimalloc | mailloc | mimalloc | snmalloc | jemalloc |
| ---------------------- | ------- | -------- | -------- | -------- |
| speed                  | 1.04    | 1.00     | 0.95     | 0.80     |
| peak resident memory   | 1.41    | 1.00     | 1.35     | 1.31     |

| Program        | mailloc               | mimalloc          | snmalloc            | jemalloc          |
| -------------- | --------------------- | ----------------- | ------------------- | ----------------- |
| cfrac          | 2.602 / 3.5           | 2.565 / 4.6       | **2.558** / **3.5** | 2.661 / 5.5       |
| espresso       | 2.782 / **4.1**       | 2.808 / 10.3      | **2.778** / 4.5     | 2.868 / 6.1       |
| barnes         | **1.466** / 64.8      | 1.481 / 66.0      | 1.530 / **58.1**    | 1.536 / 59.7      |
| redis          | 1.900 / 11.3          | 2.000 / 20.1      | **1.800** / **8.0** | 2.320 / 9.9       |
| larsonN        | **1.473** / 176.6     | 1.617 / 170.2     | 1.859 / 238.0       | 1.803 / **155.8** |
| larsonN-sized  | **1.511** / 175.5     | 1.646 / 168.9     | 1.830 / 241.0       | 1.725 / **158.2** |
| mstressN       | **0.341** / 337.6     | 0.354 / 538.9     | 0.459 / 443.0       | 0.773 / **274.2** |
| rptestN        | **0.122** / 145.6     | 0.144 / 131.8     | 0.147 / 109.4       | 0.207 / **94.5**  |
| gs             | 0.168 / 40.1          | **0.167** / 51.5  | 0.176 / **36.1**    | 0.176 / 37.6      |
| alloc-test1    | **2.244** / 16.6      | 2.264 / 16.4      | 2.286 / 13.8        | 2.257 / **12.9**  |
| alloc-testN    | **2.169** / 17.9      | 2.197 / 60.4      | 2.178 / **16.4**    | 2.180 / 16.6      |
| sh6benchN      | **0.061** / 264.5     | 0.063 / **214.4** | 0.084 / 263.8       | 0.125 / 222.9     |
| sh8benchN      | **0.139** / 195.1     | 0.147 / 314.4     | 0.161 / **160.7**   | 0.317 / 164.0     |
| xmalloc-testN  | **0.119** / 75.6      | 0.209 / **66.3**  | 0.131 / 109.3       | 0.187 / 140.8     |
| cache-scratch1 | 0.801 / 4.3           | 0.800 / 6.2       | **0.800** / **4.1** | 0.801 / 4.6       |
| cache-scratchN | 0.054 / 4.3           | **0.053** / 6.2   | **0.053** / **4.2** | 0.053 / 4.7       |
| cache-thrash1  | 0.897 / 4.3           | **0.896** / 6.2   | 0.896 / **4.1**     | 0.897 / 4.6       |
| cache-thrashN  | **0.059** / 4.3       | 0.059 / 6.2       | 0.059 / **4.1**     | 0.060 / 4.7       |
| glibc-simple   | 0.942 / **2.6**       | 0.990 / 4.0       | **0.923** / 2.9     | 1.327 / 4.8       |
| glibc-thread   | 0.277 / **8.4**       | 0.272 / 48.3      | **0.252** / 13.2    | 0.282 / 10.9      |
| rocksdb        | 2.647 / 105.7         | **2.635** / 143.8 | 2.753 / 107.2       | 2.752 / **104.2** |
| leanN          | **8.414** / 261.9     | 8.535 / 332.0     | 8.458 / 248.1       | 8.618 / **221.8** |
| malloc-large   | **0.595** / 579.8     | 0.595 / 592.0     | 1.960 / 660.0       | 8.267 / **428.8** |
| mleak10        | **0.084** / **2.4**   | 0.085 / 4.2       | 0.086 / 2.8         | 0.092 / 5.0       |
| mleak100       | **0.828** / **2.3**   | 0.834 / 4.2       | 0.840 / 2.8         | 0.890 / 5.0       |
| rbstress1      | 2.136 / 119.0         | 2.129 / 126.6     | 2.140 / **117.4**   | **2.111** / 119.0 |
| rbstressN      | **1.966** / **129.6** | 1.991 / 152.7     | 1.998 / 170.9       | 1.971 / 154.4     |
<!-- /generated:mimalloc-bench:linux -->

## Rust programs

Each program is a crate written for its own purpose and driven with a fixed input. They are built on serde_json, regex, syn, a hyper server with eight clients and one with 256, tokio channels, a fjall key-value store and a rayon pipeline.

<!-- generated:apps:linux:summary -->
| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, all workloads   | 0.69   | 1.18    | 1.00     | 1.07     | 1.06     |
| peak resident memory   | 1.81   | 1.46    | 1.00     | 1.45     | 1.43     |
| speed, cold            | 0.75   | 1.18    | 1.00     | 1.07     | 1.09     |
| latency, p99           | 0.37   | 1.07    | 1.00     | 1.03     | 0.98     |
<!-- /generated:apps:linux:summary -->

<!-- generated:apps:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### apps

| Workload                | system      | mailloc       | mimalloc   | jemalloc     | snmalloc     |
| ----------------------- | ----------- | ------------- | ---------- | ------------ | ------------ |
| json (MB/s)             | 153.4       | **253.5**     | 234.8      | 222.5        | 232.4        |
| regex (MB/s)            | 1294.0      | **1412.0**    | **1406.0** | 1366.0       | 1400.0       |
| syn (MB/s)              | 8.48        | **13.2**      | 12.4       | 11.1         | 11.3         |
| http (kreq/s)           | 153.5       | **247.4**     | **226.0**  | 204.9        | 203.4        |
| tokio channels (Mmsg/s) | 1.46        | 2.26          | 1.72       | **2.34**     | 2.29         |
| kv store (ops/s)        | **42120.0** | 41740.0       | 41930.0    | **42800.0**  | **42190.0**  |
| http many (req/s)       | 209100.0    | **557700.0**  | 513800.0   | **538700.0** | **530300.0** |
| rayon (records/s)       | 647300.0    | **2547000.0** | 1224000.0  | 1877000.0    | 1803000.0    |

### apps, cold

| Workload                | system    | mailloc       | mimalloc    | jemalloc  | snmalloc     |
| ----------------------- | --------- | ------------- | ----------- | --------- | ------------ |
| json (MB/s)             | 150.4     | **252.7**     | 235.5       | 218.5     | 227.7        |
| regex (MB/s)            | 1290.0    | **1404.0**    | **1400.0**  | 1354.0    | 1388.0       |
| syn (MB/s)              | 8.37      | **13.2**      | 12.3        | 10.8      | 11.2         |
| http (kreq/s)           | 160.1     | **218.1**     | **205.8**   | **208.5** | **207.2**    |
| tokio channels (Mmsg/s) | 1.49      | 2.25          | 1.73        | **2.36**  | 2.28         |
| kv store (ops/s)        | 42600.0   | **42340.0**   | **41970.0** | 42810.0   | **43210.0**  |
| http many (req/s)       | 207900.0  | **580200.0**  | 513800.0    | 542800.0  | **557200.0** |
| rayon (records/s)       | 1061000.0 | **2450000.0** | 1222000.0   | 1771000.0 | 1861000.0    |

### apps, latency (p50 / p99 / p999)

| Workload       | system         | mailloc       | mimalloc      | jemalloc      | snmalloc      |
| -------------- | -------------- | ------------- | ------------- | ------------- | ------------- |
| http many (us) | - / 2361.0 / - | - / 823.5 / - | - / 879.5 / - | - / 855.0 / - | - / 901.0 / - |

### Summary

| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, all workloads   | 0.69   | 1.18    | 1.00     | 1.07     | 1.06     |
| peak resident memory   | 1.81   | 1.46    | 1.00     | 1.45     | 1.43     |
| speed, cold            | 0.75   | 1.18    | 1.00     | 1.07     | 1.09     |
| latency, p99           | 0.37   | 1.07    | 1.00     | 1.03     | 0.98     |

</details>
<!-- /generated:apps:linux -->

## Development suite

Eight groups of synthetic workloads, from single-thread loops to producer and consumer rings, Larson, a pool of workers that starts at once, false sharing, standard collections, resizing, large blocks, latency percentiles and memory after a burst.

<!-- generated:dev:linux:summary -->
| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, pair            | 1.22   | 3.79    | 1.00     | 0.69     | 1.64     |
| speed, bulk            | 0.16   | 1.97    | 1.00     | 0.48     | 0.67     |
| speed, churn           | 0.49   | 1.58    | 1.00     | 1.06     | 1.07     |
| speed, sharing         | 0.26   | 2.41    | 1.00     | 1.64     | 0.92     |
| speed, false sharing   | 0.96   | 1.00    | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.59   | 1.15    | 1.00     | 0.67     | 0.90     |
| speed, resizing        | 1.48   | 1.01    | 1.00     | 0.63     | 0.78     |
| speed, large           | 0.69   | 1.09    | 1.00     | 0.10     | 0.46     |
| speed, all workloads   | 0.58   | 1.81    | 1.00     | 0.80     | 1.00     |
| memory held afterwards | 11.51  | 2.89    | 1.00     | 1.04     | 1.08     |
| peak resident memory   | 1.65   | 1.40    | 1.00     | 1.47     | 1.24     |
| speed, mean of groups  | 0.59   | 1.56    | 1.00     | 0.63     | 0.88     |
| speed, cold            | 0.56   | 1.75    | 1.00     | 0.79     | 0.96     |
| latency, p99           | 0.70   | 2.37    | 1.00     | 1.10     | 1.16     |
<!-- /generated:dev:linux:summary -->

<!-- generated:dev:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### pair

| Workload              | system | mailloc   | mimalloc | jemalloc | snmalloc |
| --------------------- | ------ | --------- | -------- | -------- | -------- |
| pair 16 B (Mops/s)    | 213.3  | **560.9** | 491.5    | 426.9    | 404.4    |
| pair 64 B (Mops/s)    | 213.2  | **570.9** | 371.8    | 421.7    | 389.8    |
| pair 256 B (Mops/s)   | 213.4  | **570.4** | 335.7    | 380.6    | 408.4    |
| pair 1 KiB (Mops/s)   | 213.3  | **535.0** | 327.3    | 313.3    | 383.6    |
| pair 4 KiB (Mops/s)   | 89.6   | **572.1** | 95.9     | 235.0    | 241.2    |
| pair 16 KiB (Mops/s)  | 84.4   | **410.7** | 72.1     | 73.6     | 269.3    |
| pair 64 KiB (Mops/s)  | 86.9   | **394.8** | 72.1     | 5.74     | 264.4    |
| pair 256 KiB (Mops/s) | 92.1   | **188.8** | 72.0     | 5.71     | 28.9     |
| pair 1 MiB (Mops/s)   | 91.8   | **185.6** | 2.72     | 5.71     | 14.0     |

### pair, cold

| Workload              | system | mailloc   | mimalloc | jemalloc | snmalloc |
| --------------------- | ------ | --------- | -------- | -------- | -------- |
| pair 16 B (Mops/s)    | 213.3  | **560.8** | 491.0    | 426.4    | 404.0    |
| pair 64 B (Mops/s)    | 213.1  | **568.0** | 371.7    | 421.1    | 388.4    |
| pair 256 B (Mops/s)   | 213.4  | **498.7** | 332.7    | 380.1    | 405.4    |
| pair 1 KiB (Mops/s)   | 213.0  | **534.3** | 327.1    | 312.0    | 384.7    |
| pair 4 KiB (Mops/s)   | 89.5   | **570.7** | 95.8     | 231.9    | 240.4    |
| pair 16 KiB (Mops/s)  | 84.2   | **408.8** | 72.0     | 73.1     | 272.8    |
| pair 64 KiB (Mops/s)  | 86.6   | **393.2** | 72.0     | 5.73     | 253.6    |
| pair 256 KiB (Mops/s) | 92.0   | **186.8** | 71.9     | 5.68     | 28.6     |
| pair 1 MiB (Mops/s)   | 90.7   | **179.5** | 2.72     | 5.70     | 14.0     |

### bulk

| Workload                     | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | -------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 38.4   | **336.0** | 272.9    | 77.8     | 140.1    |
| bulk 32 B shuffled (Mops/s)  | 9.44   | **191.5** | 69.1     | 68.6     | 79.2     |
| bulk 512 B shuffled (Mops/s) | 8.54   | **86.7**  | 38.6     | 14.9     | 19.4     |

### bulk, cold

| Workload                     | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | -------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 43.6   | **274.4** | 214.7    | 61.9     | 90.2     |
| bulk 32 B shuffled (Mops/s)  | 10.8   | **166.1** | 64.6     | 57.1     | 61.3     |
| bulk 512 B shuffled (Mops/s) | 6.36   | **55.9**  | 31.9     | 9.47     | 11.2     |

### churn

| Workload                            | system | mailloc    | mimalloc | jemalloc | snmalloc |
| ----------------------------------- | ------ | ---------- | -------- | -------- | -------- |
| churn small (Mops/s)                | 81.5   | **190.7**  | 173.3    | 152.0    | 174.1    |
| churn medium (Mops/s)               | 47.8   | **187.5**  | 96.5     | 111.0    | 107.0    |
| churn mixed (Mops/s)                | 50.5   | **183.2**  | 116.6    | 117.8    | 115.7    |
| churn skewed (Mops/s)               | 69.5   | **199.8**  | 167.1    | 165.6    | 169.8    |
| churn mixed 4 threads (Mops/s)      | 190.6  | **730.5**  | 424.4    | 457.0    | 452.5    |
| churn mixed 8 threads (Mops/s)      | 377.1  | **1441.0** | 835.7    | 910.4    | 898.3    |
| churn mixed 16 threads (Mops/s)     | 692.3  | **2224.0** | 1557.0   | 1478.0   | 1500.0   |
| churn skewed 8 threads (Mops/s)     | 497.2  | **1558.0** | 1242.0   | 1288.0   | 1325.0   |
| churn mixed oversubscribed (Mops/s) | 706.1  | **2710.0** | 1678.0   | 1693.0   | 1698.0   |
| churn large set (Mops/s)            | 5.25   | **33.7**   | 8.26     | 12.7     | 12.8     |
| churn with work (Mops/s)            | 3.67   | **4.07**   | 3.82     | 4.03     | **4.03** |

### churn, cold

| Workload                            | system | mailloc    | mimalloc | jemalloc | snmalloc |
| ----------------------------------- | ------ | ---------- | -------- | -------- | -------- |
| churn small (Mops/s)                | 81.4   | **190.8**  | 172.0    | 151.7    | 173.8    |
| churn medium (Mops/s)               | 48.0   | **183.8**  | 95.5     | 110.0    | 105.9    |
| churn mixed (Mops/s)                | 50.4   | **181.7**  | 116.2    | 116.7    | 114.9    |
| churn skewed (Mops/s)               | 68.8   | **197.2**  | 165.2    | 164.1    | 168.3    |
| churn mixed 4 threads (Mops/s)      | 187.4  | **719.3**  | 421.3    | 456.8    | 449.6    |
| churn mixed 8 threads (Mops/s)      | 367.3  | **1415.0** | 785.2    | 899.7    | 893.5    |
| churn mixed 16 threads (Mops/s)     | 673.8  | **2223.0** | 1488.0   | 1629.0   | 1451.0   |
| churn skewed 8 threads (Mops/s)     | 493.9  | **1547.0** | 1197.0   | 1279.0   | 1317.0   |
| churn mixed oversubscribed (Mops/s) | 697.0  | **2680.0** | 1698.0   | 1689.0   | 1670.0   |
| churn large set (Mops/s)            | 4.48   | **26.7**   | 7.75     | 9.22     | 8.89     |
| churn with work (Mops/s)            | 3.65   | **4.06**   | 3.80     | 4.02     | 4.01     |

### sharing

| Workload                        | system | mailloc    | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | ---------- | -------- | -------- | -------- |
| larson 8 threads (Mops/s)       | 143.6  | **1331.0** | 805.3    | 850.0    | 730.3    |
| ring 4 threads (Mops/s)         | 10.4   | **205.0**  | 26.7     | 139.2    | 40.5     |
| ring 8 threads (Mops/s)         | 20.4   | **410.9**  | 51.3     | 304.6    | 82.5     |
| channel 1 pair (Mops/s)         | 0.99   | **12.2**   | 5.51     | **13.8** | 5.31     |
| channel 4 pairs (Mops/s)        | 3.87   | 41.1       | 21.3     | **50.5** | 21.1     |
| shared table 8 threads (Mops/s) | 5.06   | **96.1**   | 44.4     | 83.4     | 26.3     |
| thread lifecycle (Mops/s)       | 102.7  | **122.4**  | 117.6    | 88.4     | 115.8    |
| worker start (Mops/s)           | 12.1   | **66.9**   | **57.7** | 11.0     | 24.6     |

### sharing, cold

| Workload                        | system | mailloc    | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | ---------- | -------- | -------- | -------- |
| larson 8 threads (Mops/s)       | 142.0  | **1295.0** | 794.5    | 818.6    | 715.0    |
| ring 4 threads (Mops/s)         | 11.1   | **207.6**  | 24.8     | 182.4    | 36.0     |
| ring 8 threads (Mops/s)         | 20.1   | **403.9**  | 52.3     | 306.6    | 81.8     |
| channel 1 pair (Mops/s)         | 0.99   | 11.3       | 5.66     | **13.3** | 5.44     |
| channel 4 pairs (Mops/s)        | 3.81   | 41.7       | 21.4     | **48.6** | 20.8     |
| shared table 8 threads (Mops/s) | 5.05   | **94.1**   | 45.6     | **86.0** | 26.5     |
| thread lifecycle (Mops/s)       | 100.7  | **120.9**  | 115.8    | 86.8     | 113.7    |
| worker start (Mops/s)           | 1.26   | **17.6**   | **29.6** | 6.24     | 10.5     |

### false sharing

| Workload                         | system  | mailloc     | mimalloc | jemalloc | snmalloc |
| -------------------------------- | ------- | ----------- | -------- | -------- | -------- |
| cache scratch 8 threads (Mops/s) | 54040.0 | **58700.0** | 58600.0  | 58470.0  | 58560.0  |
| cache thrash 8 threads (Mops/s)  | 58080.0 | **58690.0** | 58540.0  | 58490.0  | 58580.0  |

### false sharing, cold

| Workload                         | system  | mailloc     | mimalloc | jemalloc | snmalloc |
| -------------------------------- | ------- | ----------- | -------- | -------- | -------- |
| cache scratch 8 threads (Mops/s) | 49810.0 | **58720.0** | 58600.0  | 58400.0  | 58550.0  |
| cache thrash 8 threads (Mops/s)  | 58140.0 | **58720.0** | 58580.0  | 58430.0  | 58560.0  |

### collections

| Workload                        | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | -------- | -------- | -------- |
| hash map (Mops/s)               | 4.37   | **11.8**  | 9.45     | 8.57     | 8.83     |
| btree map (Mops/s)              | 3.46   | **6.86**  | 6.28     | 6.21     | 5.94     |
| strings (Mops/s)                | 8.80   | **10.6**  | 9.77     | 8.96     | **10.6** |
| linked list (Mops/s)            | 136.8  | **292.7** | 235.0    | 103.0    | 154.2    |
| binary trees (Mops/s)           | 98.2   | **172.0** | 150.5    | 84.6     | 143.5    |
| tree rewrite (Mops/s)           | 53.7   | **190.5** | 154.8    | 72.7     | 152.7    |
| binary trees with work (Mops/s) | 66.8   | **84.9**  | 81.2     | 51.2     | 67.2     |

### collections, cold

| Workload                        | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | -------- | -------- | -------- |
| hash map (Mops/s)               | 5.31   | **11.7**  | 9.53     | 8.28     | 7.74     |
| btree map (Mops/s)              | 4.65   | **6.74**  | 6.19     | 5.92     | 5.67     |
| strings (Mops/s)                | 8.43   | **10.6**  | 9.72     | 8.73     | 10.4     |
| linked list (Mops/s)            | 116.9  | **267.7** | 222.5    | 92.5     | 130.7    |
| binary trees (Mops/s)           | 89.4   | **162.1** | 148.7    | 81.5     | 135.3    |
| tree rewrite (Mops/s)           | 67.2   | **187.4** | 163.6    | 72.6     | 152.1    |
| binary trees with work (Mops/s) | 65.6   | **84.1**  | 80.7     | 51.0     | 67.1     |

### resizing

| Workload                | system     | mailloc  | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | -------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | **3924.0** | 3231.0   | 2647.0   | 539.0    | 1380.0   |
| string growth (Mops/s)  | **3945.0** | 2129.0   | 3708.0   | 3745.0   | 2372.0   |
| many vectors (Mops/s)   | **633.2**  | 139.3    | 130.3    | 143.7    | 135.7    |
| realloc random (Mops/s) | 7.78       | **17.1** | 12.3     | 8.63     | 13.0     |

### resizing, cold

| Workload                | system     | mailloc    | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | ---------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | **2933.0** | **2990.0** | 2435.0   | 520.0    | 1135.0   |
| string growth (Mops/s)  | **3780.0** | 2108.0     | 3646.0   | 3618.0   | 2328.0   |
| many vectors (Mops/s)   | **598.4**  | 137.5      | 129.2    | 138.5    | 132.1    |
| realloc random (Mops/s) | 7.80       | **17.0**   | 12.3     | 8.60     | 12.9     |

### large

| Workload               | system   | mailloc  | mimalloc | jemalloc | snmalloc |
| ---------------------- | -------- | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.33     | **0.91** | 0.80     | 0.62     | 0.67     |
| large blocks (Mops/s)  | **0.09** | 0.08     | 0.08     | 0.00     | 0.02     |

### large, cold

| Workload               | system | mailloc  | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.33   | **0.89** | 0.78     | 0.56     | 0.63     |
| large blocks (Mops/s)  | 0.05   | **0.07** | **0.07** | 0.00     | 0.02     |

### memory

| Workload              | system    | mailloc | mimalloc | jemalloc | snmalloc  |
| --------------------- | --------- | ------- | -------- | -------- | --------- |
| burst retention (MiB) | **0.20**  | 10.7    | 264.0    | 268.5    | 261.3     |
| half freed (MiB)      | 183.2     | 157.4   | 156.0    | 156.8    | **153.4** |
| phase churn (MiB)     | **138.1** | 185.0   | 182.7    | 159.7    | 149.7     |

### latency

| Workload                     | system | mailloc  | mimalloc | jemalloc | snmalloc |
| ---------------------------- | ------ | -------- | -------- | -------- | -------- |
| latency churn 1 thread (ns)  | 15.0   | **4.22** | 5.16     | 13.1     | 5.23     |
| latency churn 8 threads (ns) | 15.9   | **4.38** | 8.59     | 13.6     | 7.66     |
| latency remote frees (ns)    | 275.6  | **91.9** | 506.7    | **94.1** | 363.5    |

### latency, latency (p50 / p99 / p999)

| Workload                     | system               | mailloc             | mimalloc             | jemalloc            | snmalloc             |
| ---------------------------- | -------------------- | ------------------- | -------------------- | ------------------- | -------------------- |
| latency churn 1 thread (ns)  | 8.91 / 15.0 / 31.7   | 2.81 / 4.22 / 5.31  | 3.59 / 5.16 / 6.41   | 3.12 / 13.1 / 16.9  | 3.75 / 5.23 / 11.6   |
| latency churn 8 threads (ns) | 9.38 / 15.9 / 60.2   | 2.81 / 4.38 / 7.50  | 3.59 / 8.59 / 13.4   | 3.12 / 13.6 / 17.4  | 3.75 / 7.66 / 13.4   |
| latency remote frees (ns)    | 76.2 / 275.6 / 415.8 | 4.06 / 91.9 / 126.7 | 16.2 / 506.7 / 794.5 | 14.7 / 94.1 / 145.5 | 17.5 / 363.5 / 531.3 |

### Summary

| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, pair            | 1.22   | 3.79    | 1.00     | 0.69     | 1.64     |
| speed, bulk            | 0.16   | 1.97    | 1.00     | 0.48     | 0.67     |
| speed, churn           | 0.49   | 1.58    | 1.00     | 1.06     | 1.07     |
| speed, sharing         | 0.26   | 2.41    | 1.00     | 1.64     | 0.92     |
| speed, false sharing   | 0.96   | 1.00    | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.59   | 1.15    | 1.00     | 0.67     | 0.90     |
| speed, resizing        | 1.48   | 1.01    | 1.00     | 0.63     | 0.78     |
| speed, large           | 0.69   | 1.09    | 1.00     | 0.10     | 0.46     |
| speed, all workloads   | 0.58   | 1.81    | 1.00     | 0.80     | 1.00     |
| memory held afterwards | 11.51  | 2.89    | 1.00     | 1.04     | 1.08     |
| peak resident memory   | 1.65   | 1.40    | 1.00     | 1.47     | 1.24     |
| speed, mean of groups  | 0.59   | 1.56    | 1.00     | 0.63     | 0.88     |
| speed, cold            | 0.56   | 1.75    | 1.00     | 0.79     | 0.96     |
| latency, p99           | 0.70   | 2.37    | 1.00     | 1.10     | 1.16     |

</details>
<!-- /generated:dev:linux -->
