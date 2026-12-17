# Benchmarks

mailloc against the system allocator, mimalloc, jemalloc and snmalloc on three sets of programs. The development suite of 52 synthetic workloads is the primary tuning suite. The eight Rust programs and the C and C++ programs of [mimalloc-bench](https://github.com/daanx/mimalloc-bench) are separate evaluation suites that show whether the gains carry over to code written for other purposes (two choices were informed by mimalloc-bench: `sh8bench` informed the 1 MiB spill budget, and linker code-placement noise on `sh6bench` and `mstress` motivated aligning functions in the C library to 64 bytes).

![For every suite and every other allocator, one dot per workload showing how much faster mailloc is](assets/benchmarks.svg)

Every number on this page, and the figure, comes from [benchmarks.json](benchmarks.json). The benchmark commands record their results there, and `just mailloc-bench-render` renders this page's tables, the table in the README and the figure from it. CI fails when they are out of date.

## Method

- **Machine.** The development suite and the Rust programs ran on a 16-core AMD EPYC 9R45 virtual machine with Debian 13, glibc 2.41 and transparent huge pages set to `madvise`. mimalloc-bench ran on an idle 32-core AMD EPYC 9354P with Ubuntu 24.04, glibc 2.39, transparent huge pages set to `madvise` and CPU boost on. The [machines table](#machines) gives the exact systems. Every result on this page is from Linux. A laptop under other load is too noisy to tell allocators apart, so there are no macOS results.
- **Versions.** Every suite runs mimalloc as `commonware-allocator` vendors it, at the release in [`allocator/mimalloc/VERSION`](../mimalloc/VERSION), which was 3.5.3 for these results. The Rust suites use it with `Config::DEFAULT`, because the workspace cannot link a second copy of mimalloc, next to tikv-jemallocator 0.7.0 (jemalloc 5.3.1) and snmalloc-rs 0.7.6. mimalloc-bench pins mimalloc 1.8.2, so its mimalloc was built from the same vendored sources, next to jemalloc 5.4.0 and snmalloc 0.7.6. Rust is 1.100. The Rust benchmark suites and mailloc's C library are built with Cargo's `mailloc` profile (`lto = "fat"`, `codegen-units = 1`, `overflow-checks = false`, with debug info disabled on `snmalloc-sys` so CMake builds it optimized). mailloc's C library for mimalloc-bench is additionally built with `-Z tls-model=initial-exec`, `-C panic=abort`, and every function aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`), because where the linker happened to put malloc, calloc and free within a cache line moved sh6bench and mstress by 4% to 8% from one build to the next. The other allocators are built with the flags of their own build systems, and the vendored mimalloc as before.
- **Runs.** Every Rust workload runs ten times per allocator, in a fresh process each time, with the allocators taking turns in a rotating order. The tables show medians, and bold marks the best median and every median whose 95% bootstrap interval overlaps it. The cold rows are the first pass of each workload and the others the steady state. Each mimalloc-bench program ran ten times per allocator through `scripts/mbrun.py`, which runs the suite's own binaries with their arguments but times them in nanoseconds, rotates the allocators within every run, and repeats a program that finishes in a fraction of a second several times within one sample, so that a timer tick does not decide it. Its table shows the median time of one repetition and the median peak resident memory. The programs that report their own throughput, larson, rptest, xmalloc-test, glibc-thread and redis, are scored by it and converted to a time as mimalloc-bench's `bench.sh` converts it.
- **Reproducing.** The recipes are in [`allocator/justfile`](../justfile). `just mailloc-bench`, `just mailloc-bench-apps` and `just mailloc-mbrun` run the three sets, and `just mailloc-mimalloc-bench` runs mimalloc-bench's own driver. `just mailloc-bench --save PATH` keeps the raw samples, `just mailloc-bench --load PATH` prints their report again, and `just mailloc-bench-compare OLD NEW` compares two of them.

## Summary

<!-- generated:overview -->
| Compared with mimalloc             | system | mailloc | jemalloc | snmalloc |
| ---------------------------------- | ------ | ------- | -------- | -------- |
| development suite, Linux, speed    | 0.62   | 1.70    | 0.80     | 1.02     |
| Rust programs, Linux, speed        | 0.73   | 1.17    | 1.07     | 1.07     |
| mimalloc-bench, Linux, speed       | -      | 1.02    | 0.82     | 0.94     |
| mimalloc-bench, Linux, peak memory | -      | 1.45    | 1.37     | 1.39     |
<!-- /generated:overview -->

Each figure is mimalloc's time or peak memory divided by the other allocator's, so above 1.00 means faster or smaller. It is the geometric mean over the suite's speed workloads, or over its programs for memory.

mailloc is the fastest allocator on the development suite. It leads six of the eight groups, by a fifth or more over the next allocator in pair, bulk, churn and sharing, and by 13% in collections and 10% in large. In false sharing all five allocators tie. The system allocator leads resizing, where mailloc is 1% behind mimalloc. It is the fastest there on vec growth, string growth and many vectors, on the last 5.5 times as fast as any other, and mimalloc is 74% faster than mailloc on string growth. That workload spends nearly all of its time in a loop of eight instructions that appends one byte, and a binary runs the loop at about 2140 or about 3750 million bytes a second by where its build placed it, whichever the allocator. With the loop placed alike, mailloc and mimalloc are level. Within the sharing group jemalloc and mimalloc are 96% and 83% faster than mailloc on channel 1 pair, jemalloc is a third faster on channel 4 pairs and ties on ring 4 threads, and mimalloc is 3% faster on thread lifecycle. In the first pass of `worker start`, where twice as many threads as cores start together, mimalloc hands out 29.9 million blocks a second and mailloc 19.9 million, with intervals that do not overlap. In the passes after it mailloc has the higher median, 75.6 million to 54.7 million, with intervals that overlap. The threads of mailloc stop in that first pass for the steps that commit its region, 64 MiB at a time, which section 3 of [DESIGN.md](DESIGN.md) describes. mailloc is the fastest on the Rust programs, and has the best median on six of the eight: jemalloc is 3% faster on http, with intervals that overlap, and 2% faster on the key-value store. On mimalloc-bench it is 2% ahead of mimalloc, both of them ahead of snmalloc and jemalloc, and holds 69% of mimalloc's peak memory, the least of the four. It has the best median, or shares it, on 13 of the 27 programs there. mimalloc is faster on mstress and sh6bench by 5%, on mleak by 3%, and on glibc-simple, cache-scratchN, leanN and cfrac by about half a percent or less. snmalloc is faster on glibc-simple by 6%, redis, glibc-thread and mleak10 by 2%, mleak100 and cfrac by 1%, and cache-scratchN, espresso, cache-thrashN and leanN by less. jemalloc is faster on xmalloc-test by 9% and on rbstress1 by 0.3%. For mstress, sh6bench, glibc-simple and glibc-thread the intervals of mailloc and of the allocator ahead of it overlap. sh6bench is the start of a pool of workers again: it runs for 64 ms, in which 64 threads start together and allocate 280 MiB.

## Machines

<!-- generated:machines -->
| Suite                    | Machine                                                           | Runs | Date       |
| ------------------------ | ----------------------------------------------------------------- | ---- | ---------- |
| development suite, Linux | AMD EPYC 9R45, Debian GNU/Linux 13 (trixie), Linux 7.2.13         | 10   | 2026-12-05 |
| Rust programs, Linux     | AMD EPYC 9R45, Debian GNU/Linux 13 (trixie), Linux 7.2.13         | 10   | 2026-12-05 |
| mimalloc-bench, Linux    | AMD EPYC 9354P 32-Core Processor, Ubuntu 24.04.5 LTS, Linux 6.8.0 | 10   | 2026-12-02 |
<!-- /generated:machines -->

## mimalloc-bench

The geometric means, then the wall time in seconds and the peak resident memory in MiB of every program, as `time / memory`, with the best of each in bold. Two programs of the suite are left out: lua, because its sources are not part of the suite as built, and linux, because building it needs flex, bison and libelf, which the machine does not have.

<!-- generated:mimalloc-bench:linux -->
| Compared with mimalloc | mailloc | mimalloc | snmalloc | jemalloc |
| ---------------------- | ------- | -------- | -------- | -------- |
| speed                  | 1.02    | 1.00     | 0.94     | 0.82     |
| peak resident memory   | 1.45    | 1.00     | 1.39     | 1.37     |

| Program        | mailloc               | mimalloc              | snmalloc            | jemalloc           |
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
| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, all workloads   | 0.73   | 1.17    | 1.00     | 1.07     | 1.07     |
| peak resident memory   | 1.83   | 1.48    | 1.00     | 1.53     | 1.44     |
| speed, cold            | 0.78   | 1.18    | 1.00     | 1.06     | 1.08     |
| latency, p99           | 0.36   | 1.09    | 1.00     | 1.02     | 1.06     |
<!-- /generated:apps:linux:summary -->

<!-- generated:apps:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### apps

| Workload                | system      | mailloc       | mimalloc  | jemalloc    | snmalloc    |
| ----------------------- | ----------- | ------------- | --------- | ----------- | ----------- |
| json (MB/s)             | 171.5       | **265.4**     | 245.6     | 233.8       | 239.6       |
| regex (MB/s)            | 1331.0      | **1425.0**    | 1418.0    | 1379.0      | **1422.0**  |
| syn (MB/s)              | 9.07        | **13.7**      | 12.7      | 11.5        | 11.7        |
| http (kreq/s)           | 347.5       | **406.7**     | **416.2** | **418.1**   | **411.2**   |
| tokio channels (Mmsg/s) | 4.14        | **5.73**      | 4.49      | **5.55**    | **5.53**    |
| kv store (ops/s)        | **90120.0** | 88820.0       | 89040.0   | **90250.0** | **89750.0** |
| http many (req/s)       | 225100.0    | **632100.0**  | 565100.0  | 587000.0    | 599500.0    |
| rayon (records/s)       | 744500.0    | **2798000.0** | 1325000.0 | 2058000.0   | 1973000.0   |

### apps, cold

| Workload                | system      | mailloc       | mimalloc    | jemalloc    | snmalloc     |
| ----------------------- | ----------- | ------------- | ----------- | ----------- | ------------ |
| json (MB/s)             | 165.0       | **266.0**     | 245.6       | 230.4       | 235.9        |
| regex (MB/s)            | 1324.0      | **1421.0**    | 1414.0      | 1373.0      | 1412.0       |
| syn (MB/s)              | 8.98        | **13.7**      | 12.7        | 11.4        | 11.6         |
| http (kreq/s)           | 355.3       | **424.2**     | **413.0**   | **411.2**   | 402.1        |
| tokio channels (Mmsg/s) | 4.08        | **5.60**      | 4.45        | **5.47**    | **5.49**     |
| kv store (ops/s)        | **92890.0** | **90640.0**   | **88960.0** | **91790.0** | **93680.0**  |
| http many (req/s)       | 206100.0    | **585700.0**  | 514900.0    | 546900.0    | **560900.0** |
| rayon (records/s)       | 1275000.0   | **2756000.0** | 1312000.0   | 1921000.0   | 2020000.0    |

### apps, latency (p50 / p99 / p999)

| Workload       | system         | mailloc       | mimalloc      | jemalloc      | snmalloc      |
| -------------- | -------------- | ------------- | ------------- | ------------- | ------------- |
| http many (us) | - / 2191.0 / - | - / 719.0 / - | - / 782.5 / - | - / 767.0 / - | - / 739.5 / - |

### Summary

| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, all workloads   | 0.73   | 1.17    | 1.00     | 1.07     | 1.07     |
| peak resident memory   | 1.83   | 1.48    | 1.00     | 1.53     | 1.44     |
| speed, cold            | 0.78   | 1.18    | 1.00     | 1.06     | 1.08     |
| latency, p99           | 0.36   | 1.09    | 1.00     | 1.02     | 1.06     |

</details>
<!-- /generated:apps:linux -->

## Development suite

Eight groups of synthetic workloads, from single-thread loops to producer and consumer rings, Larson, a pool of workers that starts at once, false sharing, standard collections, resizing, large blocks, latency percentiles and memory after a burst.

<!-- generated:dev:linux:summary -->
| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, pair            | 1.29   | 4.05    | 1.00     | 0.71     | 1.81     |
| speed, bulk            | 0.18   | 1.81    | 1.00     | 0.51     | 0.70     |
| speed, churn           | 0.50   | 1.58    | 1.00     | 1.07     | 1.08     |
| speed, sharing         | 0.30   | 1.66    | 1.00     | 1.35     | 0.85     |
| speed, false sharing   | 0.98   | 1.00    | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.13    | 1.00     | 0.68     | 0.94     |
| speed, resizing        | 1.58   | 0.99    | 1.00     | 0.70     | 0.80     |
| speed, large           | 0.77   | 1.10    | 1.00     | 0.14     | 0.48     |
| speed, all workloads   | 0.62   | 1.70    | 1.00     | 0.80     | 1.02     |
| memory held afterwards | 11.59  | 2.89    | 1.00     | 1.03     | 1.08     |
| peak resident memory   | 1.76   | 1.48    | 1.00     | 1.53     | 1.27     |
| speed, mean of groups  | 0.63   | 1.48    | 1.00     | 0.66     | 0.90     |
| speed, cold            | 0.58   | 1.58    | 1.00     | 0.77     | 0.98     |
| latency, p99           | 0.67   | 2.26    | 1.00     | 1.12     | 1.22     |
<!-- /generated:dev:linux:summary -->

<!-- generated:dev:linux -->
<details>
<summary>Every workload on Linux</summary>

Median of 10 runs. Bold marks the best median and every median whose 95% bootstrap interval overlaps it.

### pair

| Workload              | system | mailloc   | mimalloc | jemalloc | snmalloc |
| --------------------- | ------ | --------- | -------- | -------- | -------- |
| pair 16 B (Mops/s)    | 249.2  | **564.6** | 444.0    | 406.5    | 493.1    |
| pair 64 B (Mops/s)    | 249.2  | **563.1** | 388.3    | 369.9    | 471.3    |
| pair 256 B (Mops/s)   | 247.9  | **569.8** | 314.2    | 382.7    | 413.4    |
| pair 1 KiB (Mops/s)   | 247.9  | **549.7** | 318.9    | 318.9    | 396.2    |
| pair 4 KiB (Mops/s)   | 85.2   | **574.2** | 97.1     | 243.6    | 271.8    |
| pair 16 KiB (Mops/s)  | 84.3   | **405.0** | 73.5     | 81.1     | 292.6    |
| pair 64 KiB (Mops/s)  | 83.0   | **406.3** | 73.5     | 6.07     | 284.0    |
| pair 256 KiB (Mops/s) | 86.8   | **235.2** | 73.5     | 5.88     | 30.1     |
| pair 1 MiB (Mops/s)   | 86.0   | **235.5** | 2.65     | 6.09     | 14.3     |

### pair, cold

| Workload              | system | mailloc   | mimalloc | jemalloc | snmalloc |
| --------------------- | ------ | --------- | -------- | -------- | -------- |
| pair 16 B (Mops/s)    | 248.4  | **565.6** | 443.5    | 406.7    | 493.5    |
| pair 64 B (Mops/s)    | 248.7  | **568.4** | 386.1    | 369.8    | 471.1    |
| pair 256 B (Mops/s)   | 247.7  | **501.9** | 315.8    | 381.8    | 416.2    |
| pair 1 KiB (Mops/s)   | 247.6  | **551.8** | 313.1    | 318.6    | 410.1    |
| pair 4 KiB (Mops/s)   | 85.1   | **573.0** | 97.1     | 243.4    | 289.7    |
| pair 16 KiB (Mops/s)  | 84.2   | **406.9** | 73.5     | 81.0     | 296.1    |
| pair 64 KiB (Mops/s)  | 82.9   | **406.9** | 73.5     | 6.07     | 284.5    |
| pair 256 KiB (Mops/s) | 86.6   | **233.8** | 73.4     | 5.86     | 30.0     |
| pair 1 MiB (Mops/s)   | 85.8   | **225.4** | 2.65     | 6.09     | 14.3     |

### bulk

| Workload                     | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | -------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 46.9   | **283.4** | 254.7    | 87.5     | 147.8    |
| bulk 32 B shuffled (Mops/s)  | 9.70   | **180.9** | 70.1     | 74.2     | 80.7     |
| bulk 512 B shuffled (Mops/s) | 8.79   | **79.6**  | 38.7     | 13.9     | 19.6     |

### bulk, cold

| Workload                     | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ---------------------------- | ------ | --------- | -------- | -------- | -------- |
| bulk 32 B in order (Mops/s)  | 51.1   | **256.9** | 228.9    | 71.7     | 105.2    |
| bulk 32 B shuffled (Mops/s)  | 11.4   | **172.1** | 68.1     | 65.0     | 68.2     |
| bulk 512 B shuffled (Mops/s) | 7.08   | **64.7**  | 36.1     | 10.3     | 13.2     |

### churn

| Workload                            | system | mailloc    | mimalloc | jemalloc | snmalloc   |
| ----------------------------------- | ------ | ---------- | -------- | -------- | ---------- |
| churn small (Mops/s)                | 83.8   | **192.3**  | 172.7    | 152.8    | 175.6      |
| churn medium (Mops/s)               | 50.6   | **188.0**  | 95.8     | 110.8    | 107.9      |
| churn mixed (Mops/s)                | 52.1   | **183.9**  | 116.0    | 118.5    | 116.6      |
| churn skewed (Mops/s)               | 70.1   | **200.9**  | 167.5    | 166.7    | 171.3      |
| churn mixed 4 threads (Mops/s)      | 195.0  | **739.8**  | 449.9    | 460.5    | 458.8      |
| churn mixed 8 threads (Mops/s)      | 388.8  | **1465.0** | 849.2    | 908.3    | 905.6      |
| churn mixed 16 threads (Mops/s)     | 734.1  | **2601.0** | 1549.0   | 1736.0   | 1730.0     |
| churn skewed 8 threads (Mops/s)     | 505.8  | **1415.0** | 1241.0   | 1296.0   | **1341.0** |
| churn mixed oversubscribed (Mops/s) | 729.5  | **2777.0** | 1716.0   | 1746.0   | 1712.0     |
| churn large set (Mops/s)            | 5.86   | **33.3**   | 8.23     | 12.9     | 12.9       |
| churn with work (Mops/s)            | 3.91   | **4.11**   | 4.07     | 4.04     | 4.07       |

### churn, cold

| Workload                            | system | mailloc    | mimalloc | jemalloc | snmalloc   |
| ----------------------------------- | ------ | ---------- | -------- | -------- | ---------- |
| churn small (Mops/s)                | 83.7   | **191.8**  | 171.6    | 152.5    | 175.3      |
| churn medium (Mops/s)               | 50.1   | **185.8**  | 95.7     | 110.1    | 107.1      |
| churn mixed (Mops/s)                | 52.0   | **183.1**  | 115.9    | 117.8    | 115.8      |
| churn skewed (Mops/s)               | 69.8   | **199.1**  | 166.5    | 165.4    | 170.2      |
| churn mixed 4 threads (Mops/s)      | 193.5  | **718.4**  | 453.6    | 460.4    | 455.9      |
| churn mixed 8 threads (Mops/s)      | 381.4  | **1415.0** | 802.1    | 904.5    | 900.5      |
| churn mixed 16 threads (Mops/s)     | 640.2  | **1953.0** | 1445.0   | 1726.0   | 1315.0     |
| churn skewed 8 threads (Mops/s)     | 501.9  | **1431.0** | 1207.0   | 1281.0   | **1326.0** |
| churn mixed oversubscribed (Mops/s) | 708.1  | **2706.0** | 1688.0   | 1708.0   | 1698.0     |
| churn large set (Mops/s)            | 5.21   | **29.1**   | 8.02     | 10.4     | 9.96       |
| churn with work (Mops/s)            | 3.90   | **4.10**   | 4.07     | 4.04     | 4.06       |

### sharing

| Workload                        | system | mailloc    | mimalloc  | jemalloc  | snmalloc |
| ------------------------------- | ------ | ---------- | --------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 164.4  | **1359.0** | 813.8     | 850.4     | 742.6    |
| ring 4 threads (Mops/s)         | 38.4   | **202.4**  | 92.8      | **213.3** | 107.8    |
| ring 8 threads (Mops/s)         | 24.5   | **394.8**  | 52.8      | 322.7     | 82.0     |
| channel 1 pair (Mops/s)         | 3.72   | 11.1       | **20.3**  | **21.8**  | 12.3     |
| channel 4 pairs (Mops/s)        | 7.34   | 29.8       | 21.4      | **39.8**  | **17.8** |
| shared table 8 threads (Mops/s) | 5.71   | **93.3**   | 44.8      | **87.8**  | 26.6     |
| thread lifecycle (Mops/s)       | 117.9  | 123.3      | **126.5** | 96.3      | 117.9    |
| worker start (Mops/s)           | 14.0   | **75.6**   | **54.7**  | 14.2      | 32.7     |

### sharing, cold

| Workload                        | system | mailloc    | mimalloc  | jemalloc  | snmalloc |
| ------------------------------- | ------ | ---------- | --------- | --------- | -------- |
| larson 8 threads (Mops/s)       | 174.8  | **1321.0** | 800.3     | 841.0     | 732.8    |
| ring 4 threads (Mops/s)         | 40.3   | **204.6**  | 89.0      | **298.6** | 128.3    |
| ring 8 threads (Mops/s)         | 65.3   | **396.9**  | 108.7     | **361.2** | 156.0    |
| channel 1 pair (Mops/s)         | 4.19   | 12.8       | 22.2      | **23.6**  | 18.6     |
| channel 4 pairs (Mops/s)        | 9.83   | **35.1**   | **68.3**  | **67.1**  | **42.8** |
| shared table 8 threads (Mops/s) | 8.17   | **130.8**  | 81.9      | **155.3** | 36.9     |
| thread lifecycle (Mops/s)       | 116.3  | 122.9      | **126.5** | 94.5      | 117.4    |
| worker start (Mops/s)           | 1.13   | 19.9       | **29.9**  | 6.67      | 10.8     |

### false sharing

| Workload                         | system      | mailloc     | mimalloc    | jemalloc    | snmalloc    |
| -------------------------------- | ----------- | ----------- | ----------- | ----------- | ----------- |
| cache scratch 8 threads (Mops/s) | **56250.0** | **58880.0** | **58770.0** | **58730.0** | **58750.0** |
| cache thrash 8 threads (Mops/s)  | **58620.0** | **58890.0** | **58850.0** | **58750.0** | **58330.0** |

### false sharing, cold

| Workload                         | system  | mailloc     | mimalloc    | jemalloc    | snmalloc    |
| -------------------------------- | ------- | ----------- | ----------- | ----------- | ----------- |
| cache scratch 8 threads (Mops/s) | 56060.0 | **58570.0** | **58600.0** | **58340.0** | **58500.0** |
| cache thrash 8 threads (Mops/s)  | 57020.0 | **58760.0** | **58670.0** | 58470.0     | **58610.0** |

### collections

| Workload                        | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | -------- | -------- | -------- |
| hash map (Mops/s)               | 4.57   | **11.9**  | 9.52     | 9.02     | 9.00     |
| btree map (Mops/s)              | 3.56   | **6.87**  | 6.28     | 6.21     | 6.00     |
| strings (Mops/s)                | 8.67   | 10.7      | 9.92     | 9.14     | **10.8** |
| linked list (Mops/s)            | 132.3  | **248.1** | 224.9    | 101.7    | 157.7    |
| binary trees (Mops/s)           | 95.5   | **173.3** | 149.8    | 83.0     | 151.5    |
| tree rewrite (Mops/s)           | 55.4   | **190.0** | 157.2    | 71.6     | 157.4    |
| binary trees with work (Mops/s) | 68.4   | **81.1**  | 79.4     | 52.0     | 72.2     |

### collections, cold

| Workload                        | system | mailloc   | mimalloc | jemalloc | snmalloc |
| ------------------------------- | ------ | --------- | -------- | -------- | -------- |
| hash map (Mops/s)               | 5.34   | **11.8**  | 9.60     | 8.62     | 8.10     |
| btree map (Mops/s)              | 4.72   | **6.82**  | 6.23     | 5.95     | 5.77     |
| strings (Mops/s)                | 8.53   | **10.6**  | 9.91     | 9.03     | **10.6** |
| linked list (Mops/s)            | 116.6  | **233.6** | 218.8    | 94.7     | 138.9    |
| binary trees (Mops/s)           | 88.5   | **166.2** | 148.9    | 81.0     | 145.0    |
| tree rewrite (Mops/s)           | 68.7   | **189.6** | 158.9    | 71.3     | 156.9    |
| binary trees with work (Mops/s) | 67.5   | **80.9**  | 79.4     | 51.9     | 71.7     |

### resizing

| Workload                | system     | mailloc  | mimalloc | jemalloc | snmalloc |
| ----------------------- | ---------- | -------- | -------- | -------- | -------- |
| vec growth (Mops/s)     | **3924.0** | 3194.0   | 2637.0   | 778.8    | 1850.0   |
| string growth (Mops/s)  | **3872.0** | 2139.0   | 3720.0   | 3763.0   | 2067.0   |
| many vectors (Mops/s)   | **797.1**  | 138.4    | 130.8    | 144.8    | 136.2    |
| realloc random (Mops/s) | 7.54       | **15.1** | 11.5     | 8.37     | 11.6     |

### resizing, cold

| Workload                | system     | mailloc  | mimalloc   | jemalloc | snmalloc |
| ----------------------- | ---------- | -------- | ---------- | -------- | -------- |
| vec growth (Mops/s)     | **3192.0** | 2993.0   | 2508.0     | 748.1    | 1507.0   |
| string growth (Mops/s)  | **3736.0** | 2120.0   | **3671.0** | 3655.0   | 2014.0   |
| many vectors (Mops/s)   | **726.9**  | 137.2    | 130.4      | 141.4    | 134.1    |
| realloc random (Mops/s) | 7.56       | **15.0** | 11.5       | 8.33     | 11.6     |

### large

| Workload               | system   | mailloc  | mimalloc | jemalloc | snmalloc |
| ---------------------- | -------- | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.42     | **0.92** | 0.79     | 0.63     | 0.71     |
| large blocks (Mops/s)  | **0.09** | 0.09     | 0.08     | 0.00     | 0.02     |

### large, cold

| Workload               | system | mailloc  | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | -------- | -------- | -------- | -------- |
| medium blocks (Mops/s) | 0.42   | **0.91** | 0.78     | 0.58     | 0.67     |
| large blocks (Mops/s)  | 0.06   | **0.08** | **0.08** | 0.00     | 0.02     |

### memory

| Workload              | system    | mailloc | mimalloc | jemalloc | snmalloc  |
| --------------------- | --------- | ------- | -------- | -------- | --------- |
| burst retention (MiB) | **0.20**  | 10.7    | 264.0    | 268.5    | 261.3     |
| half freed (MiB)      | 183.2     | 157.3   | 156.0    | 156.8    | **153.4** |
| phase churn (MiB)     | **135.2** | 184.2   | 182.8    | 162.5    | 149.7     |

### latency

| Workload                     | system | mailloc  | mimalloc | jemalloc | snmalloc  |
| ---------------------------- | ------ | -------- | -------- | -------- | --------- |
| latency churn 1 thread (ns)  | 14.5   | **4.30** | 5.16     | 12.8     | 5.16      |
| latency churn 8 threads (ns) | 15.8   | **4.53** | 8.44     | 13.1     | 7.27      |
| latency remote frees (ns)    | 272.5  | **82.3** | 428.0    | **78.4** | **274.7** |

### latency, latency (p50 / p99 / p999)

| Workload                     | system               | mailloc             | mimalloc             | jemalloc            | snmalloc             |
| ---------------------------- | -------------------- | ------------------- | -------------------- | ------------------- | -------------------- |
| latency churn 1 thread (ns)  | 8.59 / 14.5 / 19.7   | 2.81 / 4.30 / 5.47  | 3.59 / 5.16 / 6.25   | 3.28 / 12.8 / 16.1  | 3.59 / 5.16 / 10.9   |
| latency churn 8 threads (ns) | 9.06 / 15.8 / 46.2   | 2.81 / 4.53 / 7.58  | 3.75 / 8.44 / 12.5   | 3.28 / 13.1 / 16.6  | 3.75 / 7.27 / 12.3   |
| latency remote frees (ns)    | 88.0 / 272.5 / 565.3 | 1.88 / 82.3 / 136.1 | 10.9 / 428.0 / 830.2 | 11.1 / 78.4 / 113.5 | 15.0 / 274.7 / 452.3 |

### Summary

| Compared with mimalloc | system | mailloc | mimalloc | jemalloc | snmalloc |
| ---------------------- | ------ | ------- | -------- | -------- | -------- |
| speed, pair            | 1.29   | 4.05    | 1.00     | 0.71     | 1.81     |
| speed, bulk            | 0.18   | 1.81    | 1.00     | 0.51     | 0.70     |
| speed, churn           | 0.50   | 1.58    | 1.00     | 1.07     | 1.08     |
| speed, sharing         | 0.30   | 1.66    | 1.00     | 1.35     | 0.85     |
| speed, false sharing   | 0.98   | 1.00    | 1.00     | 1.00     | 1.00     |
| speed, collections     | 0.60   | 1.13    | 1.00     | 0.68     | 0.94     |
| speed, resizing        | 1.58   | 0.99    | 1.00     | 0.70     | 0.80     |
| speed, large           | 0.77   | 1.10    | 1.00     | 0.14     | 0.48     |
| speed, all workloads   | 0.62   | 1.70    | 1.00     | 0.80     | 1.02     |
| memory held afterwards | 11.59  | 2.89    | 1.00     | 1.03     | 1.08     |
| peak resident memory   | 1.76   | 1.48    | 1.00     | 1.53     | 1.27     |
| speed, mean of groups  | 0.63   | 1.48    | 1.00     | 0.66     | 0.90     |
| speed, cold            | 0.58   | 1.58    | 1.00     | 0.77     | 0.98     |
| latency, p99           | 0.67   | 2.26    | 1.00     | 1.12     | 1.22     |

</details>
<!-- /generated:dev:linux -->
