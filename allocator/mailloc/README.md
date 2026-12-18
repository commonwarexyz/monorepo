# mailloc

mailloc is a global allocator for Rust programs that run for a long time on many threads. It is the `mailloc` module of `commonware-allocator`, behind the `mailloc` feature and [`WIP` stability](../../README.md#stability) (outside this repository, enable the `mailloc` feature and build with `RUSTFLAGS="--cfg commonware_stability_WIP"`). The module's documentation in [`src/mailloc/mod.rs`](../src/mailloc/mod.rs) covers its use, configuration and limits. This directory holds everything else.

- [DESIGN.md](DESIGN.md) explains how it works.
- [BENCHMARKS.md](BENCHMARKS.md) has every measurement, all of them from [benchmarks.json](benchmarks.json).
- [bench](bench) is the synthetic development suite and the driver that runs every Rust suite, and [bench-apps](bench-apps) holds the held-out Rust programs.
- [bench-data](bench-data) records results in benchmarks.json and renders the tables and the figure from it.
- [cabi](cabi) is the C allocation interface, a library to preload into C programs such as those of [mimalloc-bench](https://github.com/daanx/mimalloc-bench).
- [scripts/mbrun.py](scripts/mbrun.py) runs the programs of mimalloc-bench with precise timing.

The fuzz targets are in [`allocator/fuzz`](../fuzz). The recipes in [`allocator/justfile`](../justfile) run the benchmarks, build the C library and render the documents; run `just --list` in `allocator/` to see them.

## Benchmarks

![For every suite and every other allocator, one dot per workload showing how much faster mailloc is](assets/benchmarks.svg)

<!-- generated:overview -->
| Compared with mimalloc             | system | mailloc | jemalloc | snmalloc |
| ---------------------------------- | ------ | ------- | -------- | -------- |
| development suite, Linux, speed    | 0.62   | 1.70    | 0.80     | 1.02     |
| Rust programs, Linux, speed        | 0.73   | 1.17    | 1.07     | 1.07     |
| mimalloc-bench, Linux, speed       | -      | 1.02    | 0.82     | 0.94     |
| mimalloc-bench, Linux, peak memory | -      | 1.45    | 1.37     | 1.39     |
<!-- /generated:overview -->

The development suite has 52 synthetic workloads and is the primary tuning suite. The Rust programs (built on serde_json, regex, syn, hyper, tokio, fjall and rayon) and the C and C++ programs of mimalloc-bench test whether those gains carry over to external workloads. Figures are relative to mimalloc, and above 1.00 is better, faster or less memory. [BENCHMARKS.md](BENCHMARKS.md) has the method, build flags, machines, every table, and the programs where mailloc is not the fastest.
