# bcmalloc

bcmalloc is a global allocator for Rust programs that run for a long time on many threads. It is the `bcmalloc` module of `commonware-allocator`, behind the `bcmalloc` feature, and the module's documentation in [`src/bcmalloc/mod.rs`](../src/bcmalloc/mod.rs) covers its use, configuration and limits. This directory holds everything else.

- [DESIGN.md](DESIGN.md) explains how it works.
- [BENCHMARKS.md](BENCHMARKS.md) has every measurement, all of them from [benchmarks.json](benchmarks.json).
- [bench](bench) is the synthetic development suite and the driver that runs every Rust suite, and [bench-apps](bench-apps) holds the held-out Rust programs.
- [bench-data](bench-data) records results in benchmarks.json and renders the tables and the figure from it.
- [cabi](cabi) is the C allocation interface, a library to preload into C programs such as those of [mimalloc-bench](https://github.com/daanx/mimalloc-bench).
- [scripts/mbrun.py](scripts/mbrun.py) runs the programs of mimalloc-bench with precise timing.

The fuzz targets are in [`allocator/fuzz`](../fuzz). The recipes in [`allocator/justfile`](../justfile) run the benchmarks, build the C library and render the documents; run `just --list` in `allocator/` to see them.

## Benchmarks

![For every suite and every other allocator, one dot per workload showing how much faster bcmalloc is](assets/benchmarks.svg)

<!-- generated:overview -->
| Compared with mimalloc             | system | bcmalloc | jemalloc | snmalloc |
| ---------------------------------- | ------ | -------- | -------- | -------- |
| development suite, Linux, speed    | 0.56   | 1.64     | 0.79     | 1.03     |
| Rust programs, Linux, speed        | 0.74   | 1.17     | 1.05     | 1.06     |
| mimalloc-bench, Linux, speed       | -      | 1.01     | 0.82     | 0.93     |
| mimalloc-bench, Linux, peak memory | -      | 1.47     | 1.36     | 1.38     |
<!-- /generated:overview -->

The development suite has 52 synthetic workloads and is what the allocator is tuned against. The Rust programs, built on serde_json, regex, syn, hyper, tokio, fjall and rayon, and the C programs of mimalloc-bench are never tuned against. Figures are relative to mimalloc, and above 1.00 is better, faster or less memory. [BENCHMARKS.md](BENCHMARKS.md) has the method, the machines, every table, and the programs where bcmalloc is not the fastest.
