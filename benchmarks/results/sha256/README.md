# SHA-256 on c8a and c8g

The [default release chart](../../charts/commonware-sha256.png) and
[host-specific chart](../../charts/commonware-sha256-native.png) show selected cases.
The [comparison table](comparison.csv) includes all five timings for every workload.
Negative time changes in the table mean the SIMD adapter took less time.

Median time saved over 38 workloads per host and build. Each baseline uses the same input shape. The fastest external crate is chosen separately for each workload from RustCrypto `sha2`, `ring` and AWS-LC.

| Build | Host | vs current Sha256 | vs fastest external |
|---|---|---:|---:|
| Default release | c8a.4xlarge | 3.3% | 48.9% |
| Default release | c8g.4xlarge | 26.6% | 35.2% |
| `target-cpu=native` | c8a.4xlarge | 4.2% | 50.4% |
| `target-cpu=native` | c8g.4xlarge | 23.2% | 36.6% |

The following times are for the default release build. Each cell shows the SIMD adapter first and the current Commonware hasher second.

| Workload | c8a SIMD / current | c8g SIMD / current |
|---|---:|---:|
| Unordered update, 73 B | 44.7 / 78.3 ns | 57.1 / 104.3 ns |
| Ordered update, 105 B | 45.0 / 77.9 ns | 56.3 / 70.4 ns |
| BMT parent pair, 2 × 64 B | 71.2 / 69.2 ns | 78.2 / 87.8 ns |
| MMR parent pair, 2 × 72 B | 73.8 / 71.8 ns | 87.0 / 88.3 ns |
| One message, 16 MiB | 7.8 / 7.8 ms | 9.4 / 12.2 ms |
| Eight workers, 128 × 4 KiB | 17.4 / 17.3 µs | 30.8 / 58.2 µs |

## What was timed

These runs used [the measured implementation](https://github.com/commonwarexyz/monorepo/commit/7f5c7ac4676a045c020c4720dc3a6c49ff563f6c).
On c8a the existing assembly won both parent pairs in all five rounds of the default build.
The host-specific c8a build also favored the current implementation on both leaves and the
72-byte parent. On both CPUs the fastest external library was close to the SIMD adapter for
large, single messages.

| Result key | Implementation |
|---|---|
| `native` | `commonware_cryptography::sha256::native::Sha256` using `commonware-simd` |
| `assembly` | The existing `commonware_cryptography::Sha256`. It uses assembly on supported Merkle shapes and x86 batches, and RustCrypto on other paths. |
| `sha2` | RustCrypto `sha2` 0.11.3 |
| `ring` | `ring` 0.17.14 |
| `aws_lc` | `aws-lc-rs` 1.20.0 |

Each input goes through all five implementations. The [harness](../../harnesses/sha256_bench/src/main.rs)
compares complete outputs with RustCrypto before timing. A pair returns two digests.
A batch includes allocation of the output vector, hashing and return of every digest in order.
Fragmented cases preserve slice boundaries across libraries.

| Workload | Input per call |
|---|---|
| `hash` | One contiguous message, from 32 bytes through 16 MiB |
| `parts` | BMT and MMR leaves and parents, unordered and ordered QMDB updates with 32-byte keys and values, and the 119/120-byte padding boundary |
| `pair` | Two independent parents of the same shape |
| `packed` | 64 consecutive 32-byte digests or 64 consecutive 64-byte parent inputs |
| `batch` | 64 equal-length, separately allocated messages |
| `across` | One message through `Hasher::hash_across` with a worker pool available. SHA-256 chains its blocks serially. |
| `parallel` | 128 independent 64-byte or 4 KiB messages. Commonware uses the adaptive Rayon strategy. The other crates use an indexed Rayon parallel iterator. |

SHA-256 has a fixed 32-byte digest, so the BLAKE3 extendable-output workload has no counterpart.

## Reading the samples

The [c8a](c8a_cpu.txt) and [c8g](c8g_cpu.txt) CPU reports include the compiler versions.
`portable` uses runtime feature detection. `native` adds `-C target-cpu=native`.
Both builds enable release overflow checks. Each JSON row records the message length in
bytes, the message count and five mean times in nanoseconds per complete call for each
implementation. Each sample lasts at least 150 ms and includes at least five calls.
The harness rotates the starting implementation each round.

For every workload, take the median of each implementation's five samples. The fastest
external baseline is the smallest of the three external medians for that CPU, build and
workload. The chart summary is one minus the median of the 38 ratios of SIMD time to
baseline time. Small differences can vary between processes.

## Reproduction

Use Rust 1.100.1 and Linux. Run these commands from the repository root on each host.
Set `host` to `c8a` or `c8g`. The single-threaded process was pinned to CPU 0.
The parallel process used CPUs 0 through 7 and eight-worker pools.

```bash
cd benchmarks/harnesses/sha256_bench
for build in portable native; do
    export RUSTFLAGS="--cfg commonware_stability_WIP"
    if [ "$build" = native ]; then
        RUSTFLAGS="$RUSTFLAGS -C target-cpu=native"
    fi
    export CARGO_TARGET_DIR="target/$build"
    cargo build --release
    binary="$CARGO_TARGET_DIR/release/sha256_bench"
    taskset -c 0 "$binary" single 5 150 > "${host}_${build}_single.json"
    taskset -c 0-7 "$binary" parallel 5 150 > "${host}_${build}_parallel.json"
done
```
