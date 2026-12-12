# Commonware BLAKE3 Benchmarks on AWS `c8a.4xlarge` (Zen 5) & `c8g.4xlarge` (Graviton4)

Reproducible benchmark harness, raw JSON measurements (both default portable release and `-C target-cpu=native` + `CFLAGS="-O3 -march=native"`), and chart generator comparing
Commonware's `commonware-simd` BLAKE3 implementation
(`commonware-cryptography-blake3` + `commonware_cryptography::blake3::native::Blake3`)
against C/ASM baselines on both `x86_64` (AVX-512) and `AArch64` (SVE2):

- **`blake3` 1.8.9**: official BLAKE3 crate (C/ASM AVX-512 / NEON; 8-core parallel uses `Hasher::update_rayon` in an 8-thread `rayon::ThreadPool`)
- **`blake3-servil` 0.15.0** (`v0.15.0+blake3-1383ed54c8450c77ade98d99484a21abce7e8af21bf3633fbe6da7c73e268689`): `blake3-servil` / `blake3-servil-core` (C/ASM; batched rows use zero-copy `Batch::from_blocks` / `&[[u8; 32]]`, plus slice-copying `Batch::from_blocks_with` and 64-byte-aligned `&[Block]` variants recorded in JSON)

## Test Environment

- **x86_64**: AWS EC2 `c8a.4xlarge` (AMD EPYC 9R45 Zen 5, AVX-512)
- **AArch64**: AWS EC2 `c8g.4xlarge` (AWS Graviton4, Neoverse-V2, SVE2 `XAR`)
- **OS**: Ubuntu 24.04 LTS, `gcc 13.3.0`
- **Compiler**: `rustc 1.100.1` (workspace edition 2024)
- **Methodology**: Warm-up followed by 5-round median. Single-core pinned with `taskset -c 0`; parallel runs use 8 threads. Both default portable release builds (runtime SIMD dispatch) and `-C target-cpu=native` + `CFLAGS="-O3 -march=native"` builds were measured back-to-back on the same instances.

## Portable vs. `-C target-cpu=native` A/B Summary

All three crates dispatch into their full native SIMD kernels at runtime under default portable release builds. Compiling with `-C target-cpu=native` + `CFLAGS="-O3 -march=native"`:
- Leaves `blake3-servil` unchanged (its hot kernels are hand-written `.S` assembly).
- Leaves `blake3` 1.8.9 flat on large streams and slightly slower on short inputs (x86 32 B: `98.9 -> 115.4 ns`; Graviton4 32 B–1 KB: `+6–9%` slower).
- On Graviton4 (`rustc 1.100.1`), `-C target-cpu=native` (`neoverse-v2` scheduling) regresses high-register-pressure Rust codegen in our 6-way hybrid kernel (`2.30 -> 1.62 GB/s`), whereas `-C target-feature=+sve2` with generic scheduling preserves the full `2.30 GB/s`.

Both raw result sets are included in `results/`.

## Directory Layout

- `harnesses/b3_bench/`: standalone Rust benchmark binary (`Cargo.toml`, `src/main.rs`).
- `results/c8{a,g}_{portable,native}_{single,parallel}.json`: raw 5-round measurements recorded on `c8a.4xlarge` and `c8g.4xlarge`.
- `plot_blake3.py`: stdlib-only SVG generator (with optional `--png` export via `cairosvg`).

## Reproducing

```bash
# 1. Build and run (portable release, or add CFLAGS="-O3 -march=native" and -C target-cpu=native)
cd benchmarks/blake3/harnesses/b3_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ./target/release/b3_bench single > single.json
./target/release/b3_bench parallel > parallel.json

# 2. Re-render chart from results/
python3 benchmarks/blake3/plot_blake3.py \
  --results-dir benchmarks/blake3/results \
  --profile portable \
  --svg commonware_blake3_benchmarks.svg \
  --png commonware_blake3_benchmarks.png
```

## Headline Results (Default Release, Runtime SIMD Dispatch)

### AWS `c8a.4xlarge` (x86_64 Zen 5, AVX-512)

| Workload | Commonware | `blake3` 1.8.9 | `blake3-servil` 0.15.0 | vs. `blake3` | vs. `servil` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single 32 B / 64 B | 92.7 ns / 93.9 ns | 98.9 ns / 99.2 ns | 97.6 ns / 95.0 ns | **-6.2% / -5.3%** | **-5.0% / -1.1%** |
| QMDB BMT Leaf (36 B) / MMR Leaf (40 B) | 108.1 ns / 108.1 ns | 122.5 ns / 122.5 ns | 115.1 ns / 115.0 ns | **-12% / -12%** | **-6.1% / -6.0%** |
| QMDB BMT Node (64 B) / MMR Node (72 B) | 95.4 ns / 189.9 ns | 111.1 ns / 203.3 ns | 103.7 ns / 195.8 ns | **-14% / -6.6%** | **-8.0% / -3.0%** |
| Single 32 KB / 256 KB | 13.67 / 15.01 GB/s | 10.13 / 10.92 GB/s | 13.59 / 14.80 GB/s | **-26% / -27%** | **-0.6% / -1.4%** |
| Single 16 MB | 14.44 GB/s (1.16 ms) | 10.70 GB/s (1.57 ms) | 14.31 GB/s (1.17 ms) | **-26%** | **-0.9%** |
| XOF 16 KB | 13.95 GB/s (1.17 us) | 11.05 GB/s (1.48 us) | 10.42 GB/s (1.57 us) | **-21%** | **-25%** |
| Batch 64x32 B / 64x64 B / Pairs 64 | 0.25 / 0.40 / 0.32 us | 4.02 / 4.04 / 4.03 us | 0.28 / 0.41* / 0.41* us | **-94% / -90% / -92%** | **-11% / -1.5% / -22%** |
| 8-Core 256 KB / 1 MB / 16 MB | 29.0 / 47.4 / 97.1 GB/s | 22.5 / 44.0 / 75.5 GB/s | 14.9 / 44.1 / 96.2 GB/s | **-22% / -7.1% / -22%** | **-49% / -6.8% / -0.9%** |

### AWS `c8g.4xlarge` (AArch64 Graviton4, SVE2)

| Workload | Commonware | `blake3` 1.8.9 | `blake3-servil` 0.15.0 | vs. `blake3` | vs. `servil` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single 32 B / 64 B | 118.9 ns / 119.4 ns | 138.4 ns / 138.3 ns | 149.0 ns / 128.2 ns | **-14% / -14%** | **-20% / -6.9%** |
| QMDB BMT Leaf (36 B) / MMR Leaf (40 B) | 138.6 ns / 124.0 ns | 159.1 ns / 159.0 ns | 169.8 ns / 166.9 ns | **-13% / -22%** | **-18% / -26%** |
| QMDB BMT Node (64 B) / MMR Node (72 B) | 119.7 ns / 218.6 ns | 158.9 ns / 255.5 ns | 166.4 ns / 258.6 ns | **-25% / -14%** | **-28% / -15%** |
| Single 32 KB / 256 KB | 2.13 / 2.27 GB/s | 1.46 / 1.46 GB/s | 1.72 / 1.75 GB/s | **-32% / -36%** | **-19% / -23%** |
| Single 16 MB | 2.31 GB/s (7.26 ms) | 1.46 GB/s (11.52 ms) | 1.70 GB/s (9.87 ms) | **-37%** | **-26%** |
| XOF 16 KB | 1.98 GB/s (8.27 us) | 0.76 GB/s (21.5 us) | 1.64 GB/s (10.0 us) | **-62%** | **-17%** |
| Batch 64x32 B / 64x64 B / Pairs 64 | 1.60 / 1.86 / 1.64 us | 6.10 / 6.07 / 6.11 us | 1.78 / 2.31* / 2.31* us | **-74% / -69% / -73%** | **-9.8% / -20% / -29%** |
| 8-Core 256 KB / 1 MB / 16 MB | 10.9 / 15.1 / 17.1 GB/s | 8.1 / 10.2 / 11.4 GB/s | 1.7 / 8.6 / 13.2 GB/s | **-26% / -33% / -33%** | **-84% / -43% / -23%** |

\* `blake3-servil` pre-prepared zero-copy `Batch::from_blocks` (`[Block; 64]`); copying from `Vec<Vec<u8>>` via `Batch::from_blocks_with` is `0.58 us` (x86) / `2.55 us` (ARM) on `64x64 B`.
