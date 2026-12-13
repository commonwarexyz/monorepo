# Commonware BLAKE3 Benchmarks on AWS `c8a.4xlarge` (Zen 5), `c6a.4xlarge` (Zen 3) & `c8g.4xlarge` (Graviton4)

Reproducible benchmark harness, raw JSON measurements (both default portable release and `-C target-cpu=native` + `CFLAGS="-O3 -march=native"`), and chart generators comparing Commonware's `commonware-simd` BLAKE3 implementation (`commonware-cryptography-blake3` + `commonware_cryptography::blake3::native::Blake3`) against C/ASM baselines across `x86_64` AVX-512, `x86_64` AVX2, and `AArch64` SVE2:

- **`blake3` 1.8.9**: official BLAKE3 crate (C/ASM AVX-512 / AVX2 / NEON; 8-core parallel uses `Hasher::update_rayon` in an 8-thread `rayon::ThreadPool`)
- **`blake3-servil` 0.19.0** (`v0.19.0+blake3-5e110f0a6d40539a0f2cbf61001a8628ff8601ce5030e969994147917bf2fa70`): `blake3-servil` / `blake3-servil-core` (C/ASM; batched rows use zero-copy `Batch::from_blocks_with` / `&[[u8; 32]]` / direct `&[[u8; 64]]`, and 8-core parallel takes the faster of slice `hash` and 64-byte-aligned `&[Block]` `hash_blocks`)

## Test Environment

- **x86_64 (AVX-512)**: AWS EC2 `c8a.4xlarge` (AMD EPYC 9R45 Zen 5, AVX-512)
- **x86_64 (AVX2)**: AWS EC2 `c6a.4xlarge` (AMD EPYC 7R13 Zen 3, AVX2, no AVX-512)
- **AArch64 (SVE2)**: AWS EC2 `c8g.4xlarge` (AWS Graviton4, Neoverse-V2, SVE2 `XAR`)
- **OS**: Ubuntu 24.04 LTS, `gcc 13.3.0`
- **Compiler**: `rustc 1.100.1` (workspace edition 2024)
- **Methodology**: Warm-up followed by 5-round median. Single-core pinned with `taskset -c 0`; parallel runs use 8 threads. Both default portable release builds (runtime SIMD dispatch) and `-C target-cpu=native` + `CFLAGS="-O3 -march=native"` builds were measured back-to-back on the same instances.

## Portable vs. `-C target-cpu=native` A/B Summary

All three crates dispatch into their full native SIMD kernels at runtime under default portable release builds. Compiling with `-C target-cpu=native` + `CFLAGS="-O3 -march=native"`:
- Leaves `blake3-servil` unchanged (its hot kernels are hand-written `.S` assembly).
- Leaves `blake3` 1.8.9 flat on large streams and slightly slower on short inputs (x86 32 B: `98.1 -> 115.4 ns`; Graviton4 32 B–1 KB: `+5–8%` slower).
- On Zen 5 (`c8a`), `-C target-cpu=native` trims short single-block hashes (`32 B: 93.5 -> 88.3 ns`, `64 B: 94.2 -> 88.8 ns`, `XOF 16 KB: 1.17 -> 1.12 us`), while default portable builds retain faster sustained streaming (`14.96 vs. 14.06 GB/s` on 16 MB; `101.0 vs. 89.2 GB/s` on 8-core 16 MB).
- On Zen 3 (`c6a`), `-C target-cpu=native` trims `XOF 16 KB` (`3.80 -> 3.67 us`, `4.47 GB/s`) while default portable builds retain slightly faster sustained 8-way streaming (`4.28 vs. 4.20 GB/s` on 16 MB; `32.1 vs. 31.4 GB/s` on 8-core 16 MB).
- On Graviton4 (`rustc 1.100.1`), `-C target-cpu=native` (`neoverse-v2` scheduling) regresses high-register-pressure codegen in our 6-way hybrid kernel (`2.31 -> 1.53 GB/s`), whereas default portable builds (and `-C target-feature=+sve2` with generic scheduling) preserve the full `2.31 GB/s`.

Both raw result sets are included in `results/`.

## Directory Layout

- `harnesses/b3_bench/`: standalone Rust benchmark binary (`Cargo.toml`, `src/main.rs`).
- `results/{c8a,c6a,c8g}_{portable,native}_{single,parallel}.json`: raw 5-round measurements recorded on `c8a.4xlarge`, `c6a.4xlarge`, and `c8g.4xlarge`.
- `plot_card.py`: 3-CPU Commonware-styled summary card generator (`c8a`, `c6a`, `c8g`).
- `plot_blake3.py`: detailed multi-section SVG/PNG chart generator (`c8a` + `c8g`).

## Reproducing

```bash
# 1. Build and run (portable release, or add CFLAGS="-O3 -march=native" and -C target-cpu=native)
cd benchmarks/blake3/harnesses/b3_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ./target/release/b3_bench single > single.json
./target/release/b3_bench parallel > parallel.json

# 2. Re-render 3-CPU summary card from results/
python3 benchmarks/blake3/plot_card.py \
  --results-dir benchmarks/blake3/results \
  --profile portable \
  --svg commonware-blake3.svg \
  --png commonware-blake3.png
```

## Headline Results (Default Release, Runtime SIMD Dispatch)

### AWS `c8a.4xlarge` (x86_64 Zen 5, AVX-512)

| Workload | Commonware | `blake3` 1.8.9 | `blake3-servil` 0.19.0 | vs. `blake3` | vs. `servil` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single 32 B / 64 B | 93.5 ns / 94.2 ns | 98.1 ns / 98.2 ns | 96.9 ns / 94.6 ns | **-4.7% / -4.1%** | **-3.5% / -0.4%** |
| QMDB BMT Leaf (36 B) / MMR Leaf (40 B) | 107.7 ns / 107.7 ns | 123.6 ns / 123.5 ns | 116.9 ns / 116.6 ns | **-13% / -13%** | **-7.9% / -7.6%** |
| QMDB BMT Node (64 B) / MMR Node (72 B) | 95.2 ns / 184.5 ns | 110.9 ns / 204.3 ns | 103.4 ns / 193.8 ns | **-14% / -9.7%** | **-7.9% / -4.8%** |
| Single 32 KB / 256 KB | 13.8 / 15.3 GB/s | 10.2 / 10.9 GB/s | 13.6 / 14.8 GB/s | **-26% / -29%** | **-1.4% / -3.1%** |
| Single 16 MB | 15.0 GB/s (1.12 ms) | 10.7 GB/s (1.57 ms) | 14.4 GB/s (1.17 ms) | **-28%** | **-4.0%** |
| XOF 16 KB | 14.0 GB/s (1.17 us) | 11.1 GB/s (1.48 us) | 10.5 GB/s (1.57 us) | **-21%** | **-25%** |
| Batch 64x32 B / 64x64 B / Pairs 64 | 247.9 / 312.7 / 296.7 ns | 4.01 / 4.02 / 4.02 us | 261.4 / 345.5* / 314.6 ns | **-94% / -92% / -93%** | **-5.2% / -9.5% / -5.7%** |
| 8-Core 256 KB / 1 MB / 16 MB | 29.4 / 64.7 / 101.0 GB/s | 22.6 / 44.4 / 75.6 GB/s | 15.2 / 44.1 / 98.0 GB/s | **-23% / -31% / -25%** | **-48% / -32% / -2.9%** |

### AWS `c6a.4xlarge` (x86_64 Zen 3, AVX2)

| Workload | Commonware | `blake3` 1.8.9 | `blake3-servil` 0.19.0 | vs. `blake3` | vs. `servil` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single 32 B / 64 B | 95.0 ns / 94.4 ns | 113.0 ns / 112.8 ns | 100.1 ns / 97.9 ns | **-16% / -16%** | **-5.1% / -3.6%** |
| QMDB BMT Leaf (36 B) / MMR Leaf (40 B) | 113.4 ns / 113.5 ns | 133.2 ns / 133.7 ns | 123.9 ns / 124.3 ns | **-15% / -15%** | **-8.5% / -8.7%** |
| QMDB BMT Node (64 B) / MMR Node (72 B) | 94.3 ns / 172.3 ns | 132.2 ns / 207.7 ns | 117.5 ns / 193.9 ns | **-29% / -17%** | **-20% / -11%** |
| Single 32 KB / 256 KB | 4.32 / 4.36 GB/s | 4.41 / 4.73 GB/s | 4.36 / 4.69 GB/s | +2.0% / +8.6% | +0.9% / +7.7% |
| Single 16 MB | 4.28 GB/s (3.92 ms) | 4.59 GB/s (3.65 ms) | 4.56 GB/s (3.68 ms) | +7.2% | +6.5% |
| XOF 16 KB | 4.31 GB/s (3.80 us) | 1.07 GB/s (15.3 us) | 3.78 GB/s (4.34 us) | **-75%** | **-12%** |
| Batch 64x32 B / 64x64 B / Pairs 64 | 0.91 / 0.98 / 0.94 us | 4.87 / 4.87 / 4.88 us | 0.97 / 0.91* / 0.91 us | **-81% / -80% / -81%** | **-6.0%** / +7.4% / +3.6% |
| 8-Core 1 MB / 16 MB | 22.0 / 32.1 GB/s | 21.6 / 33.6 GB/s | 19.0 / 34.2 GB/s | **-2.0%** / +4.5% | **-14%** / +6.5% |

### AWS `c8g.4xlarge` (AArch64 Graviton4, SVE2)

| Workload | Commonware | `blake3` 1.8.9 | `blake3-servil` 0.19.0 | vs. `blake3` | vs. `servil` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single 32 B / 64 B | 118.6 ns / 123.3 ns | 137.1 ns / 136.9 ns | 149.8 ns / 128.5 ns | **-14% / -10%** | **-21% / -4.1%** |
| QMDB BMT Leaf (36 B) / MMR Leaf (40 B) | 138.8 ns / 124.0 ns | 159.1 ns / 159.0 ns | 168.7 ns / 165.5 ns | **-13% / -22%** | **-18% / -25%** |
| QMDB BMT Node (64 B) / MMR Node (72 B) | 120.2 ns / 218.6 ns | 159.0 ns / 256.3 ns | 161.0 ns / 253.4 ns | **-24% / -15%** | **-25% / -14%** |
| Single 32 KB / 256 KB | 2.13 / 2.27 GB/s | 1.46 / 1.46 GB/s | 1.72 / 1.75 GB/s | **-32% / -36%** | **-20% / -23%** |
| Single 16 MB | 2.31 GB/s (7.27 ms) | 1.46 GB/s (11.52 ms) | 1.70 GB/s (9.89 ms) | **-37%** | **-27%** |
| XOF 16 KB | 1.98 GB/s (8.28 us) | 0.76 GB/s (21.5 us) | 1.64 GB/s (9.98 us) | **-61%** | **-17%** |
| Batch 64x32 B / 64x64 B / Pairs 64 | 1.61 / 1.71 / 1.71 us | 6.08 / 6.06 / 6.09 us | 1.78 / 2.00* / 2.00 us | **-74% / -72% / -72%** | **-9.7% / -14% / -15%** |
| 8-Core 256 KB / 1 MB / 16 MB | 10.9 / 14.8 / 17.2 GB/s | 8.1 / 10.2 / 11.4 GB/s | 1.7 / 8.6 / 13.1 GB/s | **-26% / -31% / -33%** | **-84% / -42% / -24%** |

\* `blake3-servil` pre-prepared zero-copy `Batch` (`[Block; 64]`); copying from `Vec<Vec<u8>>` via `Batch::from_blocks_with` is `0.49 us` (`c8a`) / `1.25 us` (`c6a`) / `2.26 us` (`c8g`) on `64x64 B`.
