# Commonware Cryptography & SIMD Benchmarks

Reproducible benchmark suite comparing all 9 `commonware-simd` cryptography crates against leading C/ASM and Rust baselines on two AWS EC2 architectures:

| Instance | CPU | ISA | OS / Toolchains |
|---|---|---|---|
| `c8a.4xlarge` | AMD EPYC 9R45 (Zen 5, 16 vCPU) | x86-64 AVX-512 / VAES / VPCLMULQDQ / SHA | Ubuntu 24.04, `rustc 1.100.1`, `gcc-14` |
| `c8g.4xlarge` | AWS Graviton4 (Neoverse-V2, 16 vCPU) | AArch64 NEON / SVE2 / ARMv8.4 Crypto | Ubuntu 24.04, `rustc 1.100.1`, `gcc-14` / `clang` |

All single-threaded workloads run pinned to core 0 (`taskset -c 0`) on default release builds (`RUSTFLAGS="--cfg commonware_stability_WIP"`, no `-C target-cpu=native`; runtime dispatch via `commonware-simd`). All Rust harnesses use `[profile.release] overflow-checks = true`.

## Summary (Median Time Saved Across Workloads)

| Scheme | Crate | Baselines | `c8a.4xlarge` (Zen 5) | `c8g.4xlarge` (Graviton4) | Chart |
|---|---|---|---|---|---|
| **BLAKE3** | `commonware-cryptography-blake3` | `blake3 1.8.9` / `blake3-servil 0.19.0` | **16.6%** / **6.4%** saved (17 workloads) | **24.6%** / **19.8%** saved | [PNG](charts/commonware-blake3.png) |
| **CRC-32C** | `commonware-cryptography-crc` | `crc-fast 1.10.0` / `crc32c 0.6.9` | **41.4%** / **63.6%** saved (22 workloads) | **37.3%** / **71.2%** saved | [PNG](charts/commonware-crc32c.png) |
| **ML-DSA** | `commonware-cryptography-ml-dsa` | `aws-lc-rs 1.19.0` / `ml-dsa 0.1.0-rc.7` | **50.8%** / **86.7%** saved (9 workloads) | 1.15× slower / **74.3%** saved *(Sign beats `aws-lc-rs` 3/3)* | [PNG](charts/commonware-mldsa.png) |
| **ML-KEM** | `commonware-cryptography-ml-kem` | `aws-lc-rs 1.19.0` / `ml-kem 0.2` | **60.8%** / **87.5%** saved (9 workloads) | 1.13× slower / **74.8%** saved *(Decaps beats `aws-lc-rs` 3/3)* | [PNG](charts/commonware-mlkem.png) |
| **FAEST v3.0** | `commonware-cryptography-faest` | `faest-arch-opt 3.0.0` / `faest-ref 3.0.4` | **2.2%** / **91.5%** saved (6 workloads) | **16.1%** / **91.3%** saved *(beats `faest-arch-opt` 6/6)* | [PNG](charts/commonware-faest.png) |
| **FN-DSA** | `commonware-cryptography-fn-dsa` | `PQClean` / `fn-dsa 0.4.0` | **49.3%** saved / 1.06× slower (6 workloads) | **7.1%** / **6.4%** saved | [PNG](charts/commonware-fndsa.png) |
| **SLH-DSA** | `commonware-cryptography-slh-dsa` | `PQClean` / `slh-dsa 0.2.0` | **75.6%** / **81.5%** saved (9 workloads) | **89.2%** / **70.7%** saved *(beats both 9/9)* | [PNG](charts/commonware-slhdsa.png) |
| **WOTS+C** | `commonware-cryptography-wots-c` | BLAKE3 vs. SHA-256 / SHA3-256 (`commonware-simd`) | **57.1%** / **78.2%** saved (12 workloads) | 1.04× slower / **88.0%** saved | [PNG](charts/commonware-wotsc.png) |
| **AES** | `commonware-cryptography-aes` | `OpenSSL 3` / `aes 0.8 + ctr 0.9` | **75.6%** / **76.1%** saved (6 workloads) | **31.5%** / **98.2%** saved | [PNG](charts/commonware-aes.png) |

## Architectural Notes

- **AES & FAEST:** Both `c8a` (VAES / VPCLMULQDQ / AVX-512) and `c8g` (ARMv8 AES / PMULL / hybrid ArmV9 XAR Keccak) run hardware-accelerated `commonware-simd` kernels, sharing one time scale per row across both CPUs.
- **FN-DSA:** `commonware-cryptography-fn-dsa` uses strictly deterministic integer-only SIMD (no `f64`) with Falcon tree mode and vectorized keygen, whereas `fn-dsa 0.4.0` compiles hardware `f64` (`flr_native.rs`) on `x86_64` and `aarch64`.
- **WOTS+C:** No external multi-profile WOTS+C crate exists; the card compares BLAKE3, SHA-256, and SHA3-256 all implemented via `commonware-simd` across Keygen, Sign, Verify, and 64-signature Batch Verify (per-signature cost).
- **Rejection/grinding fairness:** ML-DSA signing averages 64 distinct messages per sample; FAEST and WOTS+C signing average 16 distinct messages per sample.
- **Additional data:** SLH-DSA `BLAKE3-128f` timings are also recorded in `results/{c8a,c8g}/slhdsa_rust.json`.

## Layout

- `charts/`: All 9 matched SVG + 2× PNG cards.
- `results/`: Raw JSON / JSONL / CSV timings and `lscpu` output from `c8a.4xlarge` and `c8g.4xlarge`.
- `harnesses/`: Standalone Rust crates (`b3_bench`, `crc_bench`, `pqc_suite`) and C/C++ baseline drivers (`c_drivers/`).
- `render_graphs.py`: Regenerates all 9 SVGs and 2× PNGs directly from `results/`.

## Regenerating Charts

```bash
python3 benchmarks/render_graphs.py
```
