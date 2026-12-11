# Commonware PQC & AES Benchmarks on AWS `c8a.4xlarge` (AMD EPYC 9R45 Zen 5)

Reproducible benchmark harnesses, raw JSON measurements, and plotting script comparing
Commonware pure-Rust `commonware-simd` implementations against off-the-shelf C/ASM
and Rust baselines across six primitives:

1. **AES / Rijndael** (`commonware-cryptography-aes`, VAES + AVX-512) vs RustCrypto `aes`/`ctr` & OpenSSL 3 `libcrypto`
2. **FAEST v3.0** (`commonware-cryptography-faest`, VAES + VPCLMULQDQ + 8-way AVX-512 Keccak) vs official `faest-ref` v3.0.4 C (AVX2 + AES-NI + VPCLMULQDQ)
3. **FN-DSA / Falcon** (`commonware-cryptography-fn-dsa::native`, 100% integer-only SIMD, zero `f64`) vs portable Rust, upstream `fn-dsa` 0.4.0 (HW `f64`), and PQClean AVX2 C (HW `f64`)
4. **SLH-DSA (FIPS 205)** (`commonware-cryptography-slh-dsa`, PR #6098) vs PQClean AVX2 C & RustCrypto `slh-dsa`
5. **ML-DSA (FIPS 204)** (`commonware-cryptography-ml-dsa::native`, PR #6090) vs `aws-lc-rs` (C/ASM) & RustCrypto `ml-dsa`
6. **ML-KEM (FIPS 203)** (`commonware-cryptography-ml-kem::native`, PR #6127) vs `aws-lc-rs` (C/ASM) & RustCrypto `ml-kem`

## Test Environment

- **Machine**: AWS EC2 `c8a.4xlarge` (AMD EPYC 9R45, Zen 5, AVX-512 + VAES + VPCLMULQDQ + GFNI + SHA-NI)
- **OS**: Ubuntu 24.04 LTS (`x86_64`)
- **Compiler**: `rustc` stable (workspace edition 2024), `gcc -O3 -march=native` for all C baselines
- **Methodology**: Single-core pinned (`taskset -c 0`), runtime CPU feature dispatch (no `-C target-cpu=native` for Commonware crates), warm-up followed by 5-round median. ML-DSA signing averages over 64 fixed distinct messages per call to avoid single-message rejection-sampling bias.

## Source Commits

| Primitive | Monorepo Branch / PR | Commit | Baselines |
| --- | --- | --- | --- |
| AES | `patrick/faest` | this stack | `aes` 0.8 + `ctr` 0.9, OpenSSL 3 (`libcrypto`) |
| FAEST v3.0 | `patrick/faest` | this stack | `faest-sign/faest-ref` v3.0.4 (Meson `release`, AVX2+AES-NI+VPCLMULQDQ) |
| FN-DSA | `patrick/fn-dsa-simd` | this stack | `fn-dsa` 0.4.0, `PQClean` `falcon-{512,1024}/avx2` |
| SLH-DSA | `patrick/slh-dsa` (PR #6098) | `9b74d94ea` | `slh-dsa` 0.2.0, `PQClean` `sphincs-*-128{f,s}-simple/avx2` |
| ML-DSA | `ck/ml-dsa-simd` (PR #6090) | `3b7b54de9` | `aws-lc-rs` (via `MlDsa{44,65,87}`), `ml-dsa` 0.1.0-rc.7 |
| ML-KEM | `ck/ml-kem-simd` (PR #6127) | `4e032369d` | `aws-lc-rs` (via `MlKem{512,768,1024}`), `ml-kem` 0.2 |

## Directory Layout

- `harnesses/<primitive>/`: Rust (`main.rs`, `Cargo.toml`), C (`bench_*.c`), and runner (`run.sh`) for each primitive
- `results/<primitive>.json`: Exact raw 5-round JSON measurements recorded on `c8a.4xlarge`
- `plot_twitter.py`: Renders the 6-panel summary figure from `results/*.json`

## Reproducing

### 1. System dependencies (Ubuntu 24.04)

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential clang cmake meson ninja-build pkg-config libssl-dev python3 python3-matplotlib git
```

### 2. Build C baselines (for FAEST, FN-DSA, SLH-DSA)

```bash
mkdir -p ~/bench
# faest-ref v3.0.4
git clone --depth 1 --branch v3.0.4 https://github.com/faest-sign/faest-ref.git ~/bench/faest-ref
meson setup ~/bench/faest-ref/build ~/bench/faest-ref --buildtype=release -Ddefault_library=shared
ninja -C ~/bench/faest-ref/build

# PQClean (Falcon & SPHINCS+ AVX2)
git clone --depth 1 https://github.com/PQClean/PQClean.git ~/bench/PQClean
for alg in falcon-512/avx2 falcon-1024/avx2 \
           sphincs-sha2-128f-simple/avx2 sphincs-shake-128f-simple/avx2 sphincs-sha2-128s-simple/avx2; do
  make -C ~/bench/PQClean/crypto_sign/"$alg"
done
```

### 3. Run each harness

Copy the desired harness from `harnesses/<name>/` (using the matching monorepo branch for `slhdsa`, `mldsa`, and `mlkem`):

```bash
# Example: AES, FAEST, and FN-DSA directly on this branch
# Place the harness crate at ~/bench/<crate> with src/main.rs and Cargo.toml, then:
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ./target/release/<bin>
```

### 4. Re-render the chart from `results/*.json`

```bash
python3 benchmarks/pqc-c8a/plot_twitter.py \
  --results-dir benchmarks/pqc-c8a/results \
  --out commonware_pqc_c8a_twitter.png
```

## Headline Results (`c8a.4xlarge`, 5-round median, `taskset -c 0`)

| Primitive | Operation | Commonware | C/ASM Baseline | Rust Baseline | Speedup vs C/ASM |
| --- | --- | ---: | ---: | ---: | ---: |
| AES-128-ECB (64 KB) | Encrypt | 1.19 µs (54.9 GB/s) | 5.08 µs (OpenSSL 3) | 4.79 µs (RustCrypto) | **4.26×** |
| AES-128-CTR (64 KB) | Keystream | 1.28 µs (51.3 GB/s) | 5.78 µs (OpenSSL 3) | 5.11 µs (RustCrypto) | **4.52×** |
| AES-128 Batch (256×128B) | Tweaked CTR | 3.19 µs (10.3 GB/s) | 91.12 µs (OpenSSL 3) | 17.40 µs (RustCrypto) | **28.54×** |
| FAEST-128f | Sign / Verify | 614 µs / 454 µs | 1.03 ms / 755 µs (`faest-ref`) | — | **1.67× / 1.66×** |
| FAEST-EM-128f | Sign / Verify | 543 µs / 396 µs | 953 µs / 607 µs (`faest-ref`) | — | **1.75× / 1.53×** |
| FAEST-128s | Sign / Verify | 2.70 ms / 1.79 ms | 6.23 ms / 4.57 ms (`faest-ref`) | — | **2.30× / 2.55×** |
| FN-DSA-512 (int-only) | Verify | 7.32 µs | 31.61 µs (PQClean AVX2) | 8.89 µs (`fn-dsa`) | **4.32×** |
| FN-DSA-512 (int-only) | Keygen / Sign | 3.09 ms / 751 µs | 4.47 ms / 151 µs (HW `f64`) | 3.21 ms / 1.25 ms (port.) | **1.45×** KG / **1.66×** vs port. |
| SLH-DSA-SHA2-128f | KG / Sign / Vfy | 119 µs / 3.20 ms / 356 µs | 224 µs / 5.25 ms / 438 µs (PQClean) | 257 µs / 6.01 ms / 345 µs | **1.89× / 1.64× / 1.23×** |
| SLH-DSA-BLAKE3-128f | KG / Sign / Vfy | 45.1 µs / 1.97 ms / 629 µs | — | — | — |
| ML-DSA-65 | KG / Sign / Vfy | 18.9 µs / 36.8 µs / 18.3 µs | 35.3 µs / 99.7 µs / 29.2 µs (`aws-lc-rs`) | 116 µs / 429 µs / 37.0 µs | **1.87× / 2.71× / 1.59×** |
| ML-KEM-768 | KG / Enc / Dec | 5.23 µs / 4.56 µs / 3.76 µs | 11.35 µs / 11.89 µs / 14.44 µs (`aws-lc-rs`) | 42.9 µs / 42.9 µs / 55.9 µs | **2.17× / 2.61× / 3.84×** |
