# Commonware cryptography and SIMD benchmarks

Each chart compares the same workloads on x86-64 and Arm. Both hosts use the same time scale
within a row. Shorter bars mean less time.

| Workload | Comparisons | Chart |
|---|---|---|
| BLAKE3 | `blake3` and `blake3-servil` | [PNG](charts/commonware-blake3.png) |
| SHA-256 | [Current Sha256, sha2, ring and AWS-LC](results/sha256/README.md) | [Release](charts/commonware-sha256.png) · [Host-specific](charts/commonware-sha256-native.png) |
| CRC-32C | `commonware_cryptography::Crc32` against `crc-fast` and `crc32c` | [PNG](charts/commonware-crc32c.png) |
| ML-DSA | Native, AWS-LC and RustCrypto | [PNG](charts/commonware-mldsa.png) |
| ML-KEM | Native, AWS-LC and RustCrypto | [PNG](charts/commonware-mlkem.png) |
| FAEST v3.0 | `faest-arch-opt` and `faest-ref` | [PNG](charts/commonware-faest.png) |
| FN-DSA | PQClean and `fn-dsa` | [PNG](charts/commonware-fndsa.png) |
| SLH-DSA | PQClean and `slh-dsa` | [PNG](charts/commonware-slhdsa.png) |
| WOTS+C | BLAKE3, SHA-256 and SHA3-256 within Commonware | [PNG](charts/commonware-wotsc.png) |
| AES | OpenSSL and RustCrypto `aes` with `ctr` | [PNG](charts/commonware-aes.png) |

## Reading the results

For each host and baseline, the summary takes the median of the per-workload time ratios
(`Commonware / baseline`). A percentage reports the fraction of time saved. A multiplier reports
how much longer the workload took. The BLAKE3, SHA-256 and CRC-32C charts show selected rows from the
larger sets used in their summaries.

- SHA-256 compares the SIMD adapter with the existing Commonware hasher and the fastest
  external crate for each CPU and workload. Its [full results](results/sha256/README.md)
  separate the default release build from a second build with `-C target-cpu=native`.
- The ML-DSA and ML-KEM charts compare the native `WIP` variants with the default AWS-LC
  variants on both hosts and with RustCrypto directly.
- FN-DSA uses integer arithmetic for signing. The comparison implementations use hardware
  floating point. Commonware key generation includes expansion of the signing key.
- The SLH-DSA chart includes the three profiles shared by all implementations. The raw results
  also include Commonware's BLAKE3-128f profile.
- The WOTS+C comparison uses BLAKE3 as the numerator. Batch verification reports the time
  per signature in a batch of 64. The recorded signing samples reused a disposable key.
  The harness prepares a fresh key per message before starting the timer. Signing includes
  clearing the consumed key's table.

## Reproducing the charts

The [results](results/) include the [x86-64](results/c8a/cpu.txt) and [Arm](results/c8g/cpu.txt)
CPU reports and the timings from the [Rust and C/C++ harnesses](harnesses/). The Rust release
profiles enable overflow checks. Default builds used `RUSTFLAGS="--cfg commonware_stability_WIP"`
with runtime CPU detection. Single-threaded measurements used `taskset -c 0`. The parallel
BLAKE3 and SHA-256 measurements used eight workers.

Signing samples cover 64 messages for ML-DSA and 16 for FAEST and WOTS+C so the samples include
variation in the number of attempts. The CRC-32C summary combines four runs of 12 samples.

With CairoSVG and the Liberation Mono font installed, run the following from the repository root
to render the recorded data as SVG and double-resolution PNG files in [charts](charts/).

```bash
python3 benchmarks/render_graphs.py
```
