# Commonware cryptography on AMD Zen 5 and AWS Graviton4

These are the drivers and raw results from the 16 December 2026 runs on
[c8a.4xlarge](raw/c8a) and [c8g.4xlarge](raw/c8g). Both machines ran
[80893a698](https://github.com/commonwarexyz/monorepo/commit/80893a69810b70720f2f46b30d4f0c07b61e8b38)
([#6331](https://github.com/commonwarexyz/monorepo/pull/6331)). The charts use
`commonware@v2026.12.0` as a preview label. The measured code came from local paths at
that commit, when the workspace version was still `2026.11.0`.

## Analyze the recorded runs

From the repository root, run this with Python 3.11 or newer. It needs only the standard library.

```sh
python3 benchmarks/report/analyze.py
```

The command writes 4,234 rows to `benchmarks/out/timings.csv`. Each row identifies the
build, instance, family, workload and implementation. The last column is elapsed time
in microseconds. Filter on `build=portable` for the published comparisons. The
`native` rows are a separate control compiled with `-C target-cpu=native`.

| Files under each host | What they contain |
| --- | --- |
| `*.json`, `*.jsonl`, `suite-*.csv` | Original driver outputs. The SHA driver arrays and CRC samples use nanoseconds. |
| `b3_parallel_{2,3}.json`, `repeats/` | Fresh processes for parallel BLAKE3, ML-KEM, AES and CRC-32C |
| `native/` | Host-specific builds of a subset of the Rust drivers |
| `cpu.txt`, `toolchains.txt`, `references.txt` | CPU features, compiler and library versions, and exact source revisions |
| `verify.txt`, `timings.txt`, `controls.txt`, `*.log` | Backend selection, output checks, execution order, CPU affinity and driver diagnostics |

The raw files preserve the granularity each driver emitted. Some drivers report a
median per operation. Others retain individual samples. The CSV normalizes units and
applies the aggregation rules below. The workbook keeps the repeat checks separate.

## Regenerate the charts and workbook

Use Python 3.13, Cairo, fontconfig, Liberation Sans and Liberation Mono. On Ubuntu,
the system packages are `libcairo2 fontconfig fonts-liberation2`.

```sh
python3.13 -m venv benchmarks/.venv
benchmarks/.venv/bin/python -m pip install -r benchmarks/report/requirements.txt
benchmarks/.venv/bin/python benchmarks/report/generate.py
```

The report command checks the inputs, the plotted times and ratios, the workbook
and the PDF. It writes to `benchmarks/out/`.

| Output | Contents |
| --- | --- |
| `highlights/` | Nine comparison cards covering 96 workloads |
| `Commonware-benchmarks.pdf` | All 49 timing charts, a summary and four WOTS+C diagrams |
| `Commonware-benchmarks.xlsx` | Comparisons, timings, repeat checks, stream wire sizes and a reading guide |
| `charts.json`, `highlights.json`, `overview.json` | Source workload keys, implementations and values for the figures |
| `wots-c/` | Standalone diagrams for streams, consensus, light clients and epoch changes |

## Rerun the measurements

Use one idle Ubuntu 24.04 host of each type below. Start from a checkout of this
branch that includes the measured commit in its history. Install rustup in its
default location and use these prerequisites on each host.

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    build-essential gcc-14 g++-14 clang cmake ninja-build pkg-config git curl \
    python3-venv python3-pip libssl-dev libboost-dev libgmp-dev libomp-dev \
    libboost-program-options-dev libboost-filesystem-dev libboost-system-dev \
    libboost-iostreams-dev libboost-test-dev libboost-random-dev libboost-thread-dev \
    libboost-chrono-dev libboost-atomic-dev libboost-serialization-dev libboost-timer-dev \
    libboost-regex-dev ca-certificates zstd unzip
rustup toolchain install 1.100.1 --profile minimal
bash benchmarks/reproduce.sh "$HOME/crypto-run"
```

Pass a new directory for each run. The script exports the measured revision,
verifies the [driver checksums](drivers.sha256), downloads the pinned references,
and builds the [standalone Rust, C and C++ drivers](harnesses). The runs use CPU
affinity and require access to logical CPUs 0 through 9. All build and timing
output stays under the new directory.

Copy `$HOME/crypto-run/bench/out/` from each host into a separate results tree.
Keep the two machine directories side by side.

```text
new-results/
  c8a/
    cpu.txt  mldsa.json  ...  native/  repeats/
  c8g/
    cpu.txt  mldsa.json  ...  native/  repeats/
```

Use the same report command with paths to the new inputs and outputs.

```sh
BENCH_RAW="$PWD/new-results" BENCH_OUT="$PWD/new-report" \
    benchmarks/.venv/bin/python benchmarks/report/generate.py
```

The report checks the measured CPU families, toolchain, reference versions and
workload sets. Timings vary from run to run. The archived charts and workbook
describe the original machines and date.

## Machines and builds

| Instance | Processor | Selected Commonware backend | vCPUs |
| --- | --- | --- | --- |
| EC2 c8a.4xlarge | AMD EPYC 9R45, Zen 5 | x86_v4c, AVX-512 | 16 |
| EC2 c8g.4xlarge | AWS Graviton4, Neoverse V2 | Armv9, SVE2 | 16 |

Both hosts ran Ubuntu 24.04 in us-east-1. Each had one hardware thread per core. A single host of each type was used. These are elapsed times on these two hosts. The runs do not estimate variation across a fleet.

The headline Rust build uses Rust 1.100.1 in release mode with overflow checks, the default CPU target and runtime instruction dispatch. The repository flag `--cfg commonware_stability_WIP` exposes native ML-DSA and ML-KEM at the measured revision. [PR #6337](https://github.com/commonwarexyz/monorepo/pull/6337) then promoted those two backends to ALPHA without changing their cryptographic code. The AWS-LC variants are BETA at the measured revision. “Native” in a Commonware module name identifies an implementation. The separate compiler control adds `-C target-cpu=native` for both Commonware and the Rust comparisons.

One program ran at a time on each machine, with builds and timing in separate phases. Single-core runs were pinned to logical CPU 0 except for CRC-32C. Parallel runs could use CPUs 0 through 7. Independent worker pools had a limit of eight workers. A pool may choose to use fewer. The SHA parallel logs record aggregate process CPU time divided by wall time where available.

## Cryptography comparisons

| Family | Implementations measured |
| --- | --- |
| ML-DSA | Commonware native, Commonware AWS-LC backend, RustCrypto ml-dsa 0.1.3 |
| ML-KEM | Commonware native, Commonware AWS-LC backend, RustCrypto ml-kem 0.3.8 |
| FN-DSA | Commonware, [PQClean Falcon](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/crypto_sign), fn-dsa 0.4.0 |
| FAEST | Commonware, [faest-arch-opt v3.0.0](https://github.com/faest-sign/faest-arch-opt/tree/1d8330979cb467c54edac43ffe695da249fa3417), [faest-ref v3.0.4](https://github.com/faest-sign/faest-ref/tree/67fd7dd20def2fdf96a0966868f7485454e7ad88) |
| SLH-DSA | Commonware, PQClean SPHINCS+ simple, RustCrypto slh-dsa 0.2.0. The six BLAKE3 profiles are Commonware-only. |
| WOTS+C | Commonware BLAKE3, SHA-256 and SHA3-256, all six profiles |
| AES | Commonware, OpenSSL 3.0.13 EVP, RustCrypto aes 0.9.4 and ctr 0.10.1 |

Each operation reports the median of five timed rounds. A round averages repeated calls. The Rust signature workloads use 32-byte application messages. A pass covers 64 messages for ML-DSA, 16 for FAEST and WOTS+C, and a fixed message for FN-DSA and SLH-DSA. Setup, message framing, input validation, randomness and object ownership differ between public APIs. The drivers check successful verification or shared-secret agreement. These measurements do not establish cryptographic security or constant-time execution.

The ML comparisons use the AWS-LC versions in the PQ driver lockfile, aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0. ML-DSA uses deterministic signing with expanded keys. Each ML-KEM decapsulation gets a fresh key and ciphertext. The driver prepares 512 pairs outside the timer and consumes them inside it. The RustCrypto driver uses the same batch size and random generator type. Separate processes repeat ML-KEM and AES twice. Their initial measurements feed the figures. The three actual results are in the repeat-check sheet.

FN-DSA uses integer arithmetic in Commonware. PQClean Falcon uses floating point. The comparisons cover equivalent tasks across the two related signature formats. For SLH-DSA, PQClean implements the related SPHINCS+ simple algorithms. It uses AVX2 on x86 and AArch64 code for SHAKE on Arm. Its Arm SHA-2 implementation uses the clean C backend. These libraries have different input-framing conventions.

FAEST covers all 12 v3.0 parameter sets. The optimized C++ code uses its upstream Meson configuration, including its Armv8.2-A crypto target on Graviton4. The reference driver signs with an unpacked secret key. The optimized driver uses its combined signed-message API. Different seeds and grinding counts can affect signing times.

WOTS+C key generation includes the signing table. The signing timer consumes a fresh prepared key per message. Preparation is excluded. Timed rounds of 16-message signing and verification stop at 64 passes if the minimum time has not elapsed. The batch verifier checks 64 independent signatures, and its time is divided by 64. W16, W256, W256 balanced and W512 use 16-byte nodes. The other W256 profiles use 24- and 32-byte nodes.

AES charts compare encryption of 4,096 independent 16-byte blocks with initialized keys. The additional CTR numbers cover different tasks. Commonware emits keystream, RustCrypto applies it to a buffer, and OpenSSL processes a buffer with a different counter convention. The workbook keeps these supplemental timings out of the paired block-encryption comparisons.

## Hashing and checksums

| Family | Implementations measured |
| --- | --- |
| BLAKE3 | commonware-cryptography-blake3, blake3 1.8.9, blake3-servil 0.20.0 |
| SHA-256 | commonware-cryptography-sha2, AWS-LC, RustCrypto sha2 0.11.3, ring 0.17.14, Commonware built-in |
| SHA-512 | commonware-cryptography-sha2, AWS-LC, RustCrypto sha2 0.11.3, Commonware built-in |
| SHA3-256 | commonware-cryptography-keccak, RustCrypto sha3 0.12.0, tiny-keccak 2.0.2 |
| Keccak | Commonware SHA3-256, SHA3-512, SHAKE128 and SHAKE256, OpenSSL 3.0.13 EVP, RustCrypto sha3 0.12.0 and shake 0.1.0 |
| CRC-32C | Commonware Castagnoli CRC, crc-fast 1.10.0 and crc32c 0.6.9 |

The SHA-2 drivers compare against aws-lc-rs 1.20.0. RustCrypto SHA3 and SHAKE use keccak 0.2.4. Its dispatcher selected AVX-512 on c8a and Arm SHA-3 on c8g. The Commonware SHA3-256 trait adapter delegates to the standalone Keccak implementation. The SHA-2 and SHA3-256 drivers rotate the first implementation across six rounds of at least 75 ms per implementation and take the median. BLAKE3 and the OpenSSL comparison runs use medians of five timed rounds. Keccak outputs are also checked against Python hashlib.

A single-message time covers the complete input. A batch time covers all inputs in the batch. Packed rows use consecutive fixed-size records. SHA batches return an owned vector. BLAKE3's direct batch paths use caller-provided output arrays. The QMDB rows measure separate input parts with boundaries such as 4 + 32, 8 + 32 or 8 + 32 + 32 bytes. They measure hashing only, excluding database access. SHA-512 prefix cases reuse one absorbed 128-byte block and time 64 independent suffixes. The XOF row reads 16 KiB from an already populated BLAKE3 hasher.

The BLAKE3 single-message plots use byte slices. Results for Servil's prealigned block input are also recorded. The 32- and 64-byte packed batch rows give all implementations packed data. The 256-byte batch row lets Servil use prearranged blocks. The packing-inclusive measurement appears separately in the data.

The BLAKE3 parallel driver adapts the tree planner in `cryptography/src/blake3/tree.rs` to the standalone crate's public subtree operations. Commonware Strategy chooses worker ranges. The upstream comparison uses `update_rayon`. Servil uses its own multithreaded API, with an eight-thread limit. The parallel card uses its aligned-block endpoint. All three time whole hash operations. The data also include Servil's byte-slice path and upstream BLAKE3 with the Commonware planner. Each portable parallel BLAKE3 value is the median of three fresh processes. Individual runs are retained because adaptive scheduling can change between processes. For the 256 KiB input on c8a, the three Commonware runs took 17.81, 7.98 and 17.83 µs. Upstream Rayon took 7.94, 7.95 and 7.95 µs. Treat the Commonware time for that workload as variable.

CRC-32C covers 17 lengths and five other access patterns. Four pinned cores, 2, 4, 7 and 9, ran in sequence. Each supplied 12 samples per implementation in all six execution orders twice. Results are medians of 48 samples. A second four-core run checks repeatability, especially for scans over 128 MiB. The CRC repeats sheet reports both runs in nanoseconds per checksum. The CRC is an error-detecting checksum.

## Authenticated streams

These are in-memory timings on the deterministic runtime with Ed25519 identity keys. WOTS+C records are authenticated and sent in cleartext. SAKE with CUPS additionally encrypts the payload. The workbook records both protocols. The WOTS+C charts compare its three BLAKE3 profiles.

A handshake times both ends, with 31 connections after five warmups. Steady-state times include both sending and receiving on one core. A batch submits 16 messages at once and reports time and wire bytes per message. The 128 KiB size limit can split the batch into multiple records. Fanout shares the payload allocation across 1, 10, 50 or 100 connections. Each connection signs independently. A counting sink discards the bytes. That measurement excludes network transport, the handshake and receiver work.

## Reading the figures

Each chart uses one time unit and one scale across all rows and both processors. Shorter bars are faster. Linear charts start at zero. When the slowest measurement exceeds 125 times the fastest, the bars start at the leftmost labeled tick on a logarithmic axis. Each grid step represents a tenfold increase in time. Use the printed times to compare absolute differences. The blue series identifies Commonware in comparisons with other libraries. The WOTS+C figures report absolute times for three hash functions or stream profiles within Commonware.

For charts with an external reference, divide the Commonware time by the reference time for each workload. Take the median of these ratios over the displayed rows, subtract one and multiply by 100. A value of −25% means the blue series took three quarters of the reference time. Calculations use the unrounded results. A family median can hide tradeoffs between signing, verification and key generation. The individual rows show those differences.

The overview uses all measured key operations for ML-DSA, ML-KEM, FN-DSA and FAEST. SLH-DSA includes the twelve SHA-2 and SHAKE parameter sets. A separate section reports absolute WOTS+C verification times for W256 in a 64-signature batch. Each hash has its own time per signature. AES covers initialized block encryption. BLAKE3 and the SHA-2 and SHA3-256 rows use all tested single-buffer sizes. SHA3-512 and SHAKE use the OpenSSL comparison cases. CRC-32C covers all 22 checksum workloads. Each workload counts once.
