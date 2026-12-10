# Port timing campaign builds

All 16 arms built `perf-micro` and `perf-pressure` in release mode. Each arm passed the `perf-pressure spawn --workers 2` smoke test and emitted one JSON record for the requested case and width with positive operations and time per operation. The case lists match across all arms and contain 14 micro cases, 8 legacy pressure cases and 41 scheduler port cases.

| Arm | Archived commit | Smoke operations |
| --- | --- | ---: |
| K | `fd7d2b62b290` | 680,000 |
| K2 | `fd7d2b62b290` | 680,000 |
| Pa | `50b38f706133` | 680,000 |
| Pab | `451547c2fbee` | 680,000 |
| Pabc | `da85d2c388c7` | 680,000 |
| P | `c7e376bb21c8` | 680,000 |
| X1 | `4c0e6d015f96` | 680,000 |
| X2 | `ec3e828e5be2` | 680,000 |
| X3 | `9cd25fd79fb9` | 680,000 |
| X3c | `52cf6f079fd6` | 680,000 |
| X4 | `7daadd5647ed` | 680,000 |
| X5 | `6dc7f7330a52` | 680,000 |
| X6 | `ad1e6bf0cf91` | 680,000 |
| X7 | `e3fb257cbcbd` | 680,000 |
| X8 | `84bac97d4b89` | 680,000 |
| X9 | `f9b9270c1e6e` | 680,000 |

`build-provenance.json` records the full commit and tree IDs, tar and executable SHA-256 digests, matching harness and lockfile digests, case lists, and the two K/K2 instruction-section digests. The verifier checked each archive's Git commit marker against its prescribed revision. Raw smoke JSON, compiler logs and per-arm records are under `build/<arm>/`. Executables are at `build/<arm>/bin/`.

K and K2 used separate archives and fresh target directories. Their `.text` sections are identical for both executables. All 16 builds used Rust 1.100.1 on Linux 7.2.13 AArch64, the frozen harness in `harness/`, release line tables, no compiler wrapper, no extra Rust flags, disabled incremental compilation and offline dependency resolution. Builds ran serialized on CPUs 0–19 with nice 10 and 16 Cargo jobs. The script removed each temporary archive and target and kept the binaries and evidence.

## Reproduce the build and verification

```sh
cd /workspace/perf/port2
nice -n 10 taskset -c 0-19 ./build.sh
taskset -c 0-19 python3 verify-build.py
```

To populate an empty build directory, keep the frozen `harness/` and `arms.tsv` at the same paths. On rerun the script verifies binaries in completed arms and builds missing arms. Pass arm names to limit the run.

## Formal timing setup

Formal timing awaits the go-ahead. The scheduler port cases accept the requested worker-count sweep. The frozen micro and legacy pressure cases fix their own pool sizes. The legacy micro cases, `yield`, and `timer-heavy` use one worker. `fan-out`, `global-transfer`, `idle-conns-2000`, and `io-storm-4096` use four. An additional width sweep for those fixtures would need a common harness change.

The R4 arm list omits P. To compute R4 ratios against P with the paired bootstrap, P needs a slot in each randomized block.

At 12 measured blocks plus one warmup per arm and about 1.65 seconds per scheduler invocation, the scheduler portions alone take roughly 103, 58, 64, and 32 minutes for R1–R4, respectively. The estimates use the fixed widths for legacy cases and include P in the R4 block. Process setup, drainage, final batches and legacy cases add wall time.
