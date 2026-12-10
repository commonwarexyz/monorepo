# Port timing campaign build and gate evidence

Eight arms were rebuilt after restoring the unconditional kick on the park's global branch. The end-search work gate is present in the fixed D arms. The original build ledger is in `retired-pre-loom-fix/BUILD.md`.

| Arm | Archived commit | Native runtime suite | Clippy 1.100.0, plain and Loom |
| --- | --- | --- | --- |
| K | `fd7d2b62b290` | Earlier build kept | — |
| K2 | `fd7d2b62b290` | Earlier build kept | — |
| Pa | `50b38f706133` | Earlier build kept | — |
| Pab | `451547c2fbee` | Earlier build kept | — |
| Pabc | `da85d2c388c7` | Earlier build kept | — |
| P | `c7e376bb21c8` | Earlier build kept | — |
| X1 | `39ce6459949a` | 1665 passed, 9 skipped | Passed both |
| X2 | `2ca58468b071` | 1662 passed, 9 skipped | Passed both |
| X3 | `825b83431bea` | 1662 passed, 9 skipped | Passed both |
| X3c | `5636dc244aab` | 1664 passed, 9 skipped | Passed both |
| X4 | `5074265bf055` | 1664 passed, 9 skipped | Passed both |
| X5 | `6dc7f7330a52` | Earlier build kept | — |
| X6 | `9ebff84d6835` | 1648 passed, 9 skipped | Passed both |
| X7 | `e3fb257cbcbd` | Earlier build kept | — |
| X8 | `2a83710b7524` | 1662 passed, 9 skipped | Passed both |
| X9 | `d4448adfd9b9` | 1651 passed, 9 skipped | Passed both |

## Loom on the fixed X6 and X1 tips

| Arm | Singleton park | Triple park | Backlog | Takes |
| --- | ---: | ---: | ---: | ---: |
| X6 | Pass (0.03 s) | Pass (1.24 s) | Pass (25.85 s) | Pass (2.96 s) |
| X1 | Pass (0.03 s) | Pass (1.25 s) | Pass (18.96 s) | Pass (2.66 s) |

Applied X6's model commits `110326761c` and `838214bb3c` and X1's `8b14301234` in disposable detached worktrees. Each model ran from a fresh release lib test build with the Loom feature. The original test preemption bounds remained in effect. The model patches and logs are under `loom/`.

The updated `build-provenance.json` verifies the commit and tree IDs, archive and binary hashes, equivalent harness and lock files, case lists, and one positive two-worker spawn smoke result on every arm. The rebuilds used taskset CPUs 0–31. All controls and unchanged arms retain their original artifacts. K and K2 are independent builds with identical `.text` sections.

Raw native and Clippy evidence is in `gates/`. The successful native test name sets match the same arms before the fix.

## Rerun the fixed-tip build and gates

```sh
cd /workspace/perf/port2
taskset -c 0-31 ./build.sh X1 X2 X3 X3c X4 X6 X8 X9
taskset -c 0-31 ./gates.sh
taskset -c 0-31 ./loom-fixed.sh
python3 verify-build.py
python3 verify-fixed.py
```
