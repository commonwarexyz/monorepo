# R6 follow-up findings

Six verified arms ran in randomized blocks on CPUs 16–31, with no hardware counters. The fresh K and K2 builds have identical `.text`. All 402 processes completed, including 30 warmups. Each arm has ten measured processes per timer cell and 16 per ping cell. [Method and rerun commands](README.md) · [Full tables](summary.md) · [Paired ratios](ratios.csv) · [Raw samples](samples.jsonl) · [Build provenance](build-provenance.json)

## Timer phase

Each cell has four workers, eight self-waking load tasks and 10 μs load polls. The entries are medians of each process's p99 lateness past its requested sleep, in μs.

| Sleep (μs) | K | X7 | X7b | X3c | X8b | K/K2 floor |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 750 | 543.55 | 249.13 | 24.72 | 545.03 | 45.58 | 1.00% |
| 1,000 | 293.56 | 497.64 | 19.41 | 298.21 | 31.26 | 1.00% |
| 1,250 | 43.61 | 247.18 | 21.83 | 45.19 | 41.71 | 1.59% |

X7's sleep plus lateness lands near 1,000 or 1,500 μs in all three cells. This fits the phase-lock mechanism for consecutive sleeps against roughly 500 μs service turns. The 1,000 μs request can land just after a service pass and wait nearly a full turn. At both intermediate periods X7 waits roughly half a turn. K's three points show a different alignment near 1,294 μs of sleep plus lateness, so the relative X7/K result ranges from 0.4583 to 5.6681 across the same load.

| Sleep (μs) | X7/K | X7b/X7 | X7b/K | X8b/X3c |
| ---: | --- | --- | --- | --- |
| 750 | 0.4583 [0.4568, 0.4591] faster | 0.0992 [0.0985, 0.0997] faster | 0.0455 [0.0451, 0.0456] faster | 0.0836 [0.0656, 0.0847] faster |
| 1,000 | 1.6952 [1.6908, 1.6978] slower | 0.0390 [0.0385, 0.0395] faster | 0.0661 [0.0652, 0.0670] faster | 0.1048 [0.1042, 0.1385] faster |
| 1,250 | 5.6681 [5.5586, 5.7465] slower | 0.0883 [0.0869, 0.0885] faster | 0.5006 [0.4862, 0.5075] faster | 0.9229 [0.8135, 0.9367] faster |

The deadline cap clears the noise floor at all three periods on both bases. On X3c the incremental gain is smaller at 1,250 μs, where its existing schedule aligns closely with the requested sleep.

## Placement-controlled ping

All 192 measured processes had four distinct dominant client workers and four same-worker client/responder pairs. The K/K2 floor widened to 10.63% and 12.25% at four and eight workers. At four workers, K remained near 74 ns/op while K2 shifted to 80–82 ns/op in the final six blocks. Two of its lanes accounted for most of that shift. The dominant endpoint samples leave its cause open. The four-worker X3c/K and X8b/K ratios clear that wider floor, while X8b/X3c stays within it. At eight workers every comparison stays within the floor.

| Workers | X7b/X7 | X7b/K | X3c/K | X8b/X3c | X8b/K |
| ---: | --- | --- | --- | --- | --- |
| 4 | 1.0947 [0.9999, 1.0984] within floor | 1.1018 [1.0926, 1.1038] within floor | 1.1180 [1.1139, 1.1247] slower | 1.0043 [0.9974, 1.0129] within floor | 1.1229 [1.1195, 1.1323] slower |
| 8 | 0.9122 [0.9045, 0.9964] within floor | 0.9125 [0.8980, 0.9205] within floor | 1.0281 [1.0034, 1.0393] within floor | 0.9939 [0.9878, 1.0159] within floor | 1.0219 [1.0028, 1.0385] within floor |

Both ratios that isolate a revised service turn stay within the fresh ping floor at both widths. Ping4-v2 resolves the larger four-worker difference in this build and leaves smaller changes open. Its R5 floor was 1.00% at four workers and 2.37% at eight, so the narrower calibration did not reproduce in this supplement.
