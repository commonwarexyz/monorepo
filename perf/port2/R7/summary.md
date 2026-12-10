# R7 results

[Method and rerun commands](README.md) · [Build provenance](build-provenance.json)

## Q1 — Instructions and cycles on one worker

All 220 counter processes completed. Both counters ran at 100% in every process. On self-wake, t1 uses 264.54 instructions and 94.30 cycles per operation, compared with 272.27 and 98.96 for X3c and 275.20 and 95.09 for K. On yield, t1 uses 374.78 instructions and 165.69 cycles per operation, compared with 383.44 and 171.90 for X3c and 389.64 and 169.93 for K. Both t1 instruction medians are close to X2's. The yield counts include process startup and teardown across 131,072 operations.

On the S2 base, t2-noc adds 2.21 instructions per self-wake and 0.08 per yield. Its median cycles per operation are lower in both cells. Adding the busy share in t2 brings median cycles close to S2 at 97.40 versus 97.42 for self-wake and 172.57 versus 172.77 for yield. These are counter results. Q2 supplies the plain timing comparison. [Full count ranges and raw evidence](Q1/summary.md)

## Q2 — Pacing and busy share

All 3,096 processes completed across 26 cells. The only extension was `global-transfer` at four workers, from 12 to 18 blocks. Its floor remained 12.06%. The eight-worker codec and one-worker yield controls shifted within their respective 4.05% and 1.89% floors. Their intervals are available and their arm comparisons remain unresolved. [Ratios, calibration and secondary metrics](Q2/summary.md)

- **t1 versus X3c.** One cell is faster, ten are slower, 13 are within floor and two have shifted controls. The self-wake ratio is 0.9500 [0.9483, 0.9503], agreeing in direction with Q1. The ten slowdowns are foreign-arrival cells. They include all three widths of both jittered burst workloads and two widths of the original `foreign17`.
- **t2-noc versus S2.** Fourteen foreign-arrival cells are faster. The exception is two-worker `foreign17-p10-j`, at 1.0803 [1.0758, 1.0828] with a 1% floor. Plain `foreign17` takes 0.4014, 0.2283 and 0.1520 times S2's time per recipient at two, four and eight workers. Jittered `foreign17` takes 0.5461, 0.4281 and 0.3935 times S2's time, with median recipient p99 falling from 5.50, 5.15 and 4.26 ms to 2.27, 1.16 and 0.63 ms. The other nine cells are within floor and two have shifted controls.
- **Busy share.** Removing it in t1-noc gives three faster and three slower cells. Adding it in t2 also gives three faster and three slower cells. In `foreign17-p10-j`, adding it in t2 helps at four workers (0.8700 [0.8651, 0.8733]) and eight (0.7886 [0.7862, 0.7901]) and is within floor at two. The switch count in two-worker skewed spawn is 6,431 per million operations on S2, 45,369 on t2-noc and 9,257 on t2. Each step stays within the 5.36% throughput floor. Median p99 across those arms is 6.05, 10.43 and 9.64 μs.
- **Comparison with X3c.** S2 is the exact base for attributing T, and X3c remains a comparison for the complete policy. With the busy share, t2/X3c is 1.6972 [1.1897, 1.7048] and 1.1752 [1.0895, 1.2657] in two- and four-worker plain `foreign17`. At eight workers it is 0.9829 [0.8637, 1.0285], within floor. In `foreign17-p10-j`, t2/X3c remains slower at all three widths, at 1.4114, 1.1244 and 1.0578.

## Q3 — Re-timing capped batches

All 1,112 processes completed across 20 cells. The comparison x7c/X7b stays within floor in all 20. Both capped arms are faster than K in all nine jittered timer cells and all three jittered echo cells. Their comparisons with K stay within floor in the other eight, including the six R4 regression checks and both `foreign17` widths. [Full ratios and secondary metrics](Q3/summary.md)

On the jittered timers, x7c/K p99 ratios range from 0.0445 to 0.1552. With 30 μs polls, K's median p99 is 1.38–1.39 ms across widths and x7c's is 0.085–0.115 ms. Two-worker `timerlat-j-p10` and `timerlat-j-p100` leave possible re-timing costs. Their x7c/X7b ratios are 1.3482 [1.0118, 1.3590] and 1.3163 [1.0001, 1.3166], with floors of 1.52% and 3.60%. The intervals straddle the floor thresholds.

Jittered echo's x7c/K p99 ratios at two, four and eight workers are 0.0552 [0.0552, 0.0558], 0.0815 [0.0807, 0.1046] and 0.0736 [0.0574, 0.0741]. At four and eight workers the K/K2 floors remain 29.68% and 30.74% after extending to 18 blocks. Four-worker idle connections also extend to 18 and leave a 31.48% floor. The idle comparison leaves small differences unresolved.

## Q4 — Jittered offload

All 228 processes completed. Both widths extended to 18 blocks. t1 and t2 stay within floor against X3c at both widths. X3c, t1 and t2 have slower p99 than both K and P. The process medians for p50 remain close across arms, from 1.46 to 1.51 μs. [Full ratios, p99 and accounting](Q4/summary.md)

| Workers | t1/K | t2/K | t1/X3c | t2/X3c | Floor |
| ---: | --- | --- | --- | --- | --- | ---: |
| 4 | 3.0326 [2.0174, 3.1932] slower | 2.9530 [1.9584, 3.1142] slower | 0.7623 [0.0075, 0.8377] within floor | 0.7423 [0.0073, 0.8080] within floor | 91.31% |
| 8 | 1.4112 [1.3524, 1.4879] slower | 1.3924 [1.3080, 1.4708] slower | 1.0102 [0.9537, 1.0723] within floor | 0.9967 [0.9232, 1.0652] within floor | 9.33% |

Four-worker X3c has a median process p99 of 7.02 μs and an across-process p90 of 1.11 ms. That upper tail accompanies the broad four-worker incremental intervals. Across all four questions, 4,656 processes completed, including 326 timing warmups. The audit matched every timing row to its raw output, pinned command and randomized block. All 28 executable hashes still match their build provenance.
