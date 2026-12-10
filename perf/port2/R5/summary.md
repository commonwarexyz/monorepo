# R5 — Codec attribution, the two-worker pool, and yield cost

16 case and worker cells, 10 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Findings

- The fixed D gate carries the detectable codec-stream p99 gain. X1/P is faster in five of eight cells, including all widths of the 20,000 arrivals/s, 10 μs job case. X2/X1 and X3c/X2 stay within floor in all eight codec cells. The 2,000 arrivals/s, 1 μs job case has 16 measured blocks per width and a 9.79–24.30% floor. Its X1/P point estimates are 0.826–0.885, with intervals below 1 but still within the calibrated floors.
- At the default two workers, Pabc's skewed wall time is 1.0891 [1.0376, 1.1203] against K. X3c is 0.9960 [0.9703, 1.0074], and T alone (X5) is 1.0196 [0.9509, 1.0249]. Both are within the 3.66% wall-time floor. X3c records 6,436 voluntary switches per million child operations, compared with 56,013 for P, 68,080 for Pabc and 4,276 for K. The skewed p99 point estimates are 5.31 μs for K, 5.60 μs for X5, 8.84 μs for X3c, 9.38 μs for P and 11.09 μs for X3. The 91.79% p99 floor leaves the tail ranking unresolved. The skewed-22 p99 floor is 99.59%, with X3c's switches near K as well.
- The other two-worker cases separate trade-offs. X3 and X3c retain the unskewed spawn p99 improvement (0.367 and 0.393 vs K). X9 lowers sparse-lone-50 p99 from 55.16 to 7.59 μs while raising voluntary switches from one to two per arrival. Broadcast stays within floor. T alone and X9 make foreign17-p10 p99 about 6.6% slower, and X3c's wide interval leaves that case unresolved. See [the p99 and switches table](decision-tables.md).
- For yield, the rounded fixture reports X3 and X3c at 1.0256 vs K. Recomputing from total elapsed time gives 1.0271 [1.0252, 1.0290] and 1.0268 [1.0242, 1.0293]. T alone is 1.0053 [1.0030, 1.0068], within the 1% floor. Both paced packages are about 4.5% slower than X2 on the unrounded yield metric, and adding busy share under pacing clears no floor. Self-wake is slower even with T alone, 1.0277 [1.0224, 1.0322]. X3 and X3c reach 1.0401 and 1.0491, with a 1.13% floor.
- The old ping4 spread reappears with all four pairs co-located on distinct workers, including trials with the same CPU set. V2 controls the initial lane placement and lets the pairs run continuously across the start of timing. Its fresh floors are 1.00% at four workers and 2.37% at eight. [Ping4 diagnosis and ratios](ping4-v2/summary.md)

## Attribution

For codec streams, X1/P swaps the last-searcher gate for fixed D, X2/X1 removes the hand-over, and X3c/X2 adds time pacing while retaining the busy share. On the two-worker pool, X5/K isolates time pacing and X3c/X3 isolates busy share when pacing is present. On yield and self-wake, compare X3 and X3c with X2 to see what travels with their pacing and share choices.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X1/P | 5 | 0 | 3 | 0 |
| X2/X1 | 0 | 0 | 8 | 0 |
| X3c/X2 | 0 | 2 | 8 | 0 |
| P/Pabc | 0 | 0 | 6 | 0 |
| X3/X2 | 0 | 2 | 0 | 0 |
| X3c/X3 | 0 | 0 | 8 | 0 |
| X5/K | 0 | 2 | 6 | 0 |
| X9/P | 1 | 1 | 4 | 0 |

Largest floor-clearing effects by direction

- `sparse-lone-50` on 2 workers, X9/P 0.1424 [0.1297, 0.1945] · faster.
- `codec-stream-20k-10` on 4 workers, X1/P 0.8563 [0.7793, 0.9463] · faster.
- `codec-stream-20k-1` on 4 workers, X1/P 0.8618 [0.8349, 0.8914] · faster.
- `codec-stream-2k-10` on 4 workers, X1/P 0.8724 [0.8084, 0.8996] · faster.
- `codec-stream-20k-10` on 8 workers, X1/P 0.9173 [0.7688, 0.9363] · faster.
- `codec-stream-20k-10` on 2 workers, X1/P 0.9329 [0.7674, 0.9429] · faster.
- `foreign17-p10` on 2 workers, X9/P 1.4300 [1.1192, 1.4407] · slower.
- `foreign17-p10` on 2 workers, X5/K 1.0709 [1.0685, 1.0736] · slower.
- `self_wake_1` on 1 workers, X3c/X2 1.0575 [1.0531, 1.0623] · slower.
- `yield` on 1 workers, X3c/X2 1.0526 [1.0256, 1.0526] · slower.
- `yield` on 1 workers, X3/X2 1.0526 [1.0256, 1.0526] · slower.
- `self_wake_1` on 1 workers, X3/X2 1.0485 [1.0444, 1.0547] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| codec-stream-20k-10 | 2 | 1.0125 [0.9708, 1.0429] | 5.03% | 10/10 | — |
| codec-stream-20k-10 | 4 | 1.0035 [0.9818, 1.0293] | 4.63% | 10/10 | — |
| codec-stream-20k-10 | 8 | 1.0053 [0.9686, 1.0271] | 4.53% | 10/10 | — |
| codec-stream-2k-1 | 2 | 1.0608 [0.9880, 1.1045] | 16.87% | 16/16 | — |
| codec-stream-2k-1 | 4 | 0.9924 [0.9544, 1.0519] | 9.79% | 16/16 | — |
| codec-stream-2k-1 | 8 | 0.9953 [0.9279, 1.0727] | 24.30% | 16/16 | — |
| codec-stream-20k-1 | 4 | 0.9958 [0.9844, 1.0215] | 3.73% | 10/10 | — |
| codec-stream-2k-10 | 4 | 0.9972 [0.9566, 1.0508] | 7.02% | 10/10 | — |
| skewed | 2 | 1.0124 [0.9903, 1.0216] | 3.66% | 10/10 | — |
| skewed-22 | 2 | 0.9822 [0.9566, 1.0202] | 5.17% | 10/10 | — |
| spawn | 2 | 0.9848 [0.9724, 1.0081] | 4.83% | 10/10 | — |
| sparse-lone-50 | 2 | 0.9733 [0.9331, 1.0052] | 8.45% | 10/10 | — |
| broadcast-n-16 | 2 | 1.0160 [1.0004, 1.0356] | 6.02% | 10/10 | — |
| foreign17-p10 | 2 | 0.9988 [0.9970, 1.0010] | 1.00% | 10/10 | — |
| yield | 1 | 1.0000 [1.0000, 1.0000] | 1.00% | 16/16 | — |
| self_wake_1 | 1 | 1.0051 [0.9991, 1.0075] | 1.13% | 16/16 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| codec-stream-20k-10 | 2 | K | ns p99 | 29392.00 [28497.30, 30241.40] | 1.0000 [1.0000, 1.0000] · within floor | 1.0131 [0.9815, 1.0412] · within floor |
| codec-stream-20k-10 | 2 | K2 | ns p99 | 29760.00 [28884.00, 29993.40] | 1.0125 [0.9708, 1.0429] · within floor | 1.0258 [0.9990, 1.0338] · within floor |
| codec-stream-20k-10 | 2 | P | ns p99 | 29012.50 [28664.80, 29378.00] | 0.9871 [0.9604, 1.0188] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 2 | X1 | ns p99 | 27064.50 [22207.70, 27434.00] | 0.9208 [0.7818, 0.9460] · faster | 0.9329 [0.7674, 0.9429] · faster |
| codec-stream-20k-10 | 2 | X2 | ns p99 | 22437.50 [22144.30, 27117.20] | 0.7634 [0.7434, 0.9030] · faster | 0.7734 [0.7636, 0.9236] · faster |
| codec-stream-20k-10 | 2 | X3c | ns p99 | 22796.50 [22013.70, 27485.50] | 0.7756 [0.7554, 0.9337] · faster | 0.7857 [0.7666, 0.9411] · faster |
| codec-stream-20k-10 | 4 | K | ns p99 | 29682.00 [28954.70, 30379.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0268 [1.0065, 1.0444] · within floor |
| codec-stream-20k-10 | 4 | K2 | ns p99 | 29786.50 [29044.40, 30292.40] | 1.0035 [0.9818, 1.0293] · within floor | 1.0305 [1.0106, 1.0454] · within floor |
| codec-stream-20k-10 | 4 | P | ns p99 | 28906.00 [28661.60, 29173.20] | 0.9739 [0.9573, 0.9935] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 4 | X1 | ns p99 | 24753.00 [22432.30, 27345.50] | 0.8339 [0.7510, 0.9296] · faster | 0.8563 [0.7793, 0.9463] · faster |
| codec-stream-20k-10 | 4 | X2 | ns p99 | 24788.00 [22033.50, 27393.00] | 0.8351 [0.7429, 0.9292] · faster | 0.8575 [0.7692, 0.9405] · faster |
| codec-stream-20k-10 | 4 | X3c | ns p99 | 27009.00 [22297.40, 27317.00] | 0.9099 [0.7458, 0.9356] · faster | 0.9344 [0.7760, 0.9467] · faster |
| codec-stream-20k-10 | 8 | K | ns p99 | 29404.50 [28923.80, 30257.10] | 1.0000 [1.0000, 1.0000] · within floor | 1.0066 [0.9817, 1.0342] · within floor |
| codec-stream-20k-10 | 8 | K2 | ns p99 | 29561.00 [28878.90, 30017.00] | 1.0053 [0.9686, 1.0271] · within floor | 1.0120 [0.9878, 1.0380] · within floor |
| codec-stream-20k-10 | 8 | P | ns p99 | 29211.00 [28667.60, 29731.80] | 0.9934 [0.9678, 1.0183] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 8 | X1 | ns p99 | 26795.50 [22232.50, 27355.30] | 0.9113 [0.7499, 0.9399] · faster | 0.9173 [0.7688, 0.9363] · faster |
| codec-stream-20k-10 | 8 | X2 | ns p99 | 27244.00 [22710.20, 27470.10] | 0.9265 [0.8498, 0.9396] · faster | 0.9327 [0.8598, 0.9465] · faster |
| codec-stream-20k-10 | 8 | X3c | ns p99 | 26935.00 [22612.30, 27342.60] | 0.9160 [0.7605, 0.9336] · faster | 0.9221 [0.7763, 0.9450] · faster |
| codec-stream-2k-1 | 2 | K | ns p99 | 14324.50 [13758.00, 15976.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9914 [0.9403, 1.0626] · within floor |
| codec-stream-2k-1 | 2 | K2 | ns p99 | 15196.00 [14214.00, 16837.00] | 1.0608 [0.9880, 1.1045] · within floor | 1.0517 [0.9771, 1.1092] · within floor |
| codec-stream-2k-1 | 2 | P | ns p99 | 14449.00 [13724.50, 15849.00] | 1.0087 [0.9425, 1.0635] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 2 | X1 | ns p99 | 12154.00 [11587.50, 14209.00] | 0.8485 [0.7870, 0.9306] · within floor | 0.8412 [0.7769, 0.9276] · within floor |
| codec-stream-2k-1 | 2 | X2 | ns p99 | 12019.50 [11735.00, 14007.00] | 0.8391 [0.7863, 0.8827] · within floor | 0.8319 [0.7774, 0.8763] · within floor |
| codec-stream-2k-1 | 2 | X3c | ns p99 | 12578.00 [11895.50, 13787.50] | 0.8781 [0.8028, 0.9257] · within floor | 0.8705 [0.8058, 0.9244] · within floor |
| codec-stream-2k-1 | 4 | K | ns p99 | 14380.00 [13497.00, 15537.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0217 [0.9516, 1.0771] · within floor |
| codec-stream-2k-1 | 4 | K2 | ns p99 | 14270.50 [13636.00, 16313.50] | 0.9924 [0.9544, 1.0519] · within floor | 1.0139 [0.9554, 1.0861] · within floor |
| codec-stream-2k-1 | 4 | P | ns p99 | 14075.00 [13501.50, 15897.50] | 0.9788 [0.9289, 1.0502] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 4 | X1 | ns p99 | 12450.50 [11681.50, 13948.00] | 0.8658 [0.8077, 0.9037] · faster | 0.8846 [0.8055, 0.9398] · within floor |
| codec-stream-2k-1 | 4 | X2 | ns p99 | 12372.00 [11726.50, 14858.50] | 0.8604 [0.8069, 0.9266] · within floor | 0.8790 [0.8161, 0.9128] · within floor |
| codec-stream-2k-1 | 4 | X3c | ns p99 | 12256.00 [11794.00, 14077.00] | 0.8523 [0.8131, 0.9178] · within floor | 0.8708 [0.8151, 0.9373] · within floor |
| codec-stream-2k-1 | 8 | K | ns p99 | 14435.50 [13809.00, 16927.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9625 [0.8760, 1.0445] · within floor |
| codec-stream-2k-1 | 8 | K2 | ns p99 | 14368.00 [13623.00, 16832.50] | 0.9953 [0.9279, 1.0727] · within floor | 0.9580 [0.8819, 1.0512] · within floor |
| codec-stream-2k-1 | 8 | P | ns p99 | 14997.50 [13801.00, 17330.00] | 1.0389 [0.9614, 1.1416] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 8 | X1 | ns p99 | 12383.00 [11848.00, 13541.00] | 0.8578 [0.7979, 0.9091] · within floor | 0.8257 [0.7443, 0.8896] · within floor |
| codec-stream-2k-1 | 8 | X2 | ns p99 | 12558.00 [11864.00, 14026.50] | 0.8699 [0.7964, 0.9431] · within floor | 0.8373 [0.7687, 0.9047] · within floor |
| codec-stream-2k-1 | 8 | X3c | ns p99 | 12481.50 [11874.50, 13760.00] | 0.8646 [0.8079, 0.9164] · within floor | 0.8322 [0.7661, 0.8782] · within floor |
| codec-stream-20k-1 | 4 | K | ns p99 | 12378.00 [12039.20, 12500.70] | 1.0000 [1.0000, 1.0000] · within floor | 0.9981 [0.9715, 1.0080] · within floor |
| codec-stream-20k-1 | 4 | K2 | ns p99 | 12326.00 [12216.30, 12769.40] | 0.9958 [0.9844, 1.0215] · within floor | 0.9939 [0.9837, 1.0096] · within floor |
| codec-stream-20k-1 | 4 | P | ns p99 | 12402.00 [12280.90, 12542.20] | 1.0019 [0.9921, 1.0293] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-1 | 4 | X1 | ns p99 | 10688.00 [10345.80, 11334.00] | 0.8635 [0.8356, 0.8900] · faster | 0.8618 [0.8349, 0.8914] · faster |
| codec-stream-20k-1 | 4 | X2 | ns p99 | 10530.00 [10332.40, 10698.10] | 0.8507 [0.8367, 0.8700] · faster | 0.8491 [0.8344, 0.8579] · faster |
| codec-stream-20k-1 | 4 | X3c | ns p99 | 10520.00 [10237.90, 11220.80] | 0.8499 [0.8329, 0.8802] · faster | 0.8483 [0.8312, 0.8765] · faster |
| codec-stream-2k-10 | 4 | K | ns p99 | 27924.00 [27007.20, 30944.50] | 1.0000 [1.0000, 1.0000] · within floor | 0.9979 [0.9048, 1.0766] · within floor |
| codec-stream-2k-10 | 4 | K2 | ns p99 | 27846.50 [27466.80, 29552.40] | 0.9972 [0.9566, 1.0508] · within floor | 0.9951 [0.9288, 1.0544] · within floor |
| codec-stream-2k-10 | 4 | P | ns p99 | 27983.00 [27270.10, 30804.50] | 1.0021 [0.9288, 1.1052] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-10 | 4 | X1 | ns p99 | 24413.50 [24058.90, 25799.80] | 0.8743 [0.8240, 0.9299] · faster | 0.8724 [0.8084, 0.8996] · faster |
| codec-stream-2k-10 | 4 | X2 | ns p99 | 25181.50 [23879.20, 26980.00] | 0.9018 [0.8449, 0.9583] · within floor | 0.8999 [0.8151, 0.9491] · within floor |
| codec-stream-2k-10 | 4 | X3c | ns p99 | 25399.00 [24596.90, 25980.20] | 0.9096 [0.8565, 0.9404] · within floor | 0.9077 [0.8372, 0.9295] · faster |
| skewed | 2 | K | ns/op | 2348.75 [2329.47, 2423.14] | 1.0000 [1.0000, 1.0000] · within floor | 0.9452 [0.9159, 0.9812] · within floor |
| skewed | 2 | K2 | ns/op | 2377.96 [2334.31, 2412.00] | 1.0124 [0.9903, 1.0216] · within floor | 0.9570 [0.9278, 0.9879] · within floor |
| skewed | 2 | P | ns/op | 2484.86 [2331.12, 2603.39] | 1.0579 [1.0192, 1.0918] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 2 | Pabc | ns/op | 2558.01 [2450.54, 2637.15] | 1.0891 [1.0376, 1.1203] · slower | 1.0294 [0.9758, 1.0865] · within floor |
| skewed | 2 | X3 | ns/op | 2310.71 [2284.67, 2385.05] | 0.9838 [0.9667, 1.0070] · within floor | 0.9299 [0.8972, 0.9677] · within floor |
| skewed | 2 | X3c | ns/op | 2339.45 [2241.98, 2384.28] | 0.9960 [0.9703, 1.0074] · within floor | 0.9415 [0.9055, 0.9719] · within floor |
| skewed | 2 | X5 | ns/op | 2394.77 [2228.45, 2426.80] | 1.0196 [0.9509, 1.0249] · within floor | 0.9637 [0.8857, 0.9843] · within floor |
| skewed | 2 | X9 | ns/op | 2325.84 [2275.93, 2414.68] | 0.9902 [0.9744, 1.0206] · within floor | 0.9360 [0.9180, 0.9729] · within floor |
| skewed-22 | 2 | K | ns/op | 2374.30 [2275.83, 2412.93] | 1.0000 [1.0000, 1.0000] · within floor | 0.9918 [0.9635, 1.0082] · within floor |
| skewed-22 | 2 | K2 | ns/op | 2332.14 [2268.92, 2427.19] | 0.9822 [0.9566, 1.0202] · within floor | 0.9742 [0.9442, 1.0021] · within floor |
| skewed-22 | 2 | P | ns/op | 2393.90 [2323.80, 2472.65] | 1.0083 [0.9924, 1.0379] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed-22 | 2 | Pabc | ns/op | 2412.10 [2349.17, 2484.15] | 1.0159 [0.9932, 1.0524] · within floor | 1.0076 [0.9806, 1.0334] · within floor |
| skewed-22 | 2 | X3 | ns/op | 2317.05 [2276.53, 2375.16] | 0.9759 [0.9633, 1.0111] · within floor | 0.9679 [0.9416, 0.9905] · within floor |
| skewed-22 | 2 | X3c | ns/op | 2349.44 [2275.44, 2371.98] | 0.9895 [0.9619, 1.0183] · within floor | 0.9814 [0.9534, 0.9950] · within floor |
| skewed-22 | 2 | X5 | ns/op | 2332.49 [2307.66, 2385.44] | 0.9824 [0.9719, 1.0188] · within floor | 0.9743 [0.9590, 0.9921] · within floor |
| skewed-22 | 2 | X9 | ns/op | 2331.40 [2281.14, 2402.99] | 0.9819 [0.9704, 1.0059] · within floor | 0.9739 [0.9534, 0.9968] · within floor |
| spawn | 2 | K | ns/op | 2315.69 [2263.46, 2326.52] | 1.0000 [1.0000, 1.0000] · within floor | 0.9915 [0.9556, 1.0123] · within floor |
| spawn | 2 | K2 | ns/op | 2280.46 [2249.17, 2369.87] | 0.9848 [0.9724, 1.0081] · within floor | 0.9764 [0.9458, 0.9986] · within floor |
| spawn | 2 | P | ns/op | 2335.47 [2273.22, 2427.87] | 1.0085 [0.9879, 1.0465] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 2 | Pabc | ns/op | 2402.90 [2325.03, 2461.10] | 1.0377 [1.0125, 1.0553] · within floor | 1.0289 [0.9783, 1.0534] · within floor |
| spawn | 2 | X3 | ns/op | 2292.73 [2242.10, 2379.36] | 0.9901 [0.9740, 1.0227] · within floor | 0.9817 [0.9519, 1.0145] · within floor |
| spawn | 2 | X3c | ns/op | 2292.13 [2276.94, 2374.47] | 0.9898 [0.9831, 1.0198] · within floor | 0.9814 [0.9441, 1.0182] · within floor |
| spawn | 2 | X5 | ns/op | 2271.25 [2221.88, 2353.85] | 0.9808 [0.9664, 1.0100] · within floor | 0.9725 [0.9293, 1.0017] · within floor |
| spawn | 2 | X9 | ns/op | 2333.74 [2285.37, 2364.21] | 1.0078 [0.9878, 1.0180] · within floor | 0.9993 [0.9638, 1.0222] · within floor |
| sparse-lone-50 | 2 | K | ns p99 | 55164.00 [53997.20, 57412.40] | 1.0000 [1.0000, 1.0000] · within floor | 1.0347 [1.0061, 1.0747] · within floor |
| sparse-lone-50 | 2 | K2 | ns p99 | 53688.50 [52547.00, 55249.40] | 0.9733 [0.9331, 1.0052] · within floor | 1.0070 [0.9829, 1.0453] · within floor |
| sparse-lone-50 | 2 | P | ns p99 | 53316.50 [52389.10, 54484.80] | 0.9665 [0.9305, 0.9944] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 2 | Pabc | ns p99 | 53372.50 [52748.30, 55265.40] | 0.9675 [0.9384, 1.0016] · within floor | 1.0011 [0.9780, 1.0457] · within floor |
| sparse-lone-50 | 2 | X3 | ns p99 | 53318.00 [52681.30, 54805.90] | 0.9665 [0.9348, 0.9852] · within floor | 1.0000 [0.9783, 1.0238] · within floor |
| sparse-lone-50 | 2 | X3c | ns p99 | 53961.00 [53304.20, 55831.90] | 0.9782 [0.9488, 0.9969] · within floor | 1.0121 [0.9931, 1.0413] · within floor |
| sparse-lone-50 | 2 | X5 | ns p99 | 53467.00 [52807.50, 54685.80] | 0.9692 [0.9367, 0.9907] · within floor | 1.0028 [0.9891, 1.0136] · within floor |
| sparse-lone-50 | 2 | X9 | ns p99 | 7590.00 [6736.60, 10972.20] | 0.1376 [0.1227, 0.1832] · faster | 0.1424 [0.1297, 0.1945] · faster |
| broadcast-n-16 | 2 | K | ns p99 | 42082.50 [41518.00, 43455.60] | 1.0000 [1.0000, 1.0000] · within floor | 0.9777 [0.9399, 1.0043] · within floor |
| broadcast-n-16 | 2 | K2 | ns p99 | 42754.50 [41957.60, 43736.40] | 1.0160 [1.0004, 1.0356] · within floor | 0.9933 [0.9570, 1.0240] · within floor |
| broadcast-n-16 | 2 | P | ns p99 | 43041.50 [41836.70, 45090.70] | 1.0228 [0.9956, 1.0645] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 2 | Pabc | ns p99 | 42552.00 [41768.80, 44495.30] | 1.0112 [0.9911, 1.0503] · within floor | 0.9886 [0.9489, 1.0294] · within floor |
| broadcast-n-16 | 2 | X3 | ns p99 | 42338.00 [41985.40, 44854.60] | 1.0061 [0.9955, 1.0485] · within floor | 0.9837 [0.9416, 1.0299] · within floor |
| broadcast-n-16 | 2 | X3c | ns p99 | 42601.00 [42235.60, 45120.20] | 1.0123 [0.9919, 1.0411] · within floor | 0.9898 [0.9484, 1.0400] · within floor |
| broadcast-n-16 | 2 | X5 | ns p99 | 43126.50 [41855.30, 44174.90] | 1.0248 [0.9939, 1.0467] · within floor | 1.0020 [0.9563, 1.0354] · within floor |
| broadcast-n-16 | 2 | X9 | ns p99 | 42020.00 [41586.30, 42666.20] | 0.9985 [0.9856, 1.0196] · within floor | 0.9763 [0.9355, 1.0076] · within floor |
| foreign17-p10 | 2 | K | ns/op | 33493.10 [33412.73, 33562.45] | 1.0000 [1.0000, 1.0000] · within floor | 1.3352 [1.0460, 1.3459] · slower |
| foreign17-p10 | 2 | K2 | ns/op | 33454.26 [33409.02, 33518.37] | 0.9988 [0.9970, 1.0010] · within floor | 1.3337 [1.0439, 1.3440] · slower |
| foreign17-p10 | 2 | P | ns/op | 25083.82 [24844.14, 32076.38] | 0.7489 [0.7430, 0.9561] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10 | 2 | Pabc | ns/op | 32045.57 [32006.46, 32141.42] | 0.9568 [0.9547, 0.9597] · faster | 1.2775 [1.0010, 1.2876] · within floor |
| foreign17-p10 | 2 | X3 | ns/op | 29873.80 [23886.10, 35871.59] | 0.8919 [0.7131, 1.0715] · within floor | 1.1910 [0.8370, 1.4367] · within floor |
| foreign17-p10 | 2 | X3c | ns/op | 35854.10 [22460.72, 35894.93] | 1.0705 [0.6732, 1.0736] · within floor | 1.4294 [0.8999, 1.4403] · within floor |
| foreign17-p10 | 2 | X5 | ns/op | 35867.63 [35824.38, 35884.64] | 1.0709 [1.0685, 1.0736] · slower | 1.4299 [1.1191, 1.4407] · slower |
| foreign17-p10 | 2 | X9 | ns/op | 35869.53 [35838.56, 35884.59] | 1.0710 [1.0694, 1.0732] · slower | 1.4300 [1.1192, 1.4407] · slower |
| yield | 1 | K | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | — |
| yield | 1 | K2 | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | — |
| yield | 1 | X2 | ns/op | 38.00 [38.00, 39.00] | 0.9744 [0.9744, 1.0000] · within floor | — |
| yield | 1 | X3 | ns/op | 40.00 [40.00, 40.50] | 1.0256 [1.0256, 1.0256] · slower | — |
| yield | 1 | X3c | ns/op | 40.00 [40.00, 40.00] | 1.0256 [1.0256, 1.0256] · slower | — |
| yield | 1 | X5 | ns/op | 39.00 [39.00, 39.50] | 1.0000 [1.0000, 1.0000] · within floor | — |
| self_wake_1 | 1 | K | ns/op | 33.12 [33.12, 33.50] | 1.0000 [1.0000, 1.0000] · within floor | — |
| self_wake_1 | 1 | K2 | ns/op | 33.29 [33.13, 33.54] | 1.0051 [0.9991, 1.0075] · within floor | — |
| self_wake_1 | 1 | X2 | ns/op | 32.86 [32.71, 33.00] | 0.9920 [0.9863, 0.9961] · within floor | — |
| self_wake_1 | 1 | X3 | ns/op | 34.45 [34.42, 34.76] | 1.0401 [1.0357, 1.0479] · slower | — |
| self_wake_1 | 1 | X3c | ns/op | 34.75 [34.73, 34.86] | 1.0491 [1.0429, 1.0501] · slower | — |
| self_wake_1 | 1 | X5 | ns/op | 34.04 [34.01, 34.25] | 1.0277 [1.0224, 1.0322] · slower | — |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| codec-stream-20k-10 | 2 | X1/P | 0.9329 [0.7674, 0.9429] · faster | 10/10 |
| codec-stream-20k-10 | 2 | X2/X1 | 0.8290 [0.8198, 1.0285] · within floor | 10/10 |
| codec-stream-20k-10 | 2 | X3c/X2 | 1.0160 [0.9022, 1.2208] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X1/P | 0.8563 [0.7793, 0.9463] · faster | 10/10 |
| codec-stream-20k-10 | 4 | X2/X1 | 1.0014 [0.8168, 1.2026] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X3c/X2 | 1.0896 [0.8310, 1.2256] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X1/P | 0.9173 [0.7688, 0.9363] · faster | 10/10 |
| codec-stream-20k-10 | 8 | X2/X1 | 1.0167 [0.9983, 1.2150] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X3c/X2 | 0.9887 [0.8341, 1.0051] · within floor | 10/10 |
| codec-stream-2k-1 | 2 | X1/P | 0.8412 [0.7769, 0.9276] · within floor | 16/16 |
| codec-stream-2k-1 | 2 | X2/X1 | 0.9889 [0.9110, 1.0507] · within floor | 16/16 |
| codec-stream-2k-1 | 2 | X3c/X2 | 1.0465 [0.9836, 1.0932] · within floor | 16/16 |
| codec-stream-2k-1 | 4 | X1/P | 0.8846 [0.8055, 0.9398] · within floor | 16/16 |
| codec-stream-2k-1 | 4 | X2/X1 | 0.9937 [0.9447, 1.0623] · within floor | 16/16 |
| codec-stream-2k-1 | 4 | X3c/X2 | 0.9906 [0.9553, 1.0622] · within floor | 16/16 |
| codec-stream-2k-1 | 8 | X1/P | 0.8257 [0.7443, 0.8896] · within floor | 16/16 |
| codec-stream-2k-1 | 8 | X2/X1 | 1.0141 [0.9645, 1.0871] · within floor | 16/16 |
| codec-stream-2k-1 | 8 | X3c/X2 | 0.9939 [0.9397, 1.0500] · within floor | 16/16 |
| codec-stream-20k-1 | 4 | X1/P | 0.8618 [0.8349, 0.8914] · faster | 10/10 |
| codec-stream-20k-1 | 4 | X2/X1 | 0.9852 [0.9600, 1.0156] · within floor | 10/10 |
| codec-stream-20k-1 | 4 | X3c/X2 | 0.9991 [0.9787, 1.0400] · within floor | 10/10 |
| codec-stream-2k-10 | 4 | X1/P | 0.8724 [0.8084, 0.8996] · faster | 10/10 |
| codec-stream-2k-10 | 4 | X2/X1 | 1.0315 [0.9665, 1.0917] · within floor | 10/10 |
| codec-stream-2k-10 | 4 | X3c/X2 | 1.0086 [0.9550, 1.0681] · within floor | 10/10 |
| skewed | 2 | X5/K | 1.0196 [0.9509, 1.0249] · within floor | 10/10 |
| skewed | 2 | X9/P | 0.9360 [0.9180, 0.9729] · within floor | 10/10 |
| skewed | 2 | P/Pabc | 0.9714 [0.9202, 1.0247] · within floor | 10/10 |
| skewed | 2 | X3c/X3 | 1.0124 [0.9912, 1.0273] · within floor | 10/10 |
| skewed-22 | 2 | X5/K | 0.9824 [0.9719, 1.0188] · within floor | 10/10 |
| skewed-22 | 2 | X9/P | 0.9739 [0.9534, 0.9968] · within floor | 10/10 |
| skewed-22 | 2 | P/Pabc | 0.9925 [0.9674, 1.0195] · within floor | 10/10 |
| skewed-22 | 2 | X3c/X3 | 1.0140 [0.9924, 1.0227] · within floor | 10/10 |
| spawn | 2 | X5/K | 0.9808 [0.9664, 1.0100] · within floor | 10/10 |
| spawn | 2 | X9/P | 0.9993 [0.9638, 1.0222] · within floor | 10/10 |
| spawn | 2 | P/Pabc | 0.9719 [0.9496, 1.0221] · within floor | 10/10 |
| spawn | 2 | X3c/X3 | 0.9997 [0.9730, 1.0353] · within floor | 10/10 |
| sparse-lone-50 | 2 | X5/K | 0.9692 [0.9367, 0.9907] · within floor | 10/10 |
| sparse-lone-50 | 2 | X9/P | 0.1424 [0.1297, 0.1945] · faster | 10/10 |
| sparse-lone-50 | 2 | P/Pabc | 0.9990 [0.9563, 1.0241] · within floor | 10/10 |
| sparse-lone-50 | 2 | X3c/X3 | 1.0121 [0.9948, 1.0415] · within floor | 10/10 |
| broadcast-n-16 | 2 | X5/K | 1.0248 [0.9939, 1.0467] · within floor | 10/10 |
| broadcast-n-16 | 2 | X9/P | 0.9763 [0.9355, 1.0076] · within floor | 10/10 |
| broadcast-n-16 | 2 | P/Pabc | 1.0115 [0.9710, 1.0541] · within floor | 10/10 |
| broadcast-n-16 | 2 | X3c/X3 | 1.0062 [0.9713, 1.0246] · within floor | 10/10 |
| foreign17-p10 | 2 | X5/K | 1.0709 [1.0685, 1.0736] · slower | 10/10 |
| foreign17-p10 | 2 | X9/P | 1.4300 [1.1192, 1.4407] · slower | 10/10 |
| foreign17-p10 | 2 | P/Pabc | 0.7828 [0.7767, 0.9990] · within floor | 10/10 |
| foreign17-p10 | 2 | X3c/X3 | 1.2002 [0.6302, 1.5005] · within floor | 10/10 |
| yield | 1 | X5/K | 1.0000 [1.0000, 1.0000] · within floor | 16/16 |
| yield | 1 | X3c/X2 | 1.0526 [1.0256, 1.0526] · slower | 16/16 |
| yield | 1 | X3/X2 | 1.0526 [1.0256, 1.0526] · slower | 16/16 |
| yield | 1 | X3c/X3 | 1.0000 [1.0000, 1.0000] · within floor | 16/16 |
| self_wake_1 | 1 | X5/K | 1.0277 [1.0224, 1.0322] · slower | 16/16 |
| self_wake_1 | 1 | X3c/X2 | 1.0575 [1.0531, 1.0623] · slower | 16/16 |
| self_wake_1 | 1 | X3/X2 | 1.0485 [1.0444, 1.0547] · slower | 16/16 |
| self_wake_1 | 1 | X3c/X3 | 1.0086 [1.0010, 1.0095] · within floor | 16/16 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| codec-stream-20k-10 | 2 | K | 27169.50, 29392.00, 31139.50, 49108.00 | 56328.07 | 4.103967 | 0.000017 | 10 ok |
| codec-stream-20k-10 | 2 | K2 | 27015.50, 29760.00, 31193.50, 56046.50 | 58014.53 | 4.062350 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 2 | P | 27135.00, 29012.50, 31962.50, 88865.00 | 57143.35 | 4.371767 | 0.000017 | 10 ok |
| codec-stream-20k-10 | 2 | X1 | 21168.00, 27064.50, 29942.50, 62759.00 | 47630.20 | 2.999783 | 0.000017 | 10 ok |
| codec-stream-20k-10 | 2 | X2 | 21232.50, 22437.50, 28652.50, 47630.50 | 48457.88 | 2.510500 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 2 | X3c | 21248.00, 22796.50, 28490.00, 44346.50 | 48504.15 | 3.000467 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | K | 27143.50, 29682.00, 31738.50, 98757.50 | 58655.97 | 4.132350 | 0.000067 | 10 ok |
| codec-stream-20k-10 | 4 | K2 | 27109.50, 29786.50, 32122.00, 64707.00 | 57115.37 | 4.096083 | 0.000100 | 10 ok |
| codec-stream-20k-10 | 4 | P | 27115.50, 28906.00, 31144.00, 44591.50 | 53816.68 | 4.462717 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X1 | 21094.00, 24753.00, 28133.50, 53041.50 | 47187.92 | 2.998383 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X2 | 20980.00, 24788.00, 29830.00, 43654.00 | 48216.33 | 2.513417 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X3c | 21217.50, 27009.00, 29799.50, 48721.50 | 48371.43 | 2.999767 | 0.000050 | 10 ok |
| codec-stream-20k-10 | 8 | K | 27162.50, 29404.50, 31877.50, 43537.50 | 57273.03 | 4.068200 | 0.000017 | 10 ok |
| codec-stream-20k-10 | 8 | K2 | 27302.50, 29561.00, 31409.50, 47228.50 | 58058.02 | 4.073017 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | P | 27098.50, 29211.00, 32231.00, 59241.50 | 55639.52 | 4.362400 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | X1 | 21269.50, 26795.50, 28873.50, 47639.00 | 47226.12 | 3.002517 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | X2 | 21209.00, 27244.00, 30056.00, 59612.50 | 48352.13 | 2.520533 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 8 | X3c | 21354.50, 26935.00, 29908.00, 46003.50 | 48419.05 | 3.001367 | 0.000033 | 10 ok |
| codec-stream-2k-1 | 2 | K | 11906.50, 14324.50, 21154.50, 28015.00 | 43702.33 | 4.001333 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 2 | K2 | 11897.50, 15196.00, 20411.00, 31390.00 | 43857.00 | 4.001000 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 2 | P | 11966.50, 14449.00, 19258.00, 26788.50 | 45575.00 | 4.000333 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 2 | X1 | 10057.00, 12154.00, 16842.00, 23875.50 | 26616.50 | 3.001000 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 2 | X2 | 10045.00, 12019.50, 15816.50, 23773.50 | 26664.00 | 3.000667 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 2 | X3c | 10075.00, 12578.00, 17966.50, 28614.00 | 26749.33 | 3.000833 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | K | 11769.50, 14380.00, 18863.50, 29323.50 | 43572.50 | 4.001333 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | K2 | 11823.50, 14270.50, 18769.00, 30799.00 | 43850.50 | 4.002000 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | P | 11759.00, 14075.00, 20621.50, 30633.00 | 45114.83 | 4.001500 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | X1 | 9946.50, 12450.50, 16937.00, 24240.00 | 26501.17 | 3.000833 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | X2 | 9900.00, 12372.00, 18934.50, 26210.50 | 26413.50 | 3.001000 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 4 | X3c | 9981.00, 12256.00, 16345.50, 25354.50 | 26430.50 | 3.000667 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | K | 11871.50, 14435.50, 20408.50, 30261.50 | 43860.33 | 4.001667 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | K2 | 11835.00, 14368.00, 21040.50, 31165.50 | 43856.00 | 4.001667 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | P | 11825.00, 14997.50, 21393.50, 38185.50 | 45666.00 | 4.001833 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | X1 | 9994.00, 12383.00, 17814.00, 25500.00 | 26701.33 | 3.000667 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | X2 | 10015.50, 12558.00, 18598.50, 25471.50 | 26703.33 | 3.001000 | 0.000000 | 16 ok |
| codec-stream-2k-1 | 8 | X3c | 10106.50, 12481.50, 17895.00, 25375.00 | 26860.50 | 3.001000 | 0.000000 | 16 ok |
| codec-stream-20k-1 | 4 | K | 11112.50, 12378.00, 13331.00, 32526.00 | 51973.77 | 2.999333 | 0.000000 | 10 ok |
| codec-stream-20k-1 | 4 | K2 | 11173.50, 12326.00, 14043.50, 32552.50 | 51906.00 | 2.998450 | 0.000000 | 10 ok |
| codec-stream-20k-1 | 4 | P | 11415.00, 12402.00, 16640.50, 84939.50 | 53086.85 | 3.458650 | 0.000083 | 10 ok |
| codec-stream-20k-1 | 4 | X1 | 9541.00, 10688.00, 14590.00, 48085.50 | 34889.58 | 2.498867 | 0.000033 | 10 ok |
| codec-stream-20k-1 | 4 | X2 | 9584.50, 10530.00, 13194.00, 39862.50 | 34944.03 | 2.497767 | 0.000000 | 10 ok |
| codec-stream-20k-1 | 4 | X3c | 9583.50, 10520.00, 13119.00, 32033.50 | 34874.40 | 2.497300 | 0.000017 | 10 ok |
| codec-stream-2k-10 | 4 | K | 25230.50, 27924.00, 33390.00, 42745.00 | 41482.83 | 6.000667 | 0.000000 | 10 ok |
| codec-stream-2k-10 | 4 | K2 | 25384.00, 27846.50, 33629.50, 43486.50 | 41533.67 | 6.000667 | 0.000000 | 10 ok |
| codec-stream-2k-10 | 4 | P | 25299.00, 27983.00, 34411.00, 47373.00 | 41862.33 | 6.000667 | 0.000000 | 10 ok |
| codec-stream-2k-10 | 4 | X1 | 21719.00, 24413.50, 31391.50, 39039.50 | 29983.33 | 4.000333 | 0.000000 | 10 ok |
| codec-stream-2k-10 | 4 | X2 | 21772.00, 25181.50, 29706.50, 41453.00 | 30498.00 | 4.000333 | 0.000000 | 10 ok |
| codec-stream-2k-10 | 4 | X3c | 21872.00, 25399.00, 33794.00, 41933.50 | 30368.83 | 4.000333 | 0.000000 | 10 ok |
| skewed | 2 | K | 2150.50, 5307.50, —, 119713.50 | 4688.43 | 0.004276 | 0.000009 | 10 ok |
| skewed | 2 | K2 | 2183.00, 5642.00, —, 120033.50 | 4739.92 | 0.006018 | 0.000012 | 10 ok |
| skewed | 2 | P | 2266.50, 9381.50, —, 120201.00 | 4899.70 | 0.056013 | 0.000010 | 10 ok |
| skewed | 2 | Pabc | 2287.50, 10944.00, —, 120973.00 | 4963.66 | 0.068080 | 0.000013 | 10 ok |
| skewed | 2 | X3 | 2146.00, 11089.50, —, 28452.50 | 4609.27 | 0.005399 | 0.000010 | 10 ok |
| skewed | 2 | X3c | 2195.00, 8843.00, —, 34266.50 | 4653.53 | 0.006436 | 0.000012 | 10 ok |
| skewed | 2 | X5 | 2214.00, 5602.00, —, 26465.50 | 4762.97 | 0.007257 | 0.000011 | 10 ok |
| skewed | 2 | X9 | 2179.50, 7162.00, —, 29522.00 | 4633.62 | 0.008424 | 0.000015 | 10 ok |
| skewed-22 | 2 | K | 2152.00, 5395.00, —, 35778.00 | 4739.19 | 0.003746 | 0.000012 | 10 ok |
| skewed-22 | 2 | K2 | 2123.50, 5882.00, —, 36361.50 | 4654.21 | 0.005022 | 0.000011 | 10 ok |
| skewed-22 | 2 | P | 2184.00, 8075.00, —, 37391.50 | 4765.16 | 0.011941 | 0.000012 | 10 ok |
| skewed-22 | 2 | Pabc | 2198.00, 7235.00, —, 37027.50 | 4788.61 | 0.015953 | 0.000013 | 10 ok |
| skewed-22 | 2 | X3 | 2154.50, 12251.50, —, 35317.00 | 4621.24 | 0.005226 | 0.000008 | 10 ok |
| skewed-22 | 2 | X3c | 2159.50, 8217.00, —, 40257.00 | 4688.67 | 0.004178 | 0.000013 | 10 ok |
| skewed-22 | 2 | X5 | 2169.50, 11385.00, —, 28728.50 | 4651.38 | 0.004097 | 0.000013 | 10 ok |
| skewed-22 | 2 | X9 | 2146.50, 9512.00, —, 33490.50 | 4649.21 | 0.005692 | 0.000010 | 10 ok |
| spawn | 2 | K | 2225.00, 39244.00, —, 63156.50 | 4587.59 | 0.014486 | 0.000010 | 10 ok |
| spawn | 2 | K2 | 2176.00, 38632.50, —, 65367.00 | 4541.75 | 0.011993 | 0.000010 | 10 ok |
| spawn | 2 | P | 3034.50, 15681.50, —, 50312.00 | 4605.19 | 0.030946 | 0.000009 | 10 ok |
| spawn | 2 | Pabc | 3080.50, 15890.00, —, 48154.00 | 4718.55 | 0.041004 | 0.000011 | 10 ok |
| spawn | 2 | X3 | 3095.00, 14384.50, —, 47041.50 | 4538.64 | 0.019463 | 0.000009 | 10 ok |
| spawn | 2 | X3c | 3069.50, 15439.50, —, 45809.00 | 4552.13 | 0.019213 | 0.000011 | 10 ok |
| spawn | 2 | X5 | 2156.00, 38417.50, —, 65227.00 | 4530.71 | 0.005553 | 0.000009 | 10 ok |
| spawn | 2 | X9 | 2204.00, 37346.00, —, 64673.00 | 4654.54 | 0.006402 | 0.000012 | 10 ok |
| sparse-lone-50 | 2 | K | 50910.50, 55164.00, —, 174565.00 | 56172.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | K2 | 50905.00, 53688.50, —, 173806.50 | 55982.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | P | 50897.00, 53316.50, —, 170970.50 | 56076.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | Pabc | 50920.50, 53372.50, —, 170642.00 | 56116.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X3 | 50939.50, 53318.00, —, 172187.50 | 56098.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X3c | 50931.50, 53961.00, —, 175651.50 | 56257.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X5 | 50901.00, 53467.00, —, 172293.00 | 56183.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X9 | 4903.50, 7590.00, —, 15874.50 | 64854.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | K | 40340.50, 42082.50, —, 44548.00 | 81887.33 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | K2 | 40348.00, 42754.50, —, 46446.00 | 82192.67 | 2.003333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | P | 40654.50, 43041.50, —, 46188.50 | 82580.67 | 2.000667 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | Pabc | 40486.00, 42552.00, —, 45885.50 | 82516.67 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X3 | 40508.00, 42338.00, —, 46687.00 | 82473.33 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X3c | 40802.00, 42601.00, —, 45326.00 | 82498.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X5 | 40301.00, 43126.50, —, 45594.50 | 82224.67 | 2.000667 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X9 | 40371.50, 42020.00, —, 44731.00 | 82202.00 | 2.000000 | 0.000000 | 10 ok |
| foreign17-p10 | 2 | K | 212013.00, 557921.50, —, 684448.50 | 69401.60 | 0.744170 | 0.000179 | 10 ok |
| foreign17-p10 | 2 | K2 | 212836.50, 557235.00, —, 688768.50 | 69299.09 | 0.735662 | 0.000168 | 10 ok |
| foreign17-p10 | 2 | P | 244540.00, 483792.50, —, 546594.00 | 52657.94 | 0.756008 | 0.000106 | 10 ok |
| foreign17-p10 | 2 | Pabc | 240915.00, 567087.50, —, 594402.00 | 66602.55 | 0.746155 | 0.000179 | 10 ok |
| foreign17-p10 | 2 | X3 | 320118.00, 496607.50, —, 762721.00 | 62223.44 | 0.768718 | 0.000132 | 10 ok |
| foreign17-p10 | 2 | X3c | 409759.50, 593839.00, —, 762487.00 | 74125.39 | 0.782038 | 0.000147 | 10 ok |
| foreign17-p10 | 2 | X5 | 409992.50, 594554.00, —, 763955.50 | 74334.59 | 0.758561 | 0.000158 | 10 ok |
| foreign17-p10 | 2 | X9 | 409953.50, 594831.50, —, 765409.00 | 74293.54 | 0.758120 | 0.000189 | 10 ok |
| yield | 1 | K | —, —, —, — | 63.08 | 0.000084 | 0.000000 | 16 ok |
| yield | 1 | K2 | —, —, —, — | 62.93 | 0.000076 | 0.000000 | 16 ok |
| yield | 1 | X2 | —, —, —, — | 62.66 | 0.000080 | 0.000000 | 16 ok |
| yield | 1 | X3 | —, —, —, — | 64.42 | 0.000080 | 0.000000 | 16 ok |
| yield | 1 | X3c | —, —, —, — | 64.10 | 0.000080 | 0.000000 | 16 ok |
| yield | 1 | X5 | —, —, —, — | 63.19 | 0.000084 | 0.000000 | 16 ok |
| self_wake_1 | 1 | K | —, —, —, — | 33.87 | 0.000003 | 0.000000 | 16 ok |
| self_wake_1 | 1 | K2 | —, —, —, — | 34.02 | 0.000002 | 0.000000 | 16 ok |
| self_wake_1 | 1 | X2 | —, —, —, — | 33.57 | 0.000003 | 0.000000 | 16 ok |
| self_wake_1 | 1 | X3 | —, —, —, — | 35.17 | 0.000002 | 0.000000 | 16 ok |
| self_wake_1 | 1 | X3c | —, —, —, — | 35.46 | 0.000003 | 0.000000 | 16 ok |
| self_wake_1 | 1 | X5 | —, —, —, — | 34.75 | 0.000002 | 0.000000 | 16 ok |
