# R8 — Jittered offload burst attribution

3 case and worker cells, 8 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. Unless a cell specifies its block count, the runner adds 2 blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

X5/K isolates the original time pacing on K. t1/t1-noc isolates the busy share on the revised paced base. x7c adds deadline-capped re-timed service turns to K. S2 has those service turns with the X2 scheduler and the busy-share revert.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X5/K | 0 | 2 | 1 | 0 |
| t1/t1-noc | 0 | 1 | 2 | 0 |
| t1-noc/X5 | 2 | 0 | 1 | 0 |
| S2/x7c | 0 | 2 | 1 | 0 |

Largest floor-clearing effects by direction

- `offload-burst-j` on 2 workers, t1-noc/X5 0.0006 [0.0005, 0.0007] · faster.
- `offload-burst-j` on 8 workers, t1-noc/X5 0.5019 [0.4706, 0.8755] · faster.
- `offload-burst-j` on 2 workers, X5/K 1323.7410 [1169.8853, 1480.0640] · slower.
- `offload-burst-j` on 4 workers, X5/K 2.9094 [2.0046, 3.7537] · slower.
- `offload-burst-j` on 4 workers, S2/x7c 2.9091 [2.2574, 3.0829] · slower.
- `offload-burst-j` on 8 workers, t1/t1-noc 2.6687 [1.5687, 2.8436] · slower.
- `offload-burst-j` on 8 workers, S2/x7c 1.4116 [1.3697, 1.4387] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| offload-burst-j | 2 | 0.8982 [0.7181, 1.1657] | 69.87% | 18/18 | — |
| offload-burst-j | 4 | 0.8820 [0.6045, 1.0424] | 75.06% | 18/18 | — |
| offload-burst-j | 8 | 0.9907 [0.9661, 1.0092] | 9.45% | 18/18 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| offload-burst-j | 2 | K | ns p99 | 2705.00 [1849.10, 3053.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.2617 [0.9945, 1.4700] · within floor |
| offload-burst-j | 2 | K2 | ns p99 | 2429.50 [1928.30, 5690.10] | 0.8982 [0.7181, 1.1657] · within floor | 1.1332 [0.8349, 1.4427] · within floor |
| offload-burst-j | 2 | P | ns p99 | 2144.00 [1725.00, 3169.00] | 0.7926 [0.6814, 1.0062] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst-j | 2 | X5 | ns p99 | 3580719.50 [2935950.30, 3800256.30] | 1323.7410 [1169.8853, 1480.0640] · slower | 1670.1117 [1384.3063, 1880.1606] · slower |
| offload-burst-j | 2 | t1-noc | ns p99 | 2028.00 [1809.50, 2856.50] | 0.7497 [0.6817, 0.9913] · within floor | 0.9459 [0.7924, 1.2048] · within floor |
| offload-burst-j | 2 | t1 | ns p99 | 2232.00 [1904.40, 3495.00] | 0.8251 [0.7407, 1.0112] · within floor | 1.0410 [0.8613, 1.3485] · within floor |
| offload-burst-j | 2 | S2 | ns p99 | 2328.00 [1894.70, 3267.80] | 0.8606 [0.7479, 1.1027] · within floor | 1.0858 [0.8977, 1.4482] · within floor |
| offload-burst-j | 2 | x7c | ns p99 | 2752.50 [1971.10, 4146.90] | 1.0176 [0.8368, 1.3118] · within floor | 1.2838 [0.9630, 1.6047] · within floor |
| offload-burst-j | 4 | K | ns p99 | 2063.50 [1701.60, 3191.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0988 [0.8907, 1.5697] · within floor |
| offload-burst-j | 4 | K2 | ns p99 | 1820.00 [1718.20, 2962.10] | 0.8820 [0.6045, 1.0424] · within floor | 0.9691 [0.8639, 1.0627] · within floor |
| offload-burst-j | 4 | P | ns p99 | 1878.00 [1714.70, 3356.90] | 0.9101 [0.6370, 1.1251] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst-j | 4 | X5 | ns p99 | 6003.50 [3478.50, 340690.90] | 2.9094 [2.0046, 3.7537] · slower | 3.1968 [2.7308, 4.1972] · slower |
| offload-burst-j | 4 | t1-noc | ns p99 | 4654.50 [1875.40, 5763.20] | 2.2556 [1.1487, 2.8318] · within floor | 2.4784 [1.3280, 2.8788] · within floor |
| offload-burst-j | 4 | t1 | ns p99 | 5225.00 [4820.80, 5812.80] | 2.5321 [1.7125, 2.9831] · within floor | 2.7822 [2.4916, 3.1789] · slower |
| offload-burst-j | 4 | S2 | ns p99 | 5283.00 [4830.00, 5846.70] | 2.5602 [1.7313, 3.0437] · within floor | 2.8131 [2.5258, 3.1032] · slower |
| offload-burst-j | 4 | x7c | ns p99 | 1816.00 [1712.50, 3508.00] | 0.8801 [0.6339, 1.1168] · within floor | 0.9670 [0.8693, 1.2729] · within floor |
| offload-burst-j | 8 | K | ns p99 | 3917.00 [3856.70, 4155.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0136 [0.9949, 1.0523] · within floor |
| offload-burst-j | 8 | K2 | ns p99 | 3880.50 [3758.80, 4001.30] | 0.9907 [0.9661, 1.0092] · within floor | 1.0041 [0.9817, 1.0315] · within floor |
| offload-burst-j | 8 | P | ns p99 | 3864.50 [3689.70, 4020.00] | 0.9866 [0.9504, 1.0059] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst-j | 8 | X5 | ns p99 | 3991.00 [3859.20, 4220.20] | 1.0189 [0.9862, 1.0319] · within floor | 1.0327 [1.0009, 1.0608] · within floor |
| offload-burst-j | 8 | t1-noc | ns p99 | 2003.00 [1835.50, 5445.40] | 0.5114 [0.4767, 0.8878] · faster | 0.5183 [0.4855, 0.9028] · faster |
| offload-burst-j | 8 | t1 | ns p99 | 5345.50 [5055.60, 6000.40] | 1.3647 [1.3176, 1.4258] · slower | 1.3832 [1.3414, 1.4519] · slower |
| offload-burst-j | 8 | S2 | ns p99 | 5446.50 [5137.90, 5755.60] | 1.3905 [1.3442, 1.4049] · slower | 1.4094 [1.3782, 1.4416] · slower |
| offload-burst-j | 8 | x7c | ns p99 | 3858.50 [3714.10, 3978.20] | 0.9851 [0.9501, 1.0079] · within floor | 0.9984 [0.9753, 1.0270] · within floor |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| offload-burst-j | 2 | X5/K | 1323.7410 [1169.8853, 1480.0640] · slower | 18/18 |
| offload-burst-j | 2 | t1/t1-noc | 1.1006 [0.8316, 1.3350] · within floor | 18/18 |
| offload-burst-j | 2 | t1-noc/X5 | 0.0006 [0.0005, 0.0007] · faster | 18/18 |
| offload-burst-j | 2 | S2/x7c | 0.8458 [0.6877, 1.1626] · within floor | 18/18 |
| offload-burst-j | 4 | X5/K | 2.9094 [2.0046, 3.7537] · slower | 18/18 |
| offload-burst-j | 4 | t1/t1-noc | 1.1226 [1.0036, 2.0724] · within floor | 18/18 |
| offload-burst-j | 4 | t1-noc/X5 | 0.7753 [0.4021, 0.9225] · within floor | 18/18 |
| offload-burst-j | 4 | S2/x7c | 2.9091 [2.2574, 3.0829] · slower | 18/18 |
| offload-burst-j | 8 | X5/K | 1.0189 [0.9862, 1.0319] · within floor | 18/18 |
| offload-burst-j | 8 | t1/t1-noc | 2.6687 [1.5687, 2.8436] · slower | 18/18 |
| offload-burst-j | 8 | t1-noc/X5 | 0.5019 [0.4706, 0.8755] · faster | 18/18 |
| offload-burst-j | 8 | S2/x7c | 1.4116 [1.3697, 1.4387] · slower | 18/18 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| offload-burst-j | 2 | K | 1461.50, 2705.00, —, 4984481.00 | 982849.00 | 3.150667 | 0.000667 | 18 ok |
| offload-burst-j | 2 | K2 | 1440.00, 2429.50, —, 4823973.00 | 982881.00 | 3.150667 | 0.000667 | 18 ok |
| offload-burst-j | 2 | P | 1443.00, 2144.00, —, 4729942.00 | 982340.33 | 3.151667 | 0.000333 | 18 ok |
| offload-burst-j | 2 | X5 | 1471.50, 3580719.50, —, 4908341.50 | 983024.00 | 3.151333 | 0.000667 | 18 ok |
| offload-burst-j | 2 | t1-noc | 1428.00, 2028.00, —, 4886293.50 | 978289.33 | 2.873667 | 0.000667 | 18 ok |
| offload-burst-j | 2 | t1 | 1428.50, 2232.00, —, 4923170.50 | 978073.33 | 2.872667 | 0.000667 | 18 ok |
| offload-burst-j | 2 | S2 | 1396.50, 2328.00, —, 4560694.00 | 977348.33 | 2.878000 | 0.000667 | 18 ok |
| offload-burst-j | 2 | x7c | 1440.00, 2752.50, —, 4680069.50 | 983490.33 | 3.149667 | 0.000667 | 18 ok |
| offload-burst-j | 4 | K | 1494.50, 2063.50, —, 2777627.50 | 1931806.00 | 4.032333 | 0.002000 | 18 ok |
| offload-burst-j | 4 | K2 | 1504.50, 1820.00, —, 3140488.50 | 1931473.00 | 4.030000 | 0.000667 | 18 ok |
| offload-burst-j | 4 | P | 1510.50, 1878.00, —, 2745932.50 | 1931787.67 | 4.030000 | 0.001000 | 18 ok |
| offload-burst-j | 4 | X5 | 1529.50, 6003.50, —, 4668400.50 | 1932839.00 | 4.021000 | 0.001333 | 18 ok |
| offload-burst-j | 4 | t1-noc | 1487.50, 4654.50, —, 2743889.00 | 1917117.00 | 3.309000 | 0.001333 | 18 ok |
| offload-burst-j | 4 | t1 | 1466.00, 5225.00, —, 2850586.50 | 1916279.67 | 3.317333 | 0.000667 | 18 ok |
| offload-burst-j | 4 | S2 | 1466.50, 5283.00, —, 2732830.00 | 1915830.67 | 3.315333 | 0.001333 | 18 ok |
| offload-burst-j | 4 | x7c | 1472.50, 1816.00, —, 3502732.00 | 1931493.00 | 4.031000 | 0.001667 | 18 ok |
| offload-burst-j | 8 | K | 1543.50, 3917.00, —, 11824.50 | 3826435.33 | 4.840667 | 0.002667 | 18 ok |
| offload-burst-j | 8 | K2 | 1538.50, 3880.50, —, 9510.00 | 3826120.00 | 4.837333 | 0.002667 | 18 ok |
| offload-burst-j | 8 | P | 1488.00, 3864.50, —, 9393.00 | 3826116.67 | 4.829333 | 0.002333 | 18 ok |
| offload-burst-j | 8 | X5 | 1548.50, 3991.00, —, 4143205.50 | 3826552.67 | 4.813333 | 0.001667 | 18 ok |
| offload-burst-j | 8 | t1-noc | 1452.50, 2003.00, —, 7002.00 | 3807219.00 | 3.704333 | 0.002667 | 18 ok |
| offload-burst-j | 8 | t1 | 1448.00, 5345.50, —, 7638.00 | 3806995.33 | 3.714333 | 0.003000 | 18 ok |
| offload-burst-j | 8 | S2 | 1437.50, 5446.50, —, 7230.00 | 3806196.33 | 3.715000 | 0.003000 | 18 ok |
| offload-burst-j | 8 | x7c | 1493.50, 3858.50, —, 9137.00 | 3826485.33 | 4.836667 | 0.002000 | 18 ok |
