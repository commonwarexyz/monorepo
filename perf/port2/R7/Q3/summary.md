# R7-Q3 — Re-timing deadline-capped polling batches

20 case and worker cells, 4 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. Unless a cell specifies its block count, the runner adds 6 blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

x7c/X7b measures re-timing capped polling batches on K. Both variants include the service-turn change and deadline cap.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| x7c/X7b | 0 | 0 | 20 | 0 |
| x7c/K | 12 | 0 | 8 | 0 |
| X7b/K | 12 | 0 | 8 | 0 |

Largest floor-clearing effects by direction

- `timerlat-j-p10` on 2 workers, X7b/K 0.0439 [0.0435, 0.0587] · faster.
- `timerlat-j-p10` on 8 workers, X7b/K 0.0445 [0.0442, 0.0448] · faster.
- `timerlat-j-p10` on 8 workers, x7c/K 0.0445 [0.0443, 0.0447] · faster.
- `timerlat-j-p10` on 4 workers, x7c/K 0.0447 [0.0446, 0.0450] · faster.
- `timerlat-j-p10` on 4 workers, X7b/K 0.0448 [0.0444, 0.0449] · faster.
- `echo-j` on 2 workers, X7b/K 0.0552 [0.0552, 0.0553] · faster.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| timerlat-j-p10 | 2 | 0.9995 [0.9984, 1.0081] | 1.52% | 12/12 | — |
| timerlat-j-p10 | 4 | 1.0006 [0.9991, 1.0020] | 1.00% | 12/12 | — |
| timerlat-j-p10 | 8 | 1.0004 [0.9991, 1.0014] | 1.00% | 12/12 | — |
| timerlat-j-p30 | 2 | 1.0001 [0.9998, 1.0006] | 1.00% | 12/12 | — |
| timerlat-j-p30 | 4 | 0.9997 [0.9991, 1.0005] | 1.00% | 12/12 | — |
| timerlat-j-p30 | 8 | 1.0005 [0.9945, 1.0046] | 1.00% | 12/12 | — |
| timerlat-j-p100 | 2 | 0.9984 [0.9924, 1.0032] | 3.60% | 12/12 | — |
| timerlat-j-p100 | 4 | 1.0014 [0.9876, 1.0080] | 4.36% | 12/12 | — |
| timerlat-j-p100 | 8 | 0.9983 [0.9919, 1.0039] | 1.56% | 12/12 | — |
| echo-j | 2 | 1.0000 [0.9999, 1.0017] | 1.00% | 12/12 | — |
| echo-j | 4 | 0.9995 [0.7745, 1.2874] | 29.68% | 18/18 | initial K/K2 noise estimate exceeds 10% |
| echo-j | 8 | 0.9977 [0.7763, 1.2925] | 30.74% | 18/18 | initial K/K2 noise estimate exceeds 10% |
| timer_latency | 1 | 0.9946 [0.9886, 1.0092] | 2.29% | 12/12 | — |
| ping_pong_contiguous | 1 | 0.9995 [0.9929, 1.0044] | 1.00% | 12/12 | — |
| timer-heavy | 1 | 1.0005 [0.9966, 1.0039] | 1.19% | 12/12 | — |
| idle-conns-2000 | 4 | 1.0063 [0.9106, 1.1531] | 31.48% | 18/18 | initial K/K2 noise estimate exceeds 10% |
| io-storm-4096 | 4 | 1.0160 [0.9968, 1.0451] | 5.21% | 12/12 | — |
| spawn_join_64 | 1 | 1.0034 [0.9982, 1.0114] | 1.37% | 12/12 | — |
| foreign17 | 2 | 1.0001 [0.9999, 1.0002] | 1.00% | 12/12 | — |
| foreign17 | 4 | 0.9999 [0.9997, 1.0000] | 1.00% | 12/12 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| timerlat-j-p10 | 2 | K | ns p99 | 667563.00 [657133.80, 667902.10] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p10 | 2 | K2 | ns p99 | 667242.00 [659073.40, 667886.00] | 0.9995 [0.9984, 1.0081] · within floor | — |
| timerlat-j-p10 | 2 | X7b | ns p99 | 29311.00 [28997.40, 39342.50] | 0.0439 [0.0435, 0.0587] · faster | — |
| timerlat-j-p10 | 2 | x7c | ns p99 | 39517.00 [39253.50, 39854.90] | 0.0592 [0.0589, 0.0597] · faster | — |
| timerlat-j-p10 | 4 | K | ns p99 | 658744.00 [657775.90, 659270.80] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p10 | 4 | K2 | ns p99 | 659111.00 [656593.80, 660095.90] | 1.0006 [0.9991, 1.0020] · within floor | — |
| timerlat-j-p10 | 4 | X7b | ns p99 | 29498.50 [29056.50, 29603.40] | 0.0448 [0.0444, 0.0449] · faster | — |
| timerlat-j-p10 | 4 | x7c | ns p99 | 29469.50 [29192.00, 29699.30] | 0.0447 [0.0446, 0.0450] · faster | — |
| timerlat-j-p10 | 8 | K | ns p99 | 657059.00 [656684.20, 657855.40] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p10 | 8 | K2 | ns p99 | 657352.00 [656108.90, 658073.70] | 1.0004 [0.9991, 1.0014] · within floor | — |
| timerlat-j-p10 | 8 | X7b | ns p99 | 29221.50 [28907.20, 29483.40] | 0.0445 [0.0442, 0.0448] · faster | — |
| timerlat-j-p10 | 8 | x7c | ns p99 | 29269.00 [29057.70, 29450.00] | 0.0445 [0.0443, 0.0447] · faster | — |
| timerlat-j-p30 | 2 | K | ns p99 | 1393002.00 [1392110.30, 1393488.10] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p30 | 2 | K2 | ns p99 | 1393190.00 [1392837.60, 1393752.80] | 1.0001 [0.9998, 1.0006] · within floor | — |
| timerlat-j-p30 | 2 | X7b | ns p99 | 114674.50 [114394.50, 115034.70] | 0.0823 [0.0821, 0.0825] · faster | — |
| timerlat-j-p30 | 2 | x7c | ns p99 | 114668.50 [114303.50, 114932.20] | 0.0823 [0.0822, 0.0824] · faster | — |
| timerlat-j-p30 | 4 | K | ns p99 | 1392151.50 [1390336.90, 1393010.60] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p30 | 4 | K2 | ns p99 | 1391772.50 [1389880.70, 1393961.70] | 0.9997 [0.9991, 1.0005] · within floor | — |
| timerlat-j-p30 | 4 | X7b | ns p99 | 84422.00 [83785.50, 84803.00] | 0.0606 [0.0603, 0.0608] · faster | — |
| timerlat-j-p30 | 4 | x7c | ns p99 | 84723.00 [84147.00, 84953.60] | 0.0609 [0.0606, 0.0610] · faster | — |
| timerlat-j-p30 | 8 | K | ns p99 | 1383056.50 [1375404.10, 1391304.10] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p30 | 8 | K2 | ns p99 | 1383745.00 [1378711.50, 1390288.30] | 1.0005 [0.9945, 1.0046] · within floor | — |
| timerlat-j-p30 | 8 | X7b | ns p99 | 84418.00 [84013.60, 84746.30] | 0.0610 [0.0606, 0.0612] · faster | — |
| timerlat-j-p30 | 8 | x7c | ns p99 | 84612.00 [84168.00, 85012.80] | 0.0612 [0.0606, 0.0613] · faster | — |
| timerlat-j-p100 | 2 | K | ns p99 | 3128792.00 [3091303.50, 3153452.50] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p100 | 2 | K2 | ns p99 | 3123891.00 [3102186.50, 3148341.00] | 0.9984 [0.9924, 1.0032] · within floor | — |
| timerlat-j-p100 | 2 | X7b | ns p99 | 291169.00 [291074.90, 383186.90] | 0.0931 [0.0929, 0.1226] · faster | — |
| timerlat-j-p100 | 2 | x7c | ns p99 | 383266.00 [383081.70, 383771.50] | 0.1225 [0.1222, 0.1232] · faster | — |
| timerlat-j-p100 | 4 | K | ns p99 | 3170790.00 [3148745.20, 3193722.60] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p100 | 4 | K2 | ns p99 | 3175079.50 [3129930.30, 3208988.60] | 1.0014 [0.9876, 1.0080] · within floor | — |
| timerlat-j-p100 | 4 | X7b | ns p99 | 492103.50 [491976.20, 492192.60] | 0.1552 [0.1542, 0.1560] · faster | — |
| timerlat-j-p100 | 4 | x7c | ns p99 | 492148.50 [492081.30, 492278.70] | 0.1552 [0.1542, 0.1560] · faster | — |
| timerlat-j-p100 | 8 | K | ns p99 | 3183901.00 [3166662.70, 3242685.90] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-j-p100 | 8 | K2 | ns p99 | 3178604.50 [3164703.40, 3198554.30] | 0.9983 [0.9919, 1.0039] · within floor | — |
| timerlat-j-p100 | 8 | X7b | ns p99 | 492104.50 [489694.50, 492155.70] | 0.1546 [0.1537, 0.1551] · faster | — |
| timerlat-j-p100 | 8 | x7c | ns p99 | 492161.50 [492095.80, 492351.60] | 0.1546 [0.1537, 0.1551] · faster | — |
| echo-j | 2 | K | ns p99 | 19497215.00 [19421870.80, 19498999.90] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-j | 2 | K2 | ns p99 | 19496804.50 [19494022.30, 19500459.30] | 1.0000 [0.9999, 1.0017] · within floor | — |
| echo-j | 2 | X7b | ns p99 | 1076179.00 [1075935.30, 1076455.40] | 0.0552 [0.0552, 0.0553] · faster | — |
| echo-j | 2 | x7c | ns p99 | 1076276.00 [1074039.50, 1088888.30] | 0.0552 [0.0552, 0.0558] · faster | — |
| echo-j | 4 | K | ns p99 | 25304549.50 [19517769.90, 25309403.70] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-j | 4 | K2 | ns p99 | 25291253.50 [19417267.40, 25308963.40] | 0.9995 [0.7745, 1.2874] · within floor | — |
| echo-j | 4 | X7b | ns p99 | 2086086.50 [1702881.30, 2111796.70] | 0.0824 [0.0815, 0.1055] · faster | — |
| echo-j | 4 | x7c | ns p99 | 2063357.00 [1727220.20, 2122855.10] | 0.0815 [0.0807, 0.1046] · faster | — |
| echo-j | 8 | K | ns p99 | 19730547.00 [19527319.30, 25527268.50] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-j | 8 | K2 | ns p99 | 19684463.00 [19446918.50, 25602777.30] | 0.9977 [0.7763, 1.2925] · within floor | — |
| echo-j | 8 | X7b | ns p99 | 1451797.00 [1447271.00, 1460708.70] | 0.0736 [0.0574, 0.0740] · faster | — |
| echo-j | 8 | x7c | ns p99 | 1452166.00 [1438814.50, 1464627.30] | 0.0736 [0.0574, 0.0741] · faster | — |
| timer_latency | 1 | K | ns/op | 1052717.30 [1043739.64, 1056453.93] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timer_latency | 1 | K2 | ns/op | 1047044.45 [1035967.40, 1069442.25] | 0.9946 [0.9886, 1.0092] · within floor | — |
| timer_latency | 1 | X7b | ns/op | 1046212.11 [1035192.45, 1058730.95] | 0.9938 [0.9842, 1.0039] · within floor | — |
| timer_latency | 1 | x7c | ns/op | 1047718.38 [1031865.00, 1059572.19] | 0.9953 [0.9873, 1.0032] · within floor | — |
| ping_pong_contiguous | 1 | K | ns/op | 7487.57 [7441.15, 7525.29] | 1.0000 [1.0000, 1.0000] · within floor | — |
| ping_pong_contiguous | 1 | K2 | ns/op | 7483.84 [7392.08, 7535.21] | 0.9995 [0.9929, 1.0044] · within floor | — |
| ping_pong_contiguous | 1 | X7b | ns/op | 7480.28 [7415.32, 7561.99] | 0.9990 [0.9884, 1.0049] · within floor | — |
| ping_pong_contiguous | 1 | x7c | ns/op | 7526.61 [7451.14, 7544.10] | 1.0052 [0.9971, 1.0110] · within floor | — |
| timer-heavy | 1 | K | ns p99 | 242320.50 [241593.80, 243095.50] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timer-heavy | 1 | K2 | ns p99 | 242436.00 [240657.00, 243016.50] | 1.0005 [0.9966, 1.0039] · within floor | — |
| timer-heavy | 1 | X7b | ns p99 | 242979.00 [241276.20, 244122.00] | 1.0027 [1.0019, 1.0055] · within floor | — |
| timer-heavy | 1 | x7c | ns p99 | 241998.00 [241195.50, 243395.20] | 0.9987 [0.9967, 1.0019] · within floor | — |
| idle-conns-2000 | 4 | K | ns p99 | 43952.50 [35033.80, 47778.70] | 1.0000 [1.0000, 1.0000] · within floor | — |
| idle-conns-2000 | 4 | K2 | ns p99 | 44230.50 [36661.70, 48131.30] | 1.0063 [0.9106, 1.1531] · within floor | — |
| idle-conns-2000 | 4 | X7b | ns p99 | 42284.00 [35819.20, 48319.70] | 0.9620 [0.8724, 1.1071] · within floor | — |
| idle-conns-2000 | 4 | x7c | ns p99 | 40763.50 [33619.90, 44567.30] | 0.9274 [0.8433, 1.0749] · within floor | — |
| io-storm-4096 | 4 | K | ns p99 | 21992449.50 [21367461.20, 22440996.10] | 1.0000 [1.0000, 1.0000] · within floor | — |
| io-storm-4096 | 4 | K2 | ns p99 | 22345118.50 [21409233.70, 22674638.70] | 1.0160 [0.9968, 1.0451] · within floor | — |
| io-storm-4096 | 4 | X7b | ns p99 | 22080051.00 [21439848.80, 22647041.00] | 1.0040 [0.9782, 1.0303] · within floor | — |
| io-storm-4096 | 4 | x7c | ns p99 | 21692600.00 [20981722.10, 22456932.30] | 0.9864 [0.9658, 1.0200] · within floor | — |
| spawn_join_64 | 1 | K | ns/op | 1471.90 [1469.44, 1481.29] | 1.0000 [1.0000, 1.0000] · within floor | — |
| spawn_join_64 | 1 | K2 | ns/op | 1476.87 [1472.27, 1488.01] | 1.0034 [0.9982, 1.0114] · within floor | — |
| spawn_join_64 | 1 | X7b | ns/op | 1475.09 [1470.44, 1477.86] | 1.0022 [0.9968, 1.0049] · within floor | — |
| spawn_join_64 | 1 | x7c | ns/op | 1478.20 [1473.14, 1483.44] | 1.0043 [0.9995, 1.0058] · within floor | — |
| foreign17 | 2 | K | ns/op | 316740.17 [316688.65, 316829.41] | 1.0000 [1.0000, 1.0000] · within floor | — |
| foreign17 | 2 | K2 | ns/op | 316777.14 [316714.41, 316826.06] | 1.0001 [0.9999, 1.0002] · within floor | — |
| foreign17 | 2 | X7b | ns/op | 316954.39 [316900.20, 317064.13] | 1.0007 [1.0004, 1.0008] · within floor | — |
| foreign17 | 2 | x7c | ns/op | 316925.28 [316892.02, 316994.42] | 1.0006 [1.0005, 1.0007] · within floor | — |
| foreign17 | 4 | K | ns/op | 295512.81 [295459.58, 295559.15] | 1.0000 [1.0000, 1.0000] · within floor | — |
| foreign17 | 4 | K2 | ns/op | 295471.10 [295456.58, 295524.04] | 0.9999 [0.9997, 1.0000] · within floor | — |
| foreign17 | 4 | X7b | ns/op | 295591.44 [295547.13, 295608.88] | 1.0003 [1.0001, 1.0004] · within floor | — |
| foreign17 | 4 | x7c | ns/op | 295579.03 [295548.69, 295615.37] | 1.0002 [1.0001, 1.0004] · within floor | — |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| timerlat-j-p10 | 2 | X7b/K | 0.0439 [0.0435, 0.0587] · faster | 12/12 |
| timerlat-j-p10 | 2 | x7c/K | 0.0592 [0.0589, 0.0597] · faster | 12/12 |
| timerlat-j-p10 | 2 | x7c/X7b | 1.3482 [1.0118, 1.3590] · within floor | 12/12 |
| timerlat-j-p10 | 4 | X7b/K | 0.0448 [0.0444, 0.0449] · faster | 12/12 |
| timerlat-j-p10 | 4 | x7c/K | 0.0447 [0.0446, 0.0450] · faster | 12/12 |
| timerlat-j-p10 | 4 | x7c/X7b | 0.9990 [0.9959, 1.0050] · within floor | 12/12 |
| timerlat-j-p10 | 8 | X7b/K | 0.0445 [0.0442, 0.0448] · faster | 12/12 |
| timerlat-j-p10 | 8 | x7c/K | 0.0445 [0.0443, 0.0447] · faster | 12/12 |
| timerlat-j-p10 | 8 | x7c/X7b | 1.0016 [0.9932, 1.0085] · within floor | 12/12 |
| timerlat-j-p30 | 2 | X7b/K | 0.0823 [0.0821, 0.0825] · faster | 12/12 |
| timerlat-j-p30 | 2 | x7c/K | 0.0823 [0.0822, 0.0824] · faster | 12/12 |
| timerlat-j-p30 | 2 | x7c/X7b | 0.9999 [0.9975, 1.0029] · within floor | 12/12 |
| timerlat-j-p30 | 4 | X7b/K | 0.0606 [0.0603, 0.0608] · faster | 12/12 |
| timerlat-j-p30 | 4 | x7c/K | 0.0609 [0.0606, 0.0610] · faster | 12/12 |
| timerlat-j-p30 | 4 | x7c/X7b | 1.0036 [0.9992, 1.0093] · within floor | 12/12 |
| timerlat-j-p30 | 8 | X7b/K | 0.0610 [0.0606, 0.0612] · faster | 12/12 |
| timerlat-j-p30 | 8 | x7c/K | 0.0612 [0.0606, 0.0613] · faster | 12/12 |
| timerlat-j-p30 | 8 | x7c/X7b | 1.0023 [0.9959, 1.0069] · within floor | 12/12 |
| timerlat-j-p100 | 2 | X7b/K | 0.0931 [0.0929, 0.1226] · faster | 12/12 |
| timerlat-j-p100 | 2 | x7c/K | 0.1225 [0.1222, 0.1232] · faster | 12/12 |
| timerlat-j-p100 | 2 | x7c/X7b | 1.3163 [1.0001, 1.3166] · within floor | 12/12 |
| timerlat-j-p100 | 4 | X7b/K | 0.1552 [0.1542, 0.1560] · faster | 12/12 |
| timerlat-j-p100 | 4 | x7c/K | 0.1552 [0.1542, 0.1560] · faster | 12/12 |
| timerlat-j-p100 | 4 | x7c/X7b | 1.0001 [0.9999, 1.0004] · within floor | 12/12 |
| timerlat-j-p100 | 8 | X7b/K | 0.1546 [0.1537, 0.1551] · faster | 12/12 |
| timerlat-j-p100 | 8 | x7c/K | 0.1546 [0.1537, 0.1551] · faster | 12/12 |
| timerlat-j-p100 | 8 | x7c/X7b | 1.0001 [1.0000, 1.0004] · within floor | 12/12 |
| echo-j | 2 | X7b/K | 0.0552 [0.0552, 0.0553] · faster | 12/12 |
| echo-j | 2 | x7c/K | 0.0552 [0.0552, 0.0558] · faster | 12/12 |
| echo-j | 2 | x7c/X7b | 1.0001 [0.9997, 1.0110] · within floor | 12/12 |
| echo-j | 4 | X7b/K | 0.0824 [0.0815, 0.1055] · faster | 18/18 |
| echo-j | 4 | x7c/K | 0.0815 [0.0807, 0.1046] · faster | 18/18 |
| echo-j | 4 | x7c/X7b | 0.9891 [0.9791, 1.0057] · within floor | 18/18 |
| echo-j | 8 | X7b/K | 0.0736 [0.0574, 0.0740] · faster | 18/18 |
| echo-j | 8 | x7c/K | 0.0736 [0.0574, 0.0741] · faster | 18/18 |
| echo-j | 8 | x7c/X7b | 1.0003 [0.9997, 1.0006] · within floor | 18/18 |
| timer_latency | 1 | X7b/K | 0.9938 [0.9842, 1.0039] · within floor | 12/12 |
| timer_latency | 1 | x7c/K | 0.9953 [0.9873, 1.0032] · within floor | 12/12 |
| timer_latency | 1 | x7c/X7b | 1.0014 [0.9894, 1.0130] · within floor | 12/12 |
| ping_pong_contiguous | 1 | X7b/K | 0.9990 [0.9884, 1.0049] · within floor | 12/12 |
| ping_pong_contiguous | 1 | x7c/K | 1.0052 [0.9971, 1.0110] · within floor | 12/12 |
| ping_pong_contiguous | 1 | x7c/X7b | 1.0062 [0.9983, 1.0129] · within floor | 12/12 |
| timer-heavy | 1 | X7b/K | 1.0027 [1.0019, 1.0055] · within floor | 12/12 |
| timer-heavy | 1 | x7c/K | 0.9987 [0.9967, 1.0019] · within floor | 12/12 |
| timer-heavy | 1 | x7c/X7b | 0.9960 [0.9927, 0.9992] · within floor | 12/12 |
| idle-conns-2000 | 4 | X7b/K | 0.9620 [0.8724, 1.1071] · within floor | 18/18 |
| idle-conns-2000 | 4 | x7c/K | 0.9274 [0.8433, 1.0749] · within floor | 18/18 |
| idle-conns-2000 | 4 | x7c/X7b | 0.9640 [0.8813, 1.0589] · within floor | 18/18 |
| io-storm-4096 | 4 | X7b/K | 1.0040 [0.9782, 1.0303] · within floor | 12/12 |
| io-storm-4096 | 4 | x7c/K | 0.9864 [0.9658, 1.0200] · within floor | 12/12 |
| io-storm-4096 | 4 | x7c/X7b | 0.9825 [0.9635, 1.0204] · within floor | 12/12 |
| spawn_join_64 | 1 | X7b/K | 1.0022 [0.9968, 1.0049] · within floor | 12/12 |
| spawn_join_64 | 1 | x7c/K | 1.0043 [0.9995, 1.0058] · within floor | 12/12 |
| spawn_join_64 | 1 | x7c/X7b | 1.0021 [0.9988, 1.0051] · within floor | 12/12 |
| foreign17 | 2 | X7b/K | 1.0007 [1.0004, 1.0008] · within floor | 12/12 |
| foreign17 | 2 | x7c/K | 1.0006 [1.0005, 1.0007] · within floor | 12/12 |
| foreign17 | 2 | x7c/X7b | 0.9999 [0.9998, 1.0002] · within floor | 12/12 |
| foreign17 | 4 | X7b/K | 1.0003 [1.0001, 1.0004] · within floor | 12/12 |
| foreign17 | 4 | x7c/K | 1.0002 [1.0001, 1.0004] · within floor | 12/12 |
| foreign17 | 4 | x7c/X7b | 1.0000 [0.9999, 1.0001] · within floor | 12/12 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| timerlat-j-p10 | 2 | K | 408175.50, 667563.00, —, 671735.50 | 2718114.17 | 0.000000 | 0.007917 | 12 ok |
| timerlat-j-p10 | 2 | K2 | 408045.00, 667242.00, —, 671838.50 | 2718647.92 | 0.000000 | 0.008750 | 12 ok |
| timerlat-j-p10 | 2 | X7b | 18669.00, 29311.00, —, 34452.50 | 2028517.00 | 0.000000 | 0.006000 | 12 ok |
| timerlat-j-p10 | 2 | x7c | 28792.50, 39517.00, —, 47648.50 | 2052025.33 | 0.000000 | 0.006333 | 12 ok |
| timerlat-j-p10 | 4 | K | 382106.00, 658744.00, —, 662895.00 | 5384227.08 | 0.000000 | 0.013333 | 12 ok |
| timerlat-j-p10 | 4 | K2 | 381087.00, 659111.00, —, 664813.50 | 5372783.75 | 0.000000 | 0.014167 | 12 ok |
| timerlat-j-p10 | 4 | X7b | 18600.00, 29498.50, —, 31784.50 | 4065127.00 | 0.000000 | 0.008667 | 12 ok |
| timerlat-j-p10 | 4 | x7c | 18718.50, 29469.50, —, 32198.50 | 4055231.33 | 0.000000 | 0.008667 | 12 ok |
| timerlat-j-p10 | 8 | K | 382009.50, 657059.00, —, 661666.00 | 10738173.33 | 0.000000 | 0.020417 | 12 ok |
| timerlat-j-p10 | 8 | K2 | 381633.50, 657352.00, —, 661267.50 | 10738598.33 | 0.000000 | 0.020833 | 12 ok |
| timerlat-j-p10 | 8 | X7b | 18550.50, 29221.50, —, 32547.00 | 8108369.00 | 0.000000 | 0.015000 | 12 ok |
| timerlat-j-p10 | 8 | x7c | 18617.50, 29269.00, —, 31852.00 | 8108421.33 | 0.000000 | 0.013333 | 12 ok |
| timerlat-j-p30 | 2 | K | 900522.00, 1393002.00, —, 1401225.50 | 3798847.22 | 0.000000 | 0.012222 | 12 ok |
| timerlat-j-p30 | 2 | K2 | 900953.00, 1393190.00, —, 1401476.00 | 3798966.67 | 0.000000 | 0.010556 | 12 ok |
| timerlat-j-p30 | 2 | X7b | 83564.50, 114674.50, —, 120732.00 | 2160624.67 | 0.000000 | 0.007000 | 12 ok |
| timerlat-j-p30 | 2 | x7c | 83584.50, 114668.50, —, 120911.00 | 2160633.67 | 0.000000 | 0.007333 | 12 ok |
| timerlat-j-p30 | 4 | K | 900693.50, 1392151.50, —, 1402169.00 | 7594580.00 | 0.000000 | 0.015556 | 12 ok |
| timerlat-j-p30 | 4 | K2 | 900770.00, 1391772.50, —, 1402002.50 | 7594596.11 | 0.000000 | 0.016667 | 12 ok |
| timerlat-j-p30 | 4 | X7b | 53311.50, 84422.00, —, 89752.00 | 4190497.00 | 0.000000 | 0.009667 | 12 ok |
| timerlat-j-p30 | 4 | x7c | 53252.00, 84723.00, —, 89768.00 | 4210271.67 | 0.000000 | 0.009000 | 12 ok |
| timerlat-j-p30 | 8 | K | 900298.50, 1383056.50, —, 1401011.00 | 15112086.67 | 0.000000 | 0.028889 | 12 ok |
| timerlat-j-p30 | 8 | K2 | 900519.00, 1383745.00, —, 1400985.50 | 15110003.89 | 0.000000 | 0.026667 | 12 ok |
| timerlat-j-p30 | 8 | X7b | 53143.50, 84418.00, —, 89440.00 | 8423563.00 | 0.000000 | 0.011667 | 12 ok |
| timerlat-j-p30 | 8 | x7c | 53210.00, 84612.00, —, 89341.00 | 8423568.67 | 0.000000 | 0.015667 | 12 ok |
| timerlat-j-p100 | 2 | K | 2159841.50, 3128792.00, —, 5020627.00 | 6343662.50 | 0.000000 | 0.015833 | 12 ok |
| timerlat-j-p100 | 2 | K2 | 2155924.00, 3123891.00, —, 4986032.00 | 6345666.67 | 0.000000 | 0.019167 | 12 ok |
| timerlat-j-p100 | 2 | X7b | 174399.50, 291169.00, —, 300656.00 | 2351139.33 | 0.000000 | 0.008000 | 12 ok |
| timerlat-j-p100 | 2 | x7c | 267429.00, 383266.00, —, 400678.50 | 2532850.00 | 0.000000 | 0.007500 | 12 ok |
| timerlat-j-p100 | 4 | K | 2086335.50, 3170790.00, —, 3576729.50 | 12334315.83 | 0.000000 | 0.030000 | 12 ok |
| timerlat-j-p100 | 4 | K2 | 2091212.00, 3175079.50, —, 3446912.50 | 12337239.17 | 0.000000 | 0.033333 | 12 ok |
| timerlat-j-p100 | 4 | X7b | 357835.50, 492103.50, —, 500292.50 | 5433032.50 | 0.000000 | 0.012917 | 12 ok |
| timerlat-j-p100 | 4 | x7c | 357875.00, 492148.50, —, 500350.50 | 5433100.42 | 0.000000 | 0.012500 | 12 ok |
| timerlat-j-p100 | 8 | K | 1653642.00, 3183901.00, —, 3449824.50 | 22397169.17 | 0.000000 | 0.041667 | 12 ok |
| timerlat-j-p100 | 8 | K2 | 1657152.50, 3178604.50, —, 3376510.50 | 22401887.50 | 0.000000 | 0.043333 | 12 ok |
| timerlat-j-p100 | 8 | X7b | 357717.50, 492104.50, —, 500229.50 | 10866234.58 | 0.000000 | 0.019167 | 12 ok |
| timerlat-j-p100 | 8 | x7c | 357909.00, 492161.50, —, 500317.00 | 10866348.33 | 0.000000 | 0.018333 | 12 ok |
| echo-j | 2 | K | 18956220.00, 19497215.00, —, 19497215.00 | 44744419.12 | 0.000000 | 0.147059 | 12 ok |
| echo-j | 2 | K2 | 18959625.50, 19496804.50, —, 19496804.50 | 44745536.76 | 0.000000 | 0.132353 | 12 ok |
| echo-j | 2 | X7b | 852677.50, 1076179.00, —, 1174686.50 | 4324214.70 | 0.000000 | 0.013698 | 12 ok |
| echo-j | 2 | x7c | 852771.50, 1076276.00, —, 1174593.00 | 4324308.36 | 0.000000 | 0.014409 | 12 ok |
| echo-j | 4 | K | 19020785.00, 25304549.50, —, 25304549.50 | 86223457.14 | 0.000000 | 0.195588 | 18 ok |
| echo-j | 4 | K2 | 19022399.50, 25291253.50, —, 25291253.50 | 86036692.86 | 0.000000 | 0.186190 | 18 ok |
| echo-j | 4 | X7b | 1507046.50, 2086086.50, —, 2161999.50 | 10794765.29 | 0.000000 | 0.023529 | 18 ok |
| echo-j | 4 | x7c | 1506986.00, 2063357.00, —, 2192765.00 | 10813211.71 | 0.000000 | 0.024388 | 18 ok |
| echo-j | 8 | K | 19012209.50, 19730547.00, —, 19730547.00 | 168976576.00 | 0.000000 | 0.293623 | 18 ok |
| echo-j | 8 | K2 | 19006552.50, 19684463.00, —, 19684463.00 | 168960082.75 | 0.000000 | 0.310049 | 18 ok |
| echo-j | 8 | X7b | 853236.00, 1451797.00, —, 1757580.50 | 18987506.33 | 0.000000 | 0.036364 | 18 ok |
| echo-j | 8 | x7c | 852943.50, 1452166.00, —, 1757752.50 | 18988881.33 | 0.000000 | 0.033228 | 18 ok |
| timer_latency | 1 | K | —, —, —, — | 1106091.80 | 0.039062 | 0.001953 | 12 ok |
| timer_latency | 1 | K2 | —, —, —, — | 1103589.84 | 0.037109 | 0.000000 | 12 ok |
| timer_latency | 1 | X7b | —, —, —, — | 1101546.88 | 0.035156 | 0.003906 | 12 ok |
| timer_latency | 1 | x7c | —, —, —, — | 1104248.05 | 0.039062 | 0.003906 | 12 ok |
| ping_pong_contiguous | 1 | K | —, —, —, — | 7592.99 | 0.000320 | 0.000061 | 12 ok |
| ping_pong_contiguous | 1 | K2 | —, —, —, — | 7580.76 | 0.000320 | 0.000076 | 12 ok |
| ping_pong_contiguous | 1 | X7b | —, —, —, — | 7574.08 | 0.000305 | 0.000076 | 12 ok |
| ping_pong_contiguous | 1 | x7c | —, —, —, — | 7624.15 | 0.000336 | 0.000092 | 12 ok |
| timer-heavy | 1 | K | —, 242320.50, —, 271853.00 | 570.34 | 0.002113 | 0.000000 | 12 ok |
| timer-heavy | 1 | K2 | —, 242436.00, —, 271316.50 | 569.13 | 0.002106 | 0.000000 | 12 ok |
| timer-heavy | 1 | X7b | —, 242979.00, —, 273931.00 | 573.20 | 0.002106 | 0.000000 | 12 ok |
| timer-heavy | 1 | x7c | —, 241998.00, —, 271131.00 | 571.20 | 0.002121 | 0.000000 | 12 ok |
| idle-conns-2000 | 4 | K | —, 43952.50, —, — | 148507.81 | 0.538086 | 0.003906 | 18 ok |
| idle-conns-2000 | 4 | K2 | —, 44230.50, —, — | 147262.70 | 0.656250 | 0.001953 | 18 ok |
| idle-conns-2000 | 4 | X7b | —, 42284.00, —, — | 148375.98 | 0.477539 | 0.003906 | 18 ok |
| idle-conns-2000 | 4 | x7c | —, 40763.50, —, — | 147008.79 | 0.441406 | 0.003906 | 18 ok |
| io-storm-4096 | 4 | K | —, 21992449.50, —, 22325237.00 | 31341.06 | 0.020996 | 0.000244 | 12 ok |
| io-storm-4096 | 4 | K2 | —, 22345118.50, —, 22674819.00 | 31604.49 | 0.021729 | 0.000366 | 12 ok |
| io-storm-4096 | 4 | X7b | —, 22080051.00, —, 22416102.50 | 31527.71 | 0.021484 | 0.000244 | 12 ok |
| io-storm-4096 | 4 | x7c | —, 21692600.00, —, 22033267.00 | 31384.16 | 0.021362 | 0.000244 | 12 ok |
| spawn_join_64 | 1 | K | —, —, —, — | 1477.88 | 0.000022 | 0.000004 | 12 ok |
| spawn_join_64 | 1 | K2 | —, —, —, — | 1482.82 | 0.000022 | 0.000004 | 12 ok |
| spawn_join_64 | 1 | X7b | —, —, —, — | 1481.10 | 0.000023 | 0.000004 | 12 ok |
| spawn_join_64 | 1 | x7c | —, —, —, — | 1484.18 | 0.000023 | 0.000004 | 12 ok |
| foreign17 | 2 | K | 1993100.50, 5573345.00, —, 5607189.00 | 635771.76 | 0.735882 | 0.001569 | 12 ok |
| foreign17 | 2 | K2 | 2024476.50, 5578660.00, —, 5608531.50 | 634015.29 | 0.739216 | 0.001569 | 12 ok |
| foreign17 | 2 | X7b | 2083974.00, 5523652.50, —, 5610248.00 | 637852.16 | 0.771176 | 0.001765 | 12 ok |
| foreign17 | 2 | x7c | 2091430.00, 5521532.00, —, 5608997.00 | 637865.20 | 0.760588 | 0.001765 | 12 ok |
| foreign17 | 4 | K | 2350782.50, 5474612.00, —, 5517104.00 | 1186990.78 | 0.924412 | 0.003039 | 12 ok |
| foreign17 | 4 | K2 | 2354203.50, 5470323.00, —, 5515815.00 | 1183130.10 | 0.915588 | 0.002353 | 12 ok |
| foreign17 | 4 | X7b | 2270475.00, 5432848.50, —, 5516989.50 | 1186987.35 | 0.931765 | 0.002157 | 12 ok |
| foreign17 | 4 | x7c | 2279617.50, 5417347.50, —, 5517944.00 | 1187059.61 | 0.925392 | 0.002843 | 12 ok |
