# R6-supplement — Sleeper periods and placement-controlled ping

5 case and worker cells, 6 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

The timer cells vary the requested sleep at fixed 10 μs load polls and four workers. Ping uses the placement-controlled R5 fixture. X7b/X7 measures the deadline cap on K, and X8b/X3c measures revised S on X3c.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X7b/X7 | 3 | 0 | 2 | 0 |
| X8b/X3c | 3 | 0 | 2 | 0 |

Largest floor-clearing effects by direction

- `timerlat-p10` on 4 workers, X7b/X7 0.0390 [0.0385, 0.0395] · faster.
- `timerlat-p10-s750` on 4 workers, X8b/X3c 0.0836 [0.0656, 0.0847] · faster.
- `timerlat-p10-s1250` on 4 workers, X7b/X7 0.0883 [0.0869, 0.0885] · faster.
- `timerlat-p10-s750` on 4 workers, X7b/X7 0.0992 [0.0985, 0.0997] · faster.
- `timerlat-p10` on 4 workers, X8b/X3c 0.1048 [0.1042, 0.1385] · faster.
- `timerlat-p10-s1250` on 4 workers, X8b/X3c 0.9229 [0.8135, 0.9367] · faster.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| timerlat-p10-s750 | 4 | 1.0006 [0.9990, 1.0018] | 1.00% | 10/10 | — |
| timerlat-p10 | 4 | 0.9998 [0.9958, 1.0040] | 1.00% | 10/10 | — |
| timerlat-p10-s1250 | 4 | 1.0072 [0.9918, 1.0194] | 1.59% | 10/10 | — |
| ping4-v2 | 4 | 1.0005 [0.9998, 1.0912] | 10.63% | 16/16 | — |
| ping4-v2 | 8 | 1.0050 [0.8998, 1.0147] | 12.25% | 16/16 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| timerlat-p10-s750 | 4 | K | ns p99 | 543548.00 [543282.20, 544650.30] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10-s750 | 4 | K2 | ns p99 | 543880.00 [543266.60, 545000.00] | 1.0006 [0.9990, 1.0018] · within floor | — |
| timerlat-p10-s750 | 4 | X7 | ns p99 | 249127.00 [248346.90, 249810.70] | 0.4583 [0.4568, 0.4591] · faster | — |
| timerlat-p10-s750 | 4 | X7b | ns p99 | 24720.50 [24497.40, 24877.80] | 0.0455 [0.0451, 0.0456] · faster | — |
| timerlat-p10-s750 | 4 | X3c | ns p99 | 545028.00 [544448.10, 545692.40] | 1.0027 [1.0003, 1.0043] · within floor | — |
| timerlat-p10-s750 | 4 | X8b | ns p99 | 45580.00 [35533.50, 46204.20] | 0.0839 [0.0659, 0.0849] · faster | — |
| timerlat-p10 | 4 | K | ns p99 | 293559.50 [293206.40, 294151.20] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10 | 4 | K2 | ns p99 | 293508.50 [292072.40, 294925.10] | 0.9998 [0.9958, 1.0040] · within floor | — |
| timerlat-p10 | 4 | X7 | ns p99 | 497635.50 [496997.20, 498233.30] | 1.6952 [1.6908, 1.6978] · slower | — |
| timerlat-p10 | 4 | X7b | ns p99 | 19412.00 [19042.90, 19749.90] | 0.0661 [0.0652, 0.0670] · faster | — |
| timerlat-p10 | 4 | X3c | ns p99 | 298210.00 [296897.50, 300391.80] | 1.0158 [1.0114, 1.0210] · slower | — |
| timerlat-p10 | 4 | X8b | ns p99 | 31264.50 [31069.60, 41492.30] | 0.1065 [0.1058, 0.1409] · faster | — |
| timerlat-p10-s1250 | 4 | K | ns p99 | 43608.50 [42970.90, 44623.00] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10-s1250 | 4 | K2 | ns p99 | 43921.00 [42995.60, 44788.80] | 1.0072 [0.9918, 1.0194] · within floor | — |
| timerlat-p10-s1250 | 4 | X7 | ns p99 | 247177.00 [246956.20, 248426.30] | 5.6681 [5.5586, 5.7465] · slower | — |
| timerlat-p10-s1250 | 4 | X7b | ns p99 | 21832.00 [21346.60, 21975.90] | 0.5006 [0.4862, 0.5075] · faster | — |
| timerlat-p10-s1250 | 4 | X3c | ns p99 | 45190.50 [44441.20, 45697.80] | 1.0363 [1.0098, 1.0516] · within floor | — |
| timerlat-p10-s1250 | 4 | X8b | ns p99 | 41705.50 [36340.30, 42092.00] | 0.9564 [0.8307, 0.9710] · faster | — |
| ping4-v2 | 4 | K | ns/op | 73.96 [73.94, 74.39] | 1.0000 [1.0000, 1.0000] · within floor | — |
| ping4-v2 | 4 | K2 | ns/op | 74.00 [73.96, 81.72] | 1.0005 [0.9998, 1.0912] · within floor | — |
| ping4-v2 | 4 | X7 | ns/op | 74.44 [74.25, 82.11] | 1.0065 [1.0040, 1.1012] · within floor | — |
| ping4-v2 | 4 | X7b | ns/op | 81.49 [79.71, 82.05] | 1.1018 [1.0926, 1.1038] · within floor | — |
| ping4-v2 | 4 | X3c | ns/op | 82.69 [81.50, 83.56] | 1.1180 [1.1139, 1.1247] · slower | — |
| ping4-v2 | 4 | X8b | ns/op | 83.05 [82.41, 84.27] | 1.1229 [1.1195, 1.1323] · slower | — |
| ping4-v2 | 8 | K | ns/op | 80.85 [80.12, 82.63] | 1.0000 [1.0000, 1.0000] · within floor | — |
| ping4-v2 | 8 | K2 | ns/op | 81.25 [73.44, 82.12] | 1.0050 [0.8998, 1.0147] · within floor | — |
| ping4-v2 | 8 | X7 | ns/op | 80.87 [73.88, 82.13] | 1.0003 [0.9069, 1.0121] · within floor | — |
| ping4-v2 | 8 | X7b | ns/op | 73.77 [73.76, 74.00] | 0.9125 [0.8980, 0.9205] · within floor | — |
| ping4-v2 | 8 | X3c | ns/op | 83.12 [81.30, 83.87] | 1.0281 [1.0034, 1.0393] · within floor | — |
| ping4-v2 | 8 | X8b | ns/op | 82.62 [81.85, 83.86] | 1.0219 [1.0028, 1.0385] · within floor | — |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| timerlat-p10-s750 | 4 | X7b/X7 | 0.0992 [0.0985, 0.0997] · faster | 10/10 |
| timerlat-p10-s750 | 4 | X8b/X3c | 0.0836 [0.0656, 0.0847] · faster | 10/10 |
| timerlat-p10 | 4 | X7b/X7 | 0.0390 [0.0385, 0.0395] · faster | 10/10 |
| timerlat-p10 | 4 | X8b/X3c | 0.1048 [0.1042, 0.1385] · faster | 10/10 |
| timerlat-p10-s1250 | 4 | X7b/X7 | 0.0883 [0.0869, 0.0885] · faster | 10/10 |
| timerlat-p10-s1250 | 4 | X8b/X3c | 0.9229 [0.8135, 0.9367] · faster | 10/10 |
| ping4-v2 | 4 | X7b/X7 | 1.0947 [0.9999, 1.0984] · within floor | 16/16 |
| ping4-v2 | 4 | X8b/X3c | 1.0043 [0.9974, 1.0129] · within floor | 16/16 |
| ping4-v2 | 8 | X7b/X7 | 0.9122 [0.9045, 0.9964] · within floor | 16/16 |
| ping4-v2 | 8 | X8b/X3c | 0.9939 [0.9878, 1.0159] · within floor | 16/16 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| timerlat-p10-s750 | 4 | K | 540690.50, 543548.00, —, 551105.50 | 5165535.00 | 0.000000 | 0.013333 | 10 ok |
| timerlat-p10-s750 | 4 | K2 | 541013.50, 543880.00, —, 552081.00 | 5166002.92 | 0.000000 | 0.012083 | 10 ok |
| timerlat-p10-s750 | 4 | X7 | 246346.50, 249127.00, —, 263947.00 | 3988396.67 | 0.000000 | 0.009167 | 10 ok |
| timerlat-p10-s750 | 4 | X7b | 22457.50, 24720.50, —, 32700.50 | 3086772.86 | 0.000000 | 0.007619 | 10 ok |
| timerlat-p10-s750 | 4 | X3c | 542223.00, 545028.00, —, 557204.50 | 5167313.75 | 0.000000 | 0.011250 | 10 ok |
| timerlat-p10-s750 | 4 | X8b | 43386.50, 45580.00, —, 49619.00 | 3165044.76 | 0.000000 | 0.008810 | 10 ok |
| timerlat-p10 | 4 | K | 290798.00, 293559.50, —, 302065.00 | 5165714.17 | 0.000000 | 0.012500 | 10 ok |
| timerlat-p10 | 4 | K2 | 290263.50, 293508.50, —, 304609.00 | 5165398.33 | 0.000000 | 0.010417 | 10 ok |
| timerlat-p10 | 4 | X7 | 494404.00, 497635.50, —, 503971.50 | 5969703.75 | 0.000000 | 0.013750 | 10 ok |
| timerlat-p10 | 4 | X7b | 16849.50, 19412.00, —, 21567.00 | 4066997.00 | 0.000000 | 0.008667 | 10 ok |
| timerlat-p10 | 4 | X3c | 292775.00, 298210.00, —, 304652.50 | 5168024.17 | 0.000000 | 0.012500 | 10 ok |
| timerlat-p10 | 4 | X8b | 28612.00, 31264.50, —, 37476.50 | 4128538.00 | 0.000000 | 0.011000 | 10 ok |
| timerlat-p10-s1250 | 4 | K | 40622.50, 43608.50, —, 55391.00 | 5165667.50 | 0.000000 | 0.011250 | 10 ok |
| timerlat-p10-s1250 | 4 | K2 | 40476.50, 43921.00, —, 50760.50 | 5165447.92 | 0.000000 | 0.011667 | 10 ok |
| timerlat-p10-s1250 | 4 | X7 | 244161.00, 247177.00, —, 251712.50 | 5969843.33 | 0.000000 | 0.015000 | 10 ok |
| timerlat-p10-s1250 | 4 | X7b | 20117.00, 21832.00, —, 24456.00 | 5081791.67 | 0.000000 | 0.012500 | 10 ok |
| timerlat-p10-s1250 | 4 | X3c | 41947.50, 45190.50, —, 56240.00 | 5167324.58 | 0.000000 | 0.010833 | 10 ok |
| timerlat-p10-s1250 | 4 | X8b | 32692.50, 41705.50, —, 42709.00 | 5133186.67 | 0.000000 | 0.012500 | 10 ok |
| ping4-v2 | 4 | K | —, —, —, — | 296.60 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | K2 | —, —, —, — | 297.21 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X7 | —, —, —, — | 298.83 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X7b | —, —, —, — | 326.49 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X3c | —, —, —, — | 331.56 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X8b | —, —, —, — | 333.08 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | K | —, —, —, — | 323.57 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | K2 | —, —, —, — | 326.05 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X7 | —, —, —, — | 323.96 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X7b | —, —, —, — | 295.94 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X3c | —, —, —, — | 333.52 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X8b | —, —, —, — | 331.65 | 0.000000 | 0.000001 | 16 ok |
