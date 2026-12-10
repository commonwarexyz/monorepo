# R6 — Revised time-paced service turns

15 case and worker cells, 6 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Findings

- The deadline cap reverses the short-poll regression. At 2, 4 and 8 workers, X7/K on `timerlat-p10` is 1.6878–1.6913, while X7b/K is 0.1028, 0.0663 and 0.0657. X7b's p99 lateness is 30.37, 19.49 and 19.31 μs. On X3c, the same revised service turn gives X8b/X3c of 0.1375, 0.1370 and 0.2066.
- At 30 μs polls, X7b/K p99 is 0.0646–0.0984 and X8b/X3c is 0.0649–0.0651. At 100 μs polls the ratios are 0.0659–0.0966 and 0.0323–0.0328 respectively. The revised turn clears the floor at every timer width on both bases.
- X7b keeps X7's saturated echo result. X7b/X7 is 0.9982–1.0000, and X7b/K is 0.0793–0.0814. X8b/X3c is 0.0815, 0.0814 and 0.1782 at 2, 4 and 8 workers. The broad four- and eight-worker control floors of 33.65% and 29.83% still resolve the gains over the two base arms.
- Foreign17 time per recipient stays within floor for X7b/K and X8b/X3c at all widths. The latter comparison is 1.0134 [1.0019, 1.6696], 1.0359 [1.0071, 1.0799] and 0.9993 [0.9246, 1.0031]. The two- and four-worker intervals leave slowdowns possible. X8b still clears the floor against K on all three widths at 0.2416, 0.1993 and 0.1540. Its median recipient p99 is 2.16, 1.19 and 0.94 ms, compared with 2.17, 1.10 and 0.94 ms on X3c.

X7b/K and X8b/X3c each finish with 12 faster cells and three within floor. All 1,014 processes, including warmups, completed successfully.

A [follow-up](supplement/findings.md) repeats the four-worker timer with 750, 1,000 and 1,250 μs requested sleeps at fixed 10 μs load polls. The cap clears each timer floor on both bases. The placement-controlled ping comparisons X7b/X7 and X8b/X3c stay within the fresh floors at four and eight workers.

## Attribution

X7b/X7 measures the S revision on K. X7b/K and X8b/X3c measure revised S on their respective bases.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X7/K | 9 | 3 | 3 | 0 |
| X7b/X7 | 9 | 0 | 6 | 0 |
| X7b/K | 12 | 0 | 3 | 0 |
| X8b/X3c | 12 | 0 | 3 | 0 |

Largest floor-clearing effects by direction

- `timerlat` on 8 workers, X8b/X3c 0.0323 [0.0322, 0.0326] · faster.
- `timerlat` on 4 workers, X8b/X3c 0.0326 [0.0319, 0.0331] · faster.
- `timerlat` on 2 workers, X8b/X3c 0.0328 [0.0322, 0.0335] · faster.
- `timerlat-p10` on 8 workers, X7b/X7 0.0389 [0.0386, 0.0394] · faster.
- `timerlat-p10` on 4 workers, X7b/X7 0.0392 [0.0382, 0.0398] · faster.
- `timerlat-p10` on 2 workers, X7b/X7 0.0609 [0.0599, 0.0616] · faster.
- `timerlat-p10` on 8 workers, X7/K 1.6913 [1.6860, 1.6958] · slower.
- `timerlat-p10` on 4 workers, X7/K 1.6905 [1.6879, 1.6942] · slower.
- `timerlat-p10` on 2 workers, X7/K 1.6878 [1.6850, 1.6927] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| timerlat-p10 | 2 | 0.9975 [0.9964, 1.0002] | 1.00% | 10/10 | — |
| timerlat-p10 | 4 | 0.9994 [0.9967, 1.0012] | 1.01% | 10/10 | — |
| timerlat-p10 | 8 | 1.0018 [0.9979, 1.0041] | 1.00% | 10/10 | — |
| timerlat-p30 | 2 | 1.0000 [0.9991, 1.0005] | 1.00% | 10/10 | — |
| timerlat-p30 | 4 | 1.0001 [0.9995, 1.0007] | 1.00% | 10/10 | — |
| timerlat-p30 | 8 | 0.9998 [0.9991, 1.0009] | 1.00% | 10/10 | — |
| timerlat | 2 | 1.0029 [0.9905, 1.0108] | 1.83% | 10/10 | — |
| timerlat | 4 | 1.0013 [0.9953, 1.0130] | 2.31% | 10/10 | — |
| timerlat | 8 | 0.9991 [0.9892, 1.0082] | 1.76% | 10/10 | — |
| echo-under-saturation | 2 | 1.0000 [0.9998, 1.0001] | 1.00% | 10/10 | — |
| echo-under-saturation | 4 | 0.9998 [0.7483, 1.1677] | 33.65% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| echo-under-saturation | 8 | 0.9999 [0.9998, 1.0004] | 29.83% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| foreign17 | 2 | 1.0001 [0.9999, 1.0003] | 1.00% | 10/10 | — |
| foreign17 | 4 | 0.9999 [0.9998, 1.0001] | 1.00% | 10/10 | — |
| foreign17 | 8 | 1.0000 [0.9992, 1.0007] | 1.00% | 10/10 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| timerlat-p10 | 2 | K | ns p99 | 295367.50 [294632.00, 296065.00] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10 | 2 | K2 | ns p99 | 294615.50 [293940.10, 295503.00] | 0.9975 [0.9964, 1.0002] · within floor | — |
| timerlat-p10 | 2 | X7 | ns p99 | 498520.50 [497477.40, 499466.10] | 1.6878 [1.6850, 1.6927] · slower | — |
| timerlat-p10 | 2 | X7b | ns p99 | 30371.00 [28607.40, 30817.10] | 0.1028 [0.1011, 0.1039] · faster | — |
| timerlat-p10 | 2 | X3c | ns p99 | 294783.50 [293827.70, 295625.20] | 0.9980 [0.9946, 1.0008] · within floor | — |
| timerlat-p10 | 2 | X8b | ns p99 | 40541.00 [19656.50, 41102.40] | 0.1373 [0.1017, 0.1382] · faster | — |
| timerlat-p10 | 4 | K | ns p99 | 294180.00 [293686.80, 294847.70] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10 | 4 | K2 | ns p99 | 293995.50 [292257.50, 294596.60] | 0.9994 [0.9967, 1.0012] · within floor | — |
| timerlat-p10 | 4 | X7 | ns p99 | 497303.50 [496558.20, 498210.90] | 1.6905 [1.6879, 1.6942] · slower | — |
| timerlat-p10 | 4 | X7b | ns p99 | 19493.00 [18970.70, 19888.30] | 0.0663 [0.0646, 0.0674] · faster | — |
| timerlat-p10 | 4 | X3c | ns p99 | 301341.00 [299320.40, 305500.50] | 1.0243 [1.0192, 1.0317] · slower | — |
| timerlat-p10 | 4 | X8b | ns p99 | 41269.50 [39667.20, 41552.20] | 0.1403 [0.1388, 0.1411] · faster | — |
| timerlat-p10 | 8 | K | ns p99 | 293737.00 [293462.80, 294691.60] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p10 | 8 | K2 | ns p99 | 294272.00 [293607.90, 295048.60] | 1.0018 [0.9979, 1.0041] · within floor | — |
| timerlat-p10 | 8 | X7 | ns p99 | 496789.50 [496493.40, 498397.10] | 1.6913 [1.6860, 1.6958] · slower | — |
| timerlat-p10 | 8 | X7b | ns p99 | 19311.50 [19115.10, 19779.60] | 0.0657 [0.0653, 0.0667] · faster | — |
| timerlat-p10 | 8 | X3c | ns p99 | 300379.00 [299048.30, 303169.10] | 1.0226 [1.0183, 1.0277] · slower | — |
| timerlat-p10 | 8 | X8b | ns p99 | 62055.00 [21395.50, 62195.20] | 0.2113 [0.1405, 0.2117] · faster | — |
| timerlat-p30 | 2 | K | ns p99 | 903367.00 [902639.10, 904636.80] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p30 | 2 | K2 | ns p99 | 903382.00 [902487.80, 904159.00] | 1.0000 [0.9991, 1.0005] · within floor | — |
| timerlat-p30 | 2 | X7 | ns p99 | 541443.00 [541102.80, 541952.60] | 0.5994 [0.5989, 0.5997] · faster | — |
| timerlat-p30 | 2 | X7b | ns p99 | 88933.00 [88268.50, 89230.60] | 0.0984 [0.0981, 0.0986] · faster | — |
| timerlat-p30 | 2 | X3c | ns p99 | 903703.50 [903594.10, 904932.30] | 1.0004 [0.9997, 1.0012] · within floor | — |
| timerlat-p30 | 2 | X8b | ns p99 | 58664.50 [57307.70, 119455.20] | 0.0649 [0.0641, 0.0987] · faster | — |
| timerlat-p30 | 4 | K | ns p99 | 902357.00 [901988.60, 903313.40] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p30 | 4 | K2 | ns p99 | 902449.00 [901977.80, 903315.50] | 1.0001 [0.9995, 1.0007] · within floor | — |
| timerlat-p30 | 4 | X7 | ns p99 | 540640.50 [540375.90, 541162.70] | 0.5991 [0.5986, 0.5997] · faster | — |
| timerlat-p30 | 4 | X7b | ns p99 | 58488.50 [58150.30, 58711.60] | 0.0648 [0.0644, 0.0650] · faster | — |
| timerlat-p30 | 4 | X3c | ns p99 | 904441.50 [903711.60, 906047.00] | 1.0023 [1.0014, 1.0035] · within floor | — |
| timerlat-p30 | 4 | X8b | ns p99 | 58886.00 [58436.00, 62287.40] | 0.0653 [0.0650, 0.0656] · faster | — |
| timerlat-p30 | 8 | K | ns p99 | 903364.00 [902369.30, 903542.20] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat-p30 | 8 | K2 | ns p99 | 903153.00 [902527.90, 905114.90] | 0.9998 [0.9991, 1.0009] · within floor | — |
| timerlat-p30 | 8 | X7 | ns p99 | 541194.00 [540853.20, 541421.10] | 0.5991 [0.5989, 0.5994] · faster | — |
| timerlat-p30 | 8 | X7b | ns p99 | 58371.50 [57944.10, 58692.50] | 0.0646 [0.0643, 0.0648] · faster | — |
| timerlat-p30 | 8 | X3c | ns p99 | 905509.50 [904951.80, 907052.40] | 1.0024 [1.0020, 1.0033] · within floor | — |
| timerlat-p30 | 8 | X8b | ns p99 | 58808.50 [58405.20, 58939.90] | 0.0651 [0.0649, 0.0652] · faster | — |
| timerlat | 2 | K | ns p99 | 3091660.50 [3021763.70, 3110571.80] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat | 2 | K2 | ns p99 | 3100664.50 [3025562.50, 3109430.50] | 1.0029 [0.9905, 1.0108] · within floor | — |
| timerlat | 2 | X7 | ns p99 | 504720.00 [503943.40, 505001.10] | 0.1633 [0.1623, 0.1652] · faster | — |
| timerlat | 2 | X7b | ns p99 | 203694.50 [203165.60, 205140.40] | 0.0659 [0.0655, 0.0667] · faster | — |
| timerlat | 2 | X3c | ns p99 | 3158731.50 [3081087.60, 3209772.00] | 1.0217 [0.9995, 1.0421] · within floor | — |
| timerlat | 2 | X8b | ns p99 | 103761.00 [103327.30, 124726.50] | 0.0336 [0.0333, 0.0339] · faster | — |
| timerlat | 4 | K | ns p99 | 3200327.00 [3177550.00, 3229981.80] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat | 4 | K2 | ns p99 | 3204394.00 [3166555.70, 3275864.00] | 1.0013 [0.9953, 1.0130] · within floor | — |
| timerlat | 4 | X7 | ns p99 | 504384.50 [504062.20, 504681.10] | 0.1576 [0.1567, 0.1584] · faster | — |
| timerlat | 4 | X7b | ns p99 | 303857.00 [303442.30, 304430.40] | 0.0949 [0.0945, 0.0955] · faster | — |
| timerlat | 4 | X3c | ns p99 | 3180516.50 [3101002.40, 3299282.80] | 0.9938 [0.9739, 1.0144] · within floor | — |
| timerlat | 4 | X8b | ns p99 | 103693.50 [103250.70, 104236.70] | 0.0324 [0.0322, 0.0326] · faster | — |
| timerlat | 8 | K | ns p99 | 3149553.00 [3121978.00, 3175617.00] | 1.0000 [1.0000, 1.0000] · within floor | — |
| timerlat | 8 | K2 | ns p99 | 3146809.00 [3120665.00, 3181947.80] | 0.9991 [0.9892, 1.0082] · within floor | — |
| timerlat | 8 | X7 | ns p99 | 504796.50 [504102.60, 505669.30] | 0.1603 [0.1595, 0.1611] · faster | — |
| timerlat | 8 | X7b | ns p99 | 304175.50 [303626.60, 304694.10] | 0.0966 [0.0961, 0.0972] · faster | — |
| timerlat | 8 | X3c | ns p99 | 3201279.50 [3155842.30, 3210010.90] | 1.0164 [1.0020, 1.0239] · within floor | — |
| timerlat | 8 | X8b | ns p99 | 103463.50 [103236.80, 103784.30] | 0.0329 [0.0327, 0.0331] · faster | — |
| echo-under-saturation | 2 | K | ns p99 | 12436319.50 [12434457.30, 12440203.90] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-under-saturation | 2 | K2 | ns p99 | 12435858.50 [12434379.20, 12438237.90] | 1.0000 [0.9998, 1.0001] · within floor | — |
| echo-under-saturation | 2 | X7 | ns p99 | 1014450.00 [1012541.80, 1015751.50] | 0.0816 [0.0814, 0.0817] · faster | — |
| echo-under-saturation | 2 | X7b | ns p99 | 1012632.50 [1011548.80, 1014991.30] | 0.0814 [0.0814, 0.0816] · faster | — |
| echo-under-saturation | 2 | X3c | ns p99 | 12439272.50 [12438421.10, 12440187.10] | 1.0002 [1.0001, 1.0004] · within floor | — |
| echo-under-saturation | 2 | X8b | ns p99 | 1014164.00 [1013092.40, 1015770.00] | 0.0815 [0.0815, 0.0817] · faster | — |
| echo-under-saturation | 4 | K | ns p99 | 19051484.00 [19042549.80, 25451710.90] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-under-saturation | 4 | K2 | ns p99 | 19046740.00 [19043391.80, 25447308.10] | 0.9998 [0.7483, 1.1677] · within floor | — |
| echo-under-saturation | 4 | X7 | ns p99 | 1510985.00 [1510475.60, 1511470.30] | 0.0793 [0.0594, 0.0793] · faster | — |
| echo-under-saturation | 4 | X7b | ns p99 | 1510853.00 [1510424.60, 1511358.40] | 0.0793 [0.0594, 0.0793] · faster | — |
| echo-under-saturation | 4 | X3c | ns p99 | 12441615.50 [12437823.50, 12444884.90] | 0.6531 [0.4888, 0.6533] · faster | — |
| echo-under-saturation | 4 | X8b | ns p99 | 1013122.00 [1012206.60, 1015798.50] | 0.0532 [0.0398, 0.0532] · faster | — |
| echo-under-saturation | 8 | K | ns p99 | 19044689.00 [19041754.00, 24807217.70] | 1.0000 [1.0000, 1.0000] · within floor | — |
| echo-under-saturation | 8 | K2 | ns p99 | 19043035.50 [19041212.10, 19058254.50] | 0.9999 [0.9998, 1.0004] · within floor | — |
| echo-under-saturation | 8 | X7 | ns p99 | 1510847.00 [1509811.30, 1511269.30] | 0.0793 [0.0793, 0.0793] · faster | — |
| echo-under-saturation | 8 | X7b | ns p99 | 1510896.00 [1510105.90, 1511370.80] | 0.0793 [0.0793, 0.0793] · faster | — |
| echo-under-saturation | 8 | X3c | ns p99 | 12441462.00 [12439161.30, 12445888.70] | 0.6533 [0.6532, 0.6535] · faster | — |
| echo-under-saturation | 8 | X8b | ns p99 | 2217520.00 [2215500.20, 2218138.50] | 0.1164 [0.1164, 0.1165] · faster | — |
| foreign17 | 2 | K | ns/op | 316741.99 [316678.89, 316809.72] | 1.0000 [1.0000, 1.0000] · within floor | — |
| foreign17 | 2 | K2 | ns/op | 316784.65 [316715.61, 316870.63] | 1.0001 [0.9999, 1.0003] · within floor | — |
| foreign17 | 2 | X7 | ns/op | 316896.57 [316856.08, 316925.61] | 1.0005 [1.0003, 1.0006] · within floor | — |
| foreign17 | 2 | X7b | ns/op | 316881.04 [316838.35, 316948.09] | 1.0004 [1.0003, 1.0006] · within floor | — |
| foreign17 | 2 | X3c | ns/op | 75524.33 [74838.66, 75930.11] | 0.2384 [0.2368, 0.2392] · faster | — |
| foreign17 | 2 | X8b | ns/op | 76534.33 [75342.25, 125796.89] | 0.2416 [0.2385, 0.3971] · faster | — |
| foreign17 | 4 | K | ns/op | 295547.28 [295476.42, 295604.55] | 1.0000 [1.0000, 1.0000] · within floor | — |
| foreign17 | 4 | K2 | ns/op | 295523.86 [295485.14, 295553.67] | 0.9999 [0.9998, 1.0001] · within floor | — |
| foreign17 | 4 | X7 | ns/op | 295581.71 [295558.12, 295634.76] | 1.0001 [1.0000, 1.0004] · within floor | — |
| foreign17 | 4 | X7b | ns/op | 295624.67 [295591.68, 295651.02] | 1.0003 [1.0001, 1.0005] · within floor | — |
| foreign17 | 4 | X3c | ns/op | 56857.73 [52894.03, 60275.71] | 0.1924 [0.1849, 0.1967] · faster | — |
| foreign17 | 4 | X8b | ns/op | 58899.51 [57298.59, 59335.92] | 0.1993 [0.1973, 0.2002] · faster | — |
| foreign17 | 8 | K | ns/op | 239191.02 [238961.38, 239215.55] | 1.0000 [1.0000, 1.0000] · within floor | — |
| foreign17 | 8 | K2 | ns/op | 239182.06 [238991.29, 239203.96] | 1.0000 [0.9992, 1.0007] · within floor | — |
| foreign17 | 8 | X7 | ns/op | 239240.46 [239063.66, 239276.01] | 1.0002 [0.9999, 1.0010] · within floor | — |
| foreign17 | 8 | X7b | ns/op | 239263.47 [239242.30, 239293.08] | 1.0003 [1.0002, 1.0011] · within floor | — |
| foreign17 | 8 | X3c | ns/op | 36858.82 [36741.79, 40263.57] | 0.1541 [0.1537, 0.1663] · faster | — |
| foreign17 | 8 | X8b | ns/op | 36833.87 [36617.03, 36960.81] | 0.1540 [0.1535, 0.1543] · faster | — |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| timerlat-p10 | 2 | X7/K | 1.6878 [1.6850, 1.6927] · slower | 10/10 |
| timerlat-p10 | 2 | X7b/K | 0.1028 [0.1011, 0.1039] · faster | 10/10 |
| timerlat-p10 | 2 | X7b/X7 | 0.0609 [0.0599, 0.0616] · faster | 10/10 |
| timerlat-p10 | 2 | X8b/X3c | 0.1375 [0.1019, 0.1384] · faster | 10/10 |
| timerlat-p10 | 4 | X7/K | 1.6905 [1.6879, 1.6942] · slower | 10/10 |
| timerlat-p10 | 4 | X7b/K | 0.0663 [0.0646, 0.0674] · faster | 10/10 |
| timerlat-p10 | 4 | X7b/X7 | 0.0392 [0.0382, 0.0398] · faster | 10/10 |
| timerlat-p10 | 4 | X8b/X3c | 0.1370 [0.1351, 0.1381] · faster | 10/10 |
| timerlat-p10 | 8 | X7/K | 1.6913 [1.6860, 1.6958] · slower | 10/10 |
| timerlat-p10 | 8 | X7b/K | 0.0657 [0.0653, 0.0667] · faster | 10/10 |
| timerlat-p10 | 8 | X7b/X7 | 0.0389 [0.0386, 0.0394] · faster | 10/10 |
| timerlat-p10 | 8 | X8b/X3c | 0.2066 [0.1381, 0.2074] · faster | 10/10 |
| timerlat-p30 | 2 | X7/K | 0.5994 [0.5989, 0.5997] · faster | 10/10 |
| timerlat-p30 | 2 | X7b/K | 0.0984 [0.0981, 0.0986] · faster | 10/10 |
| timerlat-p30 | 2 | X7b/X7 | 0.1643 [0.1637, 0.1646] · faster | 10/10 |
| timerlat-p30 | 2 | X8b/X3c | 0.0649 [0.0641, 0.0986] · faster | 10/10 |
| timerlat-p30 | 4 | X7/K | 0.5991 [0.5986, 0.5997] · faster | 10/10 |
| timerlat-p30 | 4 | X7b/K | 0.0648 [0.0644, 0.0650] · faster | 10/10 |
| timerlat-p30 | 4 | X7b/X7 | 0.1082 [0.1076, 0.1084] · faster | 10/10 |
| timerlat-p30 | 4 | X8b/X3c | 0.0651 [0.0648, 0.0653] · faster | 10/10 |
| timerlat-p30 | 8 | X7/K | 0.5991 [0.5989, 0.5994] · faster | 10/10 |
| timerlat-p30 | 8 | X7b/K | 0.0646 [0.0643, 0.0648] · faster | 10/10 |
| timerlat-p30 | 8 | X7b/X7 | 0.1079 [0.1072, 0.1082] · faster | 10/10 |
| timerlat-p30 | 8 | X8b/X3c | 0.0649 [0.0647, 0.0651] · faster | 10/10 |
| timerlat | 2 | X7/K | 0.1633 [0.1623, 0.1652] · faster | 10/10 |
| timerlat | 2 | X7b/K | 0.0659 [0.0655, 0.0667] · faster | 10/10 |
| timerlat | 2 | X7b/X7 | 0.4036 [0.4029, 0.4059] · faster | 10/10 |
| timerlat | 2 | X8b/X3c | 0.0328 [0.0322, 0.0335] · faster | 10/10 |
| timerlat | 4 | X7/K | 0.1576 [0.1567, 0.1584] · faster | 10/10 |
| timerlat | 4 | X7b/K | 0.0949 [0.0945, 0.0955] · faster | 10/10 |
| timerlat | 4 | X7b/X7 | 0.6024 [0.6019, 0.6034] · faster | 10/10 |
| timerlat | 4 | X8b/X3c | 0.0326 [0.0319, 0.0331] · faster | 10/10 |
| timerlat | 8 | X7/K | 0.1603 [0.1595, 0.1611] · faster | 10/10 |
| timerlat | 8 | X7b/K | 0.0966 [0.0961, 0.0972] · faster | 10/10 |
| timerlat | 8 | X7b/X7 | 0.6026 [0.6015, 0.6036] · faster | 10/10 |
| timerlat | 8 | X8b/X3c | 0.0323 [0.0322, 0.0326] · faster | 10/10 |
| echo-under-saturation | 2 | X7/K | 0.0816 [0.0814, 0.0817] · faster | 10/10 |
| echo-under-saturation | 2 | X7b/K | 0.0814 [0.0814, 0.0816] · faster | 10/10 |
| echo-under-saturation | 2 | X7b/X7 | 0.9982 [0.9969, 1.0014] · within floor | 10/10 |
| echo-under-saturation | 2 | X8b/X3c | 0.0815 [0.0815, 0.0816] · faster | 10/10 |
| echo-under-saturation | 4 | X7/K | 0.0793 [0.0594, 0.0793] · faster | 12/12 |
| echo-under-saturation | 4 | X7b/K | 0.0793 [0.0594, 0.0793] · faster | 12/12 |
| echo-under-saturation | 4 | X7b/X7 | 0.9999 [0.9997, 1.0002] · within floor | 12/12 |
| echo-under-saturation | 4 | X8b/X3c | 0.0814 [0.0814, 0.0815] · faster | 12/12 |
| echo-under-saturation | 8 | X7/K | 0.0793 [0.0793, 0.0793] · faster | 12/12 |
| echo-under-saturation | 8 | X7b/K | 0.0793 [0.0793, 0.0793] · faster | 12/12 |
| echo-under-saturation | 8 | X7b/X7 | 1.0000 [0.9997, 1.0005] · within floor | 12/12 |
| echo-under-saturation | 8 | X8b/X3c | 0.1782 [0.1781, 0.1783] · faster | 12/12 |
| foreign17 | 2 | X7/K | 1.0005 [1.0003, 1.0006] · within floor | 10/10 |
| foreign17 | 2 | X7b/K | 1.0004 [1.0003, 1.0006] · within floor | 10/10 |
| foreign17 | 2 | X7b/X7 | 1.0000 [0.9999, 1.0001] · within floor | 10/10 |
| foreign17 | 2 | X8b/X3c | 1.0134 [1.0019, 1.6696] · within floor | 10/10 |
| foreign17 | 4 | X7/K | 1.0001 [1.0000, 1.0004] · within floor | 10/10 |
| foreign17 | 4 | X7b/K | 1.0003 [1.0001, 1.0005] · within floor | 10/10 |
| foreign17 | 4 | X7b/X7 | 1.0001 [1.0000, 1.0002] · within floor | 10/10 |
| foreign17 | 4 | X8b/X3c | 1.0359 [1.0071, 1.0799] · within floor | 10/10 |
| foreign17 | 8 | X7/K | 1.0002 [0.9999, 1.0010] · within floor | 10/10 |
| foreign17 | 8 | X7b/K | 1.0003 [1.0002, 1.0011] · within floor | 10/10 |
| foreign17 | 8 | X7b/X7 | 1.0001 [1.0000, 1.0004] · within floor | 10/10 |
| foreign17 | 8 | X8b/X3c | 0.9993 [0.9246, 1.0031] · within floor | 10/10 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| timerlat-p10 | 2 | K | 291978.00, 295367.50, —, 309697.00 | 2583838.33 | 0.000000 | 0.007500 | 10 ok |
| timerlat-p10 | 2 | K2 | 291184.50, 294615.50, —, 321958.50 | 2582999.17 | 0.000000 | 0.007083 | 10 ok |
| timerlat-p10 | 2 | X7 | 495430.50, 498520.50, —, 504205.50 | 2987684.17 | 0.000000 | 0.009167 | 10 ok |
| timerlat-p10 | 2 | X7b | 27935.50, 30371.00, —, 31717.50 | 2054613.00 | 0.000000 | 0.005667 | 10 ok |
| timerlat-p10 | 2 | X3c | 291460.00, 294783.50, —, 312023.50 | 2583326.25 | 0.000000 | 0.007500 | 10 ok |
| timerlat-p10 | 2 | X8b | 37954.00, 40541.00, —, 41585.00 | 2077806.67 | 0.000000 | 0.006000 | 10 ok |
| timerlat-p10 | 4 | K | 291391.50, 294180.00, —, 308973.00 | 5166487.50 | 0.000000 | 0.010000 | 10 ok |
| timerlat-p10 | 4 | K2 | 291002.50, 293995.50, —, 315220.50 | 5166088.75 | 0.000000 | 0.012500 | 10 ok |
| timerlat-p10 | 4 | X7 | 494049.50, 497303.50, —, 503988.50 | 5969217.50 | 0.000000 | 0.015417 | 10 ok |
| timerlat-p10 | 4 | X7b | 16833.50, 19493.00, —, 21458.00 | 4076727.67 | 0.000000 | 0.009667 | 10 ok |
| timerlat-p10 | 4 | X3c | 293250.50, 301341.00, —, 308693.00 | 5181341.67 | 0.000000 | 0.012083 | 10 ok |
| timerlat-p10 | 4 | X8b | 38849.00, 41269.50, —, 41953.00 | 4158157.67 | 0.000000 | 0.009000 | 10 ok |
| timerlat-p10 | 8 | K | 290805.00, 293737.00, —, 316919.00 | 10332538.75 | 0.000000 | 0.018750 | 10 ok |
| timerlat-p10 | 8 | K2 | 291257.00, 294272.00, —, 301440.50 | 10333074.58 | 0.000000 | 0.016250 | 10 ok |
| timerlat-p10 | 8 | X7 | 493900.50, 496789.50, —, 501946.50 | 11935559.17 | 0.000000 | 0.022500 | 10 ok |
| timerlat-p10 | 8 | X7b | 16673.50, 19311.50, —, 21111.00 | 8156541.00 | 0.000000 | 0.014667 | 10 ok |
| timerlat-p10 | 8 | X3c | 293860.50, 300379.00, —, 308096.00 | 10365170.42 | 0.000000 | 0.019167 | 10 ok |
| timerlat-p10 | 8 | X8b | 59354.50, 62055.00, —, 63486.00 | 8478607.67 | 0.000000 | 0.017333 | 10 ok |
| timerlat-p30 | 2 | K | 900574.50, 903367.00, —, 916052.50 | 3800511.67 | 0.000000 | 0.010556 | 10 ok |
| timerlat-p30 | 2 | K2 | 900468.50, 903382.00, —, 915256.00 | 3800685.56 | 0.000000 | 0.011667 | 10 ok |
| timerlat-p30 | 2 | X7 | 539368.50, 541443.00, —, 549799.50 | 3080578.75 | 0.000000 | 0.008333 | 10 ok |
| timerlat-p30 | 2 | X7b | 86772.00, 88933.00, —, 90897.00 | 2173438.00 | 0.000000 | 0.007000 | 10 ok |
| timerlat-p30 | 2 | X3c | 901115.50, 903703.50, —, 918270.50 | 3801205.56 | 0.000000 | 0.012222 | 10 ok |
| timerlat-p30 | 2 | X8b | 56651.50, 58664.50, —, 60735.00 | 2116553.67 | 0.000000 | 0.006000 | 10 ok |
| timerlat-p30 | 4 | K | 900098.50, 902357.00, —, 909124.00 | 7600079.44 | 0.000000 | 0.017222 | 10 ok |
| timerlat-p30 | 4 | K2 | 900331.50, 902449.00, —, 909149.50 | 7600214.44 | 0.000000 | 0.018333 | 10 ok |
| timerlat-p30 | 4 | X7 | 538763.00, 540640.50, —, 543867.50 | 6163033.75 | 0.000000 | 0.016250 | 10 ok |
| timerlat-p30 | 4 | X7b | 56413.50, 58488.50, —, 60866.00 | 4226419.33 | 0.000000 | 0.010000 | 10 ok |
| timerlat-p30 | 4 | X3c | 901633.00, 904441.50, —, 910530.00 | 7601963.33 | 0.000000 | 0.015556 | 10 ok |
| timerlat-p30 | 4 | X8b | 56929.00, 58886.00, —, 60885.00 | 4226831.67 | 0.000000 | 0.010667 | 10 ok |
| timerlat-p30 | 8 | K | 900697.00, 903364.00, —, 908536.00 | 15200583.33 | 0.000000 | 0.025000 | 10 ok |
| timerlat-p30 | 8 | K2 | 900555.00, 903153.00, —, 913119.00 | 15200440.56 | 0.000000 | 0.028333 | 10 ok |
| timerlat-p30 | 8 | X7 | 538989.50, 541194.00, —, 543858.00 | 12329831.67 | 0.000000 | 0.022500 | 10 ok |
| timerlat-p30 | 8 | X7b | 56626.50, 58371.50, —, 60399.00 | 8430061.33 | 0.000000 | 0.014333 | 10 ok |
| timerlat-p30 | 8 | X3c | 901913.50, 905509.50, —, 908975.50 | 15202417.22 | 0.000000 | 0.027778 | 10 ok |
| timerlat-p30 | 8 | X8b | 56832.50, 58808.50, —, 60547.50 | 8430153.33 | 0.000000 | 0.015333 | 10 ok |
| timerlat | 2 | K | 1317890.00, 3091660.50, —, 3094201.50 | 6314142.50 | 0.000000 | 0.018333 | 10 ok |
| timerlat | 2 | K2 | 1350277.50, 3100664.50, —, 3102065.00 | 6322600.00 | 0.000000 | 0.018333 | 10 ok |
| timerlat | 2 | X7 | 503410.00, 504720.00, —, 509230.50 | 3003440.00 | 0.000000 | 0.009167 | 10 ok |
| timerlat | 2 | X7b | 202831.00, 203694.50, —, 211267.00 | 2403054.67 | 0.000000 | 0.008000 | 10 ok |
| timerlat | 2 | X3c | 2456177.50, 3158731.50, —, 4259111.50 | 6323813.33 | 0.000000 | 0.018333 | 10 ok |
| timerlat | 2 | X8b | 102899.50, 103761.00, —, 108221.00 | 2203022.33 | 0.000000 | 0.006667 | 10 ok |
| timerlat | 4 | K | 1851450.50, 3200327.00, —, 3216211.00 | 12299463.33 | 0.000000 | 0.029167 | 10 ok |
| timerlat | 4 | K2 | 1850775.50, 3204394.00, —, 3325586.50 | 12260136.67 | 0.000000 | 0.028333 | 10 ok |
| timerlat | 4 | X7 | 503438.00, 504384.50, —, 508008.00 | 6003545.00 | 0.000000 | 0.014583 | 10 ok |
| timerlat | 4 | X7b | 303238.50, 303857.00, —, 307526.50 | 5203206.67 | 0.000000 | 0.012500 | 10 ok |
| timerlat | 4 | X3c | 1983725.50, 3180516.50, —, 3202517.00 | 12270346.67 | 0.000000 | 0.029167 | 10 ok |
| timerlat | 4 | X8b | 102887.00, 103693.50, —, 111196.50 | 4412899.00 | 0.000000 | 0.010000 | 10 ok |
| timerlat | 8 | K | 1338847.50, 3149553.00, —, 3156728.00 | 21475494.17 | 0.000000 | 0.038333 | 10 ok |
| timerlat | 8 | K2 | 1331194.50, 3146809.00, —, 3159824.00 | 21469424.17 | 0.000000 | 0.038333 | 10 ok |
| timerlat | 8 | X7 | 503497.50, 504796.50, —, 508129.00 | 12032620.83 | 0.000000 | 0.020417 | 10 ok |
| timerlat | 8 | X7b | 303251.00, 304175.50, —, 309139.00 | 10403316.25 | 0.000000 | 0.016667 | 10 ok |
| timerlat | 8 | X3c | 1325659.00, 3201279.50, —, 3203899.50 | 21403361.67 | 0.000000 | 0.037500 | 10 ok |
| timerlat | 8 | X8b | 102940.00, 103463.50, —, 106254.00 | 8849480.00 | 0.000000 | 0.015667 | 10 ok |
| echo-under-saturation | 2 | K | 12429454.00, 12436319.50, —, 12440633.00 | 24826909.09 | 0.000000 | 0.082645 | 10 ok |
| echo-under-saturation | 2 | K2 | 12428807.00, 12435858.50, —, 12437378.50 | 24826235.54 | 0.000000 | 0.074380 | 10 ok |
| echo-under-saturation | 2 | X7 | 1008857.00, 1014450.00, —, 1019187.50 | 2017971.08 | 0.000000 | 0.004707 | 10 ok |
| echo-under-saturation | 2 | X7b | 1008888.00, 1012632.50, —, 1016434.00 | 2017860.79 | 0.000000 | 0.005380 | 10 ok |
| echo-under-saturation | 2 | X3c | 12431874.00, 12439272.50, —, 12440171.50 | 24829590.91 | 0.000000 | 0.078512 | 10 ok |
| echo-under-saturation | 2 | X8b | 1009055.00, 1014164.00, —, 1020419.00 | 2018073.30 | 0.000000 | 0.005380 | 10 ok |
| echo-under-saturation | 4 | K | 19039390.50, 19051484.00, —, 19051484.00 | 76382234.18 | 0.000000 | 0.202532 | 12 ok |
| echo-under-saturation | 4 | K2 | 19038998.00, 19046740.00, —, 19046740.00 | 76379917.72 | 0.000000 | 0.170886 | 12 ok |
| echo-under-saturation | 4 | X7 | 1508290.50, 1510985.00, —, 1512727.50 | 6031021.61 | 0.000000 | 0.014573 | 12 ok |
| echo-under-saturation | 4 | X7b | 1508296.00, 1510853.00, —, 1513554.50 | 6030984.92 | 0.000000 | 0.013568 | 12 ok |
| echo-under-saturation | 4 | X3c | 12433236.00, 12441615.50, —, 12445221.00 | 49624165.29 | 0.000000 | 0.103306 | 12 ok |
| echo-under-saturation | 4 | X8b | 1009108.50, 1013122.00, —, 1017758.00 | 4035525.89 | 0.000000 | 0.007400 | 12 ok |
| echo-under-saturation | 8 | K | 19037194.50, 19044689.00, —, 19044689.00 | 151948196.20 | 0.000000 | 0.316456 | 12 ok |
| echo-under-saturation | 8 | K2 | 19036772.50, 19043035.50, —, 19043035.50 | 151946481.01 | 0.000000 | 0.246835 | 12 ok |
| echo-under-saturation | 8 | X7 | 1508181.00, 1510847.00, —, 1513312.00 | 12061021.11 | 0.000000 | 0.022111 | 12 ok |
| echo-under-saturation | 8 | X7b | 1508201.00, 1510896.00, —, 1513012.50 | 12060968.84 | 0.000000 | 0.024121 | 12 ok |
| echo-under-saturation | 8 | X3c | 12432965.00, 12441462.00, —, 12448969.50 | 99209504.13 | 0.000000 | 0.210744 | 12 ok |
| echo-under-saturation | 8 | X8b | 2212337.00, 2217520.00, —, 2220682.00 | 17699038.35 | 0.000000 | 0.027286 | 12 ok |
| foreign17 | 2 | K | 2045338.00, 5555357.50, —, 5606740.00 | 637753.63 | 0.739902 | 0.001667 | 10 ok |
| foreign17 | 2 | K2 | 2006446.00, 5546867.50, —, 5607137.00 | 637690.88 | 0.739412 | 0.001863 | 10 ok |
| foreign17 | 2 | X7 | 2108596.00, 5525346.50, —, 5608821.00 | 635928.43 | 0.774608 | 0.001373 | 10 ok |
| foreign17 | 2 | X7b | 2083291.00, 5523810.50, —, 5608089.00 | 635903.33 | 0.756373 | 0.001667 | 10 ok |
| foreign17 | 2 | X3c | 469216.50, 2168636.00, —, 2243850.50 | 153422.87 | 0.706225 | 0.000368 | 10 ok |
| foreign17 | 2 | X8b | 479199.50, 2160265.50, —, 2240355.00 | 155938.53 | 0.755833 | 0.000564 | 10 ok |
| foreign17 | 4 | K | 2405732.00, 5497614.50, —, 5519305.00 | 1186880.29 | 0.916275 | 0.002745 | 10 ok |
| foreign17 | 4 | K2 | 2417542.00, 5487752.00, —, 5514719.50 | 1179238.33 | 0.917157 | 0.002549 | 10 ok |
| foreign17 | 4 | X7 | 2324905.00, 5452563.00, —, 5518618.00 | 1187042.35 | 0.912549 | 0.002745 | 10 ok |
| foreign17 | 4 | X7b | 2270183.50, 5463038.00, —, 5516290.50 | 1187011.08 | 0.911471 | 0.001961 | 10 ok |
| foreign17 | 4 | X3c | 399037.50, 1100616.50, —, 1390331.00 | 229567.45 | 0.889950 | 0.000408 | 10 ok |
| foreign17 | 4 | X8b | 389498.50, 1192726.00, —, 1413905.50 | 238180.75 | 0.906774 | 0.000464 | 10 ok |
| foreign17 | 8 | K | 2244447.00, 5177998.00, —, 5311432.00 | 1916409.02 | 0.967255 | 0.003137 | 10 ok |
| foreign17 | 8 | K2 | 2221379.00, 5158474.00, —, 5268629.00 | 1916407.12 | 0.966405 | 0.003137 | 10 ok |
| foreign17 | 8 | X7 | 2033002.50, 5029685.00, —, 5241249.50 | 1916453.59 | 0.966405 | 0.003399 | 10 ok |
| foreign17 | 8 | X7b | 2030174.50, 5071964.50, —, 5263474.00 | 1916454.18 | 0.965098 | 0.002876 | 10 ok |
| foreign17 | 8 | X3c | 263177.50, 936089.50, —, 1104494.50 | 297455.01 | 0.926132 | 0.000524 | 10 ok |
| foreign17 | 8 | X8b | 263197.00, 940089.00, —, 1110155.00 | 297159.49 | 0.936066 | 0.000405 | 10 ok |
