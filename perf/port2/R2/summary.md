# R2 — Time-paced global checks and busy shares

26 case and worker cells, 7 arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

X3/X2 replaces the busy share with time pacing. X3c/X2 adds time pacing alongside the busy share, and X3c/X3 isolates the busy share under time pacing. X5/K adds time pacing on K.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X3/X2 | 9 | 2 | 15 | 0 |
| X3c/X2 | 11 | 1 | 14 | 0 |
| X3c/X3 | 2 | 0 | 24 | 0 |
| X5/K | 13 | 0 | 13 | 0 |
| X2/P | 3 | 0 | 23 | 0 |

Largest floor-clearing effects by direction

- `foreign1` on 2 workers, X5/K 0.0682 [0.0680, 0.0686] · faster.
- `foreign1` on 2 workers, X3/X2 0.0682 [0.0679, 0.0703] · faster.
- `foreign1` on 2 workers, X3c/X2 0.0683 [0.0680, 0.0696] · faster.
- `foreign1` on 4 workers, X5/K 0.0696 [0.0691, 0.0709] · faster.
- `foreign1` on 4 workers, X3c/X2 0.0697 [0.0694, 0.0707] · faster.
- `foreign1` on 4 workers, X3/X2 0.0702 [0.0694, 0.0708] · faster.
- `foreign17-p10` on 8 workers, X3/X2 1.0931 [1.0865, 1.1048] · slower.
- `yield` on 1 workers, X3/X2 1.0390 [1.0256, 1.0526] · slower.
- `yield` on 1 workers, X3c/X2 1.0390 [1.0256, 1.0526] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| foreign17 | 4 | 1.0001 [1.0000, 1.0004] | 1.00% | 10/10 | — |
| foreign17 | 8 | 1.0001 [0.9999, 1.0002] | 1.00% | 10/10 | — |
| foreign17-p10 | 4 | 0.9835 [0.9618, 1.0419] | 7.20% | 10/10 | — |
| foreign17-p10 | 8 | 1.0000 [0.9985, 1.0010] | 1.00% | 10/10 | — |
| foreign17-p30 | 4 | 0.9999 [0.9994, 1.0003] | 1.00% | 10/10 | — |
| foreign17-p30 | 8 | 1.0001 [0.9996, 1.0009] | 1.00% | 10/10 | — |
| foreign1 | 2 | 1.0000 [0.9984, 1.0001] | 1.00% | 10/10 | — |
| foreign1 | 4 | 1.0000 [0.9985, 1.0015] | 1.00% | 10/10 | — |
| foreign1 | 8 | 1.0008 [0.9983, 1.0020] | 1.00% | 10/10 | — |
| foreign17-1pw | 4 | 0.9999 [0.9998, 1.0000] | 1.00% | 10/10 | — |
| foreign17-1pw | 8 | 1.0000 [0.9996, 1.0003] | 1.00% | 10/10 | — |
| offload-burst | 4 | 1.0000 [1.0000, 1.0002] | 1.00% | 10/10 | — |
| offload-burst | 8 | 0.9999 [0.9998, 1.0001] | 1.00% | 10/10 | — |
| codec-stream-20k-10 | 2 | 0.9980 [0.9727, 1.0182] | 4.53% | 10/10 | — |
| codec-stream-20k-10 | 4 | 0.9969 [0.9648, 1.0237] | 5.58% | 10/10 | — |
| codec-stream-20k-10 | 8 | 1.0029 [0.9682, 1.0249] | 3.85% | 10/10 | — |
| codec-stream-2k-1 | 2 | 1.0325 [0.9616, 1.0749] | 12.07% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| codec-stream-2k-1 | 4 | 0.9869 [0.9108, 1.0655] | 21.30% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| codec-stream-2k-1 | 8 | 1.0058 [0.9148, 1.1146] | 12.65% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| global-transfer | 4 | 1.0154 [0.9649, 1.0697] | 5.24% | 10/10 | — |
| fan-out | 4 | 0.9961 [0.9735, 1.0326] | 5.68% | 10/10 | — |
| ping4 | 4 | 0.9679 [0.8524, 1.2440] | 38.44% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| ping4 | 8 | 0.9988 [0.9036, 1.1914] | 24.39% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| yield | 1 | 1.0000 [1.0000, 1.0000] | 1.00% | 10/10 | — |
| timerlat | 4 | 1.0001 [0.9910, 1.0076] | 2.11% | 10/10 | — |
| timerlat | 8 | 0.9983 [0.9913, 1.0098] | 1.15% | 10/10 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| foreign17 | 4 | K | ns/op | 295495.89 [295473.56, 295543.27] | 1.0000 [1.0000, 1.0000] · within floor | 1.5472 [1.5439, 1.5588] · slower |
| foreign17 | 4 | K2 | ns/op | 295538.71 [295481.84, 295611.52] | 1.0001 [1.0000, 1.0004] · within floor | 1.5474 [1.5445, 1.5590] · slower |
| foreign17 | 4 | P | ns/op | 190989.40 [189350.01, 192131.65] | 0.6463 [0.6415, 0.6477] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 4 | X2 | ns/op | 190238.20 [189288.39, 196451.12] | 0.6438 [0.6419, 0.6544] · faster | 0.9961 [0.9936, 1.0136] · within floor |
| foreign17 | 4 | X3 | ns/op | 56359.36 [54080.64, 58486.77] | 0.1907 [0.1854, 0.1921] · faster | 0.2951 [0.2869, 0.2982] · faster |
| foreign17 | 4 | X3c | ns/op | 57895.84 [56502.81, 58480.51] | 0.1959 [0.1920, 0.1972] · faster | 0.3031 [0.2971, 0.3066] · faster |
| foreign17 | 4 | X5 | ns/op | 50528.51 [50402.46, 50613.44] | 0.1710 [0.1707, 0.1712] · faster | 0.2646 [0.2639, 0.2668] · faster |
| foreign17 | 8 | K | ns/op | 239198.08 [239158.72, 239230.01] | 1.0000 [1.0000, 1.0000] · within floor | 1.4763 [1.4671, 1.4805] · slower |
| foreign17 | 8 | K2 | ns/op | 239211.68 [239159.92, 239256.90] | 1.0001 [0.9999, 1.0002] · within floor | 1.4764 [1.4671, 1.4806] · slower |
| foreign17 | 8 | P | ns/op | 162028.46 [161332.83, 163475.75] | 0.6774 [0.6754, 0.6816] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 8 | X2 | ns/op | 162643.66 [160463.70, 163919.28] | 0.6800 [0.6720, 0.6832] · faster | 1.0038 [0.9920, 1.0081] · within floor |
| foreign17 | 8 | X3 | ns/op | 34894.91 [32667.59, 36986.05] | 0.1459 [0.1369, 0.1545] · faster | 0.2154 [0.2019, 0.2283] · faster |
| foreign17 | 8 | X3c | ns/op | 36824.79 [36625.36, 43966.85] | 0.1540 [0.1532, 0.1689] · faster | 0.2273 [0.2252, 0.2493] · faster |
| foreign17 | 8 | X5 | ns/op | 22558.13 [22430.64, 22855.68] | 0.0943 [0.0939, 0.0952] · faster | 0.1392 [0.1379, 0.1405] · faster |
| foreign17-p10 | 4 | K | ns/op | 33224.60 [31710.30, 33674.26] | 1.0000 [1.0000, 1.0000] · within floor | 1.4655 [1.3980, 1.5017] · slower |
| foreign17-p10 | 4 | K2 | ns/op | 32675.17 [31730.89, 33701.52] | 0.9835 [0.9618, 1.0419] · within floor | 1.4412 [1.4121, 1.4925] · slower |
| foreign17-p10 | 4 | P | ns/op | 22671.71 [21008.58, 22913.73] | 0.6824 [0.6615, 0.7153] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10 | 4 | X2 | ns/op | 21665.98 [20547.03, 22819.72] | 0.6521 [0.6186, 0.6959] · faster | 0.9556 [0.9070, 1.0094] · within floor |
| foreign17-p10 | 4 | X3 | ns/op | 23664.10 [23584.07, 25767.43] | 0.7122 [0.7046, 0.7465] · faster | 1.0438 [1.0369, 1.0915] · within floor |
| foreign17-p10 | 4 | X3c | ns/op | 17779.03 [17709.79, 18322.58] | 0.5351 [0.5289, 0.5599] · faster | 0.7842 [0.7786, 0.8148] · faster |
| foreign17-p10 | 4 | X5 | ns/op | 22569.78 [22097.56, 22834.15] | 0.6793 [0.6653, 0.6985] · faster | 0.9955 [0.9718, 1.0275] · within floor |
| foreign17-p10 | 8 | K | ns/op | 27167.60 [27126.49, 27217.47] | 1.0000 [1.0000, 1.0000] · within floor | 1.5263 [1.5229, 1.5309] · slower |
| foreign17-p10 | 8 | K2 | ns/op | 27167.02 [27136.88, 27197.03] | 1.0000 [0.9985, 1.0010] · within floor | 1.5263 [1.5234, 1.5306] · slower |
| foreign17-p10 | 8 | P | ns/op | 17799.50 [17679.81, 17857.16] | 0.6552 [0.6532, 0.6566] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10 | 8 | X2 | ns/op | 17833.54 [17730.56, 17849.27] | 0.6564 [0.6541, 0.6572] · faster | 1.0019 [0.9972, 1.0040] · within floor |
| foreign17-p10 | 8 | X3 | ns/op | 19493.67 [19279.07, 19697.34] | 0.7175 [0.7128, 0.7230] · faster | 1.0952 [1.0874, 1.1044] · slower |
| foreign17-p10 | 8 | X3c | ns/op | 10942.70 [9471.57, 10967.63] | 0.4028 [0.3753, 0.4037] · faster | 0.6148 [0.5727, 0.6159] · faster |
| foreign17-p10 | 8 | X5 | ns/op | 18424.05 [17849.86, 18957.52] | 0.6782 [0.6658, 0.6902] · faster | 1.0351 [1.0169, 1.0546] · slower |
| foreign17-p30 | 4 | K | ns/op | 89655.14 [89621.47, 89719.16] | 1.0000 [1.0000, 1.0000] · within floor | 1.4695 [1.4640, 1.5285] · slower |
| foreign17-p30 | 4 | K2 | ns/op | 89645.04 [89611.34, 89707.88] | 0.9999 [0.9994, 1.0003] · within floor | 1.4693 [1.4636, 1.5290] · slower |
| foreign17-p30 | 4 | P | ns/op | 61010.09 [58396.08, 61308.49] | 0.6805 [0.6542, 0.6830] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p30 | 4 | X2 | ns/op | 60820.88 [57790.20, 61544.27] | 0.6784 [0.6495, 0.6843] · faster | 0.9969 [0.9533, 1.0380] · within floor |
| foreign17-p30 | 4 | X3 | ns/op | 26334.19 [23892.96, 28010.05] | 0.2937 [0.2800, 0.2983] · faster | 0.4316 [0.4125, 0.4490] · faster |
| foreign17-p30 | 4 | X3c | ns/op | 26589.06 [24147.29, 33796.04] | 0.2966 [0.2799, 0.3347] · faster | 0.4358 [0.4114, 0.4906] · faster |
| foreign17-p30 | 4 | X5 | ns/op | 24655.06 [24620.55, 24730.32] | 0.2750 [0.2748, 0.2758] · faster | 0.4041 [0.4026, 0.4212] · faster |
| foreign17-p30 | 8 | K | ns/op | 72365.26 [72331.81, 72417.12] | 1.0000 [1.0000, 1.0000] · within floor | 1.4497 [1.4459, 1.4537] · slower |
| foreign17-p30 | 8 | K2 | ns/op | 72372.09 [72337.18, 72538.40] | 1.0001 [0.9996, 1.0009] · within floor | 1.4498 [1.4462, 1.4544] · slower |
| foreign17-p30 | 8 | P | ns/op | 49917.02 [49761.51, 50090.95] | 0.6898 [0.6879, 0.6916] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p30 | 8 | X2 | ns/op | 49888.75 [49723.82, 50335.40] | 0.6894 [0.6874, 0.6926] · faster | 0.9994 [0.9950, 1.0033] · within floor |
| foreign17-p30 | 8 | X3 | ns/op | 20743.03 [19558.32, 21298.54] | 0.2866 [0.2709, 0.2936] · faster | 0.4156 [0.3929, 0.4257] · faster |
| foreign17-p30 | 8 | X3c | ns/op | 19419.82 [19201.28, 25096.33] | 0.2684 [0.2661, 0.3467] · faster | 0.3890 [0.3852, 0.5031] · faster |
| foreign17-p30 | 8 | X5 | ns/op | 17438.68 [17330.39, 17501.42] | 0.2410 [0.2402, 0.2415] · faster | 0.3494 [0.3482, 0.3505] · faster |
| foreign1 | 2 | K | ns/op | 1505015.45 [1504898.77, 1507414.14] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9999, 1.0017] · within floor |
| foreign1 | 2 | K2 | ns/op | 1504949.90 [1504811.66, 1505357.40] | 1.0000 [0.9984, 1.0001] · within floor | 1.0000 [0.9991, 1.0001] · within floor |
| foreign1 | 2 | P | ns/op | 1504948.04 [1504734.74, 1507486.93] | 1.0000 [0.9983, 1.0001] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 2 | X2 | ns/op | 1504947.02 [1504752.00, 1507273.32] | 1.0000 [0.9984, 1.0015] · within floor | 1.0000 [0.9998, 1.0014] · within floor |
| foreign1 | 2 | X3 | ns/op | 102643.32 [102256.19, 106526.37] | 0.0682 [0.0680, 0.0703] · faster | 0.0682 [0.0680, 0.0703] · faster |
| foreign1 | 2 | X3c | ns/op | 102835.17 [102400.85, 105765.31] | 0.0683 [0.0681, 0.0696] · faster | 0.0683 [0.0681, 0.0696] · faster |
| foreign1 | 2 | X5 | ns/op | 102589.73 [102353.44, 103829.50] | 0.0682 [0.0680, 0.0686] · faster | 0.0682 [0.0681, 0.0687] · faster |
| foreign1 | 4 | K | ns/op | 753663.55 [752483.29, 754909.05] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9976, 1.0015] · within floor |
| foreign1 | 4 | K2 | ns/op | 753659.37 [752440.64, 754805.27] | 1.0000 [0.9985, 1.0015] · within floor | 0.9999 [0.9976, 1.0002] · within floor |
| foreign1 | 4 | P | ns/op | 753761.72 [753482.72, 754912.88] | 1.0001 [0.9985, 1.0025] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 4 | X2 | ns/op | 753524.03 [752453.24, 754859.65] | 0.9998 [0.9982, 1.0014] · within floor | 0.9997 [0.9982, 1.0000] · within floor |
| foreign1 | 4 | X3 | ns/op | 52874.39 [52209.05, 53811.50] | 0.0702 [0.0694, 0.0707] · faster | 0.0701 [0.0693, 0.0708] · faster |
| foreign1 | 4 | X3c | ns/op | 52502.96 [52168.98, 53484.83] | 0.0697 [0.0693, 0.0706] · faster | 0.0697 [0.0693, 0.0706] · faster |
| foreign1 | 4 | X5 | ns/op | 52473.19 [51820.15, 54113.42] | 0.0696 [0.0691, 0.0709] · faster | 0.0696 [0.0691, 0.0709] · faster |
| foreign1 | 8 | K | ns/op | 377318.67 [376811.93, 377653.99] | 1.0000 [1.0000, 1.0000] · within floor | 0.9980 [0.9963, 0.9998] · within floor |
| foreign1 | 8 | K2 | ns/op | 377608.98 [376903.55, 378433.41] | 1.0008 [0.9983, 1.0020] · within floor | 0.9988 [0.9963, 1.0006] · within floor |
| foreign1 | 8 | P | ns/op | 378073.74 [377004.88, 378603.84] | 1.0020 [1.0002, 1.0037] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 8 | X2 | ns/op | 377084.29 [376926.66, 378441.22] | 0.9994 [0.9985, 1.0017] · within floor | 0.9974 [0.9963, 1.0000] · within floor |
| foreign1 | 8 | X3 | ns/op | 32820.05 [32327.77, 33222.78] | 0.0870 [0.0862, 0.0878] · faster | 0.0868 [0.0860, 0.0876] · faster |
| foreign1 | 8 | X3c | ns/op | 32742.38 [31952.63, 33801.77] | 0.0868 [0.0856, 0.0892] · faster | 0.0866 [0.0855, 0.0890] · faster |
| foreign1 | 8 | X5 | ns/op | 32956.74 [32126.03, 33395.49] | 0.0873 [0.0856, 0.0883] · faster | 0.0872 [0.0854, 0.0881] · faster |
| foreign17-1pw | 4 | K | ns/op | 295497.09 [295459.16, 295510.82] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9998, 1.0000] · within floor |
| foreign17-1pw | 4 | K2 | ns/op | 295464.41 [295444.51, 295495.37] | 0.9999 [0.9998, 1.0000] · within floor | 0.9998 [0.9997, 0.9999] · within floor |
| foreign17-1pw | 4 | P | ns/op | 295512.56 [295485.42, 295563.40] | 1.0001 [1.0000, 1.0002] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 4 | X2 | ns/op | 295535.34 [295481.75, 295559.08] | 1.0001 [1.0000, 1.0002] · within floor | 1.0001 [0.9999, 1.0001] · within floor |
| foreign17-1pw | 4 | X3 | ns/op | 51857.49 [51689.94, 52134.52] | 0.1755 [0.1751, 0.1763] · faster | 0.1755 [0.1751, 0.1763] · faster |
| foreign17-1pw | 4 | X3c | ns/op | 51775.17 [51600.39, 51887.32] | 0.1752 [0.1748, 0.1755] · faster | 0.1752 [0.1748, 0.1754] · faster |
| foreign17-1pw | 4 | X5 | ns/op | 51913.09 [51613.95, 52202.45] | 0.1757 [0.1751, 0.1765] · faster | 0.1757 [0.1751, 0.1764] · faster |
| foreign17-1pw | 8 | K | ns/op | 239179.90 [239073.65, 239208.95] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9997, 1.0008] · within floor |
| foreign17-1pw | 8 | K2 | ns/op | 239191.70 [238960.50, 239204.29] | 1.0000 [0.9996, 1.0003] · within floor | 0.9999 [0.9994, 1.0008] · within floor |
| foreign17-1pw | 8 | P | ns/op | 239210.22 [238998.19, 239282.37] | 1.0001 [0.9992, 1.0003] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 8 | X2 | ns/op | 239177.61 [239025.48, 239242.32] | 1.0000 [0.9994, 1.0003] · within floor | 0.9999 [0.9992, 1.0008] · within floor |
| foreign17-1pw | 8 | X3 | ns/op | 26603.94 [26296.21, 26856.14] | 0.1112 [0.1106, 0.1118] · faster | 0.1112 [0.1106, 0.1118] · faster |
| foreign17-1pw | 8 | X3c | ns/op | 26720.68 [26542.96, 26824.84] | 0.1117 [0.1112, 0.1121] · faster | 0.1117 [0.1113, 0.1121] · faster |
| foreign17-1pw | 8 | X5 | ns/op | 26680.43 [26415.64, 26854.40] | 0.1115 [0.1107, 0.1122] · faster | 0.1115 [0.1107, 0.1122] · faster |
| offload-burst | 4 | K | ns p99 | 2999891.00 [2999739.40, 3000307.50] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9999, 1.0001] · within floor |
| offload-burst | 4 | K2 | ns p99 | 2999918.50 [2999801.30, 3000676.80] | 1.0000 [1.0000, 1.0002] · within floor | 1.0000 [1.0000, 1.0001] · within floor |
| offload-burst | 4 | P | ns p99 | 2999899.50 [2999666.90, 3000182.30] | 1.0000 [0.9999, 1.0001] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst | 4 | X2 | ns p99 | 2999915.00 [2700201.00, 3000283.40] | 1.0000 [0.9999, 1.0001] · within floor | 1.0000 [0.9999, 1.0001] · within floor |
| offload-burst | 4 | X3 | ns p99 | 3001155.00 [3000961.80, 3001217.10] | 1.0004 [1.0003, 1.0004] · within floor | 1.0004 [1.0004, 1.0005] · within floor |
| offload-burst | 4 | X3c | ns p99 | 3001151.00 [3000862.50, 3001207.10] | 1.0004 [1.0003, 1.0004] · within floor | 1.0004 [1.0003, 1.0005] · within floor |
| offload-burst | 4 | X5 | ns p99 | 3001115.50 [3000969.50, 3001234.20] | 1.0004 [1.0004, 1.0004] · within floor | 1.0004 [1.0004, 1.0005] · within floor |
| offload-burst | 8 | K | ns p99 | 3000244.50 [2999819.60, 3000547.90] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9998, 1.0001] · within floor |
| offload-burst | 8 | K2 | ns p99 | 3000067.00 [2999842.70, 3000490.00] | 0.9999 [0.9998, 1.0001] · within floor | 1.0000 [0.9998, 1.0001] · within floor |
| offload-burst | 8 | P | ns p99 | 3000180.50 [2999928.70, 3000869.40] | 1.0000 [0.9999, 1.0002] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst | 8 | X2 | ns p99 | 3000631.00 [3000160.10, 3000704.20] | 1.0001 [0.9999, 1.0002] · within floor | 1.0002 [0.9999, 1.0002] · within floor |
| offload-burst | 8 | X3 | ns p99 | 3001102.00 [3001019.30, 3001325.70] | 1.0003 [1.0002, 1.0004] · within floor | 1.0003 [1.0001, 1.0004] · within floor |
| offload-burst | 8 | X3c | ns p99 | 3001152.00 [3000810.60, 3001216.80] | 1.0003 [1.0002, 1.0004] · within floor | 1.0003 [1.0001, 1.0004] · within floor |
| offload-burst | 8 | X5 | ns p99 | 3001158.50 [3000732.60, 3001235.20] | 1.0003 [1.0002, 1.0004] · within floor | 1.0003 [1.0001, 1.0004] · within floor |
| codec-stream-20k-10 | 2 | K | ns p99 | 29952.00 [29330.80, 30419.30] | 1.0000 [1.0000, 1.0000] · within floor | 1.0324 [1.0178, 1.0482] · within floor |
| codec-stream-20k-10 | 2 | K2 | ns p99 | 29893.50 [29076.70, 30647.00] | 0.9980 [0.9727, 1.0182] · within floor | 1.0304 [1.0115, 1.0448] · within floor |
| codec-stream-20k-10 | 2 | P | ns p99 | 29011.00 [28503.90, 29351.20] | 0.9686 [0.9541, 0.9825] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 2 | X2 | ns p99 | 26981.50 [22208.90, 27296.80] | 0.9008 [0.7443, 0.9090] · faster | 0.9300 [0.7669, 0.9467] · faster |
| codec-stream-20k-10 | 2 | X3 | ns p99 | 22713.00 [22216.40, 27381.80] | 0.7583 [0.7437, 0.9097] · faster | 0.7829 [0.7684, 0.9409] · faster |
| codec-stream-20k-10 | 2 | X3c | ns p99 | 26953.50 [22332.70, 27447.60] | 0.8999 [0.7592, 0.9184] · faster | 0.9291 [0.7832, 0.9458] · faster |
| codec-stream-20k-10 | 2 | X5 | ns p99 | 28795.50 [28470.40, 29569.00] | 0.9614 [0.9495, 0.9896] · within floor | 0.9926 [0.9796, 1.0132] · within floor |
| codec-stream-20k-10 | 4 | K | ns p99 | 29829.00 [29402.70, 30363.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0360 [1.0147, 1.0523] · within floor |
| codec-stream-20k-10 | 4 | K2 | ns p99 | 29737.50 [28828.10, 30482.50] | 0.9969 [0.9648, 1.0237] · within floor | 1.0328 [1.0037, 1.0562] · within floor |
| codec-stream-20k-10 | 4 | P | ns p99 | 28793.50 [28466.20, 29060.40] | 0.9653 [0.9503, 0.9854] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 4 | X2 | ns p99 | 22537.50 [22291.70, 27041.60] | 0.7556 [0.7456, 0.9042] · faster | 0.7827 [0.7746, 0.9352] · faster |
| codec-stream-20k-10 | 4 | X3 | ns p99 | 22774.50 [22370.00, 27008.10] | 0.7635 [0.7523, 0.8454] · faster | 0.7910 [0.7761, 0.8681] · faster |
| codec-stream-20k-10 | 4 | X3c | ns p99 | 22477.00 [22112.80, 27278.70] | 0.7535 [0.7451, 0.9035] · faster | 0.7806 [0.7734, 0.9431] · faster |
| codec-stream-20k-10 | 4 | X5 | ns p99 | 28883.50 [28503.80, 29880.90] | 0.9683 [0.9604, 0.9954] · within floor | 1.0031 [0.9902, 1.0353] · within floor |
| codec-stream-20k-10 | 8 | K | ns p99 | 29756.50 [28994.90, 30473.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.0284 [1.0011, 1.0518] · within floor |
| codec-stream-20k-10 | 8 | K2 | ns p99 | 29842.50 [28446.90, 30252.50] | 1.0029 [0.9682, 1.0249] · within floor | 1.0314 [0.9916, 1.0510] · within floor |
| codec-stream-20k-10 | 8 | P | ns p99 | 28934.50 [28596.50, 29410.30] | 0.9724 [0.9512, 0.9995] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 8 | X2 | ns p99 | 22464.50 [22051.40, 27465.30] | 0.7549 [0.7477, 0.9075] · faster | 0.7764 [0.7642, 0.9412] · faster |
| codec-stream-20k-10 | 8 | X3 | ns p99 | 25436.00 [22165.00, 27259.80] | 0.8548 [0.7391, 0.9261] · faster | 0.8791 [0.7698, 0.9338] · faster |
| codec-stream-20k-10 | 8 | X3c | ns p99 | 22332.00 [21969.40, 27149.60] | 0.7505 [0.7370, 0.9142] · faster | 0.7718 [0.7632, 0.9348] · faster |
| codec-stream-20k-10 | 8 | X5 | ns p99 | 28785.00 [28388.00, 29331.80] | 0.9674 [0.9502, 0.9836] · within floor | 0.9948 [0.9814, 1.0068] · within floor |
| codec-stream-2k-1 | 2 | K | ns p99 | 13804.00 [13307.60, 15999.40] | 1.0000 [1.0000, 1.0000] · within floor | 0.9885 [0.9355, 1.0452] · within floor |
| codec-stream-2k-1 | 2 | K2 | ns p99 | 14253.00 [13819.40, 14968.20] | 1.0325 [0.9616, 1.0749] · within floor | 1.0206 [0.9714, 1.0646] · within floor |
| codec-stream-2k-1 | 2 | P | ns p99 | 13965.00 [13339.80, 15664.20] | 1.0117 [0.9581, 1.0690] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 2 | X2 | ns p99 | 11957.50 [11565.10, 14219.20] | 0.8662 [0.8135, 0.9855] · within floor | 0.8562 [0.8062, 0.9583] · within floor |
| codec-stream-2k-1 | 2 | X3 | ns p99 | 11967.00 [11595.20, 13415.30] | 0.8669 [0.8124, 0.9232] · within floor | 0.8569 [0.7944, 0.9331] · within floor |
| codec-stream-2k-1 | 2 | X3c | ns p99 | 11804.50 [11514.00, 14515.40] | 0.8552 [0.7992, 0.9533] · within floor | 0.8453 [0.7979, 0.9531] · within floor |
| codec-stream-2k-1 | 2 | X5 | ns p99 | 14199.00 [13551.30, 15331.50] | 1.0286 [0.9518, 1.0891] · within floor | 1.0168 [0.9618, 1.0707] · within floor |
| codec-stream-2k-1 | 4 | K | ns p99 | 14618.50 [13973.20, 16662.90] | 1.0000 [1.0000, 1.0000] · within floor | 1.0141 [0.9344, 1.0871] · within floor |
| codec-stream-2k-1 | 4 | K2 | ns p99 | 14426.50 [13852.10, 16847.00] | 0.9869 [0.9108, 1.0655] · within floor | 1.0008 [0.9246, 1.1028] · within floor |
| codec-stream-2k-1 | 4 | P | ns p99 | 14415.00 [13595.90, 15420.50] | 0.9861 [0.9216, 1.0688] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 4 | X2 | ns p99 | 12193.50 [11472.80, 13905.00] | 0.8341 [0.7533, 0.8719] · within floor | 0.8459 [0.7940, 0.8842] · within floor |
| codec-stream-2k-1 | 4 | X3 | ns p99 | 12010.00 [11577.20, 12463.80] | 0.8216 [0.7612, 0.8592] · within floor | 0.8332 [0.7753, 0.8755] · within floor |
| codec-stream-2k-1 | 4 | X3c | ns p99 | 12459.00 [11496.70, 15338.30] | 0.8523 [0.7807, 0.9119] · within floor | 0.8643 [0.8000, 0.9433] · within floor |
| codec-stream-2k-1 | 4 | X5 | ns p99 | 14616.50 [13700.30, 15784.50] | 0.9999 [0.9137, 1.0887] · within floor | 1.0140 [0.9248, 1.0926] · within floor |
| codec-stream-2k-1 | 8 | K | ns p99 | 14906.50 [13821.10, 15776.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0615 [0.9928, 1.1107] · within floor |
| codec-stream-2k-1 | 8 | K2 | ns p99 | 14993.00 [13740.40, 16840.80] | 1.0058 [0.9148, 1.1146] · within floor | 1.0676 [0.9889, 1.1520] · within floor |
| codec-stream-2k-1 | 8 | P | ns p99 | 14043.50 [13315.00, 14800.20] | 0.9421 [0.9021, 1.0073] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-2k-1 | 8 | X2 | ns p99 | 12108.50 [11840.70, 13533.00] | 0.8123 [0.7833, 0.8950] · within floor | 0.8622 [0.8441, 0.9371] · within floor |
| codec-stream-2k-1 | 8 | X3 | ns p99 | 12892.00 [12089.30, 13279.70] | 0.8649 [0.8237, 0.9099] · within floor | 0.9180 [0.8729, 0.9632] · within floor |
| codec-stream-2k-1 | 8 | X3c | ns p99 | 12501.00 [12022.60, 14407.10] | 0.8386 [0.7979, 0.9263] · within floor | 0.8902 [0.8586, 0.9404] · within floor |
| codec-stream-2k-1 | 8 | X5 | ns p99 | 14369.00 [13742.50, 15351.60] | 0.9639 [0.9350, 1.0283] · within floor | 1.0232 [0.9774, 1.0777] · within floor |
| global-transfer | 4 | K | ns/op | 1202.00 [1166.40, 1244.20] | 1.0000 [1.0000, 1.0000] · within floor | 0.9963 [0.9624, 1.0379] · within floor |
| global-transfer | 4 | K2 | ns/op | 1220.50 [1139.90, 1292.80] | 1.0154 [0.9649, 1.0697] · within floor | 1.0116 [0.9584, 1.0761] · within floor |
| global-transfer | 4 | P | ns/op | 1206.50 [1157.20, 1263.20] | 1.0037 [0.9612, 1.0391] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| global-transfer | 4 | X2 | ns/op | 1194.50 [1163.00, 1231.70] | 0.9938 [0.9604, 1.0378] · within floor | 0.9901 [0.9495, 1.0295] · within floor |
| global-transfer | 4 | X3 | ns/op | 1176.00 [1161.70, 1214.10] | 0.9784 [0.9472, 1.0063] · within floor | 0.9747 [0.9477, 0.9936] · within floor |
| global-transfer | 4 | X3c | ns/op | 1188.00 [1168.30, 1232.40] | 0.9884 [0.9555, 1.0383] · within floor | 0.9847 [0.9528, 1.0198] · within floor |
| global-transfer | 4 | X5 | ns/op | 1182.00 [1146.80, 1211.30] | 0.9834 [0.9395, 1.0060] · within floor | 0.9797 [0.9481, 0.9975] · within floor |
| fan-out | 4 | K | ns/op | 1162.50 [1121.90, 1190.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9902 [0.9647, 1.0298] · within floor |
| fan-out | 4 | K2 | ns/op | 1158.00 [1133.90, 1186.30] | 0.9961 [0.9735, 1.0326] · within floor | 0.9864 [0.9669, 1.0249] · within floor |
| fan-out | 4 | P | ns/op | 1174.00 [1139.10, 1193.60] | 1.0099 [0.9715, 1.0367] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| fan-out | 4 | X2 | ns/op | 1171.00 [1144.40, 1232.50] | 1.0073 [0.9834, 1.0449] · within floor | 0.9974 [0.9797, 1.0280] · within floor |
| fan-out | 4 | X3 | ns/op | 1167.00 [1150.20, 1194.50] | 1.0039 [0.9842, 1.0299] · within floor | 0.9940 [0.9796, 1.0245] · within floor |
| fan-out | 4 | X3c | ns/op | 1181.50 [1151.60, 1219.10] | 1.0163 [0.9855, 1.0521] · within floor | 1.0064 [0.9864, 1.0367] · within floor |
| fan-out | 4 | X5 | ns/op | 1144.00 [1123.90, 1196.60] | 0.9841 [0.9629, 1.0351] · within floor | 0.9744 [0.9643, 1.0223] · within floor |
| ping4 | 4 | K | ns/op | 80.05 [74.02, 92.40] | 1.0000 [1.0000, 1.0000] · within floor | 1.0279 [0.9813, 1.1609] · within floor |
| ping4 | 4 | K2 | ns/op | 77.48 [73.13, 106.61] | 0.9679 [0.8524, 1.2440] · within floor | 0.9949 [0.9726, 1.2953] · within floor |
| ping4 | 4 | P | ns/op | 77.88 [75.92, 79.99] | 0.9728 [0.8614, 1.0190] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 4 | X2 | ns/op | 76.52 [73.27, 90.76] | 0.9559 [0.8443, 0.9997] · within floor | 0.9826 [0.9662, 0.9979] · within floor |
| ping4 | 4 | X3 | ns/op | 79.20 [74.92, 95.18] | 0.9894 [0.8721, 1.1587] · within floor | 1.0171 [0.9969, 1.1845] · within floor |
| ping4 | 4 | X3c | ns/op | 86.73 [73.75, 95.92] | 1.0834 [0.9535, 1.1476] · within floor | 1.1137 [0.9983, 1.1974] · within floor |
| ping4 | 4 | X5 | ns/op | 93.73 [77.24, 108.07] | 1.1709 [0.9443, 1.2644] · within floor | 1.2036 [1.0116, 1.2895] · within floor |
| ping4 | 8 | K | ns/op | 90.33 [73.32, 101.64] | 1.0000 [1.0000, 1.0000] · within floor | 1.1359 [0.9429, 1.2965] · within floor |
| ping4 | 8 | K2 | ns/op | 90.22 [73.62, 100.39] | 0.9988 [0.9036, 1.1914] · within floor | 1.1346 [1.0087, 1.2573] · within floor |
| ping4 | 8 | P | ns/op | 79.52 [72.67, 80.75] | 0.8803 [0.7712, 1.0605] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 8 | X2 | ns/op | 80.34 [78.59, 81.92] | 0.8895 [0.8326, 1.0709] · within floor | 1.0104 [0.9979, 1.1055] · within floor |
| ping4 | 8 | X3 | ns/op | 81.55 [74.51, 82.43] | 0.9029 [0.8365, 1.0821] · within floor | 1.0256 [1.0012, 1.1243] · within floor |
| ping4 | 8 | X3c | ns/op | 85.56 [77.28, 95.76] | 0.9472 [0.8526, 1.1932] · within floor | 1.0760 [0.9720, 1.2901] · within floor |
| ping4 | 8 | X5 | ns/op | 85.91 [74.86, 106.16] | 0.9511 [0.7859, 1.2482] · within floor | 1.0804 [0.9425, 1.2981] · within floor |
| yield | 1 | K | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | K2 | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | P | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | X2 | ns/op | 38.50 [38.00, 39.00] | 0.9872 [0.9744, 1.0000] · within floor | 0.9872 [0.9744, 1.0000] · within floor |
| yield | 1 | X3 | ns/op | 40.00 [40.00, 41.00] | 1.0256 [1.0256, 1.0385] · slower | 1.0256 [1.0256, 1.0385] · slower |
| yield | 1 | X3c | ns/op | 40.00 [40.00, 40.00] | 1.0256 [1.0256, 1.0256] · slower | 1.0256 [1.0256, 1.0256] · slower |
| yield | 1 | X5 | ns/op | 39.00 [39.00, 40.00] | 1.0000 [1.0000, 1.0128] · within floor | 1.0000 [1.0000, 1.0128] · within floor |
| timerlat | 4 | K | ns p99 | 3200898.50 [3168885.50, 3205918.60] | 1.0000 [1.0000, 1.0000] · within floor | 1.0199 [0.9958, 1.0337] · within floor |
| timerlat | 4 | K2 | ns p99 | 3201158.50 [3161343.90, 3206492.20] | 1.0001 [0.9910, 1.0076] · within floor | 1.0200 [0.9958, 1.0316] · within floor |
| timerlat | 4 | P | ns p99 | 3138396.00 [3091245.70, 3225467.30] | 0.9805 [0.9674, 1.0043] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| timerlat | 4 | X2 | ns p99 | 3198090.00 [3059776.50, 3248914.80] | 0.9991 [0.9759, 1.0133] · within floor | 1.0190 [0.9883, 1.0361] · within floor |
| timerlat | 4 | X3 | ns p99 | 3135740.50 [3082129.30, 3205688.40] | 0.9796 [0.9676, 1.0002] · within floor | 0.9992 [0.9691, 1.0291] · within floor |
| timerlat | 4 | X3c | ns p99 | 3137747.00 [3075243.90, 3190629.30] | 0.9803 [0.9658, 0.9962] · within floor | 0.9998 [0.9687, 1.0198] · within floor |
| timerlat | 4 | X5 | ns p99 | 3105170.50 [3090031.20, 3109642.00] | 0.9701 [0.9684, 0.9773] · faster | 0.9894 [0.9668, 1.0018] · within floor |
| timerlat | 8 | K | ns p99 | 3176559.00 [3130580.50, 3190825.20] | 1.0000 [1.0000, 1.0000] · within floor | 0.9980 [0.9844, 1.0081] · within floor |
| timerlat | 8 | K2 | ns p99 | 3171133.50 [3136088.40, 3183728.10] | 0.9983 [0.9913, 1.0098] · within floor | 0.9963 [0.9871, 1.0050] · within floor |
| timerlat | 8 | P | ns p99 | 3182966.00 [3146364.40, 3208505.40] | 1.0020 [0.9919, 1.0161] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| timerlat | 8 | X2 | ns p99 | 3162188.50 [3111471.30, 3189683.90] | 0.9955 [0.9802, 1.0088] · within floor | 0.9935 [0.9731, 1.0072] · within floor |
| timerlat | 8 | X3 | ns p99 | 3180443.50 [3155569.00, 3207038.70] | 1.0012 [0.9917, 1.0137] · within floor | 0.9992 [0.9902, 1.0091] · within floor |
| timerlat | 8 | X3c | ns p99 | 3190068.00 [3174626.30, 3201924.90] | 1.0043 [0.9997, 1.0162] · within floor | 1.0022 [0.9941, 1.0123] · within floor |
| timerlat | 8 | X5 | ns p99 | 3098829.50 [3089030.60, 3108523.60] | 0.9755 [0.9691, 0.9885] · faster | 0.9736 [0.9657, 0.9837] · faster |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| foreign17 | 4 | X2/P | 0.9961 [0.9936, 1.0136] · within floor | 10/10 |
| foreign17 | 4 | X5/K | 0.1710 [0.1707, 0.1712] · faster | 10/10 |
| foreign17 | 4 | X3/X2 | 0.2963 [0.2873, 0.2981] · faster | 10/10 |
| foreign17 | 4 | X3c/X2 | 0.3043 [0.2977, 0.3062] · faster | 10/10 |
| foreign17 | 4 | X3c/X3 | 1.0273 [1.0048, 1.0620] · within floor | 10/10 |
| foreign17 | 8 | X2/P | 1.0038 [0.9920, 1.0081] · within floor | 10/10 |
| foreign17 | 8 | X5/K | 0.0943 [0.0939, 0.0952] · faster | 10/10 |
| foreign17 | 8 | X3/X2 | 0.2145 [0.2011, 0.2301] · faster | 10/10 |
| foreign17 | 8 | X3c/X2 | 0.2264 [0.2248, 0.2502] · faster | 10/10 |
| foreign17 | 8 | X3c/X3 | 1.0553 [0.9934, 1.1709] · within floor | 10/10 |
| foreign17-p10 | 4 | X2/P | 0.9556 [0.9070, 1.0094] · within floor | 10/10 |
| foreign17-p10 | 4 | X5/K | 0.6793 [0.6653, 0.6985] · faster | 10/10 |
| foreign17-p10 | 4 | X3/X2 | 1.0922 [1.0430, 1.1945] · within floor | 10/10 |
| foreign17-p10 | 4 | X3c/X2 | 0.8206 [0.7838, 0.8641] · faster | 10/10 |
| foreign17-p10 | 4 | X3c/X3 | 0.7513 [0.7204, 0.7526] · faster | 10/10 |
| foreign17-p10 | 8 | X2/P | 1.0019 [0.9972, 1.0040] · within floor | 10/10 |
| foreign17-p10 | 8 | X5/K | 0.6782 [0.6658, 0.6902] · faster | 10/10 |
| foreign17-p10 | 8 | X3/X2 | 1.0931 [1.0865, 1.1048] · slower | 10/10 |
| foreign17-p10 | 8 | X3c/X2 | 0.6136 [0.5728, 0.6160] · faster | 10/10 |
| foreign17-p10 | 8 | X3c/X3 | 0.5613 [0.5198, 0.5656] · faster | 10/10 |
| foreign17-p30 | 4 | X2/P | 0.9969 [0.9533, 1.0380] · within floor | 10/10 |
| foreign17-p30 | 4 | X5/K | 0.2750 [0.2748, 0.2758] · faster | 10/10 |
| foreign17-p30 | 4 | X3/X2 | 0.4330 [0.4210, 0.4527] · faster | 10/10 |
| foreign17-p30 | 4 | X3c/X2 | 0.4372 [0.4112, 0.4912] · faster | 10/10 |
| foreign17-p30 | 4 | X3c/X3 | 1.0097 [0.9534, 1.1379] · within floor | 10/10 |
| foreign17-p30 | 8 | X2/P | 0.9994 [0.9950, 1.0033] · within floor | 10/10 |
| foreign17-p30 | 8 | X5/K | 0.2410 [0.2402, 0.2415] · faster | 10/10 |
| foreign17-p30 | 8 | X3/X2 | 0.4158 [0.3927, 0.4268] · faster | 10/10 |
| foreign17-p30 | 8 | X3c/X2 | 0.3893 [0.3859, 0.5028] · faster | 10/10 |
| foreign17-p30 | 8 | X3c/X3 | 0.9362 [0.9072, 1.2772] · within floor | 10/10 |
| foreign1 | 2 | X2/P | 1.0000 [0.9998, 1.0014] · within floor | 10/10 |
| foreign1 | 2 | X5/K | 0.0682 [0.0680, 0.0686] · faster | 10/10 |
| foreign1 | 2 | X3/X2 | 0.0682 [0.0679, 0.0703] · faster | 10/10 |
| foreign1 | 2 | X3c/X2 | 0.0683 [0.0680, 0.0696] · faster | 10/10 |
| foreign1 | 2 | X3c/X3 | 1.0019 [0.9743, 1.0227] · within floor | 10/10 |
| foreign1 | 4 | X2/P | 0.9997 [0.9982, 1.0000] · within floor | 10/10 |
| foreign1 | 4 | X5/K | 0.0696 [0.0691, 0.0709] · faster | 10/10 |
| foreign1 | 4 | X3/X2 | 0.0702 [0.0694, 0.0708] · faster | 10/10 |
| foreign1 | 4 | X3c/X2 | 0.0697 [0.0694, 0.0707] · faster | 10/10 |
| foreign1 | 4 | X3c/X3 | 0.9930 [0.9804, 1.0144] · within floor | 10/10 |
| foreign1 | 8 | X2/P | 0.9974 [0.9963, 1.0000] · within floor | 10/10 |
| foreign1 | 8 | X5/K | 0.0873 [0.0856, 0.0883] · faster | 10/10 |
| foreign1 | 8 | X3/X2 | 0.0870 [0.0862, 0.0878] · faster | 10/10 |
| foreign1 | 8 | X3c/X2 | 0.0868 [0.0854, 0.0892] · faster | 10/10 |
| foreign1 | 8 | X3c/X3 | 0.9976 [0.9846, 1.0266] · within floor | 10/10 |
| foreign17-1pw | 4 | X2/P | 1.0001 [0.9999, 1.0001] · within floor | 10/10 |
| foreign17-1pw | 4 | X5/K | 0.1757 [0.1751, 0.1765] · faster | 10/10 |
| foreign17-1pw | 4 | X3/X2 | 0.1755 [0.1751, 0.1763] · faster | 10/10 |
| foreign17-1pw | 4 | X3c/X2 | 0.1752 [0.1748, 0.1754] · faster | 10/10 |
| foreign17-1pw | 4 | X3c/X3 | 0.9984 [0.9941, 1.0015] · within floor | 10/10 |
| foreign17-1pw | 8 | X2/P | 0.9999 [0.9992, 1.0008] · within floor | 10/10 |
| foreign17-1pw | 8 | X5/K | 0.1115 [0.1107, 0.1122] · faster | 10/10 |
| foreign17-1pw | 8 | X3/X2 | 0.1112 [0.1106, 0.1119] · faster | 10/10 |
| foreign17-1pw | 8 | X3c/X2 | 0.1117 [0.1112, 0.1121] · faster | 10/10 |
| foreign17-1pw | 8 | X3c/X3 | 1.0044 [0.9991, 1.0124] · within floor | 10/10 |
| offload-burst | 4 | X2/P | 1.0000 [0.9999, 1.0001] · within floor | 10/10 |
| offload-burst | 4 | X5/K | 1.0004 [1.0004, 1.0004] · within floor | 10/10 |
| offload-burst | 4 | X3/X2 | 1.0004 [1.0003, 1.0005] · within floor | 10/10 |
| offload-burst | 4 | X3c/X2 | 1.0004 [1.0003, 1.0005] · within floor | 10/10 |
| offload-burst | 4 | X3c/X3 | 1.0000 [0.9999, 1.0000] · within floor | 10/10 |
| offload-burst | 8 | X2/P | 1.0002 [0.9999, 1.0002] · within floor | 10/10 |
| offload-burst | 8 | X5/K | 1.0003 [1.0002, 1.0004] · within floor | 10/10 |
| offload-burst | 8 | X3/X2 | 1.0002 [1.0001, 1.0003] · within floor | 10/10 |
| offload-burst | 8 | X3c/X2 | 1.0002 [1.0001, 1.0003] · within floor | 10/10 |
| offload-burst | 8 | X3c/X3 | 1.0000 [0.9999, 1.0000] · within floor | 10/10 |
| codec-stream-20k-10 | 2 | X2/P | 0.9300 [0.7669, 0.9467] · faster | 10/10 |
| codec-stream-20k-10 | 2 | X5/K | 0.9614 [0.9495, 0.9896] · within floor | 10/10 |
| codec-stream-20k-10 | 2 | X3/X2 | 0.8418 [0.8255, 1.2047] · within floor | 10/10 |
| codec-stream-20k-10 | 2 | X3c/X2 | 0.9990 [0.8426, 1.2147] · within floor | 10/10 |
| codec-stream-20k-10 | 2 | X3c/X3 | 1.1867 [0.9250, 1.2142] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X2/P | 0.7827 [0.7746, 0.9352] · faster | 10/10 |
| codec-stream-20k-10 | 4 | X5/K | 0.9683 [0.9604, 0.9954] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X3/X2 | 1.0105 [0.8579, 1.0486] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X3c/X2 | 0.9973 [0.8300, 1.2023] · within floor | 10/10 |
| codec-stream-20k-10 | 4 | X3c/X3 | 0.9869 [0.9067, 1.1917] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X2/P | 0.7764 [0.7642, 0.9412] · faster | 10/10 |
| codec-stream-20k-10 | 8 | X5/K | 0.9674 [0.9502, 0.9836] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X3/X2 | 1.1323 [0.8258, 1.2141] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X3c/X2 | 0.9941 [0.8276, 1.2061] · within floor | 10/10 |
| codec-stream-20k-10 | 8 | X3c/X3 | 0.8780 [0.8230, 1.1638] · within floor | 10/10 |
| codec-stream-2k-1 | 2 | X2/P | 0.8562 [0.8062, 0.9583] · within floor | 12/12 |
| codec-stream-2k-1 | 2 | X5/K | 1.0286 [0.9518, 1.0891] · within floor | 12/12 |
| codec-stream-2k-1 | 2 | X3/X2 | 1.0008 [0.8806, 1.0756] · within floor | 12/12 |
| codec-stream-2k-1 | 2 | X3c/X2 | 0.9872 [0.8698, 1.1121] · within floor | 12/12 |
| codec-stream-2k-1 | 2 | X3c/X3 | 0.9864 [0.9230, 1.0747] · within floor | 12/12 |
| codec-stream-2k-1 | 4 | X2/P | 0.8459 [0.7940, 0.8842] · within floor | 12/12 |
| codec-stream-2k-1 | 4 | X5/K | 0.9999 [0.9137, 1.0887] · within floor | 12/12 |
| codec-stream-2k-1 | 4 | X3/X2 | 0.9850 [0.9505, 1.0297] · within floor | 12/12 |
| codec-stream-2k-1 | 4 | X3c/X2 | 1.0218 [0.9513, 1.1481] · within floor | 12/12 |
| codec-stream-2k-1 | 4 | X3c/X3 | 1.0374 [0.9586, 1.1403] · within floor | 12/12 |
| codec-stream-2k-1 | 8 | X2/P | 0.8622 [0.8441, 0.9371] · within floor | 12/12 |
| codec-stream-2k-1 | 8 | X5/K | 0.9639 [0.9350, 1.0283] · within floor | 12/12 |
| codec-stream-2k-1 | 8 | X3/X2 | 1.0647 [0.9908, 1.0914] · within floor | 12/12 |
| codec-stream-2k-1 | 8 | X3c/X2 | 1.0324 [0.9493, 1.0885] · within floor | 12/12 |
| codec-stream-2k-1 | 8 | X3c/X3 | 0.9697 [0.9392, 1.0422] · within floor | 12/12 |
| global-transfer | 4 | X2/P | 0.9901 [0.9495, 1.0295] · within floor | 10/10 |
| global-transfer | 4 | X5/K | 0.9834 [0.9395, 1.0060] · within floor | 10/10 |
| global-transfer | 4 | X3/X2 | 0.9845 [0.9550, 1.0162] · within floor | 10/10 |
| global-transfer | 4 | X3c/X2 | 0.9946 [0.9674, 1.0167] · within floor | 10/10 |
| global-transfer | 4 | X3c/X3 | 1.0102 [0.9899, 1.0434] · within floor | 10/10 |
| fan-out | 4 | X2/P | 0.9974 [0.9797, 1.0280] · within floor | 10/10 |
| fan-out | 4 | X5/K | 0.9841 [0.9629, 1.0351] · within floor | 10/10 |
| fan-out | 4 | X3/X2 | 0.9966 [0.9695, 1.0100] · within floor | 10/10 |
| fan-out | 4 | X3c/X2 | 1.0090 [0.9781, 1.0370] · within floor | 10/10 |
| fan-out | 4 | X3c/X3 | 1.0124 [0.9894, 1.0403] · within floor | 10/10 |
| ping4 | 4 | X2/P | 0.9826 [0.9662, 0.9979] · within floor | 12/12 |
| ping4 | 4 | X5/K | 1.1709 [0.9443, 1.2644] · within floor | 12/12 |
| ping4 | 4 | X3/X2 | 1.0350 [1.0205, 1.1999] · within floor | 12/12 |
| ping4 | 4 | X3c/X2 | 1.1333 [1.0179, 1.2135] · within floor | 12/12 |
| ping4 | 4 | X3c/X3 | 1.0950 [0.9217, 1.1710] · within floor | 12/12 |
| ping4 | 8 | X2/P | 1.0104 [0.9979, 1.1055] · within floor | 12/12 |
| ping4 | 8 | X5/K | 0.9511 [0.7859, 1.2482] · within floor | 12/12 |
| ping4 | 8 | X3/X2 | 1.0150 [0.9837, 1.0295] · within floor | 12/12 |
| ping4 | 8 | X3c/X2 | 1.0649 [0.9687, 1.1793] · within floor | 12/12 |
| ping4 | 8 | X3c/X3 | 1.0491 [0.9576, 1.1564] · within floor | 12/12 |
| yield | 1 | X2/P | 0.9872 [0.9744, 1.0000] · within floor | 10/10 |
| yield | 1 | X5/K | 1.0000 [1.0000, 1.0128] · within floor | 10/10 |
| yield | 1 | X3/X2 | 1.0390 [1.0256, 1.0526] · slower | 10/10 |
| yield | 1 | X3c/X2 | 1.0390 [1.0256, 1.0526] · slower | 10/10 |
| yield | 1 | X3c/X3 | 1.0000 [0.9877, 1.0000] · within floor | 10/10 |
| timerlat | 4 | X2/P | 1.0190 [0.9883, 1.0361] · within floor | 10/10 |
| timerlat | 4 | X5/K | 0.9701 [0.9684, 0.9773] · faster | 10/10 |
| timerlat | 4 | X3/X2 | 0.9805 [0.9598, 1.0138] · within floor | 10/10 |
| timerlat | 4 | X3c/X2 | 0.9811 [0.9600, 1.0054] · within floor | 10/10 |
| timerlat | 4 | X3c/X3 | 1.0006 [0.9743, 1.0247] · within floor | 10/10 |
| timerlat | 8 | X2/P | 0.9935 [0.9731, 1.0072] · within floor | 10/10 |
| timerlat | 8 | X5/K | 0.9755 [0.9691, 0.9885] · faster | 10/10 |
| timerlat | 8 | X3/X2 | 1.0058 [0.9965, 1.0228] · within floor | 10/10 |
| timerlat | 8 | X3c/X2 | 1.0088 [1.0031, 1.0240] · within floor | 10/10 |
| timerlat | 8 | X3c/X3 | 1.0030 [0.9984, 1.0112] · within floor | 10/10 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| foreign17 | 4 | K | 2317940.00, 5470839.50, —, 5517021.50 | 1187060.49 | 0.918824 | 0.002549 | 10 ok |
| foreign17 | 4 | K2 | 2365957.50, 5484352.50, —, 5518113.00 | 1186849.61 | 0.922451 | 0.003039 | 10 ok |
| foreign17 | 4 | P | 1877514.00, 3949387.50, —, 4148046.50 | 765442.94 | 0.850392 | 0.002010 | 10 ok |
| foreign17 | 4 | X2 | 1814569.00, 3948740.00, —, 4297726.50 | 763483.19 | 0.842549 | 0.002010 | 10 ok |
| foreign17 | 4 | X3 | 367958.50, 1210769.00, —, 1433042.50 | 227353.78 | 0.918439 | 0.000446 | 10 ok |
| foreign17 | 4 | X3c | 392380.00, 1194587.00, —, 1410155.50 | 234389.38 | 0.886524 | 0.000446 | 10 ok |
| foreign17 | 4 | X5 | 319908.50, 1227515.50, —, 1473510.00 | 204849.33 | 0.930490 | 0.000458 | 10 ok |
| foreign17 | 8 | K | 2221644.00, 5154554.50, —, 5261952.50 | 1916430.59 | 0.970980 | 0.003072 | 10 ok |
| foreign17 | 8 | K2 | 2260535.00, 5183300.50, —, 5282820.00 | 1916463.59 | 0.965098 | 0.003529 | 10 ok |
| foreign17 | 8 | P | 1122900.00, 2979353.50, —, 3509572.50 | 1297095.98 | 0.939804 | 0.002304 | 10 ok |
| foreign17 | 8 | X2 | 1106454.00, 2981487.50, —, 3493768.00 | 1300629.07 | 0.938186 | 0.002451 | 10 ok |
| foreign17 | 8 | X3 | 241839.50, 693153.00, —, 881775.50 | 281442.25 | 0.940723 | 0.000535 | 10 ok |
| foreign17 | 8 | X3c | 263261.00, 933993.50, —, 1106179.00 | 297458.97 | 0.913915 | 0.000463 | 10 ok |
| foreign17 | 8 | X5 | 242848.50, 419413.00, —, 587294.50 | 182981.45 | 0.918504 | 0.000266 | 10 ok |
| foreign17-p10 | 4 | K | 261647.50, 581284.00, —, 598486.50 | 135554.34 | 0.926955 | 0.000210 | 10 ok |
| foreign17-p10 | 4 | K2 | 250719.50, 581205.00, —, 598507.50 | 133279.46 | 0.924664 | 0.000231 | 10 ok |
| foreign17-p10 | 4 | P | 190809.50, 408634.00, —, 547061.00 | 93501.70 | 0.932103 | 0.000154 | 10 ok |
| foreign17-p10 | 4 | X2 | 185884.00, 396663.50, —, 523884.50 | 89276.42 | 0.930456 | 0.000239 | 10 ok |
| foreign17-p10 | 4 | X3 | 215573.50, 388031.00, —, 445029.50 | 97422.09 | 0.936829 | 0.000176 | 10 ok |
| foreign17-p10 | 4 | X3c | 173417.50, 320847.00, —, 388321.50 | 73733.89 | 0.900441 | 0.000119 | 10 ok |
| foreign17-p10 | 4 | X5 | 187480.50, 378766.00, —, 393261.00 | 92979.19 | 0.905426 | 0.000154 | 10 ok |
| foreign17-p10 | 8 | K | 205918.50, 509487.00, —, 568979.50 | 219745.58 | 0.904077 | 0.000327 | 10 ok |
| foreign17-p10 | 8 | K2 | 207556.50, 507276.00, —, 563616.50 | 219825.80 | 0.913783 | 0.000270 | 10 ok |
| foreign17-p10 | 8 | P | 132076.00, 311152.50, —, 356681.50 | 145050.80 | 0.914932 | 0.000277 | 10 ok |
| foreign17-p10 | 8 | X2 | 132042.50, 311652.00, —, 356678.50 | 145302.95 | 0.923269 | 0.000221 | 10 ok |
| foreign17-p10 | 8 | X3 | 165536.50, 360547.00, —, 384251.50 | 158320.34 | 0.890686 | 0.000202 | 10 ok |
| foreign17-p10 | 8 | X3c | 84008.50, 183261.00, —, 236905.50 | 90122.92 | 0.902987 | 0.000109 | 10 ok |
| foreign17-p10 | 8 | X5 | 159497.50, 352267.50, —, 382604.00 | 149618.06 | 0.865098 | 0.000223 | 10 ok |
| foreign17-p30 | 4 | K | 662390.50, 1646878.00, —, 1673651.00 | 361507.97 | 0.944828 | 0.000833 | 10 ok |
| foreign17-p30 | 4 | K2 | 644548.50, 1631146.50, —, 1671021.00 | 361270.51 | 0.954020 | 0.000833 | 10 ok |
| foreign17-p30 | 4 | P | 551851.00, 1230856.00, —, 1492171.50 | 246808.92 | 0.914393 | 0.000478 | 10 ok |
| foreign17-p30 | 4 | X2 | 549154.50, 1228114.50, —, 1479938.50 | 246681.07 | 0.919724 | 0.000460 | 10 ok |
| foreign17-p30 | 4 | X3 | 247891.00, 509630.00, —, 655143.50 | 108131.87 | 0.932990 | 0.000196 | 10 ok |
| foreign17-p30 | 4 | X3c | 263205.00, 552062.00, —, 659963.00 | 108897.11 | 0.920221 | 0.000240 | 10 ok |
| foreign17-p30 | 4 | X5 | 242600.50, 474027.00, —, 616033.00 | 101296.12 | 0.925155 | 0.000163 | 10 ok |
| foreign17-p30 | 8 | K | 523309.50, 1348565.50, —, 1574354.00 | 582048.25 | 0.972463 | 0.001011 | 10 ok |
| foreign17-p30 | 8 | K2 | 528091.50, 1364076.00, —, 1582880.00 | 581967.39 | 0.975110 | 0.001103 | 10 ok |
| foreign17-p30 | 8 | P | 336433.00, 887350.00, —, 1066568.50 | 402500.78 | 0.943338 | 0.000779 | 10 ok |
| foreign17-p30 | 8 | X2 | 328955.50, 887340.00, —, 1072292.00 | 402721.59 | 0.946603 | 0.000824 | 10 ok |
| foreign17-p30 | 8 | X3 | 193833.50, 365690.00, —, 418775.50 | 168638.48 | 0.930907 | 0.000194 | 10 ok |
| foreign17-p30 | 8 | X3c | 164791.00, 408796.00, —, 516354.50 | 157934.13 | 0.921857 | 0.000225 | 10 ok |
| foreign17-p30 | 8 | X5 | 159439.00, 304208.00, —, 355212.00 | 142008.29 | 0.922166 | 0.000198 | 10 ok |
| foreign1 | 2 | K | 271913.00, 2986989.50, —, 3004960.50 | 3003848.33 | 1.004167 | 0.009167 | 10 ok |
| foreign1 | 2 | K2 | 177708.00, 2914906.00, —, 2918794.50 | 3020375.00 | 1.004167 | 0.007917 | 10 ok |
| foreign1 | 2 | P | 249378.00, 2978581.50, —, 2993797.00 | 3020422.50 | 1.004167 | 0.009583 | 10 ok |
| foreign1 | 2 | X2 | 204791.50, 2956988.00, —, 2959040.50 | 3020355.00 | 1.003750 | 0.007500 | 10 ok |
| foreign1 | 2 | X3 | 99621.00, 192206.50, —, 294074.50 | 209011.63 | 1.000467 | 0.000544 | 10 ok |
| foreign1 | 2 | X3c | 99646.50, 194121.50, —, 299939.50 | 208994.80 | 1.000600 | 0.000700 | 10 ok |
| foreign1 | 2 | X5 | 99454.50, 193293.50, —, 296379.00 | 209054.67 | 1.000467 | 0.000533 | 10 ok |
| foreign1 | 4 | K | 68721.00, 2885271.00, —, 2890895.50 | 3020411.25 | 1.002708 | 0.007292 | 10 ok |
| foreign1 | 4 | K2 | 75675.50, 2886667.50, —, 2899265.00 | 3020271.46 | 1.003125 | 0.007500 | 10 ok |
| foreign1 | 4 | P | 87208.50, 2826377.50, —, 2834733.00 | 3020283.33 | 1.002708 | 0.006875 | 10 ok |
| foreign1 | 4 | X2 | 114946.50, 2717456.50, —, 2719302.00 | 3020296.67 | 1.002917 | 0.007083 | 10 ok |
| foreign1 | 4 | X3 | 41711.50, 156550.00, —, 201113.00 | 214651.84 | 0.999966 | 0.000509 | 10 ok |
| foreign1 | 4 | X3c | 39658.00, 149952.00, —, 201023.50 | 213956.63 | 1.000052 | 0.000533 | 10 ok |
| foreign1 | 4 | X5 | 38653.50, 156422.50, —, 200955.50 | 213323.87 | 1.000087 | 0.000430 | 10 ok |
| foreign1 | 8 | K | 61901.50, 2625180.50, —, 2639606.50 | 3013132.38 | 1.001786 | 0.005357 | 10 ok |
| foreign1 | 8 | K2 | 64686.00, 2613124.50, —, 2628455.50 | 3031942.86 | 1.001667 | 0.004881 | 10 ok |
| foreign1 | 8 | P | 70897.00, 2631987.50, —, 2656593.50 | 3032209.29 | 1.002381 | 0.004762 | 10 ok |
| foreign1 | 8 | X2 | 86841.50, 2469317.50, —, 2480742.50 | 3022732.50 | 1.001548 | 0.004643 | 10 ok |
| foreign1 | 8 | X3 | 20353.50, 115591.50, —, 192198.50 | 265917.64 | 0.999259 | 0.000487 | 10 ok |
| foreign1 | 8 | X3c | 20403.50, 114629.00, —, 190038.50 | 265116.44 | 0.999506 | 0.000456 | 10 ok |
| foreign1 | 8 | X5 | 20741.50, 114754.00, —, 191353.00 | 267701.56 | 0.999484 | 0.000530 | 10 ok |
| foreign17-1pw | 4 | K | 2475049.00, 5501674.50, —, 5521008.00 | 1186772.75 | 0.901569 | 0.002549 | 10 ok |
| foreign17-1pw | 4 | K2 | 2481642.50, 5500394.50, —, 5521061.00 | 1186977.55 | 0.887843 | 0.002843 | 10 ok |
| foreign17-1pw | 4 | P | 2424004.00, 5477981.50, —, 5513080.50 | 1186937.65 | 0.910392 | 0.002549 | 10 ok |
| foreign17-1pw | 4 | X2 | 2516352.50, 5501332.50, —, 5513932.50 | 1186992.06 | 0.922647 | 0.002843 | 10 ok |
| foreign17-1pw | 4 | X3 | 449979.00, 894663.50, —, 926478.00 | 210564.74 | 0.992598 | 0.000474 | 10 ok |
| foreign17-1pw | 4 | X3c | 446461.00, 894355.50, —, 931599.50 | 209492.79 | 0.995588 | 0.000408 | 10 ok |
| foreign17-1pw | 4 | X5 | 449726.50, 894969.00, —, 934651.50 | 210530.87 | 0.990196 | 0.000441 | 10 ok |
| foreign17-1pw | 8 | K | 2099422.00, 5136186.50, —, 5263284.00 | 1916443.40 | 0.973203 | 0.003399 | 10 ok |
| foreign17-1pw | 8 | K2 | 2170118.00, 5116546.00, —, 5238770.50 | 1916387.97 | 0.966797 | 0.002680 | 10 ok |
| foreign17-1pw | 8 | P | 2192266.50, 5111548.00, —, 5266567.50 | 1916438.69 | 0.975621 | 0.003072 | 10 ok |
| foreign17-1pw | 8 | X2 | 2009642.50, 4973546.50, —, 5190101.50 | 1916472.09 | 0.981503 | 0.002810 | 10 ok |
| foreign17-1pw | 8 | X3 | 241777.50, 467205.50, —, 496975.00 | 215432.61 | 0.940201 | 0.000331 | 10 ok |
| foreign17-1pw | 8 | X3c | 246726.00, 466125.50, —, 497891.50 | 216688.29 | 0.948895 | 0.000298 | 10 ok |
| foreign17-1pw | 8 | X5 | 243935.00, 468392.00, —, 499354.00 | 215487.74 | 0.938531 | 0.000392 | 10 ok |
| offload-burst | 4 | K | 1461.50, 2999891.00, —, 5974453.00 | 2026098.67 | 3.123333 | 0.001000 | 10 ok |
| offload-burst | 4 | K2 | 1457.00, 2999918.50, —, 5971504.50 | 2024934.67 | 3.150000 | 0.000667 | 10 ok |
| offload-burst | 4 | P | 1425.00, 2999899.50, —, 5976825.50 | 2026192.67 | 3.156333 | 0.000667 | 10 ok |
| offload-burst | 4 | X2 | 1432.50, 2999915.00, —, 3001354.50 | 2015791.67 | 2.644667 | 0.001667 | 10 ok |
| offload-burst | 4 | X3 | 1487.00, 3001155.00, —, 3001863.50 | 2020825.67 | 2.763000 | 0.002000 | 10 ok |
| offload-burst | 4 | X3c | 1495.50, 3001151.00, —, 3002144.00 | 2021123.67 | 2.730667 | 0.001333 | 10 ok |
| offload-burst | 4 | X5 | 1482.50, 3001115.50, —, 5971656.50 | 2029243.00 | 3.213333 | 0.000667 | 10 ok |
| offload-burst | 8 | K | 1462.00, 3000244.50, —, 5966110.00 | 4022005.00 | 3.557667 | 0.001667 | 10 ok |
| offload-burst | 8 | K2 | 1460.50, 3000067.00, —, 5965280.00 | 4019775.00 | 3.550667 | 0.001333 | 10 ok |
| offload-burst | 8 | P | 1473.00, 3000180.50, —, 5962254.00 | 4015218.67 | 3.554000 | 0.003000 | 10 ok |
| offload-burst | 8 | X2 | 1446.50, 3000631.00, —, 3002054.50 | 4015649.67 | 3.060000 | 0.002333 | 10 ok |
| offload-burst | 8 | X3 | 1530.00, 3001102.00, —, 3002225.00 | 4021120.00 | 3.121000 | 0.002000 | 10 ok |
| offload-burst | 8 | X3c | 1488.50, 3001152.00, —, 4472066.00 | 4022716.00 | 3.129000 | 0.001000 | 10 ok |
| offload-burst | 8 | X5 | 1504.50, 3001158.50, —, 3002549.00 | 4032059.67 | 3.613000 | 0.002667 | 10 ok |
| codec-stream-20k-10 | 2 | K | 27317.00, 29952.00, 31655.50, 125026.50 | 56614.30 | 4.064183 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 2 | K2 | 27302.50, 29893.50, 31593.50, 61843.50 | 56035.83 | 4.108350 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 2 | P | 27135.00, 29011.00, 31224.00, 51313.00 | 57286.48 | 4.333950 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 2 | X2 | 21089.50, 26981.50, 28089.50, 49969.50 | 48309.48 | 2.513117 | 0.000017 | 10 ok |
| codec-stream-20k-10 | 2 | X3 | 21257.50, 22713.00, 28529.00, 170218.00 | 48422.45 | 3.000233 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 2 | X3c | 21363.50, 26953.50, 28577.50, 35501.50 | 48349.80 | 3.001850 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 2 | X5 | 27308.50, 28795.50, 31030.00, 47904.50 | 50919.53 | 4.398783 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | K | 27022.00, 29829.00, 31772.00, 190922.00 | 56932.48 | 4.125450 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 4 | K2 | 27256.50, 29737.50, 31859.50, 52815.50 | 58551.47 | 4.147317 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | P | 26982.00, 28793.50, 31247.00, 173692.00 | 58332.98 | 4.181233 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X2 | 21233.50, 22537.50, 28436.50, 53360.00 | 48264.67 | 2.509100 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X3 | 21234.00, 22774.50, 29161.00, 45556.00 | 48473.28 | 2.999950 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 4 | X3c | 21230.00, 22477.00, 27771.50, 36745.50 | 48358.02 | 2.996550 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 4 | X5 | 27263.00, 28883.50, 31430.50, 47615.50 | 53809.48 | 4.305767 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | K | 27172.50, 29756.50, 32682.50, 60294.00 | 56568.87 | 4.085967 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | K2 | 26948.00, 29842.50, 31654.50, 44281.50 | 58670.07 | 4.014750 | 0.000083 | 10 ok |
| codec-stream-20k-10 | 8 | P | 27208.00, 28934.50, 31015.50, 99704.00 | 55898.55 | 4.444567 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | X2 | 21034.00, 22464.50, 29287.00, 41708.50 | 48267.57 | 2.515583 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 8 | X3 | 21230.50, 25436.00, 28811.00, 48846.50 | 48464.05 | 3.000467 | 0.000033 | 10 ok |
| codec-stream-20k-10 | 8 | X3c | 20978.00, 22332.00, 28372.00, 46676.50 | 48288.57 | 2.999400 | 0.000000 | 10 ok |
| codec-stream-20k-10 | 8 | X5 | 27181.50, 28785.00, 31291.00, 56447.00 | 55457.37 | 4.285000 | 0.000017 | 10 ok |
| codec-stream-2k-1 | 2 | K | 11876.00, 13804.00, 17310.50, 26523.50 | 43712.50 | 4.000500 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | K2 | 11824.50, 14253.00, 21585.00, 32477.50 | 43705.50 | 4.001167 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | P | 11886.50, 13965.00, 17383.50, 26128.50 | 45347.50 | 4.000500 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | X2 | 10055.00, 11957.50, 20494.00, 28163.00 | 26740.83 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | X3 | 10059.50, 11967.00, 16816.00, 25154.50 | 26655.83 | 3.000833 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | X3c | 10054.50, 11804.50, 14960.50, 26440.00 | 26750.83 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 2 | X5 | 11949.50, 14199.00, 19632.50, 36657.00 | 45707.50 | 4.001000 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | K | 11886.00, 14618.50, 25449.00, 34347.00 | 43761.50 | 4.002333 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | K2 | 11929.00, 14426.50, 20339.00, 39220.00 | 43675.00 | 4.001500 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | P | 11881.00, 14415.00, 19584.00, 29970.00 | 45323.50 | 4.001500 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | X2 | 10029.50, 12193.50, 16153.00, 21898.00 | 26500.00 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | X3 | 10095.00, 12010.00, 15429.50, 23063.50 | 26555.67 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | X3c | 10025.00, 12459.00, 16052.00, 27676.00 | 26604.00 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 4 | X5 | 12014.00, 14616.50, 21254.50, 36567.50 | 46092.00 | 4.001167 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | K | 11896.00, 14906.50, 20722.00, 30225.00 | 43878.17 | 4.001667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | K2 | 11837.00, 14993.00, 20741.50, 31388.00 | 43729.17 | 4.001667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | P | 11777.00, 14043.50, 17774.00, 27239.00 | 45335.83 | 4.001000 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | X2 | 10111.00, 12108.50, 19568.50, 26258.00 | 26803.33 | 3.000833 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | X3 | 10112.00, 12892.00, 19443.50, 29342.00 | 26666.17 | 3.000667 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | X3c | 10129.00, 12501.00, 17622.00, 25580.00 | 26667.83 | 3.001000 | 0.000000 | 12 ok |
| codec-stream-2k-1 | 8 | X5 | 11939.00, 14369.00, 19616.50, 27593.00 | 45847.00 | 4.001333 | 0.000000 | 12 ok |
| global-transfer | 4 | K | —, —, —, — | 8587.02 | 0.034790 | 0.000000 | 10 ok |
| global-transfer | 4 | K2 | —, —, —, — | 8633.76 | 0.037125 | 0.000000 | 10 ok |
| global-transfer | 4 | P | —, —, —, — | 8027.16 | 0.032761 | 0.000000 | 10 ok |
| global-transfer | 4 | X2 | —, —, —, — | 8034.18 | 0.034134 | 0.000000 | 10 ok |
| global-transfer | 4 | X3 | —, —, —, — | 7970.44 | 0.034027 | 0.000015 | 10 ok |
| global-transfer | 4 | X3c | —, —, —, — | 8015.75 | 0.033447 | 0.000000 | 10 ok |
| global-transfer | 4 | X5 | —, —, —, — | 8564.24 | 0.033417 | 0.000000 | 10 ok |
| fan-out | 4 | K | —, —, —, — | 7905.30 | 0.030411 | 0.000000 | 10 ok |
| fan-out | 4 | K2 | —, —, —, — | 7932.34 | 0.028397 | 0.000015 | 10 ok |
| fan-out | 4 | P | —, —, —, — | 7348.28 | 0.027023 | 0.000031 | 10 ok |
| fan-out | 4 | X2 | —, —, —, — | 7385.18 | 0.027710 | 0.000015 | 10 ok |
| fan-out | 4 | X3 | —, —, —, — | 7377.70 | 0.029785 | 0.000000 | 10 ok |
| fan-out | 4 | X3c | —, —, —, — | 7468.77 | 0.026535 | 0.000015 | 10 ok |
| fan-out | 4 | X5 | —, —, —, — | 7922.76 | 0.030350 | 0.000015 | 10 ok |
| ping4 | 4 | K | —, —, —, — | 319.81 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | K2 | —, —, —, — | 309.56 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | P | —, —, —, — | 310.79 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X2 | —, —, —, — | 305.30 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X3 | —, —, —, — | 316.23 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X3c | —, —, —, — | 346.56 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X5 | —, —, —, — | 374.85 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K | —, —, —, — | 360.41 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K2 | —, —, —, — | 360.44 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | P | —, —, —, — | 317.12 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X2 | —, —, —, — | 320.87 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X3 | —, —, —, — | 325.64 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X3c | —, —, —, — | 341.77 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X5 | —, —, —, — | 343.32 | 0.000000 | 0.000001 | 12 ok |
| yield | 1 | K | —, —, —, — | 62.60 | 0.000080 | 0.000000 | 10 ok |
| yield | 1 | K2 | —, —, —, — | 63.18 | 0.000088 | 0.000000 | 10 ok |
| yield | 1 | P | —, —, —, — | 62.73 | 0.000080 | 0.000000 | 10 ok |
| yield | 1 | X2 | —, —, —, — | 62.37 | 0.000088 | 0.000000 | 10 ok |
| yield | 1 | X3 | —, —, —, — | 64.32 | 0.000084 | 0.000000 | 10 ok |
| yield | 1 | X3c | —, —, —, — | 64.08 | 0.000084 | 0.000000 | 10 ok |
| yield | 1 | X5 | —, —, —, — | 63.02 | 0.000092 | 0.000000 | 10 ok |
| timerlat | 4 | K | 1912837.00, 3200898.50, —, 3209015.00 | 12198710.83 | 0.000000 | 0.025000 | 10 ok |
| timerlat | 4 | K2 | 1942253.50, 3201158.50, —, 3206615.50 | 12193487.50 | 0.000000 | 0.027500 | 10 ok |
| timerlat | 4 | P | 1884420.50, 3138396.00, —, 3207252.50 | 12202190.00 | 0.000000 | 0.026667 | 10 ok |
| timerlat | 4 | X2 | 1873050.00, 3198090.00, —, 3206534.00 | 12197200.83 | 0.000000 | 0.033333 | 10 ok |
| timerlat | 4 | X3 | 1880232.00, 3135740.50, —, 3186367.50 | 12230386.67 | 0.000000 | 0.027500 | 10 ok |
| timerlat | 4 | X3c | 2035179.50, 3137747.00, —, 3173526.50 | 12295974.17 | 0.000000 | 0.030833 | 10 ok |
| timerlat | 4 | X5 | 1920571.00, 3105170.50, —, 3115679.50 | 12188234.17 | 0.000000 | 0.029167 | 10 ok |
| timerlat | 8 | K | 1364132.50, 3176559.00, —, 3181973.00 | 21528648.33 | 0.000000 | 0.043333 | 10 ok |
| timerlat | 8 | K2 | 1350872.50, 3171133.50, —, 3186395.00 | 21469323.33 | 0.000000 | 0.035000 | 10 ok |
| timerlat | 8 | P | 1346640.50, 3182966.00, —, 3205961.50 | 21460894.17 | 0.000000 | 0.039167 | 10 ok |
| timerlat | 8 | X2 | 1333392.50, 3162188.50, —, 3176964.00 | 21461808.33 | 0.000000 | 0.036667 | 10 ok |
| timerlat | 8 | X3 | 1322441.50, 3180443.50, —, 3201846.00 | 21473902.50 | 0.000000 | 0.036667 | 10 ok |
| timerlat | 8 | X3c | 1447731.50, 3190068.00, —, 3206784.00 | 21468528.33 | 0.000000 | 0.039167 | 10 ok |
| timerlat | 8 | X5 | 1305597.50, 3098829.50, —, 3110146.00 | 21467162.50 | 0.000000 | 0.041667 | 10 ok |
