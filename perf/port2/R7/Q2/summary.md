# R7-Q2 — Revised global queue pacing

26 case and worker cells, 9 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. Unless a cell specifies its block count, the runner adds 6 blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

t1/X3c compares the revised mirror-first pacing and global-queue occupancy path with X3c. t1-noc/t1 removes the busy share. t2-noc/S2 adds per-pass pacing to the same deadline-capped scheduler. t2/t2-noc adds the busy share on that base.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| t1/X3c | 1 | 10 | 13 | 2 |
| t1-noc/t1 | 3 | 3 | 18 | 2 |
| t2-noc/S2 | 14 | 1 | 9 | 2 |
| t2/t2-noc | 3 | 3 | 18 | 2 |

Largest floor-clearing effects by direction

- `foreign1` on 2 workers, t2-noc/S2 0.0677 [0.0676, 0.0678] · faster.
- `foreign1` on 8 workers, t2-noc/S2 0.0726 [0.0721, 0.0734] · faster.
- `foreign17-1pw` on 8 workers, t2-noc/S2 0.1104 [0.1101, 0.1107] · faster.
- `foreign17` on 8 workers, t2-noc/S2 0.1520 [0.1517, 0.1523] · faster.
- `foreign17-1pw` on 4 workers, t2-noc/S2 0.1731 [0.1729, 0.1735] · faster.
- `foreign17` on 4 workers, t2-noc/S2 0.2283 [0.2230, 0.2286] · faster.
- `foreign17` on 2 workers, t1/X3c 1.5898 [1.4577, 1.5952] · slower.
- `foreign17-p10-j` on 2 workers, t1/X3c 1.4072 [1.3941, 1.4256] · slower.
- `foreign17-p10-j` on 4 workers, t1-noc/t1 1.2823 [1.2768, 1.2868] · slower.
- `foreign17-p30` on 4 workers, t1-noc/t1 1.2702 [1.1429, 1.4491] · slower.
- `foreign17-p10-j` on 8 workers, t1-noc/t1 1.2598 [1.2557, 1.2634] · slower.
- `foreign17` on 4 workers, t1/X3c 1.2126 [1.0517, 1.3080] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| foreign17 | 2 | 0.9999 [0.9997, 1.0002] | 1.00% | 12/12 | — |
| foreign17 | 4 | 1.0001 [1.0000, 1.0002] | 1.00% | 12/12 | — |
| foreign17 | 8 | 0.9999 [0.9998, 1.0001] | 1.00% | 12/12 | — |
| foreign17-j | 2 | 0.9967 [0.9950, 0.9993] | 1.00% | 12/12 | — |
| foreign17-j | 4 | 1.0020 [0.9973, 1.0045] | 1.00% | 12/12 | — |
| foreign17-j | 8 | 0.9989 [0.9943, 1.0041] | 1.08% | 12/12 | — |
| foreign17-p10-j | 2 | 0.9988 [0.9977, 0.9997] | 1.00% | 12/12 | — |
| foreign17-p10-j | 4 | 1.0000 [0.9981, 1.0017] | 1.00% | 12/12 | — |
| foreign17-p10-j | 8 | 1.0007 [0.9996, 1.0017] | 1.00% | 12/12 | — |
| foreign17-p30 | 4 | 1.0001 [0.9993, 1.0004] | 1.00% | 12/12 | — |
| foreign17-p30 | 8 | 0.9999 [0.9995, 1.0006] | 1.00% | 12/12 | — |
| foreign1 | 2 | 1.0016 [0.9993, 1.0033] | 1.00% | 12/12 | — |
| foreign1 | 8 | 1.0000 [0.9979, 1.0010] | 1.00% | 12/12 | — |
| foreign17-1pw | 4 | 1.0000 [0.9999, 1.0001] | 1.00% | 12/12 | — |
| foreign17-1pw | 8 | 1.0000 [0.9998, 1.0005] | 1.00% | 12/12 | — |
| skewed | 2 | 1.0155 [0.9927, 1.0475] | 5.36% | 12/12 | — |
| skewed | 4 | 1.0069 [0.9766, 1.0263] | 3.11% | 12/12 | — |
| skewed | 8 | 1.0028 [0.9841, 1.0314] | 4.13% | 12/12 | — |
| spawn | 2 | 1.0002 [0.9825, 1.0267] | 4.67% | 12/12 | — |
| spawn | 8 | 0.9987 [0.9801, 1.0252] | 5.09% | 12/12 | — |
| codec-stream-20k-10 | 2 | 1.0058 [0.9874, 1.0154] | 3.21% | 12/12 | — |
| codec-stream-20k-10 | 8 | 1.0209 [1.0077, 1.0255] · shifted | 4.05% | 12/12 | — |
| fan-out | 4 | 1.0136 [0.9887, 1.0347] | 3.28% | 12/12 | — |
| global-transfer | 4 | 1.0156 [0.9631, 1.0476] | 12.06% | 18/18 | initial K/K2 noise estimate exceeds 10% |
| yield | 1 | 0.9850 [0.9827, 0.9926] · shifted | 1.89% | 12/12 | — |
| self_wake_1 | 1 | 0.9964 [0.9960, 0.9984] | 1.00% | 12/12 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| foreign17 | 2 | K | ns/op | 316773.43 [316712.49, 316845.23] | 1.0000 [1.0000, 1.0000] · within floor | 1.4003 [1.0607, 1.4021] · slower |
| foreign17 | 2 | K2 | ns/op | 316736.96 [316703.91, 316854.16] | 0.9999 [0.9997, 1.0002] · within floor | 1.4001 [1.0605, 1.4019] · slower |
| foreign17 | 2 | P | ns/op | 226224.10 [225519.30, 298664.09] | 0.7142 [0.7132, 0.9428] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 2 | X3c | ns/op | 75862.72 [75582.90, 76651.88] | 0.2395 [0.2388, 0.2411] · faster | 0.3353 [0.2538, 0.3373] · faster |
| foreign17 | 2 | t1-noc | ns/op | 120622.02 [120485.38, 120798.56] | 0.3808 [0.3805, 0.3812] · faster | 0.5332 [0.4037, 0.5345] · faster |
| foreign17 | 2 | t1 | ns/op | 120606.71 [100833.55, 120951.51] | 0.3807 [0.3494, 0.3812] · faster | 0.5331 [0.4039, 0.5339] · faster |
| foreign17 | 2 | S2 | ns/op | 316903.93 [316834.44, 316996.48] | 1.0004 [1.0003, 1.0006] · within floor | 1.4008 [1.0611, 1.4026] · slower |
| foreign17 | 2 | t2-noc | ns/op | 127207.51 [126366.50, 127758.59] | 0.4016 [0.4004, 0.4026] · faster | 0.5623 [0.4257, 0.5642] · faster |
| foreign17 | 2 | t2 | ns/op | 128756.27 [90451.54, 129218.95] | 0.4065 [0.2863, 0.4075] · faster | 0.5692 [0.3461, 0.5710] · faster |
| foreign17 | 4 | K | ns/op | 295487.51 [295449.36, 295534.51] | 1.0000 [1.0000, 1.0000] · within floor | 1.5252 [1.4993, 1.5455] · slower |
| foreign17 | 4 | K2 | ns/op | 295514.69 [295452.69, 295591.83] | 1.0001 [1.0000, 1.0002] · within floor | 1.5253 [1.4995, 1.5456] · slower |
| foreign17 | 4 | P | ns/op | 193739.72 [190114.02, 197642.68] | 0.6557 [0.6471, 0.6670] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 4 | X3c | ns/op | 59071.02 [53392.24, 67336.07] | 0.1999 [0.1853, 0.2155] · faster | 0.3049 [0.2840, 0.3246] · faster |
| foreign17 | 4 | t1-noc | ns/op | 72207.13 [72001.61, 72392.23] | 0.2444 [0.2441, 0.2446] · faster | 0.3727 [0.3664, 0.3777] · faster |
| foreign17 | 4 | t1 | ns/op | 71631.28 [65195.41, 71803.40] | 0.2424 [0.2227, 0.2428] · faster | 0.3697 [0.3388, 0.3750] · faster |
| foreign17 | 4 | S2 | ns/op | 295659.95 [295578.95, 295692.63] | 1.0006 [1.0004, 1.0007] · within floor | 1.5261 [1.5002, 1.5464] · slower |
| foreign17 | 4 | t2-noc | ns/op | 67504.12 [60609.01, 67664.34] | 0.2285 [0.2231, 0.2287] · faster | 0.3484 [0.3367, 0.3532] · faster |
| foreign17 | 4 | t2 | ns/op | 69419.59 [60299.99, 69526.08] | 0.2349 [0.2341, 0.2352] · faster | 0.3583 [0.3516, 0.3632] · faster |
| foreign17 | 8 | K | ns/op | 239206.74 [239040.15, 239301.36] | 1.0000 [1.0000, 1.0000] · within floor | 1.4770 [1.4687, 1.4843] · slower |
| foreign17 | 8 | K2 | ns/op | 239192.23 [239037.42, 239205.21] | 0.9999 [0.9998, 1.0001] · within floor | 1.4769 [1.4686, 1.4841] · slower |
| foreign17 | 8 | P | ns/op | 161950.27 [159809.19, 163354.57] | 0.6770 [0.6737, 0.6809] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 8 | X3c | ns/op | 38453.59 [36778.20, 43868.70] | 0.1608 [0.1540, 0.1828] · faster | 0.2374 [0.2267, 0.2699] · faster |
| foreign17 | 8 | t1-noc | ns/op | 38632.48 [38542.69, 38689.16] | 0.1615 [0.1613, 0.1616] · faster | 0.2385 [0.2372, 0.2397] · faster |
| foreign17 | 8 | t1 | ns/op | 40192.09 [40073.94, 40264.14] | 0.1680 [0.1678, 0.1681] · faster | 0.2482 [0.2466, 0.2494] · faster |
| foreign17 | 8 | S2 | ns/op | 239286.11 [239101.26, 239305.23] | 1.0003 [0.9999, 1.0005] · within floor | 1.4775 [1.4692, 1.4847] · slower |
| foreign17 | 8 | t2-noc | ns/op | 36366.58 [36266.61, 36458.12] | 0.1520 [0.1517, 0.1524] · faster | 0.2246 [0.2231, 0.2260] · faster |
| foreign17 | 8 | t2 | ns/op | 37795.37 [37690.06, 37910.82] | 0.1580 [0.1578, 0.1584] · faster | 0.2334 [0.2322, 0.2348] · faster |
| foreign17-j | 2 | K | ns/op | 385473.75 [383903.67, 386236.17] | 1.0000 [1.0000, 1.0000] · within floor | 1.1692 [1.1649, 1.1722] · slower |
| foreign17-j | 2 | K2 | ns/op | 384208.43 [383561.73, 385671.52] | 0.9967 [0.9950, 0.9993] · within floor | 1.1653 [1.1617, 1.1685] · slower |
| foreign17-j | 2 | P | ns/op | 329700.41 [328701.22, 331163.11] | 0.8553 [0.8532, 0.8585] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-j | 2 | X3c | ns/op | 184592.97 [184023.44, 185173.76] | 0.4789 [0.4775, 0.4804] · faster | 0.5599 [0.5578, 0.5615] · faster |
| foreign17-j | 2 | t1-noc | ns/op | 216918.17 [216548.30, 217091.71] | 0.5627 [0.5619, 0.5639] · faster | 0.6579 [0.6559, 0.6593] · faster |
| foreign17-j | 2 | t1 | ns/op | 216951.72 [191199.04, 217111.08] | 0.5628 [0.5619, 0.5640] · faster | 0.6580 [0.6559, 0.6593] · faster |
| foreign17-j | 2 | S2 | ns/op | 385879.57 [385048.80, 386465.93] | 1.0011 [0.9995, 1.0037] · within floor | 1.1704 [1.1671, 1.1728] · slower |
| foreign17-j | 2 | t2-noc | ns/op | 210743.08 [185958.92, 211247.37] | 0.5467 [0.4828, 0.5477] · faster | 0.6392 [0.5639, 0.6408] · faster |
| foreign17-j | 2 | t2 | ns/op | 210647.38 [184119.70, 211241.29] | 0.5465 [0.4794, 0.5482] · faster | 0.6389 [0.5611, 0.6409] · faster |
| foreign17-j | 4 | K | ns/op | 374949.72 [374021.05, 376065.67] | 1.0000 [1.0000, 1.0000] · within floor | 1.2527 [1.2418, 1.2582] · slower |
| foreign17-j | 4 | K2 | ns/op | 375712.07 [373138.89, 376663.39] | 1.0020 [0.9973, 1.0045] · within floor | 1.2553 [1.2413, 1.2612] · slower |
| foreign17-j | 4 | P | ns/op | 299311.29 [285535.71, 303028.67] | 0.7983 [0.7948, 0.8053] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-j | 4 | X3c | ns/op | 155615.25 [155259.37, 155908.60] | 0.4150 [0.4142, 0.4157] · faster | 0.5199 [0.5154, 0.5222] · faster |
| foreign17-j | 4 | t1-noc | ns/op | 165569.41 [160556.34, 165909.58] | 0.4416 [0.4406, 0.4424] · faster | 0.5532 [0.5480, 0.5559] · faster |
| foreign17-j | 4 | t1 | ns/op | 164993.79 [164831.24, 165128.10] | 0.4400 [0.4392, 0.4406] · faster | 0.5512 [0.5461, 0.5535] · faster |
| foreign17-j | 4 | S2 | ns/op | 375259.26 [374337.43, 375996.52] | 1.0008 [0.9980, 1.0030] · within floor | 1.2537 [1.2419, 1.2584] · slower |
| foreign17-j | 4 | t2-noc | ns/op | 160638.64 [160356.28, 160883.70] | 0.4284 [0.4274, 0.4291] · faster | 0.5367 [0.5319, 0.5386] · faster |
| foreign17-j | 4 | t2 | ns/op | 160088.71 [151940.20, 160204.70] | 0.4270 [0.4163, 0.4274] · faster | 0.5349 [0.5214, 0.5367] · faster |
| foreign17-j | 8 | K | ns/op | 328228.17 [326479.30, 329411.26] | 1.0000 [1.0000, 1.0000] · within floor | 1.2928 [1.2884, 1.2970] · slower |
| foreign17-j | 8 | K2 | ns/op | 327883.40 [327095.59, 329790.98] | 0.9989 [0.9943, 1.0041] · within floor | 1.2915 [1.2873, 1.2951] · slower |
| foreign17-j | 8 | P | ns/op | 253885.52 [252562.35, 254978.94] | 0.7735 [0.7710, 0.7762] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-j | 8 | X3c | ns/op | 130839.84 [130162.04, 131032.66] | 0.3986 [0.3969, 0.4000] · faster | 0.5153 [0.5139, 0.5166] · faster |
| foreign17-j | 8 | t1-noc | ns/op | 132078.53 [131812.12, 132201.24] | 0.4024 [0.4013, 0.4040] · faster | 0.5202 [0.5192, 0.5216] · faster |
| foreign17-j | 8 | t1 | ns/op | 133238.94 [133127.34, 133430.97] | 0.4059 [0.4048, 0.4076] · faster | 0.5248 [0.5240, 0.5263] · faster |
| foreign17-j | 8 | S2 | ns/op | 328569.10 [327518.91, 329402.76] | 1.0010 [0.9985, 1.0051] · within floor | 1.2942 [1.2927, 1.2977] · slower |
| foreign17-j | 8 | t2-noc | ns/op | 129303.41 [129001.45, 129462.80] | 0.3939 [0.3929, 0.3955] · faster | 0.5093 [0.5084, 0.5105] · faster |
| foreign17-j | 8 | t2 | ns/op | 131099.50 [130992.26, 131175.46] | 0.3994 [0.3984, 0.4010] · faster | 0.5164 [0.5157, 0.5176] · faster |
| foreign17-p10-j | 2 | K | ns/op | 42298.82 [42260.26, 42374.87] | 1.0000 [1.0000, 1.0000] · within floor | 1.0274 [1.0263, 1.0316] · slower |
| foreign17-p10-j | 2 | K2 | ns/op | 42247.30 [42181.09, 42335.71] | 0.9988 [0.9977, 0.9997] · within floor | 1.0261 [1.0248, 1.0304] · slower |
| foreign17-p10-j | 2 | P | ns/op | 41171.22 [37555.03, 41270.04] | 0.9733 [0.9693, 0.9743] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10-j | 2 | X3c | ns/op | 31974.75 [31106.47, 43454.33] | 0.7559 [0.7467, 0.7630] · faster | 0.7766 [0.7666, 0.7854] · faster |
| foreign17-p10-j | 2 | t1-noc | ns/op | 32456.38 [32412.61, 32764.51] | 0.7673 [0.7665, 0.7702] · faster | 0.7883 [0.7873, 0.7921] · faster |
| foreign17-p10-j | 2 | t1 | ns/op | 44994.68 [44896.87, 45074.11] | 1.0637 [1.0620, 1.0652] · slower | 1.0929 [1.0911, 1.0972] · slower |
| foreign17-p10-j | 2 | S2 | ns/op | 41844.77 [41769.71, 42185.67] | 0.9893 [0.9878, 0.9930] · within floor | 1.0164 [1.0146, 1.0214] · slower |
| foreign17-p10-j | 2 | t2-noc | ns/op | 45205.74 [33549.87, 45381.06] | 1.0687 [1.0677, 1.0717] · slower | 1.0980 [1.0966, 1.1035] · slower |
| foreign17-p10-j | 2 | t2 | ns/op | 45128.59 [44972.95, 45221.11] | 1.0669 [1.0650, 1.0686] · slower | 1.0961 [1.0938, 1.1000] · slower |
| foreign17-p10-j | 4 | K | ns/op | 40953.71 [40860.82, 41085.92] | 1.0000 [1.0000, 1.0000] · within floor | 1.2925 [1.2888, 1.2952] · slower |
| foreign17-p10-j | 4 | K2 | ns/op | 40953.14 [40879.49, 41016.07] | 1.0000 [0.9981, 1.0017] · within floor | 1.2925 [1.2890, 1.2953] · slower |
| foreign17-p10-j | 4 | P | ns/op | 31685.43 [31583.88, 31881.69] | 0.7737 [0.7721, 0.7759] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10-j | 4 | X3c | ns/op | 25448.14 [25359.72, 25556.39] | 0.6214 [0.6200, 0.6232] · faster | 0.8031 [0.8008, 0.8056] · faster |
| foreign17-p10-j | 4 | t1-noc | ns/op | 38698.04 [38608.01, 38808.67] | 0.9449 [0.9426, 0.9466] · faster | 1.2213 [1.2184, 1.2243] · slower |
| foreign17-p10-j | 4 | t1 | ns/op | 30178.69 [30075.68, 31987.33] | 0.7369 [0.7348, 0.7404] · faster | 0.9524 [0.9483, 0.9566] · faster |
| foreign17-p10-j | 4 | S2 | ns/op | 40983.74 [40894.50, 41070.53] | 1.0007 [0.9989, 1.0018] · within floor | 1.2935 [1.2898, 1.2961] · slower |
| foreign17-p10-j | 4 | t2-noc | ns/op | 32888.88 [32812.25, 37332.67] | 0.8031 [0.8013, 0.8071] · faster | 1.0380 [1.0353, 1.0429] · slower |
| foreign17-p10-j | 4 | t2 | ns/op | 28613.54 [28502.61, 28743.27] | 0.6987 [0.6961, 0.7008] · faster | 0.9031 [0.8989, 0.9061] · faster |
| foreign17-p10-j | 8 | K | ns/op | 36035.31 [35982.91, 36100.30] | 1.0000 [1.0000, 1.0000] · within floor | 1.2914 [1.2896, 1.2935] · slower |
| foreign17-p10-j | 8 | K2 | ns/op | 36061.84 [36035.98, 36130.24] | 1.0007 [0.9996, 1.0017] · within floor | 1.2923 [1.2911, 1.2939] · slower |
| foreign17-p10-j | 8 | P | ns/op | 27904.51 [27850.59, 27948.67] | 0.7744 [0.7731, 0.7755] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p10-j | 8 | X3c | ns/op | 22820.30 [21931.66, 22905.47] | 0.6333 [0.6299, 0.6354] · faster | 0.8178 [0.8135, 0.8205] · faster |
| foreign17-p10-j | 8 | t1-noc | ns/op | 30428.77 [30404.48, 30510.25] | 0.8444 [0.8434, 0.8456] · faster | 1.0905 [1.0893, 1.0922] · slower |
| foreign17-p10-j | 8 | t1 | ns/op | 24154.06 [24074.35, 24308.42] | 0.6703 [0.6684, 0.6729] · faster | 0.8656 [0.8635, 0.8688] · faster |
| foreign17-p10-j | 8 | S2 | ns/op | 36047.01 [36011.21, 36071.29] | 1.0003 [0.9989, 1.0014] · within floor | 1.2918 [1.2903, 1.2939] · slower |
| foreign17-p10-j | 8 | t2-noc | ns/op | 30609.45 [30560.43, 30698.46] | 0.8494 [0.8482, 0.8511] · faster | 1.0969 [1.0956, 1.0995] · slower |
| foreign17-p10-j | 8 | t2 | ns/op | 24140.04 [24046.18, 24198.76] | 0.6699 [0.6681, 0.6715] · faster | 0.8651 [0.8629, 0.8669] · faster |
| foreign17-p30 | 4 | K | ns/op | 89659.51 [89625.37, 89728.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.4717 [1.4659, 1.5108] · slower |
| foreign17-p30 | 4 | K2 | ns/op | 89664.04 [89621.23, 89700.76] | 1.0001 [0.9993, 1.0004] · within floor | 1.4718 [1.4660, 1.5110] · slower |
| foreign17-p30 | 4 | P | ns/op | 60922.84 [57988.57, 61351.95] | 0.6795 [0.6619, 0.6822] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p30 | 4 | X3c | ns/op | 26056.61 [24234.49, 26629.57] | 0.2906 [0.2832, 0.2961] · faster | 0.4277 [0.4160, 0.4455] · faster |
| foreign17-p30 | 4 | t1-noc | ns/op | 36456.23 [36206.70, 36719.35] | 0.4066 [0.4052, 0.4083] · faster | 0.5984 [0.5951, 0.6142] · faster |
| foreign17-p30 | 4 | t1 | ns/op | 28700.85 [25028.26, 31867.92] | 0.3201 [0.2802, 0.3552] · faster | 0.4711 [0.4123, 0.5236] · faster |
| foreign17-p30 | 4 | S2 | ns/op | 89704.03 [89670.34, 89721.80] | 1.0005 [0.9999, 1.0008] · within floor | 1.4724 [1.4666, 1.5118] · slower |
| foreign17-p30 | 4 | t2-noc | ns/op | 33762.70 [33612.38, 33857.36] | 0.3766 [0.3756, 0.3773] · faster | 0.5542 [0.5515, 0.5688] · faster |
| foreign17-p30 | 4 | t2 | ns/op | 32008.06 [31895.86, 32101.37] | 0.3570 [0.3561, 0.3577] · faster | 0.5254 [0.5229, 0.5390] · faster |
| foreign17-p30 | 8 | K | ns/op | 72377.41 [72342.03, 72624.65] | 1.0000 [1.0000, 1.0000] · within floor | 1.4514 [1.4474, 1.4547] · slower |
| foreign17-p30 | 8 | K2 | ns/op | 72367.99 [72358.77, 72421.05] | 0.9999 [0.9995, 1.0006] · within floor | 1.4512 [1.4473, 1.4545] · slower |
| foreign17-p30 | 8 | P | ns/op | 49866.44 [49720.23, 50050.61] | 0.6890 [0.6874, 0.6909] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-p30 | 8 | X3c | ns/op | 19254.72 [19201.36, 19435.61] | 0.2660 [0.2653, 0.2683] · faster | 0.3861 [0.3847, 0.3893] · faster |
| foreign17-p30 | 8 | t1-noc | ns/op | 21305.05 [21243.85, 21357.92] | 0.2944 [0.2939, 0.2949] · faster | 0.4272 [0.4263, 0.4286] · faster |
| foreign17-p30 | 8 | t1 | ns/op | 22085.32 [22018.96, 22198.25] | 0.3051 [0.3048, 0.3061] · faster | 0.4429 [0.4414, 0.4447] · faster |
| foreign17-p30 | 8 | S2 | ns/op | 72394.68 [72370.79, 72398.25] | 1.0002 [0.9999, 1.0006] · within floor | 1.4518 [1.4477, 1.4548] · slower |
| foreign17-p30 | 8 | t2-noc | ns/op | 20742.42 [20658.00, 20804.11] | 0.2866 [0.2859, 0.2870] · faster | 0.4160 [0.4145, 0.4172] · faster |
| foreign17-p30 | 8 | t2 | ns/op | 20921.55 [20843.05, 20989.77] | 0.2891 [0.2887, 0.2896] · faster | 0.4196 [0.4182, 0.4207] · faster |
| foreign1 | 2 | K | ns/op | 1505195.51 [1504865.87, 1510122.90] | 1.0000 [1.0000, 1.0000] · within floor | 0.9984 [0.9966, 1.0008] · within floor |
| foreign1 | 2 | K2 | ns/op | 1507635.35 [1504899.78, 1510200.63] | 1.0016 [0.9993, 1.0033] · within floor | 1.0000 [0.9983, 1.0018] · within floor |
| foreign1 | 2 | P | ns/op | 1507588.40 [1504744.43, 1514891.54] | 1.0016 [0.9996, 1.0034] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 2 | X3c | ns/op | 102446.58 [102246.30, 104785.64] | 0.0681 [0.0679, 0.0688] · faster | 0.0680 [0.0678, 0.0687] · faster |
| foreign1 | 2 | t1-noc | ns/op | 104090.05 [102314.47, 106719.86] | 0.0692 [0.0682, 0.0705] · faster | 0.0690 [0.0681, 0.0705] · faster |
| foreign1 | 2 | t1 | ns/op | 102444.41 [102212.91, 105993.56] | 0.0681 [0.0679, 0.0691] · faster | 0.0680 [0.0678, 0.0690] · faster |
| foreign1 | 2 | S2 | ns/op | 1513148.68 [1510594.55, 1513284.80] | 1.0053 [1.0030, 1.0055] · within floor | 1.0037 [1.0011, 1.0047] · within floor |
| foreign1 | 2 | t2-noc | ns/op | 102384.40 [102163.80, 102757.88] | 0.0680 [0.0678, 0.0681] · faster | 0.0679 [0.0678, 0.0680] · faster |
| foreign1 | 2 | t2 | ns/op | 102521.44 [102114.44, 102654.39] | 0.0681 [0.0679, 0.0681] · faster | 0.0680 [0.0678, 0.0681] · faster |
| foreign1 | 8 | K | ns/op | 377694.22 [377007.72, 378405.55] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9987, 1.0020] · within floor |
| foreign1 | 8 | K2 | ns/op | 377707.65 [376956.26, 378319.78] | 1.0000 [0.9979, 1.0010] · within floor | 1.0001 [0.9981, 1.0011] · within floor |
| foreign1 | 8 | P | ns/op | 377681.55 [377034.16, 378546.53] | 1.0000 [0.9981, 1.0012] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 8 | X3c | ns/op | 32531.19 [32083.24, 33339.07] | 0.0861 [0.0852, 0.0877] · faster | 0.0861 [0.0852, 0.0877] · faster |
| foreign1 | 8 | t1-noc | ns/op | 33673.59 [33254.73, 34376.93] | 0.0892 [0.0886, 0.0902] · faster | 0.0892 [0.0886, 0.0902] · faster |
| foreign1 | 8 | t1 | ns/op | 34106.29 [32921.33, 34440.63] | 0.0903 [0.0891, 0.0910] · faster | 0.0903 [0.0891, 0.0910] · faster |
| foreign1 | 8 | S2 | ns/op | 378900.34 [377852.96, 379389.42] | 1.0032 [1.0005, 1.0045] · within floor | 1.0032 [1.0012, 1.0044] · within floor |
| foreign1 | 8 | t2-noc | ns/op | 27489.28 [27117.18, 27917.66] | 0.0728 [0.0722, 0.0736] · faster | 0.0728 [0.0723, 0.0736] · faster |
| foreign1 | 8 | t2 | ns/op | 27462.28 [27291.68, 27824.56] | 0.0727 [0.0724, 0.0736] · faster | 0.0727 [0.0724, 0.0736] · faster |
| foreign17-1pw | 4 | K | ns/op | 295488.88 [295474.50, 295537.98] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9998, 1.0001] · within floor |
| foreign17-1pw | 4 | K2 | ns/op | 295494.46 [295460.98, 295508.96] | 1.0000 [0.9999, 1.0001] · within floor | 0.9999 [0.9999, 1.0000] · within floor |
| foreign17-1pw | 4 | P | ns/op | 295512.46 [295473.89, 295543.86] | 1.0001 [0.9999, 1.0002] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 4 | X3c | ns/op | 51858.25 [51403.95, 52095.18] | 0.1755 [0.1745, 0.1760] · faster | 0.1755 [0.1745, 0.1760] · faster |
| foreign17-1pw | 4 | t1-noc | ns/op | 51906.14 [51519.64, 52230.86] | 0.1757 [0.1744, 0.1765] · faster | 0.1756 [0.1744, 0.1764] · faster |
| foreign17-1pw | 4 | t1 | ns/op | 51880.93 [51634.22, 52384.29] | 0.1756 [0.1750, 0.1772] · faster | 0.1756 [0.1751, 0.1772] · faster |
| foreign17-1pw | 4 | S2 | ns/op | 295644.53 [295578.81, 295714.85] | 1.0005 [1.0003, 1.0007] · within floor | 1.0004 [1.0003, 1.0006] · within floor |
| foreign17-1pw | 4 | t2-noc | ns/op | 51177.80 [51040.29, 51378.29] | 0.1732 [0.1730, 0.1735] · faster | 0.1732 [0.1730, 0.1735] · faster |
| foreign17-1pw | 4 | t2 | ns/op | 51209.77 [51062.99, 51340.83] | 0.1733 [0.1730, 0.1736] · faster | 0.1733 [0.1730, 0.1736] · faster |
| foreign17-1pw | 8 | K | ns/op | 239179.65 [238967.62, 239201.43] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9995, 1.0005] · within floor |
| foreign17-1pw | 8 | K2 | ns/op | 239177.79 [239006.43, 239213.50] | 1.0000 [0.9998, 1.0005] · within floor | 0.9999 [0.9997, 1.0005] · within floor |
| foreign17-1pw | 8 | P | ns/op | 239195.78 [238975.91, 239216.96] | 1.0001 [0.9995, 1.0005] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 8 | X3c | ns/op | 26640.43 [26389.41, 26819.58] | 0.1114 [0.1108, 0.1119] · faster | 0.1114 [0.1108, 0.1119] · faster |
| foreign17-1pw | 8 | t1-noc | ns/op | 26726.29 [26400.59, 26799.52] | 0.1117 [0.1107, 0.1120] · faster | 0.1117 [0.1107, 0.1120] · faster |
| foreign17-1pw | 8 | t1 | ns/op | 26563.74 [26339.92, 26706.16] | 0.1111 [0.1103, 0.1116] · faster | 0.1111 [0.1102, 0.1115] · faster |
| foreign17-1pw | 8 | S2 | ns/op | 239234.74 [239052.01, 239287.28] | 1.0002 [0.9997, 1.0008] · within floor | 1.0002 [0.9997, 1.0006] · within floor |
| foreign17-1pw | 8 | t2-noc | ns/op | 26402.85 [26114.02, 26496.88] | 0.1104 [0.1101, 0.1107] · faster | 0.1104 [0.1101, 0.1107] · faster |
| foreign17-1pw | 8 | t2 | ns/op | 26207.21 [25957.47, 26481.91] | 0.1096 [0.1088, 0.1106] · faster | 0.1096 [0.1088, 0.1106] · faster |
| skewed | 2 | K | ns/op | 2358.47 [2285.56, 2413.88] | 1.0000 [1.0000, 1.0000] · within floor | 0.9096 [0.8821, 0.9784] · within floor |
| skewed | 2 | K2 | ns/op | 2394.91 [2357.05, 2456.85] | 1.0155 [0.9927, 1.0475] · within floor | 0.9237 [0.9145, 0.9960] · within floor |
| skewed | 2 | P | ns/op | 2592.78 [2310.42, 2650.98] | 1.0994 [1.0207, 1.1336] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 2 | X3c | ns/op | 2334.41 [2264.93, 2430.38] | 0.9898 [0.9718, 1.0302] · within floor | 0.9003 [0.8796, 0.9860] · within floor |
| skewed | 2 | t1-noc | ns/op | 2383.34 [2309.92, 2625.58] | 1.0105 [0.9898, 1.0792] · within floor | 0.9192 [0.9071, 0.9931] · within floor |
| skewed | 2 | t1 | ns/op | 2450.64 [2340.11, 2615.67] | 1.0391 [0.9955, 1.1179] · within floor | 0.9452 [0.9119, 1.0495] · within floor |
| skewed | 2 | S2 | ns/op | 2369.05 [2303.44, 2466.23] | 1.0045 [0.9848, 1.0408] · within floor | 0.9137 [0.8963, 0.9907] · within floor |
| skewed | 2 | t2-noc | ns/op | 2480.28 [2242.16, 2604.62] | 1.0516 [0.9819, 1.1095] · within floor | 0.9566 [0.9053, 1.0352] · within floor |
| skewed | 2 | t2 | ns/op | 2410.51 [2269.98, 2633.31] | 1.0221 [0.9950, 1.0581] · within floor | 0.9297 [0.9065, 1.0151] · within floor |
| skewed | 4 | K | ns/op | 2167.08 [2123.47, 2247.48] | 1.0000 [1.0000, 1.0000] · within floor | 0.9687 [0.9527, 1.0036] · within floor |
| skewed | 4 | K2 | ns/op | 2182.01 [2118.40, 2242.69] | 1.0069 [0.9766, 1.0263] · within floor | 0.9754 [0.9560, 0.9963] · within floor |
| skewed | 4 | P | ns/op | 2237.05 [2197.87, 2295.59] | 1.0323 [0.9977, 1.0496] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 4 | X3c | ns/op | 2275.21 [2186.24, 2310.26] | 1.0499 [1.0132, 1.0685] · within floor | 1.0171 [0.9946, 1.0298] · within floor |
| skewed | 4 | t1-noc | ns/op | 2204.56 [2147.98, 2288.12] | 1.0173 [0.9843, 1.0500] · within floor | 0.9855 [0.9677, 1.0077] · within floor |
| skewed | 4 | t1 | ns/op | 2213.38 [2171.52, 2258.62] | 1.0214 [0.9913, 1.0421] · within floor | 0.9894 [0.9722, 1.0094] · within floor |
| skewed | 4 | S2 | ns/op | 2207.26 [2179.20, 2252.92] | 1.0185 [0.9857, 1.0369] · within floor | 0.9867 [0.9719, 1.0032] · within floor |
| skewed | 4 | t2-noc | ns/op | 2250.08 [2182.79, 2270.65] | 1.0383 [0.9888, 1.0537] · within floor | 1.0058 [0.9680, 1.0152] · within floor |
| skewed | 4 | t2 | ns/op | 2246.10 [2173.72, 2294.91] | 1.0365 [1.0059, 1.0570] · within floor | 1.0040 [0.9765, 1.0284] · within floor |
| skewed | 8 | K | ns/op | 2251.08 [2162.60, 2309.27] | 1.0000 [1.0000, 1.0000] · within floor | 0.9789 [0.9566, 1.0040] · within floor |
| skewed | 8 | K2 | ns/op | 2257.33 [2225.16, 2291.83] | 1.0028 [0.9841, 1.0314] · within floor | 0.9816 [0.9674, 1.0047] · within floor |
| skewed | 8 | P | ns/op | 2299.68 [2239.15, 2334.28] | 1.0216 [0.9960, 1.0448] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 8 | X3c | ns/op | 2268.07 [2214.81, 2369.37] | 1.0075 [0.9851, 1.0483] · within floor | 0.9863 [0.9699, 1.0290] · within floor |
| skewed | 8 | t1-noc | ns/op | 2251.58 [2207.85, 2302.58] | 1.0002 [0.9800, 1.0267] · within floor | 0.9791 [0.9641, 1.0014] · within floor |
| skewed | 8 | t1 | ns/op | 2282.40 [2233.07, 2346.84] | 1.0139 [0.9949, 1.0397] · within floor | 0.9925 [0.9719, 1.0188] · within floor |
| skewed | 8 | S2 | ns/op | 2272.56 [2254.92, 2319.73] | 1.0095 [0.9911, 1.0349] · within floor | 0.9882 [0.9761, 1.0134] · within floor |
| skewed | 8 | t2-noc | ns/op | 2265.50 [2239.90, 2311.37] | 1.0064 [0.9881, 1.0353] · within floor | 0.9851 [0.9772, 1.0073] · within floor |
| skewed | 8 | t2 | ns/op | 2298.32 [2249.48, 2357.28] | 1.0210 [0.9917, 1.0577] · within floor | 0.9994 [0.9786, 1.0270] · within floor |
| spawn | 2 | K | ns/op | 2318.71 [2257.51, 2359.06] | 1.0000 [1.0000, 1.0000] · within floor | 0.9689 [0.9509, 0.9848] · within floor |
| spawn | 2 | K2 | ns/op | 2319.10 [2251.44, 2383.86] | 1.0002 [0.9825, 1.0267] · within floor | 0.9690 [0.9526, 0.9952] · within floor |
| spawn | 2 | P | ns/op | 2393.19 [2294.18, 2486.34] | 1.0321 [1.0155, 1.0517] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 2 | X3c | ns/op | 2336.04 [2250.82, 2380.34] | 1.0075 [0.9903, 1.0229] · within floor | 0.9761 [0.9580, 0.9943] · within floor |
| spawn | 2 | t1-noc | ns/op | 2400.28 [2345.25, 2435.26] | 1.0352 [1.0146, 1.0545] · within floor | 1.0030 [0.9798, 1.0189] · within floor |
| spawn | 2 | t1 | ns/op | 2349.89 [2336.67, 2373.01] | 1.0134 [1.0004, 1.0280] · within floor | 0.9819 [0.9641, 0.9974] · within floor |
| spawn | 2 | S2 | ns/op | 2345.12 [2236.33, 2389.42] | 1.0114 [0.9823, 1.0306] · within floor | 0.9799 [0.9491, 1.0047] · within floor |
| spawn | 2 | t2-noc | ns/op | 2381.44 [2279.92, 2445.14] | 1.0271 [0.9985, 1.0479] · within floor | 0.9951 [0.9706, 1.0140] · within floor |
| spawn | 2 | t2 | ns/op | 2350.92 [2276.92, 2501.47] | 1.0139 [0.9870, 1.0584] · within floor | 0.9823 [0.9542, 1.0241] · within floor |
| spawn | 8 | K | ns/op | 2271.43 [2221.09, 2318.07] | 1.0000 [1.0000, 1.0000] · within floor | 0.9687 [0.9514, 0.9793] · within floor |
| spawn | 8 | K2 | ns/op | 2268.58 [2232.09, 2330.89] | 0.9987 [0.9801, 1.0252] · within floor | 0.9675 [0.9488, 0.9873] · within floor |
| spawn | 8 | P | ns/op | 2344.79 [2272.57, 2415.45] | 1.0323 [1.0211, 1.0511] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 8 | X3c | ns/op | 2348.38 [2306.26, 2398.75] | 1.0339 [1.0194, 1.0545] · within floor | 1.0015 [0.9897, 1.0207] · within floor |
| spawn | 8 | t1-noc | ns/op | 2354.96 [2294.69, 2393.41] | 1.0368 [1.0172, 1.0656] · within floor | 1.0043 [0.9833, 1.0277] · within floor |
| spawn | 8 | t1 | ns/op | 2346.00 [2222.55, 2409.16] | 1.0328 [0.9891, 1.0616] · within floor | 1.0005 [0.9565, 1.0268] · within floor |
| spawn | 8 | S2 | ns/op | 2336.10 [2269.42, 2416.06] | 1.0285 [1.0141, 1.0486] · within floor | 0.9963 [0.9834, 1.0085] · within floor |
| spawn | 8 | t2-noc | ns/op | 2348.85 [2302.22, 2387.63] | 1.0341 [1.0170, 1.0578] · within floor | 1.0017 [0.9818, 1.0207] · within floor |
| spawn | 8 | t2 | ns/op | 2342.38 [2289.15, 2387.72] | 1.0312 [1.0152, 1.0507] · within floor | 0.9990 [0.9855, 1.0127] · within floor |
| codec-stream-20k-10 | 2 | K | ns p99 | 28780.50 [28301.40, 29676.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0017 [0.9838, 1.0220] · within floor |
| codec-stream-20k-10 | 2 | K2 | ns p99 | 28948.50 [28267.50, 29321.80] | 1.0058 [0.9874, 1.0154] · within floor | 1.0075 [0.9948, 1.0187] · within floor |
| codec-stream-20k-10 | 2 | P | ns p99 | 28733.00 [28121.60, 29066.50] | 0.9983 [0.9786, 1.0165] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| codec-stream-20k-10 | 2 | X3c | ns p99 | 26783.00 [22196.70, 27163.90] | 0.9306 [0.7748, 0.9487] · faster | 0.9321 [0.7763, 0.9430] · faster |
| codec-stream-20k-10 | 2 | t1-noc | ns p99 | 23478.00 [22193.80, 27436.10] | 0.8158 [0.7756, 0.9529] · faster | 0.8171 [0.7784, 0.9457] · faster |
| codec-stream-20k-10 | 2 | t1 | ns p99 | 22719.00 [22063.20, 27298.40] | 0.7894 [0.7656, 0.9144] · faster | 0.7907 [0.7671, 0.9152] · faster |
| codec-stream-20k-10 | 2 | S2 | ns p99 | 26294.00 [22107.40, 27035.80] | 0.9136 [0.7700, 0.9409] · faster | 0.9151 [0.7764, 0.9415] · faster |
| codec-stream-20k-10 | 2 | t2-noc | ns p99 | 26985.50 [22119.10, 27257.80] | 0.9376 [0.7702, 0.9514] · faster | 0.9392 [0.7709, 0.9494] · faster |
| codec-stream-20k-10 | 2 | t2 | ns p99 | 22410.50 [22063.70, 27249.90] | 0.7787 [0.7595, 0.8649] · faster | 0.7800 [0.7643, 0.8585] · faster |
| codec-stream-20k-10 | 8 | K | ns p99 | 28487.50 [28314.20, 28799.30] | 1.0000 [1.0000, 1.0000] · control shifted | 0.9853 [0.9793, 0.9960] · control shifted |
| codec-stream-20k-10 | 8 | K2 | ns p99 | 29081.50 [28647.80, 29638.90] | 1.0209 [1.0077, 1.0255] · control shifted | 1.0058 [0.9957, 1.0142] · control shifted |
| codec-stream-20k-10 | 8 | P | ns p99 | 28913.50 [28508.80, 29191.00] | 1.0150 [1.0040, 1.0211] · control shifted | 1.0000 [1.0000, 1.0000] · control shifted |
| codec-stream-20k-10 | 8 | X3c | ns p99 | 22344.00 [22096.80, 27132.40] | 0.7843 [0.7757, 0.8488] · control shifted | 0.7728 [0.7654, 0.8347] · control shifted |
| codec-stream-20k-10 | 8 | t1-noc | ns p99 | 23379.00 [21958.60, 27379.90] | 0.8207 [0.7794, 0.9501] · control shifted | 0.8086 [0.7681, 0.9397] · control shifted |
| codec-stream-20k-10 | 8 | t1 | ns p99 | 26733.50 [22179.70, 27421.40] | 0.9384 [0.7906, 0.9620] · control shifted | 0.9246 [0.7795, 0.9499] · control shifted |
| codec-stream-20k-10 | 8 | S2 | ns p99 | 22294.50 [21897.60, 27423.60] | 0.7826 [0.7710, 0.9537] · control shifted | 0.7711 [0.7613, 0.9392] · control shifted |
| codec-stream-20k-10 | 8 | t2-noc | ns p99 | 25000.50 [22332.80, 27336.60] | 0.8776 [0.7860, 0.9573] · control shifted | 0.8647 [0.7774, 0.9446] · control shifted |
| codec-stream-20k-10 | 8 | t2 | ns p99 | 24688.00 [22162.30, 27404.40] | 0.8666 [0.7816, 0.9557] · control shifted | 0.8539 [0.7712, 0.9446] · control shifted |
| fan-out | 4 | K | ns/op | 1141.00 [1106.70, 1167.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0044 [0.9800, 1.0212] · within floor |
| fan-out | 4 | K2 | ns/op | 1156.50 [1120.10, 1181.80] | 1.0136 [0.9887, 1.0347] · within floor | 1.0180 [0.9929, 1.0406] · within floor |
| fan-out | 4 | P | ns/op | 1136.00 [1118.60, 1160.70] | 0.9956 [0.9792, 1.0204] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| fan-out | 4 | X3c | ns/op | 1157.50 [1129.70, 1195.20] | 1.0145 [1.0022, 1.0330] · within floor | 1.0189 [1.0030, 1.0430] · within floor |
| fan-out | 4 | t1-noc | ns/op | 1152.50 [1123.00, 1176.30] | 1.0101 [0.9787, 1.0398] · within floor | 1.0145 [0.9886, 1.0328] · within floor |
| fan-out | 4 | t1 | ns/op | 1158.50 [1128.60, 1176.90] | 1.0153 [0.9978, 1.0412] · within floor | 1.0198 [1.0022, 1.0390] · within floor |
| fan-out | 4 | S2 | ns/op | 1150.50 [1117.70, 1181.60] | 1.0083 [0.9855, 1.0343] · within floor | 1.0128 [0.9873, 1.0314] · within floor |
| fan-out | 4 | t2-noc | ns/op | 1144.00 [1126.60, 1169.60] | 1.0026 [0.9844, 1.0264] · within floor | 1.0070 [0.9912, 1.0253] · within floor |
| fan-out | 4 | t2 | ns/op | 1158.50 [1126.80, 1164.70] | 1.0153 [0.9943, 1.0385] · within floor | 1.0198 [1.0026, 1.0279] · within floor |
| global-transfer | 4 | K | ns/op | 1152.00 [1119.20, 1243.30] | 1.0000 [1.0000, 1.0000] · within floor | 0.9935 [0.9651, 1.0507] · within floor |
| global-transfer | 4 | K2 | ns/op | 1170.00 [1141.70, 1244.80] | 1.0156 [0.9631, 1.0476] · within floor | 1.0091 [0.9813, 1.0371] · within floor |
| global-transfer | 4 | P | ns/op | 1159.50 [1117.90, 1215.30] | 1.0065 [0.9521, 1.0361] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| global-transfer | 4 | X3c | ns/op | 1162.50 [1144.80, 1238.00] | 1.0091 [0.9589, 1.0337] · within floor | 1.0026 [0.9759, 1.0294] · within floor |
| global-transfer | 4 | t1-noc | ns/op | 1171.50 [1131.00, 1221.80] | 1.0169 [0.9638, 1.0404] · within floor | 1.0103 [0.9820, 1.0424] · within floor |
| global-transfer | 4 | t1 | ns/op | 1179.50 [1152.00, 1226.80] | 1.0239 [0.9705, 1.0512] · within floor | 1.0172 [0.9970, 1.0448] · within floor |
| global-transfer | 4 | S2 | ns/op | 1177.00 [1131.40, 1239.50] | 1.0217 [0.9634, 1.0430] · within floor | 1.0151 [0.9813, 1.0360] · within floor |
| global-transfer | 4 | t2-noc | ns/op | 1184.50 [1153.10, 1225.50] | 1.0282 [0.9597, 1.0529] · within floor | 1.0216 [0.9936, 1.0401] · within floor |
| global-transfer | 4 | t2 | ns/op | 1150.50 [1136.30, 1186.30] | 0.9987 [0.9473, 1.0330] · within floor | 0.9922 [0.9720, 1.0230] · within floor |
| yield | 1 | K | ns/op | 39.95 [39.36, 40.03] | 1.0000 [1.0000, 1.0000] · control shifted | 1.0140 [1.0034, 1.0165] · control shifted |
| yield | 1 | K2 | ns/op | 39.35 [39.27, 39.42] | 0.9850 [0.9827, 0.9926] · control shifted | 0.9987 [0.9879, 1.0003] · control shifted |
| yield | 1 | P | ns/op | 39.40 [39.33, 39.84] | 0.9862 [0.9837, 0.9966] · control shifted | 1.0000 [1.0000, 1.0000] · control shifted |
| yield | 1 | X3c | ns/op | 40.86 [40.77, 41.06] | 1.0228 [1.0205, 1.0324] · control shifted | 1.0371 [1.0258, 1.0400] · control shifted |
| yield | 1 | t1-noc | ns/op | 39.16 [39.06, 39.43] | 0.9802 [0.9780, 0.9899] · control shifted | 0.9939 [0.9838, 0.9983] · control shifted |
| yield | 1 | t1 | ns/op | 39.13 [38.88, 39.44] | 0.9795 [0.9765, 0.9872] · control shifted | 0.9932 [0.9834, 0.9983] · control shifted |
| yield | 1 | S2 | ns/op | 40.08 [39.98, 40.23] | 1.0032 [1.0008, 1.0121] · control shifted | 1.0172 [1.0063, 1.0194] · control shifted |
| yield | 1 | t2-noc | ns/op | 37.85 [37.74, 38.04] | 0.9473 [0.9446, 0.9570] · control shifted | 0.9606 [0.9506, 0.9641] · control shifted |
| yield | 1 | t2 | ns/op | 40.26 [40.23, 40.71] | 1.0078 [1.0062, 1.0169] · control shifted | 1.0219 [1.0116, 1.0261] · control shifted |
| self_wake_1 | 1 | K | ns/op | 33.34 [33.22, 33.36] | 1.0000 [1.0000, 1.0000] · within floor | 1.0009 [0.9970, 1.0050] · within floor |
| self_wake_1 | 1 | K2 | ns/op | 33.22 [33.22, 33.27] | 0.9964 [0.9960, 0.9984] · within floor | 0.9972 [0.9944, 1.0012] · within floor |
| self_wake_1 | 1 | P | ns/op | 33.32 [33.18, 33.47] | 0.9991 [0.9951, 1.0030] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| self_wake_1 | 1 | X3c | ns/op | 34.52 [34.51, 34.63] | 1.0353 [1.0350, 1.0384] · slower | 1.0362 [1.0332, 1.0406] · slower |
| self_wake_1 | 1 | t1-noc | ns/op | 32.85 [32.79, 32.94] | 0.9851 [0.9847, 0.9875] · faster | 0.9860 [0.9838, 0.9898] · faster |
| self_wake_1 | 1 | t1 | ns/op | 32.80 [32.78, 32.92] | 0.9835 [0.9831, 0.9856] · faster | 0.9844 [0.9815, 0.9884] · faster |
| self_wake_1 | 1 | S2 | ns/op | 33.91 [33.90, 34.08] | 1.0169 [1.0165, 1.0204] · slower | 1.0178 [1.0152, 1.0218] · slower |
| self_wake_1 | 1 | t2-noc | ns/op | 33.70 [33.69, 33.79] | 1.0108 [1.0104, 1.0129] · slower | 1.0117 [1.0089, 1.0157] · within floor |
| self_wake_1 | 1 | t2 | ns/op | 33.95 [33.93, 34.18] | 1.0182 [1.0177, 1.0204] · slower | 1.0190 [1.0159, 1.0242] · slower |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| foreign17 | 2 | t1/X3c | 1.5898 [1.4577, 1.5952] · slower | 12/12 |
| foreign17 | 2 | t1-noc/t1 | 1.0001 [0.9989, 1.0904] · within floor | 12/12 |
| foreign17 | 2 | t2-noc/S2 | 0.4014 [0.4003, 0.4025] · faster | 12/12 |
| foreign17 | 2 | t2/t2-noc | 1.0122 [0.7143, 1.0152] · within floor | 12/12 |
| foreign17 | 4 | t1/X3c | 1.2126 [1.0517, 1.3080] · slower | 12/12 |
| foreign17 | 4 | t1-noc/t1 | 1.0080 [1.0058, 1.0980] · within floor | 12/12 |
| foreign17 | 4 | t2-noc/S2 | 0.2283 [0.2230, 0.2286] · faster | 12/12 |
| foreign17 | 4 | t2/t2-noc | 1.0284 [1.0248, 1.0526] · slower | 12/12 |
| foreign17 | 8 | t1/X3c | 1.0452 [0.9187, 1.0914] · within floor | 12/12 |
| foreign17 | 8 | t1-noc/t1 | 0.9612 [0.9598, 0.9628] · faster | 12/12 |
| foreign17 | 8 | t2-noc/S2 | 0.1520 [0.1517, 0.1523] · faster | 12/12 |
| foreign17 | 8 | t2/t2-noc | 1.0393 [1.0364, 1.0433] · slower | 12/12 |
| foreign17-j | 2 | t1/X3c | 1.1753 [1.1727, 1.1775] · slower | 12/12 |
| foreign17-j | 2 | t1-noc/t1 | 0.9998 [0.9986, 1.0013] · within floor | 12/12 |
| foreign17-j | 2 | t2-noc/S2 | 0.5461 [0.4824, 0.5468] · faster | 12/12 |
| foreign17-j | 2 | t2/t2-noc | 0.9995 [0.8773, 1.1320] · within floor | 12/12 |
| foreign17-j | 4 | t1/X3c | 1.0603 [1.0588, 1.0623] · slower | 12/12 |
| foreign17-j | 4 | t1-noc/t1 | 1.0035 [1.0026, 1.0050] · within floor | 12/12 |
| foreign17-j | 4 | t2-noc/S2 | 0.4281 [0.4274, 0.4291] · faster | 12/12 |
| foreign17-j | 4 | t2/t2-noc | 0.9966 [0.9715, 0.9980] · within floor | 12/12 |
| foreign17-j | 8 | t1/X3c | 1.0183 [1.0175, 1.0222] · slower | 12/12 |
| foreign17-j | 8 | t1-noc/t1 | 0.9913 [0.9903, 0.9917] · within floor | 12/12 |
| foreign17-j | 8 | t2-noc/S2 | 0.3935 [0.3927, 0.3939] · faster | 12/12 |
| foreign17-j | 8 | t2/t2-noc | 1.0139 [1.0129, 1.0154] · slower | 12/12 |
| foreign17-p10-j | 2 | t1/X3c | 1.4072 [1.3941, 1.4256] · slower | 12/12 |
| foreign17-p10-j | 2 | t1-noc/t1 | 0.7213 [0.7203, 0.7241] · faster | 12/12 |
| foreign17-p10-j | 2 | t2-noc/S2 | 1.0803 [1.0758, 1.0828] · slower | 12/12 |
| foreign17-p10-j | 2 | t2/t2-noc | 0.9983 [0.9949, 1.0004] · within floor | 12/12 |
| foreign17-p10-j | 4 | t1/X3c | 1.1859 [1.1819, 1.1914] · slower | 12/12 |
| foreign17-p10-j | 4 | t1-noc/t1 | 1.2823 [1.2768, 1.2868] · slower | 12/12 |
| foreign17-p10-j | 4 | t2-noc/S2 | 0.8025 [0.8010, 0.8063] · faster | 12/12 |
| foreign17-p10-j | 4 | t2/t2-noc | 0.8700 [0.8651, 0.8733] · faster | 12/12 |
| foreign17-p10-j | 8 | t1/X3c | 1.0584 [1.0546, 1.0648] · slower | 12/12 |
| foreign17-p10-j | 8 | t1-noc/t1 | 1.2598 [1.2557, 1.2634] · slower | 12/12 |
| foreign17-p10-j | 8 | t2-noc/S2 | 0.8492 [0.8483, 0.8508] · faster | 12/12 |
| foreign17-p10-j | 8 | t2/t2-noc | 0.7886 [0.7862, 0.7901] · faster | 12/12 |
| foreign17-p30 | 4 | t1/X3c | 1.1015 [0.9562, 1.2307] · within floor | 12/12 |
| foreign17-p30 | 4 | t1-noc/t1 | 1.2702 [1.1429, 1.4491] · slower | 12/12 |
| foreign17-p30 | 4 | t2-noc/S2 | 0.3764 [0.3755, 0.3772] · faster | 12/12 |
| foreign17-p30 | 4 | t2/t2-noc | 0.9480 [0.9450, 0.9512] · faster | 12/12 |
| foreign17-p30 | 8 | t1/X3c | 1.1470 [1.1377, 1.1513] · slower | 12/12 |
| foreign17-p30 | 8 | t1-noc/t1 | 0.9647 [0.9613, 0.9672] · faster | 12/12 |
| foreign17-p30 | 8 | t2-noc/S2 | 0.2865 [0.2857, 0.2870] · faster | 12/12 |
| foreign17-p30 | 8 | t2/t2-noc | 1.0086 [1.0069, 1.0120] · within floor | 12/12 |
| foreign1 | 2 | t1/X3c | 1.0000 [0.9884, 1.0151] · within floor | 12/12 |
| foreign1 | 2 | t1-noc/t1 | 1.0161 [0.9965, 1.0374] · within floor | 12/12 |
| foreign1 | 2 | t2-noc/S2 | 0.0677 [0.0676, 0.0678] · faster | 12/12 |
| foreign1 | 2 | t2/t2-noc | 1.0013 [0.9989, 1.0026] · within floor | 12/12 |
| foreign1 | 8 | t1/X3c | 1.0484 [1.0228, 1.0655] · slower | 12/12 |
| foreign1 | 8 | t1-noc/t1 | 0.9873 [0.9771, 1.0051] · within floor | 12/12 |
| foreign1 | 8 | t2-noc/S2 | 0.0726 [0.0721, 0.0734] · faster | 12/12 |
| foreign1 | 8 | t2/t2-noc | 0.9990 [0.9863, 1.0152] · within floor | 12/12 |
| foreign17-1pw | 4 | t1/X3c | 1.0004 [0.9970, 1.0110] · within floor | 12/12 |
| foreign17-1pw | 4 | t1-noc/t1 | 1.0005 [0.9894, 1.0048] · within floor | 12/12 |
| foreign17-1pw | 4 | t2-noc/S2 | 0.1731 [0.1729, 0.1735] · faster | 12/12 |
| foreign17-1pw | 4 | t2/t2-noc | 1.0006 [0.9977, 1.0029] · within floor | 12/12 |
| foreign17-1pw | 8 | t1/X3c | 0.9971 [0.9873, 1.0047] · within floor | 12/12 |
| foreign17-1pw | 8 | t1-noc/t1 | 1.0061 [0.9960, 1.0134] · within floor | 12/12 |
| foreign17-1pw | 8 | t2-noc/S2 | 0.1104 [0.1101, 0.1107] · faster | 12/12 |
| foreign17-1pw | 8 | t2/t2-noc | 0.9926 [0.9837, 1.0037] · within floor | 12/12 |
| skewed | 2 | t1/X3c | 1.0498 [1.0001, 1.1212] · within floor | 12/12 |
| skewed | 2 | t1-noc/t1 | 0.9725 [0.9176, 1.0422] · within floor | 12/12 |
| skewed | 2 | t2-noc/S2 | 1.0470 [0.9784, 1.0858] · within floor | 12/12 |
| skewed | 2 | t2/t2-noc | 0.9719 [0.9425, 1.0429] · within floor | 12/12 |
| skewed | 4 | t1/X3c | 0.9728 [0.9584, 0.9941] · within floor | 12/12 |
| skewed | 4 | t1-noc/t1 | 0.9960 [0.9801, 1.0225] · within floor | 12/12 |
| skewed | 4 | t2-noc/S2 | 1.0194 [0.9830, 1.0257] · within floor | 12/12 |
| skewed | 4 | t2/t2-noc | 0.9982 [0.9709, 1.0387] · within floor | 12/12 |
| skewed | 8 | t1/X3c | 1.0063 [0.9667, 1.0331] · within floor | 12/12 |
| skewed | 8 | t1-noc/t1 | 0.9865 [0.9694, 1.0051] · within floor | 12/12 |
| skewed | 8 | t2-noc/S2 | 0.9969 [0.9852, 1.0129] · within floor | 12/12 |
| skewed | 8 | t2/t2-noc | 1.0145 [0.9956, 1.0304] · within floor | 12/12 |
| spawn | 2 | t1/X3c | 1.0059 [0.9901, 1.0277] · within floor | 12/12 |
| spawn | 2 | t1-noc/t1 | 1.0214 [1.0036, 1.0327] · within floor | 12/12 |
| spawn | 2 | t2-noc/S2 | 1.0155 [0.9840, 1.0454] · within floor | 12/12 |
| spawn | 2 | t2/t2-noc | 0.9872 [0.9568, 1.0342] · within floor | 12/12 |
| spawn | 8 | t1/X3c | 0.9990 [0.9561, 1.0239] · within floor | 12/12 |
| spawn | 8 | t1-noc/t1 | 1.0038 [0.9836, 1.0468] · within floor | 12/12 |
| spawn | 8 | t2-noc/S2 | 1.0055 [0.9893, 1.0213] · within floor | 12/12 |
| spawn | 8 | t2/t2-noc | 0.9972 [0.9851, 1.0148] · within floor | 12/12 |
| codec-stream-20k-10 | 2 | t1/X3c | 0.8483 [0.8268, 1.0124] · within floor | 12/12 |
| codec-stream-20k-10 | 2 | t1-noc/t1 | 1.0334 [0.9291, 1.1997] · within floor | 12/12 |
| codec-stream-20k-10 | 2 | t2-noc/S2 | 1.0263 [0.8346, 1.2049] · within floor | 12/12 |
| codec-stream-20k-10 | 2 | t2/t2-noc | 0.8305 [0.8181, 1.0134] · within floor | 12/12 |
| codec-stream-20k-10 | 8 | t1/X3c | 1.1965 [1.0063, 1.2265] · control shifted | 12/12 |
| codec-stream-20k-10 | 8 | t1-noc/t1 | 0.8745 [0.8212, 1.1461] · control shifted | 12/12 |
| codec-stream-20k-10 | 8 | t2-noc/S2 | 1.1214 [0.8423, 1.2310] · control shifted | 12/12 |
| codec-stream-20k-10 | 8 | t2/t2-noc | 0.9875 [0.8227, 1.1958] · control shifted | 12/12 |
| fan-out | 4 | t1/X3c | 1.0009 [0.9739, 1.0183] · within floor | 12/12 |
| fan-out | 4 | t1-noc/t1 | 0.9948 [0.9633, 1.0149] · within floor | 12/12 |
| fan-out | 4 | t2-noc/S2 | 0.9944 [0.9824, 1.0158] · within floor | 12/12 |
| fan-out | 4 | t2/t2-noc | 1.0127 [0.9887, 1.0247] · within floor | 12/12 |
| global-transfer | 4 | t1/X3c | 1.0146 [0.9941, 1.0384] · within floor | 18/18 |
| global-transfer | 4 | t1-noc/t1 | 0.9932 [0.9677, 1.0111] · within floor | 18/18 |
| global-transfer | 4 | t2-noc/S2 | 1.0064 [0.9865, 1.0306] · within floor | 18/18 |
| global-transfer | 4 | t2/t2-noc | 0.9713 [0.9604, 1.0013] · within floor | 18/18 |
| yield | 1 | t1/X3c | 0.9577 [0.9542, 0.9634] · control shifted | 12/12 |
| yield | 1 | t1-noc/t1 | 1.0007 [0.9957, 1.0056] · control shifted | 12/12 |
| yield | 1 | t2-noc/S2 | 0.9443 [0.9407, 0.9478] · control shifted | 12/12 |
| yield | 1 | t2/t2-noc | 1.0639 [1.0599, 1.0714] · control shifted | 12/12 |
| self_wake_1 | 1 | t1/X3c | 0.9500 [0.9483, 0.9503] · faster | 12/12 |
| self_wake_1 | 1 | t1-noc/t1 | 1.0016 [1.0012, 1.0036] · within floor | 12/12 |
| self_wake_1 | 1 | t2-noc/S2 | 0.9940 [0.9918, 0.9942] · within floor | 12/12 |
| self_wake_1 | 1 | t2/t2-noc | 1.0073 [1.0068, 1.0093] · within floor | 12/12 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| foreign17 | 2 | K | 2076023.50, 5551621.00, —, 5608675.50 | 637600.49 | 0.740098 | 0.001765 | 12 ok |
| foreign17 | 2 | K2 | 2089590.00, 5540199.50, —, 5606681.00 | 635777.35 | 0.719706 | 0.001569 | 12 ok |
| foreign17 | 2 | P | 2229447.50, 4820242.00, —, 5073814.00 | 456092.88 | 0.745392 | 0.001373 | 12 ok |
| foreign17 | 2 | X3c | 463725.50, 2172944.00, —, 2243979.50 | 154181.94 | 0.723137 | 0.000466 | 12 ok |
| foreign17 | 2 | t1-noc | 1806553.00, 2023797.00, —, 2225489.50 | 244113.88 | 0.755294 | 0.000667 | 12 ok |
| foreign17 | 2 | t1 | 1806846.50, 2022854.00, —, 2225075.00 | 244050.24 | 0.753359 | 0.000549 | 12 ok |
| foreign17 | 2 | S2 | 1719576.50, 5518395.50, —, 5610118.00 | 637568.92 | 0.772353 | 0.001863 | 12 ok |
| foreign17 | 2 | t2-noc | 1614738.00, 2417292.50, —, 2522785.00 | 256821.33 | 0.836235 | 0.000706 | 12 ok |
| foreign17 | 2 | t2 | 1707435.50, 2315151.50, —, 2420779.00 | 259669.96 | 0.794594 | 0.000594 | 12 ok |
| foreign17 | 4 | K | 2336388.00, 5473082.00, —, 5517086.00 | 1186859.41 | 0.910294 | 0.002647 | 12 ok |
| foreign17 | 4 | K2 | 2353533.50, 5482085.50, —, 5516715.50 | 1187023.14 | 0.911078 | 0.002843 | 12 ok |
| foreign17 | 4 | P | 1852796.00, 4028402.00, —, 4538539.00 | 777243.87 | 0.879428 | 0.001765 | 12 ok |
| foreign17 | 4 | X3c | 469497.00, 1191632.50, —, 1409179.00 | 239591.90 | 0.911927 | 0.000556 | 12 ok |
| foreign17 | 4 | t1-noc | 478595.50, 1308198.00, —, 1404560.50 | 291914.40 | 0.930392 | 0.000610 | 12 ok |
| foreign17 | 4 | t1 | 636468.50, 1310213.00, —, 1411431.50 | 288450.83 | 0.895176 | 0.000654 | 12 ok |
| foreign17 | 4 | S2 | 2456695.00, 5488349.00, —, 5518394.50 | 1186946.86 | 0.945980 | 0.002451 | 12 ok |
| foreign17 | 4 | t2-noc | 344759.50, 1211817.50, —, 1433560.50 | 272822.81 | 0.934793 | 0.000479 | 12 ok |
| foreign17 | 4 | t2 | 500759.50, 1304765.50, —, 1487553.00 | 280066.06 | 0.920828 | 0.000523 | 12 ok |
| foreign17 | 8 | K | 2152223.00, 5089794.50, —, 5274376.00 | 1916454.97 | 0.967712 | 0.003660 | 12 ok |
| foreign17 | 8 | K2 | 2211257.00, 5149556.00, —, 5280372.50 | 1916445.69 | 0.969542 | 0.003203 | 12 ok |
| foreign17 | 8 | P | 1139192.00, 2979247.00, —, 3519853.50 | 1296879.90 | 0.933676 | 0.002059 | 12 ok |
| foreign17 | 8 | X3c | 243302.50, 912251.50, —, 1047456.50 | 310526.39 | 0.911849 | 0.000544 | 12 ok |
| foreign17 | 8 | t1-noc | 252559.50, 708807.00, —, 848743.00 | 311605.54 | 0.933627 | 0.000490 | 12 ok |
| foreign17 | 8 | t1 | 254919.50, 792141.00, —, 899300.50 | 324672.75 | 0.916026 | 0.000562 | 12 ok |
| foreign17 | 8 | S2 | 2095780.50, 5058525.00, —, 5270452.00 | 1916478.69 | 0.979935 | 0.003268 | 12 ok |
| foreign17 | 8 | t2-noc | 212165.00, 694205.00, —, 797458.50 | 293535.32 | 0.933564 | 0.000427 | 12 ok |
| foreign17 | 8 | t2 | 206782.50, 729035.50, —, 851199.00 | 304898.84 | 0.915343 | 0.000527 | 12 ok |
| foreign17-j | 2 | K | 2356553.50, 5495704.00, —, 6096578.00 | 771333.43 | 0.825686 | 0.001961 | 12 ok |
| foreign17-j | 2 | K2 | 2321002.00, 5488762.00, —, 6156067.00 | 771290.69 | 0.808039 | 0.002353 | 12 ok |
| foreign17-j | 2 | P | 2258961.50, 4915028.50, —, 5674158.00 | 661441.08 | 0.763333 | 0.001961 | 12 ok |
| foreign17-j | 2 | X3c | 367130.50, 1666550.50, —, 1895451.50 | 371258.63 | 0.777598 | 0.001029 | 12 ok |
| foreign17-j | 2 | t1-noc | 1648595.50, 2137924.00, —, 2224182.00 | 436559.80 | 0.775817 | 0.001176 | 12 ok |
| foreign17-j | 2 | t1 | 1649052.50, 2140443.50, —, 2223681.00 | 436573.20 | 0.775948 | 0.001242 | 12 ok |
| foreign17-j | 2 | S2 | 2344574.00, 5500713.00, —, 6115738.00 | 775250.20 | 0.862549 | 0.002255 | 12 ok |
| foreign17-j | 2 | t2-noc | 1598588.00, 2268412.00, —, 2952272.50 | 423538.89 | 0.819085 | 0.000948 | 12 ok |
| foreign17-j | 2 | t2 | 1612227.00, 2317243.50, —, 2907373.50 | 423529.93 | 0.802026 | 0.001046 | 12 ok |
| foreign17-j | 4 | K | 1797517.50, 5156572.50, —, 5679023.50 | 1500989.80 | 0.957941 | 0.003431 | 12 ok |
| foreign17-j | 4 | K2 | 1793981.00, 5159882.50, —, 5658342.00 | 1504800.98 | 0.951863 | 0.002941 | 12 ok |
| foreign17-j | 4 | P | 1782339.00, 3941155.50, —, 4735443.50 | 1198944.22 | 0.905196 | 0.002941 | 12 ok |
| foreign17-j | 4 | X3c | 367067.00, 1098426.00, —, 1195723.50 | 625505.59 | 0.922108 | 0.001373 | 12 ok |
| foreign17-j | 4 | t1-noc | 467933.00, 1276335.50, —, 1413122.00 | 665543.73 | 0.959608 | 0.001422 | 12 ok |
| foreign17-j | 4 | t1 | 639729.50, 1289111.50, —, 1408502.50 | 661657.01 | 0.913578 | 0.001127 | 12 ok |
| foreign17-j | 4 | S2 | 1806369.00, 5152036.50, —, 5696848.50 | 1508516.08 | 0.976765 | 0.003725 | 12 ok |
| foreign17-j | 4 | t2-noc | 274559.50, 1159305.00, —, 1342864.00 | 645943.68 | 0.973382 | 0.001275 | 12 ok |
| foreign17-j | 4 | t2 | 577246.50, 1191886.50, —, 1387974.00 | 642075.29 | 0.923725 | 0.001471 | 12 ok |
| foreign17-j | 8 | K | 1554825.50, 4260304.50, —, 4988508.50 | 2630308.92 | 1.027843 | 0.004412 | 12 ok |
| foreign17-j | 8 | K2 | 1548490.00, 4248058.00, —, 4928494.00 | 2622505.78 | 1.029118 | 0.004412 | 12 ok |
| foreign17-j | 8 | P | 1292693.50, 3073912.00, —, 3536879.50 | 2031661.31 | 0.983922 | 0.002876 | 12 ok |
| foreign17-j | 8 | X3c | 233406.00, 767990.50, —, 962875.00 | 1049405.88 | 0.950824 | 0.001647 | 12 ok |
| foreign17-j | 8 | t1-noc | 224536.00, 702950.50, —, 850018.50 | 1058113.84 | 0.994980 | 0.001451 | 12 ok |
| foreign17-j | 8 | t1 | 252549.00, 745838.00, —, 865133.00 | 1068582.16 | 0.940392 | 0.001686 | 12 ok |
| foreign17-j | 8 | S2 | 1570258.50, 4263158.50, —, 4895091.00 | 2637814.90 | 1.038333 | 0.004706 | 12 ok |
| foreign17-j | 8 | t2-noc | 152033.00, 632304.00, —, 720143.50 | 1036932.98 | 0.967961 | 0.001529 | 12 ok |
| foreign17-j | 8 | t2 | 188485.50, 677446.00, —, 779770.00 | 1050625.45 | 0.934471 | 0.001765 | 12 ok |
| foreign17-p10-j | 2 | K | 254283.00, 566955.50, —, 690507.00 | 87369.94 | 0.837647 | 0.000172 | 12 ok |
| foreign17-p10-j | 2 | K2 | 254740.50, 566799.00, —, 688273.50 | 87055.47 | 0.823113 | 0.000196 | 12 ok |
| foreign17-p10-j | 2 | P | 249340.50, 562125.00, —, 689480.50 | 84851.92 | 0.800025 | 0.000196 | 12 ok |
| foreign17-p10-j | 2 | X3c | 190792.50, 432743.50, —, 520567.00 | 66595.32 | 0.804359 | 0.000165 | 12 ok |
| foreign17-p10-j | 2 | t1-noc | 221470.00, 415249.50, —, 484107.50 | 67375.46 | 0.903330 | 0.000137 | 12 ok |
| foreign17-p10-j | 2 | t1 | 340885.50, 604926.50, —, 769774.00 | 92691.41 | 0.804103 | 0.000235 | 12 ok |
| foreign17-p10-j | 2 | S2 | 243558.00, 561479.50, —, 644309.00 | 86259.51 | 0.866728 | 0.000208 | 12 ok |
| foreign17-p10-j | 2 | t2-noc | 329885.50, 629249.00, —, 751786.00 | 93182.01 | 0.823809 | 0.000265 | 12 ok |
| foreign17-p10-j | 2 | t2 | 331221.50, 626878.50, —, 749856.00 | 92755.65 | 0.798426 | 0.000235 | 12 ok |
| foreign17-p10-j | 4 | K | 192022.00, 527629.00, —, 591578.00 | 166513.73 | 0.966213 | 0.000270 | 12 ok |
| foreign17-p10-j | 4 | K2 | 192478.00, 528235.00, —, 593321.50 | 166533.41 | 0.964988 | 0.000319 | 12 ok |
| foreign17-p10-j | 4 | P | 185249.00, 381659.00, —, 530466.00 | 129413.03 | 0.914611 | 0.000273 | 12 ok |
| foreign17-p10-j | 4 | X3c | 141810.00, 293883.50, —, 326452.50 | 104321.30 | 0.951667 | 0.000180 | 12 ok |
| foreign17-p10-j | 4 | t1-noc | 221809.50, 509315.00, —, 597503.50 | 157635.01 | 0.972390 | 0.000294 | 12 ok |
| foreign17-p10-j | 4 | t1 | 162143.50, 370643.00, —, 460943.00 | 123364.19 | 0.932906 | 0.000217 | 12 ok |
| foreign17-p10-j | 4 | S2 | 192523.00, 528990.50, —, 594573.00 | 166568.17 | 0.984387 | 0.000319 | 12 ok |
| foreign17-p10-j | 4 | t2-noc | 170163.00, 385092.00, —, 447474.50 | 134290.02 | 0.960588 | 0.000221 | 12 ok |
| foreign17-p10-j | 4 | t2 | 161902.00, 323972.50, —, 432327.00 | 116994.94 | 0.931581 | 0.000193 | 12 ok |
| foreign17-p10-j | 8 | K | 161651.50, 435189.50, —, 521584.50 | 291689.04 | 0.986744 | 0.000473 | 12 ok |
| foreign17-p10-j | 8 | K2 | 161780.50, 435401.50, —, 522501.50 | 291684.95 | 0.986250 | 0.000525 | 12 ok |
| foreign17-p10-j | 8 | P | 133475.50, 307536.00, —, 354336.50 | 226146.19 | 0.947583 | 0.000340 | 12 ok |
| foreign17-p10-j | 8 | X3c | 104688.50, 238788.50, —, 284100.00 | 184830.51 | 0.940588 | 0.000307 | 12 ok |
| foreign17-p10-j | 8 | t1-noc | 159751.50, 357184.50, —, 388138.00 | 246391.73 | 0.946985 | 0.000404 | 12 ok |
| foreign17-p10-j | 8 | t1 | 120283.50, 247336.50, —, 276457.50 | 195770.03 | 0.938412 | 0.000235 | 12 ok |
| foreign17-p10-j | 8 | S2 | 161515.50, 435263.00, —, 520672.00 | 290623.33 | 0.987931 | 0.000410 | 12 ok |
| foreign17-p10-j | 8 | t2-noc | 156195.50, 343811.00, —, 382754.50 | 248088.20 | 0.957086 | 0.000386 | 12 ok |
| foreign17-p10-j | 8 | t2 | 119881.50, 246327.50, —, 271753.00 | 195655.48 | 0.924846 | 0.000221 | 12 ok |
| foreign17-p30 | 4 | K | 652258.50, 1634186.00, —, 1692783.50 | 361529.04 | 0.935980 | 0.000735 | 12 ok |
| foreign17-p30 | 4 | K2 | 673657.00, 1641881.00, —, 1681810.00 | 361562.65 | 0.939853 | 0.000858 | 12 ok |
| foreign17-p30 | 4 | P | 549455.00, 1230184.00, —, 1483711.00 | 246446.76 | 0.893842 | 0.000496 | 12 ok |
| foreign17-p30 | 4 | X3c | 261399.00, 550607.50, —, 655552.00 | 106893.36 | 0.913930 | 0.000180 | 12 ok |
| foreign17-p30 | 4 | t1-noc | 346378.50, 642658.50, —, 748633.50 | 148527.79 | 0.928100 | 0.000221 | 12 ok |
| foreign17-p30 | 4 | t1 | 295953.00, 573900.50, —, 708738.50 | 117503.23 | 0.910048 | 0.000238 | 12 ok |
| foreign17-p30 | 4 | S2 | 655816.00, 1629175.50, —, 1677562.50 | 361571.30 | 0.963701 | 0.000760 | 12 ok |
| foreign17-p30 | 4 | t2-noc | 317208.00, 613322.00, —, 785948.00 | 137924.38 | 0.928718 | 0.000249 | 12 ok |
| foreign17-p30 | 4 | t2 | 312081.50, 629968.50, —, 761314.50 | 130607.12 | 0.910515 | 0.000294 | 12 ok |
| foreign17-p30 | 8 | K | 524512.00, 1374996.00, —, 1560499.00 | 582025.07 | 0.976930 | 0.000882 | 12 ok |
| foreign17-p30 | 8 | K2 | 525571.00, 1354755.50, —, 1543791.50 | 582039.93 | 0.972463 | 0.000937 | 12 ok |
| foreign17-p30 | 8 | P | 345538.00, 888340.50, —, 1070763.50 | 400703.53 | 0.951529 | 0.000647 | 12 ok |
| foreign17-p30 | 8 | X3c | 162628.00, 406328.00, —, 526185.00 | 156553.89 | 0.910349 | 0.000239 | 12 ok |
| foreign17-p30 | 8 | t1-noc | 198498.00, 374198.00, —, 409393.50 | 173101.42 | 0.934706 | 0.000281 | 12 ok |
| foreign17-p30 | 8 | t1 | 198592.00, 390843.50, —, 454898.00 | 179162.29 | 0.927779 | 0.000211 | 12 ok |
| foreign17-p30 | 8 | S2 | 525364.50, 1359648.00, —, 1562188.00 | 582081.12 | 0.981654 | 0.000937 | 12 ok |
| foreign17-p30 | 8 | t2-noc | 184280.00, 363878.00, —, 417583.50 | 168492.43 | 0.929024 | 0.000254 | 12 ok |
| foreign17-p30 | 8 | t2 | 182327.00, 382744.00, —, 471854.50 | 170006.85 | 0.918529 | 0.000227 | 12 ok |
| foreign1 | 2 | K | 163097.00, 2994555.00, —, 3005833.00 | 3020396.25 | 1.003333 | 0.010833 | 12 ok |
| foreign1 | 2 | K2 | 2864195.00, 2997904.00, —, 3006297.00 | 3020514.58 | 1.004167 | 0.010000 | 12 ok |
| foreign1 | 2 | P | 2899373.50, 2997215.00, —, 3006055.50 | 3020553.75 | 1.003333 | 0.008750 | 12 ok |
| foreign1 | 2 | X3c | 99033.00, 193008.50, —, 258076.00 | 208911.43 | 1.000578 | 0.000714 | 12 ok |
| foreign1 | 2 | t1-noc | 100300.50, 197998.00, —, 300839.50 | 211829.70 | 1.000544 | 0.000700 | 12 ok |
| foreign1 | 2 | t1 | 98759.50, 189412.00, —, 299579.50 | 208938.63 | 1.000533 | 0.000600 | 12 ok |
| foreign1 | 2 | S2 | 2870227.50, 3000133.00, —, 3007414.50 | 3036988.75 | 1.003750 | 0.010417 | 12 ok |
| foreign1 | 2 | t2-noc | 98812.50, 194647.50, —, 300991.50 | 208928.13 | 1.000467 | 0.000667 | 12 ok |
| foreign1 | 2 | t2 | 98891.50, 193882.50, —, 301099.50 | 208911.53 | 1.000533 | 0.000700 | 12 ok |
| foreign1 | 8 | K | 60171.50, 2630956.00, —, 2648496.50 | 3022647.74 | 1.001905 | 0.005238 | 12 ok |
| foreign1 | 8 | K2 | 70626.50, 2592123.00, —, 2631914.00 | 3032154.64 | 1.002381 | 0.005119 | 12 ok |
| foreign1 | 8 | P | 63038.50, 2649830.00, —, 2662311.50 | 3032174.40 | 1.001905 | 0.005119 | 12 ok |
| foreign1 | 8 | X3c | 20494.00, 115119.00, —, 193508.00 | 263379.81 | 0.999507 | 0.000447 | 12 ok |
| foreign1 | 8 | t1-noc | 20963.00, 114789.00, —, 196463.00 | 272937.50 | 0.999811 | 0.000508 | 12 ok |
| foreign1 | 8 | t1 | 21322.00, 115018.50, —, 193416.00 | 276533.85 | 0.999835 | 0.000499 | 12 ok |
| foreign1 | 8 | S2 | 54452.50, 2489274.50, —, 2500057.00 | 3032210.83 | 1.001667 | 0.005119 | 12 ok |
| foreign1 | 8 | t2-noc | 19246.00, 82080.50, —, 159920.50 | 222969.39 | 0.999918 | 0.000364 | 12 ok |
| foreign1 | 8 | t2 | 19165.50, 82018.50, —, 155070.50 | 223618.21 | 0.999801 | 0.000394 | 12 ok |
| foreign17-1pw | 4 | K | 2438448.00, 5495337.50, —, 5517612.50 | 1186925.69 | 0.902549 | 0.002745 | 12 ok |
| foreign17-1pw | 4 | K2 | 2475691.50, 5498823.50, —, 5522534.50 | 1186982.55 | 0.899314 | 0.002745 | 12 ok |
| foreign17-1pw | 4 | P | 2452032.00, 5498865.50, —, 5517250.50 | 1186921.86 | 0.914902 | 0.002353 | 12 ok |
| foreign17-1pw | 4 | X3c | 449319.50, 895080.00, —, 937142.50 | 209936.88 | 0.995572 | 0.000441 | 12 ok |
| foreign17-1pw | 4 | t1-noc | 453533.50, 895523.00, —, 923265.50 | 210161.83 | 0.979346 | 0.000425 | 12 ok |
| foreign17-1pw | 4 | t1 | 453335.50, 895418.00, —, 967060.00 | 210628.94 | 0.986846 | 0.000408 | 12 ok |
| foreign17-1pw | 4 | S2 | 2405522.00, 5490563.00, —, 5519996.50 | 1186946.96 | 0.942745 | 0.002255 | 12 ok |
| foreign17-1pw | 4 | t2-noc | 443014.50, 895110.50, —, 999987.00 | 207911.47 | 0.997484 | 0.000490 | 12 ok |
| foreign17-1pw | 4 | t2 | 444610.50, 894976.50, —, 1000274.00 | 207863.45 | 0.993039 | 0.000425 | 12 ok |
| foreign17-1pw | 8 | K | 2211484.50, 5114786.00, —, 5237000.50 | 1916404.05 | 0.966405 | 0.003137 | 12 ok |
| foreign17-1pw | 8 | K2 | 2206586.50, 5134421.50, —, 5242710.50 | 1916451.05 | 0.968889 | 0.003660 | 12 ok |
| foreign17-1pw | 8 | P | 2180762.00, 5120783.50, —, 5258264.50 | 1916426.21 | 0.968693 | 0.003203 | 12 ok |
| foreign17-1pw | 8 | X3c | 243475.50, 464996.00, —, 498675.00 | 215474.20 | 0.952243 | 0.000296 | 12 ok |
| foreign17-1pw | 8 | t1-noc | 245519.00, 466097.50, —, 496955.00 | 215836.44 | 0.954754 | 0.000350 | 12 ok |
| foreign17-1pw | 8 | t1 | 239549.50, 464422.00, —, 497637.00 | 215184.85 | 0.939898 | 0.000341 | 12 ok |
| foreign17-1pw | 8 | S2 | 1963106.50, 5015228.00, —, 5245491.50 | 1916450.39 | 0.976732 | 0.003399 | 12 ok |
| foreign17-1pw | 8 | t2-noc | 220711.50, 476499.50, —, 569128.00 | 214090.87 | 0.941066 | 0.000315 | 12 ok |
| foreign17-1pw | 8 | t2 | 218678.50, 471099.00, —, 561974.00 | 212145.01 | 0.943623 | 0.000350 | 12 ok |
| skewed | 2 | K | 2159.50, 6854.00, —, 120208.00 | 4704.91 | 0.004276 | 0.000013 | 12 ok |
| skewed | 2 | K2 | 2193.50, 6653.50, —, 118381.00 | 4778.83 | 0.004188 | 0.000013 | 12 ok |
| skewed | 2 | P | 2333.50, 9367.50, —, 119890.50 | 5038.77 | 0.060451 | 0.000013 | 12 ok |
| skewed | 2 | X3c | 2222.50, 11090.50, —, 29488.00 | 4657.86 | 0.004840 | 0.000009 | 12 ok |
| skewed | 2 | t1-noc | 2201.50, 9558.00, —, 27368.50 | 4733.87 | 0.023907 | 0.000010 | 12 ok |
| skewed | 2 | t1 | 2268.00, 9186.50, —, 33465.50 | 4889.92 | 0.013173 | 0.000010 | 12 ok |
| skewed | 2 | S2 | 2212.50, 6055.00, —, 119888.50 | 4724.24 | 0.006431 | 0.000009 | 12 ok |
| skewed | 2 | t2-noc | 2270.50, 10433.00, —, 119504.50 | 4853.62 | 0.045369 | 0.000012 | 12 ok |
| skewed | 2 | t2 | 2244.00, 9641.00, —, 117871.50 | 4794.36 | 0.009257 | 0.000010 | 12 ok |
| skewed | 4 | K | 2013.50, 35905.50, —, 64060.50 | 8589.38 | 0.023765 | 0.000017 | 12 ok |
| skewed | 4 | K2 | 1990.00, 35966.50, —, 62635.00 | 8636.79 | 0.019785 | 0.000016 | 12 ok |
| skewed | 4 | P | 3046.00, 10803.50, —, 36671.00 | 8226.63 | 0.088209 | 0.000017 | 12 ok |
| skewed | 4 | X3c | 3137.50, 11180.50, —, 38788.50 | 8368.75 | 0.089391 | 0.000016 | 12 ok |
| skewed | 4 | t1-noc | 2991.50, 10419.50, —, 36180.50 | 8182.55 | 0.078594 | 0.000016 | 12 ok |
| skewed | 4 | t1 | 3039.00, 10709.50, —, 37461.50 | 8168.92 | 0.086501 | 0.000017 | 12 ok |
| skewed | 4 | S2 | 3060.00, 10894.00, —, 36645.50 | 8146.59 | 0.085790 | 0.000018 | 12 ok |
| skewed | 4 | t2-noc | 3079.50, 10805.50, —, 41797.00 | 8244.45 | 0.088478 | 0.000016 | 12 ok |
| skewed | 4 | t2 | 3127.50, 10829.50, —, 39635.00 | 8264.01 | 0.087799 | 0.000015 | 12 ok |
| skewed | 8 | K | 1916.50, 37985.00, —, 62094.50 | 10767.22 | 0.128199 | 0.000018 | 12 ok |
| skewed | 8 | K2 | 1921.50, 38200.50, —, 67869.50 | 10787.27 | 0.131824 | 0.000021 | 12 ok |
| skewed | 8 | P | 3015.50, 9605.00, —, 34570.50 | 8848.38 | 0.156276 | 0.000020 | 12 ok |
| skewed | 8 | X3c | 3019.50, 9490.00, —, 29215.50 | 8766.66 | 0.148286 | 0.000016 | 12 ok |
| skewed | 8 | t1-noc | 2984.50, 9250.00, —, 29932.00 | 8764.15 | 0.137352 | 0.000018 | 12 ok |
| skewed | 8 | t1 | 3031.00, 9597.50, —, 31592.50 | 8819.89 | 0.150393 | 0.000018 | 12 ok |
| skewed | 8 | S2 | 3036.00, 9595.50, —, 35306.50 | 8786.28 | 0.148763 | 0.000016 | 12 ok |
| skewed | 8 | t2-noc | 3031.50, 9598.50, —, 34773.50 | 8669.18 | 0.151226 | 0.000016 | 12 ok |
| skewed | 8 | t2 | 3076.00, 9635.00, —, 31540.00 | 8853.95 | 0.150215 | 0.000018 | 12 ok |
| spawn | 2 | K | 2174.50, 39370.00, —, 61273.00 | 4623.26 | 0.005001 | 0.000009 | 12 ok |
| spawn | 2 | K2 | 2193.50, 39207.50, —, 63604.50 | 4626.15 | 0.006692 | 0.000009 | 12 ok |
| spawn | 2 | P | 3135.50, 15098.00, —, 47110.00 | 4720.59 | 0.028074 | 0.000009 | 12 ok |
| spawn | 2 | X3c | 3134.00, 15037.50, —, 49325.50 | 4628.94 | 0.017976 | 0.000010 | 12 ok |
| spawn | 2 | t1-noc | 3043.50, 15815.00, —, 50439.50 | 4710.16 | 0.037023 | 0.000008 | 12 ok |
| spawn | 2 | t1 | 3014.50, 14646.00, —, 47851.00 | 4633.26 | 0.028151 | 0.000008 | 12 ok |
| spawn | 2 | S2 | 3220.50, 14942.00, —, 48549.50 | 4651.17 | 0.018917 | 0.000007 | 12 ok |
| spawn | 2 | t2-noc | 3125.00, 14775.50, —, 48307.50 | 4714.10 | 0.029255 | 0.000009 | 12 ok |
| spawn | 2 | t2 | 3165.50, 14939.50, —, 47166.50 | 4633.51 | 0.031654 | 0.000008 | 12 ok |
| spawn | 8 | K | 1954.50, 38639.50, —, 64150.50 | 8510.39 | 0.129768 | 0.000012 | 12 ok |
| spawn | 8 | K2 | 1960.50, 38597.50, —, 64001.50 | 8551.15 | 0.129518 | 0.000013 | 12 ok |
| spawn | 8 | P | 3014.00, 9685.00, —, 33507.00 | 6632.13 | 0.168626 | 0.000008 | 12 ok |
| spawn | 8 | X3c | 3116.00, 9631.50, —, 33458.00 | 6665.25 | 0.156105 | 0.000008 | 12 ok |
| spawn | 8 | t1-noc | 3080.50, 9635.50, —, 32190.00 | 6740.69 | 0.149845 | 0.000013 | 12 ok |
| spawn | 8 | t1 | 3077.50, 9622.00, —, 36219.00 | 6570.86 | 0.157649 | 0.000010 | 12 ok |
| spawn | 8 | S2 | 3041.50, 9659.00, —, 36528.00 | 6635.21 | 0.163606 | 0.000010 | 12 ok |
| spawn | 8 | t2-noc | 3058.50, 9742.00, —, 34181.50 | 6605.54 | 0.156427 | 0.000012 | 12 ok |
| spawn | 8 | t2 | 3094.00, 9625.00, —, 33114.00 | 6608.72 | 0.157315 | 0.000009 | 12 ok |
| codec-stream-20k-10 | 2 | K | 27118.50, 28780.50, 31393.00, 59505.50 | 63906.07 | 4.114733 | 0.000033 | 12 ok |
| codec-stream-20k-10 | 2 | K2 | 27199.50, 28948.50, 31334.50, 97746.50 | 50259.42 | 4.393367 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 2 | P | 27102.00, 28733.00, 31096.50, 43728.50 | 53346.53 | 4.458517 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 2 | X3c | 21382.50, 26783.00, 29615.00, 47904.00 | 48647.75 | 3.001617 | 0.000017 | 12 ok |
| codec-stream-20k-10 | 2 | t1-noc | 21009.00, 23478.00, 31189.50, 71078.00 | 48355.43 | 3.001017 | 0.000033 | 12 ok |
| codec-stream-20k-10 | 2 | t1 | 21204.00, 22719.00, 28214.00, 39237.50 | 48416.00 | 3.001617 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 2 | S2 | 21098.50, 26294.00, 28570.00, 150565.00 | 48425.83 | 2.999117 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 2 | t2-noc | 21037.50, 26985.50, 28080.00, 39218.00 | 47766.52 | 2.516500 | 0.000050 | 12 ok |
| codec-stream-20k-10 | 2 | t2 | 21075.00, 22410.50, 28384.00, 46556.50 | 48225.58 | 2.508083 | 0.000033 | 12 ok |
| codec-stream-20k-10 | 8 | K | 27025.50, 28487.50, 30934.50, 45052.00 | 51236.68 | 4.402667 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | K2 | 27265.00, 29081.50, 31884.50, 134064.50 | 59769.83 | 4.414067 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | P | 27164.50, 28913.50, 31604.50, 49543.00 | 50919.25 | 4.476050 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | X3c | 21192.50, 22344.00, 28223.00, 41668.00 | 48470.07 | 3.000133 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | t1-noc | 21135.00, 23379.00, 28331.00, 44328.00 | 48328.07 | 2.997700 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | t1 | 21053.00, 26733.50, 31250.50, 409067.50 | 48554.05 | 2.998567 | 0.000033 | 12 ok |
| codec-stream-20k-10 | 8 | S2 | 21026.00, 22294.50, 27919.00, 35231.50 | 48444.88 | 2.998933 | 0.000017 | 12 ok |
| codec-stream-20k-10 | 8 | t2-noc | 21316.50, 25000.50, 28697.50, 43712.00 | 48162.88 | 2.519317 | 0.000000 | 12 ok |
| codec-stream-20k-10 | 8 | t2 | 21164.00, 24688.00, 28206.50, 37542.00 | 48412.55 | 2.513883 | 0.000000 | 12 ok |
| fan-out | 4 | K | —, —, —, — | 7817.46 | 0.029755 | 0.000000 | 12 ok |
| fan-out | 4 | K2 | —, —, —, — | 7893.16 | 0.028046 | 0.000015 | 12 ok |
| fan-out | 4 | P | —, —, —, — | 7247.83 | 0.028534 | 0.000000 | 12 ok |
| fan-out | 4 | X3c | —, —, —, — | 7336.62 | 0.026154 | 0.000000 | 12 ok |
| fan-out | 4 | t1-noc | —, —, —, — | 7249.36 | 0.028091 | 0.000000 | 12 ok |
| fan-out | 4 | t1 | —, —, —, — | 7342.10 | 0.026291 | 0.000000 | 12 ok |
| fan-out | 4 | S2 | —, —, —, — | 7288.02 | 0.027512 | 0.000015 | 12 ok |
| fan-out | 4 | t2-noc | —, —, —, — | 7294.48 | 0.029785 | 0.000000 | 12 ok |
| fan-out | 4 | t2 | —, —, —, — | 7304.67 | 0.026031 | 0.000000 | 12 ok |
| global-transfer | 4 | K | —, —, —, — | 8390.18 | 0.036407 | 0.000000 | 18 ok |
| global-transfer | 4 | K2 | —, —, —, — | 8486.48 | 0.036514 | 0.000000 | 18 ok |
| global-transfer | 4 | P | —, —, —, — | 7817.87 | 0.034195 | 0.000000 | 18 ok |
| global-transfer | 4 | X3c | —, —, —, — | 7833.51 | 0.033386 | 0.000015 | 18 ok |
| global-transfer | 4 | t1-noc | —, —, —, — | 7890.67 | 0.033340 | 0.000000 | 18 ok |
| global-transfer | 4 | t1 | —, —, —, — | 7928.21 | 0.032837 | 0.000015 | 18 ok |
| global-transfer | 4 | S2 | —, —, —, — | 7895.49 | 0.032089 | 0.000000 | 18 ok |
| global-transfer | 4 | t2-noc | —, —, —, — | 7954.96 | 0.034546 | 0.000000 | 18 ok |
| global-transfer | 4 | t2 | —, —, —, — | 7851.64 | 0.035583 | 0.000000 | 18 ok |
| yield | 1 | K | —, —, —, — | 63.52 | 0.000088 | 0.000000 | 12 ok |
| yield | 1 | K2 | —, —, —, — | 62.78 | 0.000080 | 0.000000 | 12 ok |
| yield | 1 | P | —, —, —, — | 63.02 | 0.000092 | 0.000000 | 12 ok |
| yield | 1 | X3c | —, —, —, — | 63.42 | 0.000084 | 0.000000 | 12 ok |
| yield | 1 | t1-noc | —, —, —, — | 61.79 | 0.000084 | 0.000000 | 12 ok |
| yield | 1 | t1 | —, —, —, — | 61.92 | 0.000076 | 0.000000 | 12 ok |
| yield | 1 | S2 | —, —, —, — | 63.50 | 0.000084 | 0.000000 | 12 ok |
| yield | 1 | t2-noc | —, —, —, — | 61.40 | 0.000084 | 0.000000 | 12 ok |
| yield | 1 | t2 | —, —, —, — | 63.66 | 0.000084 | 0.000000 | 12 ok |
| self_wake_1 | 1 | K | —, —, —, — | 34.06 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | K2 | —, —, —, — | 33.95 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | P | —, —, —, — | 34.03 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | X3c | —, —, —, — | 35.22 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | t1-noc | —, —, —, — | 33.56 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | t1 | —, —, —, — | 33.51 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | S2 | —, —, —, — | 34.63 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | t2-noc | —, —, —, — | 34.40 | 0.000003 | 0.000000 | 12 ok |
| self_wake_1 | 1 | t2 | —, —, —, — | 34.68 | 0.000003 | 0.000000 | 12 ok |
