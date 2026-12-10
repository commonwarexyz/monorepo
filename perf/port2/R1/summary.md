# R1 — Attribution of #5634 and D

41 case and worker cells, 8 arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

Pa/K adds (a), Pab/Pa adds (b), Pabc/Pab adds (c), and P/Pabc adds (d). X1/P replaces (d) with fixed D. X2/X1 removes (b) while keeping fixed D.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| Pa/K | 3 | 0 | 38 | 0 |
| Pab/Pa | 0 | 1 | 40 | 0 |
| Pabc/Pab | 3 | 0 | 38 | 0 |
| P/Pabc | 1 | 0 | 40 | 0 |
| X1/P | 0 | 0 | 41 | 0 |
| X2/X1 | 1 | 0 | 40 | 0 |

Largest floor-clearing effects by direction

- `foreign17` on 4 workers, Pabc/Pab 0.6479 [0.6463, 0.6578] · faster.
- `foreign17` on 8 workers, Pabc/Pab 0.6798 [0.6751, 0.6843] · faster.
- `foreign17` on 2 workers, P/Pabc 0.7570 [0.7545, 0.8781] · faster.
- `spawnmany` on 8 workers, Pa/K 0.8834 [0.8603, 0.9352] · faster.
- `spawnmany` on 4 workers, Pa/K 0.9159 [0.9072, 0.9490] · faster.
- `foreign17` on 2 workers, Pabc/Pab 0.9437 [0.9434, 0.9445] · faster.
- `self_wake_1` on 1 workers, Pab/Pa 1.0195 [1.0189, 1.0206] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| spawn | 2 | 0.9955 [0.9763, 1.0176] | 4.77% | 10/10 | — |
| spawn | 4 | 1.0028 [0.9772, 1.0238] | 4.93% | 10/10 | — |
| spawn | 8 | 0.9889 [0.9674, 1.0148] | 3.77% | 10/10 | — |
| skewed | 2 | 0.9858 [0.9629, 1.0137] | 4.01% | 10/10 | — |
| skewed | 4 | 1.0023 [0.9564, 1.0248] | 3.92% | 10/10 | — |
| skewed | 8 | 1.0098 [0.9726, 1.0300] | 4.93% | 10/10 | — |
| skewed-22 | 2 | 0.9885 [0.9729, 1.0038] | 3.17% | 10/10 | — |
| skewed-22 | 4 | 1.0041 [0.9928, 1.0238] | 4.97% | 10/10 | — |
| skewed-22 | 8 | 0.9989 [0.9762, 1.0192] | 4.17% | 10/10 | — |
| spawnmany | 2 | 0.9961 [0.9414, 1.0376] | 8.64% | 10/10 | — |
| spawnmany | 4 | 1.0039 [0.9969, 1.0362] | 4.55% | 10/10 | — |
| spawnmany | 8 | 0.9725 [0.9555, 1.0166] | 5.23% | 10/10 | — |
| foreign17 | 2 | 1.0000 [0.9998, 1.0003] | 1.00% | 10/10 | — |
| foreign17 | 4 | 1.0000 [0.9999, 1.0002] | 1.00% | 10/10 | — |
| foreign17 | 8 | 1.0001 [0.9997, 1.0010] | 1.00% | 10/10 | — |
| foreign1 | 2 | 0.9999 [0.9983, 1.0016] | 1.00% | 10/10 | — |
| foreign1 | 4 | 0.9998 [0.9983, 1.0016] | 1.00% | 10/10 | — |
| foreign1 | 8 | 0.9984 [0.9963, 1.0009] | 1.00% | 10/10 | — |
| foreign17-1pw | 2 | 0.9999 [0.9997, 1.0001] | 1.00% | 10/10 | — |
| foreign17-1pw | 4 | 1.0000 [0.9999, 1.0000] | 1.00% | 10/10 | — |
| foreign17-1pw | 8 | 0.9999 [0.9998, 1.0001] | 1.00% | 10/10 | — |
| sparse-lone-50 | 2 | 1.0025 [0.9793, 1.0218] | 2.73% | 10/10 | — |
| sparse-lone-50 | 4 | 1.0122 [0.9712, 1.0328] | 5.07% | 10/10 | — |
| sparse-lone-50 | 8 | 1.0145 [1.0019, 1.0253] | 3.98% | 10/10 | — |
| sparse-lone-1000 | 2 | 1.0019 [0.9995, 1.0034] | 1.00% | 10/10 | — |
| sparse-lone-1000 | 4 | 0.9991 [0.9961, 1.0032] | 1.00% | 10/10 | — |
| sparse-lone-1000 | 8 | 0.9989 [0.9969, 1.0012] | 1.00% | 10/10 | — |
| sparse-lone-50-busy | 2 | 1.0043 [0.9968, 1.0194] | 3.14% | 10/10 | — |
| sparse-lone-50-busy | 4 | 0.9987 [0.9632, 1.0371] | 6.38% | 10/10 | — |
| sparse-lone-50-busy | 8 | 1.0100 [0.9754, 1.0569] | 8.79% | 10/10 | — |
| broadcast-n-16 | 2 | 1.0026 [0.9622, 1.0560] | 7.11% | 10/10 | — |
| broadcast-n-16 | 4 | 1.0037 [0.9829, 1.0300] | 4.41% | 10/10 | — |
| broadcast-n-16 | 8 | 1.0109 [0.9937, 1.0404] | 6.72% | 10/10 | — |
| ping4 | 2 | 1.0272 [0.8680, 1.1345] | 29.88% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| ping4 | 4 | 1.2203 [0.9893, 1.4188] | 44.43% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| ping4 | 8 | 0.9722 [0.8183, 1.0225] | 31.08% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| fan-out | 4 | 1.0108 [0.9806, 1.0280] | 4.57% | 10/10 | — |
| spawn_join_1 | 1 | 1.0021 [0.9973, 1.0049] | 1.00% | 10/10 | — |
| spawn_join_64 | 1 | 0.9992 [0.9920, 1.0012] | 1.19% | 10/10 | — |
| self_wake_1 | 1 | 0.9999 [0.9938, 1.0027] | 1.03% | 10/10 | — |
| yield | 1 | 1.0000 [1.0000, 1.0000] | 1.00% | 10/10 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| spawn | 2 | K | ns/op | 2260.55 [2224.36, 2325.06] | 1.0000 [1.0000, 1.0000] · within floor | 0.9930 [0.9712, 1.0089] · within floor |
| spawn | 2 | K2 | ns/op | 2250.41 [2221.11, 2308.48] | 0.9955 [0.9763, 1.0176] · within floor | 0.9885 [0.9713, 1.0110] · within floor |
| spawn | 2 | Pa | ns/op | 2273.97 [2245.41, 2328.47] | 1.0059 [0.9783, 1.0318] · within floor | 0.9989 [0.9750, 1.0365] · within floor |
| spawn | 2 | Pab | ns/op | 2318.22 [2295.16, 2403.39] | 1.0255 [1.0029, 1.0562] · within floor | 1.0183 [0.9964, 1.0444] · within floor |
| spawn | 2 | Pabc | ns/op | 2330.26 [2249.59, 2403.69] | 1.0308 [0.9961, 1.0643] · within floor | 1.0236 [0.9860, 1.0650] · within floor |
| spawn | 2 | P | ns/op | 2276.53 [2221.94, 2365.28] | 1.0071 [0.9911, 1.0296] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 2 | X1 | ns/op | 2359.27 [2250.46, 2451.74] | 1.0437 [0.9933, 1.0720] · within floor | 1.0363 [0.9827, 1.0745] · within floor |
| spawn | 2 | X2 | ns/op | 2269.70 [2216.92, 2353.43] | 1.0040 [0.9809, 1.0250] · within floor | 0.9970 [0.9736, 1.0247] · within floor |
| spawn | 4 | K | ns/op | 2279.00 [2244.61, 2348.03] | 1.0000 [1.0000, 1.0000] · within floor | 0.9396 [0.9109, 0.9716] · within floor |
| spawn | 4 | K2 | ns/op | 2285.45 [2226.72, 2356.05] | 1.0028 [0.9772, 1.0238] · within floor | 0.9423 [0.9113, 0.9773] · within floor |
| spawn | 4 | Pa | ns/op | 2327.38 [2229.70, 2423.63] | 1.0212 [0.9839, 1.0681] · within floor | 0.9596 [0.9053, 1.0108] · within floor |
| spawn | 4 | Pab | ns/op | 2226.21 [2162.69, 2292.95] | 0.9768 [0.9518, 0.9932] · within floor | 0.9179 [0.8850, 0.9571] · within floor |
| spawn | 4 | Pabc | ns/op | 2354.25 [2233.95, 2406.26] | 1.0330 [0.9939, 1.0521] · within floor | 0.9706 [0.9275, 1.0143] · within floor |
| spawn | 4 | P | ns/op | 2425.45 [2348.19, 2523.06] | 1.0643 [1.0292, 1.0978] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 4 | X1 | ns/op | 2443.71 [2329.47, 2477.30] | 1.0723 [1.0340, 1.0840] · within floor | 1.0075 [0.9591, 1.0420] · within floor |
| spawn | 4 | X2 | ns/op | 2422.21 [2368.62, 2507.43] | 1.0628 [1.0377, 1.0831] · within floor | 0.9987 [0.9577, 1.0409] · within floor |
| spawn | 8 | K | ns/op | 2274.39 [2223.49, 2342.22] | 1.0000 [1.0000, 1.0000] · within floor | 0.9729 [0.9573, 1.0006] · within floor |
| spawn | 8 | K2 | ns/op | 2249.09 [2202.41, 2295.21] | 0.9889 [0.9674, 1.0148] · within floor | 0.9621 [0.9435, 0.9856] · within floor |
| spawn | 8 | Pa | ns/op | 2224.22 [2167.45, 2266.40] | 0.9779 [0.9500, 1.0004] · within floor | 0.9515 [0.9343, 0.9680] · within floor |
| spawn | 8 | Pab | ns/op | 2208.75 [2186.43, 2279.30] | 0.9711 [0.9508, 0.9872] · within floor | 0.9449 [0.9380, 0.9597] · faster |
| spawn | 8 | Pabc | ns/op | 2221.49 [2145.45, 2257.65] | 0.9767 [0.9448, 0.9994] · within floor | 0.9503 [0.9288, 0.9663] · within floor |
| spawn | 8 | P | ns/op | 2337.62 [2283.08, 2392.58] | 1.0278 [0.9994, 1.0446] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 8 | X1 | ns/op | 2313.42 [2266.94, 2338.34] | 1.0172 [0.9956, 1.0344] · within floor | 0.9896 [0.9766, 1.0041] · within floor |
| spawn | 8 | X2 | ns/op | 2315.61 [2239.27, 2377.67] | 1.0181 [0.9841, 1.0387] · within floor | 0.9906 [0.9582, 1.0107] · within floor |
| skewed | 2 | K | ns/op | 2337.51 [2262.23, 2394.08] | 1.0000 [1.0000, 1.0000] · within floor | 0.9568 [0.9223, 1.0046] · within floor |
| skewed | 2 | K2 | ns/op | 2304.41 [2256.09, 2384.38] | 0.9858 [0.9629, 1.0137] · within floor | 0.9433 [0.9145, 0.9818] · within floor |
| skewed | 2 | Pa | ns/op | 2360.75 [2298.02, 2663.66] | 1.0099 [0.9817, 1.1127] · within floor | 0.9663 [0.9277, 1.0764] · within floor |
| skewed | 2 | Pab | ns/op | 2376.83 [2280.66, 2523.97] | 1.0168 [0.9758, 1.0646] · within floor | 0.9729 [0.9273, 1.0344] · within floor |
| skewed | 2 | Pabc | ns/op | 2555.09 [2440.28, 2638.41] | 1.0931 [1.0420, 1.1323] · slower | 1.0459 [0.9776, 1.0977] · within floor |
| skewed | 2 | P | ns/op | 2442.95 [2333.48, 2588.40] | 1.0451 [0.9954, 1.0840] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 2 | X1 | ns/op | 2344.77 [2250.96, 2573.65] | 1.0031 [0.9744, 1.0609] · within floor | 0.9598 [0.9096, 1.0200] · within floor |
| skewed | 2 | X2 | ns/op | 2342.22 [2265.96, 2372.50] | 1.0020 [0.9787, 1.0181] · within floor | 0.9588 [0.9268, 0.9909] · within floor |
| skewed | 4 | K | ns/op | 2174.74 [2127.90, 2253.52] | 1.0000 [1.0000, 1.0000] · within floor | 0.9558 [0.9386, 0.9887] · within floor |
| skewed | 4 | K2 | ns/op | 2179.81 [2107.37, 2207.40] | 1.0023 [0.9564, 1.0248] · within floor | 0.9580 [0.9243, 0.9805] · within floor |
| skewed | 4 | Pa | ns/op | 2241.34 [2147.75, 2279.39] | 1.0306 [0.9779, 1.0511] · within floor | 0.9851 [0.9452, 0.9999] · within floor |
| skewed | 4 | Pab | ns/op | 2212.98 [2159.81, 2244.86] | 1.0176 [0.9810, 1.0387] · within floor | 0.9726 [0.9553, 0.9890] · within floor |
| skewed | 4 | Pabc | ns/op | 2152.45 [2125.54, 2251.61] | 0.9897 [0.9521, 1.0288] · within floor | 0.9460 [0.9307, 0.9913] · within floor |
| skewed | 4 | P | ns/op | 2275.26 [2207.47, 2307.30] | 1.0462 [1.0127, 1.0654] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 4 | X1 | ns/op | 2225.23 [2154.90, 2272.43] | 1.0232 [0.9857, 1.0416] · within floor | 0.9780 [0.9592, 0.9933] · within floor |
| skewed | 4 | X2 | ns/op | 2264.88 [2183.52, 2279.28] | 1.0414 [1.0050, 1.0641] · within floor | 0.9954 [0.9799, 1.0089] · within floor |
| skewed | 8 | K | ns/op | 2273.88 [2221.93, 2341.60] | 1.0000 [1.0000, 1.0000] · within floor | 0.9806 [0.9611, 1.0050] · within floor |
| skewed | 8 | K2 | ns/op | 2296.16 [2211.85, 2343.25] | 1.0098 [0.9726, 1.0300] · within floor | 0.9902 [0.9475, 1.0064] · within floor |
| skewed | 8 | Pa | ns/op | 2176.76 [2127.65, 2262.27] | 0.9573 [0.9396, 0.9897] · within floor | 0.9387 [0.9203, 0.9731] · within floor |
| skewed | 8 | Pab | ns/op | 2182.20 [2147.12, 2257.42] | 0.9597 [0.9448, 0.9796] · within floor | 0.9410 [0.9241, 0.9771] · within floor |
| skewed | 8 | Pabc | ns/op | 2195.72 [2124.38, 2257.23] | 0.9656 [0.9414, 0.9917] · within floor | 0.9469 [0.9194, 0.9707] · within floor |
| skewed | 8 | P | ns/op | 2318.92 [2238.40, 2370.23] | 1.0198 [0.9950, 1.0392] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 8 | X1 | ns/op | 2300.81 [2215.10, 2341.91] | 1.0118 [0.9871, 1.0337] · within floor | 0.9922 [0.9738, 1.0203] · within floor |
| skewed | 8 | X2 | ns/op | 2335.26 [2256.62, 2378.14] | 1.0270 [0.9968, 1.0546] · within floor | 1.0070 [0.9793, 1.0277] · within floor |
| skewed-22 | 2 | K | ns/op | 2338.49 [2302.62, 2379.53] | 1.0000 [1.0000, 1.0000] · within floor | 0.9822 [0.9433, 0.9991] · within floor |
| skewed-22 | 2 | K2 | ns/op | 2311.66 [2265.42, 2356.83] | 0.9885 [0.9729, 1.0038] · within floor | 0.9709 [0.9237, 0.9909] · within floor |
| skewed-22 | 2 | Pa | ns/op | 2350.97 [2329.79, 2477.85] | 1.0053 [0.9943, 1.0354] · within floor | 0.9874 [0.9485, 1.0125] · within floor |
| skewed-22 | 2 | Pab | ns/op | 2318.92 [2261.15, 2535.49] | 0.9916 [0.9695, 1.0491] · within floor | 0.9740 [0.9304, 1.0201] · within floor |
| skewed-22 | 2 | Pabc | ns/op | 2453.00 [2427.18, 2694.91] | 1.0490 [1.0425, 1.1086] · slower | 1.0303 [0.9870, 1.0932] · within floor |
| skewed-22 | 2 | P | ns/op | 2380.88 [2301.37, 2483.88] | 1.0181 [1.0002, 1.0608] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed-22 | 2 | X1 | ns/op | 2393.73 [2341.45, 2476.54] | 1.0236 [1.0037, 1.0559] · within floor | 1.0054 [0.9636, 1.0440] · within floor |
| skewed-22 | 2 | X2 | ns/op | 2398.50 [2328.32, 2441.34] | 1.0257 [1.0076, 1.0374] · within floor | 1.0074 [0.9652, 1.0252] · within floor |
| skewed-22 | 4 | K | ns/op | 2101.23 [2076.00, 2145.16] | 1.0000 [1.0000, 1.0000] · within floor | 0.9530 [0.9416, 0.9652] · within floor |
| skewed-22 | 4 | K2 | ns/op | 2109.87 [2099.39, 2163.91] | 1.0041 [0.9928, 1.0238] · within floor | 0.9569 [0.9465, 0.9697] · within floor |
| skewed-22 | 4 | Pa | ns/op | 2179.16 [2134.08, 2355.85] | 1.0371 [1.0190, 1.0945] · within floor | 0.9884 [0.9651, 1.0559] · within floor |
| skewed-22 | 4 | Pab | ns/op | 2151.35 [2119.17, 2170.30] | 1.0239 [1.0087, 1.0334] · within floor | 0.9757 [0.9610, 0.9848] · within floor |
| skewed-22 | 4 | Pabc | ns/op | 2153.13 [2123.04, 2207.99] | 1.0247 [1.0110, 1.0491] · within floor | 0.9766 [0.9646, 0.9972] · within floor |
| skewed-22 | 4 | P | ns/op | 2204.83 [2178.63, 2234.56] | 1.0493 [1.0360, 1.0623] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed-22 | 4 | X1 | ns/op | 2215.70 [2183.93, 2225.20] | 1.0545 [1.0354, 1.0642] · within floor | 1.0049 [0.9880, 1.0157] · within floor |
| skewed-22 | 4 | X2 | ns/op | 2197.43 [2166.79, 2265.17] | 1.0458 [1.0320, 1.0653] · within floor | 0.9966 [0.9840, 1.0161] · within floor |
| skewed-22 | 8 | K | ns/op | 2314.20 [2255.16, 2348.64] | 1.0000 [1.0000, 1.0000] · within floor | 0.9959 [0.9814, 1.0070] · within floor |
| skewed-22 | 8 | K2 | ns/op | 2311.68 [2251.08, 2349.95] | 0.9989 [0.9762, 1.0192] · within floor | 0.9948 [0.9746, 1.0100] · within floor |
| skewed-22 | 8 | Pa | ns/op | 2236.98 [2182.09, 2283.13] | 0.9666 [0.9470, 0.9839] · within floor | 0.9627 [0.9440, 0.9782] · within floor |
| skewed-22 | 8 | Pab | ns/op | 2212.55 [2176.63, 2304.28] | 0.9561 [0.9364, 0.9772] · within floor | 0.9522 [0.9382, 0.9738] · within floor |
| skewed-22 | 8 | Pabc | ns/op | 2213.91 [2188.62, 2271.96] | 0.9567 [0.9435, 0.9750] · within floor | 0.9527 [0.9389, 0.9707] · within floor |
| skewed-22 | 8 | P | ns/op | 2323.70 [2290.57, 2352.91] | 1.0041 [0.9930, 1.0190] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed-22 | 8 | X1 | ns/op | 2296.99 [2234.48, 2353.44] | 0.9926 [0.9708, 1.0095] · within floor | 0.9885 [0.9690, 1.0040] · within floor |
| skewed-22 | 8 | X2 | ns/op | 2295.16 [2196.71, 2368.88] | 0.9918 [0.9627, 1.0193] · within floor | 0.9877 [0.9585, 1.0119] · within floor |
| spawnmany | 2 | K | ns/op | 1104.19 [1053.81, 1151.34] | 1.0000 [1.0000, 1.0000] · within floor | 1.0095 [0.9524, 1.0531] · within floor |
| spawnmany | 2 | K2 | ns/op | 1099.93 [1046.75, 1125.25] | 0.9961 [0.9414, 1.0376] · within floor | 1.0056 [0.9501, 1.0472] · within floor |
| spawnmany | 2 | Pa | ns/op | 1060.47 [1016.94, 1106.46] | 0.9604 [0.9153, 1.0115] · within floor | 0.9695 [0.9285, 1.0004] · within floor |
| spawnmany | 2 | Pab | ns/op | 1086.29 [1025.87, 1116.52] | 0.9838 [0.9543, 1.0015] · within floor | 0.9931 [0.9332, 1.0401] · within floor |
| spawnmany | 2 | Pabc | ns/op | 1067.86 [1037.87, 1152.14] | 0.9671 [0.9397, 1.0288] · within floor | 0.9763 [0.9443, 1.0493] · within floor |
| spawnmany | 2 | P | ns/op | 1093.82 [1057.44, 1144.59] | 0.9906 [0.9488, 1.0503] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 2 | X1 | ns/op | 1087.68 [1062.05, 1121.28] | 0.9850 [0.9574, 1.0416] · within floor | 0.9944 [0.9685, 1.0359] · within floor |
| spawnmany | 2 | X2 | ns/op | 1065.19 [1006.09, 1138.85] | 0.9647 [0.9271, 1.0219] · within floor | 0.9738 [0.9365, 1.0248] · within floor |
| spawnmany | 4 | K | ns/op | 692.07 [674.64, 699.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0415 [0.9911, 1.0861] · within floor |
| spawnmany | 4 | K2 | ns/op | 694.76 [688.26, 711.63] | 1.0039 [0.9969, 1.0362] · within floor | 1.0456 [1.0005, 1.1052] · within floor |
| spawnmany | 4 | Pa | ns/op | 633.88 [626.77, 651.83] | 0.9159 [0.9072, 0.9490] · faster | 0.9540 [0.9123, 1.0184] · within floor |
| spawnmany | 4 | Pab | ns/op | 665.60 [642.84, 698.94] | 0.9618 [0.9404, 0.9995] · within floor | 1.0017 [0.9605, 1.0425] · within floor |
| spawnmany | 4 | Pabc | ns/op | 655.24 [636.29, 693.55] | 0.9468 [0.9275, 0.9817] · within floor | 0.9861 [0.9359, 1.0493] · within floor |
| spawnmany | 4 | P | ns/op | 664.48 [633.91, 697.66] | 0.9601 [0.9210, 1.0097] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 4 | X1 | ns/op | 664.39 [631.67, 703.55] | 0.9600 [0.9235, 1.0333] · within floor | 0.9999 [0.9316, 1.0967] · within floor |
| spawnmany | 4 | X2 | ns/op | 646.21 [633.92, 668.59] | 0.9337 [0.9155, 0.9663] · within floor | 0.9725 [0.9287, 1.0170] · within floor |
| spawnmany | 8 | K | ns/op | 466.20 [437.85, 475.39] | 1.0000 [1.0000, 1.0000] · within floor | 1.0216 [0.9710, 1.0722] · within floor |
| spawnmany | 8 | K2 | ns/op | 453.36 [437.41, 466.43] | 0.9725 [0.9555, 1.0166] · within floor | 0.9935 [0.9738, 1.0373] · within floor |
| spawnmany | 8 | Pa | ns/op | 411.84 [397.58, 419.03] | 0.8834 [0.8603, 0.9352] · faster | 0.9025 [0.8722, 0.9332] · faster |
| spawnmany | 8 | Pab | ns/op | 427.77 [402.05, 460.04] | 0.9176 [0.8621, 0.9870] · within floor | 0.9374 [0.8726, 1.0116] · within floor |
| spawnmany | 8 | Pabc | ns/op | 421.54 [387.09, 467.05] | 0.9042 [0.8673, 0.9960] · within floor | 0.9238 [0.8752, 1.0176] · within floor |
| spawnmany | 8 | P | ns/op | 456.32 [426.10, 468.23] | 0.9788 [0.9326, 1.0299] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 8 | X1 | ns/op | 415.57 [406.43, 462.66] | 0.8914 [0.8700, 0.9724] · within floor | 0.9107 [0.8811, 0.9935] · within floor |
| spawnmany | 8 | X2 | ns/op | 409.57 [399.76, 415.88] | 0.8785 [0.8644, 0.9193] · faster | 0.8975 [0.8776, 0.9323] · faster |
| foreign17 | 2 | K | ns/op | 316730.20 [316690.94, 316785.52] | 1.0000 [1.0000, 1.0000] · within floor | 1.3996 [1.2062, 1.4042] · slower |
| foreign17 | 2 | K2 | ns/op | 316719.49 [316653.29, 316828.01] | 1.0000 [0.9998, 1.0003] · within floor | 1.3995 [1.2063, 1.4043] · slower |
| foreign17 | 2 | Pa | ns/op | 316676.91 [316610.54, 316753.03] | 0.9998 [0.9997, 1.0000] · within floor | 1.3993 [1.2059, 1.4040] · slower |
| foreign17 | 2 | Pab | ns/op | 316805.20 [316700.79, 316859.70] | 1.0002 [1.0000, 1.0004] · within floor | 1.3999 [1.2065, 1.4046] · slower |
| foreign17 | 2 | Pabc | ns/op | 298953.45 [298877.29, 299221.78] | 0.9439 [0.9436, 0.9446] · faster | 1.3210 [1.1386, 1.3255] · slower |
| foreign17 | 2 | P | ns/op | 226303.47 [225481.68, 298736.73] | 0.7145 [0.7121, 0.8290] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 2 | X1 | ns/op | 225960.58 [225516.46, 234050.95] | 0.7134 [0.7121, 0.7156] · faster | 0.9985 [0.8614, 1.0025] · within floor |
| foreign17 | 2 | X2 | ns/op | 298719.28 [226430.74, 298993.44] | 0.9431 [0.7150, 0.9437] · faster | 1.3200 [1.0000, 1.3248] · within floor |
| foreign17 | 4 | K | ns/op | 295546.81 [295498.87, 295579.20] | 1.0000 [1.0000, 1.0000] · within floor | 1.5507 [1.5465, 1.5531] · slower |
| foreign17 | 4 | K2 | ns/op | 295544.33 [295485.23, 295600.84] | 1.0000 [0.9999, 1.0002] · within floor | 1.5507 [1.5465, 1.5531] · slower |
| foreign17 | 4 | Pa | ns/op | 295548.26 [295501.95, 295580.62] | 1.0000 [0.9999, 1.0001] · within floor | 1.5507 [1.5465, 1.5532] · slower |
| foreign17 | 4 | Pab | ns/op | 295568.08 [295502.04, 295608.86] | 1.0001 [0.9999, 1.0002] · within floor | 1.5508 [1.5466, 1.5533] · slower |
| foreign17 | 4 | Pabc | ns/op | 191488.83 [190851.51, 197344.60] | 0.6479 [0.6462, 0.6578] · faster | 1.0047 [1.0002, 1.0203] · within floor |
| foreign17 | 4 | P | ns/op | 190592.18 [190105.21, 191193.48] | 0.6449 [0.6440, 0.6466] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 4 | X1 | ns/op | 190833.51 [189386.01, 196516.73] | 0.6457 [0.6433, 0.6642] · faster | 1.0013 [0.9974, 1.0287] · within floor |
| foreign17 | 4 | X2 | ns/op | 190639.47 [189248.05, 191195.65] | 0.6450 [0.6426, 0.6462] · faster | 1.0002 [0.9966, 1.0024] · within floor |
| foreign17 | 8 | K | ns/op | 239178.06 [238945.72, 239236.83] | 1.0000 [1.0000, 1.0000] · within floor | 1.4850 [1.4798, 1.4921] · slower |
| foreign17 | 8 | K2 | ns/op | 239193.05 [238970.02, 239273.39] | 1.0001 [0.9997, 1.0010] · within floor | 1.4851 [1.4802, 1.4925] · slower |
| foreign17 | 8 | Pa | ns/op | 239205.79 [238996.67, 239229.45] | 1.0001 [0.9993, 1.0010] · within floor | 1.4851 [1.4805, 1.4926] · slower |
| foreign17 | 8 | Pab | ns/op | 239190.90 [238992.72, 239240.78] | 1.0001 [0.9991, 1.0010] · within floor | 1.4850 [1.4794, 1.4924] · slower |
| foreign17 | 8 | Pabc | ns/op | 162599.18 [160987.66, 164525.05] | 0.6798 [0.6751, 0.6841] · faster | 1.0095 [1.0002, 1.0175] · within floor |
| foreign17 | 8 | P | ns/op | 161066.69 [159689.48, 161749.98] | 0.6734 [0.6701, 0.6758] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17 | 8 | X1 | ns/op | 162105.90 [160645.08, 163721.28] | 0.6778 [0.6727, 0.6836] · faster | 1.0065 [0.9992, 1.0142] · within floor |
| foreign17 | 8 | X2 | ns/op | 161887.83 [160903.86, 163200.32] | 0.6769 [0.6732, 0.6801] · faster | 1.0051 [0.9985, 1.0132] · within floor |
| foreign1 | 2 | K | ns/op | 1505074.82 [1504832.28, 1507367.92] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9984, 1.0016] · within floor |
| foreign1 | 2 | K2 | ns/op | 1504914.50 [1504696.91, 1507540.47] | 0.9999 [0.9983, 1.0016] · within floor | 0.9999 [0.9983, 1.0009] · within floor |
| foreign1 | 2 | Pa | ns/op | 1504741.95 [1504717.14, 1505164.94] | 0.9998 [0.9983, 0.9999] · within floor | 0.9998 [0.9983, 1.0000] · within floor |
| foreign1 | 2 | Pab | ns/op | 1504800.89 [1504725.37, 1507247.86] | 0.9998 [0.9983, 1.0000] · within floor | 0.9998 [0.9983, 1.0001] · within floor |
| foreign1 | 2 | Pabc | ns/op | 1504884.92 [1504800.67, 1507515.76] | 0.9999 [0.9984, 1.0008] · within floor | 0.9999 [0.9984, 1.0001] · within floor |
| foreign1 | 2 | P | ns/op | 1505027.00 [1504818.87, 1507430.60] | 1.0000 [0.9984, 1.0016] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 2 | X1 | ns/op | 1507332.80 [1504931.00, 1508065.58] | 1.0015 [0.9985, 1.0016] · within floor | 1.0015 [0.9993, 1.0017] · within floor |
| foreign1 | 2 | X2 | ns/op | 1507313.01 [1504868.96, 1509921.91] | 1.0015 [0.9991, 1.0024] · within floor | 1.0015 [0.9992, 1.0017] · within floor |
| foreign1 | 4 | K | ns/op | 753738.09 [753476.61, 754933.32] | 1.0000 [1.0000, 1.0000] · within floor | 0.9992 [0.9983, 1.0013] · within floor |
| foreign1 | 4 | K2 | ns/op | 753609.99 [752539.47, 754947.32] | 0.9998 [0.9983, 1.0016] · within floor | 0.9990 [0.9976, 1.0006] · within floor |
| foreign1 | 4 | Pa | ns/op | 752457.38 [752372.43, 753725.62] | 0.9983 [0.9967, 1.0000] · within floor | 0.9975 [0.9967, 0.9998] · within floor |
| foreign1 | 4 | Pab | ns/op | 753761.90 [752396.57, 755083.11] | 1.0000 [0.9985, 1.0017] · within floor | 0.9992 [0.9984, 1.0016] · within floor |
| foreign1 | 4 | Pabc | ns/op | 753687.94 [752527.70, 755036.23] | 0.9999 [0.9986, 1.0009] · within floor | 0.9991 [0.9976, 1.0008] · within floor |
| foreign1 | 4 | P | ns/op | 754351.65 [753663.55, 754985.26] | 1.0008 [0.9987, 1.0017] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 4 | X1 | ns/op | 753695.31 [753501.11, 754207.95] | 0.9999 [0.9985, 1.0002] · within floor | 0.9991 [0.9983, 1.0000] · within floor |
| foreign1 | 4 | X2 | ns/op | 753675.31 [753397.75, 755244.19] | 0.9999 [0.9983, 1.0001] · within floor | 0.9991 [0.9983, 0.9999] · within floor |
| foreign1 | 8 | K | ns/op | 377626.89 [376362.62, 378550.62] | 1.0000 [1.0000, 1.0000] · within floor | 0.9989 [0.9966, 1.0010] · within floor |
| foreign1 | 8 | K2 | ns/op | 377030.43 [376953.63, 377617.49] | 0.9984 [0.9963, 1.0009] · within floor | 0.9973 [0.9962, 0.9985] · within floor |
| foreign1 | 8 | Pa | ns/op | 377030.18 [376788.44, 378601.59] | 0.9984 [0.9962, 1.0014] · within floor | 0.9973 [0.9961, 1.0001] · within floor |
| foreign1 | 8 | Pab | ns/op | 377694.98 [377497.78, 378430.42] | 1.0002 [0.9979, 1.0027] · within floor | 0.9991 [0.9979, 1.0001] · within floor |
| foreign1 | 8 | Pabc | ns/op | 377020.78 [376820.16, 379298.57] | 0.9984 [0.9963, 1.0023] · within floor | 0.9973 [0.9961, 1.0004] · within floor |
| foreign1 | 8 | P | ns/op | 378043.46 [377534.69, 378678.28] | 1.0011 [0.9990, 1.0035] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign1 | 8 | X1 | ns/op | 377011.25 [376864.15, 377809.89] | 0.9984 [0.9970, 1.0008] · within floor | 0.9973 [0.9963, 0.9993] · within floor |
| foreign1 | 8 | X2 | ns/op | 377633.43 [376887.42, 378455.00] | 1.0000 [0.9979, 1.0025] · within floor | 0.9989 [0.9965, 1.0004] · within floor |
| foreign17-1pw | 2 | K | ns/op | 316757.74 [316674.24, 316821.96] | 1.0000 [1.0000, 1.0000] · within floor | 1.0002 [1.0000, 1.0004] · within floor |
| foreign17-1pw | 2 | K2 | ns/op | 316716.59 [316599.91, 316840.86] | 0.9999 [0.9997, 1.0001] · within floor | 1.0001 [0.9999, 1.0003] · within floor |
| foreign17-1pw | 2 | Pa | ns/op | 316696.76 [316618.34, 316734.82] | 0.9998 [0.9996, 1.0000] · within floor | 1.0000 [0.9998, 1.0001] · within floor |
| foreign17-1pw | 2 | Pab | ns/op | 316736.73 [316629.99, 316777.99] | 0.9999 [0.9997, 1.0001] · within floor | 1.0001 [0.9999, 1.0003] · within floor |
| foreign17-1pw | 2 | Pabc | ns/op | 316680.60 [316592.41, 316710.25] | 0.9998 [0.9995, 0.9999] · within floor | 0.9999 [0.9997, 1.0001] · within floor |
| foreign17-1pw | 2 | P | ns/op | 316698.39 [316634.97, 316780.51] | 0.9998 [0.9996, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 2 | X1 | ns/op | 316711.51 [316668.59, 316751.90] | 0.9999 [0.9997, 1.0000] · within floor | 1.0000 [0.9999, 1.0002] · within floor |
| foreign17-1pw | 2 | X2 | ns/op | 316697.89 [316646.43, 316825.32] | 0.9998 [0.9996, 1.0001] · within floor | 1.0000 [0.9999, 1.0002] · within floor |
| foreign17-1pw | 4 | K | ns/op | 295506.99 [295491.83, 295523.13] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9999, 1.0001] · within floor |
| foreign17-1pw | 4 | K2 | ns/op | 295498.02 [295466.00, 295525.97] | 1.0000 [0.9999, 1.0000] · within floor | 1.0000 [0.9998, 1.0000] · within floor |
| foreign17-1pw | 4 | Pa | ns/op | 295489.67 [295457.97, 295518.11] | 0.9999 [0.9999, 1.0000] · within floor | 0.9999 [0.9998, 1.0000] · within floor |
| foreign17-1pw | 4 | Pab | ns/op | 295475.30 [295464.57, 295521.13] | 0.9999 [0.9999, 1.0000] · within floor | 0.9999 [0.9998, 1.0000] · within floor |
| foreign17-1pw | 4 | Pabc | ns/op | 295489.26 [295461.94, 295521.53] | 0.9999 [0.9999, 1.0000] · within floor | 0.9999 [0.9998, 1.0001] · within floor |
| foreign17-1pw | 4 | P | ns/op | 295510.06 [295476.40, 295544.96] | 1.0000 [0.9999, 1.0001] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 4 | X1 | ns/op | 295481.20 [295452.52, 295535.08] | 0.9999 [0.9998, 1.0000] · within floor | 0.9999 [0.9998, 1.0000] · within floor |
| foreign17-1pw | 4 | X2 | ns/op | 295508.95 [295464.31, 295573.56] | 1.0000 [0.9999, 1.0002] · within floor | 1.0000 [0.9999, 1.0001] · within floor |
| foreign17-1pw | 8 | K | ns/op | 239208.12 [239127.81, 239249.03] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [0.9998, 1.0009] · within floor |
| foreign17-1pw | 8 | K2 | ns/op | 239179.17 [239124.58, 239225.59] | 0.9999 [0.9998, 1.0001] · within floor | 0.9999 [0.9996, 1.0008] · within floor |
| foreign17-1pw | 8 | Pa | ns/op | 239174.73 [238971.66, 239214.68] | 0.9999 [0.9991, 1.0000] · within floor | 0.9998 [0.9989, 1.0008] · within floor |
| foreign17-1pw | 8 | Pab | ns/op | 239205.56 [238968.86, 239238.07] | 1.0000 [0.9995, 1.0001] · within floor | 1.0000 [0.9997, 1.0008] · within floor |
| foreign17-1pw | 8 | Pabc | ns/op | 239199.68 [239003.69, 239226.52] | 1.0000 [0.9996, 1.0001] · within floor | 0.9999 [0.9994, 1.0008] · within floor |
| foreign17-1pw | 8 | P | ns/op | 239214.33 [238993.28, 239258.32] | 1.0000 [0.9991, 1.0002] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| foreign17-1pw | 8 | X1 | ns/op | 239194.53 [238994.67, 239213.88] | 0.9999 [0.9992, 1.0001] · within floor | 0.9999 [0.9993, 1.0008] · within floor |
| foreign17-1pw | 8 | X2 | ns/op | 239226.35 [239031.93, 239297.70] | 1.0001 [0.9996, 1.0003] · within floor | 1.0001 [0.9995, 1.0010] · within floor |
| sparse-lone-50 | 2 | K | ns p99 | 53717.50 [52507.40, 55507.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9939 [0.9505, 1.0251] · within floor |
| sparse-lone-50 | 2 | K2 | ns p99 | 53854.00 [52875.50, 54653.20] | 1.0025 [0.9793, 1.0218] · within floor | 0.9964 [0.9675, 1.0130] · within floor |
| sparse-lone-50 | 2 | Pa | ns p99 | 53776.50 [52616.10, 56261.00] | 1.0011 [0.9772, 1.0291] · within floor | 0.9950 [0.9674, 1.0278] · within floor |
| sparse-lone-50 | 2 | Pab | ns p99 | 53617.00 [52514.50, 56534.40] | 0.9981 [0.9649, 1.0393] · within floor | 0.9920 [0.9596, 1.0438] · within floor |
| sparse-lone-50 | 2 | Pabc | ns p99 | 54466.50 [52747.30, 56965.00] | 1.0139 [0.9785, 1.0613] · within floor | 1.0078 [0.9641, 1.0695] · within floor |
| sparse-lone-50 | 2 | P | ns p99 | 54047.50 [52431.30, 56012.60] | 1.0061 [0.9755, 1.0509] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 2 | X1 | ns p99 | 53846.50 [52687.50, 55138.20] | 1.0024 [0.9643, 1.0284] · within floor | 0.9963 [0.9626, 1.0157] · within floor |
| sparse-lone-50 | 2 | X2 | ns p99 | 54142.50 [52382.00, 55057.10] | 1.0079 [0.9706, 1.0330] · within floor | 1.0018 [0.9570, 1.0247] · within floor |
| sparse-lone-50 | 4 | K | ns p99 | 53470.00 [53044.80, 56059.60] | 1.0000 [1.0000, 1.0000] · within floor | 0.9659 [0.9421, 0.9899] · within floor |
| sparse-lone-50 | 4 | K2 | ns p99 | 54120.00 [53222.10, 55451.90] | 1.0122 [0.9712, 1.0328] · within floor | 0.9776 [0.9486, 1.0002] · within floor |
| sparse-lone-50 | 4 | Pa | ns p99 | 54439.50 [53650.70, 55425.10] | 1.0181 [0.9803, 1.0353] · within floor | 0.9834 [0.9503, 1.0037] · within floor |
| sparse-lone-50 | 4 | Pab | ns p99 | 53786.00 [53228.40, 57188.20] | 1.0059 [0.9939, 1.0535] · within floor | 0.9716 [0.9492, 1.0285] · within floor |
| sparse-lone-50 | 4 | Pabc | ns p99 | 54423.00 [53000.00, 56562.60] | 1.0178 [0.9843, 1.0562] · within floor | 0.9831 [0.9469, 1.0223] · within floor |
| sparse-lone-50 | 4 | P | ns p99 | 55359.50 [54486.90, 57761.20] | 1.0353 [1.0102, 1.0604] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 4 | X1 | ns p99 | 54022.00 [53330.60, 56696.40] | 1.0103 [0.9743, 1.0381] · within floor | 0.9758 [0.9471, 1.0029] · within floor |
| sparse-lone-50 | 4 | X2 | ns p99 | 54527.00 [52949.50, 55502.10] | 1.0198 [0.9773, 1.0318] · within floor | 0.9850 [0.9510, 1.0052] · within floor |
| sparse-lone-50 | 8 | K | ns p99 | 52913.50 [52454.30, 53734.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9685 [0.9510, 0.9812] · within floor |
| sparse-lone-50 | 8 | K2 | ns p99 | 53679.50 [52482.30, 54497.20] | 1.0145 [1.0019, 1.0253] · within floor | 0.9825 [0.9624, 1.0002] · within floor |
| sparse-lone-50 | 8 | Pa | ns p99 | 53691.00 [53096.80, 55396.10] | 1.0147 [1.0025, 1.0418] · within floor | 0.9827 [0.9627, 1.0111] · within floor |
| sparse-lone-50 | 8 | Pab | ns p99 | 53647.00 [52612.00, 55922.00] | 1.0139 [0.9961, 1.0463] · within floor | 0.9819 [0.9598, 1.0147] · within floor |
| sparse-lone-50 | 8 | Pabc | ns p99 | 53459.50 [52525.60, 54958.00] | 1.0103 [0.9971, 1.0264] · within floor | 0.9785 [0.9602, 0.9978] · within floor |
| sparse-lone-50 | 8 | P | ns p99 | 54633.50 [53246.30, 55622.90] | 1.0325 [1.0192, 1.0517] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 8 | X1 | ns p99 | 53957.50 [53191.20, 55900.10] | 1.0197 [1.0048, 1.0601] · within floor | 0.9876 [0.9677, 1.0211] · within floor |
| sparse-lone-50 | 8 | X2 | ns p99 | 53440.00 [52617.00, 54207.00] | 1.0100 [0.9957, 1.0281] · within floor | 0.9782 [0.9541, 1.0009] · within floor |
| sparse-lone-1000 | 2 | K | ns p99 | 1003649.50 [1002376.40, 1004783.40] | 1.0000 [1.0000, 1.0000] · within floor | 0.9999 [0.9990, 1.0009] · within floor |
| sparse-lone-1000 | 2 | K2 | ns p99 | 1005560.00 [1003264.70, 1007207.90] | 1.0019 [0.9995, 1.0034] · within floor | 1.0018 [0.9999, 1.0028] · within floor |
| sparse-lone-1000 | 2 | Pa | ns p99 | 1003642.00 [1002869.20, 1006390.90] | 1.0000 [0.9992, 1.0022] · within floor | 0.9999 [0.9991, 1.0025] · within floor |
| sparse-lone-1000 | 2 | Pab | ns p99 | 1004010.00 [1003413.50, 1007144.70] | 1.0004 [0.9992, 1.0035] · within floor | 1.0002 [0.9994, 1.0030] · within floor |
| sparse-lone-1000 | 2 | Pabc | ns p99 | 1003720.00 [1003171.90, 1005226.10] | 1.0001 [0.9991, 1.0008] · within floor | 1.0000 [0.9990, 1.0006] · within floor |
| sparse-lone-1000 | 2 | P | ns p99 | 1003759.50 [1002903.50, 1004882.20] | 1.0001 [0.9991, 1.0010] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 2 | X1 | ns p99 | 1003523.50 [1002578.50, 1006723.70] | 0.9999 [0.9990, 1.0012] · within floor | 0.9998 [0.9993, 1.0011] · within floor |
| sparse-lone-1000 | 2 | X2 | ns p99 | 1004007.00 [1003080.60, 1007015.70] | 1.0004 [0.9989, 1.0031] · within floor | 1.0002 [0.9994, 1.0030] · within floor |
| sparse-lone-1000 | 4 | K | ns p99 | 1006449.50 [1004132.70, 1008337.40] | 1.0000 [1.0000, 1.0000] · within floor | 1.0014 [0.9992, 1.0041] · within floor |
| sparse-lone-1000 | 4 | K2 | ns p99 | 1005508.50 [1003658.40, 1009075.20] | 0.9991 [0.9961, 1.0032] · within floor | 1.0005 [0.9984, 1.0035] · within floor |
| sparse-lone-1000 | 4 | Pa | ns p99 | 1006860.50 [1004373.70, 1008443.20] | 1.0004 [0.9968, 1.0031] · within floor | 1.0018 [0.9992, 1.0036] · within floor |
| sparse-lone-1000 | 4 | Pab | ns p99 | 1005818.00 [1003799.50, 1007989.10] | 0.9994 [0.9964, 1.0027] · within floor | 1.0008 [0.9989, 1.0031] · within floor |
| sparse-lone-1000 | 4 | Pabc | ns p99 | 1004407.00 [1003238.10, 1006734.20] | 0.9980 [0.9957, 1.0000] · within floor | 0.9994 [0.9976, 1.0010] · within floor |
| sparse-lone-1000 | 4 | P | ns p99 | 1005034.00 [1003501.50, 1007520.20] | 0.9986 [0.9959, 1.0009] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 4 | X1 | ns p99 | 1003531.50 [1003298.10, 1005894.60] | 0.9971 [0.9952, 0.9994] · within floor | 0.9985 [0.9971, 1.0001] · within floor |
| sparse-lone-1000 | 4 | X2 | ns p99 | 1004111.00 [1003248.20, 1007436.80] | 0.9977 [0.9953, 1.0010] · within floor | 0.9991 [0.9979, 1.0023] · within floor |
| sparse-lone-1000 | 8 | K | ns p99 | 1005181.00 [1003519.40, 1007360.10] | 1.0000 [1.0000, 1.0000] · within floor | 0.9991 [0.9978, 1.0013] · within floor |
| sparse-lone-1000 | 8 | K2 | ns p99 | 1004059.00 [1003589.50, 1006792.20] | 0.9989 [0.9969, 1.0012] · within floor | 0.9980 [0.9961, 1.0011] · within floor |
| sparse-lone-1000 | 8 | Pa | ns p99 | 1005989.00 [1004296.90, 1007281.10] | 1.0008 [0.9986, 1.0022] · within floor | 0.9999 [0.9978, 1.0016] · within floor |
| sparse-lone-1000 | 8 | Pab | ns p99 | 1004248.00 [1003246.70, 1008617.10] | 0.9991 [0.9970, 1.0023] · within floor | 0.9982 [0.9966, 1.0015] · within floor |
| sparse-lone-1000 | 8 | Pabc | ns p99 | 1005361.50 [1003787.70, 1007430.90] | 1.0002 [0.9985, 1.0013] · within floor | 0.9993 [0.9976, 1.0016] · within floor |
| sparse-lone-1000 | 8 | P | ns p99 | 1006046.50 [1004421.80, 1008997.80] | 1.0009 [0.9987, 1.0022] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 8 | X1 | ns p99 | 1005388.00 [1003437.30, 1007136.00] | 1.0002 [0.9973, 1.0012] · within floor | 0.9993 [0.9969, 1.0006] · within floor |
| sparse-lone-1000 | 8 | X2 | ns p99 | 1004565.00 [1003008.90, 1006789.30] | 0.9994 [0.9967, 1.0015] · within floor | 0.9985 [0.9969, 1.0005] · within floor |
| sparse-lone-50-busy | 2 | K | ns p99 | 54790.00 [54231.60, 55305.20] | 1.0000 [1.0000, 1.0000] · within floor | 0.9984 [0.9944, 1.0048] · within floor |
| sparse-lone-50-busy | 2 | K2 | ns p99 | 55026.00 [54332.80, 56573.40] | 1.0043 [0.9968, 1.0194] · within floor | 1.0027 [0.9964, 1.0203] · within floor |
| sparse-lone-50-busy | 2 | Pa | ns p99 | 55106.00 [53636.50, 58031.10] | 1.0058 [0.9854, 1.0473] · within floor | 1.0042 [0.9859, 1.0472] · within floor |
| sparse-lone-50-busy | 2 | Pab | ns p99 | 55404.00 [54207.40, 57507.00] | 1.0112 [0.9971, 1.0444] · within floor | 1.0096 [0.9949, 1.0460] · within floor |
| sparse-lone-50-busy | 2 | Pabc | ns p99 | 53643.50 [53337.20, 56742.60] | 0.9791 [0.9739, 1.0107] · within floor | 0.9775 [0.9739, 1.0129] · within floor |
| sparse-lone-50-busy | 2 | P | ns p99 | 54877.00 [54203.30, 55263.80] | 1.0016 [0.9951, 1.0056] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 2 | X1 | ns p99 | 54492.50 [53807.60, 55897.10] | 0.9946 [0.9876, 1.0147] · within floor | 0.9930 [0.9886, 1.0100] · within floor |
| sparse-lone-50-busy | 2 | X2 | ns p99 | 54150.50 [53639.10, 55545.60] | 0.9883 [0.9823, 1.0050] · within floor | 0.9868 [0.9823, 1.0034] · within floor |
| sparse-lone-50-busy | 4 | K | ns p99 | 54774.00 [53997.60, 56746.90] | 1.0000 [1.0000, 1.0000] · within floor | 0.9967 [0.9778, 1.0291] · within floor |
| sparse-lone-50-busy | 4 | K2 | ns p99 | 54705.50 [53385.30, 56941.50] | 0.9987 [0.9632, 1.0371] · within floor | 0.9954 [0.9664, 1.0312] · within floor |
| sparse-lone-50-busy | 4 | Pa | ns p99 | 55372.50 [54307.60, 58160.70] | 1.0109 [0.9717, 1.0492] · within floor | 1.0076 [0.9827, 1.0398] · within floor |
| sparse-lone-50-busy | 4 | Pab | ns p99 | 54963.50 [53927.90, 59113.00] | 1.0035 [0.9655, 1.0556] · within floor | 1.0001 [0.9813, 1.0475] · within floor |
| sparse-lone-50-busy | 4 | Pabc | ns p99 | 54929.00 [53779.80, 55515.70] | 1.0028 [0.9739, 1.0159] · within floor | 0.9995 [0.9824, 1.0138] · within floor |
| sparse-lone-50-busy | 4 | P | ns p99 | 54957.50 [53710.30, 56020.00] | 1.0034 [0.9718, 1.0228] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 4 | X1 | ns p99 | 54119.50 [53245.80, 54780.50] | 0.9881 [0.9541, 0.9991] · within floor | 0.9848 [0.9651, 1.0045] · within floor |
| sparse-lone-50-busy | 4 | X2 | ns p99 | 54084.50 [53338.50, 58176.90] | 0.9874 [0.9504, 1.0217] · within floor | 0.9841 [0.9622, 1.0197] · within floor |
| sparse-lone-50-busy | 8 | K | ns p99 | 54857.50 [53527.40, 57257.40] | 1.0000 [1.0000, 1.0000] · within floor | 0.9993 [0.9651, 1.0386] · within floor |
| sparse-lone-50-busy | 8 | K2 | ns p99 | 55406.50 [54521.30, 59111.30] | 1.0100 [0.9754, 1.0569] · within floor | 1.0093 [0.9886, 1.0453] · within floor |
| sparse-lone-50-busy | 8 | Pa | ns p99 | 54774.50 [54247.70, 57494.40] | 0.9985 [0.9639, 1.0375] · within floor | 0.9978 [0.9864, 1.0458] · within floor |
| sparse-lone-50-busy | 8 | Pab | ns p99 | 55522.50 [54296.80, 57816.10] | 1.0121 [0.9799, 1.0541] · within floor | 1.0114 [0.9858, 1.0445] · within floor |
| sparse-lone-50-busy | 8 | Pabc | ns p99 | 54877.50 [53867.30, 56642.10] | 1.0004 [0.9652, 1.0311] · within floor | 0.9997 [0.9726, 1.0185] · within floor |
| sparse-lone-50-busy | 8 | P | ns p99 | 54894.00 [53593.40, 58057.60] | 1.0007 [0.9626, 1.0361] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 8 | X1 | ns p99 | 55013.50 [53835.80, 57775.30] | 1.0028 [0.9641, 1.0528] · within floor | 1.0022 [0.9853, 1.0466] · within floor |
| sparse-lone-50-busy | 8 | X2 | ns p99 | 54676.50 [53181.80, 56724.40] | 0.9967 [0.9569, 1.0191] · within floor | 0.9960 [0.9587, 1.0245] · within floor |
| broadcast-n-16 | 2 | K | ns p99 | 42321.50 [41758.10, 44069.60] | 1.0000 [1.0000, 1.0000] · within floor | 1.0029 [0.9705, 1.0521] · within floor |
| broadcast-n-16 | 2 | K2 | ns p99 | 42430.50 [41578.20, 45022.20] | 1.0026 [0.9622, 1.0560] · within floor | 1.0055 [0.9505, 1.0548] · within floor |
| broadcast-n-16 | 2 | Pa | ns p99 | 42600.00 [41467.50, 43930.90] | 1.0066 [0.9593, 1.0350] · within floor | 1.0095 [0.9687, 1.0335] · within floor |
| broadcast-n-16 | 2 | Pab | ns p99 | 42636.00 [42011.60, 43378.70] | 1.0074 [0.9713, 1.0266] · within floor | 1.0104 [0.9610, 1.0370] · within floor |
| broadcast-n-16 | 2 | Pabc | ns p99 | 42230.50 [41597.90, 44189.40] | 0.9978 [0.9487, 1.0341] · within floor | 1.0007 [0.9606, 1.0405] · within floor |
| broadcast-n-16 | 2 | P | ns p99 | 42199.00 [41490.80, 45107.40] | 0.9971 [0.9513, 1.0304] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 2 | X1 | ns p99 | 42798.00 [41626.50, 43789.20] | 1.0113 [0.9617, 1.0383] · within floor | 1.0142 [0.9711, 1.0426] · within floor |
| broadcast-n-16 | 2 | X2 | ns p99 | 41792.50 [41519.20, 43110.40] | 0.9875 [0.9500, 1.0097] · within floor | 0.9904 [0.9690, 1.0041] · within floor |
| broadcast-n-16 | 4 | K | ns p99 | 35628.00 [35345.70, 36461.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.0102 [1.0028, 1.0209] · within floor |
| broadcast-n-16 | 4 | K2 | ns p99 | 35759.50 [35234.30, 36926.40] | 1.0037 [0.9829, 1.0300] · within floor | 1.0139 [0.9972, 1.0431] · within floor |
| broadcast-n-16 | 4 | Pa | ns p99 | 35476.00 [35259.60, 36206.00] | 0.9957 [0.9803, 1.0091] · within floor | 1.0059 [0.9941, 1.0197] · within floor |
| broadcast-n-16 | 4 | Pab | ns p99 | 35552.50 [35236.70, 36062.20] | 0.9979 [0.9809, 1.0079] · within floor | 1.0081 [0.9940, 1.0186] · within floor |
| broadcast-n-16 | 4 | Pabc | ns p99 | 36416.00 [35681.60, 37445.30] | 1.0221 [0.9999, 1.0415] · within floor | 1.0326 [1.0123, 1.0506] · within floor |
| broadcast-n-16 | 4 | P | ns p99 | 35268.00 [34992.90, 35905.20] | 0.9899 [0.9795, 0.9973] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 4 | X1 | ns p99 | 35485.00 [35150.30, 35756.30] | 0.9960 [0.9786, 1.0054] · within floor | 1.0062 [0.9903, 1.0147] · within floor |
| broadcast-n-16 | 4 | X2 | ns p99 | 35510.00 [35206.60, 36505.90] | 0.9967 [0.9846, 1.0078] · within floor | 1.0069 [0.9949, 1.0210] · within floor |
| broadcast-n-16 | 8 | K | ns p99 | 33953.50 [33707.30, 34515.70] | 1.0000 [1.0000, 1.0000] · within floor | 0.9849 [0.9546, 0.9985] · within floor |
| broadcast-n-16 | 8 | K2 | ns p99 | 34322.50 [33666.50, 36174.50] | 1.0109 [0.9937, 1.0404] · within floor | 0.9956 [0.9615, 1.0266] · within floor |
| broadcast-n-16 | 8 | Pa | ns p99 | 34475.50 [34037.50, 35578.70] | 1.0154 [0.9992, 1.0397] · within floor | 1.0001 [0.9610, 1.0147] · within floor |
| broadcast-n-16 | 8 | Pab | ns p99 | 34766.00 [34192.90, 38292.10] | 1.0239 [1.0072, 1.0773] · within floor | 1.0085 [0.9772, 1.0476] · within floor |
| broadcast-n-16 | 8 | Pabc | ns p99 | 34849.00 [33656.10, 36678.10] | 1.0264 [0.9971, 1.0533] · within floor | 1.0109 [0.9603, 1.0527] · within floor |
| broadcast-n-16 | 8 | P | ns p99 | 34473.00 [34085.00, 35944.50] | 1.0153 [1.0015, 1.0475] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 8 | X1 | ns p99 | 34691.50 [34165.10, 36334.20] | 1.0217 [1.0069, 1.0539] · within floor | 1.0063 [0.9725, 1.0324] · within floor |
| broadcast-n-16 | 8 | X2 | ns p99 | 33848.50 [32537.40, 34786.90] | 0.9969 [0.9622, 1.0147] · within floor | 0.9819 [0.9301, 1.0022] · within floor |
| ping4 | 2 | K | ns/op | 171.54 [158.67, 192.78] | 1.0000 [1.0000, 1.0000] · within floor | 0.9319 [0.8567, 1.1199] · within floor |
| ping4 | 2 | K2 | ns/op | 176.21 [163.55, 206.25] | 1.0272 [0.8680, 1.1345] · within floor | 0.9572 [0.8720, 1.0948] · within floor |
| ping4 | 2 | Pa | ns/op | 183.10 [159.86, 200.54] | 1.0673 [0.8650, 1.1815] · within floor | 0.9946 [0.8611, 1.1771] · within floor |
| ping4 | 2 | Pab | ns/op | 201.90 [153.94, 220.55] | 1.1770 [0.9029, 1.3034] · within floor | 1.0968 [0.9103, 1.2899] · within floor |
| ping4 | 2 | Pabc | ns/op | 189.64 [166.42, 222.34] | 1.1055 [0.9260, 1.2973] · within floor | 1.0302 [0.9141, 1.2565] · within floor |
| ping4 | 2 | P | ns/op | 184.08 [159.50, 198.36] | 1.0731 [0.8930, 1.1672] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 2 | X1 | ns/op | 167.03 [154.08, 200.11] | 0.9737 [0.8469, 1.1772] · within floor | 0.9074 [0.8477, 1.0971] · within floor |
| ping4 | 2 | X2 | ns/op | 199.82 [154.04, 218.20] | 1.1648 [0.9589, 1.2346] · within floor | 1.0855 [0.8806, 1.2396] · within floor |
| ping4 | 4 | K | ns/op | 77.58 [75.82, 95.41] | 1.0000 [1.0000, 1.0000] · within floor | 1.0094 [0.9613, 1.2018] · within floor |
| ping4 | 4 | K2 | ns/op | 94.67 [79.65, 115.18] | 1.2203 [0.9893, 1.4188] · within floor | 1.2317 [1.0550, 1.4458] · within floor |
| ping4 | 4 | Pa | ns/op | 84.50 [76.55, 96.36] | 1.0892 [0.8475, 1.2138] · within floor | 1.0994 [0.9878, 1.2183] · within floor |
| ping4 | 4 | Pab | ns/op | 78.65 [73.10, 106.63] | 1.0138 [0.8250, 1.2276] · within floor | 1.0233 [0.9227, 1.2278] · within floor |
| ping4 | 4 | Pabc | ns/op | 89.45 [73.61, 99.89] | 1.1530 [0.9413, 1.2031] · within floor | 1.1638 [0.9718, 1.2466] · within floor |
| ping4 | 4 | P | ns/op | 76.86 [76.08, 93.72] | 0.9907 [0.8321, 1.0224] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 4 | X1 | ns/op | 77.26 [76.38, 92.51] | 0.9959 [0.8324, 1.0722] · within floor | 1.0052 [0.9012, 1.1299] · within floor |
| ping4 | 4 | X2 | ns/op | 78.63 [76.70, 91.56] | 1.0135 [0.8509, 1.0521] · within floor | 1.0230 [0.9070, 1.0924] · within floor |
| ping4 | 8 | K | ns/op | 93.22 [89.19, 104.55] | 1.0000 [1.0000, 1.0000] · within floor | 1.1675 [1.1383, 1.2441] · within floor |
| ping4 | 8 | K2 | ns/op | 90.63 [74.43, 94.41] | 0.9722 [0.8183, 1.0225] · within floor | 1.1350 [0.9700, 1.1821] · within floor |
| ping4 | 8 | Pa | ns/op | 80.26 [73.12, 82.09] | 0.8609 [0.8099, 0.8660] · within floor | 1.0051 [0.9746, 1.0200] · within floor |
| ping4 | 8 | Pab | ns/op | 80.03 [76.58, 102.41] | 0.8585 [0.8039, 1.0056] · within floor | 1.0023 [0.9626, 1.1723] · within floor |
| ping4 | 8 | Pabc | ns/op | 78.13 [76.85, 94.00] | 0.8381 [0.7792, 0.9275] · within floor | 0.9784 [0.9535, 1.0816] · within floor |
| ping4 | 8 | P | ns/op | 79.85 [78.17, 81.67] | 0.8566 [0.8080, 0.8788] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 8 | X1 | ns/op | 79.93 [72.96, 81.30] | 0.8575 [0.7873, 0.8781] · within floor | 1.0010 [0.9532, 1.0224] · within floor |
| ping4 | 8 | X2 | ns/op | 79.49 [72.72, 80.88] | 0.8527 [0.7796, 0.8799] · within floor | 0.9955 [0.9501, 1.0127] · within floor |
| fan-out | 4 | K | ns/op | 1152.50 [1123.80, 1204.10] | 1.0000 [1.0000, 1.0000] · within floor | 0.9734 [0.9586, 1.0120] · within floor |
| fan-out | 4 | K2 | ns/op | 1165.00 [1144.50, 1181.20] | 1.0108 [0.9806, 1.0280] · within floor | 0.9840 [0.9641, 1.0060] · within floor |
| fan-out | 4 | Pa | ns/op | 1176.00 [1149.70, 1221.70] | 1.0204 [0.9923, 1.0519] · within floor | 0.9932 [0.9714, 1.0288] · within floor |
| fan-out | 4 | Pab | ns/op | 1173.00 [1165.80, 1199.20] | 1.0178 [0.9920, 1.0402] · within floor | 0.9907 [0.9804, 1.0118] · within floor |
| fan-out | 4 | Pabc | ns/op | 1157.00 [1149.30, 1171.10] | 1.0039 [0.9812, 1.0150] · within floor | 0.9772 [0.9680, 0.9974] · within floor |
| fan-out | 4 | P | ns/op | 1184.00 [1153.20, 1213.90] | 1.0273 [0.9881, 1.0432] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| fan-out | 4 | X1 | ns/op | 1157.50 [1136.20, 1189.50] | 1.0043 [0.9740, 1.0372] · within floor | 0.9776 [0.9563, 1.0146] · within floor |
| fan-out | 4 | X2 | ns/op | 1183.50 [1146.60, 1209.10] | 1.0269 [0.9872, 1.0524] · within floor | 0.9996 [0.9705, 1.0273] · within floor |
| spawn_join_1 | 1 | K | ns/op | 1191.76 [1190.01, 1195.49] | 1.0000 [1.0000, 1.0000] · within floor | 0.9996 [0.9979, 1.0020] · within floor |
| spawn_join_1 | 1 | K2 | ns/op | 1194.28 [1186.18, 1199.01] | 1.0021 [0.9973, 1.0049] · within floor | 1.0017 [0.9973, 1.0050] · within floor |
| spawn_join_1 | 1 | Pa | ns/op | 1176.21 [1173.90, 1180.49] | 0.9870 [0.9832, 0.9897] · faster | 0.9865 [0.9848, 0.9892] · faster |
| spawn_join_1 | 1 | Pab | ns/op | 1186.20 [1180.10, 1190.61] | 0.9953 [0.9909, 0.9984] · within floor | 0.9949 [0.9916, 0.9982] · within floor |
| spawn_join_1 | 1 | Pabc | ns/op | 1189.26 [1186.05, 1198.88] | 0.9979 [0.9944, 1.0030] · within floor | 0.9975 [0.9955, 1.0024] · within floor |
| spawn_join_1 | 1 | P | ns/op | 1192.28 [1190.72, 1195.48] | 1.0004 [0.9979, 1.0021] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn_join_1 | 1 | X1 | ns/op | 1187.56 [1186.48, 1191.32] | 0.9965 [0.9941, 0.9979] · within floor | 0.9960 [0.9941, 0.9976] · within floor |
| spawn_join_1 | 1 | X2 | ns/op | 1195.20 [1191.28, 1199.13] | 1.0029 [1.0003, 1.0054] · within floor | 1.0024 [1.0003, 1.0047] · within floor |
| spawn_join_64 | 1 | K | ns/op | 1476.79 [1474.99, 1493.16] | 1.0000 [1.0000, 1.0000] · within floor | 0.9985 [0.9958, 1.0059] · within floor |
| spawn_join_64 | 1 | K2 | ns/op | 1475.54 [1473.07, 1479.96] | 0.9992 [0.9920, 1.0012] · within floor | 0.9977 [0.9955, 1.0000] · within floor |
| spawn_join_64 | 1 | Pa | ns/op | 1476.50 [1473.42, 1486.56] | 0.9998 [0.9909, 1.0040] · within floor | 0.9983 [0.9945, 1.0022] · within floor |
| spawn_join_64 | 1 | Pab | ns/op | 1473.26 [1472.53, 1480.13] | 0.9976 [0.9893, 1.0007] · within floor | 0.9961 [0.9942, 0.9993] · within floor |
| spawn_join_64 | 1 | Pabc | ns/op | 1474.42 [1473.89, 1483.89] | 0.9984 [0.9902, 1.0014] · within floor | 0.9969 [0.9935, 1.0014] · within floor |
| spawn_join_64 | 1 | P | ns/op | 1479.00 [1476.58, 1490.56] | 1.0015 [0.9939, 1.0042] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn_join_64 | 1 | X1 | ns/op | 1481.16 [1476.00, 1492.79] | 1.0030 [0.9937, 1.0064] · within floor | 1.0015 [0.9981, 1.0058] · within floor |
| spawn_join_64 | 1 | X2 | ns/op | 1473.88 [1473.10, 1478.24] | 0.9980 [0.9898, 0.9998] · within floor | 0.9965 [0.9932, 0.9994] · within floor |
| self_wake_1 | 1 | K | ns/op | 33.13 [33.11, 33.55] | 1.0000 [1.0000, 1.0000] · within floor | 0.9993 [0.9978, 1.0047] · within floor |
| self_wake_1 | 1 | K2 | ns/op | 33.13 [33.12, 33.30] | 0.9999 [0.9938, 1.0027] · within floor | 0.9993 [0.9975, 1.0015] · within floor |
| self_wake_1 | 1 | Pa | ns/op | 32.77 [32.76, 32.80] | 0.9891 [0.9825, 0.9901] · within floor | 0.9885 [0.9864, 0.9894] · faster |
| self_wake_1 | 1 | Pab | ns/op | 33.41 [33.41, 33.47] | 1.0084 [1.0020, 1.0100] · within floor | 1.0077 [1.0058, 1.0092] · within floor |
| self_wake_1 | 1 | Pabc | ns/op | 33.30 [33.29, 33.33] | 1.0049 [0.9979, 1.0057] · within floor | 1.0042 [1.0019, 1.0053] · within floor |
| self_wake_1 | 1 | P | ns/op | 33.16 [33.13, 33.29] | 1.0007 [0.9953, 1.0022] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| self_wake_1 | 1 | X1 | ns/op | 33.18 [33.17, 33.24] | 1.0012 [0.9948, 1.0021] · within floor | 1.0006 [0.9988, 1.0021] · within floor |
| self_wake_1 | 1 | X2 | ns/op | 32.72 [32.71, 32.84] | 0.9875 [0.9812, 0.9885] · faster | 0.9868 [0.9851, 0.9880] · faster |
| yield | 1 | K | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | K2 | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | Pa | ns/op | 39.00 [38.90, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | Pab | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | Pabc | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | P | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | X1 | ns/op | 39.00 [39.00, 39.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| yield | 1 | X2 | ns/op | 39.00 [38.00, 39.00] | 1.0000 [0.9872, 1.0000] · within floor | 1.0000 [0.9872, 1.0000] · within floor |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| spawn | 2 | Pa/K | 1.0059 [0.9783, 1.0318] · within floor | 10/10 |
| spawn | 2 | X1/P | 1.0363 [0.9827, 1.0745] · within floor | 10/10 |
| spawn | 2 | Pab/Pa | 1.0195 [1.0009, 1.0557] · within floor | 10/10 |
| spawn | 2 | Pabc/Pab | 1.0052 [0.9691, 1.0328] · within floor | 10/10 |
| spawn | 2 | P/Pabc | 0.9769 [0.9390, 1.0153] · within floor | 10/10 |
| spawn | 2 | X2/X1 | 0.9620 [0.9360, 1.0081] · within floor | 10/10 |
| spawn | 4 | Pa/K | 1.0212 [0.9839, 1.0681] · within floor | 10/10 |
| spawn | 4 | X1/P | 1.0075 [0.9591, 1.0420] · within floor | 10/10 |
| spawn | 4 | Pab/Pa | 0.9565 [0.9202, 0.9963] · within floor | 10/10 |
| spawn | 4 | Pabc/Pab | 1.0575 [1.0130, 1.0922] · within floor | 10/10 |
| spawn | 4 | P/Pabc | 1.0302 [0.9849, 1.0764] · within floor | 10/10 |
| spawn | 4 | X2/X1 | 0.9912 [0.9778, 1.0125] · within floor | 10/10 |
| spawn | 8 | Pa/K | 0.9779 [0.9500, 1.0004] · within floor | 10/10 |
| spawn | 8 | X1/P | 0.9896 [0.9766, 1.0041] · within floor | 10/10 |
| spawn | 8 | Pab/Pa | 0.9930 [0.9824, 1.0132] · within floor | 10/10 |
| spawn | 8 | Pabc/Pab | 1.0058 [0.9838, 1.0189] · within floor | 10/10 |
| spawn | 8 | P/Pabc | 1.0523 [1.0348, 1.0772] · within floor | 10/10 |
| spawn | 8 | X2/X1 | 1.0009 [0.9694, 1.0157] · within floor | 10/10 |
| skewed | 2 | Pa/K | 1.0099 [0.9817, 1.1127] · within floor | 10/10 |
| skewed | 2 | X1/P | 0.9598 [0.9096, 1.0200] · within floor | 10/10 |
| skewed | 2 | Pab/Pa | 1.0068 [0.9076, 1.0672] · within floor | 10/10 |
| skewed | 2 | Pabc/Pab | 1.0750 [1.0190, 1.1345] · within floor | 10/10 |
| skewed | 2 | P/Pabc | 0.9561 [0.9096, 1.0229] · within floor | 10/10 |
| skewed | 2 | X2/X1 | 0.9989 [0.9467, 1.0323] · within floor | 10/10 |
| skewed | 4 | Pa/K | 1.0306 [0.9779, 1.0511] · within floor | 10/10 |
| skewed | 4 | X1/P | 0.9780 [0.9592, 0.9933] · within floor | 10/10 |
| skewed | 4 | Pab/Pa | 0.9873 [0.9806, 1.0252] · within floor | 10/10 |
| skewed | 4 | Pabc/Pab | 0.9726 [0.9566, 1.0143] · within floor | 10/10 |
| skewed | 4 | P/Pabc | 1.0571 [1.0087, 1.0745] · within floor | 10/10 |
| skewed | 4 | X2/X1 | 1.0178 [0.9982, 1.0322] · within floor | 10/10 |
| skewed | 8 | Pa/K | 0.9573 [0.9396, 0.9897] · within floor | 10/10 |
| skewed | 8 | X1/P | 0.9922 [0.9738, 1.0203] · within floor | 10/10 |
| skewed | 8 | Pab/Pa | 1.0025 [0.9756, 1.0238] · within floor | 10/10 |
| skewed | 8 | Pabc/Pab | 1.0062 [0.9809, 1.0285] · within floor | 10/10 |
| skewed | 8 | P/Pabc | 1.0561 [1.0300, 1.0886] · within floor | 10/10 |
| skewed | 8 | X2/X1 | 1.0150 [0.9871, 1.0309] · within floor | 10/10 |
| skewed-22 | 2 | Pa/K | 1.0053 [0.9943, 1.0354] · within floor | 10/10 |
| skewed-22 | 2 | X1/P | 1.0054 [0.9636, 1.0440] · within floor | 10/10 |
| skewed-22 | 2 | Pab/Pa | 0.9864 [0.9605, 1.0382] · within floor | 10/10 |
| skewed-22 | 2 | Pabc/Pab | 1.0578 [1.0033, 1.1233] · within floor | 10/10 |
| skewed-22 | 2 | P/Pabc | 0.9706 [0.9141, 1.0131] · within floor | 10/10 |
| skewed-22 | 2 | X2/X1 | 1.0020 [0.9666, 1.0264] · within floor | 10/10 |
| skewed-22 | 4 | Pa/K | 1.0371 [1.0190, 1.0945] · within floor | 10/10 |
| skewed-22 | 4 | X1/P | 1.0049 [0.9880, 1.0157] · within floor | 10/10 |
| skewed-22 | 4 | Pab/Pa | 0.9872 [0.9308, 1.0043] · within floor | 10/10 |
| skewed-22 | 4 | Pabc/Pab | 1.0008 [0.9925, 1.0196] · within floor | 10/10 |
| skewed-22 | 4 | P/Pabc | 1.0240 [1.0034, 1.0367] · within floor | 10/10 |
| skewed-22 | 4 | X2/X1 | 0.9918 [0.9866, 1.0131] · within floor | 10/10 |
| skewed-22 | 8 | Pa/K | 0.9666 [0.9470, 0.9839] · within floor | 10/10 |
| skewed-22 | 8 | X1/P | 0.9885 [0.9690, 1.0040] · within floor | 10/10 |
| skewed-22 | 8 | Pab/Pa | 0.9891 [0.9731, 1.0115] · within floor | 10/10 |
| skewed-22 | 8 | Pabc/Pab | 1.0006 [0.9841, 1.0132] · within floor | 10/10 |
| skewed-22 | 8 | P/Pabc | 1.0496 [1.0293, 1.0651] · within floor | 10/10 |
| skewed-22 | 8 | X2/X1 | 0.9992 [0.9812, 1.0164] · within floor | 10/10 |
| spawnmany | 2 | Pa/K | 0.9604 [0.9153, 1.0115] · within floor | 10/10 |
| spawnmany | 2 | X1/P | 0.9944 [0.9685, 1.0359] · within floor | 10/10 |
| spawnmany | 2 | Pab/Pa | 1.0243 [0.9698, 1.0813] · within floor | 10/10 |
| spawnmany | 2 | Pabc/Pab | 0.9830 [0.9548, 1.0521] · within floor | 10/10 |
| spawnmany | 2 | P/Pabc | 1.0243 [0.9530, 1.0590] · within floor | 10/10 |
| spawnmany | 2 | X2/X1 | 0.9793 [0.9479, 1.0453] · within floor | 10/10 |
| spawnmany | 4 | Pa/K | 0.9159 [0.9072, 0.9490] · faster | 10/10 |
| spawnmany | 4 | X1/P | 0.9999 [0.9316, 1.0967] · within floor | 10/10 |
| spawnmany | 4 | Pab/Pa | 1.0500 [1.0107, 1.0759] · within floor | 10/10 |
| spawnmany | 4 | Pabc/Pab | 0.9844 [0.9389, 1.0207] · within floor | 10/10 |
| spawnmany | 4 | P/Pabc | 1.0141 [0.9542, 1.0685] · within floor | 10/10 |
| spawnmany | 4 | X2/X1 | 0.9726 [0.9179, 1.0150] · within floor | 10/10 |
| spawnmany | 8 | Pa/K | 0.8834 [0.8603, 0.9352] · faster | 10/10 |
| spawnmany | 8 | X1/P | 0.9107 [0.8811, 0.9935] · within floor | 10/10 |
| spawnmany | 8 | Pab/Pa | 1.0387 [0.9754, 1.1294] · within floor | 10/10 |
| spawnmany | 8 | Pabc/Pab | 0.9854 [0.8993, 1.1107] · within floor | 10/10 |
| spawnmany | 8 | P/Pabc | 1.0825 [0.9834, 1.1426] · within floor | 10/10 |
| spawnmany | 8 | X2/X1 | 0.9855 [0.9104, 1.0103] · within floor | 10/10 |
| foreign17 | 2 | Pa/K | 0.9998 [0.9997, 1.0000] · within floor | 10/10 |
| foreign17 | 2 | X1/P | 0.9985 [0.8614, 1.0025] · within floor | 10/10 |
| foreign17 | 2 | Pab/Pa | 1.0004 [1.0003, 1.0006] · within floor | 10/10 |
| foreign17 | 2 | Pabc/Pab | 0.9437 [0.9434, 0.9445] · faster | 10/10 |
| foreign17 | 2 | P/Pabc | 0.7570 [0.7545, 0.8781] · faster | 10/10 |
| foreign17 | 2 | X2/X1 | 1.3220 [1.0003, 1.3240] · within floor | 10/10 |
| foreign17 | 4 | Pa/K | 1.0000 [0.9999, 1.0001] · within floor | 10/10 |
| foreign17 | 4 | X1/P | 1.0013 [0.9974, 1.0287] · within floor | 10/10 |
| foreign17 | 4 | Pab/Pa | 1.0001 [0.9999, 1.0002] · within floor | 10/10 |
| foreign17 | 4 | Pabc/Pab | 0.6479 [0.6463, 0.6578] · faster | 10/10 |
| foreign17 | 4 | P/Pabc | 0.9953 [0.9803, 0.9998] · within floor | 10/10 |
| foreign17 | 4 | X2/X1 | 0.9990 [0.9713, 1.0008] · within floor | 10/10 |
| foreign17 | 8 | Pa/K | 1.0001 [0.9993, 1.0010] · within floor | 10/10 |
| foreign17 | 8 | X1/P | 1.0065 [0.9992, 1.0142] · within floor | 10/10 |
| foreign17 | 8 | Pab/Pa | 0.9999 [0.9991, 1.0008] · within floor | 10/10 |
| foreign17 | 8 | Pabc/Pab | 0.6798 [0.6751, 0.6843] · faster | 10/10 |
| foreign17 | 8 | P/Pabc | 0.9906 [0.9828, 0.9999] · within floor | 10/10 |
| foreign17 | 8 | X2/X1 | 0.9987 [0.9869, 1.0076] · within floor | 10/10 |
| foreign1 | 2 | Pa/K | 0.9998 [0.9983, 0.9999] · within floor | 10/10 |
| foreign1 | 2 | X1/P | 1.0015 [0.9993, 1.0017] · within floor | 10/10 |
| foreign1 | 2 | Pab/Pa | 1.0000 [0.9999, 1.0008] · within floor | 10/10 |
| foreign1 | 2 | Pabc/Pab | 1.0001 [0.9992, 1.0009] · within floor | 10/10 |
| foreign1 | 2 | P/Pabc | 1.0001 [0.9999, 1.0016] · within floor | 10/10 |
| foreign1 | 2 | X2/X1 | 1.0000 [0.9991, 1.0016] · within floor | 10/10 |
| foreign1 | 4 | Pa/K | 0.9983 [0.9967, 1.0000] · within floor | 10/10 |
| foreign1 | 4 | X1/P | 0.9991 [0.9983, 1.0000] · within floor | 10/10 |
| foreign1 | 4 | Pab/Pa | 1.0017 [1.0001, 1.0034] · within floor | 10/10 |
| foreign1 | 4 | Pabc/Pab | 0.9999 [0.9983, 1.0016] · within floor | 10/10 |
| foreign1 | 4 | P/Pabc | 1.0009 [0.9992, 1.0024] · within floor | 10/10 |
| foreign1 | 4 | X2/X1 | 1.0000 [0.9997, 1.0007] · within floor | 10/10 |
| foreign1 | 8 | Pa/K | 0.9984 [0.9962, 1.0014] · within floor | 10/10 |
| foreign1 | 8 | X1/P | 0.9973 [0.9963, 0.9993] · within floor | 10/10 |
| foreign1 | 8 | Pab/Pa | 1.0018 [0.9997, 1.0022] · within floor | 10/10 |
| foreign1 | 8 | Pabc/Pab | 0.9982 [0.9975, 1.0012] · within floor | 10/10 |
| foreign1 | 8 | P/Pabc | 1.0027 [0.9997, 1.0039] · within floor | 10/10 |
| foreign1 | 8 | X2/X1 | 1.0017 [0.9989, 1.0027] · within floor | 10/10 |
| foreign17-1pw | 2 | Pa/K | 0.9998 [0.9996, 1.0000] · within floor | 10/10 |
| foreign17-1pw | 2 | X1/P | 1.0000 [0.9999, 1.0002] · within floor | 10/10 |
| foreign17-1pw | 2 | Pab/Pa | 1.0001 [0.9999, 1.0003] · within floor | 10/10 |
| foreign17-1pw | 2 | Pabc/Pab | 0.9998 [0.9996, 1.0000] · within floor | 10/10 |
| foreign17-1pw | 2 | P/Pabc | 1.0001 [0.9999, 1.0003] · within floor | 10/10 |
| foreign17-1pw | 2 | X2/X1 | 1.0000 [0.9998, 1.0002] · within floor | 10/10 |
| foreign17-1pw | 4 | Pa/K | 0.9999 [0.9999, 1.0000] · within floor | 10/10 |
| foreign17-1pw | 4 | X1/P | 0.9999 [0.9998, 1.0000] · within floor | 10/10 |
| foreign17-1pw | 4 | Pab/Pa | 1.0000 [0.9999, 1.0001] · within floor | 10/10 |
| foreign17-1pw | 4 | Pabc/Pab | 1.0000 [0.9999, 1.0001] · within floor | 10/10 |
| foreign17-1pw | 4 | P/Pabc | 1.0001 [0.9999, 1.0002] · within floor | 10/10 |
| foreign17-1pw | 4 | X2/X1 | 1.0001 [0.9999, 1.0003] · within floor | 10/10 |
| foreign17-1pw | 8 | Pa/K | 0.9999 [0.9991, 1.0000] · within floor | 10/10 |
| foreign17-1pw | 8 | X1/P | 0.9999 [0.9993, 1.0008] · within floor | 10/10 |
| foreign17-1pw | 8 | Pab/Pa | 1.0001 [0.9999, 1.0010] · within floor | 10/10 |
| foreign17-1pw | 8 | Pabc/Pab | 1.0000 [0.9995, 1.0005] · within floor | 10/10 |
| foreign17-1pw | 8 | P/Pabc | 1.0001 [0.9992, 1.0006] · within floor | 10/10 |
| foreign17-1pw | 8 | X2/X1 | 1.0001 [0.9997, 1.0010] · within floor | 10/10 |
| sparse-lone-50 | 2 | Pa/K | 1.0011 [0.9772, 1.0291] · within floor | 10/10 |
| sparse-lone-50 | 2 | X1/P | 0.9963 [0.9626, 1.0157] · within floor | 10/10 |
| sparse-lone-50 | 2 | Pab/Pa | 0.9970 [0.9614, 1.0382] · within floor | 10/10 |
| sparse-lone-50 | 2 | Pabc/Pab | 1.0158 [0.9754, 1.0584] · within floor | 10/10 |
| sparse-lone-50 | 2 | P/Pabc | 0.9923 [0.9350, 1.0372] · within floor | 10/10 |
| sparse-lone-50 | 2 | X2/X1 | 1.0055 [0.9668, 1.0300] · within floor | 10/10 |
| sparse-lone-50 | 4 | Pa/K | 1.0181 [0.9803, 1.0353] · within floor | 10/10 |
| sparse-lone-50 | 4 | X1/P | 0.9758 [0.9471, 1.0029] · within floor | 10/10 |
| sparse-lone-50 | 4 | Pab/Pa | 0.9880 [0.9695, 1.0505] · within floor | 10/10 |
| sparse-lone-50 | 4 | Pabc/Pab | 1.0118 [0.9552, 1.0541] · within floor | 10/10 |
| sparse-lone-50 | 4 | P/Pabc | 1.0172 [0.9782, 1.0561] · within floor | 10/10 |
| sparse-lone-50 | 4 | X2/X1 | 1.0093 [0.9889, 1.0196] · within floor | 10/10 |
| sparse-lone-50 | 8 | Pa/K | 1.0147 [1.0025, 1.0418] · within floor | 10/10 |
| sparse-lone-50 | 8 | X1/P | 0.9876 [0.9677, 1.0211] · within floor | 10/10 |
| sparse-lone-50 | 8 | Pab/Pa | 0.9992 [0.9789, 1.0372] · within floor | 10/10 |
| sparse-lone-50 | 8 | Pabc/Pab | 0.9965 [0.9702, 1.0156] · within floor | 10/10 |
| sparse-lone-50 | 8 | P/Pabc | 1.0220 [1.0022, 1.0415] · within floor | 10/10 |
| sparse-lone-50 | 8 | X2/X1 | 0.9904 [0.9512, 1.0060] · within floor | 10/10 |
| sparse-lone-1000 | 2 | Pa/K | 1.0000 [0.9992, 1.0022] · within floor | 10/10 |
| sparse-lone-1000 | 2 | X1/P | 0.9998 [0.9993, 1.0011] · within floor | 10/10 |
| sparse-lone-1000 | 2 | Pab/Pa | 1.0004 [0.9981, 1.0035] · within floor | 10/10 |
| sparse-lone-1000 | 2 | Pabc/Pab | 0.9997 [0.9966, 1.0004] · within floor | 10/10 |
| sparse-lone-1000 | 2 | P/Pabc | 1.0000 [0.9994, 1.0010] · within floor | 10/10 |
| sparse-lone-1000 | 2 | X2/X1 | 1.0005 [0.9987, 1.0032] · within floor | 10/10 |
| sparse-lone-1000 | 4 | Pa/K | 1.0004 [0.9968, 1.0031] · within floor | 10/10 |
| sparse-lone-1000 | 4 | X1/P | 0.9985 [0.9971, 1.0001] · within floor | 10/10 |
| sparse-lone-1000 | 4 | Pab/Pa | 0.9990 [0.9965, 1.0025] · within floor | 10/10 |
| sparse-lone-1000 | 4 | Pabc/Pab | 0.9986 [0.9964, 1.0007] · within floor | 10/10 |
| sparse-lone-1000 | 4 | P/Pabc | 1.0006 [0.9991, 1.0024] · within floor | 10/10 |
| sparse-lone-1000 | 4 | X2/X1 | 1.0006 [0.9991, 1.0034] · within floor | 10/10 |
| sparse-lone-1000 | 8 | Pa/K | 1.0008 [0.9986, 1.0022] · within floor | 10/10 |
| sparse-lone-1000 | 8 | X1/P | 0.9993 [0.9969, 1.0006] · within floor | 10/10 |
| sparse-lone-1000 | 8 | Pab/Pa | 0.9983 [0.9964, 1.0017] · within floor | 10/10 |
| sparse-lone-1000 | 8 | Pabc/Pab | 1.0011 [0.9986, 1.0026] · within floor | 10/10 |
| sparse-lone-1000 | 8 | P/Pabc | 1.0007 [0.9984, 1.0024] · within floor | 10/10 |
| sparse-lone-1000 | 8 | X2/X1 | 0.9992 [0.9975, 1.0017] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | Pa/K | 1.0058 [0.9854, 1.0473] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | X1/P | 0.9930 [0.9886, 1.0100] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | Pab/Pa | 1.0054 [0.9620, 1.0519] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | Pabc/Pab | 0.9682 [0.9440, 0.9984] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | P/Pabc | 1.0230 [0.9867, 1.0268] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | X2/X1 | 0.9937 [0.9770, 1.0081] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | Pa/K | 1.0109 [0.9717, 1.0492] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | X1/P | 0.9848 [0.9651, 1.0045] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | Pab/Pa | 0.9926 [0.9670, 1.0486] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | Pabc/Pab | 0.9994 [0.9536, 1.0131] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | P/Pabc | 1.0005 [0.9869, 1.0179] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | X2/X1 | 0.9994 [0.9932, 1.0375] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | Pa/K | 0.9985 [0.9639, 1.0375] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | X1/P | 1.0022 [0.9853, 1.0466] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | Pab/Pa | 1.0137 [0.9708, 1.0513] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | Pabc/Pab | 0.9884 [0.9477, 1.0211] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | P/Pabc | 1.0003 [0.9830, 1.0262] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | X2/X1 | 0.9939 [0.9314, 1.0174] · within floor | 10/10 |
| broadcast-n-16 | 2 | Pa/K | 1.0066 [0.9593, 1.0350] · within floor | 10/10 |
| broadcast-n-16 | 2 | X1/P | 1.0142 [0.9711, 1.0426] · within floor | 10/10 |
| broadcast-n-16 | 2 | Pab/Pa | 1.0008 [0.9789, 1.0340] · within floor | 10/10 |
| broadcast-n-16 | 2 | Pabc/Pab | 0.9905 [0.9761, 1.0143] · within floor | 10/10 |
| broadcast-n-16 | 2 | P/Pabc | 0.9993 [0.9611, 1.0410] · within floor | 10/10 |
| broadcast-n-16 | 2 | X2/X1 | 0.9765 [0.9561, 1.0153] · within floor | 10/10 |
| broadcast-n-16 | 4 | Pa/K | 0.9957 [0.9803, 1.0091] · within floor | 10/10 |
| broadcast-n-16 | 4 | X1/P | 1.0062 [0.9903, 1.0147] · within floor | 10/10 |
| broadcast-n-16 | 4 | Pab/Pa | 1.0022 [0.9911, 1.0127] · within floor | 10/10 |
| broadcast-n-16 | 4 | Pabc/Pab | 1.0243 [1.0073, 1.0417] · within floor | 10/10 |
| broadcast-n-16 | 4 | P/Pabc | 0.9685 [0.9515, 0.9887] · within floor | 10/10 |
| broadcast-n-16 | 4 | X2/X1 | 1.0007 [0.9947, 1.0167] · within floor | 10/10 |
| broadcast-n-16 | 8 | Pa/K | 1.0154 [0.9992, 1.0397] · within floor | 10/10 |
| broadcast-n-16 | 8 | X1/P | 1.0063 [0.9725, 1.0324] · within floor | 10/10 |
| broadcast-n-16 | 8 | Pab/Pa | 1.0084 [0.9825, 1.0651] · within floor | 10/10 |
| broadcast-n-16 | 8 | Pabc/Pab | 1.0024 [0.9279, 1.0410] · within floor | 10/10 |
| broadcast-n-16 | 8 | P/Pabc | 0.9892 [0.9524, 1.0407] · within floor | 10/10 |
| broadcast-n-16 | 8 | X2/X1 | 0.9757 [0.9372, 0.9959] · within floor | 10/10 |
| ping4 | 2 | Pa/K | 1.0673 [0.8650, 1.1815] · within floor | 12/12 |
| ping4 | 2 | X1/P | 0.9074 [0.8477, 1.0971] · within floor | 12/12 |
| ping4 | 2 | Pab/Pa | 1.1027 [0.8427, 1.3250] · within floor | 12/12 |
| ping4 | 2 | Pabc/Pab | 0.9393 [0.8076, 1.2142] · within floor | 12/12 |
| ping4 | 2 | P/Pabc | 0.9707 [0.7942, 1.0940] · within floor | 12/12 |
| ping4 | 2 | X2/X1 | 1.1963 [0.9165, 1.2977] · within floor | 12/12 |
| ping4 | 4 | Pa/K | 1.0892 [0.8475, 1.2138] · within floor | 12/12 |
| ping4 | 4 | X1/P | 1.0052 [0.9012, 1.1299] · within floor | 12/12 |
| ping4 | 4 | Pab/Pa | 0.9307 [0.8129, 1.2284] · within floor | 12/12 |
| ping4 | 4 | Pabc/Pab | 1.1373 [0.8109, 1.2543] · within floor | 12/12 |
| ping4 | 4 | P/Pabc | 0.8592 [0.8032, 1.0263] · within floor | 12/12 |
| ping4 | 4 | X2/X1 | 1.0177 [0.9045, 1.0890] · within floor | 12/12 |
| ping4 | 8 | Pa/K | 0.8609 [0.8099, 0.8660] · within floor | 12/12 |
| ping4 | 8 | X1/P | 1.0010 [0.9532, 1.0224] · within floor | 12/12 |
| ping4 | 8 | Pab/Pa | 0.9972 [0.9543, 1.1745] · within floor | 12/12 |
| ping4 | 8 | Pabc/Pab | 0.9762 [0.8330, 1.0294] · within floor | 12/12 |
| ping4 | 8 | P/Pabc | 1.0221 [0.9246, 1.0488] · within floor | 12/12 |
| ping4 | 8 | X2/X1 | 0.9945 [0.9381, 1.0444] · within floor | 12/12 |
| fan-out | 4 | Pa/K | 1.0204 [0.9923, 1.0519] · within floor | 10/10 |
| fan-out | 4 | X1/P | 0.9776 [0.9563, 1.0146] · within floor | 10/10 |
| fan-out | 4 | Pab/Pa | 0.9974 [0.9641, 1.0143] · within floor | 10/10 |
| fan-out | 4 | Pabc/Pab | 0.9864 [0.9668, 1.0004] · within floor | 10/10 |
| fan-out | 4 | P/Pabc | 1.0233 [1.0026, 1.0330] · within floor | 10/10 |
| fan-out | 4 | X2/X1 | 1.0225 [0.9806, 1.0431] · within floor | 10/10 |
| spawn_join_1 | 1 | Pa/K | 0.9870 [0.9832, 0.9897] · faster | 10/10 |
| spawn_join_1 | 1 | X1/P | 0.9960 [0.9941, 0.9976] · within floor | 10/10 |
| spawn_join_1 | 1 | Pab/Pa | 1.0085 [1.0042, 1.0112] · within floor | 10/10 |
| spawn_join_1 | 1 | Pabc/Pab | 1.0026 [0.9997, 1.0093] · within floor | 10/10 |
| spawn_join_1 | 1 | P/Pabc | 1.0025 [0.9976, 1.0045] · within floor | 10/10 |
| spawn_join_1 | 1 | X2/X1 | 1.0064 [1.0047, 1.0082] · within floor | 10/10 |
| spawn_join_64 | 1 | Pa/K | 0.9998 [0.9909, 1.0040] · within floor | 10/10 |
| spawn_join_64 | 1 | X1/P | 1.0015 [0.9981, 1.0058] · within floor | 10/10 |
| spawn_join_64 | 1 | Pab/Pa | 0.9978 [0.9945, 1.0017] · within floor | 10/10 |
| spawn_join_64 | 1 | Pabc/Pab | 1.0008 [0.9981, 1.0043] · within floor | 10/10 |
| spawn_join_64 | 1 | P/Pabc | 1.0031 [0.9990, 1.0065] · within floor | 10/10 |
| spawn_join_64 | 1 | X2/X1 | 0.9951 [0.9924, 0.9990] · within floor | 10/10 |
| self_wake_1 | 1 | Pa/K | 0.9891 [0.9825, 0.9901] · within floor | 10/10 |
| self_wake_1 | 1 | X1/P | 1.0006 [0.9988, 1.0021] · within floor | 10/10 |
| self_wake_1 | 1 | Pab/Pa | 1.0195 [1.0189, 1.0206] · slower | 10/10 |
| self_wake_1 | 1 | Pabc/Pab | 0.9965 [0.9952, 0.9969] · within floor | 10/10 |
| self_wake_1 | 1 | P/Pabc | 0.9958 [0.9947, 0.9979] · within floor | 10/10 |
| self_wake_1 | 1 | X2/X1 | 0.9863 [0.9853, 0.9880] · faster | 10/10 |
| yield | 1 | Pa/K | 1.0000 [1.0000, 1.0000] · within floor | 10/10 |
| yield | 1 | X1/P | 1.0000 [1.0000, 1.0000] · within floor | 10/10 |
| yield | 1 | Pab/Pa | 1.0000 [1.0000, 1.0000] · within floor | 10/10 |
| yield | 1 | Pabc/Pab | 1.0000 [1.0000, 1.0000] · within floor | 10/10 |
| yield | 1 | P/Pabc | 1.0000 [1.0000, 1.0000] · within floor | 10/10 |
| yield | 1 | X2/X1 | 1.0000 [0.9872, 1.0000] · within floor | 10/10 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| spawn | 2 | K | 2170.50, 38106.50, —, 61328.50 | 4501.42 | 0.010535 | 0.000010 | 10 ok |
| spawn | 2 | K2 | 2176.50, 37917.50, —, 59455.00 | 4482.35 | 0.007397 | 0.000009 | 10 ok |
| spawn | 2 | Pa | 3088.00, 14389.50, —, 48405.50 | 4509.06 | 0.020215 | 0.000010 | 10 ok |
| spawn | 2 | Pab | 3036.50, 15086.50, —, 45991.00 | 4570.68 | 0.030599 | 0.000011 | 10 ok |
| spawn | 2 | Pabc | 3024.50, 14587.00, —, 46791.50 | 4605.36 | 0.028180 | 0.000011 | 10 ok |
| spawn | 2 | P | 3056.50, 13757.50, —, 47666.50 | 4505.39 | 0.025006 | 0.000011 | 10 ok |
| spawn | 2 | X1 | 3034.00, 15555.50, —, 48809.50 | 4614.60 | 0.040157 | 0.000007 | 10 ok |
| spawn | 2 | X2 | 3074.50, 13917.00, —, 44327.00 | 4489.58 | 0.021504 | 0.000010 | 10 ok |
| spawn | 4 | K | 2044.50, 39385.00, —, 69248.00 | 8116.97 | 0.122968 | 0.000013 | 10 ok |
| spawn | 4 | K2 | 2062.50, 39579.00, —, 67994.00 | 8113.35 | 0.123386 | 0.000013 | 10 ok |
| spawn | 4 | Pa | 2647.00, 9649.50, —, 33566.00 | 8846.83 | 0.107366 | 0.000015 | 10 ok |
| spawn | 4 | Pab | 2621.50, 8622.50, —, 32550.00 | 8385.06 | 0.089408 | 0.000015 | 10 ok |
| spawn | 4 | Pabc | 2579.50, 10603.00, —, 31179.50 | 8869.02 | 0.143996 | 0.000017 | 10 ok |
| spawn | 4 | P | 3009.00, 10437.50, —, 35417.50 | 6828.30 | 0.176012 | 0.000013 | 10 ok |
| spawn | 4 | X1 | 3006.50, 11163.00, —, 32841.00 | 6840.05 | 0.209320 | 0.000010 | 10 ok |
| spawn | 4 | X2 | 3034.50, 10978.00, —, 36605.50 | 6828.45 | 0.199185 | 0.000013 | 10 ok |
| spawn | 8 | K | 1944.00, 38870.00, —, 63474.50 | 8349.87 | 0.155302 | 0.000015 | 10 ok |
| spawn | 8 | K2 | 1909.50, 38583.50, —, 63266.00 | 8326.48 | 0.157790 | 0.000013 | 10 ok |
| spawn | 8 | Pa | 2657.00, 8306.00, —, 32328.00 | 8828.88 | 0.113186 | 0.000016 | 10 ok |
| spawn | 8 | Pab | 2641.50, 8501.00, —, 34022.00 | 8696.85 | 0.133422 | 0.000016 | 10 ok |
| spawn | 8 | Pabc | 2651.50, 8442.50, —, 30451.50 | 8844.94 | 0.120126 | 0.000017 | 10 ok |
| spawn | 8 | P | 2975.00, 9685.50, —, 35642.50 | 6562.26 | 0.163857 | 0.000009 | 10 ok |
| spawn | 8 | X1 | 2903.50, 9507.00, —, 35908.50 | 6511.70 | 0.155603 | 0.000011 | 10 ok |
| spawn | 8 | X2 | 2909.00, 9516.50, —, 30038.50 | 6542.69 | 0.162864 | 0.000013 | 10 ok |
| skewed | 2 | K | 2154.50, 5327.00, —, 117168.50 | 4661.19 | 0.004262 | 0.000008 | 10 ok |
| skewed | 2 | K2 | 2125.00, 6800.50, —, 118651.00 | 4598.45 | 0.004309 | 0.000013 | 10 ok |
| skewed | 2 | Pa | 2167.00, 7203.50, —, 120267.50 | 4710.22 | 0.006561 | 0.000009 | 10 ok |
| skewed | 2 | Pab | 2146.00, 6855.00, —, 117465.50 | 4715.64 | 0.017623 | 0.000009 | 10 ok |
| skewed | 2 | Pabc | 2269.00, 8725.50, —, 118067.50 | 4963.14 | 0.067615 | 0.000012 | 10 ok |
| skewed | 2 | P | 2210.50, 8730.50, —, 118831.00 | 4764.21 | 0.051150 | 0.000010 | 10 ok |
| skewed | 2 | X1 | 2174.50, 9158.00, —, 119544.00 | 4676.48 | 0.006158 | 0.000008 | 10 ok |
| skewed | 2 | X2 | 2167.00, 5765.00, —, 115730.00 | 4669.86 | 0.005893 | 0.000011 | 10 ok |
| skewed | 4 | K | 2071.50, 37028.50, —, 62928.50 | 8578.03 | 0.038001 | 0.000015 | 10 ok |
| skewed | 4 | K2 | 2012.50, 36947.00, —, 64930.00 | 8566.35 | 0.037275 | 0.000015 | 10 ok |
| skewed | 4 | Pa | 2556.50, 8054.50, —, 37126.00 | 8859.65 | 0.029040 | 0.000017 | 10 ok |
| skewed | 4 | Pab | 2590.50, 8010.50, —, 37784.50 | 8765.90 | 0.031769 | 0.000019 | 10 ok |
| skewed | 4 | Pabc | 2494.00, 7508.00, —, 33292.50 | 8541.98 | 0.026826 | 0.000016 | 10 ok |
| skewed | 4 | P | 3004.00, 10621.00, —, 37115.00 | 8435.19 | 0.086707 | 0.000018 | 10 ok |
| skewed | 4 | X1 | 2991.00, 10636.50, —, 40046.00 | 8183.71 | 0.088035 | 0.000016 | 10 ok |
| skewed | 4 | X2 | 3060.00, 10995.50, —, 39275.00 | 8338.45 | 0.088432 | 0.000018 | 10 ok |
| skewed | 8 | K | 1915.00, 39369.50, —, 65067.00 | 10680.23 | 0.161973 | 0.000016 | 10 ok |
| skewed | 8 | K2 | 1927.50, 39399.50, —, 59952.00 | 10725.29 | 0.157824 | 0.000017 | 10 ok |
| skewed | 8 | Pa | 2633.50, 8008.00, —, 29283.50 | 10868.02 | 0.105517 | 0.000020 | 10 ok |
| skewed | 8 | Pab | 2609.50, 8393.50, —, 32253.50 | 10758.84 | 0.118655 | 0.000017 | 10 ok |
| skewed | 8 | Pabc | 2588.50, 8115.00, —, 30019.00 | 10923.85 | 0.103053 | 0.000020 | 10 ok |
| skewed | 8 | P | 3049.50, 9787.50, —, 36654.50 | 8921.14 | 0.157717 | 0.000016 | 10 ok |
| skewed | 8 | X1 | 3009.50, 9577.00, —, 30525.50 | 8859.29 | 0.151085 | 0.000017 | 10 ok |
| skewed | 8 | X2 | 3089.00, 9915.50, —, 36428.50 | 8989.11 | 0.155448 | 0.000018 | 10 ok |
| skewed-22 | 2 | K | 2120.50, 5618.50, —, 35911.00 | 4669.40 | 0.005875 | 0.000010 | 10 ok |
| skewed-22 | 2 | K2 | 2104.50, 5480.50, —, 37276.50 | 4615.59 | 0.003285 | 0.000010 | 10 ok |
| skewed-22 | 2 | Pa | 2161.50, 6020.00, —, 37861.50 | 4693.00 | 0.005389 | 0.000008 | 10 ok |
| skewed-22 | 2 | Pab | 2119.00, 6275.00, —, 36087.50 | 4619.68 | 0.007045 | 0.000010 | 10 ok |
| skewed-22 | 2 | Pabc | 2223.00, 8404.50, —, 37571.00 | 4877.40 | 0.032939 | 0.000010 | 10 ok |
| skewed-22 | 2 | P | 2191.50, 6168.00, —, 36716.50 | 4749.12 | 0.007488 | 0.000010 | 10 ok |
| skewed-22 | 2 | X1 | 2179.00, 6349.50, —, 36863.00 | 4771.64 | 0.007993 | 0.000009 | 10 ok |
| skewed-22 | 2 | X2 | 2201.50, 5654.50, —, 35823.50 | 4785.14 | 0.004471 | 0.000010 | 10 ok |
| skewed-22 | 4 | K | 1996.00, 35045.00, —, 62401.00 | 8297.92 | 0.036861 | 0.000016 | 10 ok |
| skewed-22 | 4 | K2 | 2001.50, 35106.00, —, 64424.00 | 8346.78 | 0.034656 | 0.000014 | 10 ok |
| skewed-22 | 4 | Pa | 2547.50, 7702.50, —, 34605.50 | 8648.08 | 0.027792 | 0.000018 | 10 ok |
| skewed-22 | 4 | Pab | 2485.50, 7742.00, —, 40456.00 | 8525.46 | 0.031082 | 0.000017 | 10 ok |
| skewed-22 | 4 | Pabc | 2480.50, 7557.50, —, 33919.00 | 8541.30 | 0.027590 | 0.000015 | 10 ok |
| skewed-22 | 4 | P | 2910.00, 10145.00, —, 40804.00 | 8186.46 | 0.083671 | 0.000015 | 10 ok |
| skewed-22 | 4 | X1 | 2884.00, 10105.50, —, 39570.00 | 8246.51 | 0.081709 | 0.000018 | 10 ok |
| skewed-22 | 4 | X2 | 2957.50, 10206.00, —, 36274.00 | 8173.79 | 0.084016 | 0.000018 | 10 ok |
| skewed-22 | 8 | K | 1986.50, 39865.00, —, 63823.50 | 10759.23 | 0.165280 | 0.000018 | 10 ok |
| skewed-22 | 8 | K2 | 1986.50, 39568.00, —, 62357.00 | 10813.43 | 0.151971 | 0.000018 | 10 ok |
| skewed-22 | 8 | Pa | 2703.50, 8417.00, —, 31263.50 | 11133.96 | 0.114922 | 0.000018 | 10 ok |
| skewed-22 | 8 | Pab | 2623.50, 8581.50, —, 30428.00 | 10885.62 | 0.130462 | 0.000022 | 10 ok |
| skewed-22 | 8 | Pabc | 2607.00, 8295.50, —, 32724.00 | 10968.93 | 0.104302 | 0.000021 | 10 ok |
| skewed-22 | 8 | P | 3044.00, 9814.50, —, 31782.00 | 8982.18 | 0.156236 | 0.000012 | 10 ok |
| skewed-22 | 8 | X1 | 2995.50, 9747.00, —, 29748.50 | 8771.46 | 0.153629 | 0.000017 | 10 ok |
| skewed-22 | 8 | X2 | 3035.00, 9741.50, —, 30542.50 | 8833.53 | 0.149745 | 0.000016 | 10 ok |
| spawnmany | 2 | K | —, —, —, — | 2185.64 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 2 | K2 | —, —, —, — | 2131.96 | 0.000013 | 0.000005 | 10 ok |
| spawnmany | 2 | Pa | —, —, —, — | 2083.02 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 2 | Pab | —, —, —, — | 2123.60 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 2 | Pabc | —, —, —, — | 2091.23 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 2 | P | —, —, —, — | 2136.11 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 2 | X1 | —, —, —, — | 2129.68 | 0.000013 | 0.000005 | 10 ok |
| spawnmany | 2 | X2 | —, —, —, — | 2083.69 | 0.000013 | 0.000004 | 10 ok |
| spawnmany | 4 | K | —, —, —, — | 2658.62 | 0.000036 | 0.000004 | 10 ok |
| spawnmany | 4 | K2 | —, —, —, — | 2691.65 | 0.000036 | 0.000004 | 10 ok |
| spawnmany | 4 | Pa | —, —, —, — | 2459.45 | 0.000025 | 0.000004 | 10 ok |
| spawnmany | 4 | Pab | —, —, —, — | 2583.41 | 0.000032 | 0.000005 | 10 ok |
| spawnmany | 4 | Pabc | —, —, —, — | 2534.88 | 0.000029 | 0.000004 | 10 ok |
| spawnmany | 4 | P | —, —, —, — | 2568.51 | 0.000025 | 0.000004 | 10 ok |
| spawnmany | 4 | X1 | —, —, —, — | 2600.67 | 0.000029 | 0.000003 | 10 ok |
| spawnmany | 4 | X2 | —, —, —, — | 2472.68 | 0.000023 | 0.000003 | 10 ok |
| spawnmany | 8 | K | —, —, —, — | 3599.12 | 0.000041 | 0.000004 | 10 ok |
| spawnmany | 8 | K2 | —, —, —, — | 3506.97 | 0.000040 | 0.000006 | 10 ok |
| spawnmany | 8 | Pa | —, —, —, — | 3176.96 | 0.000033 | 0.000004 | 10 ok |
| spawnmany | 8 | Pab | —, —, —, — | 3298.47 | 0.000035 | 0.000004 | 10 ok |
| spawnmany | 8 | Pabc | —, —, —, — | 3265.11 | 0.000034 | 0.000006 | 10 ok |
| spawnmany | 8 | P | —, —, —, — | 3495.37 | 0.000035 | 0.000004 | 10 ok |
| spawnmany | 8 | X1 | —, —, —, — | 3219.90 | 0.000033 | 0.000004 | 10 ok |
| spawnmany | 8 | X2 | —, —, —, — | 3169.33 | 0.000031 | 0.000005 | 10 ok |
| foreign17 | 2 | K | 2040928.50, 5542557.00, —, 5607561.00 | 637808.43 | 0.732647 | 0.001667 | 10 ok |
| foreign17 | 2 | K2 | 2008671.00, 5571817.50, —, 5607289.50 | 637782.94 | 0.725784 | 0.002059 | 10 ok |
| foreign17 | 2 | Pa | 2225954.50, 5549584.00, —, 5606753.50 | 633951.47 | 0.716078 | 0.001765 | 10 ok |
| foreign17 | 2 | Pab | 1676816.00, 5493550.50, —, 5598370.50 | 635849.31 | 0.751471 | 0.002255 | 10 ok |
| foreign17 | 2 | Pabc | 2211470.00, 5607886.50, —, 5614872.50 | 598711.47 | 0.745882 | 0.001863 | 10 ok |
| foreign17 | 2 | P | 2210929.00, 4820094.00, —, 5027271.50 | 454870.92 | 0.750425 | 0.001438 | 10 ok |
| foreign17 | 2 | X1 | 2177381.00, 4555828.00, —, 5022056.00 | 454889.87 | 0.745588 | 0.001340 | 10 ok |
| foreign17 | 2 | X2 | 2219128.50, 5607480.00, —, 5613293.50 | 598623.92 | 0.753072 | 0.001503 | 10 ok |
| foreign17 | 4 | K | 2374844.00, 5471703.50, —, 5517196.50 | 1187023.14 | 0.923235 | 0.002549 | 10 ok |
| foreign17 | 4 | K2 | 2402127.00, 5492407.00, —, 5520059.50 | 1187070.98 | 0.920882 | 0.002157 | 10 ok |
| foreign17 | 4 | Pa | 2316662.50, 5446477.00, —, 5512534.50 | 1187098.63 | 0.926961 | 0.002647 | 10 ok |
| foreign17 | 4 | Pab | 2565006.00, 5498918.00, —, 5515502.00 | 1187044.80 | 0.932059 | 0.002745 | 10 ok |
| foreign17 | 4 | Pabc | 1890742.50, 3954047.00, —, 4154995.00 | 767409.61 | 0.859216 | 0.001634 | 10 ok |
| foreign17 | 4 | P | 1885967.50, 3947785.00, —, 4116882.50 | 765446.81 | 0.833529 | 0.001814 | 10 ok |
| foreign17 | 4 | X1 | 1836023.00, 3958385.00, —, 4482825.50 | 767305.69 | 0.868039 | 0.001716 | 10 ok |
| foreign17 | 4 | X2 | 1819382.50, 3946144.50, —, 4239878.50 | 763527.65 | 0.860000 | 0.001765 | 10 ok |
| foreign17 | 8 | K | 2277488.50, 5189378.00, —, 5291501.00 | 1916431.18 | 0.965163 | 0.003137 | 10 ok |
| foreign17 | 8 | K2 | 2275519.00, 5204628.00, —, 5285058.00 | 1916441.24 | 0.966993 | 0.003137 | 10 ok |
| foreign17 | 8 | Pa | 2212490.50, 5152225.50, —, 5255586.00 | 1916484.05 | 0.974902 | 0.003399 | 10 ok |
| foreign17 | 8 | Pab | 2239508.50, 5137949.50, —, 5258779.50 | 1916493.14 | 0.971765 | 0.003464 | 10 ok |
| foreign17 | 8 | Pabc | 1095823.00, 2974091.50, —, 3543165.50 | 1304745.54 | 0.946961 | 0.002304 | 10 ok |
| foreign17 | 8 | P | 1164059.50, 2970186.50, —, 3549174.00 | 1292965.59 | 0.939314 | 0.002451 | 10 ok |
| foreign17 | 8 | X1 | 1153436.50, 2982207.50, —, 3498129.00 | 1296892.01 | 0.937941 | 0.002304 | 10 ok |
| foreign17 | 8 | X2 | 1129753.00, 2983691.50, —, 3498106.00 | 1296925.29 | 0.947157 | 0.002353 | 10 ok |
| foreign1 | 2 | K | 632178.50, 2985096.00, —, 2993598.00 | 3020401.67 | 1.004167 | 0.008333 | 10 ok |
| foreign1 | 2 | K2 | 177517.50, 2978356.00, —, 2989418.50 | 3003764.17 | 1.004167 | 0.009167 | 10 ok |
| foreign1 | 2 | Pa | 317175.00, 2782996.50, —, 2790585.00 | 3003932.08 | 1.005417 | 0.010000 | 10 ok |
| foreign1 | 2 | Pab | 195251.00, 2933626.50, —, 2935681.00 | 3012066.25 | 1.004167 | 0.007500 | 10 ok |
| foreign1 | 2 | Pabc | 238650.50, 2928124.00, —, 2929524.00 | 3020391.67 | 1.004167 | 0.008750 | 10 ok |
| foreign1 | 2 | P | 300771.50, 2996246.00, —, 3004989.50 | 3020366.67 | 1.003750 | 0.009583 | 10 ok |
| foreign1 | 2 | X1 | 2874288.00, 2994473.00, —, 3004649.50 | 3020384.58 | 1.003750 | 0.010000 | 10 ok |
| foreign1 | 2 | X2 | 2894962.50, 2995945.50, —, 3004891.00 | 3020317.08 | 1.003750 | 0.008333 | 10 ok |
| foreign1 | 4 | K | 86027.00, 2867614.00, —, 2885134.50 | 3020293.75 | 1.002708 | 0.005833 | 10 ok |
| foreign1 | 4 | K2 | 88148.50, 2833184.50, —, 2838521.00 | 3020298.54 | 1.002917 | 0.007083 | 10 ok |
| foreign1 | 4 | Pa | 98996.50, 2815240.00, —, 2825633.50 | 3011987.92 | 1.003333 | 0.007292 | 10 ok |
| foreign1 | 4 | Pab | 89035.50, 2814408.00, —, 2826502.00 | 3020362.29 | 1.002917 | 0.006875 | 10 ok |
| foreign1 | 4 | Pabc | 101918.00, 2811257.00, —, 2827456.50 | 3020397.08 | 1.003750 | 0.006875 | 10 ok |
| foreign1 | 4 | P | 95157.00, 2817756.00, —, 2864324.50 | 3020327.50 | 1.002917 | 0.006458 | 10 ok |
| foreign1 | 4 | X1 | 93579.00, 2812171.50, —, 2828319.00 | 3020262.29 | 1.002708 | 0.006875 | 10 ok |
| foreign1 | 4 | X2 | 116791.00, 2721865.00, —, 2726372.00 | 3020365.83 | 1.002708 | 0.006667 | 10 ok |
| foreign1 | 8 | K | 58781.50, 2578716.00, —, 2588677.00 | 3022666.07 | 1.002262 | 0.004524 | 10 ok |
| foreign1 | 8 | K2 | 64578.50, 2558523.00, —, 2571762.50 | 3032132.02 | 1.002024 | 0.004286 | 10 ok |
| foreign1 | 8 | Pa | 67249.00, 2585672.00, —, 2614767.00 | 3013179.40 | 1.002143 | 0.004048 | 10 ok |
| foreign1 | 8 | Pab | 68066.50, 2646534.50, —, 2667870.50 | 3032139.05 | 1.001905 | 0.005000 | 10 ok |
| foreign1 | 8 | Pabc | 55176.50, 2671668.50, —, 2687100.50 | 3022679.05 | 1.001786 | 0.004405 | 10 ok |
| foreign1 | 8 | P | 74495.50, 2635876.00, —, 2657603.00 | 3032141.90 | 1.002143 | 0.005833 | 10 ok |
| foreign1 | 8 | X1 | 64928.00, 2595927.50, —, 2618684.00 | 3022672.02 | 1.002143 | 0.006429 | 10 ok |
| foreign1 | 8 | X2 | 71163.50, 2499456.50, —, 2510457.50 | 3022675.95 | 1.002024 | 0.005357 | 10 ok |
| foreign17-1pw | 2 | K | 887792.50, 5606025.00, —, 5616404.00 | 633903.92 | 0.743137 | 0.001373 | 10 ok |
| foreign17-1pw | 2 | K2 | 855706.50, 5548203.00, —, 5586004.50 | 635825.59 | 0.725196 | 0.001961 | 10 ok |
| foreign17-1pw | 2 | Pa | 887244.00, 5604380.00, —, 5616327.50 | 637581.08 | 0.720882 | 0.001471 | 10 ok |
| foreign17-1pw | 2 | Pab | 886601.50, 5604644.50, —, 5616370.50 | 634073.53 | 0.724804 | 0.001863 | 10 ok |
| foreign17-1pw | 2 | Pabc | 879703.50, 5566650.00, —, 5615389.50 | 637733.92 | 0.718333 | 0.001667 | 10 ok |
| foreign17-1pw | 2 | P | 885237.00, 5600550.50, —, 5614320.00 | 637759.31 | 0.709804 | 0.001667 | 10 ok |
| foreign17-1pw | 2 | X1 | 886232.00, 5603159.00, —, 5614959.50 | 634365.20 | 0.724020 | 0.001961 | 10 ok |
| foreign17-1pw | 2 | X2 | 885941.00, 5602288.00, —, 5615831.00 | 637707.94 | 0.726373 | 0.001765 | 10 ok |
| foreign17-1pw | 4 | K | 2429790.50, 5501071.50, —, 5515057.50 | 1186988.14 | 0.910784 | 0.002157 | 10 ok |
| foreign17-1pw | 4 | K2 | 2478367.50, 5499406.00, —, 5516883.00 | 1186987.84 | 0.901275 | 0.002843 | 10 ok |
| foreign17-1pw | 4 | Pa | 2498841.50, 5501178.50, —, 5522864.00 | 1187018.53 | 0.917843 | 0.002549 | 10 ok |
| foreign17-1pw | 4 | Pab | 2433312.00, 5504067.50, —, 5524402.00 | 1187018.63 | 0.909608 | 0.002647 | 10 ok |
| foreign17-1pw | 4 | Pabc | 2439714.00, 5493534.50, —, 5518519.00 | 1186992.55 | 0.907745 | 0.002451 | 10 ok |
| foreign17-1pw | 4 | P | 2451862.50, 5499278.00, —, 5515889.50 | 1183062.65 | 0.927353 | 0.002549 | 10 ok |
| foreign17-1pw | 4 | X1 | 2475112.00, 5498418.00, —, 5517142.00 | 1179175.39 | 0.918431 | 0.002549 | 10 ok |
| foreign17-1pw | 4 | X2 | 2488933.50, 5501883.00, —, 5519197.00 | 1186980.39 | 0.925294 | 0.002549 | 10 ok |
| foreign17-1pw | 8 | K | 2218675.50, 5129064.00, —, 5247829.00 | 1916406.08 | 0.975556 | 0.002876 | 10 ok |
| foreign17-1pw | 8 | K2 | 2219341.50, 5128256.00, —, 5234139.50 | 1916468.69 | 0.972353 | 0.002810 | 10 ok |
| foreign17-1pw | 8 | Pa | 2131349.00, 5070978.00, —, 5237397.50 | 1916445.95 | 0.976209 | 0.002941 | 10 ok |
| foreign17-1pw | 8 | Pab | 2243609.50, 5160883.00, —, 5263703.00 | 1916454.18 | 0.976601 | 0.003137 | 10 ok |
| foreign17-1pw | 8 | Pabc | 2206213.00, 5112663.50, —, 5239207.00 | 1916449.87 | 0.978627 | 0.002484 | 10 ok |
| foreign17-1pw | 8 | P | 2255543.00, 5167655.50, —, 5286239.00 | 1916481.83 | 0.975882 | 0.003595 | 10 ok |
| foreign17-1pw | 8 | X1 | 2157602.50, 5114401.50, —, 5246845.00 | 1916439.80 | 0.977974 | 0.003399 | 10 ok |
| foreign17-1pw | 8 | X2 | 2167915.00, 5114883.50, —, 5230524.00 | 1916483.99 | 0.977124 | 0.003725 | 10 ok |
| sparse-lone-50 | 2 | K | 50898.50, 53717.50, —, 172807.50 | 55987.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | K2 | 50897.00, 53854.00, —, 174629.00 | 55988.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | Pa | 50899.50, 53776.50, —, 174067.00 | 56264.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | Pab | 50920.50, 53617.00, —, 174128.00 | 56317.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | Pabc | 50923.00, 54466.50, —, 175797.50 | 56293.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | P | 50914.50, 54047.50, —, 171417.00 | 56416.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X1 | 50901.50, 53846.50, —, 171638.50 | 56171.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X2 | 50915.50, 54142.50, —, 171970.50 | 56183.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | K | 50909.00, 53470.00, —, 171807.50 | 55974.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | K2 | 50900.50, 54120.00, —, 175316.00 | 55986.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | Pa | 50901.50, 54439.50, —, 172973.00 | 56174.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | Pab | 50918.50, 53786.00, —, 172905.00 | 56220.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | Pabc | 50913.50, 54423.00, —, 172259.00 | 56298.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | P | 50909.00, 55359.50, —, 171975.50 | 56274.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | X1 | 50916.50, 54022.00, —, 172722.00 | 56180.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | X2 | 50914.00, 54527.00, —, 173337.00 | 56258.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | K | 50909.50, 52913.50, —, 174150.50 | 55968.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | K2 | 50915.00, 53679.50, —, 173846.00 | 55991.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | Pa | 50902.50, 53691.00, —, 172834.00 | 56232.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | Pab | 50929.50, 53647.00, —, 171753.00 | 56290.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | Pabc | 50926.00, 53459.50, —, 171391.50 | 56198.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | P | 50917.50, 54633.50, —, 173347.00 | 56368.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | X1 | 50917.50, 53957.50, —, 176327.50 | 56332.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | X2 | 50917.00, 53440.00, —, 171776.50 | 56224.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | K | 1000903.50, 1003649.50, —, 1060590.00 | 1006120.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | K2 | 1000915.50, 1005560.00, —, 1062977.50 | 1006432.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | Pa | 1000907.50, 1003642.00, —, 1060689.00 | 1006242.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | Pab | 1000921.00, 1004010.00, —, 1061266.50 | 1006380.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | Pabc | 1000910.50, 1003720.00, —, 1060782.50 | 1006340.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | P | 1000902.50, 1003759.50, —, 1061118.00 | 1006292.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | X1 | 1000918.50, 1003523.50, —, 1060768.00 | 1006337.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | X2 | 1000915.00, 1004007.00, —, 1060703.00 | 1006322.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | K | 1000918.00, 1006449.50, —, 1061858.00 | 1006390.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | K2 | 1000912.50, 1005508.50, —, 1061413.50 | 1006178.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | Pa | 1000919.00, 1006860.50, —, 1061873.50 | 1006648.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | Pab | 1000922.50, 1005818.00, —, 1060802.00 | 1006310.67 | 1.000000 | 0.001333 | 10 ok |
| sparse-lone-1000 | 4 | Pabc | 1000923.50, 1004407.00, —, 1060709.00 | 1006325.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | P | 1000920.00, 1005034.00, —, 1061451.00 | 1006409.33 | 1.000000 | 0.001333 | 10 ok |
| sparse-lone-1000 | 4 | X1 | 1000918.00, 1003531.50, —, 1060467.00 | 1006337.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | X2 | 1000913.00, 1004111.00, —, 1060618.00 | 1006298.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | K | 1000914.00, 1005181.00, —, 1062791.50 | 1006325.33 | 1.000000 | 0.002667 | 10 ok |
| sparse-lone-1000 | 8 | K2 | 1000914.00, 1004059.00, —, 1063389.00 | 1006276.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | Pa | 1000918.00, 1005989.00, —, 1064026.00 | 1006489.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | Pab | 1000924.50, 1004248.00, —, 1063840.00 | 1006400.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | Pabc | 1000928.50, 1005361.50, —, 1065695.50 | 1006465.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | P | 1000925.00, 1006046.50, —, 1063540.00 | 1006498.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | X1 | 1000922.00, 1005388.00, —, 1063934.50 | 1006489.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | X2 | 1000923.50, 1004565.00, —, 1064361.50 | 1006349.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50-busy | 2 | K | 50915.50, 54790.00, —, 171655.50 | 2055964.67 | 1.000000 | 0.010000 | 10 ok |
| sparse-lone-50-busy | 2 | K2 | 50916.50, 55026.00, —, 171408.50 | 2056056.00 | 1.000000 | 0.010000 | 10 ok |
| sparse-lone-50-busy | 2 | Pa | 50919.00, 55106.00, —, 171920.50 | 2056549.33 | 1.000000 | 0.009333 | 10 ok |
| sparse-lone-50-busy | 2 | Pab | 50946.00, 55404.00, —, 168842.50 | 2056443.33 | 1.000000 | 0.009333 | 10 ok |
| sparse-lone-50-busy | 2 | Pabc | 50942.00, 53643.50, —, 167963.00 | 2056393.33 | 1.000000 | 0.009333 | 10 ok |
| sparse-lone-50-busy | 2 | P | 50931.50, 54877.00, —, 170825.50 | 2056230.67 | 1.000000 | 0.008000 | 10 ok |
| sparse-lone-50-busy | 2 | X1 | 50933.50, 54492.50, —, 171206.50 | 2056213.33 | 1.000000 | 0.008000 | 10 ok |
| sparse-lone-50-busy | 2 | X2 | 50923.50, 54150.50, —, 170900.50 | 2056115.33 | 1.000000 | 0.009333 | 10 ok |
| sparse-lone-50-busy | 4 | K | 50926.00, 54774.00, —, 172064.50 | 6056065.33 | 1.000000 | 0.017333 | 10 ok |
| sparse-lone-50-busy | 4 | K2 | 50924.50, 54705.50, —, 168306.50 | 6055992.67 | 1.000000 | 0.012667 | 10 ok |
| sparse-lone-50-busy | 4 | Pa | 50932.50, 55372.50, —, 173195.00 | 6056602.00 | 1.000000 | 0.012667 | 10 ok |
| sparse-lone-50-busy | 4 | Pab | 50926.00, 54963.50, —, 170185.00 | 6056183.33 | 1.000000 | 0.016667 | 10 ok |
| sparse-lone-50-busy | 4 | Pabc | 50930.50, 54929.00, —, 169737.50 | 6056539.33 | 1.000000 | 0.017333 | 10 ok |
| sparse-lone-50-busy | 4 | P | 50930.00, 54957.50, —, 170005.50 | 6056260.67 | 1.000000 | 0.018000 | 10 ok |
| sparse-lone-50-busy | 4 | X1 | 50919.50, 54119.50, —, 165520.50 | 6056096.67 | 1.000000 | 0.015333 | 10 ok |
| sparse-lone-50-busy | 4 | X2 | 50927.00, 54084.50, —, 169645.00 | 6056118.00 | 1.000000 | 0.018667 | 10 ok |
| sparse-lone-50-busy | 8 | K | 50934.00, 54857.50, —, 170972.50 | 14055976.67 | 1.000000 | 0.022667 | 10 ok |
| sparse-lone-50-busy | 8 | K2 | 50925.50, 55406.50, —, 174910.50 | 14056050.67 | 1.000000 | 0.026000 | 10 ok |
| sparse-lone-50-busy | 8 | Pa | 50927.00, 54774.50, —, 169290.50 | 14056321.33 | 1.000000 | 0.023333 | 10 ok |
| sparse-lone-50-busy | 8 | Pab | 50950.50, 55522.50, —, 177640.00 | 14056198.00 | 1.000000 | 0.028000 | 10 ok |
| sparse-lone-50-busy | 8 | Pabc | 50957.50, 54877.50, —, 167951.00 | 14056384.67 | 1.000000 | 0.024000 | 10 ok |
| sparse-lone-50-busy | 8 | P | 50951.00, 54894.00, —, 171603.00 | 14056201.33 | 1.000000 | 0.024667 | 10 ok |
| sparse-lone-50-busy | 8 | X1 | 50978.00, 55013.50, —, 171445.00 | 14056345.33 | 1.000000 | 0.021333 | 10 ok |
| sparse-lone-50-busy | 8 | X2 | 50956.00, 54676.50, —, 168455.50 | 14056091.33 | 1.000000 | 0.028000 | 10 ok |
| broadcast-n-16 | 2 | K | 40375.00, 42321.50, —, 46663.00 | 81983.33 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | K2 | 40398.00, 42430.50, —, 45921.00 | 82407.33 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | Pa | 40403.00, 42600.00, —, 45164.50 | 82298.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | Pab | 40745.00, 42636.00, —, 45699.50 | 82656.67 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | Pabc | 40429.00, 42230.50, —, 45674.00 | 82191.33 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | P | 40588.50, 42199.00, —, 43316.50 | 82394.00 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X1 | 40428.00, 42798.00, —, 46316.00 | 82316.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X2 | 40329.50, 41792.50, —, 45395.50 | 81918.00 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | K | 29312.50, 35628.00, —, 40257.50 | 100171.33 | 4.052000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | K2 | 29459.50, 35759.50, —, 40155.50 | 100062.67 | 4.052667 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | Pa | 29077.00, 35476.00, —, 38828.50 | 100454.00 | 4.051333 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | Pab | 29221.00, 35552.50, —, 36876.00 | 99794.00 | 4.062667 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | Pabc | 29553.00, 36416.00, —, 42297.00 | 101416.67 | 4.052000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | P | 29004.00, 35268.00, —, 36212.50 | 99535.33 | 4.060000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | X1 | 29101.00, 35485.00, —, 36158.50 | 99540.67 | 4.060000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | X2 | 29158.00, 35510.00, —, 37126.50 | 99903.33 | 4.051333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | K | 28247.00, 33953.50, —, 37957.50 | 117876.67 | 6.877333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | K2 | 28325.00, 34322.50, —, 37783.50 | 118008.67 | 6.849333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | Pa | 28439.00, 34475.50, —, 40893.50 | 119979.33 | 6.855333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | Pab | 28423.00, 34766.00, —, 43222.50 | 119222.67 | 6.886667 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | Pabc | 28378.00, 34849.00, —, 40928.00 | 120404.00 | 6.900667 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | P | 28313.50, 34473.00, —, 37745.00 | 118517.33 | 6.927333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | X1 | 28466.00, 34691.50, —, 39693.00 | 117286.67 | 6.639333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | X2 | 28327.50, 33848.50, —, 36838.50 | 116804.00 | 6.562000 | 0.000000 | 10 ok |
| ping4 | 2 | K | —, —, —, — | 343.08 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | K2 | —, —, —, — | 352.03 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | Pa | —, —, —, — | 365.96 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | Pab | —, —, —, — | 403.14 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | Pabc | —, —, —, — | 379.08 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | P | —, —, —, — | 367.18 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | X1 | —, —, —, — | 333.66 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | X2 | —, —, —, — | 399.62 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | K | —, —, —, — | 309.84 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | K2 | —, —, —, — | 378.09 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | Pa | —, —, —, — | 337.73 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | Pab | —, —, —, — | 314.38 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | Pabc | —, —, —, — | 357.22 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | P | —, —, —, — | 307.06 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X1 | —, —, —, — | 308.61 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X2 | —, —, —, — | 314.21 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K | —, —, —, — | 372.14 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K2 | —, —, —, — | 362.33 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | Pa | —, —, —, — | 320.71 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | Pab | —, —, —, — | 319.91 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | Pabc | —, —, —, — | 312.04 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | P | —, —, —, — | 319.19 | 0.000000 | 0.000000 | 12 ok |
| ping4 | 8 | X1 | —, —, —, — | 319.52 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X2 | —, —, —, — | 317.61 | 0.000000 | 0.000001 | 12 ok |
| fan-out | 4 | K | —, —, —, — | 7909.58 | 0.028793 | 0.000000 | 10 ok |
| fan-out | 4 | K2 | —, —, —, — | 7953.63 | 0.029419 | 0.000000 | 10 ok |
| fan-out | 4 | Pa | —, —, —, — | 8646.27 | 0.029846 | 0.000015 | 10 ok |
| fan-out | 4 | Pab | —, —, —, — | 8657.58 | 0.030807 | 0.000015 | 10 ok |
| fan-out | 4 | Pabc | —, —, —, — | 8537.60 | 0.030319 | 0.000000 | 10 ok |
| fan-out | 4 | P | —, —, —, — | 7431.02 | 0.028427 | 0.000000 | 10 ok |
| fan-out | 4 | X1 | —, —, —, — | 7374.01 | 0.028671 | 0.000000 | 10 ok |
| fan-out | 4 | X2 | —, —, —, — | 7464.57 | 0.028076 | 0.000000 | 10 ok |
| spawn_join_1 | 1 | K | —, —, —, — | 1197.63 | 0.000023 | 0.000006 | 10 ok |
| spawn_join_1 | 1 | K2 | —, —, —, — | 1200.13 | 0.000019 | 0.000005 | 10 ok |
| spawn_join_1 | 1 | Pa | —, —, —, — | 1182.05 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_1 | 1 | Pab | —, —, —, — | 1192.21 | 0.000021 | 0.000003 | 10 ok |
| spawn_join_1 | 1 | Pabc | —, —, —, — | 1195.20 | 0.000019 | 0.000005 | 10 ok |
| spawn_join_1 | 1 | P | —, —, —, — | 1198.32 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_1 | 1 | X1 | —, —, —, — | 1193.61 | 0.000021 | 0.000003 | 10 ok |
| spawn_join_1 | 1 | X2 | —, —, —, — | 1200.90 | 0.000023 | 0.000005 | 10 ok |
| spawn_join_64 | 1 | K | —, —, —, — | 1483.10 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | K2 | —, —, —, — | 1481.75 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | Pa | —, —, —, — | 1482.30 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | Pab | —, —, —, — | 1479.30 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | Pabc | —, —, —, — | 1480.52 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | P | —, —, —, — | 1485.14 | 0.000020 | 0.000003 | 10 ok |
| spawn_join_64 | 1 | X1 | —, —, —, — | 1487.20 | 0.000021 | 0.000002 | 10 ok |
| spawn_join_64 | 1 | X2 | —, —, —, — | 1479.83 | 0.000021 | 0.000004 | 10 ok |
| self_wake_1 | 1 | K | —, —, —, — | 33.88 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | K2 | —, —, —, — | 33.88 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | Pa | —, —, —, — | 33.48 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | Pab | —, —, —, — | 34.16 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | Pabc | —, —, —, — | 34.04 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | P | —, —, —, — | 33.87 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | X1 | —, —, —, — | 33.92 | 0.000003 | 0.000000 | 10 ok |
| self_wake_1 | 1 | X2 | —, —, —, — | 33.45 | 0.000003 | 0.000000 | 10 ok |
| yield | 1 | K | —, —, —, — | 63.27 | 0.000088 | 0.000000 | 10 ok |
| yield | 1 | K2 | —, —, —, — | 63.39 | 0.000084 | 0.000000 | 10 ok |
| yield | 1 | Pa | —, —, —, — | 62.69 | 0.000088 | 0.000000 | 10 ok |
| yield | 1 | Pab | —, —, —, — | 63.18 | 0.000080 | 0.000000 | 10 ok |
| yield | 1 | Pabc | —, —, —, — | 62.79 | 0.000084 | 0.000000 | 10 ok |
| yield | 1 | P | —, —, —, — | 62.73 | 0.000076 | 0.000000 | 10 ok |
| yield | 1 | X1 | —, —, —, — | 63.00 | 0.000080 | 0.000000 | 10 ok |
| yield | 1 | X2 | —, —, —, — | 62.85 | 0.000084 | 0.000000 | 10 ok |
