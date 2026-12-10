# R3 — Spawn ordering and placement

32 case and worker cells, 6 arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

X4/X3 isolates A+. X9/K adds D, T, and the idle-aware spawn placement together. X9/X3 compares two complete policies.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X4/X3 | 0 | 1 | 30 | 1 |
| X9/K | 9 | 0 | 22 | 1 |
| X9/X3 | 9 | 3 | 19 | 1 |

Largest floor-clearing effects by direction

- `sparse-lone-1000` on 2 workers, X9/K 0.0088 [0.0080, 0.0112] · faster.
- `sparse-lone-1000` on 2 workers, X9/X3 0.0088 [0.0080, 0.0112] · faster.
- `sparse-lone-1000` on 4 workers, X9/X3 0.0095 [0.0081, 0.0122] · faster.
- `sparse-lone-1000` on 4 workers, X9/K 0.0095 [0.0082, 0.0122] · faster.
- `sparse-lone-1000` on 8 workers, X9/K 0.0100 [0.0079, 0.0127] · faster.
- `sparse-lone-1000` on 8 workers, X9/X3 0.0100 [0.0079, 0.0127] · faster.
- `spawnmany` on 8 workers, X9/X3 1.1363 [1.1186, 1.1756] · slower.
- `spawnmany` on 4 workers, X9/X3 1.1027 [1.0760, 1.1266] · slower.
- `skewed` on 4 workers, X4/X3 1.0693 [1.0437, 1.1146] · slower.
- `skewed` on 4 workers, X9/X3 1.0658 [1.0402, 1.0795] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| spawn | 2 | 1.0070 [0.9861, 1.0290] | 3.55% | 10/10 | — |
| spawn | 4 | 1.0031 [0.9844, 1.0209] | 3.38% | 10/10 | — |
| spawn | 8 | 0.9986 [0.9880, 1.0163] | 2.81% | 10/10 | — |
| skewed | 2 | 0.9928 [0.9787, 1.0172] | 2.75% | 10/10 | — |
| skewed | 4 | 0.9964 [0.9757, 1.0056] | 3.30% | 10/10 | — |
| skewed | 8 | 0.9784 [0.9618, 0.9956] | 4.54% | 10/10 | — |
| spawnmany | 2 | 0.9744 [0.9153, 1.0210] | 19.56% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| spawnmany | 4 | 0.9892 [0.9664, 1.0473] | 7.16% | 10/10 | — |
| spawnmany | 8 | 0.9729 [0.9595, 1.0009] | 4.63% | 10/10 | — |
| sparse-lone-5 | 2 | 0.9433 [0.8629, 1.1516] | 27.49% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| sparse-lone-5 | 4 | 0.9604 [0.8191, 1.0816] | 40.55% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| sparse-lone-5 | 8 | 0.9673 [0.8384, 1.0756] | 26.60% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| sparse-lone-50 | 2 | 1.0073 [0.9784, 1.0181] | 3.82% | 10/10 | — |
| sparse-lone-50 | 4 | 0.9949 [0.9835, 1.0090] | 2.82% | 10/10 | — |
| sparse-lone-50 | 8 | 0.9999 [0.9717, 1.0256] | 5.90% | 10/10 | — |
| sparse-lone-200 | 2 | 0.9943 [0.9898, 1.0048] | 1.14% | 10/10 | — |
| sparse-lone-200 | 4 | 0.9998 [0.9877, 1.0055] | 2.00% | 10/10 | — |
| sparse-lone-200 | 8 | 0.9991 [0.9929, 1.0072] | 1.48% | 10/10 | — |
| sparse-lone-1000 | 2 | 1.0001 [0.9989, 1.0018] | 1.00% | 10/10 | — |
| sparse-lone-1000 | 4 | 1.0011 [0.9994, 1.0026] | 1.00% | 10/10 | — |
| sparse-lone-1000 | 8 | 1.0006 [0.9977, 1.0028] | 1.00% | 10/10 | — |
| sparse-lone-50-busy | 2 | 0.9970 [0.9727, 1.0146] | 3.55% | 10/10 | — |
| sparse-lone-50-busy | 4 | 0.9939 [0.9655, 1.0126] | 7.84% | 10/10 | — |
| sparse-lone-50-busy | 8 | 1.0042 [0.9514, 1.0410] | 11.54% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| spawn_join_1 | 1 | 1.0001 [0.9959, 1.0032] | 1.00% | 10/10 | — |
| spawn_join_64 | 1 | 1.0005 [0.9970, 1.0077] | 1.00% | 10/10 | — |
| broadcast-n-16 | 2 | 1.0012 [0.9668, 1.0299] | 4.70% | 10/10 | — |
| broadcast-n-16 | 4 | 1.0021 [0.9921, 1.0102] | 2.03% | 10/10 | — |
| broadcast-n-16 | 8 | 0.9954 [0.9763, 1.0251] | 8.87% | 10/10 | — |
| ping4 | 2 | 0.9125 [0.8421, 1.0861] | 22.18% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| ping4 | 4 | 1.1576 [1.0219, 1.2202] · shifted | 21.94% | 12/12 | initial K/K2 noise estimate exceeds 10% |
| ping4 | 8 | 0.9561 [0.8577, 1.0299] | 20.59% | 12/12 | initial K/K2 noise estimate exceeds 10% |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| spawn | 2 | K | ns/op | 2230.17 [2207.69, 2282.83] | 1.0000 [1.0000, 1.0000] · within floor | 0.9600 [0.9157, 0.9906] · within floor |
| spawn | 2 | K2 | ns/op | 2245.79 [2205.42, 2292.71] | 1.0070 [0.9861, 1.0290] · within floor | 0.9668 [0.9255, 0.9927] · within floor |
| spawn | 2 | P | ns/op | 2322.99 [2255.80, 2433.04] | 1.0416 [1.0095, 1.0920] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 2 | X3 | ns/op | 2245.52 [2212.50, 2349.39] | 1.0069 [0.9908, 1.0341] · within floor | 0.9667 [0.9240, 0.9965] · within floor |
| spawn | 2 | X4 | ns/op | 2282.81 [2199.19, 2312.96] | 1.0236 [0.9926, 1.0422] · within floor | 0.9827 [0.9286, 1.0076] · within floor |
| spawn | 2 | X9 | ns/op | 2293.94 [2244.49, 2316.89] | 1.0286 [1.0074, 1.0372] · within floor | 0.9875 [0.9472, 1.0073] · within floor |
| spawn | 4 | K | ns/op | 2249.70 [2223.03, 2272.96] | 1.0000 [1.0000, 1.0000] · within floor | 0.9345 [0.9144, 0.9547] · faster |
| spawn | 4 | K2 | ns/op | 2256.63 [2199.44, 2320.78] | 1.0031 [0.9844, 1.0209] · within floor | 0.9373 [0.9117, 0.9622] · faster |
| spawn | 4 | P | ns/op | 2407.49 [2361.30, 2486.42] | 1.0701 [1.0474, 1.0933] · slower | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 4 | X3 | ns/op | 2368.20 [2311.28, 2462.22] | 1.0527 [1.0316, 1.0840] · within floor | 0.9837 [0.9584, 1.0187] · within floor |
| spawn | 4 | X4 | ns/op | 2500.12 [2453.56, 2578.37] | 1.1113 [1.1010, 1.1279] · slower | 1.0385 [1.0160, 1.0674] · within floor |
| spawn | 4 | X9 | ns/op | 2308.68 [2272.76, 2338.46] | 1.0262 [1.0129, 1.0440] · within floor | 0.9590 [0.9377, 0.9750] · within floor |
| spawn | 8 | K | ns/op | 2286.24 [2247.84, 2309.29] | 1.0000 [1.0000, 1.0000] · within floor | 0.9788 [0.9620, 0.9944] · within floor |
| spawn | 8 | K2 | ns/op | 2283.09 [2240.66, 2329.54] | 0.9986 [0.9880, 1.0163] · within floor | 0.9775 [0.9589, 1.0027] · within floor |
| spawn | 8 | P | ns/op | 2335.67 [2289.67, 2381.30] | 1.0216 [1.0056, 1.0396] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn | 8 | X3 | ns/op | 2358.69 [2302.82, 2423.24] | 1.0317 [1.0166, 1.0527] · within floor | 1.0099 [0.9864, 1.0379] · within floor |
| spawn | 8 | X4 | ns/op | 2382.63 [2325.55, 2456.69] | 1.0422 [1.0289, 1.0567] · slower | 1.0201 [0.9974, 1.0415] · within floor |
| spawn | 8 | X9 | ns/op | 2349.49 [2295.32, 2369.86] | 1.0277 [1.0070, 1.0415] · within floor | 1.0059 [0.9780, 1.0193] · within floor |
| skewed | 2 | K | ns/op | 2416.49 [2339.75, 2441.53] | 1.0000 [1.0000, 1.0000] · within floor | 0.9454 [0.9132, 1.0016] · within floor |
| skewed | 2 | K2 | ns/op | 2399.07 [2366.28, 2465.21] | 0.9928 [0.9787, 1.0172] · within floor | 0.9386 [0.9210, 1.0031] · within floor |
| skewed | 2 | P | ns/op | 2556.11 [2371.01, 2637.66] | 1.0578 [0.9984, 1.0998] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 2 | X3 | ns/op | 2393.74 [2334.17, 2444.67] | 0.9906 [0.9661, 1.0169] · within floor | 0.9365 [0.9132, 0.9889] · within floor |
| skewed | 2 | X4 | ns/op | 2367.88 [2327.11, 2419.08] | 0.9799 [0.9652, 1.0138] · within floor | 0.9264 [0.9111, 0.9925] · within floor |
| skewed | 2 | X9 | ns/op | 2362.51 [2343.16, 2382.77] | 0.9777 [0.9666, 1.0007] · within floor | 0.9243 [0.9054, 0.9782] · within floor |
| skewed | 4 | K | ns/op | 2221.98 [2202.71, 2267.22] | 1.0000 [1.0000, 1.0000] · within floor | 0.9900 [0.9742, 1.0105] · within floor |
| skewed | 4 | K2 | ns/op | 2214.01 [2164.75, 2241.79] | 0.9964 [0.9757, 1.0056] · within floor | 0.9864 [0.9546, 1.0112] · within floor |
| skewed | 4 | P | ns/op | 2244.46 [2206.85, 2277.57] | 1.0101 [0.9896, 1.0267] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 4 | X3 | ns/op | 2191.70 [2157.34, 2222.42] | 0.9864 [0.9720, 1.0013] · within floor | 0.9765 [0.9571, 0.9971] · within floor |
| skewed | 4 | X4 | ns/op | 2343.59 [2287.07, 2497.94] | 1.0547 [1.0355, 1.0961] · slower | 1.0442 [1.0120, 1.0762] · within floor |
| skewed | 4 | X9 | ns/op | 2335.89 [2263.14, 2388.79] | 1.0513 [1.0307, 1.0618] · within floor | 1.0407 [1.0256, 1.0581] · within floor |
| skewed | 8 | K | ns/op | 2338.39 [2289.00, 2377.77] | 1.0000 [1.0000, 1.0000] · within floor | 1.0230 [0.9981, 1.0461] · within floor |
| skewed | 8 | K2 | ns/op | 2287.78 [2229.66, 2320.63] | 0.9784 [0.9618, 0.9956] · within floor | 1.0008 [0.9804, 1.0253] · within floor |
| skewed | 8 | P | ns/op | 2285.92 [2226.37, 2339.78] | 0.9776 [0.9562, 1.0019] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| skewed | 8 | X3 | ns/op | 2324.62 [2228.01, 2374.00] | 0.9941 [0.9689, 1.0165] · within floor | 1.0169 [0.9914, 1.0505] · within floor |
| skewed | 8 | X4 | ns/op | 2352.60 [2305.97, 2407.44] | 1.0061 [0.9910, 1.0272] · within floor | 1.0292 [1.0146, 1.0503] · within floor |
| skewed | 8 | X9 | ns/op | 2281.08 [2254.73, 2328.46] | 0.9755 [0.9594, 0.9967] · within floor | 0.9979 [0.9764, 1.0332] · within floor |
| spawnmany | 2 | K | ns/op | 1115.92 [1051.65, 1228.83] | 1.0000 [1.0000, 1.0000] · within floor | 1.0226 [0.9944, 1.0677] · within floor |
| spawnmany | 2 | K2 | ns/op | 1087.30 [1034.76, 1149.77] | 0.9744 [0.9153, 1.0210] · within floor | 0.9964 [0.9628, 1.0335] · within floor |
| spawnmany | 2 | P | ns/op | 1091.21 [1035.00, 1124.87] | 0.9779 [0.9362, 1.0056] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 2 | X3 | ns/op | 1106.73 [1018.50, 1171.32] | 0.9918 [0.9438, 1.0314] · within floor | 1.0142 [0.9759, 1.0543] · within floor |
| spawnmany | 2 | X4 | ns/op | 1100.88 [1037.69, 1153.36] | 0.9865 [0.9300, 1.0227] · within floor | 1.0089 [0.9788, 1.0455] · within floor |
| spawnmany | 2 | X9 | ns/op | 1100.33 [1076.47, 1157.14] | 0.9860 [0.9437, 1.0247] · within floor | 1.0084 [0.9901, 1.0460] · within floor |
| spawnmany | 4 | K | ns/op | 707.86 [698.27, 717.65] | 1.0000 [1.0000, 1.0000] · within floor | 1.0416 [0.9857, 1.0812] · within floor |
| spawnmany | 4 | K2 | ns/op | 700.25 [680.74, 741.20] | 0.9892 [0.9664, 1.0473] · within floor | 1.0304 [0.9786, 1.0773] · within floor |
| spawnmany | 4 | P | ns/op | 679.60 [655.38, 717.72] | 0.9601 [0.9249, 1.0134] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 4 | X3 | ns/op | 655.13 [644.64, 666.72] | 0.9255 [0.9112, 0.9434] · within floor | 0.9640 [0.9239, 0.9955] · within floor |
| spawnmany | 4 | X4 | ns/op | 687.17 [645.32, 724.34] | 0.9708 [0.9217, 0.9963] · within floor | 1.0111 [0.9481, 1.0541] · within floor |
| spawnmany | 4 | X9 | ns/op | 722.38 [709.15, 745.58] | 1.0205 [1.0082, 1.0460] · within floor | 1.0630 [1.0107, 1.1055] · within floor |
| spawnmany | 8 | K | ns/op | 461.17 [452.04, 480.67] | 1.0000 [1.0000, 1.0000] · within floor | 1.1151 [1.0139, 1.1476] · within floor |
| spawnmany | 8 | K2 | ns/op | 448.66 [441.28, 467.96] | 0.9729 [0.9595, 1.0009] · within floor | 1.0848 [1.0000, 1.1277] · within floor |
| spawnmany | 8 | P | ns/op | 413.58 [409.21, 462.46] | 0.8968 [0.8714, 0.9759] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawnmany | 8 | X3 | ns/op | 421.61 [393.05, 430.13] | 0.9142 [0.8774, 0.9303] · faster | 1.0194 [0.9300, 1.0369] · within floor |
| spawnmany | 8 | X4 | ns/op | 417.52 [392.96, 436.02] | 0.9054 [0.8646, 0.9284] · faster | 1.0095 [0.9005, 1.0414] · within floor |
| spawnmany | 8 | X9 | ns/op | 479.09 [473.26, 482.82] | 1.0389 [1.0091, 1.0523] · within floor | 1.1584 [1.0586, 1.1688] · slower |
| sparse-lone-5 | 2 | K | ns p99 | 8914.00 [7276.60, 10210.70] | 1.0000 [1.0000, 1.0000] · within floor | 1.0968 [0.9145, 1.2513] · within floor |
| sparse-lone-5 | 2 | K2 | ns p99 | 8409.00 [7913.50, 10425.80] | 0.9433 [0.8629, 1.1516] · within floor | 1.0346 [0.9484, 1.1560] · within floor |
| sparse-lone-5 | 2 | P | ns p99 | 8127.50 [7393.40, 9583.00] | 0.9118 [0.7992, 1.0941] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-5 | 2 | X3 | ns p99 | 8552.50 [7412.60, 9944.10] | 0.9594 [0.8453, 1.1320] · within floor | 1.0523 [0.9164, 1.1850] · within floor |
| sparse-lone-5 | 2 | X4 | ns p99 | 8823.00 [7286.10, 10223.10] | 0.9898 [0.8633, 1.1536] · within floor | 1.0856 [0.8830, 1.2391] · within floor |
| sparse-lone-5 | 2 | X9 | ns p99 | 8006.50 [7027.00, 10129.50] | 0.8982 [0.7927, 1.0625] · within floor | 0.9851 [0.8320, 1.2469] · within floor |
| sparse-lone-5 | 4 | K | ns p99 | 8609.50 [7686.40, 10812.40] | 1.0000 [1.0000, 1.0000] · within floor | 0.9275 [0.7917, 1.1495] · within floor |
| sparse-lone-5 | 4 | K2 | ns p99 | 8268.50 [7625.80, 9960.10] | 0.9604 [0.8191, 1.0816] · within floor | 0.8908 [0.8026, 0.9951] · within floor |
| sparse-lone-5 | 4 | P | ns p99 | 9282.50 [7810.50, 11088.70] | 1.0782 [0.8779, 1.2572] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-5 | 4 | X3 | ns p99 | 9661.00 [7665.60, 11299.60] | 1.1221 [0.8322, 1.2658] · within floor | 1.0408 [0.8197, 1.2133] · within floor |
| sparse-lone-5 | 4 | X4 | ns p99 | 9736.50 [7827.00, 11267.30] | 1.1309 [0.8855, 1.2314] · within floor | 1.0489 [0.8345, 1.2369] · within floor |
| sparse-lone-5 | 4 | X9 | ns p99 | 8098.00 [6553.70, 10986.50] | 0.9406 [0.7426, 1.2254] · within floor | 0.8724 [0.6992, 1.1788] · within floor |
| sparse-lone-5 | 8 | K | ns p99 | 8642.00 [8171.40, 10282.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.0520 [0.9407, 1.2169] · within floor |
| sparse-lone-5 | 8 | K2 | ns p99 | 8359.50 [7840.60, 9426.10] | 0.9673 [0.8384, 1.0756] · within floor | 1.0176 [0.9270, 1.0947] · within floor |
| sparse-lone-5 | 8 | P | ns p99 | 8215.00 [7673.60, 9207.30] | 0.9506 [0.8224, 1.0630] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-5 | 8 | X3 | ns p99 | 9294.50 [7949.40, 11829.10] | 1.0755 [0.9373, 1.2482] · within floor | 1.1314 [0.9817, 1.3616] · within floor |
| sparse-lone-5 | 8 | X4 | ns p99 | 8420.50 [7381.50, 10028.50] | 0.9744 [0.8669, 1.0470] · within floor | 1.0250 [0.9285, 1.1198] · within floor |
| sparse-lone-5 | 8 | X9 | ns p99 | 8359.00 [6963.20, 11209.80] | 0.9673 [0.7893, 1.0539] · within floor | 1.0175 [0.8402, 1.1750] · within floor |
| sparse-lone-50 | 2 | K | ns p99 | 53604.00 [52996.90, 55237.40] | 1.0000 [1.0000, 1.0000] · within floor | 0.9978 [0.9760, 1.0184] · within floor |
| sparse-lone-50 | 2 | K2 | ns p99 | 53996.50 [52947.30, 54776.40] | 1.0073 [0.9784, 1.0181] · within floor | 1.0051 [0.9723, 1.0321] · within floor |
| sparse-lone-50 | 2 | P | ns p99 | 53721.50 [52430.80, 55984.90] | 1.0022 [0.9813, 1.0246] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 2 | X3 | ns p99 | 54153.00 [52907.50, 54649.20] | 1.0102 [0.9861, 1.0223] · within floor | 1.0080 [0.9779, 1.0348] · within floor |
| sparse-lone-50 | 2 | X4 | ns p99 | 53215.00 [52410.90, 54521.90] | 0.9927 [0.9702, 1.0094] · within floor | 0.9906 [0.9663, 1.0222] · within floor |
| sparse-lone-50 | 2 | X9 | ns p99 | 8338.50 [6809.80, 11373.30] | 0.1556 [0.1314, 0.1924] · faster | 0.1552 [0.1294, 0.1919] · faster |
| sparse-lone-50 | 4 | K | ns p99 | 53963.00 [53059.20, 55325.10] | 1.0000 [1.0000, 1.0000] · within floor | 1.0075 [0.9655, 1.0297] · within floor |
| sparse-lone-50 | 4 | K2 | ns p99 | 53689.50 [53011.20, 54888.20] | 0.9949 [0.9835, 1.0090] · within floor | 1.0024 [0.9678, 1.0196] · within floor |
| sparse-lone-50 | 4 | P | ns p99 | 53563.00 [52998.70, 56751.10] | 0.9926 [0.9713, 1.0357] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 4 | X3 | ns p99 | 53834.50 [52745.10, 56955.20] | 0.9976 [0.9825, 1.0297] · within floor | 1.0051 [0.9649, 1.0410] · within floor |
| sparse-lone-50 | 4 | X4 | ns p99 | 54039.00 [52972.80, 55176.70] | 1.0014 [0.9836, 1.0148] · within floor | 1.0089 [0.9682, 1.0266] · within floor |
| sparse-lone-50 | 4 | X9 | ns p99 | 8958.00 [7078.50, 12770.80] | 0.1660 [0.1416, 0.2109] · faster | 0.1672 [0.1431, 0.2117] · faster |
| sparse-lone-50 | 8 | K | ns p99 | 53408.50 [52924.10, 56368.10] | 1.0000 [1.0000, 1.0000] · within floor | 0.9987 [0.9799, 1.0284] · within floor |
| sparse-lone-50 | 8 | K2 | ns p99 | 53401.00 [52903.50, 55757.70] | 0.9999 [0.9717, 1.0256] · within floor | 0.9986 [0.9806, 1.0191] · within floor |
| sparse-lone-50 | 8 | P | ns p99 | 53478.00 [52504.30, 55028.00] | 1.0013 [0.9727, 1.0205] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50 | 8 | X3 | ns p99 | 53545.50 [52711.60, 54871.70] | 1.0026 [0.9648, 1.0280] · within floor | 1.0013 [0.9801, 1.0288] · within floor |
| sparse-lone-50 | 8 | X4 | ns p99 | 53737.50 [52845.50, 54901.80] | 1.0062 [0.9749, 1.0213] · within floor | 1.0049 [0.9803, 1.0297] · within floor |
| sparse-lone-50 | 8 | X9 | ns p99 | 8669.00 [7038.70, 10860.80] | 0.1623 [0.1442, 0.1865] · faster | 0.1621 [0.1451, 0.1854] · faster |
| sparse-lone-200 | 2 | K | ns p99 | 204677.00 [202881.90, 205097.20] | 1.0000 [1.0000, 1.0000] · within floor | 1.0056 [0.9941, 1.0100] · within floor |
| sparse-lone-200 | 2 | K2 | ns p99 | 203519.50 [202676.90, 204620.70] | 0.9943 [0.9898, 1.0048] · within floor | 0.9999 [0.9960, 1.0044] · within floor |
| sparse-lone-200 | 2 | P | ns p99 | 203545.50 [202451.20, 204829.10] | 0.9945 [0.9901, 1.0059] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-200 | 2 | X3 | ns p99 | 204127.50 [202443.10, 205204.50] | 0.9973 [0.9887, 1.0053] · within floor | 1.0029 [0.9950, 1.0086] · within floor |
| sparse-lone-200 | 2 | X4 | ns p99 | 203567.00 [202370.20, 205430.20] | 0.9946 [0.9912, 1.0061] · within floor | 1.0001 [0.9955, 1.0072] · within floor |
| sparse-lone-200 | 2 | X9 | ns p99 | 8529.00 [6974.00, 11608.40] | 0.0417 [0.0350, 0.0524] · faster | 0.0419 [0.0352, 0.0527] · faster |
| sparse-lone-200 | 4 | K | ns p99 | 203721.00 [202540.70, 208181.50] | 1.0000 [1.0000, 1.0000] · within floor | 0.9972 [0.9861, 1.0086] · within floor |
| sparse-lone-200 | 4 | K2 | ns p99 | 203683.00 [202840.90, 204865.10] | 0.9998 [0.9877, 1.0055] · within floor | 0.9970 [0.9864, 1.0031] · within floor |
| sparse-lone-200 | 4 | P | ns p99 | 204302.00 [203514.10, 206692.50] | 1.0029 [0.9915, 1.0141] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-200 | 4 | X3 | ns p99 | 205271.50 [203070.20, 207350.30] | 1.0076 [0.9917, 1.0203] · within floor | 1.0047 [0.9968, 1.0117] · within floor |
| sparse-lone-200 | 4 | X4 | ns p99 | 203473.50 [202826.80, 205658.00] | 0.9988 [0.9887, 1.0068] · within floor | 0.9959 [0.9864, 1.0024] · within floor |
| sparse-lone-200 | 4 | X9 | ns p99 | 8011.50 [7501.50, 10243.90] | 0.0393 [0.0370, 0.0474] · faster | 0.0392 [0.0368, 0.0469] · faster |
| sparse-lone-200 | 8 | K | ns p99 | 203808.00 [202926.30, 205141.50] | 1.0000 [1.0000, 1.0000] · within floor | 1.0007 [0.9945, 1.0060] · within floor |
| sparse-lone-200 | 8 | K2 | ns p99 | 203624.00 [202846.20, 205938.30] | 0.9991 [0.9929, 1.0072] · within floor | 0.9998 [0.9940, 1.0074] · within floor |
| sparse-lone-200 | 8 | P | ns p99 | 203664.00 [202956.70, 204793.10] | 0.9993 [0.9940, 1.0053] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-200 | 8 | X3 | ns p99 | 204069.50 [202446.00, 205028.70] | 1.0013 [0.9939, 1.0065] · within floor | 1.0020 [0.9944, 1.0073] · within floor |
| sparse-lone-200 | 8 | X4 | ns p99 | 203554.00 [203009.90, 204952.30] | 0.9988 [0.9944, 1.0043] · within floor | 0.9995 [0.9946, 1.0044] · within floor |
| sparse-lone-200 | 8 | X9 | ns p99 | 7834.50 [7516.10, 9896.00] | 0.0384 [0.0370, 0.0436] · faster | 0.0385 [0.0371, 0.0435] · faster |
| sparse-lone-1000 | 2 | K | ns p99 | 1003754.50 [1002367.70, 1004594.90] | 1.0000 [1.0000, 1.0000] · within floor | 0.9983 [0.9963, 1.0004] · within floor |
| sparse-lone-1000 | 2 | K2 | ns p99 | 1003810.50 [1002427.30, 1005176.00] | 1.0001 [0.9989, 1.0018] · within floor | 0.9984 [0.9970, 1.0003] · within floor |
| sparse-lone-1000 | 2 | P | ns p99 | 1005426.00 [1002682.20, 1007093.50] | 1.0017 [0.9997, 1.0037] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 2 | X3 | ns p99 | 1003467.50 [1003145.90, 1006079.80] | 0.9997 [0.9990, 1.0016] · within floor | 0.9981 [0.9965, 1.0001] · within floor |
| sparse-lone-1000 | 2 | X4 | ns p99 | 1003908.50 [1003286.70, 1006989.50] | 1.0002 [0.9991, 1.0029] · within floor | 0.9985 [0.9973, 1.0024] · within floor |
| sparse-lone-1000 | 2 | X9 | ns p99 | 8867.50 [7701.60, 13096.00] | 0.0088 [0.0080, 0.0112] · faster | 0.0088 [0.0080, 0.0112] · faster |
| sparse-lone-1000 | 4 | K | ns p99 | 1003876.50 [1003452.70, 1005140.70] | 1.0000 [1.0000, 1.0000] · within floor | 0.9983 [0.9966, 1.0001] · within floor |
| sparse-lone-1000 | 4 | K2 | ns p99 | 1004938.50 [1003303.20, 1007248.60] | 1.0011 [0.9994, 1.0026] · within floor | 0.9994 [0.9964, 1.0017] · within floor |
| sparse-lone-1000 | 4 | P | ns p99 | 1005558.50 [1003160.40, 1008726.50] | 1.0017 [0.9999, 1.0034] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 4 | X3 | ns p99 | 1005550.50 [1003639.40, 1007706.30] | 1.0017 [0.9999, 1.0032] · within floor | 1.0000 [0.9968, 1.0022] · within floor |
| sparse-lone-1000 | 4 | X4 | ns p99 | 1005702.50 [1003348.80, 1008445.70] | 1.0018 [1.0000, 1.0035] · within floor | 1.0001 [0.9976, 1.0028] · within floor |
| sparse-lone-1000 | 4 | X9 | ns p99 | 9509.00 [8102.40, 13439.20] | 0.0095 [0.0082, 0.0122] · faster | 0.0095 [0.0081, 0.0122] · faster |
| sparse-lone-1000 | 8 | K | ns p99 | 1004276.50 [1003409.40, 1007812.70] | 1.0000 [1.0000, 1.0000] · within floor | 0.9984 [0.9953, 1.0017] · within floor |
| sparse-lone-1000 | 8 | K2 | ns p99 | 1004862.50 [1003502.70, 1006806.80] | 1.0006 [0.9977, 1.0028] · within floor | 0.9990 [0.9966, 1.0018] · within floor |
| sparse-lone-1000 | 8 | P | ns p99 | 1005888.00 [1003412.60, 1008978.80] | 1.0016 [0.9983, 1.0047] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-1000 | 8 | X3 | ns p99 | 1004249.50 [1003441.00, 1005918.40] | 1.0000 [0.9982, 1.0011] · within floor | 0.9984 [0.9956, 1.0009] · within floor |
| sparse-lone-1000 | 8 | X4 | ns p99 | 1004372.00 [1003614.70, 1007168.30] | 1.0001 [0.9975, 1.0013] · within floor | 0.9985 [0.9963, 1.0008] · within floor |
| sparse-lone-1000 | 8 | X9 | ns p99 | 10031.50 [7533.70, 13009.40] | 0.0100 [0.0079, 0.0127] · faster | 0.0100 [0.0078, 0.0127] · faster |
| sparse-lone-50-busy | 2 | K | ns p99 | 54814.00 [53581.30, 56787.20] | 1.0000 [1.0000, 1.0000] · within floor | 1.0103 [0.9871, 1.0317] · within floor |
| sparse-lone-50-busy | 2 | K2 | ns p99 | 54650.50 [53730.70, 56669.10] | 0.9970 [0.9727, 1.0146] · within floor | 1.0073 [0.9767, 1.0195] · within floor |
| sparse-lone-50-busy | 2 | P | ns p99 | 54255.00 [53283.30, 56057.40] | 0.9898 [0.9689, 1.0138] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 2 | X3 | ns p99 | 54798.50 [48572.30, 57764.60] | 0.9997 [0.9611, 1.0302] · within floor | 1.0100 [0.9766, 1.0430] · within floor |
| sparse-lone-50-busy | 2 | X4 | ns p99 | 54860.50 [47909.10, 55631.40] | 1.0008 [0.9581, 1.0118] · within floor | 1.0112 [0.9698, 1.0256] · within floor |
| sparse-lone-50-busy | 2 | X9 | ns p99 | 52875.50 [5433.00, 54821.10] | 0.9646 [0.1101, 0.9931] · within floor | 0.9746 [0.1112, 1.0054] · within floor |
| sparse-lone-50-busy | 4 | K | ns p99 | 54870.00 [54201.00, 57959.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.0011 [0.9796, 1.0456] · within floor |
| sparse-lone-50-busy | 4 | K2 | ns p99 | 54536.50 [53615.30, 56529.40] | 0.9939 [0.9655, 1.0126] · within floor | 0.9950 [0.9736, 1.0172] · within floor |
| sparse-lone-50-busy | 4 | P | ns p99 | 54810.50 [53487.40, 57582.60] | 0.9989 [0.9563, 1.0208] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 4 | X3 | ns p99 | 54567.00 [53574.80, 55753.70] | 0.9945 [0.9682, 1.0101] · within floor | 0.9956 [0.9651, 1.0135] · within floor |
| sparse-lone-50-busy | 4 | X4 | ns p99 | 54807.00 [53183.70, 56392.60] | 0.9989 [0.9718, 1.0214] · within floor | 0.9999 [0.9761, 1.0208] · within floor |
| sparse-lone-50-busy | 4 | X9 | ns p99 | 53775.50 [53078.80, 55249.80] | 0.9801 [0.9515, 1.0006] · within floor | 0.9811 [0.9608, 1.0014] · within floor |
| sparse-lone-50-busy | 8 | K | ns p99 | 54646.00 [53371.40, 58294.50] | 1.0000 [1.0000, 1.0000] · within floor | 0.9981 [0.9770, 1.0436] · within floor |
| sparse-lone-50-busy | 8 | K2 | ns p99 | 54875.00 [53619.20, 58828.10] | 1.0042 [0.9514, 1.0410] · within floor | 1.0023 [0.9808, 1.0316] · within floor |
| sparse-lone-50-busy | 8 | P | ns p99 | 54751.50 [53306.40, 56448.60] | 1.0019 [0.9583, 1.0236] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| sparse-lone-50-busy | 8 | X3 | ns p99 | 54747.00 [53299.60, 55840.40] | 1.0018 [0.9545, 1.0241] · within floor | 0.9999 [0.9769, 1.0147] · within floor |
| sparse-lone-50-busy | 8 | X4 | ns p99 | 54714.00 [53196.10, 55333.70] | 1.0012 [0.9585, 1.0168] · within floor | 0.9993 [0.9740, 1.0066] · within floor |
| sparse-lone-50-busy | 8 | X9 | ns p99 | 52980.50 [52726.40, 55786.80] | 0.9695 [0.9303, 1.0006] · within floor | 0.9677 [0.9491, 0.9965] · within floor |
| spawn_join_1 | 1 | K | ns/op | 1193.62 [1189.90, 1202.21] | 1.0000 [1.0000, 1.0000] · within floor | 1.0003 [0.9926, 1.0052] · within floor |
| spawn_join_1 | 1 | K2 | ns/op | 1193.73 [1189.07, 1197.61] | 1.0001 [0.9959, 1.0032] · within floor | 1.0004 [0.9947, 1.0039] · within floor |
| spawn_join_1 | 1 | P | ns/op | 1193.27 [1188.71, 1211.16] | 0.9997 [0.9949, 1.0075] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn_join_1 | 1 | X3 | ns/op | 1195.50 [1194.26, 1199.39] | 1.0016 [0.9985, 1.0048] · within floor | 1.0019 [0.9968, 1.0047] · within floor |
| spawn_join_1 | 1 | X4 | ns/op | 1194.57 [1193.13, 1204.86] | 1.0008 [0.9980, 1.0058] · within floor | 1.0011 [0.9963, 1.0065] · within floor |
| spawn_join_1 | 1 | X9 | ns/op | 1197.20 [1194.12, 1203.86] | 1.0030 [0.9987, 1.0057] · within floor | 1.0033 [0.9978, 1.0079] · within floor |
| spawn_join_64 | 1 | K | ns/op | 1477.47 [1473.62, 1480.97] | 1.0000 [1.0000, 1.0000] · within floor | 0.9995 [0.9953, 1.0024] · within floor |
| spawn_join_64 | 1 | K2 | ns/op | 1478.28 [1473.02, 1490.63] | 1.0005 [0.9970, 1.0077] · within floor | 1.0001 [0.9945, 1.0084] · within floor |
| spawn_join_64 | 1 | P | ns/op | 1478.15 [1473.81, 1488.18] | 1.0005 [0.9976, 1.0047] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| spawn_join_64 | 1 | X3 | ns/op | 1479.14 [1477.83, 1485.77] | 1.0011 [0.9992, 1.0039] · within floor | 1.0007 [0.9973, 1.0044] · within floor |
| spawn_join_64 | 1 | X4 | ns/op | 1475.86 [1474.83, 1480.96] | 0.9989 [0.9975, 1.0014] · within floor | 0.9985 [0.9949, 1.0004] · within floor |
| spawn_join_64 | 1 | X9 | ns/op | 1484.54 [1482.08, 1486.39] | 1.0048 [1.0029, 1.0066] · within floor | 1.0043 [1.0000, 1.0065] · within floor |
| broadcast-n-16 | 2 | K | ns p99 | 42422.50 [41848.30, 43932.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0093 [0.9690, 1.0432] · within floor |
| broadcast-n-16 | 2 | K2 | ns p99 | 42472.00 [41863.70, 43810.00] | 1.0012 [0.9668, 1.0299] · within floor | 1.0105 [0.9624, 1.0301] · within floor |
| broadcast-n-16 | 2 | P | ns p99 | 42032.00 [41794.00, 45030.70] | 0.9908 [0.9586, 1.0318] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 2 | X3 | ns p99 | 42811.00 [42177.40, 44913.70] | 1.0092 [0.9744, 1.0346] · within floor | 1.0185 [0.9721, 1.0417] · within floor |
| broadcast-n-16 | 2 | X4 | ns p99 | 42870.00 [42367.00, 44035.40] | 1.0105 [0.9752, 1.0487] · within floor | 1.0199 [0.9779, 1.0491] · within floor |
| broadcast-n-16 | 2 | X9 | ns p99 | 42618.00 [41771.20, 44715.50] | 1.0046 [0.9711, 1.0421] · within floor | 1.0139 [0.9767, 1.0344] · within floor |
| broadcast-n-16 | 4 | K | ns p99 | 35732.50 [35463.30, 36166.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.0010 [0.9938, 1.0117] · within floor |
| broadcast-n-16 | 4 | K2 | ns p99 | 35807.50 [35386.40, 36026.70] | 1.0021 [0.9921, 1.0102] · within floor | 1.0031 [0.9984, 1.0083] · within floor |
| broadcast-n-16 | 4 | P | ns p99 | 35695.50 [35518.40, 35814.80] | 0.9990 [0.9885, 1.0062] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 4 | X3 | ns p99 | 35985.00 [35752.30, 38418.90] | 1.0071 [0.9957, 1.0451] · within floor | 1.0081 [1.0022, 1.0409] · within floor |
| broadcast-n-16 | 4 | X4 | ns p99 | 35762.00 [35494.10, 36092.10] | 1.0008 [0.9901, 1.0106] · within floor | 1.0019 [0.9965, 1.0115] · within floor |
| broadcast-n-16 | 4 | X9 | ns p99 | 35856.00 [35493.20, 36990.60] | 1.0035 [0.9915, 1.0172] · within floor | 1.0045 [0.9981, 1.0206] · within floor |
| broadcast-n-16 | 8 | K | ns p99 | 34835.00 [34185.50, 35338.10] | 1.0000 [1.0000, 1.0000] · within floor | 0.9870 [0.9532, 0.9998] · within floor |
| broadcast-n-16 | 8 | K2 | ns p99 | 34674.50 [33864.30, 36061.50] | 0.9954 [0.9763, 1.0251] · within floor | 0.9824 [0.9387, 1.0091] · within floor |
| broadcast-n-16 | 8 | P | ns p99 | 35295.50 [34638.20, 37213.30] | 1.0132 [1.0008, 1.0491] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| broadcast-n-16 | 8 | X3 | ns p99 | 34801.50 [33728.70, 35563.60] | 0.9990 [0.9802, 1.0268] · within floor | 0.9860 [0.9460, 1.0090] · within floor |
| broadcast-n-16 | 8 | X4 | ns p99 | 34837.00 [34285.80, 35536.30] | 1.0001 [0.9831, 1.0209] · within floor | 0.9870 [0.9467, 1.0047] · within floor |
| broadcast-n-16 | 8 | X9 | ns p99 | 35156.00 [34625.90, 35553.70] | 1.0092 [0.9950, 1.0185] · within floor | 0.9960 [0.9575, 1.0157] · within floor |
| ping4 | 2 | K | ns/op | 185.78 [165.49, 202.67] | 1.0000 [1.0000, 1.0000] · within floor | 1.0597 [0.9136, 1.1980] · within floor |
| ping4 | 2 | K2 | ns/op | 169.53 [154.96, 217.35] | 0.9125 [0.8421, 1.0861] · within floor | 0.9670 [0.8858, 1.1341] · within floor |
| ping4 | 2 | P | ns/op | 175.32 [153.96, 193.56] | 0.9437 [0.8347, 1.0938] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 2 | X3 | ns/op | 203.62 [156.31, 228.05] | 1.0960 [0.8574, 1.2125] · within floor | 1.1614 [0.9150, 1.3114] · within floor |
| ping4 | 2 | X4 | ns/op | 194.77 [170.58, 216.16] | 1.0484 [0.9601, 1.1672] · within floor | 1.1110 [0.9673, 1.2347] · within floor |
| ping4 | 2 | X9 | ns/op | 183.81 [152.56, 204.21] | 0.9894 [0.7950, 1.1477] · within floor | 1.0484 [0.8653, 1.2028] · within floor |
| ping4 | 4 | K | ns/op | 81.02 [76.63, 91.75] | 1.0000 [1.0000, 1.0000] · control shifted | 1.0158 [0.8343, 1.1575] · control shifted |
| ping4 | 4 | K2 | ns/op | 93.79 [77.22, 96.66] | 1.1576 [1.0219, 1.2202] · control shifted | 1.1759 [0.9899, 1.2204] · control shifted |
| ping4 | 4 | P | ns/op | 79.76 [75.96, 95.13] | 0.9844 [0.8639, 1.1986] · control shifted | 1.0000 [1.0000, 1.0000] · control shifted |
| ping4 | 4 | X3 | ns/op | 78.61 [77.08, 92.20] | 0.9703 [0.8709, 1.0766] · control shifted | 0.9856 [0.8436, 1.1208] · control shifted |
| ping4 | 4 | X4 | ns/op | 79.19 [77.49, 83.55] | 0.9774 [0.8798, 1.0362] · control shifted | 0.9928 [0.8556, 1.0402] · control shifted |
| ping4 | 4 | X9 | ns/op | 92.91 [77.06, 121.15] | 1.1466 [0.9124, 1.3563] · control shifted | 1.1648 [0.9735, 1.3991] · control shifted |
| ping4 | 8 | K | ns/op | 95.61 [87.84, 106.80] | 1.0000 [1.0000, 1.0000] · within floor | 1.2027 [1.1227, 1.3413] · within floor |
| ping4 | 8 | K2 | ns/op | 91.41 [83.29, 101.52] | 0.9561 [0.8577, 1.0299] · within floor | 1.1499 [1.1081, 1.2457] · within floor |
| ping4 | 8 | P | ns/op | 79.50 [73.31, 82.16] | 0.8315 [0.7457, 0.8925] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4 | 8 | X3 | ns/op | 80.64 [74.00, 81.82] | 0.8434 [0.7545, 0.9019] · within floor | 1.0143 [0.9688, 1.0549] · within floor |
| ping4 | 8 | X4 | ns/op | 80.67 [74.48, 92.16] | 0.8437 [0.7568, 0.9515] · within floor | 1.0147 [0.9833, 1.1247] · within floor |
| ping4 | 8 | X9 | ns/op | 108.67 [92.85, 116.50] | 1.1366 [0.9586, 1.2725] · within floor | 1.3670 [1.1911, 1.4514] · within floor |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| spawn | 2 | X9/K | 1.0286 [1.0074, 1.0372] · within floor | 10/10 |
| spawn | 2 | X4/X3 | 1.0166 [0.9687, 1.0365] · within floor | 10/10 |
| spawn | 2 | X9/X3 | 1.0216 [0.9882, 1.0279] · within floor | 10/10 |
| spawn | 4 | X9/K | 1.0262 [1.0129, 1.0440] · within floor | 10/10 |
| spawn | 4 | X4/X3 | 1.0557 [1.0235, 1.0730] · within floor | 10/10 |
| spawn | 4 | X9/X3 | 0.9749 [0.9384, 0.9934] · within floor | 10/10 |
| spawn | 8 | X9/K | 1.0277 [1.0070, 1.0415] · within floor | 10/10 |
| spawn | 8 | X4/X3 | 1.0101 [0.9882, 1.0223] · within floor | 10/10 |
| spawn | 8 | X9/X3 | 0.9961 [0.9606, 1.0150] · within floor | 10/10 |
| skewed | 2 | X9/K | 0.9777 [0.9666, 1.0007] · within floor | 10/10 |
| skewed | 2 | X4/X3 | 0.9892 [0.9699, 1.0304] · within floor | 10/10 |
| skewed | 2 | X9/X3 | 0.9870 [0.9706, 1.0151] · within floor | 10/10 |
| skewed | 4 | X9/K | 1.0513 [1.0307, 1.0618] · within floor | 10/10 |
| skewed | 4 | X4/X3 | 1.0693 [1.0437, 1.1146] · slower | 10/10 |
| skewed | 4 | X9/X3 | 1.0658 [1.0402, 1.0795] · slower | 10/10 |
| skewed | 8 | X9/K | 0.9755 [0.9594, 0.9967] · within floor | 10/10 |
| skewed | 8 | X4/X3 | 1.0120 [0.9935, 1.0392] · within floor | 10/10 |
| skewed | 8 | X9/X3 | 0.9813 [0.9615, 1.0083] · within floor | 10/10 |
| spawnmany | 2 | X9/K | 0.9860 [0.9437, 1.0247] · within floor | 12/12 |
| spawnmany | 2 | X4/X3 | 0.9947 [0.9471, 1.0479] · within floor | 12/12 |
| spawnmany | 2 | X9/X3 | 0.9942 [0.9656, 1.0369] · within floor | 12/12 |
| spawnmany | 4 | X9/K | 1.0205 [1.0082, 1.0460] · within floor | 10/10 |
| spawnmany | 4 | X4/X3 | 1.0489 [1.0030, 1.0903] · within floor | 10/10 |
| spawnmany | 4 | X9/X3 | 1.1027 [1.0760, 1.1266] · slower | 10/10 |
| spawnmany | 8 | X9/K | 1.0389 [1.0091, 1.0523] · within floor | 10/10 |
| spawnmany | 8 | X4/X3 | 0.9903 [0.9492, 1.0204] · within floor | 10/10 |
| spawnmany | 8 | X9/X3 | 1.1363 [1.1186, 1.1756] · slower | 10/10 |
| sparse-lone-5 | 2 | X9/K | 0.8982 [0.7927, 1.0625] · within floor | 12/12 |
| sparse-lone-5 | 2 | X4/X3 | 1.0316 [0.8417, 1.2096] · within floor | 12/12 |
| sparse-lone-5 | 2 | X9/X3 | 0.9362 [0.7985, 1.2156] · within floor | 12/12 |
| sparse-lone-5 | 4 | X9/K | 0.9406 [0.7426, 1.2254] · within floor | 12/12 |
| sparse-lone-5 | 4 | X4/X3 | 1.0078 [0.8609, 1.2283] · within floor | 12/12 |
| sparse-lone-5 | 4 | X9/X3 | 0.8382 [0.6959, 1.2636] · within floor | 12/12 |
| sparse-lone-5 | 8 | X9/K | 0.9673 [0.7893, 1.0539] · within floor | 12/12 |
| sparse-lone-5 | 8 | X4/X3 | 0.9060 [0.7513, 1.0659] · within floor | 12/12 |
| sparse-lone-5 | 8 | X9/X3 | 0.8993 [0.7087, 1.0829] · within floor | 12/12 |
| sparse-lone-50 | 2 | X9/K | 0.1556 [0.1314, 0.1924] · faster | 10/10 |
| sparse-lone-50 | 2 | X4/X3 | 0.9827 [0.9787, 0.9905] · within floor | 10/10 |
| sparse-lone-50 | 2 | X9/X3 | 0.1540 [0.1304, 0.1912] · faster | 10/10 |
| sparse-lone-50 | 4 | X9/K | 0.1660 [0.1416, 0.2109] · faster | 10/10 |
| sparse-lone-50 | 4 | X4/X3 | 1.0038 [0.9708, 1.0307] · within floor | 10/10 |
| sparse-lone-50 | 4 | X9/X3 | 0.1664 [0.1375, 0.2108] · faster | 10/10 |
| sparse-lone-50 | 8 | X9/K | 0.1623 [0.1442, 0.1865] · faster | 10/10 |
| sparse-lone-50 | 8 | X4/X3 | 1.0036 [0.9796, 1.0193] · within floor | 10/10 |
| sparse-lone-50 | 8 | X9/X3 | 0.1619 [0.1433, 0.1834] · faster | 10/10 |
| sparse-lone-200 | 2 | X9/K | 0.0417 [0.0350, 0.0524] · faster | 10/10 |
| sparse-lone-200 | 2 | X4/X3 | 0.9973 [0.9913, 1.0055] · within floor | 10/10 |
| sparse-lone-200 | 2 | X9/X3 | 0.0418 [0.0351, 0.0525] · faster | 10/10 |
| sparse-lone-200 | 4 | X9/K | 0.0393 [0.0370, 0.0474] · faster | 10/10 |
| sparse-lone-200 | 4 | X4/X3 | 0.9912 [0.9811, 1.0023] · within floor | 10/10 |
| sparse-lone-200 | 4 | X9/X3 | 0.0390 [0.0365, 0.0469] · faster | 10/10 |
| sparse-lone-200 | 8 | X9/K | 0.0384 [0.0370, 0.0436] · faster | 10/10 |
| sparse-lone-200 | 8 | X4/X3 | 0.9975 [0.9933, 1.0052] · within floor | 10/10 |
| sparse-lone-200 | 8 | X9/X3 | 0.0384 [0.0371, 0.0434] · faster | 10/10 |
| sparse-lone-1000 | 2 | X9/K | 0.0088 [0.0080, 0.0112] · faster | 10/10 |
| sparse-lone-1000 | 2 | X4/X3 | 1.0004 [0.9990, 1.0035] · within floor | 10/10 |
| sparse-lone-1000 | 2 | X9/X3 | 0.0088 [0.0080, 0.0112] · faster | 10/10 |
| sparse-lone-1000 | 4 | X9/K | 0.0095 [0.0082, 0.0122] · faster | 10/10 |
| sparse-lone-1000 | 4 | X4/X3 | 1.0002 [0.9973, 1.0027] · within floor | 10/10 |
| sparse-lone-1000 | 4 | X9/X3 | 0.0095 [0.0081, 0.0122] · faster | 10/10 |
| sparse-lone-1000 | 8 | X9/K | 0.0100 [0.0079, 0.0127] · faster | 10/10 |
| sparse-lone-1000 | 8 | X4/X3 | 1.0001 [0.9991, 1.0013] · within floor | 10/10 |
| sparse-lone-1000 | 8 | X9/X3 | 0.0100 [0.0079, 0.0127] · faster | 10/10 |
| sparse-lone-50-busy | 2 | X9/K | 0.9646 [0.1101, 0.9931] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | X4/X3 | 1.0011 [0.9561, 1.0254] · within floor | 10/10 |
| sparse-lone-50-busy | 2 | X9/X3 | 0.9649 [0.1103, 0.9980] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | X9/K | 0.9801 [0.9515, 1.0006] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | X4/X3 | 1.0044 [0.9853, 1.0193] · within floor | 10/10 |
| sparse-lone-50-busy | 4 | X9/X3 | 0.9855 [0.9710, 1.0038] · within floor | 10/10 |
| sparse-lone-50-busy | 8 | X9/K | 0.9695 [0.9303, 1.0006] · within floor | 12/12 |
| sparse-lone-50-busy | 8 | X4/X3 | 0.9994 [0.9762, 1.0191] · within floor | 12/12 |
| sparse-lone-50-busy | 8 | X9/X3 | 0.9677 [0.9556, 0.9999] · within floor | 12/12 |
| spawn_join_1 | 1 | X9/K | 1.0030 [0.9987, 1.0057] · within floor | 10/10 |
| spawn_join_1 | 1 | X4/X3 | 0.9992 [0.9968, 1.0042] · within floor | 10/10 |
| spawn_join_1 | 1 | X9/X3 | 1.0014 [0.9973, 1.0044] · within floor | 10/10 |
| spawn_join_64 | 1 | X9/K | 1.0048 [1.0029, 1.0066] · within floor | 10/10 |
| spawn_join_64 | 1 | X4/X3 | 0.9978 [0.9956, 0.9996] · within floor | 10/10 |
| spawn_join_64 | 1 | X9/X3 | 1.0036 [1.0009, 1.0047] · within floor | 10/10 |
| broadcast-n-16 | 2 | X9/K | 1.0046 [0.9711, 1.0421] · within floor | 10/10 |
| broadcast-n-16 | 2 | X4/X3 | 1.0014 [0.9733, 1.0297] · within floor | 10/10 |
| broadcast-n-16 | 2 | X9/X3 | 0.9955 [0.9666, 1.0232] · within floor | 10/10 |
| broadcast-n-16 | 4 | X9/K | 1.0035 [0.9915, 1.0172] · within floor | 10/10 |
| broadcast-n-16 | 4 | X4/X3 | 0.9938 [0.9614, 1.0008] · within floor | 10/10 |
| broadcast-n-16 | 4 | X9/X3 | 0.9964 [0.9654, 1.0124] · within floor | 10/10 |
| broadcast-n-16 | 8 | X9/K | 1.0092 [0.9950, 1.0185] · within floor | 10/10 |
| broadcast-n-16 | 8 | X4/X3 | 1.0010 [0.9808, 1.0194] · within floor | 10/10 |
| broadcast-n-16 | 8 | X9/X3 | 1.0102 [0.9827, 1.0302] · within floor | 10/10 |
| ping4 | 2 | X9/K | 0.9894 [0.7950, 1.1477] · within floor | 12/12 |
| ping4 | 2 | X4/X3 | 0.9566 [0.8524, 1.2016] · within floor | 12/12 |
| ping4 | 2 | X9/X3 | 0.9027 [0.7448, 1.1456] · within floor | 12/12 |
| ping4 | 4 | X9/K | 1.1466 [0.9124, 1.3563] · control shifted | 12/12 |
| ping4 | 4 | X4/X3 | 1.0074 [0.8980, 1.0364] · control shifted | 12/12 |
| ping4 | 4 | X9/X3 | 1.1818 [0.9964, 1.4096] · control shifted | 12/12 |
| ping4 | 8 | X9/K | 1.1366 [0.9586, 1.2725] · within floor | 12/12 |
| ping4 | 8 | X4/X3 | 1.0004 [0.9713, 1.1137] · within floor | 12/12 |
| ping4 | 8 | X9/X3 | 1.3477 [1.1714, 1.4335] · within floor | 12/12 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| spawn | 2 | K | 2139.50, 37773.50, —, 60740.00 | 4440.75 | 0.008881 | 0.000007 | 10 ok |
| spawn | 2 | K2 | 2178.00, 37940.00, —, 62119.50 | 4482.84 | 0.007878 | 0.000006 | 10 ok |
| spawn | 2 | P | 3025.00, 15461.00, —, 47904.00 | 4581.41 | 0.033849 | 0.000006 | 10 ok |
| spawn | 2 | X3 | 3019.00, 13747.50, —, 44025.50 | 4439.15 | 0.018211 | 0.000008 | 10 ok |
| spawn | 2 | X4 | 3280.00, 7744.50, —, 33150.00 | 4524.47 | 0.022778 | 0.000009 | 10 ok |
| spawn | 2 | X9 | 2169.00, 36824.00, —, 59242.00 | 4572.20 | 0.006063 | 0.000010 | 10 ok |
| spawn | 4 | K | 2036.50, 38862.50, —, 63973.00 | 7923.40 | 0.117662 | 0.000013 | 10 ok |
| spawn | 4 | K2 | 2034.50, 39251.50, —, 68790.50 | 7947.84 | 0.121777 | 0.000010 | 10 ok |
| spawn | 4 | P | 2974.50, 10900.00, —, 35381.00 | 6734.08 | 0.202970 | 0.000009 | 10 ok |
| spawn | 4 | X3 | 3014.50, 10226.50, —, 31402.00 | 6686.95 | 0.172254 | 0.000009 | 10 ok |
| spawn | 4 | X4 | 2844.00, 10070.00, —, 32553.00 | 6871.48 | 0.185959 | 0.000007 | 10 ok |
| spawn | 4 | X9 | 1925.50, 4848.50, —, 40573.00 | 6787.55 | 0.035402 | 0.000013 | 10 ok |
| spawn | 8 | K | 1967.50, 39123.50, —, 71347.50 | 8426.81 | 0.158526 | 0.000016 | 10 ok |
| spawn | 8 | K2 | 1948.00, 39044.50, —, 62116.00 | 8406.02 | 0.161386 | 0.000010 | 10 ok |
| spawn | 8 | P | 2949.50, 9595.00, —, 33040.00 | 6613.79 | 0.166712 | 0.000010 | 10 ok |
| spawn | 8 | X3 | 3064.00, 9754.00, —, 39952.00 | 6659.85 | 0.164499 | 0.000009 | 10 ok |
| spawn | 8 | X4 | 2783.50, 7832.00, —, 23270.00 | 6558.47 | 0.105706 | 0.000013 | 10 ok |
| spawn | 8 | X9 | 1966.00, 5070.50, —, 27626.00 | 6980.48 | 0.030562 | 0.000013 | 10 ok |
| skewed | 2 | K | 2197.00, 5800.50, —, 117993.00 | 4819.23 | 0.005847 | 0.000010 | 10 ok |
| skewed | 2 | K2 | 2196.00, 7050.00, —, 120200.00 | 4786.28 | 0.005236 | 0.000010 | 10 ok |
| skewed | 2 | P | 2299.00, 9533.00, —, 120476.00 | 4986.15 | 0.058260 | 0.000013 | 10 ok |
| skewed | 2 | X3 | 2227.00, 6305.50, —, 28767.50 | 4772.83 | 0.007614 | 0.000013 | 10 ok |
| skewed | 2 | X4 | 2196.00, 8947.50, —, 29984.00 | 4716.78 | 0.006607 | 0.000012 | 10 ok |
| skewed | 2 | X9 | 2187.50, 6251.50, —, 25759.50 | 4704.56 | 0.008085 | 0.000013 | 10 ok |
| skewed | 4 | K | 2052.50, 38309.00, —, 58810.50 | 8743.21 | 0.041002 | 0.000015 | 10 ok |
| skewed | 4 | K2 | 2009.00, 37923.50, —, 65133.00 | 8713.05 | 0.040439 | 0.000014 | 10 ok |
| skewed | 4 | P | 2995.00, 10231.50, —, 37466.00 | 8287.66 | 0.087266 | 0.000019 | 10 ok |
| skewed | 4 | X3 | 3026.00, 10404.50, —, 34273.00 | 8038.59 | 0.086850 | 0.000018 | 10 ok |
| skewed | 4 | X4 | 2874.50, 7780.50, —, 24506.00 | 8596.47 | 0.082283 | 0.000018 | 10 ok |
| skewed | 4 | X9 | 1951.50, 5049.50, —, 53434.00 | 9187.07 | 0.027067 | 0.000017 | 10 ok |
| skewed | 8 | K | 1993.00, 40244.00, —, 61180.50 | 10857.81 | 0.161435 | 0.000018 | 10 ok |
| skewed | 8 | K2 | 1940.00, 39484.50, —, 66478.00 | 10734.12 | 0.155622 | 0.000019 | 10 ok |
| skewed | 8 | P | 2968.50, 9615.00, —, 30993.00 | 8870.82 | 0.155654 | 0.000015 | 10 ok |
| skewed | 8 | X3 | 3091.00, 9966.50, —, 37007.50 | 8958.64 | 0.154868 | 0.000018 | 10 ok |
| skewed | 8 | X4 | 2843.50, 7737.00, —, 33377.50 | 8900.08 | 0.112321 | 0.000018 | 10 ok |
| skewed | 8 | X9 | 1927.50, 4882.00, —, 27609.50 | 9075.08 | 0.031532 | 0.000018 | 10 ok |
| spawnmany | 2 | K | —, —, —, — | 2175.68 | 0.000013 | 0.000004 | 12 ok |
| spawnmany | 2 | K2 | —, —, —, — | 2130.05 | 0.000013 | 0.000003 | 12 ok |
| spawnmany | 2 | P | —, —, —, — | 2150.26 | 0.000013 | 0.000004 | 12 ok |
| spawnmany | 2 | X3 | —, —, —, — | 2182.26 | 0.000013 | 0.000005 | 12 ok |
| spawnmany | 2 | X4 | —, —, —, — | 2136.54 | 0.000013 | 0.000005 | 12 ok |
| spawnmany | 2 | X9 | —, —, —, — | 2203.80 | 0.000000 | 0.000005 | 12 ok |
| spawnmany | 4 | K | —, —, —, — | 2742.69 | 0.000035 | 0.000005 | 10 ok |
| spawnmany | 4 | K2 | —, —, —, — | 2722.90 | 0.000035 | 0.000005 | 10 ok |
| spawnmany | 4 | P | —, —, —, — | 2646.96 | 0.000030 | 0.000004 | 10 ok |
| spawnmany | 4 | X3 | —, —, —, — | 2539.44 | 0.000027 | 0.000005 | 10 ok |
| spawnmany | 4 | X4 | —, —, —, — | 2664.98 | 0.000027 | 0.000004 | 10 ok |
| spawnmany | 4 | X9 | —, —, —, — | 2859.75 | 0.000425 | 0.000005 | 10 ok |
| spawnmany | 8 | K | —, —, —, — | 3565.59 | 0.000043 | 0.000005 | 10 ok |
| spawnmany | 8 | K2 | —, —, —, — | 3475.19 | 0.000042 | 0.000005 | 10 ok |
| spawnmany | 8 | P | —, —, —, — | 3196.54 | 0.000034 | 0.000005 | 10 ok |
| spawnmany | 8 | X3 | —, —, —, — | 3246.84 | 0.000031 | 0.000004 | 10 ok |
| spawnmany | 8 | X4 | —, —, —, — | 3225.37 | 0.000033 | 0.000004 | 10 ok |
| spawnmany | 8 | X9 | —, —, —, — | 3731.53 | 0.000755 | 0.000006 | 10 ok |
| sparse-lone-5 | 2 | K | 5856.00, 8914.00, —, 130312.50 | 11048.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 2 | K2 | 5860.00, 8409.00, —, 129633.00 | 10979.33 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 2 | P | 5853.00, 8127.50, —, 127420.50 | 11039.33 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 2 | X3 | 5906.50, 8552.50, —, 128520.00 | 11126.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 2 | X4 | 5903.00, 8823.00, —, 129231.50 | 11194.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 2 | X9 | 4997.00, 8006.50, —, 14215.50 | 19801.33 | 2.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | K | 5856.50, 8609.50, —, 127898.50 | 10904.67 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | K2 | 5857.50, 8268.50, —, 126840.00 | 10900.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | P | 5866.00, 9282.50, —, 127670.50 | 11210.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | X3 | 5919.50, 9661.00, —, 133837.00 | 11324.67 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | X4 | 5917.00, 9736.50, —, 129504.00 | 11230.67 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 4 | X9 | 4951.50, 8098.00, —, 16284.50 | 19776.00 | 2.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | K | 5865.00, 8642.00, —, 130456.50 | 11119.33 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | K2 | 5861.00, 8359.50, —, 128444.50 | 10983.33 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | P | 5870.50, 8215.00, —, 126219.00 | 11095.33 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | X3 | 5926.00, 9294.50, —, 127204.00 | 11402.67 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | X4 | 5921.50, 8420.50, —, 125749.00 | 11254.00 | 1.000000 | 0.000000 | 12 ok |
| sparse-lone-5 | 8 | X9 | 5064.50, 8359.00, —, 17518.00 | 19948.00 | 2.000000 | 0.000000 | 12 ok |
| sparse-lone-50 | 2 | K | 50896.50, 53604.00, —, 174600.50 | 56017.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | K2 | 50916.00, 53996.50, —, 174312.50 | 56070.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | P | 50903.50, 53721.50, —, 171533.00 | 56092.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X3 | 50948.50, 54153.00, —, 172367.00 | 56218.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X4 | 50935.00, 53215.00, —, 171579.00 | 56114.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 2 | X9 | 4968.00, 8338.50, —, 14555.00 | 64774.00 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | K | 50906.00, 53963.00, —, 171976.00 | 56027.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | K2 | 50895.00, 53689.50, —, 173043.50 | 55970.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | P | 50899.50, 53563.00, —, 171812.50 | 56064.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | X3 | 50949.50, 53834.50, —, 171449.00 | 56110.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | X4 | 50974.50, 54039.00, —, 170667.00 | 56192.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 4 | X9 | 5099.50, 8958.00, —, 14803.00 | 65046.67 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | K | 50907.00, 53408.50, —, 175560.50 | 56083.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | K2 | 50908.00, 53401.00, —, 175716.00 | 56085.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | P | 50912.00, 53478.00, —, 171421.50 | 56147.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | X3 | 50966.00, 53545.50, —, 171199.50 | 56175.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | X4 | 50992.00, 53737.50, —, 171867.50 | 56328.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-50 | 8 | X9 | 5184.00, 8669.00, —, 14238.50 | 65396.67 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | K | 200889.00, 204677.00, —, 322213.50 | 206054.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | K2 | 200900.50, 203519.50, —, 323056.00 | 205905.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | P | 200896.00, 203545.50, —, 322994.50 | 206081.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | X3 | 200934.00, 204127.50, —, 324010.50 | 206237.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | X4 | 200955.50, 203567.00, —, 320579.00 | 206103.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 2 | X9 | 5139.00, 8529.00, —, 14384.00 | 214968.67 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | K | 200890.50, 203721.00, —, 320921.00 | 205964.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | K2 | 200890.00, 203683.00, —, 322359.50 | 205942.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | P | 200902.00, 204302.00, —, 322501.00 | 206120.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | X3 | 200947.00, 205271.50, —, 322520.00 | 206185.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | X4 | 200964.00, 203473.50, —, 322403.50 | 206190.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 4 | X9 | 5088.50, 8011.50, —, 14107.50 | 215090.00 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | K | 200912.00, 203808.00, —, 327407.50 | 206120.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | K2 | 200904.00, 203624.00, —, 322908.50 | 206032.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | P | 200907.50, 203664.00, —, 320901.50 | 206312.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | X3 | 200956.00, 204069.50, —, 322283.50 | 206238.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | X4 | 200980.50, 203554.00, —, 324281.00 | 206305.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-200 | 8 | X9 | 5050.50, 7834.50, —, 13528.00 | 215139.33 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | K | 1000907.00, 1003754.50, —, 1061826.50 | 1006205.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | K2 | 1000900.00, 1003810.50, —, 1062104.50 | 1006125.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | P | 1000922.50, 1005426.00, —, 1062204.50 | 1006505.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | X3 | 1000956.00, 1003467.50, —, 1061518.00 | 1006320.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | X4 | 1000962.50, 1003908.50, —, 1062454.00 | 1006504.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 2 | X9 | 5397.00, 8867.50, —, 13300.00 | 1015636.00 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | K | 1000899.50, 1003876.50, —, 1061305.50 | 1006162.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | K2 | 1000902.50, 1004938.50, —, 1061553.00 | 1006236.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | P | 1000910.50, 1005558.50, —, 1062785.50 | 1006450.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | X3 | 1000962.50, 1005550.50, —, 1061976.50 | 1006457.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | X4 | 1000971.50, 1005702.50, —, 1061280.00 | 1006428.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 4 | X9 | 5262.00, 9509.00, —, 13307.00 | 1015421.33 | 2.000000 | 0.002667 | 10 ok |
| sparse-lone-1000 | 8 | K | 1000924.00, 1004276.50, —, 1062723.50 | 1006361.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | K2 | 1000913.50, 1004862.50, —, 1065033.50 | 1006409.33 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | P | 1000921.50, 1005888.00, —, 1064096.00 | 1006466.67 | 1.000000 | 0.001333 | 10 ok |
| sparse-lone-1000 | 8 | X3 | 1000964.50, 1004249.50, —, 1063703.50 | 1006454.67 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | X4 | 1000970.50, 1004372.00, —, 1062882.00 | 1006456.00 | 1.000000 | 0.000000 | 10 ok |
| sparse-lone-1000 | 8 | X9 | 5264.00, 10031.50, —, 14316.00 | 1015530.67 | 2.000000 | 0.000000 | 10 ok |
| sparse-lone-50-busy | 2 | K | 50910.00, 54814.00, —, 171915.00 | 2056149.33 | 1.000000 | 0.008000 | 10 ok |
| sparse-lone-50-busy | 2 | K2 | 50909.00, 54650.50, —, 170348.50 | 2055941.33 | 1.000000 | 0.007333 | 10 ok |
| sparse-lone-50-busy | 2 | P | 50919.00, 54255.00, —, 176982.50 | 2056264.67 | 1.000000 | 0.008000 | 10 ok |
| sparse-lone-50-busy | 2 | X3 | 50953.00, 54798.50, —, 170160.00 | 2056199.33 | 1.000000 | 0.010667 | 10 ok |
| sparse-lone-50-busy | 2 | X4 | 50977.50, 54860.50, —, 173378.50 | 2056205.33 | 1.000000 | 0.010000 | 10 ok |
| sparse-lone-50-busy | 2 | X9 | 50937.50, 52875.50, —, 168027.00 | 2041646.67 | 1.124000 | 0.006000 | 10 ok |
| sparse-lone-50-busy | 4 | K | 50915.00, 54870.00, —, 170338.00 | 6055992.67 | 1.000000 | 0.018000 | 10 ok |
| sparse-lone-50-busy | 4 | K2 | 50922.50, 54536.50, —, 170598.00 | 6056053.33 | 1.000000 | 0.016000 | 10 ok |
| sparse-lone-50-busy | 4 | P | 50937.50, 54810.50, —, 168923.00 | 6056229.33 | 1.000000 | 0.013333 | 10 ok |
| sparse-lone-50-busy | 4 | X3 | 50974.50, 54567.00, —, 167604.00 | 6056143.33 | 1.000000 | 0.014667 | 10 ok |
| sparse-lone-50-busy | 4 | X4 | 50980.00, 54807.00, —, 170222.50 | 6056189.33 | 1.000000 | 0.012667 | 10 ok |
| sparse-lone-50-busy | 4 | X9 | 51006.50, 53775.50, —, 173849.50 | 6056233.33 | 1.000000 | 0.012000 | 10 ok |
| sparse-lone-50-busy | 8 | K | 50939.50, 54646.00, —, 174124.50 | 14055908.67 | 1.000000 | 0.022000 | 12 ok |
| sparse-lone-50-busy | 8 | K2 | 50939.00, 54875.00, —, 173295.50 | 14055908.67 | 1.000000 | 0.024000 | 12 ok |
| sparse-lone-50-busy | 8 | P | 50955.00, 54751.50, —, 171256.00 | 14056136.00 | 1.000000 | 0.028000 | 12 ok |
| sparse-lone-50-busy | 8 | X3 | 50933.00, 54747.00, —, 173426.00 | 14056223.33 | 1.000000 | 0.029333 | 12 ok |
| sparse-lone-50-busy | 8 | X4 | 50969.00, 54714.00, —, 172838.50 | 14056262.00 | 1.000000 | 0.025333 | 12 ok |
| sparse-lone-50-busy | 8 | X9 | 50957.00, 52980.50, —, 170770.50 | 14056078.00 | 1.000000 | 0.025333 | 12 ok |
| spawn_join_1 | 1 | K | —, —, —, — | 1199.60 | 0.000021 | 0.000002 | 10 ok |
| spawn_join_1 | 1 | K2 | —, —, —, — | 1199.71 | 0.000019 | 0.000002 | 10 ok |
| spawn_join_1 | 1 | P | —, —, —, — | 1199.21 | 0.000019 | 0.000003 | 10 ok |
| spawn_join_1 | 1 | X3 | —, —, —, — | 1201.37 | 0.000022 | 0.000002 | 10 ok |
| spawn_join_1 | 1 | X4 | —, —, —, — | 1200.22 | 0.000019 | 0.000004 | 10 ok |
| spawn_join_1 | 1 | X9 | —, —, —, — | 1203.11 | 0.000020 | 0.000002 | 10 ok |
| spawn_join_64 | 1 | K | —, —, —, — | 1483.43 | 0.000021 | 0.000002 | 10 ok |
| spawn_join_64 | 1 | K2 | —, —, —, — | 1484.42 | 0.000021 | 0.000004 | 10 ok |
| spawn_join_64 | 1 | P | —, —, —, — | 1484.20 | 0.000019 | 0.000005 | 10 ok |
| spawn_join_64 | 1 | X3 | —, —, —, — | 1485.14 | 0.000021 | 0.000005 | 10 ok |
| spawn_join_64 | 1 | X4 | —, —, —, — | 1481.64 | 0.000018 | 0.000003 | 10 ok |
| spawn_join_64 | 1 | X9 | —, —, —, — | 1490.42 | 0.000020 | 0.000006 | 10 ok |
| broadcast-n-16 | 2 | K | 40354.00, 42422.50, —, 45736.00 | 82044.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | K2 | 40346.00, 42472.00, —, 47235.50 | 82150.00 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | P | 40517.00, 42032.00, —, 45499.00 | 82306.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X3 | 40654.50, 42811.00, —, 46211.00 | 82871.33 | 2.000667 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X4 | 40886.50, 42870.00, —, 46054.00 | 82898.67 | 2.000000 | 0.000000 | 10 ok |
| broadcast-n-16 | 2 | X9 | 40376.50, 42618.00, —, 45313.50 | 82316.00 | 2.001333 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | K | 29293.50, 35732.50, —, 39512.00 | 99960.67 | 4.046000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | K2 | 29350.00, 35807.50, —, 36830.50 | 100136.00 | 4.050667 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | P | 29391.00, 35695.50, —, 37129.50 | 100210.67 | 4.060000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | X3 | 29604.50, 35985.00, —, 40119.50 | 100953.33 | 4.056000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | X4 | 29541.00, 35762.00, —, 38313.50 | 100987.33 | 4.056000 | 0.000000 | 10 ok |
| broadcast-n-16 | 4 | X9 | 29539.50, 35856.00, —, 42400.00 | 100832.67 | 4.046000 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | K | 28627.50, 34835.00, —, 40020.50 | 118494.00 | 6.886000 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | K2 | 28592.00, 34674.50, —, 42574.50 | 118726.00 | 6.870000 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | P | 28732.50, 35295.50, —, 43538.50 | 119221.33 | 6.895333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | X3 | 28740.50, 34801.50, —, 39921.00 | 118235.33 | 6.570667 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | X4 | 28765.00, 34837.00, —, 39366.00 | 118374.00 | 6.617333 | 0.000000 | 10 ok |
| broadcast-n-16 | 8 | X9 | 28682.00, 35156.00, —, 38178.50 | 118412.67 | 6.617333 | 0.000000 | 10 ok |
| ping4 | 2 | K | —, —, —, — | 371.15 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | K2 | —, —, —, — | 339.05 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | P | —, —, —, — | 350.63 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | X3 | —, —, —, — | 406.62 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | X4 | —, —, —, — | 389.64 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 2 | X9 | —, —, —, — | 367.61 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | K | —, —, —, — | 323.60 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | K2 | —, —, —, — | 374.51 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | P | —, —, —, — | 318.28 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X3 | —, —, —, — | 314.34 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X4 | —, —, —, — | 316.55 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 4 | X9 | —, —, —, — | 371.62 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K | —, —, —, — | 381.98 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | K2 | —, —, —, — | 364.99 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | P | —, —, —, — | 317.26 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X3 | —, —, —, — | 322.06 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X4 | —, —, —, — | 322.21 | 0.000000 | 0.000001 | 12 ok |
| ping4 | 8 | X9 | —, —, —, — | 434.59 | 0.000000 | 0.000001 | 12 ok |

## Four-worker ping4 control recheck

The original K2/K was 1.1576 [1.0219, 1.2202] with a 21.94% floor, so the original cell stays unclassified. The independent replication used 24 fresh randomized blocks with the same six arms. K2/K was 0.9910 [0.7754, 1.0642], with all 24 control pairs valid. Every arm's comparison with K and P stayed within the 41.25% floor. The broad floor limits what this case can resolve even with the extra blocks. The repeat has its own tables and raw samples. [Four-worker ping4 recheck](control-rechecks/ping4-w4/summary.md)
