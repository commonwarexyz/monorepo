# R7-Q4 — Jittered offload bursts

2 case and worker cells, 6 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. Unless a cell specifies its block count, the runner adds 6 blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## Attribution

The same native producer and hashing workers run under jittered runtime leader polls. t1 and t2 include their busy-share variants. t2 also includes the deadline-capped service turns.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| t1/X3c | 0 | 0 | 2 | 0 |
| t2/X3c | 0 | 0 | 2 | 0 |

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| offload-burst-j | 4 | 1.0938 [0.7169, 1.2690] | 91.31% | 18/18 | initial K/K2 noise estimate exceeds 10% |
| offload-burst-j | 8 | 1.0082 [0.9717, 1.0319] | 9.33% | 18/18 | initial K/K2 noise estimate exceeds 10% |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| offload-burst-j | 4 | K | ns p99 | 1764.50 [1657.80, 3369.00] | 1.0000 [1.0000, 1.0000] · within floor | 0.9863 [0.7047, 1.4891] · within floor |
| offload-burst-j | 4 | K2 | ns p99 | 1930.00 [1691.10, 3323.80] | 1.0938 [0.7169, 1.2690] · within floor | 1.0788 [0.7421, 1.2760] · within floor |
| offload-burst-j | 4 | P | ns p99 | 1789.00 [1670.40, 3438.20] | 1.0139 [0.6769, 1.4130] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst-j | 4 | X3c | ns p99 | 7019.50 [5930.40, 1110461.70] | 3.9782 [2.6120, 370.2176] · slower | 3.9237 [3.1395, 373.1901] · slower |
| offload-burst-j | 4 | t1 | ns p99 | 5351.00 [5099.20, 5720.20] | 3.0326 [2.0174, 3.1932] · slower | 2.9911 [2.1179, 3.1431] · slower |
| offload-burst-j | 4 | t2 | ns p99 | 5210.50 [4794.40, 5697.60] | 2.9530 [1.9584, 3.1142] · slower | 2.9125 [2.0772, 3.0344] · slower |
| offload-burst-j | 8 | K | ns p99 | 3921.00 [3798.70, 4183.00] | 1.0000 [1.0000, 1.0000] · within floor | 1.0094 [0.9893, 1.0463] · within floor |
| offload-burst-j | 8 | K2 | ns p99 | 3953.00 [3720.60, 4125.00] | 1.0082 [0.9717, 1.0319] · within floor | 1.0176 [0.9968, 1.0332] · within floor |
| offload-burst-j | 8 | P | ns p99 | 3884.50 [3723.30, 3946.20] | 0.9907 [0.9558, 1.0107] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| offload-burst-j | 8 | X3c | ns p99 | 5477.50 [5156.30, 6085.60] | 1.3970 [1.3282, 1.4738] · slower | 1.4101 [1.3666, 1.5024] · slower |
| offload-burst-j | 8 | t1 | ns p99 | 5533.50 [5251.60, 6251.90] | 1.4112 [1.3524, 1.4879] · slower | 1.4245 [1.3872, 1.4931] · slower |
| offload-burst-j | 8 | t2 | ns p99 | 5459.50 [4999.70, 5929.30] | 1.3924 [1.3080, 1.4708] · slower | 1.4055 [1.3470, 1.4802] · slower |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| offload-burst-j | 4 | t1/X3c | 0.7623 [0.0075, 0.8377] · within floor | 18/18 |
| offload-burst-j | 4 | t2/X3c | 0.7423 [0.0073, 0.8080] · within floor | 18/18 |
| offload-burst-j | 8 | t1/X3c | 1.0102 [0.9537, 1.0723] · within floor | 18/18 |
| offload-burst-j | 8 | t2/X3c | 0.9967 [0.9232, 1.0652] · within floor | 18/18 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| offload-burst-j | 4 | K | 1488.00, 1764.50, —, 4134044.50 | 1931468.67 | 4.031333 | 0.001333 | 18 ok |
| offload-burst-j | 4 | K2 | 1505.00, 1930.00, —, 3776424.00 | 1931982.00 | 4.031667 | 0.001333 | 18 ok |
| offload-burst-j | 4 | P | 1499.00, 1789.00, —, 3787172.50 | 1930821.00 | 4.030000 | 0.002000 | 18 ok |
| offload-burst-j | 4 | X3c | 1472.00, 7019.50, —, 4668944.00 | 1916453.67 | 3.305333 | 0.002000 | 18 ok |
| offload-burst-j | 4 | t1 | 1475.00, 5351.00, —, 3100187.50 | 1916599.00 | 3.318000 | 0.002333 | 18 ok |
| offload-burst-j | 4 | t2 | 1467.00, 5210.50, —, 2788619.00 | 1915838.00 | 3.314000 | 0.001333 | 18 ok |
| offload-burst-j | 8 | K | 1513.00, 3921.00, —, 10015.50 | 3826216.67 | 4.837000 | 0.003333 | 18 ok |
| offload-burst-j | 8 | K2 | 1514.50, 3953.00, —, 9967.00 | 3826144.67 | 4.836000 | 0.002000 | 18 ok |
| offload-burst-j | 8 | P | 1503.50, 3884.50, —, 9730.00 | 3826923.33 | 4.843667 | 0.002333 | 18 ok |
| offload-burst-j | 8 | X3c | 1481.50, 5477.50, —, 4153658.00 | 3805719.00 | 3.706333 | 0.002667 | 18 ok |
| offload-burst-j | 8 | t1 | 1470.00, 5533.50, —, 8199.00 | 3806880.33 | 3.716667 | 0.002000 | 18 ok |
| offload-burst-j | 8 | t2 | 1461.50, 5459.50, —, 8151.00 | 3805980.33 | 3.712000 | 0.002000 | 18 ok |
