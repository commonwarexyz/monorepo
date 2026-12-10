# R5-ping4-v2 — Four independent channel round trips with controlled placement

2 case and worker cells, 5 distinct arms, CPUs 16-31.

The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.

Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. The default adds two blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.

Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.

Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.

## What drove the old spread

The original K/K2 processes had a fast band around 73–80 ns per completed round trip across the four concurrent lanes, a slower band around 89–96 ns, and a tail above 100 ns. At four and eight workers the median timed CPU use was about four cores, with fewer than one voluntary switch per million operations. In all 48 new traced control processes the four lanes had distinct dominant workers and each responder shared its client's dominant worker. Four-worker K blocks 5 and 6 even used the same sampled CPU set (27, 29, 30 and 31) while taking 115.35 and 81.36 ns/op. Their lane round-trip means were 340, 603, 515 and 471 ns in the slow process and 294, 326, 410 and 295 ns in the fast one. Slow service within individual lanes explains the aggregate spread. The traces leave the cause of that per-lane cost open and rule out a simple count of co-located pairs or occupied CPUs. [Placement tables and sample keys](placement.md)

V2 seeds four client polls concurrently on distinct pool workers before timing. Each client creates its own responder, and the four pairs keep exchanging messages over a common absolute start boundary. The original root created both endpoints and woke all four clients with individual one-shots at the start of timing. V2 also samples worker and Linux CPU once per 2,048 operations per endpoint. The changes were evaluated together. They retain the pool and channel implementation while changing the warmup and release pattern.

The fresh K/K2 floor fell to 1.00% at four workers and 2.37% at eight. All 160 measured v2 processes had distinct dominant client workers and four same-worker pairs. At four workers P is within floor, X3c is 1.0175 [1.0171, 1.0190], and X9 is 1.0142 [1.0140, 1.0146] against K. At eight workers P is faster at 0.9185 [0.9113, 0.9225], X3c is faster at 0.9305 [0.9231, 0.9342], and X9 stays within floor at 1.0168 [1.0034, 1.0258]. These conclusions apply to the controlled fixture.

## Attribution

Four ordinary clients rendezvous on distinct pool workers before spawning their responders. The pairs run continuously across a shared time boundary. Each comparison retains the same channel implementation and fresh K/K2 control. The endpoint samples report where the tasks actually ran.

| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |
| --- | ---: | ---: | ---: | ---: |
| X3c/K | 1 | 1 | 0 | 0 |
| X9/K | 0 | 1 | 1 | 0 |

Largest floor-clearing effects by direction

- `ping4-v2` on 8 workers, X3c/K 0.9305 [0.9231, 0.9342] · faster.
- `ping4-v2` on 4 workers, X3c/K 1.0175 [1.0171, 1.0190] · slower.
- `ping4-v2` on 4 workers, X9/K 1.0142 [1.0140, 1.0146] · slower.

## K/K2 calibration

| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |
| --- | ---: | ---: | ---: | ---: | --- |
| ping4-v2 | 4 | 0.9999 [0.9998, 1.0015] | 1.00% | 16/16 | — |
| ping4-v2 | 8 | 0.9973 [0.9873, 1.0083] | 2.37% | 16/16 | — |

## Ratios by case and arm

| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |
| --- | ---: | --- | --- | ---: | --- | --- |
| ping4-v2 | 4 | K | ns/op | 73.88 [73.84, 73.99] | 1.0000 [1.0000, 1.0000] · within floor | 0.9969 [0.9962, 0.9971] · within floor |
| ping4-v2 | 4 | K2 | ns/op | 73.87 [73.86, 74.14] | 0.9999 [0.9998, 1.0015] · within floor | 0.9969 [0.9963, 0.9982] · within floor |
| ping4-v2 | 4 | P | ns/op | 74.10 [74.09, 74.34] | 1.0031 [1.0029, 1.0038] · within floor | 1.0000 [1.0000, 1.0000] · within floor |
| ping4-v2 | 4 | X3c | ns/op | 75.17 [75.13, 75.56] | 1.0175 [1.0171, 1.0190] · slower | 1.0144 [1.0138, 1.0158] · slower |
| ping4-v2 | 4 | X9 | ns/op | 74.93 [74.91, 74.97] | 1.0142 [1.0140, 1.0146] · slower | 1.0111 [1.0105, 1.0114] · slower |
| ping4-v2 | 8 | K | ns/op | 81.13 [79.74, 82.22] | 1.0000 [1.0000, 1.0000] · within floor | 1.0887 [1.0837, 1.0973] · slower |
| ping4-v2 | 8 | K2 | ns/op | 80.91 [79.54, 82.16] | 0.9973 [0.9873, 1.0083] · within floor | 1.0858 [1.0789, 1.0967] · slower |
| ping4-v2 | 8 | P | ns/op | 74.52 [74.51, 74.61] | 0.9185 [0.9113, 0.9225] · faster | 1.0000 [1.0000, 1.0000] · within floor |
| ping4-v2 | 8 | X3c | ns/op | 75.49 [75.45, 75.78] | 0.9305 [0.9231, 0.9342] · faster | 1.0130 [1.0124, 1.0131] · within floor |
| ping4-v2 | 8 | X9 | ns/op | 82.49 [81.51, 83.56] | 1.0168 [1.0034, 1.0258] · within floor | 1.1070 [1.0992, 1.1125] · slower |

## Incremental contrasts

| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |
| --- | ---: | --- | --- | ---: |
| ping4-v2 | 4 | X3c/K | 1.0175 [1.0171, 1.0190] · slower | 16/16 |
| ping4-v2 | 4 | X9/K | 1.0142 [1.0140, 1.0146] · slower | 16/16 |
| ping4-v2 | 8 | X3c/K | 0.9305 [0.9231, 0.9342] · faster | 16/16 |
| ping4-v2 | 8 | X9/K | 1.0168 [1.0034, 1.0258] · within floor | 16/16 |

## Secondary metrics and process outcomes

| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| ping4-v2 | 4 | K | —, —, —, — | 295.93 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | K2 | —, —, —, — | 296.67 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | P | —, —, —, — | 297.39 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X3c | —, —, —, — | 301.36 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 4 | X9 | —, —, —, — | 300.66 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | K | —, —, —, — | 324.74 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | K2 | —, —, —, — | 324.66 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | P | —, —, —, — | 298.92 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X3c | —, —, —, — | 302.75 | 0.000000 | 0.000001 | 16 ok |
| ping4-v2 | 8 | X9 | —, —, —, — | 331.30 | 0.000000 | 0.000001 | 16 ok |
