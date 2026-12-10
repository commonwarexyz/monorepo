# R7 Q1 — One-worker counter measurements

Ten fresh processes per arm and case on CPUs 16–31, with one runtime worker. Each process runs under a grouped `perf stat` for instructions and cycles, including user and kernel, with no system-wide collection. Only rows reporting 100% event running time contribute. Each value divides the process total by its reported operation count, including startup and teardown costs. The process overhead matters more for yield's 131,072 operations than for self_wake_1's 4,194,304. These runs supply no timing ratios.

| Case | Arm | Instructions/op, median [min, max] | Cycles/op, median [min, max] | Valid |
| --- | --- | ---: | ---: | ---: |
| yield | K | 389.64 [389.27, 390.06] | 169.93 [168.68, 171.88] | 10/10 |
| yield | K2 | 389.68 [389.23, 390.21] | 171.56 [169.21, 174.92] | 10/10 |
| yield | X2 | 375.74 [375.43, 376.05] | 168.73 [167.08, 171.47] | 10/10 |
| yield | X3 | 383.37 [383.18, 383.51] | 171.94 [169.81, 174.75] | 10/10 |
| yield | X3c | 383.44 [383.23, 383.86] | 171.90 [170.24, 174.94] | 10/10 |
| yield | X5 | 397.13 [396.84, 397.32] | 168.78 [167.36, 172.11] | 10/10 |
| yield | t1-noc | 374.78 [374.52, 375.55] | 168.85 [165.11, 170.54] | 10/10 |
| yield | t1 | 374.78 [374.30, 375.16] | 165.69 [164.79, 168.48] | 10/10 |
| yield | t2-noc | 385.56 [385.29, 386.22] | 165.96 [163.72, 168.71] | 10/10 |
| yield | t2 | 383.65 [383.14, 383.93] | 172.57 [169.84, 175.79] | 10/10 |
| yield | S2 | 385.48 [385.17, 385.90] | 172.77 [170.60, 176.16] | 10/10 |
| self_wake_1 | K | 275.20 [275.19, 275.21] | 95.09 [94.96, 95.78] | 10/10 |
| self_wake_1 | K2 | 275.20 [275.19, 275.21] | 95.06 [95.01, 95.23] | 10/10 |
| self_wake_1 | X2 | 264.57 [264.56, 264.60] | 94.13 [94.03, 94.29] | 10/10 |
| self_wake_1 | X3 | 272.13 [272.12, 272.15] | 98.92 [98.87, 99.10] | 10/10 |
| self_wake_1 | X3c | 272.27 [272.25, 272.30] | 98.96 [98.91, 99.47] | 10/10 |
| self_wake_1 | X5 | 282.81 [282.80, 282.84] | 97.50 [97.43, 97.55] | 10/10 |
| self_wake_1 | t1-noc | 264.54 [264.53, 264.55] | 93.14 [93.06, 93.71] | 10/10 |
| self_wake_1 | t1 | 264.54 [264.52, 264.54] | 94.30 [94.12, 94.88] | 10/10 |
| self_wake_1 | t2-noc | 271.15 [271.14, 271.18] | 95.73 [95.39, 96.07] | 10/10 |
| self_wake_1 | t2 | 269.14 [269.14, 269.17] | 97.40 [97.35, 97.95] | 10/10 |
| self_wake_1 | S2 | 268.94 [268.92, 268.97] | 97.42 [97.31, 97.90] | 10/10 |

[Raw process rows](samples.jsonl) · [Counter table](counters.csv) · [Provenance](metadata.json)
