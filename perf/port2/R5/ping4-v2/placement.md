# Ping4 control and lane placement

| Original uninstrumented controls | Measured processes | 70–84 ns/op | 85–99 ns/op | 100–124 ns/op | Outside these bands | Median active cores | Median voluntary switches per million ops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 workers | 48 | 0 | 0 | 0 | 48 | 2.000 | 0.000 |
| 4 workers | 120 | 52 | 46 | 22 | 0 | 3.994 | 0.062 |
| 8 workers | 72 | 16 | 43 | 13 | 0 | 3.992 | 0.125 |

The trace samples each endpoint's runtime thread and Linux CPU once per 2,048 channel round trips. The dominant worker is the thread with the most samples for an endpoint. These are independent endpoint samples and do not prove that a specific pair of polls overlapped.

| Fixture | Workers | Arm | Processes | Dominant client workers per process | Same-worker pairs per process | Median ns/op [min, max] |
| --- | ---: | --- | ---: | --- | --- | ---: |
| traced original | 4 | K | 12 | 4:12 | 4:12 | 99.40 [81.36, 115.35] |
| traced original | 4 | K2 | 12 | 4:12 | 4:12 | 100.54 [79.29, 116.41] |
| traced original | 8 | K | 12 | 4:12 | 4:12 | 103.10 [80.40, 114.09] |
| traced original | 8 | K2 | 12 | 4:12 | 4:12 | 97.04 [74.03, 116.71] |
| v2 | 4 | K | 16 | 4:16 | 4:16 | 73.88 [73.65, 74.11] |
| v2 | 4 | K2 | 16 | 4:16 | 4:16 | 73.87 [73.85, 74.35] |
| v2 | 4 | P | 16 | 4:16 | 4:16 | 74.10 [74.08, 82.29] |
| v2 | 4 | X3c | 16 | 4:16 | 4:16 | 75.17 [75.12, 75.71] |
| v2 | 4 | X9 | 16 | 4:16 | 4:16 | 74.93 [74.90, 75.03] |
| v2 | 8 | K | 16 | 4:16 | 4:16 | 81.13 [79.39, 82.89] |
| v2 | 8 | K2 | 16 | 4:16 | 4:16 | 80.91 [79.00, 82.67] |
| v2 | 8 | P | 16 | 4:16 | 4:16 | 74.52 [74.06, 75.10] |
| v2 | 8 | X3c | 16 | 4:16 | 4:16 | 75.49 [75.40, 76.05] |
| v2 | 8 | X9 | 16 | 4:16 | 4:16 | 82.49 [81.29, 83.63] |

In the count columns, `key:count` means that many processes had that number of workers or pairs. See `lanes.csv` for the worker and CPU maps by endpoint, and `summary.md` for v2 timing comparisons and K/K2 noise floors.
