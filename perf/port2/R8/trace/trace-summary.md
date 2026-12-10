# R8 scratch trace

Three trace processes per arm and width. The time spans are diagnostic values from the instrumented executable. For each process the slowest 15 of 1,500 timed jobs make up its tail. jobs.csv contains both phases and the exact worker IDs.

## Worker and extraction counts

| Workers | Arm | Group | Jobs | Same worker as dispatch | Same as previous codec poll | Already polling at completion | Global forced | Global mirror | No global take | Global take after idle claim / successful futex wake |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | K | all | 4500 | 4490 | 4177 | 483 | 143 | 4059 | 298 | 3756 / 9 |
| 2 | K | tail | 45 | 43 | 40 | 5 | 1 | 34 | 10 | 27 / 6 |
| 2 | t1-noc | all | 4500 | 4487 | 4220 | 481 | 147 | 4032 | 321 | 3743 / 17 |
| 2 | t1-noc | tail | 45 | 39 | 39 | 0 | 1 | 19 | 25 | 14 / 5 |
| 4 | K | all | 4500 | 4481 | 4440 | 71 | 139 | 4285 | 76 | 4371 / 20 |
| 4 | K | tail | 45 | 42 | 42 | 2 | 0 | 37 | 8 | 35 / 17 |
| 4 | t1-noc | all | 4500 | 4476 | 4417 | 78 | 157 | 4283 | 60 | 4369 / 71 |
| 4 | t1-noc | tail | 45 | 41 | 41 | 0 | 4 | 32 | 9 | 34 / 26 |
| 8 | K | all | 4500 | 4469 | 4467 | 10 | 130 | 4345 | 25 | 4467 / 21 |
| 8 | K | tail | 45 | 44 | 44 | 0 | 0 | 45 | 0 | 45 / 17 |
| 8 | t1-noc | all | 4500 | 4471 | 4471 | 15 | 134 | 4323 | 43 | 4444 / 116 |
| 8 | t1-noc | tail | 45 | 42 | 42 | 0 | 0 | 43 | 2 | 41 / 34 |

Forced and mirror label the decision that actually removed the runnable from the queue. An idle claim and a successful futex wake label that taking worker's turn and can overlap either route. A claim may precede blocking. The trace does not assign a kernel wake to an individual queued job. Background leaders have no fixed job-to-leader assignment.

## Residency decomposition

| Workers | Arm | Group | Reply to resume | Global residence | After reply, before global | After reply, on global | After reply, take to poll | After reply, before local poll | After reply, in codec poll | Resume worker was in leader spin at completion |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | K | all | 1,675 / 4,259 / 3,803,105 | 427 / 6,004,990 / 6,822,232 | 640 / 1,957 / 17,262 | 419 / 1,731 / 3,801,960 | 123 / 1,515 / 2,812 | 0 / 1,113 / 3,639,367 | 469 / 2,553 / 15,369 | 8 |
| 2 | K | tail | 6,355 / 3,803,105 / 3,803,105 | 523 / 6,004,990 / 6,004,990 | 655 / 17,262 / 17,262 | 417 / 3,801,960 / 3,801,960 | 121 / 2,703 / 2,703 | 0 / 3,639,367 / 3,639,367 | 560 / 15,369 / 15,369 | 8 |
| 2 | t1-noc | all | 1,671 / 6,860 / 4,735,883 | 428 / 5,777,267 / 6,892,832 | 657 / 2,123 / 10,201 | 424 / 2,053 / 4,734,476 | 112 / 1,264 / 5,663 | 0 / 1,917 / 4,666,735 | 474 / 2,671 / 5,905 | 23 |
| 2 | t1-noc | tail | 1,555,559 / 4,735,883 / 4,735,883 | 4,386 / 4,734,476 / 4,734,476 | 721 / 10,201 / 10,201 | 0 / 4,734,476 / 4,734,476 | 0 / 5,663 / 5,663 | 774,644 / 4,666,735 / 4,666,735 | 573 / 5,905 / 5,905 | 22 |
| 4 | K | all | 1,716 / 5,541 / 4,267,502 | 406 / 13,038 / 3,855,693 | 653 / 2,564 / 11,399 | 405 / 2,674 / 999,257 | 179 / 1,810 / 12,043 | 0 / 437 / 4,266,946 | 473 / 1,996 / 10,066 | 6 |
| 4 | K | tail | 9,830 / 4,267,502 / 4,267,502 | 5,138 / 999,257 / 999,257 | 748 / 11,399 / 11,399 | 4,388 / 999,257 / 999,257 | 353 / 12,043 / 12,043 | 0 / 4,266,946 / 4,266,946 | 535 / 10,066 / 10,066 | 6 |
| 4 | t1-noc | all | 1,705 / 5,783 / 4,255,574 | 452 / 1,535,784 / 3,876,976 | 636 / 2,191 / 10,613 | 450 / 3,843 / 1,119,594 | 122 / 1,252 / 4,335 | 0 / 0 / 4,254,984 | 487 / 1,665 / 5,007 | 8 |
| 4 | t1-noc | tail | 6,640 / 4,255,574 / 4,255,574 | 4,521 / 1,119,594 / 1,119,594 | 650 / 10,613 / 10,613 | 4,096 / 1,119,594 / 1,119,594 | 124 / 4,335 / 4,335 | 0 / 4,254,984 / 4,254,984 | 557 / 5,007 / 5,007 | 8 |
| 8 | K | all | 1,759 / 4,921 / 15,527 | 419 / 2,232 / 1,041,989 | 642 / 1,934 / 9,038 | 419 / 2,200 / 12,633 | 191 / 2,217 / 6,966 | 0 / 0 / 3,905 | 479 / 1,642 / 9,419 | 1 |
| 8 | K | tail | 6,696 / 15,527 / 15,527 | 3,416 / 12,633 / 12,633 | 684 / 9,038 / 9,038 | 3,416 / 12,633 / 12,633 | 1,759 / 6,966 / 6,966 | 0 / 0 / 0 | 511 / 9,419 / 9,419 | 0 |
| 8 | t1-noc | all | 1,693 / 6,430 / 3,196,562 | 445 / 4,391 / 29,182 | 638 / 2,385 / 8,696 | 444 / 4,333 / 29,182 | 122 / 1,303 / 5,020 | 0 / 0 / 3,196,052 | 469 / 1,686 / 5,817 | 3 |
| 8 | t1-noc | tail | 7,990 / 3,196,562 / 3,196,562 | 4,619 / 29,182 / 29,182 | 1,743 / 8,696 / 8,696 | 4,504 / 29,182 / 29,182 | 124 / 5,020 / 5,020 | 0 / 3,196,052 / 3,196,052 | 509 / 5,817 / 5,817 | 2 |

## Reply publication and continuation

| Workers | Arm | Group | Reply called codec waker | Reply published a runnable | Poll after local requeue | Reply itself put this taken runnable | Claimed by enqueue but taken by another worker | Global take batched into run queue |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | K | all | 4326 | 3717 | 298 | 3717 | 0 | 0 |
| 2 | K | tail | 41 | 29 | 10 | 29 | 0 | 0 |
| 2 | t1-noc | all | 4319 | 3712 | 321 | 3711 | 2 | 0 |
| 2 | t1-noc | tail | 34 | 19 | 25 | 19 | 0 | 0 |
| 4 | K | all | 4492 | 4369 | 76 | 4369 | 7 | 0 |
| 4 | K | tail | 44 | 36 | 8 | 36 | 0 | 0 |
| 4 | t1-noc | all | 4495 | 4379 | 60 | 4379 | 8 | 0 |
| 4 | t1-noc | tail | 45 | 36 | 9 | 36 | 0 | 0 |
| 8 | K | all | 4500 | 4473 | 25 | 4473 | 9 | 0 |
| 8 | K | tail | 45 | 45 | 0 | 45 | 0 | 0 |
| 8 | t1-noc | all | 4499 | 4457 | 43 | 4457 | 13 | 0 |
| 8 | t1-noc | tail | 45 | 43 | 2 | 43 | 1 | 0 |

Spans show p50 / p99 / max in ns. Full global residence includes time before the reply when the feeder had already queued the codec. Post-reply spans clip to the time between completion and resume and sum per job. Their population quantiles need not sum. Global residence and pre-global are blank if no job in the group was picked globally.

## Global takes by wait outcome

| Workers | Arm | Worker wait outcome | Jobs | Median reply to resume (ns) | Median post-reply global wait (ns) |
| ---: | --- | --- | ---: | ---: | ---: |
| 2 | K | No successful futex wait in this turn | 4193 | 1,679.0 | 421.0 |
| 2 | K | Successful futex wake in this turn | 9 | 6,510.0 | 5,024.0 |
| 2 | t1-noc | No successful futex wait in this turn | 4162 | 1,673.0 | 425.0 |
| 2 | t1-noc | Successful futex wake in this turn | 17 | 5,807.0 | 4,386.0 |
| 4 | K | No successful futex wait in this turn | 4404 | 1,717.0 | 405.0 |
| 4 | K | Successful futex wake in this turn | 20 | 11,594.5 | 5,865.0 |
| 4 | t1-noc | No successful futex wait in this turn | 4369 | 1,704.0 | 449.0 |
| 4 | t1-noc | Successful futex wake in this turn | 71 | 5,418.0 | 3,932.0 |
| 8 | K | No successful futex wait in this turn | 4454 | 1,758.5 | 419.0 |
| 8 | K | Successful futex wake in this turn | 21 | 7,230.0 | 4,254.0 |
| 8 | t1-noc | No successful futex wait in this turn | 4341 | 1,691.0 | 444.0 |
| 8 | t1-noc | Successful futex wake in this turn | 116 | 5,916.5 | 4,114.5 |

## Per-process diagnostic p99

| Workers | Arm | Run 1 (ns) | Run 2 (ns) | Run 3 (ns) |
| ---: | --- | ---: | ---: | ---: |
| 2 | K | 4,189 | 4,259 | 4,219 |
| 2 | t1-noc | 5,807 | 808,599 | 5,901 |
| 4 | K | 5,035 | 5,882 | 6,066 |
| 4 | t1-noc | 5,836 | 6,067 | 5,028 |
| 8 | K | 4,644 | 4,921 | 5,801 |
| 8 | t1-noc | 6,146 | 6,866 | 6,441 |
