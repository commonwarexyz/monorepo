# R5 decision tables

## Q1 — Attribution of codec-stream p99

All ratios use the same blocks and compare p99 from feeder arrival to consumer.

| Case | Workers | K/K2 floor | P/K | X1/P (gate) | X2/X1 (remove hand-over) | X3c/X2 (time pacing) |
| --- | ---: | ---: | --- | --- | --- | --- |
| codec-stream-20k-10 | 2 | 5.03% | 0.9871 [0.9604, 1.0188] · within floor | 0.9329 [0.7674, 0.9429] · faster | 0.8290 [0.8198, 1.0285] · within floor | 1.0160 [0.9022, 1.2208] · within floor |
| codec-stream-20k-10 | 4 | 4.63% | 0.9739 [0.9573, 0.9935] · within floor | 0.8563 [0.7793, 0.9463] · faster | 1.0014 [0.8168, 1.2026] · within floor | 1.0896 [0.8310, 1.2256] · within floor |
| codec-stream-20k-10 | 8 | 4.53% | 0.9934 [0.9678, 1.0183] · within floor | 0.9173 [0.7688, 0.9363] · faster | 1.0167 [0.9983, 1.2150] · within floor | 0.9887 [0.8341, 1.0051] · within floor |
| codec-stream-2k-1 | 2 | 16.87% | 1.0087 [0.9425, 1.0635] · within floor | 0.8412 [0.7769, 0.9276] · within floor | 0.9889 [0.9110, 1.0507] · within floor | 1.0465 [0.9836, 1.0932] · within floor |
| codec-stream-2k-1 | 4 | 9.79% | 0.9788 [0.9289, 1.0502] · within floor | 0.8846 [0.8055, 0.9398] · within floor | 0.9937 [0.9447, 1.0623] · within floor | 0.9906 [0.9553, 1.0622] · within floor |
| codec-stream-2k-1 | 8 | 24.30% | 1.0389 [0.9614, 1.1416] · within floor | 0.8257 [0.7443, 0.8896] · within floor | 1.0141 [0.9645, 1.0871] · within floor | 0.9939 [0.9397, 1.0500] · within floor |
| codec-stream-20k-1 | 4 | 3.73% | 1.0019 [0.9921, 1.0293] · within floor | 0.8618 [0.8349, 0.8914] · faster | 0.9852 [0.9600, 1.0156] · within floor | 0.9991 [0.9787, 1.0400] · within floor |
| codec-stream-2k-10 | 4 | 7.02% | 1.0021 [0.9288, 1.1052] · within floor | 0.8724 [0.8084, 0.8996] · faster | 1.0315 [0.9665, 1.0917] · within floor | 1.0086 [0.9550, 1.0681] · within floor |

## Q2 — Two-worker tails and switches

Tail ratios bootstrap matching block pairs with a separate K/K2 p99 floor. Absolute switches use the timed phase. One operation is a child, recipient or sparse arrival as defined by the fixture.

| Case | Arm | p99 (μs) | p99/K [95% CI] | p99 floor | Voluntary switches per million ops | Involuntary switches per million ops |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| skewed | K | 5.308 | 1.0000 [1.0000, 1.0000] · within floor | 91.79% | 4276.47 | 8.82 |
| skewed | K2 | 5.642 | 1.0630 [0.7221, 1.2936] · within floor | 91.79% | 6017.65 | 11.76 |
| skewed | P | 9.382 | 1.7676 [1.2476, 2.1145] · within floor | 91.79% | 56013.24 | 10.29 |
| skewed | Pabc | 10.944 | 2.0620 [1.2281, 2.2239] · within floor | 91.79% | 68080.15 | 12.50 |
| skewed | X3 | 11.089 | 2.0894 [1.0094, 2.2339] · within floor | 91.79% | 5398.53 | 9.56 |
| skewed | X3c | 8.843 | 1.6661 [0.7357, 2.4128] · within floor | 91.79% | 6436.03 | 11.76 |
| skewed | X5 | 5.602 | 1.0555 [0.7464, 2.2619] · within floor | 91.79% | 7256.62 | 11.03 |
| skewed | X9 | 7.162 | 1.3494 [0.8808, 2.2095] · within floor | 91.79% | 8423.53 | 15.44 |
| skewed-22 | K | 5.395 | 1.0000 [1.0000, 1.0000] · within floor | 99.59% | 3745.59 | 11.76 |
| skewed-22 | K2 | 5.882 | 1.0903 [0.9759, 1.5480] · within floor | 99.59% | 5022.06 | 11.03 |
| skewed-22 | P | 8.075 | 1.4968 [1.1234, 1.8101] · within floor | 99.59% | 11941.18 | 11.76 |
| skewed-22 | Pabc | 7.235 | 1.3411 [1.0338, 2.0566] · within floor | 99.59% | 15952.94 | 12.50 |
| skewed-22 | X3 | 12.252 | 2.2709 [1.6340, 2.3484] · within floor | 99.59% | 5225.74 | 8.09 |
| skewed-22 | X3c | 8.217 | 1.5231 [0.9085, 2.1613] · within floor | 99.59% | 4177.94 | 13.24 |
| skewed-22 | X5 | 11.385 | 2.1103 [1.1863, 2.2010] · within floor | 99.59% | 4097.06 | 13.24 |
| skewed-22 | X9 | 9.512 | 1.7631 [1.0239, 2.0794] · within floor | 99.59% | 5691.91 | 9.56 |
| spawn | K | 39.244 | 1.0000 [1.0000, 1.0000] · within floor | 5.96% | 14486.03 | 9.56 |
| spawn | K2 | 38.633 | 0.9844 [0.9701, 1.0106] · within floor | 5.96% | 11992.65 | 10.29 |
| spawn | P | 15.681 | 0.3996 [0.3694, 0.4245] · faster | 5.96% | 30946.32 | 8.82 |
| spawn | Pabc | 15.890 | 0.4049 [0.3661, 0.4411] · faster | 5.96% | 41004.41 | 11.03 |
| spawn | X3 | 14.384 | 0.3665 [0.3504, 0.3837] · faster | 5.96% | 19463.24 | 8.82 |
| spawn | X3c | 15.440 | 0.3934 [0.3558, 0.4041] · faster | 5.96% | 19213.24 | 11.03 |
| spawn | X5 | 38.417 | 0.9789 [0.9586, 1.0126] · within floor | 5.96% | 5552.94 | 8.82 |
| spawn | X9 | 37.346 | 0.9516 [0.9381, 0.9649] · within floor | 5.96% | 6402.21 | 11.76 |
| sparse-lone-50 | K | 55.164 | 1.0000 [1.0000, 1.0000] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | K2 | 53.688 | 0.9733 [0.9317, 1.0055] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | P | 53.316 | 0.9665 [0.9299, 0.9940] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | Pabc | 53.373 | 0.9675 [0.9384, 1.0016] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | X3 | 53.318 | 0.9665 [0.9357, 0.9852] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | X3c | 53.961 | 0.9782 [0.9489, 0.9953] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | X5 | 53.467 | 0.9692 [0.9366, 0.9909] · within floor | 8.45% | 1000000.00 | 0.00 |
| sparse-lone-50 | X9 | 7.590 | 0.1376 [0.1227, 0.1838] · faster | 8.45% | 2000000.00 | 0.00 |
| broadcast-n-16 | K | 42.083 | 1.0000 [1.0000, 1.0000] · within floor | 6.02% | 2000000.00 | 0.00 |
| broadcast-n-16 | K2 | 42.755 | 1.0160 [1.0004, 1.0356] · within floor | 6.02% | 2003333.33 | 0.00 |
| broadcast-n-16 | P | 43.041 | 1.0228 [0.9957, 1.0640] · within floor | 6.02% | 2000666.67 | 0.00 |
| broadcast-n-16 | Pabc | 42.552 | 1.0112 [0.9911, 1.0525] · within floor | 6.02% | 2001333.33 | 0.00 |
| broadcast-n-16 | X3 | 42.338 | 1.0061 [0.9961, 1.0476] · within floor | 6.02% | 2001333.33 | 0.00 |
| broadcast-n-16 | X3c | 42.601 | 1.0123 [0.9935, 1.0411] · within floor | 6.02% | 2000000.00 | 0.00 |
| broadcast-n-16 | X5 | 43.127 | 1.0248 [0.9944, 1.0478] · within floor | 6.02% | 2000666.67 | 0.00 |
| broadcast-n-16 | X9 | 42.020 | 0.9985 [0.9854, 1.0196] · within floor | 6.02% | 2000000.00 | 0.00 |
| foreign17-p10 | K | 557.922 | 1.0000 [1.0000, 1.0000] · within floor | 1.00% | 744170.17 | 178.57 |
| foreign17-p10 | K2 | 557.235 | 0.9988 [0.9967, 1.0005] · within floor | 1.00% | 735661.76 | 168.07 |
| foreign17-p10 | P | 483.793 | 0.8671 [0.8452, 1.0160] · within floor | 1.00% | 756008.40 | 106.21 |
| foreign17-p10 | Pabc | 567.087 | 1.0164 [1.0146, 1.0181] · slower | 1.00% | 746155.46 | 178.57 |
| foreign17-p10 | X3 | 496.608 | 0.8901 [0.7125, 1.0659] · within floor | 1.00% | 768718.49 | 132.35 |
| foreign17-p10 | X3c | 593.839 | 1.0644 [0.7316, 1.0667] · within floor | 1.00% | 782037.82 | 147.06 |
| foreign17-p10 | X5 | 594.554 | 1.0657 [1.0642, 1.0674] · slower | 1.00% | 758560.92 | 157.56 |
| foreign17-p10 | X9 | 594.832 | 1.0662 [1.0637, 1.0684] · slower | 1.00% | 758119.75 | 189.08 |

## Q3 — Yield and self-wake

| Case | Arm | Arm/K [95% CI] | K/K2 floor |
| --- | --- | --- | ---: |
| yield | K | 1.0000 [1.0000, 1.0000] · within floor | 1.00% |
| yield | K2 | 1.0000 [1.0000, 1.0000] · within floor | 1.00% |
| yield | X2 | 0.9744 [0.9744, 1.0000] · within floor | 1.00% |
| yield | X3 | 1.0256 [1.0256, 1.0256] · slower | 1.00% |
| yield | X3c | 1.0256 [1.0256, 1.0256] · slower | 1.00% |
| yield | X5 | 1.0000 [1.0000, 1.0000] · within floor | 1.00% |
| self_wake_1 | K | 1.0000 [1.0000, 1.0000] · within floor | 1.13% |
| self_wake_1 | K2 | 1.0051 [0.9991, 1.0075] · within floor | 1.13% |
| self_wake_1 | X2 | 0.9920 [0.9863, 0.9961] · within floor | 1.13% |
| self_wake_1 | X3 | 1.0401 [1.0357, 1.0479] · slower | 1.13% |
| self_wake_1 | X3c | 1.0491 [1.0429, 1.0501] · slower | 1.13% |
| self_wake_1 | X5 | 1.0277 [1.0224, 1.0322] · slower | 1.13% |

### Yield precision check

The fixture truncates its primary output to whole nanoseconds per operation. These ratios recompute the original observations from total elapsed nanoseconds divided by operations, with fresh calibration from the same paired K/K2 elapsed times.

K2/K 0.9981 [0.9962, 1.0002]. Unrounded floor 1.00%.

| Contrast | Ratio [95% CI] | Verdict |
| --- | --- | --- |
| X2/K | 0.9825 [0.9803, 0.9848] | faster |
| X3/K | 1.0271 [1.0252, 1.0290] | slower |
| X3c/K | 1.0268 [1.0242, 1.0293] | slower |
| X5/K | 1.0053 [1.0030, 1.0068] | within floor |
| X3/X2 | 1.0454 [1.0436, 1.0473] | slower |
| X3c/X2 | 1.0451 [1.0427, 1.0473] | slower |
| X3c/X3 | 0.9996 [0.9979, 1.0012] | within floor |
