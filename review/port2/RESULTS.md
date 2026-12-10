# Timing campaign results (R1-R4), host Graviton4, CPUs 16-31, paired randomized blocks with K/K2 control

Ratios vs K (stack tip fd7d2b62b2); lower is better. "p99" = within-process latency p99 (first poll / recipient / lateness). Raw: /workspace/perf/port2/R*/.

## #5634 attribution (R1)
- (a) mark: first-poll p99 on spawn and skewed 0.20-0.28 at 4/8 workers (0.38 at 2); spawnmany 0.88-0.92 at 4/8; wall per spawn unchanged (within 3.8-4.9% floors). No effect on sparse lone spawns behind 50-1000 us polls (parked pool): 1.00.
- (b) hand-over: no faster cell; self_wake_1 1.0195 slower (Pab/Pa), removing it (X2/X1) 0.987 faster.
- (c) busy share: foreign17 0.65/0.68 at 4/8 workers; inert for foreign1 and foreign17-1pw (1.00). Regresses skewed at 2 workers: 1.093 slower, p99 1.64, voluntary switches 15.9x (Pabc vs Pab).
- (d) gate: CPU per op 0.79-0.85 on spawn/skewed at 4/8 workers; foreign17 at 2 workers 0.76. D (fixed, X1) indistinguishable from (d) in all 41 cells.

## Global cadence (R2)
- T alone on the stack (X5): foreign17 0.17/0.09 (4/8w), foreign17-p30 0.28/0.24, foreign1 0.068-0.087, foreign17-1pw 0.18/0.11. Busy share P: 0.65/0.68, 0.68/0.69, 1.00, 1.00.
- Short polls (foreign17-p10): busy share 0.68/0.66, T alone 0.68/0.68, T+busy share (X3c) 0.54/0.40 best; T without busy share in the package (X3) 0.71/0.72.
- codec-stream: X2/X3/X3c 0.75-0.90 (20k-10), CPU 0.85, switches 0.62-0.74; P 0.97. Not attributed between dropping (b) and D (X1 not in R2).
- yield: X3/X3c 1.026 slower; X5 1.000.

## Placement (R3)
- A+ (X4 vs X3): no faster cell; skewed 4w 1.055 and spawn 4w 1.111 slower vs K. Drop.
- I (X9: idle-aware spawn routing, no mark, + T + D): sparse-lone p99 0.16 (50 us), 0.04 (200 us), 0.01 (1 ms); spawn/skewed p99 0.12-0.13 at 4/8w; skewed 2w p99 1.08 (P 1.64). Costs: spawnmany 1.02-1.04 vs K (P 0.90-0.96), switches 12-17x; sparse-lone CPU +16% at 50 us (two switches per round instead of one), +79% at 5 us.

## Service turns (R4)
- S (X7): echo-under-saturation p99 0.08 (12x better), timerlat at 100 us polls 0.16, at 30 us 0.60. Regression: timerlat at 10 us polls 1.69 slower. With T (X8): foreign17 2w 0.40 vs X3 0.25.

## Noise
- ping4 floors 20-44%: unresolvable; the case needs redesign.

## Follow-ups (R5, R6)
- codec-stream gain is the gate, not the hand-over: X1/P (D replacing d) 0.83-0.92 faster in 5 of 8 cells, CPU 0.61-0.85; X2/X1 (dropping b) within floor everywhere.
- 2-worker pool: busy share's switch blow-up (P 13x, Pabc 16x on skewed) is gone in X3c (1.5x) and X3 (1.3x); skewed throughput X3c 0.996 (Pabc 1.089 slower). Skewed p99 unresolved (K/K2 p99 floor 92%). spawn p99 at 2 workers: mark 0.37-0.40, X9 0.95, T alone 0.98. foreign17-p10 at 2 workers: P 0.75 faster, X3c 1.07, X5 1.07 slower.
- T's hot-path cost: yield 1.026 (X3, X3c), self_wake_1 1.028-1.049 (X5, X3, X3c): one clock read per forced global check.
- S fixed (X7b = S + deadline cap): timerlat-p10 0.07-0.10 (X7 1.69), p30 0.065-0.10, 100 us 0.07-0.10, echo under saturation 0.08; CPU per op 0.38-0.80 in those cases; foreign17 unchanged. X8b (X3c + S + cap) timerlat 0.03-0.21, echo 0.05-0.12.
- ping4-v2 (placement controlled): still inconsistent between runs (X3c/K 1.017 in R5's run, 1.118 in R6's at 4 workers); treat as unresolved.


## R7
- Q1 (counters): T's original form costs about 8 instructions per self-wake (272 vs 264.5); t1 (clock read only when the global mirror is nonzero) costs nothing (264.54, same as X2); self_wake_1 t1/K 0.984 faster.
- Q2: t1 keeps T's wins (foreign17 0.38/0.24/0.17 at 2/4/8w, foreign1 0.07-0.09, foreign17-1pw 0.11-0.18, jittered bursts 0.41-0.56); slightly weaker than X3c at 2 workers. t2 (paced from S) ~ t1, depends on S. Busy share beside T: helps foreign17-p10-j at 4/8w (0.74/0.67 vs 0.95/0.84 without), costs at 2w (1.06 vs 0.77).
- Q3: x7c (S + cap + re-timing) = X7b within floor in all 20 cells; both beat K in all jittered timer and echo cells; R4's regression cells within floor.
- Q4 (NEW REGRESSION): offload-burst-j (jittered leader polls 0.5-5 ms, paced offloaded jobs) resume p99: K 1.76 us (4w) / 3.92 us (8w); P 1.79 / 3.88; X3c 7.0 / 5.5; t1 5.35 / 5.53; t2 5.21 / 5.46 (slower; 8w floor 9.3%, 4w floor 91%). X3c also shows ms tails (p90 1.1 ms at 4w, max 4.2 ms at 8w); t1/t2 max 8 us at 8w. Voluntary switches per job drop 4.03 -> 3.3. Not yet attributed between T and the busy share (t1-noc not in Q4).


## R8 (offload regression attribution): see /workspace/perf/port2/R8/findings.md
- Original T (X5/K): p99 1324x at 2 workers (2.7 us -> 3.58 ms), 2.9x at 4.
- Revised T without busy share (t1-noc/K): 0.75 (2w, floor 70%), 2.26 (4w, floor 75%), 0.51 faster (8w).
- Busy share added (t1/t1-noc): 2.67 slower at 8w.
- S on the mark+D base (S2/x7c): 2.9 (4w) and 1.41 (8w) slower, no T involved; x7c vs K within floor.
- Mechanism: 99.5% of resumes stay on the dispatching worker; p99 flips with how many takes come from a worker that beat its park (0.4 us in the global queue) vs one woken by futex (4.2 us); ms outliers come from leader spins on the resuming worker (coalesced wake -> local requeue, or a global entry taken after the spin).
