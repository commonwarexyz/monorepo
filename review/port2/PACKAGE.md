# Final package (after R1-R8 and the six-seat sign-off)

Ready to turn into PRs on the merged stack:
1. Lone-spawn mark (a). Claim only the measured wins: first-poll p99 0.20-0.40 on spawn bursts, spawnmany 8-12% faster. Document both limits (a lone spawn wakes nobody; a parked pool gets nothing: sparse lone spawns 1.00). Fix the stale Loom-constructor doc; add the tail-store assert helper.
2. Gate every last return (D) instead of (d), park global branch unconditional, with its Loom models (backlog, takes, both park models). Matches (d) everywhere; better on codec-stream (0.83-0.92, CPU 0.61-0.85).
3. Hand-over (b) dropped.
4. T in its revised form t1-noc (24b286b549 on the X2 base): clock read only when a forced check finds the global mirror nonzero; no extra instructions on yield/self-wake (264.5 vs 264.6 without T). foreign17 0.38/0.24/0.17, foreign1 0.07-0.09, one spinner per worker 0.11-0.18. Offload-burst-j: 0.51 at 8 workers (faster), within floor at 2/4.
5. Busy share (c) dropped. Alone it regresses 2-worker skewed (switches 13-16x); beside T it regresses 2-worker short-poll bursts (1.06) and 8-worker offload resume p99 (t1/t1-noc 2.67); its only win is short-poll bursts at 4/8 workers.
6. A+ dropped.
7. S with the deadline cap and re-timing (x7c 654c582590) as its own PR: jittered timer and echo cells all faster than K, R4 regression cells within floor. Open: on the mark+D base, S slows offload-burst-j resume p99 at 8 workers (S2/x7c 1.41, microsecond scale; the trace shows p99 flips between "beat the park" and "woken by futex" regimes). Re-measure S on top of items 1-4 before it lands.
8. Out of this wave: idle-aware spawn routing (research: hybrid with the mark), #5910 (redesign, multi-L3 host).
Also: the original T form (X5) is unsafe to ship: offload-burst-j p99 at 2 workers 2.7 us -> 3.58 ms.
