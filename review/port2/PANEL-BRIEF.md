# First-principles panel on #5634 and #5910 (phase 1: study and design)

## What the owner asked
The owner (André, commonwarexyz/monorepo, runtime/src/iouring) has two scheduler feature PRs that will be rebased onto the refactoring stack that is about to merge:
- #5634 "[runtime/iouring] let lone spawns move and take larger global shares on busy workers" (4 commits), branch andre/iouring-ceil-stealing, 7f59b5fd80 (on an older main).
- #5910 "[runtime/iouring, parallel] wake an idle worker in the caller's cache domain" (1 commit), branch andre/iouring-cache-domain-wakes, 0a24e8de14, on top of #5634.
Their descriptions, with the owner's benchmark tables, are in /workspace/review/port2/pr5634.md and pr5910.md. Read them first.

The owner's words: "think from first principles about what's being done, it's possible there are completely different solutions to get the same or even better improvements. You are free to experiment, benchmark, research, brainstorm as much as needed." The design goal of the codebase is simplicity through compartmentalization: one owner per invariant behind a narrow API, not fewer lines.

## Code to read (git -C /workspace show <rev>:<path>; never touch jj, bookmarks, branches or /workspace's working copy)
- main today: 00034c7de7 (runtime/src/iouring, flat layout before the stack).
- The refactoring stack's tip (merging now): fd7d2b62b2. Layout: runtime/src/iouring/{runtime.rs, operation.rs, mod.rs}, engine/ (driver, request, waiter, park, mailbox, deferred, sys, sockaddr), sched/ (pool.rs: Pool, place, Shift; queues.rs: Global, Queues, steal; queue.rs: the run queue; idle.rs: Idle, kick, claim, fences; task.rs, tasks.rs, local.rs, timers.rs). Module docs in engine/mod.rs and sched/mod.rs give the overview.
- The owner's original feature commits: git log 7f59b5fd80 -4 and 0a24e8de14 -1 (on old main b68aeccec9 + history).
- The same five commits already ported onto an earlier revision of the stack: 288debc20c, ec238eb2fa, f0a379eb65, 2771b84e5c, 4c21e930d2 (parent 4b4a74e807). Notes on that port: /workspace/review/deep/opus/PORT-FOLD.md. A port onto fd7d2b62b2 is being made now by another agent; its commits will be announced to you when ready (phase 2 reviews them).
- commonware_parallel's topology detection (#5508) that #5910 reuses: parallel/src in the same revisions.

## Machine (single host; no other machines are attached)
AWS Graviton4 (Neoverse-V2), 32 cores, no SMT, one NUMA node, ONE L3 (36 MiB). So #5910's benefit (two or more last-level cache domains) cannot be measured directly here; on this host its detection sees one domain and the feature is off. Native io_uring and futex2 work. perf works per process (paranoid=1): see /workspace/perf/opt2/CONVENTIONS.md "Machine" for what counts and what does not, and never time under hardware counters (they inflate context switches ~10x).
Benchmark harness from earlier rounds: /workspace/perf (REPRODUCE.md, REPORT.md, measure.py --list, micro/ = owner microbenchmarks on the public API, pressure/ = scheduler, network and storage pressure workloads incl. fan-out). The owner's #5634 cases (spawn, skewed, foreign17, fan-out, offload-burst, composite-base) are not all in it; find their source if you need them (owner branches, e.g. andre/iouring-runtime-v7, or the PR's commits).

## Phase 1 rules
- Study, research and design. No wall-clock timing now: the machine is compiling the port's gates. Timing happens later in scheduled, serialized rounds.
- You may build scratch copies for reading disassembly, instruction counts or quick unit tests: git archive into /workspace/review/port2/panel/<you>/, a fresh target dir there (unset RUSTC_WRAPPER; PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup), taskset -c 20-31, nice -n 10, cargo -j 4. Delete target dirs you no longer need (disk is shared).
- Verify every claim against the code; label unmeasured gains as unmeasured; give file:line evidence.

## What to deliver (your lens is in your task; cover all five points anyway)
1. The problems, restated precisely: which user-visible effect each mechanism targets (latency, throughput, CPU, wakes), in which workloads, and whether the owner's benchmarks measure that effect. Which Commonware workloads (consensus, p2p, storage, broadcast) would see it.
2. Each mechanism judged on its own: (a) lone-spawn mark in the run queue's tail word and claims of a marked lone value; (b) hand-over of the oldest stolen runnable to the thief (held runnable, offered to the global queue before callbacks or unwind); (c) busy share (BUSY_SHARE = 4) for global takes on busy workers; (d) gated last-return kick (check queues after the fence, wake only if work is found); (e) cache-domain wake preference (ccd::Domains, lazy sched_getcpu, ALPHA exports from parallel). For each: benefit, cost (hot-path atomics/fences/branches, protocol surface, proof and Loom burden, code), and verdict: keep, simplify, replace, or drop.
3. Alternatives from first principles. Do not stop at tuning the existing mechanisms: say whether a different design gets the same or better results more simply (examples, not limits: a next/LIFO slot with defined stealability, placing spawns differently when the owner is busy, detecting a long poll and letting thieves act on it, different wake policies on spawn, round-up steals, domain-local idle sets or queues). For each: mechanism, expected effect on each owner benchmark, cost, risks, and what would falsify it.
4. Experiments: concrete hypotheses with the benchmark cases, prototypes and measurements that would decide between the owner's mechanisms and the alternatives on this machine (and how to approximate the multi-domain case, or say it cannot be).
5. A ranked recommendation, with confidence.

Write your report to /workspace/review/port2/panel/<you>/REPORT.md and return the structured result.

