# Mythos seat: question the premises (#5634 and #5910, phase 1)

Lens: what is actually slow in the owner's workloads, whether the 100 us contract and the accepted limits are the right frame, designs that make several of the five mechanisms unnecessary, and whole-system effects.

## Corrections after the campaign (sign-off round)

Two statements below are wrong, and the campaign (`/workspace/review/port2/RESULTS.md`, `LOOM.md`, `cand/ARMS.md`) shows it. The text is left as written.

- **`patches/PDB.patch` loses a wake.** It gates the park's global branch with `has_work(1)`. Loom found the schedule (`LOOM.md`, "The lost wake on the park's global branch"): the worker does not take the global runnable at once, and a catch-up callback can wait for it while a spare worker sleeps. D must gate only `end_search`. The park's global branch keeps its unconditional `kick()`. `patches/PD.patch` (D on #5634) does not touch that branch.
- **S as I built it (`patches/PS.patch`) regresses timer lateness at 10 us polls**, and my own table in section 2.4 shows it (0.29 to 0.49 ms). I described it as "no change when 64 polls take less than 500 us", which does not cover that row. The cause is a phase lock of a periodic sleeper to the 500 us pass period. The deadline cap (X7b) fixes it.

## 0. Result in short

1. **Two cadences count picks, not time, and they dominate every latency the PR talks about.** A busy worker looks at the global queue every 31 picks and services its ring and timers every 64 polls. Under the PR's own contract (100 us per poll) that is 3.1 ms and 6.4 ms, against the 100 us that a lone runnable can wait. I measured a 1 ms sleep arriving 5.3 ms late on the base with 100 us polls (section 2.4), and the foreign17 numbers of the PR are reproduced by a model with nothing in it but that cadence (section 2.3).
2. **The busy share (c) treats a symptom.** It lowers the number of global visits a burst needs (11 to 5 at 8 workers) and leaves the time between visits at 31 polls. It does nothing for a single foreign wake and nothing when each worker holds one long-poll task (replica: identical to the base in both). A countdown scaled by time (alternative T, 27 added lines in `Shift`, no protocol change) gave 6 times the PR's throughput on foreign17 at 8 workers and 10 times on single arrivals in the replica, and equals the PR at 10 us polls.
3. **The spawn benchmark is a regime where one worker beats eight.** In my replica of `spawn` one worker ran 1.34 us per task in wall and CPU time. Eight workers ran 2.6 us wall and 9.5 us CPU on the base, 2.4 and 6.7 with #5634. The first child's wait is the spawner's own next 16 spawns, which cost 0.8 us each alone and 2.6 us each while the children run elsewhere. The owner's table has the same sign: main is faster at 4 workers than at 8.
4. **Ablation of #5634 in the replica:** (a) gives the first-poll p99 (46 to 9 us), (d) gives the CPU (minus 23 to 25 % per task, at about plus 3 % wall), (c) gives foreign17, and (b) changes nothing I can see (plus or minus 3 %, both signs).
5. **The mark (a) is the right mechanism for a single spawn, and I withdraw my own replacement for it.** Sending a lone spawn to the global queue quietly (Q) matched (a) on bursts, but cost 4 % on spawn-then-await with one spawner and 13 to 28 % when every worker spawns and awaits at once. (a) has one weakness: under load the marked spawn is served last, because workers drain the global queue before they search. With 20 to 100 us children the first child waited 22 to 32 us with #5634 against 6 to 7 us when the second spawn sends the first along (A+, 16 lines on top of #5634, no cost on spawn-then-await).
6. **The gate (d) should cover every last return** (D). Its proof never uses `took_last`. D on #5634 measured the same as #5634, and D alone on the base took 16 to 20 % of the CPU per task off spawn17.
7. **#5910 cannot be judged on this host.** Its own evidence shows no gain on real workloads and one regression. I would hold it until a two-domain timing round that includes unpinned placement, and gate it on the domains the process may actually use.

Ranking (section 7): T > S > D > (a) with A+ > (c) > (b); (e) unranked.

Everything below says which class of evidence it rests on:

- **[code]**: read in the source at the named revision.
- **[model]**: a discrete-event model, `model/globalq_sim.py`.
- **[replica]**: my benchmark (`bench/main.rs`) on builds of the base, of each #5634 commit and of prototypes. Counts are clock-free. Wall and CPU figures are *indicative*: CPUs 20-31 shared with other builds, nice 10, five interleaved repetitions, medians. They are not a timing round. Variants that do not differ in the code a case exercises agree within 1 to 2 % (for example five variants on foreign17 at 8 workers: 4,128 to 4,150 tasks/s), so the large ratios are safe and anything under 5 % is not.
- **[owner]**: numbers from the two PR descriptions.

Base for the replica: 4b4a74e807 (the stack revision the first port sits on) and its port commits 288debc20c (a), ec238eb2fa (a+b), f0a379eb65 (a+b+c), 2771b84e5c (all of #5634). Placement, pick, take, steal and idle code there is the code I read at fd7d2b62b2. Nothing here ran Loom or Miri, and the prototypes do not adapt docs or tests.

## 1. What the replica reproduces

| Metric | Owner, main to PR (9950X3D) | Replica, base to #5634 (Graviton4) |
| --- | --- | --- |
| spawn, 8 workers, first-poll p99 | 8.75 to 1.77 us (0.20) | 46.8 to 9.9 us (0.21) |
| spawn, 8 workers, throughput | 1.17x | 1.11x |
| spawn, 8 workers, CPU per task | 0.875 | 0.69 |
| skewed, 8 workers, short-task p99 | 8.43 to 1.94 us (0.23) | 38.0 to 10.0 us (0.26) |
| foreign17, 8 workers, throughput | 3.79k to 6.76k/s (1.79x) | 4.14k to 6.03k/s (1.45x) |
| foreign17, 8 workers, recipient p99 | 4.63 to 2.86 ms (0.62) | 5.34 to 3.10 ms (0.58) |
| foreign17, 4 workers, throughput | 3.38k to 4.92k/s (1.45x) | 3.38k to 5.08k/s (1.51x) |
| foreign1, 8 workers, throughput | 0.96 (noisy) | 1.00 |

The absolute times differ (a spawn costs about five times more here), the ratios do not. That is why I trust the replica for the ablation and for the alternatives.

## 2. First principles: where the time goes

### 2.1 Unit costs on this host

- A futex wake that wakes a worker: 1.8 to 2.5 us inside the syscall for the waker (interposer, every run of this round), and 3.5 to 5.2 us until the woken thread runs (earlier round, `/workspace/perf/opt2/mythos/REPORT.md`).
- A wake of a worker that is still spinning costs no syscall, only the idle-bit exchange and the word update.
- A fence: 4 ns (earlier round).
- A spawn and join of a trivial task on one worker: 1.34 us.

### 2.2 A spawned task's first poll [replica]

`Pool::place` keeps a spawn in the spawner's run queue only when that queue is empty and sends every other spawn to the global queue with a wake (fd7d2b62b2 `sched/pool.rs:376`, `:338-339`). A lone runnable is not stealable (`sched/queue.rs:447`) and kicks nobody (`sched/pool.rs:396`). So in a round of 17 spawns the first child waits for the 16 spawns that follow it. spawn17, trivial children, base:

| Workers | Wall per task | CPU per task | First-poll p99 | First child, mean wait | Futex wakes per round |
| --- | --- | --- | --- | --- | --- |
| 1 | 1,343 ns | 1,330 ns | 13.4 us | 12.9 us | 0 |
| 2 | 2,286 ns | 4,541 ns | 39.0 us | 36.9 us | 0.02 |
| 4 | 2,547 ns | 9,094 ns | 44.6 us | 41.5 us | 1.6 |
| 8 | 2,610 ns | 9,489 ns | 45.8 us | 42.4 us | 2.3 |
| 8, #5634 | 2,349 ns | 6,608 ns | 9.7 us | 5.4 us | 2.2 |

What this says:

- The first child's wait is 16 times the spawner's cost per spawn: 0.8 us alone, 2.6 us once the children run on other workers. The futex wakes account for about 4.4 us of the 42 (2.3 wakes at 1.9 us). The rest is the spawner slowed by sharing: the global lock and mirror, the task set, the completions that wake the parent from other cores.
- One worker is 1.75 to 1.95 times faster in wall time than eight and uses 5 to 7 times less CPU, with or without #5634. Parallelism is a net loss for these tasks. The scheduler cannot know a child's length at spawn time, but a benchmark whose best configuration is one worker is a weak base for mechanisms that move tasks faster.
- The owner's table has the same sign on main: 1.579 M/s at 4 workers, 1.490 M/s at 8. **Experiment E2 asks for the one- and two-worker rows on the owner's host.**

With children that do work, the picture changes, and here #5634 helps much less than its description suggests (first child of each round, 8 workers):

| Children | Base | #5634 | #5634 + A+ + D | Q stack |
| --- | --- | --- | --- | --- |
| 20 us: mean wait (rounds in which it moved) | 34.1 us (1.5 %) | 22.2 us (66 %) | 5.8 us (100 %) | 7.0 us (100 %) |
| 100 us: mean wait (rounds in which it moved) | 36.5 us (0 %) | 31.5 us (31 %) | 6.9 us (100 %) | 7.1 us (100 %) |

A worker with nothing queued takes from the global queue before it searches (`Shift::step`, `sched/pool.rs:560-567`), and the other 16 children are in the global queue. So the marked spawn is found only once the global queue is empty: it is served last, or by its spawner. The mark helps most when children are so short that workers run dry, which is where moving tasks pays least.

### 2.3 A burst on the global queue while every worker is busy [model, replica, owner]

A worker with local work takes from the global queue once per `interval` picks (31 by default, `sched/pool.rs:555-559`), and each take moves one more than an even split (`sched/queues.rs:166`). Recipient latency is therefore *visits needed* times *time between visits*. With 100 us polls a worker visits every 3.1 ms. A burst of 17 on 8 workers needs takes of 3, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, which is 11 visits, and with the busy share 4, 4, 4, 4, 1.

The model has only this in it (workers with self-requeueing tasks, the countdown, the share rule) and one fitted number, the producer's turnaround of 600 us per burst. It gives:

| Case | Workers | Owner main | Model main | Owner PR | Model PR |
| --- | --- | --- | --- | --- | --- |
| foreign17 (100 us) | 4 | 3.38k/s | 3.39k/s | 4.92k/s | 4.91k/s |
| foreign17 (100 us) | 8 | 3.79k/s | 3.67k/s | 6.76k/s | 7.95k/s |
| foreign17-p30 | 4 | 8.85k/s | 8.62k/s | 10.40k/s | 11.32k/s |
| foreign17-p30 | 8 | 9.16k/s | 10.09k/s | 16.74k/s | 14.91k/s |
| foreign17-p10 | 4 | 17.21k/s | 16.26k/s | 19.54k/s | 18.93k/s |
| foreign17-p10 | 8 | 17.02k/s | 17.25k/s | 19.62k/s | 22.27k/s |
| foreign17, recipient p99 | 8 | 4.63 ms | 4.19 ms | 2.86 ms | 1.88 ms |

Twelve throughputs within 3 to 18 % from one parameter. (foreign1 does not fit: 657 and 907/s against the model's 1.3k/s, so that harness has something the model lacks.) The whole foreign17 family is the cadence, and the busy share works on the smaller factor.

Replica, clock-free: recipient wait in spinner polls per worker (one poll is 100 us), then indicative throughput and p99.

| Case | Base | #5634 | T2 | T4 |
| --- | --- | --- | --- | --- |
| foreign17, 8 workers, 16 spinners: p50 / p99 polls waited | 24 / 53 | 12 / 31 | 2.0 / 6.9 | 2.2 / 4.5 |
| same: tasks/s, p99 | 4.14k, 5.3 ms | 6.03k, 3.1 ms | 28.7k, 0.70 ms | 36.2k, 0.48 ms |
| foreign17, 4 workers: tasks/s, p99 | 3.38k, 5.5 ms | 5.08k, 3.9 ms | 20.1k, 1.1 ms | 18.7k, 0.90 ms |
| foreign17, 8 workers, **8 spinners (one per worker)** | 4.15k, 5.2 ms | **4.15k, 5.2 ms** | 45.7k, 0.45 ms | 36.3k, 0.48 ms |
| foreign1, 8 workers (single arrivals) | 2.56k, 2.7 ms | **2.56k, 2.7 ms** | 27.0k, 0.11 ms | 25.7k, 0.11 ms |
| foreign17, 10 us spinners, 8 workers | 36.8k, 0.52 ms | 56.6k, 0.30 ms | 57.1k, 0.32 ms | 56.8k, 0.32 ms |
| 4 workers, 64 tasks of 10 us in all (16 per worker), burst 17 | 31.4k, 0.58 ms | 36.1k, 0.53 ms | not run | 20.0k, 0.90 ms |

Two predictions I made from the code before running them held: the busy share is inert when each worker has one long-poll task (it needs two queued, port `sched/queues.rs:185`) and inert for single arrivals. The last row is a regression of my own share rule and is discussed under T.

### 2.4 Timers and I/O behind compliant polls [replica, code]

Between two service passes a worker polls up to `BATCH_SIZE` = 64 tasks (`runtime.rs:291`, loop at `:1715-1748`). The 50 us slice applies only after a pass that left work behind (`:1713`). Lateness of a 1 ms sleep while every worker polls 100 us tasks:

| Pool | Base p50 / p99 | Prototype S p50 / p99 |
| --- | --- | --- |
| 1 worker, 2 spinners | 5.31 / 5.31 ms | 0.50 / 0.50 ms |
| 2 workers, 4 spinners | 3.01 / 5.31 ms | 0.50 / 0.50 ms |
| 4 workers, 8 spinners | 2.20 / 5.31 ms | 0.50 / 0.51 ms |
| 4 workers, 8 spinners of 10 us | 0.29 / 0.30 ms | 0.49 / 0.50 ms |

The same pass reaps completions, and with deferred task work the kernel posts them only when the worker enters, so I/O completions wait the same way. That part is inferred from the code, not measured: E6 has the loopback echo.

### 2.5 A cross-domain wake

Not measurable here: one L3. From the PR's own table the cost is about 0.85 us of CPU per spawned task under split placement (6.91 to 6.06 us) and 0.16 us per read. Real workloads showed no gain, p2p-lookup lost 15 % of CPU per frame, and a single-domain placement on a multi-domain host pays 1 to 2 %.

### 2.6 The contract's arithmetic

Worst waits behind polls of at most 100 us, on main and with #5634:

| What waits | Bound | With #5634 |
| --- | --- | --- |
| A woken lone runnable | 1 poll, 100 us | accepted limit |
| A spawned lone runnable, others parked | 1 poll, 100 us | accepted limit |
| A global runnable, every worker busy | 31 polls per worker, 3.1 ms | fewer visits for bursts, same interval |
| An I/O completion or a timer on a busy worker | 64 polls, 6.4 ms (a peer rescues a timer about 1 ms late, itself only at its own passes) | unchanged |

The two limits the PR accepts are the two smallest terms. The contract is a fine statement, but three things weaken it as a frame:

- The runtime's own cadences turn 100 us into 3 and 6 ms.
- The owner's cases break it (108 us, and 3 ms "leader bursts"), which says real actors do too.
- Nothing measures it. A contract with no counter of long polls cannot be followed.

A better frame: *the runtime bounds how long queued work waits behind compliant polls* (about 200 us for the global queue and 500 us for I/O and timers with T and S), and it counts the polls that are not compliant.

## 3. The problems, restated

| Mechanism | User-visible effect it targets | Where it shows | Do the owner's cases measure it? | Commonware workloads |
| --- | --- | --- | --- | --- |
| (a) mark | Time to first poll of a task spawned into an empty run queue | spawn, skewed: the first child of each round, 1 task in 17, which is exactly the p99 | Only as "beside its own 16 siblings' spawns". No case has one spawn followed by a long poll, which is the stated motivation | Rare. Steady state is wakes of long-lived actors. Spawns per block in marshal (`consensus/src/marshal/standard/deferred.rs:290`, `inline.rs:404`, `coding/marshaled.rs:376`), per connection in p2p (`p2p/src/authenticated/discovery/actors/peer/actor.rs:152`). composite-base is flat |
| (b) hand-over | CPU: a queue push and pop per steal | Nowhere isolated | No | None visible |
| (c) busy share | Recipient latency and throughput of a burst on the global queue under saturation | foreign17 family | Yes | Every foreign wake: `Strategy::spawn` completions (batch verification, `consensus/src/simplex/actors/batcher/verifier.rs:33`), dedicated and blocking tasks waking pool tasks. Mostly single arrivals, which (c) does not touch |
| (d) gated kick | CPU: a futex wake, a wakeup and a spin for nothing | CPU per op in spawn and skewed | Yes, mixed with (a) to (c) | Any pool with idle workers and steals |
| (e) domain wakes | CPU and throughput when a wake starts a worker in another L3 | Campaign cases under pinned alternating placement | For that placement only | AMD hosts with several L3 domains. No gain on the real cases, a loss on p2p-lookup |

## 4. The five mechanisms

### (a) Lone-spawn mark: keep, and fix its ordering (A+)

- **Benefit [replica]:** first-poll p99 46 to 9 us and 8 to 14 % less wall time per task on spawn17 at 4 and 8 workers. All of #5634's latency gain on spawn and skewed is this commit (table in 4.6).
- **Cost [code]:** the tail word grows to 64 bits with a mark bit (port `sched/queue.rs:240`), `claim_count` (`:358`), the store pop keeps one more condition (`:696`), and the queue gains the invariant that every tail store moves the position. About 60 production lines and their Loom models. Nothing on the hot path that I could measure: spawn-then-await is unchanged (1,317 against 1,319 ns).
- **Soundness [code]:** I checked the claim against the store pop. A thief can take a lone value on head h only from the tail word with position h+1 and the mark, each position is stored once, and the owner pops a marked lone value with an exchange. I found no hole. The 2^55 assumption is the existing one.
- **Why not my replacement:** Q (section 5) costs 4 % with one spawner and 13 to 28 % when every worker spawns and awaits, because it puts the pattern through the pool's one lock and gives the child to whoever looks first. The mark keeps the child on its spawner's cache line.
- **Its weakness [replica]:** under load the marked spawn is served last (section 2.2). **A+** fixes it inside the owner's design: when a spawn is refused because the run queue is not empty and that queue holds exactly one marked value, the owner pops it and sends it to the global queue ahead of the new one. A burst is then served in order and only a true single spawn stays local. 16 lines (`patches/AP.patch`), no cost on spawn-then-await (1,314 ns) or on eight concurrent spawners (421 against 414 ns).

### (b) Hand-over: drop unless a timing round shows more than 1 %

- **Benefit:** saves the push and pop of the oldest stolen runnable, a few tens of cycles per steal against roughly 20,000 cycles of CPU per task in the cases that steal. [replica] a+b against a: wall +2.7 % and CPU +0.7 % at 8 workers, minus 2.9 % and minus 3.4 % at 4, skewed within 2 %. No effect I can separate from noise.
- **Cost [code]:** a second place a runnable can be (`Shift.held`, port `sched/pool.rs:634`), a check on every pick (`:684`), `offer` before callbacks (`runtime.rs:1939`) and on unwind behind a new `catch_unwind` (`:1308-1317`), `Look::Stole`, an `Option` return through three layers. It is the largest protocol surface of the four for the smallest effect.
- A global take already hands its first runnable to the caller without queueing it (`sched/queues.rs:178-180`), so with A+ most first children arrive that way and (b) has even less to do.
- The PR's ping4 row (+0.6 % CPU, 11 of 12 pairs) is the kind of cost a per-pick check brings. I did not attribute it.

### (c) Busy share: replace with a time-scaled cadence (T)

- **Benefit [replica]:** 1.45 to 1.5 times on foreign17 at 100 us, 1.54 times at 10 us.
- **Limits [replica, model]:** inert for single arrivals and with one long-poll task per worker. With deep run queues of short tasks the extras wait behind the taker's own queue: the model's median recipient wait goes from 144 to 370 us with 64 tasks of 5 us per worker while p99 does not move. In my 4-worker case with 16 tasks of 10 us per worker it still helped (+15 %), so that harm is a model prediction, not a measurement.
- **The condition argues against itself:** extras queued behind two or more local runnables wait at least two polls there. Whether that beats leaving them depends on when another worker next looks, which is the interval, the thing (c) leaves alone.
- **Cost:** 15 lines, a constant and a threshold. Cheap to keep. But T removes its reason: at 100 us polls T is 6 times better, and at 10 us T equals it.

### (d) Gated last-return kick: simplify to "every last return is gated" (D)

- **Benefit [replica]:** the CPU of #5634. a+b+c to all four: 8,813 to 6,608 ns per task at 8 workers (minus 25 %), 8,759 to 6,679 at 4, skewed at 8 workers minus 17 %. Wall is 3 to 4 % worse in the same step, and futex wakes rise from 1.9 to 2.2 per round: fewer workers stay spinning, so more of them really sleep. The PR's table reports the package. The owner should know this commit trades a little throughput for the CPU.
- **Simplification [code]:** the argument for `kick_if` (port `sched/idle.rs:262-272`) covers every last return. A push that saw the count skipped its kick only for work a steal can take, and the check after the fence sees that work or the push sees the return. `took_last` only chooses between two wakes that both keep the duty. So `took_last` (`:552`, `:606`, `:680`), `is_drained` (`sched/queue.rs:417`) and the tuple return of `Queues::steal` (`sched/queues.rs:289`) can go: 3 lines added, 5 removed on top of #5634 (`patches/PD.patch`).
- **[replica]** D on #5634 against #5634: 2,362 against 2,403 ns wall and 6,628 against 6,741 ns CPU on spawn17 at 8 workers, the same on skewed. D alone on the base, also gating the park's global branch (`patches/PDB.patch`): CPU minus 20 % at 8 workers and minus 16 % at 4, wall plus 3 % and plus 6.5 %.
- **Risk:** fan-out ramp-up, which I did not run. The comment in the port says "more work tends to follow a backlog". With D a thief that leaves a lone runnable behind wakes nobody, and the next push that makes a backlog kicks for itself, which moves that futex wake from the thief to the producer.

### (e) Cache-domain wake preference: unsure, hold

- I could not measure it. What I can say from the code and the PR:
  - It is cheap and cannot lose a claim: it only chooses which idle bit to clear (port `sched/idle.rs:444`).
  - `Domains::new` uses the host's domain count (`sched/ccd.rs:56`), so a process confined to one domain of a multi-domain host (a cpuset, a container) pays the lookups for nothing. That is the PR's "one" placement and its 1 to 2 %. Counting only domains the thread's affinity mask intersects would turn the feature off there. `commonware_parallel` already has both pieces.
  - The benefit is shown for workers pinned to alternating domains. Unpinned workers probably land that way too (the kernel spreads new threads over domains and a woken thread keeps its previous CPU), but the PR has no unpinned row for this change.
  - Lowest-first is itself a locality policy: it packs work on low-numbered workers, whose ring waits absorb timers. Near-first weakens that, which is the p2p-lookup residual the PR reports.
  - Fewer wakes mean fewer cross-domain steals. A+ and D cut futex wakes per round by a third in the replica (2.25 to 1.52). Part of what (e) recovered in `spawn` may already be gone on the new base. That needs the two-domain host.
- **Alternative shape:** static homes. `commonware_parallel` already homes its groups by affinity (#5508). If pool workers were homed by index range, lowest-first would pack one domain first with no lookup on any wake path. It needs an opt-in, since it sets affinity.

### 4.6 Ablation table [replica]

spawn17 with trivial children, wall ns per task / CPU ns per task / first-poll p99, and foreign17 tasks/s:

| Build | spawn17, 8 workers | spawn17, 4 workers | skewed, 8 workers | foreign17, 8 workers |
| --- | --- | --- | --- | --- |
| base | 2,610 / 9,489 / 45.8 us | 2,547 / 9,094 / 44.6 us | 2,319 / 10,901 / 39.4 us | 4,130 |
| a | 2,238 / 8,759 / 8.5 us | 2,355 / 8,885 / 8.7 us | 2,234 / 10,995 / 8.6 us | 4,147 |
| a+b | 2,298 / 8,824 / 9.1 us | 2,287 / 8,582 / 8.9 us | 2,239 / 10,859 / 8.9 us | 4,145 |
| a+b+c | 2,282 / 8,813 / 8.9 us | 2,320 / 8,759 / 9.1 us | 2,204 / 10,812 / 8.4 us | 6,192 |
| a+b+c+d (#5634) | 2,349 / 6,608 / 9.7 us | 2,350 / 6,679 / 9.7 us | 2,334 / 8,985 / 9.6 us | 6,073 |
| #5634 + A+ + D | 2,409 / 6,650 / 7.8 us | 2,416 / 6,760 / 7.8 us | 2,376 / 9,003 / 7.9 us | as #5634 |
| Q + D + T4 on the base | 2,335 / 6,874 / 8.2 us | 2,253 / 6,671 / 7.9 us | 2,296 / 8,991 / 7.9 us | 36,210 |

(The last two rows come from a later run in which #5634 read 2,403 / 6,741 / 10.1 us.)

## 5. Alternatives

### T: scale the global countdown by time (replaces c)

- **Mechanism:** at each forced check `Shift` reads the clock once and sets the next countdown so that the next forced check follows about 200 us later, never rarer than the configured interval: shrink at once, grow at most twofold per check, never below 2 so the run queue keeps every other pick. The pick path gains nothing. `Shift` already owns the cadence. 27 added lines (`patches/PT2.patch`), no atomics, no protocol.
- **Effect on the owner's cases:** foreign17 at 100 us about 5 to 9 times the base and 4 to 6 times the PR, foreign17-p30 between, foreign17-p10 equal to the PR, foreign1 about 10 times (the PR: none). spawn, skewed, fan-out, ping4: nothing on the pick path. offload-burst: its resume is a foreign wake behind 3 ms polls, so T should cut the part of the 4.7 ms that is waiting for a global check. Unmeasured.
- **What I learned from three versions [replica]:**
  - A floor of 1 starves the run queue while the global queue has work, as an interval of 1 does: a lone child waited 133 us on average behind global children. Hence the floor of 2.
  - How much a paced worker takes matters. With T2 (even split) a worker in 108 us polls takes extras that then wait behind its next poll: skewed at 4 workers lost 9 % wall in one matrix and 24 % in another. With "a paced worker takes one" (T3, T4) that is gone, but a saturated pool of short polls drains a burst one runnable per visit: minus 36 % against the base on 4 workers with 16 tasks of 10 us each.
  - So the share rule is open. I would start the timing round from T2 plus the PR's own carve-out (a run queue holding at most one runnable takes one).
- **Root of the share problem:** an extra queued behind a long poll cannot be stolen if it ends up alone. That is the lone-runnable limit again. It exists on main at one visit per 31 picks and is why (c) has its carve-out.
- **Risks:** a clock read per forced check (one per 31 picks at worst). Lock traffic when polls are long and the global queue stays non-empty, bounded by one take per 200 us per worker.
- **Falsified by:** T2 not beating the busy share by at least 2 times on foreign17 at 100 us on the owner's host, or a regression beyond the A/A band on fan-out, global-transfer or ping4.

### S: scale the batch between service passes by time (new, outside both PRs)

- **Mechanism:** the drive loop times each batch and sets the next batch's size so that a batch lasts about 500 us, at most `BATCH_SIZE`. 13 added lines (`patches/PS.patch`), two clock reads per batch.
- **Effect:** timer lateness 5.3 ms to 0.5 ms under 100 us polls (section 2.4), and by the same pass I/O completions. No change when 64 polls take less than 500 us. It ran with Q, D and T4 in the full matrix without a visible cost.
- **Risks:** more service passes when polls are long (one per 500 us, negligible). Interplay with `BACKLOG_SLICE`, which it could subsume.
- **Falsified by:** a loopback echo under saturation not improving, or ping_pong, idle-conns or timer-heavy regressing.

### D: gate every last return (simplifies d)

Described under (d). Falsified by a fan-out or global-transfer regression, or by D differing from (d) beyond noise on spawn and skewed.

### A+: the second spawn sends the first along (improves a)

Described under (a). Combine with D: with A+ alone the lone steals that (d) gates disappear, the ungated kick returns, and CPU per task goes back up (8,005 against 6,741 ns). With D it is 6,650. One open point: skewed at 4 workers read 7 % slower in wall (2,481 against 2,318 ns) with A+ and D. Falsified by any cost on spawn-then-await, or by the first child not being served first with children of 20 us or more.

### Q: a lone spawn goes to the global queue without a wake (rejected by my own data)

- **Mechanism:** a spawn on a worker with nothing queued is pushed to the global queue, with a wake only if the queue already held work. The spawner is awake, takes from the global queue when its run queue is empty, and cannot park while the mirror is nonzero. No queue change. (b) is unnecessary because a take returns its first runnable. 27 added lines (`patches/PQ.patch`).
- **For:** equals the mark on trivial bursts (p99 7.7 to 8.3 us), serves the first child first (7 us with busy children).
- **Against [replica]:** spawn-then-await with one spawner plus 4.4 % (1,377 against 1,319 ns on the base). Every worker spawning and awaiting at once: 530 against 414 ns per task at 8 workers (plus 28 %), plus 23 % with 32 spawners, plus 20 % at 4 workers, plus 13 % at 2, and 6 to 88 % of children run on another worker. It also loses main's kick for "one spawn, then one wake".
- Kept in the report because it shows the first-child ordering and because A+ came out of it.

### L: place spawns like wakes (rejected)

Delete the placement special case (2 lines). Same p99 on trivial bursts (9.0 us) with the same CPU as (a), but the ramp-up is a chain of kicks: 15 % slower with 20 us children, 4 % with 100 us, and one child of every round stays behind its spawner.

### C: a private next slot and round-up steals (design only, not built)

A worker's first runnable goes in a non-atomic slot in its seat when a wake delivers it to a worker with nothing queued. Everything in the ring is public and a steal takes half rounded up. Spawns always go to the ring. This is the mark's policy expressed by placement:

- no mark and no store-pop special case in the queue,
- the hand-over's slot for free,
- no trapped extra after a take, which is T's open point,
- no atomics at all for a ping-pong hop.

Cost: every reader of "run queue empty" (placement, kick threshold, park assertion, snapshot, teardown) must count the slot. It is the larger change and should follow measurements, not precede them. Falsified by a regression on ping4, yield or self_wake, or by an invariant that will not stay local to the seat.

### Others, not ranked

- **Rescue of a woken lone runnable** (the first accepted limit): a thief that sees the same lone head twice, one spin apart, could take it. That needs every lone pop to be an exchange, which is the store-pop the owner added on purpose. Price it first (cycles per op on ping4 and self_wake with the store pop off).
- **Prefer spinning workers for wakes:** a wake of a worker that has not blocked yet costs no syscall. The idle set does not say which ones those are.
- **A counter of long polls** next to the contract.
- **Make spawn cheaper.** The first child's wait on main is 16 times the spawner's cost per spawn. That cost is context, supervision and metrics work, not queueing.

## 6. Experiments for the timing rounds

| ID | Hypothesis | Method |
| --- | --- | --- |
| E1 | (b) changes nothing beyond the A/A band; (d) carries the CPU, (a) the first-poll p99, (c) foreign17 | Per-commit builds of the new port (base, a, a+b, a+b+c, all) on the owner's cases and on `panel-bench`, paired blocks with an A/A control |
| E2 | `spawn` is fastest with one worker on main and on the PR | Owner's `spawn` and `panel-bench spawn17` at 1, 2, 4, 8 workers: throughput and CPU per op. If false on x86, finding 3 is specific to this host |
| E3 | With children of 20 us or more #5634 serves the first child last; A+ serves it first at no cost to spawn-then-await | `spawn17 W R 17 20000` and `100000`, `spawn17 W R 1`, `spawnmany 8 8` and `8 32`, skewed at 4 workers (my 7 %): #5634, + A+, + A+ + D |
| E4 | T beats the busy share by 2 times or more at 100 us, equals it at 10 us; the busy share is inert with one spinner per worker and for single arrivals | `foreign W B SPIN BURST SPINNERS` at 4 and 8 workers, spinners 8 and 16, 10/30/100 us, burst 1 and 17, plus deep run queues (16 and 64 tasks per worker of 5 and 10 us). Variants: base, c, T2, T2 + carve-out, T4, interval 8. Regressions: fan-out, global-transfer, ping4, yield, with instructions per op |
| E5 | D equals (d) on spawn and skewed and does not slow fan-out | #5634 against #5634 + D on spawn, skewed, fan-out, global-transfer, foreign_wake_64. Count wakes after which the woken worker parks again without a poll (a test counter) |
| E6 | S bounds timer and I/O lateness under saturation and costs nothing otherwise | `timerlat` at 1, 2, 4 workers and 10/30/100 us; a loopback echo p99 with saturated workers (to write); ping_pong, idle-conns, io-storm, timer-heavy |
| E7 | The lone store pop is worth keeping | ping4, self_wake and yield with the store pop disabled, cycles per op. This prices any rescue of woken lone runnables |
| E8 | #5910's cost on a single-domain placement disappears when it counts allowed domains; its benefit survives A+ and D | Cost side here: a synthetic two-domain map over CPUs 20-25 and 26-31 (a hook for the sysfs directory) for wakes per op, the share of claims that are near, CPU per op on spawn, skewed, fan-out, ping4. **Benefit side cannot be approximated on this host** (one L3): it needs a two-L3 machine, unpinned and pinned, with and without A+ and D |
| E9 | The chosen protocol changes are sound | Loom for D (the existing `kick_if` models without `took_last`) and for A+ (owner pop of a marked lone value racing a claim: one of them gets it). Not run in phase 1 |

## 7. Ranked recommendation

| Rank | Item | Verdict | Confidence | Why |
| --- | --- | --- | --- | --- |
| 1 | T, time-scaled global cadence | adopt in place of (c) | high on the effect, medium on the share rule | The root cause of the foreign17 family; model and replica agree; covers single arrivals, which is what offload results are; 27 lines in the owner of the cadence |
| 2 | S, time-scaled turn | adopt as a follow-up | high on the effect, medium on side effects | The largest latency term under the contract (5.3 ms measured), 13 lines. Outside both PRs |
| 3 | D, gate every last return | simplify (d) | medium-high | The only commit of #5634 that moves CPU; simpler than (d); same proof. Needs fan-out |
| 4 | (a), the mark, with A+ | keep | medium | Right for the single spawn and free on spawn-then-await; A+ makes bursts ordered. Its case for Commonware workloads is thin (spawns are rare, composite-base is flat) |
| 5 | (c), busy share | replace by T; keep only if T is declined | high that T dominates it | Symptom; inert in two common shapes |
| 6 | (b), hand-over | drop | medium-high | No measurable effect; the most protocol for the least |
| - | (e), domain wakes | unsure, hold | low | Unmeasurable here; own evidence is synthetic gain, real-workload loss |

If the owner wants the smallest change to what is already written: keep (a), (c) and (d) as they are, drop (b), make (d) unconditional, and take T as a separate PR that then removes (c).

## 8. Bugs and risks found

1. **(c) is inert** for single arrivals and with one long-poll task per worker [replica: identical to the base], and with deep run queues the model has it raising the median wait.
2. **(a) serves the marked spawn last under load** [replica: it moved in 31 to 66 % of rounds with 20 to 100 us children, waiting 22 to 32 us].
3. **(d) trades throughput for CPU** (about 3 % wall for 25 % CPU in spawn17). The PR's table reports only the package.
4. **(b)** adds an unwinding path and a per-pick check for no effect I could detect.
5. **(e)** uses the host's domain count rather than the process's allowed domains. Its benefit evidence is for pinned alternating placement only, it has a known real-workload regression, and it widens `commonware_parallel`'s ALPHA surface for a runtime-internal hint.
6. **The contract is not what bounds latency:** 31 picks and 64 polls do. Measured 5.3 ms of lateness on a 1 ms sleep with compliant polls.
7. **The contract has no telemetry.**
8. **Hazards in my own prototypes**, so nobody repeats them: T with a floor of 1 starves the run queue; T2's even split traps extras behind a long poll (skewed at 4 workers, 9 to 24 % wall); "a paced worker takes one" slows saturated short-poll pools by 36 %; Q costs 13 to 28 % under concurrent spawn-then-await; A+ without D gives back the CPU.
9. **A process error of mine, caught:** my first run of the third matrix used a stale binary for the base. A restored source tree had old mtimes and cargo did not rebuild. That run is kept as `results/run3-invalid-stale-B.*`, the build script now touches the crate, and every number above comes from runs before the error or after the fix.

## 9. Files

All under `/workspace/review/port2/panel/mythos/`:

- `bench/main.rs`: the cases (spawn17, skewed, foreign, spawnmany, timerlat). `mk.sh`, `proto-build.sh`, `proto.py`, `gen-patches.sh`: builds and prototypes. `run*.sh`, `summ.py`: the matrices.
- `patches/`: PT2, PT3, PT4 (T), PS (S), PD and PDB (D on #5634 and on the base), AP and APD (A+), PQ and PL (rejected), ALT, ALT3, ALT4, ALL4 (stacks). Against 4b4a74e807, or 2771b84e5c for PD, AP, APD.
- `bin/`: the binaries (B, A1 to A4, and one per prototype). Target directories are deleted; `mk.sh` rebuilds one in about 90 s.
- `results/run1` to `run5`, `many`, `many2`: raw lines and summaries. `model/`: the model, its outputs for four turnarounds and the extra scenarios.
- The interposer is `/workspace/perf/opt2/mythos/tools/sysc.so` from the earlier round.
