# Panel review (sonnet): what real Commonware workloads would see of #5634 and #5910

Lens: the real workloads. Everything below is from reading code (the working tree for consensus/p2p/broadcast/resolver/storage/stream/parallel; git show fd7d2b62b2 for the stack tip's sched/ docs; e7b8da2d8c for the owner's queue diff). No timing was done. Performance statements are either from the owner's tables (labelled "owner") or marked UNMEASURED.

## 1. What Commonware asks of the scheduler

### 1.1 Spawn sites: few, and mostly long-lived

Non-test spawn call sites (grep of .spawn(, spawn_cell!, Strategy::spawn before the first cfg(test)):

| Kind | Where | When / rate | Spawned from |
| --- | --- | --- | --- |
| Actor start (spawn_cell!) | simplex engine/batcher/voter/resolver (consensus/src/simplex/engine.rs:205), marshal actor (marshal/core/actor.rs:376), shards engine, aggregation, broadcast buffered/engine.rs:163, resolver p2p/engine.rs:144, collector, p2p router/tracker/spawner/listener/dialer/mux/codec | once at startup, 3 to 15 tasks | the root task (worker 0) |
| Per connection | p2p spawner/actor.rs:93 (peer task) which spawns sender and receiver (peer/actor.rs:152,196); listener.rs:235/299 (handshaker per inbound connection); dialer | connection setup, reconnect, churn. Startup or partition heal on an n-validator network: O(n) connections, a burst of 2n..3n tasks with 100 us to 1 ms handshake polls (X25519 + signatures inline) | a task (spawner, listener) |
| Per block | marshal marshaled.rs:376,546,638,924,1027, standard/{inline,deferred}.rs, application/build.rs:71,190 (context.spawn for prepare/verify/certify) | 1 to 3 per view per validator, i.e. 5 to 30 per second at 100 ms to 1 s views. Called synchronously from the voter's own poll (simplex/actors/voter/actor.rs:459,496,1262), so the spawn happens in the middle of a voter poll, the voter's run queue is usually empty, and the child is a lone runnable beside a busy owner | the voter task |
| Offload (Strategy::spawn) | p2p codec p2p/src/utils/codec.rs:260 (one job per received message), batcher verifier batcher/verifier.rs:33, shards engine.rs:947, marshal coding types.rs:284,333, qmdb/journal (journal/authenticated/tree.rs:652,675,1088, qmdb/any/batch/apply.rs:239, current/batch.rs:810, compact/batch.rs:36), storage/src/utils/detached.rs:26 | per message (codec) or per batch; the result is awaited by the actor, so the completion is a foreign wake from a Rayon thread | an actor task |
| Dedicated / blocking | qmdb index_build.rs:652,712, tree.rs:754, authenticated.rs:902,975 | rare, long | a task |

Conclusions:

- Spawns are rare. Steady-state code spawns about as often as a block arrives. No loop spawns 17 short tasks, awaits them and repeats (the owner's spawn and skewed shapes). The only burst spawns are startup, reconnect and handshake storms.
- The dominant scheduler event is a wake of a long-lived actor. Every hop of network receive, decode, router/mux, batcher, voter, application, broadcast is a channel send, 1 to 50 us each. A wake requeues on the waker's worker (Pool::place: Origin::Wake is always admitted, pool.rs:370-380 at fd7d2b62b2). #5634 deliberately leaves a lone woken runnable with its owner.
- The per-message Rayon offload (p2p codec) is the highest-rate cross-thread interaction: one foreign wake per received message, one at a time or in small batches, into a pool whose workers are mostly parked.
- The 100 us poll contract in the PR's new docs is not what the sibling crate does. parallel/src/policy.rs:100 SPAWN_INLINE_BUDGET_NS = 1 ms lets the adaptive strategy run a spawned job inline on the calling task, and policy.rs:97 SERIAL_SAMPLE_BUDGET_NS = 10 ms allows serial samples that long; Sequential (used by examples/dkg and log) is always inline. stream seals/opens AEAD inline in the sender/receiver tasks. Real polls of 100 us to 1 ms (more in a sample) occur by design.
- Examples and deployer use the tokio runtime (examples/*/main.rs). deployer has 2 spawn sites. The io_uring runtime is new; "real workload" here means the shape of the actors, not a measured deployment.
- Default iouring::Config worker count is 2 (runtime.rs, worker_threads: 2). The owner's tables use 4 and 8 workers. At 2 workers there is one possible thief, the search cap is workers/2 = 1, and much of the machinery degenerates.

### 1.2 Poll length, queue depth, latency-sensitive paths

- Typical poll 0.5 to 20 us (decode, mailbox forward, state step). Tails of 100 us to several ms: batch verification inline, proposal build, handshake, AEAD of MB-sized messages. UNMEASURED: no profile of a validator is in the tree (see E9).
- Typical run-queue depth per worker 0 to 2. A backlog of >= 2 arises in three places: (1) the router's Recipients::All loop (p2p/src/authenticated/router/actor.rs:63-72) sends to every connection inside one poll, waking up to n sender tasks on one worker; (2) a ring completion batch waking several receiver tasks; (3) startup/handshake bursts.
- Latency-sensitive: the view critical path (proposal receive, verify spawn, vote, certificate, next propose). Timeouts are seconds, so the quantity that matters is the sum of a dozen sub-100 us hops plus any stall behind a long poll. A 5 to 10 us first-poll gain for a spawned verify task (owner spawn p99 8.75 to 1.77 us) is below the noise of a 100 ms view; a 0.1 to 3 ms stall of the chain behind a long voter/batcher poll is not.
- Lone spawn beside a busy task occurs once or twice per view per validator (marshal verify/prepare/certify from the voter) and once per peer connection (the first of the sender/receiver pair is lone; the second finds the run queue non-empty and goes global, and that push wakes a worker).

## 2. What the owner's benchmarks represent

| Owner case | Shape | Real analogue | Mechanisms exercised | Verdict |
| --- | --- | --- | --- | --- |
| spawn (17 short, awaited, repeated) | closed-loop spawn burst, 4/8 workers | none in steady state; startup/reconnect only | global push + notify_global, busy share, steal, last-return kick | micro; throughput/CPU of the burst path |
| skewed (17 short + a 108 us spinner) | long poll beside a burst | handshake storm beside a long poll, weakly | same + lone steal of the first spawn | fair stress, burst too regular |
| foreign17 (thread spawns 17 while 16 tasks spin 100 us) | saturated pool, foreign spawns | no Commonware thread spawns tasks; nearest are Rayon completion wakes, one runnable at a time | global queue, busy share (all workers busy), hand-over | saturation stress; the big ratios (1.45 to 1.82x) are in a regime where every worker sits in a 100 us poll |
| foreign1 | one foreign spawn per burst | foreign wake after offload | global inject, kick | nearest to the codec stream; 0.958 (0.80 to 1.33) at 8: noise |
| fan-out (4096 trivial receivers) | one task wakes N, closed loop | router broadcast, N=16..1000, receivers do AEAD + ring send | overflow to global, steal half, kick, busy share | right shape, wrong scale and receiver work; flat (0.94 to 1.00) |
| offload-burst (Rayon hash jobs beside 3 ms polls) | foreign completion wakes while workers are in 3 ms polls | Strategy::spawn offload + long polls | foreign inject; woken lone behind long poll | resume p99 4.689 to 4.690 ms: the owner's own case shows the real limitation (woken or injected runnable behind a long poll) is untouched by #5634 |
| composite-base (16 peers, 1 ms RTT, CPU/view) | closed-loop synthetic validator, 8 workers | nearest to real | all, lightly | flat (1.007); CPU not latency; 8 workers not 2 |
| ping4 | I/O ping-pong CPU | per message I/O | none | regression guard |

What follows:

1. #5634's wins appear where every worker is busy with long polls or the benchmark is a closed-loop spawn burst (spawn, skewed, foreign17). The cases shaped like Commonware (fan-out, composite-base, offload-burst, ping4) are flat. Consistent with the real workloads sitting in a regime where the mechanisms rarely engage. That shows no harm, but the user-visible benefit to a Commonware node is unmeasured and possibly nil at default configuration.
2. No case is open-loop at low utilisation, which is what a validator is: idle most of the time, a burst of dependent hops per view. There the questions are how long a ready runnable waits behind a long poll while other workers are parked, and CPU plus futex wakes per message. Closed-loop throughput measures neither; wake counts are not reported at all.
3. The foreign-wake stream (one Rayon completion per message into a parked pool) has no paced owner case.
4. #5910 needs >= 2 LLC domains. The owner's multi-domain evidence is historical, x86_64, for a reference version, and its real-shaped cases (composite, offload, readmany, qmdb, split placement) show no gain, plus one residual regression (p2p-lookup 10.4 to 12.0 us per frame). deployer accepts any instance type; instances up to a single L3 (most small cloud types, Graviton per socket) have one domain, so the feature is off for them.

## 3. Mechanisms on real workloads

(a) Lone-spawn mark in the tail word, claims of a marked lone value.
- Benefit: a spawn made mid-way through a long owner poll can start on a searching worker. Real instance: marshal verify/prepare from the voter's poll; first of each peer's sender/receiver pair.
- Why it will often not fire: a lone spawn wakes no parked worker (owner's accepted limitation; Pool::enqueue kicks only at len >= STEALABLE). A thief exists only if a worker is already awake and searching or looks before parking. A validator at low load with 2 workers has the other worker parked, so the lone spawn waits behind the voter exactly as on main. The mark helps when the pool is busy with short tasks (skewed, spawn), the regime where a voter stall matters least.
- Cost: tail word becomes AtomicU64 with a mark bit; claim_count(); the owner pops a lone marked value with an exchange and an unmarked one with a store; first commit diff is queue.rs 718 lines (with tests), idle.rs 536, pool.rs 134. Loom: every steal/pop/overflow/republish interleaving gets a marked and unmarked variant (the Loom queue rounds lone down to bound it).
- Verdict: unsure, leaning replace. The idea (a new task is independent work, a continuation is not) is sound, but the mark puts a spawn-vs-wake heuristic into the lock-free ring protocol, the most expensive place to keep an invariant. See A1 and A3.

(b) Hand-over of the oldest stolen runnable.
- Benefit: saves one push into the thief's queue and one pop (a tail store and a head exchange) for one runnable per steal. Real exposure: steals in router broadcasts and completion bursts; gain is nanoseconds against a 2 to 5 us sender poll. UNMEASURED; the owner does not isolate it (commit 2 of 4).
- Cost: a new "held runnable" state in the drive loop with an obligation to offer it to the global queue before callbacks or unwind; shutdown and panic paths must preserve it. A held runnable is also invisible to other thieves while its poll runs.
- Verdict: drop unless an isolating A/B shows an effect; if kept, hide it inside the Shift owner.

(c) BUSY_SHARE = 4.
- Benefit: bursts in the global queue (foreign wakes from Rayon completion batches, overflow exports, spawn bursts) drain faster when workers hold local work and look at the global queue once per interval. Real: codec completion batches, fan-out overflow.
- Cost: a constant and a branch in the global take; no atomics, no protocol. Already restricted (run queue >= 2, interval > 1).
- Risk: moves runnables from the shared queue to a worker's local queue where they sit behind that worker's long poll unless stolen (stealable only if >= 2).
- Verdict: keep (cheapest, local, one owner). Justify 4 with a sweep (E4).

(d) Gated last-return kick.
- Benefit: removes a spurious futex wake and a search-and-repark cycle after a steal that emptied its victim. Real: each steal of a lone spawn; fewer wakes at low load. Owner: CPU/op 4.06 to 3.56 us (spawn, 8 workers).
- Cost: on the last-count return path (rare), after the fence, loads of the global mirror and every run queue's stealable hint; one more fence-pair argument (already written in idle.rs).
- Dependency: matters mainly because (a) exists; without lone steals, a steal of half of >= 2 leaves >= 1.
- Verdict: keep if (a) stays; drop otherwise. It lives in the Idle owner, the right place.

(e) Cache-domain wake preference.
- Benefit: on >= 2 LLC domains a wake picks an idle worker near the waker, so a stolen runnable's data stays in-domain. Real: foreign wakes from Rayon completions (parallel's spawn placement comments say a job's wakeup prefers its submitter's home group), spawn/fan-out kicks. UNMEASURED here (host has one domain, feature off).
- Cost: Idle grows to 64 bytes (from 32, PORT-FOLD.md), a relaxed publication per search start, a sched_getcpu per wake after an idle bit is seen, two new ALPHA public APIs in commonware_parallel (permanent surface for a heuristic), four runtime tests opt out, 1 to 2% on one-domain runs of multi-domain hosts (owner: read-d1 +28 ns, fan-out 0.979), and a residual p2p-lookup regression in split placement.
- Verdict: simplify or defer. (i) Pool-worker wakers need no sched_getcpu: use the domain they last published; only foreign threads (Rayon) need the syscall. (ii) Keep the detection internal, not ALPHA API, until a multi-domain win on a real-shaped workload exists. (iii) Require a two-domain measurement on a W3-shaped benchmark before merging.

## 4. Alternatives from first principles

A1. Spawn through the global queue when a worker is idle (no mark).
- Mechanism: in Pool::place, admit an Origin::Spawn locally only if the run queue is empty and the idle set is zero (one relaxed load of the word notify_global already reads). Otherwise inject: lock, push, fence, claim an idle worker. Spawns are 5 to 30/s per validator plus startup bursts, so a few us of mutex + futex per spawn is irrelevant. No mark, no claim change, no steal change; the thief arrives through a wake, not a search, so the gated kick is not needed for it.
- Effect: skewed/foreign17: the lone spawn goes global like the other 16 (already global), so about the same; spawn: the first of each burst pays a push and wake when idle bits are set (small throughput loss at 8 workers, none when saturated); offload-burst, composite, fan-out flat. Real low load: the verify task starts on a woken worker after a futex latency (about 20 to 60 us, UNMEASURED) instead of after the voter's poll; a gain only when the poll is longer than that, a cost (a wake and a cache migration of marshal state) when shorter.
- Risk: wake storms at startup, a futex per spawn. Mitigation: stay local when nobody is idle.
- Falsified by: W1 showing a p50 regression at L = 5 us with no p99 gain at 100 us to 3 ms; or spawn_join_1 regressing > ~10% with no W1 gain.

A2. Stalled-owner detection by poll counter; thief may take any lone.
- Mechanism: a worker already counts or can store one relaxed value per poll (UNVERIFIED whether Local/Shift has it; a store, no clock read). A worker in its pre-park spin (spinner.rs) samples each victim's (counter, queue length) twice over ~20 to 50 us; unchanged counter plus nonempty queue means the owner is stalled in one poll, so a lone runnable, spawned or woken, may be claimed. This covers the woken-lone case that offload-burst's 4.69 ms resume shows.
- Cost: the owner's lone pop must be arbitrated with a possible lone claim, i.e. an exchange instead of a store for lone pops, which is the most common event in a wake pipeline and what the mark avoids. Needs a thief-visible "want lone" flag in the head word so the owner pays only then. Latency tax of one window.
- Falsified by: an owner pop microbench showing > 1 ns/pop; or W1 in the parked-pool regime (no spinning thief exists, so nothing is stolen).

A3. Next slot outside the ring with defined stealability.
- Mechanism: the newest spawned runnable goes into a per-worker AtomicPtr slot, polled first by the owner. A thief may swap it out only after a stalled-owner signal (A2's poll counter) or when the slot was set during a poll that has not returned. The ring protocol (queue.rs) stays as on main: no mark, no lone-claim logic. The lone-spawn semantic lives in one small owner, the slot.
- Effect: same as (a) on spawn/skewed/foreign17; ring stays half-rounded-down; wakes unchanged.
- Cost: an RMW per slot pick (about the marked-pop exchange), a fairness rule (poll the slot at most once per K picks so ring entries do not starve), drain at shutdown and panic. Far smaller protocol than the tail mark.
- Falsified by: a Loom model showing the slot needs the same retries as the mark; the spawn micro regressing.

A4. Ceil stealing everywhere (steal ceil(n/2)).
- The owner's branch name (iouring-ceil-stealing) says this was the first attempt. Effect: lone spawned and lone woken runnables move; maximal win on skewed/foreign17. In pipelines (depth 0 to 2) it ping-pongs a hot continuation between cores and wakes workers for 5 us tasks. Simplest code, UNMEASURED cache/CPU cost. Falsified by composite/ping4 CPU/op rising > 2% or W1/W3 latency rising.

A5. Domain from the waker's own publication, or none.
- Pool-worker wakers use the domain they last published (no sched_getcpu); only foreign wakers call it. Or drop the preference and pin Rayon groups and runtime workers by domain at start (affinity policy the owner declined). Same locality for pool-originated wakes with one fewer syscall; removes the lazy near-lookup state machine for pool wakers. Falsified by a two-domain run where migrated workers make the published value too stale, or where Rayon-originated wakes dominate.

A6. Cooperative checkpoints in the known long polls (outside the runtime).
- The runtime already offers reschedule(). Insert a budget check in certificate verification, handshake, large-frame AEAD and Sequential fallbacks. Bounds the stall for everything behind the poll, woken or spawned, lone or not, with no protocol. Cost about a requeue per ~100 us (~0.5 to 1%), per-site changes in consensus/p2p/stream. The only option that fixes the woken-lone case.

## 5. Bugs and risks

- The 100 us contract in the PR's docs conflicts with commonware_parallel's own budgets (policy.rs:97,100) and with Sequential. Docs should say what the runtime does for longer polls rather than only prescribing offload.
- #5634 states a spawned lone runnable wakes no parked worker. At low load and 2 workers (the default) the lone-spawn mechanism has no thief; its benefit is conditional on workers already searching, and the owner's tables measure only that case.
- Benchmarks run 4 and 8 workers; default is 2. The search cap (workers/2), kick rule (len >= STEALABLE) and half-rounded steals behave differently with one thief; no owner case runs at 2.
- No owner case reports futex wakes or context switches per op, though (a), (d), (e) are wake-policy changes. ru_nvcsw/ru_nivcsw are software counters (allowed outside perf counters) and would add the missing column.
- #5910 adds permanent ALPHA API to commonware_parallel for a heuristic whose real-shaped evidence is no gain plus one regression, on x86, for a different code base.
- foreign1 (the real analogue of a foreign lone wake) is 0.958 with range 0.80 to 1.33 at 8 workers: unresolved noise.

## 6. Proposed benchmark workloads for /workspace/perf/pressure

All three are open-loop (paced) and report latency percentiles, CPU per op and ru_nvcsw+ru_nivcsw per op. Run at workers = 2 and 4, plus 8 for comparison with the owner's tables. Each is one new case in scheduler.rs using config(workers), iouring::Runner, Spawner, Clock; foreign threads are std::thread; busy work is a calibrated spin on Instant.

W1 sparse-lone: the lone spawn and lone wake beside a long poll, at low load.
- A "voter" task wakes on a 1 ms paced timer, polls L us (L in 5, 50, 200, 1000, 3000), and inside each poll spawns one child ("verify") that records spawn to first poll, does 2 short awaits, finishes. Variant B: the voter also wakes one lone sibling parked on a oneshot and the sibling records wake to poll. Background regimes: P pool otherwise idle (parked); Q W-1 tasks doing 5 us polls at 10 kHz (searchers exist); S saturated (W tasks spin 100 us).
- Metrics: p50/p99/max child first-poll and sibling wake latency per L and regime; CPU and context switches per round.
- Decides (a) vs A1/A3 vs main. Expected (UNMEASURED): in P #5634 equals main (no thief); A1 gains for L >= ~50 us; in Q and S #5634 gains for spawn and not for wakes. Connects the owner's lone-spawn claim to the voter to marshal-verify pattern.

W2 broadcast-n: router fan-out with realistic n and receiver work, paced.
- N in 16, 128, 1024 sender tasks parked on mailboxes (oneshot or mpsc), each with a real loopback socket (a socketpair per 16 senders bounds fds). A router task, once per paced view (5 ms, jittered), loops send to all N mailboxes in one poll; each sender does 2 to 5 us of work (AEAD stand-in) and one write; a collector times router-first-send to last-completion. A "voter" task does a 100 us poll right after the broadcast; its start delay is measured separately.
- Metrics: broadcast completion p50/p99, per-sender wake to first poll p99, CPU per broadcast, context switches, voter start delay.
- Decides (b), (c), steal rounding and overflow: N=1024 exceeds half a run queue (CAPACITY 256) and exercises overflow/global; N=16/128 exercise half-steals only. Replaces fan-out's 4096 trivial receivers as the decision case.

W3 codec-stream: per-message foreign completions into an actor.
- A "network" foreign thread feeds a receiver actor at R msgs/s (2k, 20k, 100k; Poisson). The actor has the codec's select_loop shape: for each message it submits a job to K std threads (K = 1, 2, 4; an MPMC channel standing in for Rayon) that spin J us (1, 10, 100) and complete a futures oneshot; the actor holds the pending completions as FuturesUnordered (as codec.rs's Pool::next_completed does) and forwards each result to a "consumer" actor over a channel, timing arrival to consumer poll. Optional "busy" task polling 200 us every 2 ms to model batcher/voter.
- Metrics: arrival to consumer p50/p99/p999, CPU per message, context switches per message, achieved rate.
- Decides the foreign-wake path cost (global push + fence + claim + futex), (c) on completion batches, (d) (many wakes, few steals), (e) with the multi-domain emulation in E7, and whether wake placement near the consumer matters at all. The parked-pool floor (futex latency) is also visible; no mechanism in either PR changes it.

(Optional W0: make composite-base open-loop with a latency metric at workers = 2 and 4. Cheapest path to the closest model of a validator.)

## 7. Experiments

E1 (a): W1 across P/Q/S at 2, 4, 8 workers for main-at-stack-tip, +#5634 port, +A1 prototype. Hypothesis: #5634 equals main in P and gains only in Q/S; A1 gains in P for L >= 50 us with no regression at L = 5 us.
E2 (b): #5634 with hand-over disabled (one-line patch); spawn, fan-out, W2 at 4 and 8. Hypothesis: no difference above run-to-run spread, then drop.
E3 (d): gating off; count ru_nvcsw. Hypothesis: gating cuts context switches per spawn round and CPU/op as the owner shows, and does nothing without lone steals (spawn with (a) off).
E4 (c): BUSY_SHARE in 1, 2, 4, 8 on foreign17, spawn, W2, W3 at 2/4/8 workers. Hypothesis: 2 and 4 within noise on W2/W3, gain only on foreign17.
E5: owner's skewed, spawn, foreign1 at workers = 2. Hypothesis: lone-spawn gains vanish or shrink (one thief, cap 1).
E6: A3 next slot on the stack tip vs (a): W1, spawn, skewed, foreign17, ping4 CPU/op. Hypothesis: equal gains, no ring-protocol change, owner pop cost +/- 1 ns.
E7: multi-domain approximation. The host has one L3 (36 MiB), so the benefit cannot be measured. (i) Measure a core-to-core cache-line ping-pong latency matrix over the 32 CPUs; if it has structure (clusters with markedly lower latency), pin workers with taskset into two clusters as proxy domains and drive ccd::Domains through a test-only override (UNVERIFIED that a hook exists), then run W3 and spawn. If the matrix is flat the proxy is invalid. (ii) Either way, fake two domains and measure the overhead (lookup, 64-byte Idle) on spawn, yield, ping4, fan-out, W3 and report "overhead only, benefit unmeasured". Real validation needs a dual-CCD or two-socket host.
E8: add ru_nvcsw/ru_nivcsw to every pressure case (software counters); use perf trace -s for futex counts only in separate non-timing runs.
E9: profile a real validator-shaped run (consensus simulation with 16 to 64 peers on iouring::Runner) for poll-duration histograms per task label and run-queue depth at push, to replace the estimates in 1.2. This is the evidence the whole panel lacks.

## 8. Ranking and confidence

1. Keep (c) busy share and (d) gated kick if lone steals stay; both are local and cheap and live in the Shift/Idle owners. Confidence medium-high for (c), medium for (d).
2. Replace (a) with a simpler lone-spawn policy after W1/E1/E6: first candidate A1 (global + wake when a worker is idle), second A3 (next slot). Do not merge the tail-word mark before showing that, at 2 workers and low load, it changes anything on a Commonware-shaped case. Confidence medium; the structural argument (no thief at low load) is strong but UNMEASURED.
3. Drop (b) hand-over unless E2 shows a gain. Confidence medium (expected gain is nanoseconds per steal).
4. Defer or simplify (e): not mergeable as public ALPHA API on current evidence; keep as an internal, domain-from-publication variant (A5) after a two-domain W3 run shows a benefit. Confidence medium-low (nothing measurable here).
5. Independently: fix the poll-length contract mismatch (adaptive 1 ms inline, 10 ms serial samples) and consider A6 checkpoints in the known long polls; that is the only change that addresses the woken lone runnable behind a long poll, which both PRs leave unchanged.
