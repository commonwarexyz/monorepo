# Panel phase 1 (opus): owners and code shape of #5634 / #5910

Lens: how each mechanism fits the owners of the stack at fd7d2b62b2 (Pool::place, Shift, Queues/Global, the run queue, Idle/Searcher) and what it costs in code shape. I compare the owner's port on the earlier stack revision (288debc20c..4c21e930d2, parent 4b4a74e807) with the simplest version of each idea on the current stack, and with alternatives. No wall-clock timing was run (phase 1 rule). No build was needed: every claim below comes from reading the code and is cited at file:line. "Port" means the tree at 4c21e930d2 and "cur" means fd7d2b62b2. Effects I did not measure are labelled unmeasured or inferred.

## 0. Current stack vs. the earlier revision

Below the docs, the sched code the five commits touch is the same on cur as on 4b4a74e807. A diff of the non-test parts of idle.rs, pool.rs, queue.rs and queues.rs between the two shows only rewrapped docs, the rename sleep -> timers, and two relaxed size assertions. So a mechanical port is enough, and none of the mechanisms becomes cheaper or more expensive because of the stack. Two details still matter:
- cur idle.rs:194 already asserts `size_of::<Idle>() <= 128`. #5910 doubles Idle to 64 B (88 B in tests), and that still passes. So the port's exact `== if cfg!(test) {88} else {64}` assertion (port idle.rs:226) should not come back.
- cur pool.rs:376-380 already passes `Origin` into `Pool::place`, and task.rs:1019-1048 is the only delivery path. So (a)'s change to place is a two-arm match (port pool.rs:451-453).

## 1. Problems restated

| Mechanism | User-visible effect targeted | Where it shows | Do the owner's benchmarks measure it? | Commonware exposure (inferred) |
|---|---|---|---|---|
| (a) lone-spawn mark | Latency of the first child a running task spawns. On main it sits alone and unstealable in the spawner's run queue until the spawner's poll ends (cur queue.rs:447-450 claims `available / 2`, and pool.rs:396 kicks only at len >= 2). Its spawns 2..n go global (pool.rs:376). | spawn (first-poll p99 8.75 -> 1.77 us at 8 workers), skewed | Yes: first-poll and short-task p99 | p2p and resolver tasks that spawn per peer or request and join them, storage join_all of spawned syncs. It does not apply to foreign spawns (task.rs:1028-1035 sends those global). |
| (b) hand-over | CPU per steal, a thief's ordering against a forced global pick, and re-steal of the oldest runnable | none on its own | No per-commit numbers (messages of d3ca936027 and ec238eb2fa) | Any steal-heavy load. The saving is a few ns per steal (inferred). |
| (c) BUSY_SHARE | How long a global burst waits while every worker has local work. A busy worker takes `len/W + 1` once per interval (cur queues.rs:166), and with 100 us polls the interval of 31 is about 3.1 ms. | foreign17 family (1.45x to 1.82x throughput, recipient p99 4.6 -> 2.9 ms) | Yes. Model check: at 8 workers a burst of 17 drains in 5 takes instead of 11. At 4 workers it drains in 4 instead of 6, because `17/4+1 = 5 > 4` leaves the first two takes unchanged, which matches the 1.45x (inferred). | Rayon completions and dedicated-thread wakes reaching the global queue under load (offload, QMDB merkleization callbacks, crypto verification) |
| (d) gated last return | CPU. A lone steal is followed by an empty wake: the last count return kicks, the woken worker searches, finds nothing and parks. | spawn CPU/op (4.06 -> 3.56 us at 8 workers, shared with (a) and (b)) | Indirectly, through CPU/op | Same loads as (a). (d) is the cost compensation of (a): a steal of floor(n/2) from n >= 2 leaves the victim at least 1, so without lone steals `took_last` is almost never set. |
| (e) cache-domain wake | Cross-L3 wakes on multi-CCD hosts | spawn split +31%, skewed split +13% (historical, x86, own parser) | Not on this host: one L3, where the feature stays off (port ccd.rs Domains::new returns no masks) | Validators on EPYC or Ryzen hosts with two or more CCDs. The owner's 9950X3D has two CCDs, so split runs are possible there. |

## 2. Mechanisms, owner by owner

### (a) Lone-spawn mark: keep (simplify doc and guard)

Fit: right owner. The invariant ("a claim takes a lone value only if marked, and the owner's store-pop is safe only for an unmarked lone value") lives entirely in queue.rs. Pool::place only chooses `push_marked` (port pool.rs:477), and Queues and Idle change only in docs. A claim learns the mark from the tail it loads anyway (port queue.rs:240 `MARKED`, 358 `claim_count`, 696 pop condition), so the hot path gains no new atomic. The tail grows from AtomicU32 to AtomicU64 beside an AtomicU64 head, which is free on 64-bit targets and adds no new platform requirement.

Cost: about 50 code lines, 170 doc lines and about 1,800 test lines (counted by commit and file, tests separately). The new proof obligations are the pop-store argument in port queue.rs:652-661 and the rule "every tail store moves the position".

Findings:
- The rule "every tail store moves the position" bears load in practice, not only in theory. `Global::take` calls `ready.push_batch(taken)` with an empty iterator whenever count == 1 (cur queues.rs:178-180), and a forced global pick can take into a run queue that holds a lone marked spawn. Without the guard at port queue.rs:751, the tail would be republished unmarked at the same position, the owner would store-pop and a thief holding the marked word could claim the same value. Suggestion: route every tail publication through one helper that asserts the position moved, `fn publish(&self, from: u32, to: u32, marked: bool)` with `debug_assert_ne!(from, to)`.
- Stale doc. Port queue.rs:138-140 (and the owner's e7b8da2d8c) says "Under loom, a queue can be built to round a lone value down", but no such constructor or field exists. `Inner` has head, tail, owned, exclusive and slots, and the only constructors are `shared`, `exclusive` and `at` (port queue.rs:368-379). Either add the knob or delete the paragraph.
- The alternatives are weaker or cost more (section 3): round-up steals as in Tokio, promotion on the second spawn, a kick on a lone spawn, or long-poll detection.

### (b) Hand-over of the oldest stolen runnable: drop (or simplify if a measurement justifies it)

Fit: poor. The runnable leaves every owner that cleanup knows about, so a new invariant ("a held runnable must be offered before user code or an unwind") is enforced by the drive loop's discipline rather than by an owner:
- queue.rs `steal_into -> Option<T>` (port queue.rs:436), Queues::steal (queues.rs:282-291), Searcher::search `-> Option<Runnable>` and a new `Look` enum (idle.rs:514) replacing a bool
- `Shift.held`, `hold`, `offer` and the held-first branch of `step` (pool.rs:634-690)
- a new `catch_unwind` around `drive` in run_worker that offers on unwind (runtime.rs:1308-1316)
- catch-up split into service, a conditional offer and callbacks (runtime.rs:1938-1941)
- Config doc semantics: the interval "does not count" a held pick.

Benefit: one slot write, one tail Release store and one store-pop saved per steal (a few ns, inferred), plus no re-steal of the oldest after a steal of exactly 2. Tokio does the same thing (its `steal_into` returns one task to run, [tokio queue.rs](https://docs.rs/tokio/latest/src/tokio/runtime/scheduler/multi_thread/queue.rs.html)), but Tokio runs it immediately and has no callbacks in between.

Risks:
- On I/O-heavy workers, `owed && has_deferred` after a steal is common: a deferred enter plus pending completions. Each such steal then does a global push and fence and may wake a third worker (port runtime.rs:1938-1941). That is an extra hop and wake the base does not pay. Unmeasured. ping4 CPU +0.6% and composite +0.7% are inside noise, but the offer rate was never counted.
- Dropping a Shift that still holds a runnable on a normal return panics (`Runnable::drop`, port task.rs:1155-1163). By my analysis this is unreachable today: `panics.failed()` is per worker and can only become true in callbacks that run after the offer. The argument spans the whole drive loop, though.

Simplest version if kept: `impl Drop for Shift { fn drop(&mut self) { self.offer() } }` in place of the catch_unwind block. Shift is declared after the root in the same closure, so it drops first on unwind, which gives the same order as the port's catch_unwind. The offer is also discarded safely after close. Without (b), (d)'s flag comes from the claim instead (below).

### (c) BUSY_SHARE: replace with a time-tuned cadence (keep as fallback)

Fit: acceptable but split across two owners. The policy (busy-ness, interval > 1) is computed in Shift (port pool.rs:717), while Global::take reads `ready.len()` under the global lock (port queues.rs:185). Code cost is small (about 20 code lines). It changes how many runnables a take moves, not how often a busy worker looks.

From first principles, the documented contract allows polls of about 100 us, so a count-based interval of 31 means a busy worker looks at the global queue every ~3.1 ms. Busy share takes 4 instead of about 3 per look, which is a constant factor (2.2x on the model above). A time-based cadence attacks the cause and gets close to the bound: with every worker busy, a burst can start no sooner than the next poll boundaries, about 100 to 300 us for 17 runnables on 8 workers. See Alt-1. If Alt-1 loses, keep (c) as is, but pass the share policy as a closure (`take(ready, |len| ...)`), as `workers` already is, so Global stays policy-free.

### (d) Gated last-return kick: keep, simplify

Fit: good. The duty and the fence stay in Idle (`kick_if`, port idle.rs:273), and the work check is the queues' (`has_work`, port queues.rs:306). Costs:
- a `took_last` field in Searcher (idle.rs:552)
- `Queue::is_drained` (queue.rs:417)
- two Acquire loads of the victim's hot line after every successful steal (queues.rs:289)
- an O(W) scan of every run queue (2W Acquire loads of remote lines) on a gated return with idle workers. At 32 to 64 workers this can approach the cost of the futex wake it saves. Unmeasured.

Simplification: derive the flag from the claim. Emptied means `available == 1` and a marked lone value was taken, which is the only way a claim leaves its victim empty. `steal_into` reports that, and `is_drained` and the post-steal loads go away. This works with or without (b). The owner's doc already argues that the two readings only pick between two returns that both keep the duty.

### (e) Cache-domain wake preference: keep, small simplifications

Fit: good. ccd.rs is a sub-owner of Idle, and the preference only picks which set bit a claim clears (port idle.rs:444). Reservations and transfers are unchanged, so the existing proof is untouched, and the lazy `near` lookup (port idle.rs kick_fenced and notify_global_fenced) is well placed. Costs: Idle grows from 32 to 64 B, two ALPHA exports in commonware_parallel, a thread-local opt-out for tests, and about 180 code plus about 480 test lines.

Simplify:
- Refresh the domain in `prepare_park` rather than in every `search()` (port idle.rs:587). The refresh currently runs even when the cap refuses the search, and the CPU a worker parks on is the one a claim cares about.
- Do not reintroduce the exact size assertion (section 0).

The benefit cannot be measured on this host (one L3). The cost can be approximated (E6).

## 3. Alternatives

1. Alt-1, time-tuned global cadence in Shift, in place of (c). This is Tokio's approach (EWMA of poll time, interval = 200 us / mean clamped to [2, 127], [tokio stats.rs](https://docs.rs/tokio/latest/src/tokio/runtime/scheduler/multi_thread/stats.rs.html)), adapted to reuse the turn's existing service clock sample, so it adds no clock read.
2. Alt-2, lean lone-spawn: (a) plus a claim-reported lone steal gating the last return, and no hand-over.
3. Alt-3, (b) kept but held under a Drop guard, with optional local marked re-push instead of a global offer.
4. Round-up steals plus an owner-only next slot for wakes (Tokio inversion: Tokio's claim is `n - n/2`, so lone values are stealable). Rejected: a rewrite of queue, pool and drive, and yields become stealable.
5. Promoting the lone spawn on the second spawn (Tokio's LIFO-slot behaviour). Rejected: needs per-poll state in Local and place, the wrong owner.
6. A kick for a lone spawn when nobody searches. Rejected: one wake per spawn-and-await, which the KICK rationale already rules out.
7. Long-poll detection that lets thieves take lone woken values. Rejected: a store per poll on the hot path, a conflict with the store-pop, and the owner treats such polls as misuse.
8. A reliance bit in the search count, so the last return wakes only if someone delegated to it. Rejected: it would stop re-offering a victim's remaining backlog, so fan-out would spread work less widely.
9. Domain-local idle sets or affinity. Out of scope: the protocol changes and the owner does not want affinity.

### Sketch, Alt-1 (owner: Shift; drive loop supplies timing)

```rust
// pool.rs
/// Wall time a busy worker aims to spend between looks at the global queue.
const GLOBAL_PERIOD_NS: u32 = 200_000;

pub struct Shift<'a> {
    pool: &'a Pool,
    until_global: u32,
    /// Configured interval: now the most picks between forced global looks.
    interval: u32,
    /// Interval tuned from recent poll times, in 2..=interval (1 if interval is 1).
    tuned: u32,
    /// EWMA of nanoseconds per pick, or 0 before the first sample.
    pick_ns: u32,
    /// Service time that started the current turn, unless the worker waited since.
    turn: Option<Instant>,
}

impl Shift<'_> {
    /// Record a turn that polled `picks` runnables and ended at service time `now`.
    /// `waited` is set when the turn included an idle wait, which is not counted.
    #[inline]
    pub fn end_turn(&mut self, picks: u32, now: Instant, waited: bool) {
        if let (Some(start), false, true) = (self.turn, waited, picks > 0) {
            let per = (now - start).as_nanos().min(u32::MAX as u128) as u32 / picks;
            self.pick_ns = if self.pick_ns == 0 { per } else { self.pick_ns - self.pick_ns / 8 + per / 8 };
            self.tuned = (GLOBAL_PERIOD_NS / self.pick_ns.max(1)).clamp(2.min(self.interval), self.interval);
            self.until_global = self.until_global.min(self.tuned);
        }
        self.turn = Some(now);
    }
    // step(): unchanged except reload `self.until_global = self.tuned`.
}
```

Drive loop (cur runtime.rs:1715 batch loop and the service call at 1793): count `picks` in the batch loop, and after `self.service(defer)` call `shift.end_turn(picks, local.clock().now(), false)`. After a park, call `end_turn(0, now, true)` or clear `turn`. This needs one non-test accessor for the service time, since `Local::clock` is test-only today (cur local.rs:768, 804). Hot path: per pick unchanged; per turn one subtraction, one division and a few ALU operations. Docs: `Config::with_global_queue_interval` becomes the maximum, and pool.rs Placement describes the tuning. Tests: unit tests of the tuning arithmetic, and a model test in which a long poll lowers the countdown.

Caveat: the turn time includes the root poll, callbacks and service, so on I/O-heavy turns with few polls it overstates the time per pick and lowers the interval somewhat (for example 1 poll plus 10 us of service gives about 20). That costs only extra mirror loads, since a forced pick with an empty global queue just reads the mirror and pops (cur queues.rs:156, pool.rs:576). Falsifier: fan-out, ping4 or composite CPU regress, or the foreign17 recipient p99 is no better than with (c).

Minimal variant: no EWMA. `if elapsed > picks * LONG_POLL { until_global = until_global.min(2) }`.

### Sketch, Alt-2 (owner: run queue reports, Searcher keeps the bit)

```rust
// queue.rs
pub enum Stolen { Backlog(usize), Lone }          // Lone: claimed a marked lone value
pub fn steal_into(&self, into: &mut Owner<T>) -> Option<Stolen>;
fn claim(&self) -> Option<(u64, u32, bool)>;        // bool: available == 1 (marked lone)

// queues.rs
pub fn steal(&self, index: u32, start: usize, ready: &mut Ready) -> Option<Stolen>;
pub fn has_work(&self) -> bool;                     // as the port, read global first

// idle.rs Searcher
took_lone: bool,                                    // replaces took_last
pub fn search(&mut self, ready: &mut Ready) -> bool // unchanged signature
// end_search: if took_lone { idle.kick_if(|| queues.has_work()) } else { idle.kick() }
```

No `Look`, no `Shift.held`, no catch_unwind, no change to catch-up, and no `is_drained`. Hot path: no extra loads after a steal. The stolen lone value is published in the thief's run queue unmarked, so it cannot be re-stolen, and it is popped with a store.

## 4. Experiments (for the serialized rounds)

- E1 attribution ladder: cur, +a, +a+b, +a+b+c, +a+b+c+d, Alt-2, and Alt-2+Alt-1. Cases: spawn, skewed, skewed-w20k, foreign17/-p10/-p30, foreign1, fan-out, ping4, composite-base, offload-burst, at 4, 8 and 16 workers.
- E2: Alt-1 against (c) on the foreign17 family, global-transfer and offload-burst, with fan-out, ping4 and yield as regression guards.
- E3: instrumented counts in an untimed scratch build: lone steals, empty wakes (woken, searched, parked), (b) offers per steal on composite and p2p cases, has_work scans and their results.
- E4: cost of the has_work scan at 32 workers, from instruction and cycle counts in counter-only runs.
- E5: Loom wall time per variant, as the proof-burden metric.
- E6: on this host, a fake two-domain topology (cpu/16) measures (e)'s cost only. The benefit needs the owner's two-CCD 9950X3D in split placement.

## 5. Ranking (confidence)

1. (a) keep, with the doc fix and the publication guard (high).
2. (d) keep, simplified as Alt-2 (medium-high).
3. (c) replace with Alt-1 if E2 confirms, otherwise keep (c) (medium).
4. (e) keep, with refresh at park (medium; its benefit cannot be measured here).
5. (b) drop unless E1/E3 show a gain; if kept, use the Drop guard (medium-high).
