# Candidate arms for the timing campaign

Built by opus (agent 94) in the scratch clone `/tmp/cand/repo` (`git clone --shared /workspace`). Branches `x1` .. `x9` live only there. Nothing in /workspace, jj, bookmarks or its branches was touched. Fetch with `git -C <repo> fetch /tmp/cand/repo x1 x2 ...`, or archive a commit with `git -C /tmp/cand/repo archive <sha>`.

Stack: K = fd7d2b62b2; #5634's port (a) 50b38f7061, (b) 451547c2fb, (c) da85d2c388, (d) c7e376bb21. #5910 is not in any arm.

## Gates

Each arm's tip was gated once, in a fresh `git archive` snapshot with a fresh target directory (`/tmp/cand/gate.sh`). Setup: RUSTC_WRAPPER unset, the PATH, CARGO_HOME and RUSTUP_HOME from the brief, `nice -n 10 taskset -c 20-31`, `-j 10`, gates serialized by `/tmp/cand/gate.lock`, the lib suite under `flock /tmp/gsnap2/tests.lock`. Steps:

- rustfmt nightly-2026-11-12 `--check` on the .rs files changed since the arm's parent branch;
- `git diff --check`;
- `cargo build -p commonware-runtime --lib`;
- `cargo build --lib --release --features loom`;
- `cargo +1.100.0 clippy --all-targets -D warnings`, with and without `--features loom`;
- `cargo nextest run -p commonware-runtime --lib`, with the 5-minute hang guard.

Each target directory was deleted afterwards. Loom and Miri runs are left to CI and to Astra. Logs and name lists are under `/tmp/cand/gates/<arm>/`, and the summaries are copied to `gates/` next to this file.

During development each commit was also checked with clippy (with and without loom) and with the `iouring::` tests in a shared dev target. For X9, the `iouring::` suite ran six times in a row with no failure.

| Arm | Branch tip | fmt | diff-check | build | build loom (release) | clippy | clippy loom | lib suite |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| K (reference, port gates) | fd7d2b62b2 | | | | | | | 1647 passed, 9 skipped |
| X1 | 4c0e6d015f | OK | OK | OK | OK | OK | OK | 1665 passed, 9 skipped |
| X2 | ec3e828e5b | OK | OK | OK | OK | OK | OK | 1662 passed, 9 skipped |
| X3 | 9cd25fd79f | OK | OK | OK | OK | OK | OK | 1662 passed, 9 skipped |
| X3c | 52cf6f079f | OK | OK | OK | OK | OK | OK | 1664 passed, 9 skipped |
| X4 | 7daadd5647 | OK | OK | OK | OK | OK | OK | 1664 passed, 9 skipped |
| X5 | 6dc7f7330a | OK | OK | OK | OK | OK | OK | 1649 passed, 9 skipped |
| X6 | ad1e6bf0cf | OK | OK | OK | OK | OK | OK | 1648 passed, 9 skipped |
| X7 | e3fb257cbc | OK | OK | OK | OK | OK | OK | 1647 passed, 9 skipped |
| X8 | 84bac97d4b | OK | OK | OK | OK | OK | OK | 1662 passed, 9 skipped |
| X9 | f9b9270c1e | OK | OK | OK | OK | OK | OK | 1651 passed, 9 skipped |

## Arms

The new commits are authored "Dale (candidate arms)". The owner's commits are unchanged.

### X1 = #5634 with (d) replaced by D (branch `x1`)
- Commits: a, b, c, d, then **4c0e6d015f** "gate every last return of a search count on remaining work" (4 files, +71 -102).
- Change:
  - `Searcher::end_search` always calls `idle.kick_if(|| queues.has_work(0))`.
  - The park's global branch (`prepare_park`, a last count returned while the global queue is nonempty) calls `kick_if(|| queues.has_work(1))`: it leaves out the one global runnable this worker goes to take. This follows Mythos PDB, so X1 and X6 share one definition of D.
  - Deleted: `Searcher::took_last`, `Queue::is_drained`, and the bool that `Queues::steal` returned.
  - `Queues::has_work(mine)` reads `Global::len()`, a new Acquire mirror read, before the run queues.
- Tests: the d test that expected a wake after a steal leaving a backlog now expects none. It is renamed `test_last_return_wakes_only_for_work`. `test_stolen_runnable_is_left_for_the_thief_poll` now expects no wake. The `took_last` lines are gone from the two d Loom models.
- **Where the protocol argument lives (for Astra's Loom models):** the `Idle::kick_if` doc (idle.rs), the module doc paragraphs "A worker returns its count before it runs user code" and "A parking worker publishes its idle bit", the comment on the park's global branch in `Searcher::prepare_park`, and the `Queues::has_work` doc (why the length is read first).
  - The existing models `test_backlog_racing_the_gated_last_search_return` and `test_takes_racing_the_gated_last_search_return` now exercise the ungated-by-took_last path.
  - **Not modelled:** the park's global-branch gate with `mine = 1`.

### X2 = X1 without (b) (branch `x2`)
- Commits: X1 + **ec3e828e5b** "drop the hand-over of the oldest stolen runnable" (7 files, +299 -773; a revert of 451547c2fb with the conflicts resolved).
- Gone: `Shift.held`/`hold`/`holds`/`offer`, `Look`/`Look::Stole`, the `catch_unwind` around `drive` in run_worker, the split catch-up after a search, `search` returning a runnable, and b's tests.
- A steal publishes its whole share, unmarked, in the thief's run queue, and the thief pops it.
- (a), (c) and D are kept. d's native tests and the takes Loom model were adapted to the bool `search`, with a local `run_one` helper. The `kick_if` doc now says the claim moves what it took into the thief's run queue.

### X3 = X2 with (c) replaced by T (branch `x3`)
- Commits: X2 + **f6caa1380f** "drop the busy share of global takes" (revert of da85d2c388; d's Loom test now calls `pool.take(&mut ready)`) + **9cd25fd79f** "pace a busy worker's global checks by time" (4 files, +244 -56).
- T in `Shift` (pool.rs):
  - `span`, `checked: Instant`, `paced`; `pace()` is `#[cold]` and reads the clock once per forced pick.
  - The next countdown is `span * GLOBAL_CHECK / elapsed`, rounded, with `GLOBAL_CHECK` = 200 us. It shrinks at once, grows at most 2x, has a floor of `MIN_SPAN` = 2 and is never above the configured interval.
  - Intervals of 2 or less are never paced, so there is no clock read.
  - `Shift::new` is no longer const. `take_global` takes `&mut self`.
- Share: the even share, except a forced take **while pacing holds the countdown below the interval** (recent polls long) by a worker whose run queue holds at most one runnable. That take moves only the runnable it polls next, through new `Pool::take_one`, which calls `Global::pop` (moved from test-only to production).
- **Deviation from the literal spec:** the "<= 1 runnable takes one" carve-out applies only to forced picks after long polls, not to every forced pick.
  - With the literal rule, `test_busy_worker_takes_a_share_of_the_global_queue_every_interval` failed deterministically: 1 worker, one requeuer of short polls, a 64-wake burst drained one per 31 picks, 75 polls against the bound 62.
  - That is the drain cost Mythos saw with "a paced worker takes one" (T3/T4). It is easy to flip back if the campaign wants the literal rule: drop `self.until_global < self.interval` from `paced`.
  - Non-forced takes, with the run queue empty and the mirror nonzero, keep the even share in every case.
- Docs: pool.rs Placement, `Config::with_global_queue_interval` ("at most every interval"), runtime.rs module doc, `next_runnable`.
- Tests:
  - New `test_pace_scales_the_countdown_by_time` and `test_paced_take_behind_a_lone_runnable_takes_one`.
  - `test_shift_picks_the_global_queue_every_interval` pins `checked` in the future, so it cannot pace under load.
  - `test_busy_worker_checks_the_global_queue_every_interval` now asserts each gap is within `[MIN_SPAN-1, interval-1]`. The chain's polls spawn threads and are long enough to be paced.

### X3c = X2 with T on top of (c) (branch `x3c`)
- Commits: X2 + **52cf6f079f** "pace a busy worker's global checks by time, beside the busy share" (4 files, +251 -63).
- Same T and the same paced take-one rule. Every other take keeps (c)'s busy share: `BUSY_SHARE` = 4 when the interval is above 1 and the run queue holds 2 or more runnables.
- So **X3c − X3 is exactly BUSY_SHARE** in code. X3 also carries the revert's test edits.

### X4 = X3 + A+ (branch `x4`)
- Commits: X3 + **7daadd5647** "send a lone spawn along when a second spawn follows" (2 files, +111 -2).
- `Pool::place`: when a spawn is refused because `ready` is not empty, `ready.pop_lone_marked()` runs, and if it returns the previous spawn, that one is `inject`ed first. The new runnable is then handed back as before, and the caller pushes it after. This is two global pushes, as in Mythos AP.
- New `Owner::pop_lone_marked` (queue.rs) checks gap == 0, exactly one value, and the mark in the tail word, then calls `self.pop()`. A marked lone value always pops through the head exchange, so the existing pop/claim arbitration decides: the owner or one thief takes it, and the loser finds the queue empty.
- **Protocol argument for Astra:** `Owner::pop_lone_marked` doc and `Owner::pop` doc (queue.rs), and the pool.rs Placement paragraph "A second spawn, which finds the run queue holding only the first, ...".
- Tests: `test_pop_lone_marked_takes_only_an_unclaimed_lone_spawn` (queue.rs) and `test_second_spawn_sends_the_first_along` (pool.rs). There is no Loom model of the race yet.

### X5 = K + T (branch `x5`)
- Commits: **6dc7f7330a**, the same T commit cherry-picked onto K (4 files, +244 -56; docs adjusted for K's text). Same constants, rule and tests as X3's T.

### X6 = K + D (branch `x6`)
- Commits: **ad1e6bf0cf** "wake on the last return of a search count only for remaining work" (2 files, +146 -25).
- Mythos PDB, done properly:
  - `Idle::kick_if`, with `kick_fenced` taking a `has_work` closure, called after the idle-set check;
  - `Global::len` and `Queues::has_work(mine)`;
  - `end_search` gated with `has_work(0)`, and the park's global branch with `has_work(1)`;
  - module docs, and the ASCII sequence ("kick if other work remains").
- All of K's tests pass unchanged. New `test_last_return_wakes_only_for_work` covers no wake after a steal that left a lone runnable, and one wake for a backlog queued while the count was held.
- The protocol argument is the same as X1's and in the same places, minus the mark. **There are no Loom models of the gate on K**, since d's two models need (a)/(b); Astra can port them.

### X7 = K + S (branch `x7`)
- Commits: **e3fb257cbc** "size a worker's polling batch by time" (3 files, +70 -18).
- `Worker.batch`, starting at `BATCH_SIZE`, and `Worker.last_pass: Option<Instant>`, set from a new `Service::now` field: the time sample `Local::service` already takes.
- Only a batch that polls its full size is timed. It runs from the previous service pass to one `Instant::now()` at its end. The next size is `batch * BATCH_TIME / elapsed`, rounded, with `BATCH_TIME` = 500 us, at most 2x growth, clamped to `1..=BATCH_SIZE`.
- A batch that ends early (run queue empty or backlog slice) reads no clock and keeps the size. After an idle wait, `last_pass` is cleared, so that batch is not timed.
- **Deviation from Mythos PS:** PS reads the clock twice per batch; this reads it once, and only for batches that hit their size, so ping-pong turns read no extra clock. The batch is timed from the previous pass's sample, so it includes that turn's messages and callbacks after the pass.
- Tests:
  - `test_expiry_backlog_keeps_pace_with_long_polls` now expects paced batches, 2..=5 long polls, instead of exactly `BATCH_SIZE` after the storm.
  - `test_deadline_backlog_keeps_pace_with_long_polls` sizes its fillers for one pass per paced batch: `PASSES = LEAD/BATCH_TIME + 2`, `FILLERS = 2*PASSES*MAX_FLUSHES` = 6432 instead of 1024.
  - That test's premise ("passes before the deadline stage at most half the fillers") fails with S otherwise.

### X8 = X3 + S (branch `x8`)
- Commits: X3 + **84bac97d4b**, X7's S commit cherry-picked cleanly.

### X9 = K + I + T + D (branch `x9`)
- Commits: X6's D (**ad1e6bf0cf**) + X5's T cherry-picked (**9afd376c9f**) + **f9b9270c1e** "send a spawn to an idle worker instead of keeping it alone" (3 files, +121 -26).
- I (Carbon Alt-IdleSpawn), in `Pool::place`:
  - a spawn on a worker of a multi-worker pool is admitted to its run queue only if `ready` is empty **and** `Idle::has_idle()` (new; a relaxed load of the idle set) is false;
  - otherwise it is handed back, and the caller's global push wakes the idle worker;
  - admitted spawns are pushed unmarked through `enqueue`.
- **Built without any mark machinery**: K's run queue is untouched (u32 tail, no `push_marked`).
- New test `test_spawn_goes_global_while_a_worker_is_idle`. Three runtime tests assumed the root's spawn stays on worker zero, which is now nondeterministic. They use a new `hold_worker_one` helper, which holds worker one in a poll while spawning, or one worker:
  - `test_operation_and_sleep_follow_their_task_to_another_worker`;
  - `test_task_completing_away_from_its_spawner_retires`;
  - `test_unpolled_task_disposal_is_contained`.
- Two tests encode the placement change:
  - `test_tasks_spread_across_workers_and_complete` now asserts worker zero keeps at most one spawn.
  - `test_chatty_pair_converges_onto_one_worker` lets the pair converge on the requester's first worker, which under I is worker one.

## Problems and notes
- **T's carve-out** is narrower than the literal spec (see X3).
- **S** is timed differently from PS (see X7). Its 2x growth means a worker recovering from long polls needs about five full batches to return to 64.
- **T counts time parked** toward the first forced pick after a park, so a worker's first forced picks after waking come early, at 2, 4, 8 ... picks. That costs only mirror loads, as Mythos's PT2 does.
- **X1/X6 D also gates the park's global branch** (PDB's `has_work(1)`). X1's task text names only "every last return"; I applied it to both last-return sites so that D is one definition across arms.
- **X9 changes observable placement**: a root's first spawn usually runs on another worker when one is idle. The adapted tests show which expectations changed.
- **I's idle-set read is a hint.** A worker publishing just after sees the spawn alone, as on K, and the spawner takes a global spawn itself if the woken worker withdrew.
- **Loom:** `cargo build --release --features loom` and clippy-loom pass at every tip, but no Loom model was run. New models needed: D on K (X6/X9); the park's global gate (all D arms); A+'s `pop_lone_marked` against a concurrent claim (X4).
- **Dev target:** `/tmp/cand/tgt-dev` (4 GB) was the incremental check target and is deleted. Gate targets were deleted after each gate.


## Follow-up: X7b and X8b (S with a deadline cap)

### Cause of the timerlat-p10 regression in X7/X8: the sleeper phase-locks to the pass period

The regression is not overhead.
- A service pass is the only thing that fires a sleep. timerlat's sleeper (`perf/pressure/src/sched2.rs:535`) re-arms a 1 ms sleep a few polls after the pass that woke it.
- Its next deadline therefore lands δ after a pass time t0 + n·P, where P is the pass period, and waits until the next pass. Lateness is deterministic: ceil((1000 + δ)/P)·P − 1000.
- K: 64 polls of 10 us give P ≈ 640 us, so lateness ≈ 1280 − 1000 ≈ 290 us.
- X7: P is paced to BATCH_TIME = 500 us, which divides 1 ms. Every deadline falls just after a pass, so it waits about P ≈ 495 us.
- Evidence from R4 (`/workspace/perf/port2/R4/samples.jsonl`): p50 is within 1% of p99 in every cell, which is deterministic phase and not jitter (K 291/294 us, X7 494/497 us).
- CPU per op rises 1.16x only because wall per op rises 1.16x (1.29 → 1.49 ms per sleep) while 2 spinners per worker burn CPU. CPU per op is 5.17 → 5.97 ms.

**Predictive test (untimed, CPUs 0-15).** X7 was rebuilt with BATCH_TIME taken from an env var (instrumentation only, `/tmp/cand/envbt.sh`), on timerlat-p10 with 4 workers. Predicted lateness is ceil(1000/P)·P − 1000:

| BATCH_TIME | Predicted | Observed p50 / p99 |
| --- | --- | --- |
| 333 us | ~332 | 342 / 345 |
| 400 us | 200 | 189 / 192 |
| 450 us | 350 | 341 / 344 |
| 500 us | 500 | 494 / 497 |
| 520 us | 40 | 37 / 39 |
| 600 us | 200 | 199 / 202 |
| 700 us | capped at 64 polls ≈ K | 290 / 293 (K: 291 / 294) |

**Ruled out as the cause.** None of these changes the pass period at 10 us polls, so none can move a phase-locked lateness:
- timing a batch from the previous pass's sample;
- timing only full batches;
- the 2x growth rule;
- BACKLOG_SLICE and the timer fire cap (the backlog flag is not set here, with one sleep per pass).

**Mythos's replica regressed too.** The brief says Mythos's PS improved all three poll lengths, but his own table (`panel/mythos/REPORT.md:118`, "4 workers, 8 spinners of 10 us") shows 0.29/0.30 ms on the base against 0.49/0.50 ms with PS: the same regression. His 100 us rows are 0.50/0.50 ms, also phase-locked to 500 us.

### Fix: cap a batch at the next deadline (one owner: Worker's drive loop)

The new commit is "end a polling batch when the next deadline comes due" (runtime.rs +50, tests +55).
- `Worker::batch_limit()` caps the batch at ceil((next_deadline − last_pass) / poll_nanos) polls.
  - `next_deadline` is `Local::next_deadline()`: the cached sleep and request-deadline bound, with no lock and no clock read.
  - `poll_nanos` is the time per poll that the last timed full batch measured, stored by `pace_batch`.
  - The cap applies only to a deadline after the last pass.
- Off until a batch has been timed, and off after an idle wait (`last_pass` = None).
- A capped batch is not timed, so the paced size is unaffected.
- A stale early bound costs at most one extra pass, after which the bound is at or before the pass.
- Docs: `BATCH_TIME`.
- New test `test_periodic_sleep_ends_the_batch_at_its_deadline`: 1 worker, 20 us polls, a 2·BATCH_TIME periodic sleeper, median lateness < 10 polls. **It fails without the cap** (median 502 us) and passes with it.

Untimed comparison, CPUs 0-15, campaign binaries for K and X7, X7b built from 3c2174f650 (same code as the tip; the tip adds only the test). Values are p50 / p99 lateness (us), then CPU per op (us):

| Case | K | X7 | X7b |
| --- | --- | --- | --- |
| timerlat-p10, 2 workers | 291 / 294, 2583 | 495 / 498, 2995 | 28 / 30, 2054 |
| timerlat-p10, 4 workers | 290 / 293, 5165 | 496 / 498, 5995 | 16 / 18, 4076 |
| timerlat-p10, 8 workers | 291 / 293, 10332 | 493 / 496, 11934 | 16 / 18, 8109 |
| timerlat-p30, 4 workers | 900 / 903, 7601 | 538 / 540, 6138 | 56 / 58, 4216 |
| timerlat (100 us), 4 workers | 1896 / 3192, 12192 | 503 / 505, 6003 | 303 / 304, 5202 |
| echo-under-saturation, 4 workers | 19038 / 25448 | 1508 / 1511 | 1508 / 1511 (unchanged) |

At 100 us the remaining ~300 us is the sleeper queued behind 2 spinners (2 × 100 us) plus at most one poll of cap error.

### Branches (in /tmp/cand/repo)

- **x7b** = K + S + cap: e3fb257cbc, then **97d7b613db**.
- **x8b** = X3c fixed tip 5636dc244a + S (ebaf642455, a cherry-pick of e3fb257cbc) + cap (**a4062ddd05**).

Gates (taskset -c 0-15, -j 10, fresh snapshot and target, lib suite under the tests lock): see below.


| Arm | Branch | Tip (full) | Tree | fmt | diff-check | build | build loom | clippy | clippy loom | lib suite |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| X7b | x7b | 97d7b613dbedccee3383c742fd32b5c4cdf24699 | fdb521f9e5b0783c184e6422f50045d72ead18c2 | OK | OK | OK | OK | OK | OK | 1648 passed, 9 skipped |
| X8b | x8b | a4062ddd05919c5b3f2fc93890a96e59f6488db5 | 7ceee07af07b9d681082be12a89d7239d37cd849 | OK | OK | OK | OK | OK | OK | 1665 passed, 9 skipped |

Gate logs are in `/tmp/cand/gates/X7b` and `/tmp/cand/gates/X8b`, with copies in `cand/gates/`. The dev target and the instrumented builds are deleted.



## Follow-up 2: x7c, t1, t1-noc, t2, t2-noc

All are branches in /tmp/cand/repo. Each tip was gated on taskset -c 0-15: fresh snapshot, build, build release loom, clippy 1.100.0 with and without loom, and the lib suite under the tests lock. Results are in the table at the end.

### x7c = x7b + re-timing of capped batches (on K)

One commit on x7b (97d7b613db): "time polling batches that the deadline cap ends".
- The loop now computes `limit = batch_limit()`. Every batch that its limit ends (`polled != 0 && polled == limit`), whether by the paced size or by the cap, is timed from the latest pass. It sets `poll_nanos = elapsed / polled`. Only a batch where `limit == batch` also rescales the size.
- Batches that ran out of work or the backlog slice still read no clock.
- A worker whose every batch is capped by a recurring deadline now follows its polls' length (Carbon's finding).

The cap's test is now robust to CI timing. It counts lateness in polls, not time:
- The requeuing task records each poll's start in order (one worker).
- At each wake, the sleeper counts the poll starts at or after its deadline.
- A slow or preempted host stretches polls and batches alike, so the count stays put. Only the ordering of instants matters.
- Median: 1 poll with the cap, 24 without it (checked by disabling the cap), against a bound of 6.

### Shared base for t1 and t2

x2 (2ca58468b0: mark + D, no hand-over, fixed park branch), then 57dbebc2ba "drop the busy share of global takes", a revert of (c).

Both T variants include Carbon's two changes:
- `take_global` checks `has_global()` before `ready.len()`. It clears `paced` either way.
- `Global::take` takes the run queue's length and room from one head snapshot, through a new `Owner::occupancy()`.

In both arms the busy share is a separate top commit: the owner's (c), rebased with conflicts resolved, then amended to sit beside T. A paced forced take behind ≤1 runnable still takes one; other takes use `BUSY_SHARE`, from the same head snapshot. That commit keeps the owner's authorship plus an added paragraph.

### t1-noc / t1: clock read only when the global queue has work (Opus)

The commit "pace a busy worker's global checks by time" (24b286b549).
- A forced pick reads the mirror. If the mirror is empty, the pick keeps the span, adds the span's picks to `skipped`, reads no clock and falls through to the run queue.
- If the mirror is nonzero, `pace()` computes `(skipped + span) * GLOBAL_CHECK / (now - checked)`, shrinks at once, grows at most 2x, and clamps to `[MIN_SPAN, interval]`.
- `checked` is `Option<Instant>`. `Shift::rest()` runs after every idle wait in the drive loop, so time parked does not read as long polls: the next reading only restarts the measurement.
- `Shift::new` is const again.
- New test `test_pace_counts_the_picks_of_skipped_checks`: two skipped spans plus one paced span over 1.86 ms give a span of 9-10, against about 3 if skipped checks were not counted. It also checks that `rest` holds the span.

### t2-noc / t2: per-pass pacing from S (Neon, Carbon, Mythos)

- x2r + S rebased (ac9b11b4f8, f6fa19381b, 57b827d91e = e3fb257cbc, 97d7b613db, 654c582590) + 0173859df4 "pace a busy worker's global checks by its batches' time per poll".
- After each timed batch, the drive loop calls `shift.pace(self.poll_nanos)`. The span becomes `GLOBAL_CHECK / poll_nanos`: shrink at once, at most 2x growth, clamped to `[MIN_SPAN, interval]`, and a running countdown is cut to the new span.
- `Shift` holds no `Instant`, `Shift::step` reads no clock, and the forced pick's empty-mirror fall-through matches t1.
- Test `test_pace_sets_the_countdown_from_the_time_per_poll`.
- When batches end because work runs out, and so are never timed, the span stays where it was. The run queue empties then anyway, so global takes happen through the mirror path.


| Arm | Branch | Tip | Tree | Gates (fmt, diff-check, build, build loom, clippy, clippy loom) | Lib suite |
| --- | --- | --- | --- | --- | --- |
| X7c | x7c | 654c582590e984ffeed5541574a9003b80cab621 | 79eab6d45f86 | all OK | 1648 passed, 9 skipped |
| t1-noc | t1-noc | 24b286b54966623ba135bb1256566f8f63a3cb8d | 442f9f6b8646 | all OK | 1663 passed, 9 skipped |
| t1 | t1 | fcb76db8d3aacb51ea7f2de02bccb119ff362420 | 1b78dc5e44dc | all OK | 1665 passed, 9 skipped |
| t2-noc | t2-noc | 0173859df4a8dc1b9e03758b692792a285de377e | bd53731429b7 | all OK | 1663 passed, 9 skipped |
| t2 | t2 | 4c6884b7309816266332b405988d67c56c520ab3 | a4afd648ba1e | all OK | 1665 passed, 9 skipped |

