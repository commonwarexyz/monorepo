# Loom verification of D (X6, X1) and A+ (X4)

Agent 100 finished the Loom work that agent 91 ("panel: concurrency protocols and proofs") started. Its session ended mid-run. Its x4 child (agent 98) and x6 child (agent 99) completed their parts, and their numbers below come from their logs. The x1 runs, the checker variants on x1, the park-model port to x4 and all regression runs are from this pass. Arms and commits are described in `cand/ARMS.md`.

## Verdicts

| Change | Arm and model branch | Verdict | Why |
| --- | --- | --- | --- |
| D on K: last returns gated by `kick_if(has_work(0))`, the park's global branch by `kick_if(has_work(1))` | X6, `loom-x6` 838214bb3c | **needs work** | The `end_search` gate passes its models, and both checkers for it fail as they should. The park's global-branch gate loses a wake: `test_park_global_return_before_blocking_catch_up` fails on the candidate. It passes with `has_work(0)`. |
| The same D on #5634, replacing `took_last` | X1, `loom-x1` 8b14301234 | **needs work** | Same split. The backlog and takes models pass, and the stale-check and local-first checkers deadlock. The singleton park model fails on the candidate. It passes with `has_work(0)` and with K's unconditional `kick()`. |
| A+: `Owner::pop_lone_marked` against a thief's claim | X4, `loom-x4` d64f879755 | **ready** (the A+ change itself) | Every schedule gives the marked value to exactly one side. Both winners occur, at the position wrap and at the count wrap, with and without a second push while the claim is held. Three single-step checkers fail. The X4 arm also carries D's park gate. See below. |

The park-gate line `idle.kick_if(|| queues.has_work(1))` is in **X1, X2, X3, X3c, X4, X6, X8 and X9**. X5 and X7 do not have it.

## The lost wake on the park's global branch

`Searcher::prepare_park` (x6 `idle.rs:663`, x1 `idle.rs:696`, x4 `idle.rs:676`) handles a last count returned while the global queue is nonempty. It wakes another worker only if more than one global runnable remains, because "this worker goes to take a global runnable". It does not take it right away. After `Park::Run`, the drive loop returns the count and, if a catch-up is owed, runs `catch_up(None)`: a service pass and then a callback batch, which is user code. Only after that does it reach `next_runnable` (x6 `runtime.rs:1875-1882`, and `:1625` for `catch_up`). X1 makes the same move (`runtime.rs:1920-1941`), and its comment there states the contract: "The callbacks may wait for the stolen runnable, so offer it to the other workers before they run." A callback that waits for the single global runnable therefore strands it.

The schedule needs no weak read (from 91's memo; the singleton model reproduces it):

1. Workers 0 and 1 publish idle. Worker 2 holds the only search count.
2. A foreign push queues G. Its claim takes worker 0, reserves a count (2) and notifies worker 0.
3. Worker 0's ring wait is rejected (x6 `runtime.rs:1904-1910`). `finish_park` keeps the claim's count, and `catch_up(searcher)` returns it (1, not last) before a callback that waits for G.
4. Worker 2 publishes and returns the last count (0). It sees G and withdraws unclaimed. `has_work(1)` sees one global runnable and no stealable run queue, so it returns false and there is no wake. Then `Park::Run`, and the owed catch-up runs a callback that also waits for G.
5. Worker 1 is still parked. No count is held, and G is queued with no worker that will run it.

K and the owner's #5634 (d) both call `idle.kick()` unconditionally on this branch. The candidates' own gate on `end_search` uses `has_work(0)`.

**Fix.** Restore `idle.kick()` on this branch, or use `kick_if(|| queues.has_work(0))`. Both pass both park models on x1 (and x4, below), and `has_work(0)` passes on x6. The branch runs only after a nonempty global read, so a gate there saves a wake only when exactly one global runnable is left, which is the unsafe case. Gating this branch therefore buys nothing, and `kick()` needs no further argument.

**Effect on the timing campaign.** Every D arm (X1, X2, X3, X3c, X4, X6, X8, X9) carries this gate, and so does Mythos's PDB, which ARMS.md says D follows. Measured D costs therefore include whatever wakes the gate skipped. Re-measure D after the fix before crediting it with the spawn17 CPU reduction. This is an inference: how much of that saving came from this branch was not measured.

## Models

The idle models below use `loom::model::Builder` with the bound shown. The new A+ models use `loom::model` (CI's default builder, no bound). CI sets no `LOOM_MAX_PREEMPTIONS`, and none was set here, so every pre-existing model ran with its own bound.

### What each model races

- `test_backlog_racing_the_gated_last_search_return` (bound 3). Worker 1's last `end_search` races two local enqueues by worker 0 and worker 2's search, publish, look, park and retry. Worker 0 then blocks, as in a long poll, until worker 2 runs one runnable. This exercises the gate against a local backlog push and a park. The stale-check checker shows that the store-buffer interleaving is reached.
- `test_takes_racing_the_gated_last_search_return` (bound 2). A busy owner's global takes move runnables into its run queue without a kick, racing the last return and a parking worker that takes, searches and parks. This exercises the gate against a global-to-local move. The local-first checker shows that the stale-tail interleaving is reached.
- `test_park_global_return_before_blocking_catch_up` (bound 3). A foreign global push races the last parking searcher's `prepare_park` global branch. The claimed worker's ring arm is rejected and its count is returned before a blocking catch-up. The oracle: after `Park::Run` following a real rejection, spare worker 1 must have been notified. This exercises the gate against a global push and a park.
- `test_global_push_and_local_backlog_racing_park_return` (bound 3). The same race plus a fourth worker that queues two runnables through `Pool::enqueue`. This exercises the park gate against a global push and a local backlog at once.
- `test_pop_lone_marked_against_a_thief` and `..._with_a_second_push`, each with `case_1_position_wrap` (`u32::MAX`) and `case_2_count_wrap` (`REAL_MASK`). The owner's `pop_lone_marked` races the production `steal_into` on one marked value. Every schedule must give `(Some(1), [])` or `(None, [1])`, and both outcomes must occur across schedules. The refill case pushes and pops an unmarked second value while the thief may hold the claim. Schedules: 8 per lone case, 151 per refill case (98's `schedule-counts.log`).

The idle park models were 91's (`08bbf9f7ec`). Its first version asserted that worker 0's ring arm is always rejected. That is false once a local kick can claim worker 0 before notifying it, and the triple model failed on that assertion (`log-x1/triple.base.out`). 91 amended the model (`8b14301234`) to wait for the notification and apply the oracle only after a real rejection. 99 ported that version to x6, and this pass ported it to x4.

## Results

"Expected" is what a sound change gives: clean models pass and checkers fail. Test times are libtest's "finished in". Cargo builds of `commonware-runtime --lib --release --features loom` took 2m24s to 2m32s each, and 3m47s from a fresh target.

### X6 (K + D), `loom-x6` = 110326761c + 838214bb3c, both test-only, on ad1e6bf0cf

| Run | Model | Expected | Result | Time | Log (`/tmp/port2-astra-loom/log-x6/`) |
| --- | --- | --- | --- | --- | --- |
| clean | backlog | pass | pass | 26.24s | `clean-backlog.log` (99) |
| clean | takes | pass | pass | 3.05s | `clean-takes.log` (99) |
| checker: `kick_if` evaluates `has_work` before its SeqCst fence | backlog | fail | deadlock (owner and parker blocked) | 15.84s | `pre-fence.{diff,log}` (99) |
| checker: `has_work` reads run queues before the global mirror | takes | fail | deadlock | 0.06s | `queues-before-mirror.{diff,log}` (99) |
| candidate | park singleton | pass | **FAIL**, "Park::Run entered catch-up with a spare asleep and work queued" | 0.00s | `park-single-baseline.log` (99), `clean-park-single.log` |
| repair: park gate `has_work(0)` | park singleton | pass | pass | 0.03s | `park-count-all-global.{diff,log}` (99) |
| candidate | park triple | pass | pass | 1.40s | `park-triple-baseline.log` (99), `clean-park-triple.log` |
| checker: park gate `global().len() > 1` (ignores run queues) | park triple | fail | fail, same oracle | 0.00s | `park-ignore-local.{diff,log}` (99) |
| regression: `idle::loom_tests` + `queue::loom_tests` (park singleton skipped) | 15 models | pass | 15 passed | 32.97s | `regress-idle-queue.log` (build 144.5s, `regress-build.log`) |

### X1 (#5634 + D), `loom-x1` = 8b14301234, test-only, on 4c0e6d015f

The checkers ran from one controlled binary (`controls.diff`, generated by `control.py`). Environment toggles select one variant at a time, and with no toggle set the binary behaves exactly like the candidate.

| Run | Model | Expected | Result | Time | Log (`/tmp/port2-astra-loom/log-x1/`) |
| --- | --- | --- | --- | --- | --- |
| clean binary, regression: `idle::loom_tests` + `queue::loom_tests` (park singleton skipped) | 25 models, including backlog, takes, triple | pass | 25 passed | 28.56s | `regress-idle-queue.log` |
| clean binary | park singleton | pass | **FAIL**, same oracle | 0.00s | `clean-park-single.log` |
| clean binary | park triple | pass | pass | 1.43s | `clean-park-triple.log` |
| controlled, no toggle | backlog / takes / singleton / triple | as clean | pass / pass / FAIL / pass | 19.30s / 2.71s / 0.00s / 1.45s | `ctl-*-noenv.log` |
| `PORT2_STALE`: `kick_if` checks before its fence | backlog | fail | deadlock | 7.32s | `ctl-backlog-stale.log` |
| `PORT2_LOCAL_FIRST`: run queues before the mirror | takes | fail | deadlock | 0.06s | `ctl-takes-local-first.log` |
| `PORT2_COUNT_ALL`: park gate `has_work(0)` | singleton / triple | pass | pass / pass | 0.03s / 1.24s | `ctl-{single,triple}-count-all.log` |
| `PORT2_ALWAYS_KICK`: park branch `kick()` (K, #5634 d) | singleton / triple | pass | pass / pass | 0.03s / 1.23s | `ctl-{single,triple}-always-kick.log` |
| `PORT2_NO_PARK_HANDOFF`: park branch never wakes | singleton / triple | fail | fail / fail | 0.00s / 0.00s | `ctl-{single,triple}-no-handoff.log` |
| `PORT2_NO_LOCAL`: park gate `global().len() > 1` | singleton / triple | fail | fail / fail | 0.00s / 0.00s | `ctl-{single,triple}-no-local.log` |
| `PORT2_STALE` | triple | informational | pass | 1.31s | `ctl-triple-stale.log` |

The stale variant cannot fail the triple model. On the park branch, `kick_if` runs after `prepare_park`'s own SeqCst fence, which already follows the count return. A check moved before `kick_if`'s fence is still fenced there. This is expected and is not a coverage hole.

### X4 (X3 + A+), `loom-x4` = fd60dacf67 (A+ model) + d64f879755 (park models ported from loom-x6), both test-only, on 7daadd5647

| Run | Model | Expected | Result | Time | Log (`/tmp/port2-astra-loom/log-x4/`) |
| --- | --- | --- | --- | --- | --- |
| clean (98) | 4 A+ cases | pass | 4 passed. 8, 8, 151 and 151 schedules. Both winners in every case. | 0.01s (fresh build 3m47s, 227.6s in all) | `baseline.log`, `restored.log`, `schedule-counts.log` |
| checker: `Owner::pop` store-pops a marked lone value (mark test removed) | 4 A+ cases | fail | 4/4 "Causality violation: Concurrent write accesses to `UnsafeCell`" | 0.00s | `unchecked-marked-pop.{diff,log}` (98) |
| checker: a push refuses whenever a claim is held, before checking room | 2 refill cases | fail | 2/2 `matches!(owner.push(2), Push::Pushed(1))` | 0.00s | `reject-push-during-claim.{diff,log}` (98) |
| checker: `pop_lone_marked` uses saturating instead of wrapping subtraction | 4 A+ cases | fail | "owner never won" on both lone cases. The refill cases hit the second-push assertion and then aborted in Loom's cleanup (exit 134). | 0.00s | `nonwrapping-lone-check.{diff,log}`, `nonwrapping-*case_*.log` (98) |
| regression at fd60dacf67: `idle::loom_tests` + `queue::loom_tests` | 28 models | pass | 28 passed | 38.55s | `regress-idle-queue.log` |
| regression at d64f879755 (park singleton skipped) | 29 models | pass | 29 passed | 36.61s | `regress-idle-queue-tip.log` (build 148.0s, `park-port-build.log`) |
| candidate (X4 carries D's park gate) | park singleton | pass | **FAIL**, same oracle | 0.00s | `clean-park-single.log` |
| candidate | park triple | pass | pass | 1.39s | `clean-park-triple.log` |
| controlled (the same `control.py`, `controls.diff`), no toggle | backlog / takes / singleton / triple | as clean | pass / pass / FAIL / pass | 24.86s / 2.66s / 0.00s / 1.40s | `ctl-*-noenv.log` (build 142.6s) |
| `PORT2_STALE` | backlog | fail | deadlock | 15.47s | `ctl-backlog-stale.log` |
| `PORT2_LOCAL_FIRST` | takes | fail | deadlock | 0.06s | `ctl-takes-local-first.log` |
| `PORT2_COUNT_ALL` | singleton / triple | pass | pass / pass | 0.03s / 1.24s | `ctl-{single,triple}-count-all.log` |
| `PORT2_ALWAYS_KICK` | singleton / triple | pass | pass / pass | 0.03s / 1.22s | `ctl-{single,triple}-always-kick.log` |
| `PORT2_NO_PARK_HANDOFF` | singleton / triple | fail | fail / fail | 0.00s / 0.00s | `ctl-{single,triple}-no-handoff.log` |
| `PORT2_NO_LOCAL` | singleton / triple | fail | fail / fail | 0.00s / 0.00s | `ctl-{single,triple}-no-local.log` |

On x6 the triple model was not rerun with `has_work(0)` or `kick()`. Both pass it on x1 and on x4, which have the same park branch.

## Do the models exercise the interleavings that matter?

- **Gate against a local backlog push.** Covered by the backlog model at `end_search` and the triple model on the park branch. The pre-fence and stale checkers deadlock the backlog model, so the fence-against-fence interleaving is reached. The ignore-local and no-local checkers fail the triple model, so the park gate's run-queue read is needed there.
- **Gate against a global push.** `notify_global` wakes a worker regardless of counts, so `end_search`'s gate is not relied on for it. Both park models race the push with the park branch. That race found the defect.
- **Gate against a take that queues global work locally without a kick.** Covered by the takes model. The local-first checker deadlocks it.
- **Gate against a park.** In backlog and takes, worker 2 runs the drive loop's search, publish, look, park and retry. The park models race `prepare_park` itself.
- **Owner pop against a claim.** Both winners occur in every case. The reject-push checker shows that a push while the claim is held is reached, and the saturating-subtraction checker shows that both wraps matter.

## Gaps and risks

- The park models stand in for kernel I/O and callbacks by their control-flow effect. A blocking catch-up becomes the oracle "a spare must have been woken". They run no callback or io_uring. Count states are seeded, and exploration is bounded (2 or 3 preemptions).
- In the triple model G never leaves the global queue, so it cannot tell `has_work(0)` from a global-only gate on the park branch. Nothing here checks `has_work(0)`'s run-queue read on that branch on its own. `kick()` avoids the question.
- The A+ model has one thief, one claim attempt and at most one refill. `pop_lone_marked` only prechecks and then calls `pop`. `pop`'s arbitration against two thieves is covered by the existing `test_owner_pop_against_two_thieves`, which passed in the regression runs. `Pool::place`'s A+ path (inject the old spawn, then hand back the new one) is not modelled in Loom. The wrap cases cross the boundaries but do not run a full counter cycle while one operation is stalled.
- The x1 and x4 checkers are environment toggles in one controlled binary. Loom does not instrument `std::env::var_os`, so the toggles do not change the explored interleavings, and the no-toggle runs match the clean binary.
- Builder-based models install no tracing subscriber, so only the `loom::model` A+ models report schedule counts. The pass and fail pairs above are the evidence of reach.
- On X1 a stolen runnable held in `Shift` is invisible to `has_work`. Its safety rests on the drive loop's `offer` before deferred callbacks, which comes from #5634 (b) and is not modelled here. D does not change it: (d)'s `took_last` path did not see it either.

## Setup

- stable rustc 1.100.1 (aarch64), loom 0.7.2.
- `cargo test -j 4 -p commonware-runtime --release --features loom --lib` under `taskset -c 20-31 nice -n 10`, with `RUSTC_WRAPPER` unset, `PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin`, `CARGO_HOME=/usr/local/cargo` and `RUSTUP_HOME=/usr/local/rustup`.
- One target directory per worktree (`/tmp/port2-astra-loom/target-{x6,x1,x4}`), fresh at the outset and deleted at the end. Prebuilt test binaries were copied next to the logs and run directly, with `--test-threads=4` for suites.
- Every run started after a build that recompiled `commonware-runtime`, or after a no-op `cargo test --no-run` that confirmed the binary matched the checked-out commit.
- The model commits touch only the `loom_tests` modules, and each production diff of a checker was reverted after its run. The worktrees are clean at the tips below.

## Branches (in `/tmp/cand/repo`; no other branch moved)

- `loom-x6` 838214bb3c: 110326761c (backlog and takes models, ported to K) + 838214bb3c (park models), on ad1e6bf0cf.
- `loom-x1` 8b14301234: park models, amended by 91 from 08bbf9f7ec, on 4c0e6d015f. X1's own d models already cover backlog and takes.
- `loom-x4` d64f879755: fd60dacf67 (A+ model) + d64f879755 (park models ported from loom-x6), on 7daadd5647.

The singleton park model fails on purpose on all three branches until the park gate is fixed. Skip it, or fix the gate, before running these branches as a regression suite.

Logs, diffs and scripts are in `/tmp/port2-astra-loom/log-{x6,x1,x4}/` and 91's memo is `/tmp/port2-astra-loom/memo.md`. Copies without binaries are in `loom/` next to this file.
