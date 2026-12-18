# Knob randomization for Simplex fuzzing: design

This is how the feature meets the contract of [../REQUIREMENTS.md](../REQUIREMENTS.md). One input gives a plan, a scenario and a schedule. The new target runs the old target's run with the plan on every honest engine: fault-free scenarios run until every non-withheld honest engine has finalized the required blocks or for at most 15 s of simulated time; scenarios with an active network fault follow the unified three-phase GST lifecycle in `SafetyOnly` mode (lead-in on the baseline topology, fault phase until GST, heal back to the baseline topology, and a bounded post-heal recovery wait; see [`knobs-safety-only-gst.md`](../../../../../specs/knobs-safety-only-gst.md)). Neither end fails the run; the run then makes the old target's safety checks.

## The method

1. **Write the knob table.** One row for each knob: its default, its one alternative and the reason. The values are written so that every mix is legal. (R1, R2, R3)
2. **Split the input.** Take the fuzzer's bytes whole, as one seed. Derive three streams from the seed that do not read each other: one for the plan, one for the scenario, one for the schedule of the run. The run is on the deterministic runtime, as the old target's. (R11)
3. **Draw the plan.** Make one draw for each knob: the alternative with a chance of 1 in 16, otherwise the default. The draws do not depend on each other. A draw says yes or no for one knob; no draw makes a value. When every draw gives the default, one more draw names the one knob that takes its alternative, so a plan that held none then holds exactly one. (R4)
4. **Run.** Take the old target's run of the scenario. Build every honest engine through one function, which gives the engine the values of the plan and records what it gave. One more function builds the elector, with the leader order of the plan, for every engine, every recorder and the checks. When the scenario has no active network fault, end the run when every non-withheld honest engine has finalized the blocks that the scenario requires (above any withheld view), or after 15 s of simulated time, whichever comes first. When the scenario has an active network fault, run the unified three-phase GST lifecycle in `SafetyOnly` mode (`HealMode::SafetyOnly`): lead-in on the baseline topology, network fault phase until GST, heal back to the baseline topology, then wait until every non-withheld honest engine finalizes past the post-heal frontier or the bounded tail expires (15 s for valid configurations, 3 s for invalid ones). Neither end fails the run. (R5, R8)
5. **Check safety.** Run the safety checks of the old target, unchanged. They are defined in [`consensus/fuzz/experimental/simplex/src/invariants.rs`](../../../invariants.rs) and [`consensus/fuzz/experimental/core/src/state_bounds.rs`](../../../../../core/src/state_bounds.rs): read them there. The check on the views that an engine keeps takes the view retention from the plan, and the checks that need the leader of a view take the elector of the plan. (R6, R7, R14)
6. **Report.** When a run fails, write the plan, then fail. For triage, a switch outside the input replaces the plan by every default and changes nothing else. (R10, R12)

Around the method: with every default, the scenario of the empty input finalizes a block on every honest engine (R9). No other fuzz target and no existing test gets new behaviour (R13). A procedure with planted bugs shows the value (R15).

```text
bytes --> typed input (the seed)
seed --+-- plan stream ------> plan ---------+
       +-- scenario stream --> scenario -----+--> run --> safety checks
       +-- the seed itself --> schedule -----+                |
triage switch: the plan becomes every default     pass, or report and fail
```

## The files

The old target is `exp_simplex_cert_mock`. The new target is `exp_simplex_cert_mock_knobs`. The paths are under `consensus/fuzz/experimental/simplex/`.

| File | Role |
|---|---|
| `src/knobs/mod.rs` | the module `knobs` of the Simplex fuzz library. It names the files of the module and what they export, and holds no logic. These specs are in `src/knobs/specs/`, next to the code |
| `src/knobs/table.rs` | the knob table: each knob with its default, its alternative and the reason ([knobs.md](knobs.md)) |
| `src/knobs/input.rs` | the way from the fuzzer's bytes to the typed input: the plan, the scenario, the schedule |
| `src/knobs/runner.rs` | the run, the report and the triage switch |
| `src/knobs/probe.rs` | the interface of the tests: the planted faults and the record of a run ([interface.md](interface.md)) |
| `fuzz_targets/exp_simplex_cert_mock_knobs.rs` | the new target: one typed entry that passes the input to the run, and no other logic. The manifest of the fuzz package has one entry for it |

Shared code of the old target changes in three ways only: a new function, a new parameter that every old caller fills with the old value, or wider visibility. Decision, 2026-12-18: a private helper of the old target whose only caller was the knobs runner may be removed when the knobs runner stops using it (with any import it alone used moved to tests); no run of the old target changes.

## Choices made

The requirements leave these points open. Each line is the choice and its reason.

1. **The contract does not list the knobs; [knobs.md](knobs.md) names them** (R1). Which values are knobs is a choice of the design. The contract says that no other value differs from the old target.
2. **Every alternative of a timer or a limit is short or small** (R2). A fault-free run or post-heal recovery tail lasts at most 15 s (and a faulted run at most 30 s across lead-in, fault phase and tail); a long timer fires once and leaves the run idle. [knobs.md](knobs.md) has the rule for each alternative.
3. **Two knobs are parts of a timeout, not whole timeouts** (R1, R3): the certification gap and the skip margin. The two timeouts follow from them, so no mix can break the rules of the engine.
4. **A run with no network fault ends when every non-withheld honest engine has finalized the blocks that the scenario requires, or after 15 s of simulated time, whichever comes first; a run with an active network fault heals at GST in `SafetyOnly` mode and then runs a bounded recovery wait** (R8). Neither end fails the run, and the run makes the same safety checks after both: the target checks safety only. Decision, 2026-12-07: a run that has reached the required blocks stops, so that the target runs more inputs in the same time; a fixed 15 s run spent most of its time on a cluster that had already finalized them. Decision, 2026-12-18: the earlier choice to run without GST left about a third of all runs, about half of partitioned runs and almost every static cut permanently stuck at zero finalizations, so post-partition recovery, backfill and pruning were rarely exercised under alternative knobs. Runs with an active network fault now use the unified three-phase GST lifecycle in `SafetyOnly` mode (`HealMode::SafetyOnly`, see [`knobs-safety-only-gst.md`](../../../../../specs/knobs-safety-only-gst.md) and [`unified-gst-model.md`](../../../../../specs/unified-gst-model.md)), healing back to the baseline topology at GST and waiting up to 15 s for valid configurations (so default `timeout_retry` and `TERM_STALL_TIMEOUT` can fire after heal) or 3 s for invalid configurations. What is no longer tested in campaign runs: whole-run static cuts, whole-run lossy degraded links (degraded links now end at GST), and views of an adaptive schedule after GST (aborted at GST). Faults from time zero, before any view finalizes, now come only when the lead-in draw is 0 (1 of 6 values). `R8` and `Out of scope` stay intact: no run fails for lack of progress (and `R8` continues to be shown by the `Plant::Isolate` acceptance test). A fault-free run without a withheld block keeps the old wait; a fault-free `DropRecipient` run now skips the withheld engine and waits past the withheld view (`view + 2`), with the same target and skipped engine as the Standard runner's safety-only wait; the 15 s cap stays.
5. **The new target does not make the quiet-run check of the old target** (R8). That check fails a run for a view without a block: it is a check of progress, not a safety check.
6. **The one added alternative comes from a draw modulo the number of knobs** (R4). It is simple and a little uneven, and no requirement asks that it is even.
7. **The streams are kept apart by a tag that is mixed into every byte of the seed** (R11). A prefix would leave most of the output of two streams equal.
8. **The typed input reads the fuzzer's bytes whole** (R4, R11). An input that draws its fields one by one would go past the three streams, and some bytes would then give a plan with every default.
9. **An input of at most one byte runs a fixed baseline scenario** (R9). The first inputs of a campaign then run a connected scenario without loss, and "the scenario of the empty input" is a fixed thing.
10. **A longer input gets its scenario from the decoder of the old target, unchanged** (R13). There is no second decoder, and the scenarios keep the shares of the old target. The cost: nobody can read the scenario from the bytes of an input, so the failure report prints it.
11. **Every honest engine is built through one function that records the values it gives** (R1, R5). A test then reads what an engine got, not what the plan says.
12. **The interface puts a planted fault in a run, and offers no call of a check alone** (R6, R7, R8). A test that sees the planted fault fail then also shows that the run makes the check.
13. **The interface holds no list of the safety checks** (R6). A test changes what the checks read and decides its planted fault itself. The checks are defined in the code of the old target; a list in the feature would be a second copy.
14. **The record of a run holds a digest of its messages, and a campaign run records none** (R11). The auditor state of the runtime does not cover the messages of the simulated network. A digest is enough to compare two runs, and a campaign run pays for no hash. A build for a campaign also frees the whole record when the run of the target ends, so that a run frees what it allocates: libFuzzer runs an input again as a leak check when a run ends with more allocations than frees.
15. **For the old target, the interface gives the auditor state of a run** (R13). It is one value over every random draw, task step and storage operation of a run.
16. **Two parts are features: the failure report and the triage re-run** (R10, R12). Each has its own behaviour and its own acceptance, and can change without the other. The planted-bug procedure is not a feature: it is not a behaviour of the target. A check of progress under a plan would be a feature; it is out of scope.
17. **The module, the new target, the triage switch and the report all say "knobs"** (R10, R12, R13). One word for one thing: the target is `exp_simplex_cert_mock_knobs`, after its module, as the other targets of this crate are named.
18. **Each policy and mode of the engine configuration is a knob where a legal alternative exists** (R1, R2). FoundationDB's knobs include switched modes. [knobs.md](knobs.md) gives the place of each one: in the plan, in the scenario, or fixed with its reason.
19. **The forwarding policy stays in the scenario** (R1, R13). The scenario decoder of the old target picks one of its three values, and the new target uses that decoder unchanged. A knob would hold two of the three values, and would have its alternative in 1 run of 16.
20. **The leader order is a knob, and one function builds the elector of a run** (R5, R7). All parts that elect a leader must agree: the honest engines, their recorders and the safety checks. A faulty engine of the old target's run elects no leader, so it needs nothing.
21. **The chance is 1 in 16 for each knob, and a plan with no alternative gets exactly one** (R4). It is FoundationDB's rate. The two numbers of R4 follow from it. With eleven knobs, a plan holds exactly one alternative with a chance of (15/16)^11 + 11 x 1/16 x (15/16)^10, about 85%. Two given knobs take their alternatives together with a chance of 1/16 x 1/16, 1 plan of 256: the added alternative is always alone in its plan. A new knob changes the first number, so R4 changes with it.

## Index of design/

| File | Question | Open it when |
|---|---|---|
| [interface.md](interface.md) | What may a test set, call and read? | you write or review a test of the feature |
| [knobs.md](knobs.md) | Which values, policies and modes are knobs, and what is the rule for each alternative? | you write the knob table, or you change an alternative |
| [planted-bugs.md](planted-bugs.md) | How do we show that the new target pays off? | the build is accepted |
