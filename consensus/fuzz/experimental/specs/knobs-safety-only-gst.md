# Knobs SafetyOnly with Unified Three-Phase GST

**Reference models and contracts:**
- `consensus/fuzz/experimental/specs/unified-gst-model.md`
- `consensus/fuzz/experimental/simplex/src/knobs/specs/REQUIREMENTS.md` (R1-R15 and Out of scope)

**Scope:** Fuzz-only (`consensus/fuzz/experimental/simplex` and its specs and docs). No production code changes (`consensus/src`, `runtime/src`, `glue/src` untouched). No changes to any other fuzz target (R13).

---

## 1. Design Rationale and Contract Alignment

### 1.1 Why SafetyOnly + Three-Phase GST (and Not Liveness)

In `exp_simplex_cert_mock_knobs`, each knob has two hand-written values in `simplex/src/knobs/table.rs` (default and one alternative), and the fuzz input chooses only the binary plan. However, **three-phase GST guarantees Simplex liveness only when post-GST timeouts exceed network and processing delay (`Delta`)**. Some hand-written alternatives deliberately violate `timeout > Delta` to create safety-relevant timeout races:

- `LEADER_TIMEOUT = 20 ms` matches the mean proposal arrival time (`10 ms propose + 10 ms link`), intentionally provoking nullifications even on healthy links.
- Combined with `CERTIFICATION_GAP = 1 ms`, `certification_timeout = 21 ms` is below the certification critical path, so an honest cluster can legally fail to progress after GST.

Therefore, **`knobs` must remain strictly `SafetyOnly`** (`R8` and `Out of scope` stay intact): a run never fails for lack of progress. At the same time, **adding the unified three-phase GST lifecycle in SafetyOnly mode** fixes the main structural waste of running `knobs` without healing:

- Without GST, `knobs` never heals partitions, degraded links, or the relay's partition block filter. On a 1,000-input synthetic sample, roughly 35-36% of runs (including most static cuts and many adaptive cuts) finalize zero blocks and never exercise post-partition recovery, resolver backfill, or pruning under alternative knobs (`view_retention = 1`, `fetch_timeout = 20 ms`, `skip_*`, `historical_votes = true`, `leader_order = Shuffled`).
- With three-phase GST in SafetyOnly mode, every run with a network fault builds optional pre-fault state (Phase 0), applies its network faults for `1..=5 s` (Phase 1), heals back to its baseline topology at GST (Phase 2), runs a bounded safety-only recovery tail (exiting early once non-withheld honest nodes finalize past the post-heal frontier), and executes the safety checks of the old target unchanged (all five for a valid configuration, `check_state_bounds` for an invalid one).

### 1.2 Full Preservation of `knobs/specs/REQUIREMENTS.md`

| Requirement | Status | Notes |
|---|---|---|
| **R1-R3, R5-R7, R9-R11, R14** | Unchanged | Engine start values, 2-value table, legality, shared plan/lookahead, safety checks of the old target (all 5 for valid configurations, `check_state_bounds` for invalid ones), empty-input default progress, 4-line failure report, determinism. |
| **R4** | Unchanged | Changing `PLAN_TAG` from `0x5a` to `0x6d` removes its collision with `GST_TAG = 0x5a` while preserving the exact ~85% single-alternative and ~1/256 pair distribution. |
| **R8 and Out of scope** | Preserved | `knobs` calls `end_fault_phase(..., liveness = false, ...)` (`HealMode::SafetyOnly`) and never fails for lack of progress. `r8_isolation_without_progress_does_not_fail_but_a_progress_check_does` passes untouched. |
| **R12** | Preserved | Triage re-run (`with_default_plan`) preserves `scenario.raw_bytes`, so it draws the exact same `FaultSchedule` (`lead_in_blocks`, `fault_duration`) as the failing knob run. |
| **R13** | Preserved | No other fuzz target or existing test changes; `simplex/src/lib.rs` receives only removal of the unused private `initial_network_partition` helper (amended in `knobs/specs/design/README.md`) and one new test (`stream_tags_are_pairwise_distinct`). |

---

## 2. Architecture Overview

`simplex/src/knobs/runner.rs` (`execute`) reuses the exact three-phase primitives in `simplex/src/lib.rs` (`fault_schedule`, `setup_baseline_network`, `install_block_filter`, `start_fault_phase`, `end_fault_phase`), differing from `run_standard_once_with` only in running Phase 2 with `liveness = false` (`HealMode::SafetyOnly`) and a bounded safety-only recovery wait:

```text
Pre-runtime:
  schedule = crate::fault_schedule(&input, /* trusted = */ false)
  (Some when !partition.is_connected() || degraded_links_active() || clog::armed() || slow::armed();
   None when no network fault is active)

Setup (t = 0):
  baseline = if plants.isolate { BaselineTopology::from_edges([]) }
             else              { BaselineTopology::full_mesh(n, &default_link()) }
  setup_baseline_network(&mut context, config, &baseline)
  cut    = (!input.partition.is_connected()).then(BlockCut::default)
  healed = Arc::new(AtomicBool::new(false))
  install_block_filter(&relay, &participants, input.block_filter, cut.clone(), healed.clone())
  spawn Disrupters & honest engines (with KnobPlan); return early if Stage::Start

If schedule == Some(s):
  Phase 0 (Lead-in, baseline topology, no network faults, DropRecipient active if drawn)
    [0, t0]      wait_lead_in: any honest reporter finalizes view >= s.lead_in_blocks (0..=5)
                 OR s.lead_in_timeout (10 s) expires. (lead_in_blocks == 0 => t0 = 0)

  Phase 1 (Unified network-fault phase)
    [t0, GST]    GST = t0 + s.fault_duration (1..=5 s)
                 start_fault_phase activates at t0:
                   1. Static/Adaptive cut over `baseline` (Adaptive shifted by finalized offset)
                      and populates `cut` in the block filter
                   2. Degraded links on `baseline` (any committee, via degraded_links_active())
                   3. slow::start / clog::start (no-ops when unarmed; future-proof if composed)
                   4. Adaptive scheduler over `baseline` (spawned last)

  Phase 2 (Heal to baseline topology & SafetyOnly post-GST recovery wait)
    [GST, end]   end_fault_phase(..., liveness = false, ...):
                   1. Abort adaptive scheduler if still running (early heal only if Adaptive
                      is the sole network fault and its scheduler finished first)
                   2. Set healed = true (heals block filter's partition part; DropRecipient stays)
                   3. progress::heal(oracle, participants, &baseline, HealMode::SafetyOnly)
                      -> restores ONLY edges in `baseline` to healthy default_link()
                      -> Plant::Isolate (empty baseline) stays isolated with 0 links
                      -> does NOT open FaultBudget progress window or run BLIND_AFTER_GST
                   4. Read post-heal views; compute heal.target = max(global_max + 1, required)
                 wait_knobs_tail (bounded, NEVER fails):
                   - target = heal.target (or max(heal.target, withheld_view + 2) for DropRecipient)
                   - cap    = MAX_SLEEP_DURATION (15 s) if config.is_valid(),
                              else POST_HEAL_SAFETY_TAIL (3 s)
                   - wait for all non-withheld honest reporters to reach target OR cap expires;
                     abort remaining finalizers on cap expiry

If schedule == None (no active network fault):
  No Phase-0 wait, no Phase 1, no GST heal.
  wait_knobs_tail (bounded, NEVER fails):
    - target = required_containers (or max(required_containers, withheld_view + 2) for DropRecipient)
    - cap    = MAX_SLEEP_DURATION (15 s)
    - preserves exact existing behavior for baseline_scenario, R8 (Plant::Isolate -> 15 s), and R9

Post-run (both branches):
  Record ended_at, transcript, optional Plant::ProgressCheck, Plant::EditRecords,
  Observation fields, and execute the safety checks of the old target unchanged
  (all 5 CHECKS for valid configurations; check_state_bounds for invalid ones).
```

---

## 3. Module-by-Module Technical Specification

### 3.1 Fix `PLAN_TAG` / `GST_TAG` Collision (`simplex/src/knobs/input.rs` and `simplex/src/lib.rs`)

**Defect:**
- `simplex/src/knobs/input.rs`, `PLAN_TAG` was `0x5a`.
- `simplex/src/lib.rs`, `GST_TAG` is `0x5a`.
- Because `knobs` sets `scenario.raw_bytes = schedule` (`draw_scenario`), `gst_after(input.runtime_tape())` XORs `seed` with `0x5a`, producing the exact same `FuzzRng` stream as `draw_plan(seed)`, correlating `fault_duration` with the drawn knob plan.

**Changes:**
1. In `consensus/fuzz/experimental/simplex/src/knobs/input.rs`:
   - Change `PLAN_TAG` from `0x5a` to **`0x6d`**.
   - Disjoint from every existing `u8` stream tag and XORed envelope tag across `core`, `simplex`, and `marshal`:
     `{0x00, 0x2b (CUT), 0x3c (slow::PLAN), 0x4b (LEAD_IN), 0x5a (GST), 0x61 (CLOG), 0x71 (AXES), 0x7e (CRASH), 0x9d (GRAY), 0x9e (clog::PLAN), 0xa4 (ROLLBACK), 0xbb (CRASH^PLAN), 0xc3 (SCENARIO), 0xc5 (crash::PLAN), 0xd3 (SLOW), 0xef (SLOW^PLAN), 0xff (CLOG^PLAN)}`.
   - Keep `SCENARIO_TAG = 0xc3`, `draw_plan`, `draw_scenario`, `decode`, `baseline_scenario`, and `with_default_plan` unchanged.
2. In `consensus/fuzz/experimental/simplex/src/lib.rs`:
   - Leave the existing `lead_in_tag_differs_from_every_other_tag` test untouched (R13) and add a new test `stream_tags_are_pairwise_distinct` next to it that includes `LEAD_IN_TAG` in the full 18-tag list and asserts **pairwise uniqueness** (`BTreeSet` length == array length, covering `0x00`, `LEAD_IN_TAG`, `GST_TAG`, `knobs::input::PLAN_TAG`, `knobs::input::SCENARIO_TAG`, and every fault-envelope, gray-failure, and rollback tag), preventing any future silent tag collision.

### 3.2 Minimal Shared Changes in `consensus/fuzz/experimental/simplex/src/lib.rs`

Per `simplex/src/knobs/specs/design/README.md` (*"Shared code of the old target changes in three ways only: a new function, a new parameter that every old caller fills with the old value, or wider visibility"*, amended on 2026-12-18 to allow removing a private helper whose only caller was the knobs runner), make no behavioral changes to `simplex/src/lib.rs`:

- No visibility widening is needed: `knobs/runner.rs` is a descendant module of `simplex/src/lib.rs`, so `BlockCut`, `install_block_filter`, `POST_HEAL_SAFETY_TAIL`, `FaultSchedule::latest_gst`, `Heal::target`, `fault_schedule`, `start_fault_phase`, `end_fault_phase`, `slow_pair`, `BASE_APP_LATENCY`, `SLOW_CERTIFIERS`, `SLOW_CERTIFY_LATENCY`, `spawn_disrupter_with_relay`, and `check_honest_blocks` are already accessible to `knobs/runner.rs`.
- Remove the private `initial_network_partition` helper and move its top-level `SetPartition` import into `mod tests`: `knobs/runner.rs` was the sole remaining caller after the Standard runners adopted `start_fault_phase`, so leaving the unused private helper would fail `-D warnings` with `dead_code` and `unused_imports`.
- Add the new pairwise tag uniqueness test `stream_tags_are_pairwise_distinct` while leaving every existing test untouched.

### 3.3 Three-Phase SafetyOnly Execution in `consensus/fuzz/experimental/simplex/src/knobs/runner.rs`

Update `execute<P>` as follows:

1. **Pre-runtime schedule and deadline (`knobs_runtime_timeout`):**
   - Compute `let schedule = crate::fault_schedule(&input, false);` before creating `deterministic::Runner`.
   - Build runtime config with `knobs_runtime_timeout(input.required_containers, schedule.as_ref())`:
     ```rust
     let floor = fuzz_runtime_timeout(required_containers, 0);
     let timeout = match schedule {
         Some(schedule) => {
             let needed = schedule.latest_gst() + MAX_SLEEP_DURATION + progress::DEADLINE_MARGIN;
             floor.max(needed)
         }
         None => floor,
     };
     ```
     (Currently `latest_gst() <= 15 s`, `MAX_SLEEP_DURATION = 15 s`, `DEADLINE_MARGIN = 60 s`, so `needed <= 90 s < 360 s = FUZZ_RUNTIME_TIMEOUT_FLOOR`; `floor.max(needed)` guarantees the runtime deadline never precedes the bounded Phase-2 wait even if any constant grows later.)

2. **Baseline topology, `Plant::Isolate`, and block filter:**
   - Retain adaptive schedule generation from runtime entropy (matching `standard_network` in `simplex/src/lib.rs`).
   - Construct `baseline`:
     ```rust
     let baseline = if plants.isolate {
         BaselineTopology::from_edges([])
     } else {
         BaselineTopology::full_mesh(input.configuration.n as usize, &default_link())
     };
     let (oracle, participants, schemes, mut registrations) =
         setup_baseline_network::<P>(&mut context, input.configuration, &baseline).await;
     ```
   - Why represent `Plant::Isolate` as an empty `BaselineTopology` instead of calling `link_peers(Unlink)` after `setup_network`?
     - At `t = 0`, zero links exist (`knobs/specs/design/interface.md` preserved).
     - Even if `Plant::Isolate` is combined with a scenario that has a network fault (`schedule == Some`), `start_fault_phase` and `end_fault_phase` -> `progress::heal(..., &baseline, HealMode::SafetyOnly)` operate strictly over `baseline` (0 edges), so GST healing **never** un-isolates a `Plant::Isolate` run (honoring `unified-gst-model.md`, Contract section 3).
   - Replace `configure_block_filter(..., Arc::default())` with:
     ```rust
     let healed = Arc::new(AtomicBool::new(false));
     let cut = (!input.partition.is_connected()).then(BlockCut::default);
     install_block_filter::<P>(
         &relay,
         &participants,
         input.block_filter,
         cut.clone(),
         healed.clone(),
     );
     ```
     During Phase 0, `cut` holds `None` so the partition filter drops nothing (while `DropRecipient`, if present, applies from `t = 0`). At Phase-1 onset `t0`, `start_fault_phase` populates `cut`. At GST, `end_fault_phase` sets `healed = true`, healing the partition filter while leaving `DropRecipient` intact.

3. **Engine startup and `Stage::Start`:**
   - Keep `slow_pair(&input, false)`, Disrupter spawning, honest engine spawning (with `TapSender`/`TapReceiver`, `Plan`, `Plants`, `probe::note`), and `if stage == Stage::Start { return; }` unchanged.

4. **Phases 0, 1, 2 and bounded safety-only recovery tail:**
   - Remove the legacy `spawn_network_fault_scheduler` and `clog::settle().await` calls.
   - Run the three phases when `schedule` is `Some`, then wait with `wait_knobs_tail`:
     ```rust
     let (target, cap) = if let Some(schedule) = schedule.as_ref() {
         let phase = crate::start_fault_phase::<P, _>(
             &context,
             schedule,
             &mut input,
             &oracle,
             &participants,
             &baseline,
             cut.as_ref(),
             &mut reporters,
         )
         .await;
         let heal = crate::end_fault_phase(
             &context,
             phase,
             &oracle,
             &participants,
             &baseline,
             &healed,
             false,
             input.required_containers,
             &mut reporters,
         )
         .await;
         let cap = if config.is_valid() {
             MAX_SLEEP_DURATION
         } else {
             POST_HEAL_SAFETY_TAIL
         };
         (heal.target, cap)
     } else {
         (input.required_containers, MAX_SLEEP_DURATION)
     };
     wait_knobs_tail(
         &context,
         target,
         cap,
         input.block_filter,
         &participants,
         &mut reporters,
     )
     .await;
     ```
   - **Why `cap = MAX_SLEEP_DURATION` (15 s) for valid healed runs instead of `POST_HEAL_SAFETY_TAIL` (3 s)?**
     - Default `timeout_retry` is **10 s** (`knobs/table.rs`, `TIMEOUT_RETRY`) and multi-view `TERM_STALL_TIMEOUT` is **12 s** (`knobs/runner.rs`, `TERM_STALL_TIMEOUT`).
     - In a static no-quorum partition (for example `fault_duration = 1..=2 s`), honest nodes time out at `t0 + 1 s`, broadcast `Nullify` into the cut (dropped), and do not retry until `t0 + 11 s`, up to **10 s after GST**.
     - A 3 s post-heal tail (`POST_HEAL_SAFETY_TAIL`) would terminate **before** `timeout_retry` fires, leaving static-cut runs at 0 finalizations and defeating the point of healing.
     - With `cap = MAX_SLEEP_DURATION` (15 s), valid clusters wake up on `timeout_retry`, form the nullify quorum, backfill and resync under the active `KnobPlan`, finalize past `heal.target`, and **exit early immediately** via `join_all(finalizers.iter_mut())`.
     - Invalid configurations (`!config.is_valid()`, e.g., `N4F3C1`) lack an honest quorum and skip `invariants::check`; capping their post-heal tail at `POST_HEAL_SAFETY_TAIL` (3 s) exercises post-heal traffic and `state_bounds` without burning 12 idle seconds.
   - **Helpers `knobs_tail_wait` and `wait_knobs_tail` (in `knobs/runner.rs`):**
     - `knobs_tail_wait` computes `(wait_target, withheld_target)` purely for `BlockFilterChoice::DropRecipient { view, target_idx }` (matching `simplex/src/lib.rs`, `wait_safety_only`): raises `wait_target = target.max(view.get().saturating_add(2))` and skips `participants.get(target_idx as usize)` so the remaining honest nodes can exit early instead of idling on the withheld validator.
     - For `BlockFilterChoice::None`: returns `(target, None)` so `wait_knobs_tail` waits for all honest reporters to reach `target`.
     - If `finalizers.is_empty()` (e.g., `N4F3C1` where the single honest node is also the `DropRecipient` target), sleeps `cap`.
     - Uses `select!` between `join_all(finalizers.iter_mut())` and `context.sleep(cap)`. When `cap` expires first, **aborts all unfinished finalizer handles** cleanly and returns without panicking (`R8`).
     - For `schedule == None` and `BlockFilterChoice::None` (including `baseline_scenario`, `R8`, `R9`), `wait_knobs_tail` preserves the existing `target = required_containers` and `cap = MAX_SLEEP_DURATION` (15 s) wait.

5. **Post-run recording and safety checks:**
   - Unchanged: `ended_at`, `transcript`, `plants.progress_check`, `plants.edit_records`, `Observation` fields, `config.is_valid()` safety checks (`CHECKS[0..4]`, `check_honest_blocks`), and `state_bounds::check_with_retention` (`CHECKS[4]`).
   - No changes needed to `knobs/probe.rs` or `Observation`: `start_fault_phase` and `end_fault_phase` already emit `fault_log::Event::Cut` and `fault_log::Event::Heal { at, views, target }` whenever `core::fault_log::arm()` is active, giving tests full observability of Phases 0, 1, and 2 without changing `Observation` or `knobs/specs/design/interface.md`.

### 3.4 Spec and Documentation Updates

1. **`consensus/fuzz/experimental/specs/unified-gst-model.md`:**
   - Reference `consensus/fuzz/experimental/specs/knobs-safety-only-gst.md`.
   - Add `simplex/src/knobs/runner.rs` to the "Where the model lives" table as the SafetyOnly three-phase GST runner for `exp_simplex_cert_mock_knobs`.
   - Remove `Knobs` from the "keep their own fault timing" list in "Differences from the model" item 3, and document its exact SafetyOnly Phase-2 tail (`liveness = false`, `HealMode::SafetyOnly`, `MAX_SLEEP_DURATION` for valid configurations so `timeout_retry` and `TERM_STALL_TIMEOUT` fire after heal, `POST_HEAL_SAFETY_TAIL` for invalid configurations, no progress verdict per Knobs `R8`).
2. **`consensus/fuzz/experimental/simplex/src/knobs/specs/design/README.md` and `knobs.md`:**
   - Amend the shared-code rule in `README.md` (`Decision, 2026-12-18`) to allow removing an unused private helper whose sole caller was the knobs runner.
   - Update the summary paragraph, Method step 4, Choice 2, Choice 4 (including what is no longer tested in campaign runs and the `DropRecipient` wait change), and the timer-duration rule in `knobs.md` to describe the three-phase SafetyOnly GST lifecycle (fault-free runs or post-heal recovery tails last at most 15 s, faulted runs at most 30 s across lead-in, fault phase, and tail; neither end fails the run; `R8` and `Out of scope` remain intact).
3. **`consensus/fuzz/experimental/COMPONENTS.md`:**
   - Add `simplex/src/knobs/runner.rs` and `consensus/fuzz/experimental/specs/knobs-safety-only-gst.md` to B25 (Unified three-phase GST), noting SafetyOnly mode, and remove `Knobs` from the runners that keep their own fault timing.
4. **`consensus/fuzz/experimental/simplex/src/knobs/specs/REQUIREMENTS.md`:**
   - Untouched (every requirement R1-R15 and Out of scope remains satisfied verbatim).

---

## 4. Interaction with Existing Tests, Corpus, and Edge Cases

- **Existing acceptance suite (`tests/knobs_acceptance.rs`, `R1`-`R14`):** All 14 acceptance tests pass without modification (`R8` uses `baseline_scenario` + `Plant::Isolate` -> `schedule == None` -> `ended_at == 15 s`, `0` finalizations, no panic; `R9` uses empty input -> `baseline_scenario` -> `schedule == None`; `R11` checks self-determinism; `R12` checks triage equivalence with identical `raw_bytes` -> identical `FaultSchedule`; `R13` checks `old_target_run` untouched).
- **Existing unit tests (`knobs/input.rs`, `knobs/runner.rs`):** All pass without modification.
- **Existing saved corpus of `exp_simplex_cert_mock_knobs`:** Input bytes remain 100% decodable (`FuzzInput::arbitrary` never errors); changing `PLAN_TAG` (`0x5a` -> `0x6d`) intentionally remaps which plan a given seed selects so `plan` and `fault_duration` are independent streams, and faulted scenarios now heal at GST instead of staying partitioned.
- **Safety-only aggressive timers (`leader_timeout = 20 ms`, `certification_gap = 1 ms`):** Under a static/adaptive partition or degraded network, Phase 1 heals cleanly at GST, Phase 2 runs up to `MAX_SLEEP_DURATION` (15 s) for valid configurations (`POST_HEAL_SAFETY_TAIL`, 3 s, for invalid ones), never fails for lack of progress (`R8`), and runs the safety checks of the old target (all 5 for valid configurations, `check_state_bounds` for invalid ones).
- **All-honest degraded runs (`N4F0C4` + `degraded_network = true`):** Automatically gain GST healing via `FuzzInput::degraded_links_active()` (no `N4F1C3` restriction).
- **`Plant::Isolate` + faulted scenario:** Empty `BaselineTopology` ensures GST healing creates zero links, preserving full isolation.

---

## 5. Verification Plan

Strictly within deterministic unit, live behavior, planted-control, and repeatability tests (no lottery-seed reachability tests, no seed-search loops, no golden hashes):

1. **Pure unit tests (`simplex`):**
   - **Pairwise tag distinctness (`simplex/src/lib.rs`, `stream_tags_are_pairwise_distinct`):** assert every stream tag in the workspace tag list (`0x00`, `LEAD_IN_TAG`, `GST_TAG`, `knobs::input::PLAN_TAG`, `knobs::input::SCENARIO_TAG`, and all fault-envelope, gray-failure, and rollback tags) is pairwise unique, directly locking in `PLAN_TAG != GST_TAG`, while keeping the existing `lead_in_tag_differs_from_every_other_tag` untouched.
   - **Runtime deadline budget (`simplex/src/knobs/runner.rs`, `knobs_runtime_timeout_covers_worst_case_gst_and_tail`):** assert `FaultSchedule::latest_gst` (at `MAX_LEAD_IN_BLOCKS`, `LEAD_IN_TIMEOUT`, `SIMPLEX_GST_MAX`) + `MAX_SLEEP_DURATION` + `progress::DEADLINE_MARGIN` fits within (`<=`) `knobs_runtime_timeout`, and that `knobs_runtime_timeout` grows when a schedule's budget exceeds `fuzz_runtime_timeout`.
   - **Withheld-recipient tail target (`simplex/src/knobs/runner.rs`, `knobs_tail_wait_skips_withheld_recipient_and_raises_target`):** assert `knobs_tail_wait` returns `(target, None)` for `BlockFilterChoice::None`, skips the exact `target_idx` participant and raises `wait_target` to `target.max(view + 2)` for `DropRecipient` (both above and below `target`), and handles saturating `u64::MAX` and out-of-bounds indices.
2. **Live three-phase GST behavior and SafetyOnly controls (`simplex/src/knobs/runner.rs`):**
   - **Static no-quorum partition heals under alternative knobs (`static_partition_heals_at_gst_under_alternative_knobs`):** construct a valid `N4F1C3` scenario with a static 2-vs-2 partition (`SetPartition::n4(5)`) and `KnobPlan::of(&[Knob::ViewRetention])` (`view_retention = 1`, default `timeout_retry = 10 s`). Arm `fault_log::arm()`, run `run_planted`, and assert only timing-independent structural properties (no progress assertion under an alternative plan, per `Out of scope`):
     - `fault_log` recorded `1` `Event::Cut` and `1` `Event::Heal` at `GST >= fault_duration`, with all pre-heal views at `0`;
     - all 5 safety checks (`CHECKS`) returned;
     - `observation.retention` used `view_retention == 1`.
   - **Degraded all-honest (`N4F0C4` + `degraded_network = true`) heals at GST (`degraded_all_honest_cluster_heals_at_gst`):** arm `fault_log::arm()`, run `run_planted`, assert `1` `Event::Heal` at `GST >= fault_duration` and all 5 `CHECKS` returned (proving no `N4F1C3` gate).
   - **Aggressive-timer smoke test (`aggressive_timer_plan_heals_and_runs_every_safety_check`):** run a static-cut scenario with `KnobPlan::of(&[Knob::LeaderTimeout, Knob::CertificationGap])` (`20 ms` + `1 ms`), asserting it heals at GST (`fault_log` has `1` `Event::Cut` and `1` `Event::Heal`) and returns all 5 `CHECKS`; the cap-expiry stall path is covered by the `Plant::Isolate` and invalid-configuration tests.
   - **`Plant::Isolate` stays isolated across GST (`plant_isolate_stays_isolated_across_gst`):** run a static-cut scenario with `vec![Plant::Isolate]`, asserting `fault_log` records `Event::Heal`, `observation.finalized` is all zeros (baseline topology had 0 edges, so heal created 0 links), and all 5 `CHECKS` returned; adding `Plant::ProgressCheck` still panics with `"no progress"`.
   - **Fault-free baseline has no GST transition (`fault_free_baseline_has_no_gst_transition`):** arm `fault_log::arm()` on `baseline_scenario`, assert `fault_log.heals == 0` and `fault_log.cuts == 0`.
   - **Invalid configuration heals with short safety tail (`invalid_configuration_heals_with_short_safety_tail`):** run an invalid `N4F3C1` scenario with a static cut (`SetPartition::n4(5)`), asserting `fault_log` records `1` `Event::Cut` and `1` `Event::Heal`, `ended_at` finishes within `POST_HEAL_SAFETY_TAIL` after the heal, and `observation.checks_returned == ["check_state_bounds"]`.
3. **Repeatability and triage equivalence (`simplex/src/knobs/runner.rs` and `simplex/tests/knobs_acceptance.rs`):**
   - `run_planted(x) == run_planted(x)` on scenarios covering static partition, adaptive partition, degraded links, and `DropRecipient` + partition (both with `lead_in_blocks == 0` and `lead_in_blocks > 0`, using the test-only `LEAD_IN` override so no seed search is required).
   - Existing `r1`-`r14` acceptance tests in `tests/knobs_acceptance.rs` pass unmodified (including `r4` distribution, `r8` isolation, `r9` empty default, `r11` repeatability, `r12` triage re-run, `r13` old target untouched).
4. **Validation commands:**
   - `just test -p commonware-consensus-fuzz-simplex -- knobs`
   - `just test -p commonware-consensus-fuzz-simplex --test knobs_acceptance`
   - `just test -p commonware-consensus-fuzz-simplex stream_tags_are_pairwise_distinct`
   - `just test -p commonware-consensus-fuzz-simplex lead_in_tag_differs_from_every_other_tag`
   - `just clippy -p commonware-consensus-fuzz-simplex`
