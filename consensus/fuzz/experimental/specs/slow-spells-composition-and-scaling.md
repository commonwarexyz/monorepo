# Design: Slow-Spell Commutation with Crashes and Scaling for Short Runs

Status: implemented design specification.
Scope: fuzz harnesses only (`consensus/fuzz/experimental/core/`, `consensus/fuzz/experimental/marshal/`, `glue/fuzz/`, `Cargo.lock` if unchanged). No production crate edits.
Companion specifications:
- `consensus/fuzz/experimental/specs/unified-gst-model.md`
- `glue/fuzz/src/stateful/SPEC.md` (R16, R28, Section 7.7)

---

## 1. Goal and Motivation

Slow-link plans (`commonware_consensus_fuzz_core::slow::SlowPlan`) combine per-pair static speed classes with transient latency spells (`Spell`). Each drawn spell starts uniformly across `FAULT_PHASE` (30 s), lasts 5 to 100 ms, and adds up to 5 s of latency via `oracle.update_link` without dropping in-flight messages.

Two harness sites currently leave drawn slow spells mostly or completely inactive:

1. **Stateful database-adapter clogged target (`glue/fuzz/src/stateful/net_faults.rs`):**
   - A restart run in `glue/fuzz` normally finishes within roughly 10 s of simulated time. `NetFaults::plans_of` already scales every drawn `ClogPlan` by `CLOG_SCALE = 3` so clogs fit inside `CLOG_WINDOW / CLOG_SCALE` (10 s).
   - However, `NetFaults::plans_of` calls `SlowPlan::draw(data)` without fitting its spells into the same 10 s window. As a result, roughly two-thirds of drawn spells start after 10 s (and the majority start after typical 3 to 5 s runs finish), even though `SlowPlan::fit_spells(window: Duration)` already exists in `consensus/fuzz/experimental/core/src/slow.rs`.
   - `glue/fuzz/src/stateful/SPEC.md` Section 7.7 explicitly documents the unscaled 30 s spell window, so the spec and code must be updated together.

2. **Marshal crash + slow compound runs (`consensus/fuzz/experimental/core/src/slow.rs` and `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs`):**
   - In `core/src/slow.rs`, plans attached via `slow::prepare` / `slow::start` (used by Simplex) maintain `active_extra: BTreeMap<(usize, usize), Duration>` so that spell starts/ends and topology cuts/re-adds commute cleanly.
   - Plans attached via `slow::attach` / `slow::spells` (used by Marshal) leave `active.phase == None` and run a separate non-phased branch in `link()` and `run_spells()` that does **not** record `active_extra`. Because a mid-spell cut or link re-addition could race with spell end, both `run_standard_disrupter_workload` and `run_coding_disrupter` guard `slow::spells` behind `if runner.is_none() && crash.is_none()`, disabling slow spells completely on every Marshal compound run that also schedules a crash.

This design closes both gaps with one unified commutation mechanism in `core/src/slow.rs`, enables spells during Marshal crash runs, and scales Glue's drawn spells into Glue's 10 s fault window via `SlowPlan::fit_spells`.

---

## 2. Scope and Non-Goals

### In scope
- Unifying `active_extra` tracking across `slow::attach` and `slow::prepare` in `consensus/fuzz/experimental/core/src/slow.rs`.
- Removing the `crash.is_none()` exclusion around `slow::spells` in Marshal's standard and coding runners (`runner.rs`).
- Fitting drawn `SlowPlan` spells into `CLOG_WINDOW / CLOG_SCALE` (10 s) inside `glue/fuzz/src/stateful/net_faults.rs`.
- Amending `glue/fuzz/src/stateful/SPEC.md` (R28 and Section 7.7) and `consensus/fuzz/experimental/COMPONENTS.md` (B16).
- Pure unit tests and deterministic runtime commutation tests following fuzz-crate testing rules.

### Non-goals
- No changes to production crates (`consensus/src/`, `glue/src/`, `p2p/`, `runtime/`).
- No change to `SlowPlan::draw` byte consumption, `PLAN_TAG`, speed class tables (`SIMPLEX_CLASSES`, `MARSHAL_CLASSES`), or `SlowPlan::fit_spells` math.
- No change to Marshal trusted continuations (`runner.is_some()`): continuations still defer their partition until prefix release and remain excluded from `slow::spells` at initial setup.
- No change to Glue's R8 liveness rule: `stateful_cert_mock_restarts_db_clog` remains `HealMode::SafetyOnly(DegradedNetwork)` whenever any non-empty clog or slow plan is armed, and remains bit-for-bit equivalent to `stateful_cert_mock_restarts_db` when both plans are empty.
- No change to Simplex's `prepare`/`start` path (already commutative and fitted into `[0, fault_duration]`). Its cut repairs go through the shared `slow::install` (Section 4.1, step 4), which changes a run only when a repair coincides with a spell's start or end.

---

## 3. Exact Files and Functions

| File | Symbol / Location | Change |
|---|---|---|
| `consensus/fuzz/experimental/core/src/slow.rs` | `link` | Add `active.active_extra` lookup on the non-phased pre-GST branch (`(Some(underlying), None)` when `!active.after_gst`) identical to `SlowPhase::FaultPhase`. |
| `consensus/fuzz/experimental/core/src/slow.rs` | `spawn_spells` / `run_spells` | Remove the `phased` branch split in `run_spells`: always maintain `active.active_extra` on start/end and update only existing links via `oracle.update_link`. |
| `consensus/fuzz/experimental/core/src/slow.rs` | `gst` | Unconditionally call `active.active_extra.clear()` (not only when `active.phase.is_some()`). |
| `consensus/fuzz/experimental/core/src/slow.rs` | `link`, new `resolve` and `install` | Split the computation of `link` into `resolve` (no log entry). Add `install`, which installs a pair's link through `link` and, after an add, updates the link once more when a spell started or ended during the add (Section 4.1, "Repairs during a spell boundary"). |
| `consensus/fuzz/experimental/core/src/utils.rs` | `apply_partition_over_topology` | Install each surviving edge with `slow::install` instead of `set_link` with `slow::link`. |
| `consensus/fuzz/experimental/core/src/slow.rs` | `Active` doc comment, `spells` doc comment, `tests` | Update doc comments to reflect universal cut/crash commutation; add unit tests for `attach` + `spells` commuting with cuts/re-adds and `gst()` clearing `active_extra`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs` | `run_standard_disrupter_workload`, `run_coding_disrupter` | Replace `if runner.is_none() && crash.is_none()` with `if starts_spells(runner.is_some(), crash.is_some())`, a pure helper both runners use, so slow spells run in crash and compound runs. |
| `glue/fuzz/src/stateful/net_faults.rs` | `NetFaults::plans_of`, module docs, `tests` | Call `slow.fit_spells(FAULT_WINDOW)` (`FAULT_WINDOW = CLOG_WINDOW / CLOG_SCALE`) on drawn slow plans (keeping empty/minimal inputs empty); update docs and decode tests to verify fitted spells end by `CLOG_WINDOW / CLOG_SCALE` (10 s). |
| `glue/fuzz/src/stateful/SPEC.md` | R28, Section 7.7 | Document that Glue scales drawn slow spells into the same 10 s window (`CLOG_WINDOW / CLOG_SCALE`) via `SlowPlan::fit_spells`, with minimum spell length 1 ms and non-overlapping retention. |
| `consensus/fuzz/experimental/COMPONENTS.md` | B16 | Update B16 to note that `attach` + `spells` tracks `active_extra` and commutes with Marshal crash cuts, and that Glue fits drawn spells into its 10 s window. |

---

## 4. Detailed Design

### 4.1 Universal Commutation in `core/src/slow.rs`

Every directed pair `(s, r)` with `s < NODES`, `r < NODES`, `s != r` has a single authoritative effective link function during the pre-GST fault window:

```text
effective_link(s, r, base) =
    let class = table[plan.class(s, r)].apply(base);
    let extra = active_extra.get(&(s, r)).copied().unwrap_or(Duration::ZERO);
    Link { latency: class.latency + extra, ..class }
```

This model is already implemented for `SlowPhase::FaultPhase` (`slow::prepare` + `slow::start`). Extending it to `active.phase == None` (`slow::attach` + `slow::spells`) unifies both paths and removes the duplicate `if phased` logic in `run_spells`:

1. **In `link(sender, receiver, base)`:**
   - Before GST (`!active.after_gst`, `active.phase == None`): record `*underlying = Some(base.clone())` and return `effective_link(sender, receiver, base)` (i.e. `class` plus any currently active `active_extra` for `(sender, receiver)`).
   - After GST (`active.after_gst`): `active_extra` has already been cleared by `gst()`, and `link()` continues to return either `base` (when `heal_own` is true via `gst_to_heal`) or `underlying` (via `gst`), preserving existing `SafetyOnly` vs `Progress` heal semantics verbatim.
2. **In `run_spells(...)`:**
   - Remove the `phased: bool` parameter and the `on: Vec<bool>` fallback branch.
   - For every event `(at, start, index)` in sorted `(time, end-before-start, index)` order:
     - Compute `extra = match churn { Churn::Slow => spell.extra, Churn::LossOnly => Duration::ZERO }`.
     - Update `ACTIVE`: if `start`, `active.active_extra.insert((s, r), extra)`; else `active.active_extra.remove(&(s, r))`.
     - Look up `class = class_link(s, r)` (returns `None` if `(s, r)` never had an underlying link).
     - Build `target = Link { latency: class.latency + if start { extra } else { Duration::ZERO }, ..class }`.
     - Call `oracle.update_link(sender, receiver, target).await`.
       - If the link is currently absent (removed by a static cut or a crash cut), `update_link` returns `Err` and does **not** add the link. Because `active_extra` was updated regardless, a subsequent re-addition via `apply_partition` -> `slow::install` -> `slow::link` automatically installs `class + active_extra` while the spell is active, and installs `class` if the spell ended while the link was cut.
       - If the link is present, `update_link` succeeds and logs `LinkCall { ..., spell: Some(elapsed) }`.
   - Note on `Churn::LossOnly`: `active_extra` stores `Duration::ZERO`, so `link()` returns `class` during the spell while `run_spells` still executes the exact same `update_link` cadence at start and end.
3. **In `gst()`:**
   - Abort and await the `Spells` task first (so no spell event can race with clearing state).
   - Set `active.after_gst = true`, unconditionally execute `active.active_extra.clear()`, and if `active.phase.is_some()` set `active.phase = Some(SlowPhase::PostGst)`.
4. **Repairs during a spell boundary (`install`):**
   - A repair of a removed link takes two oracle requests: `update_link`, which fails with `LinkMissing`, then `add_link`. Each request is a send on the simulator's unbounded mailbox followed by a wait for the reply, and the deterministic runtime advances its clock while the reply comes back. A spell that starts or ends between the two requests updates `active_extra`, and its own `update_link` also fails with `LinkMissing`, so the add would install the link computed before that change: a stale spell's extra latency until the next change or GST, or a missing one for the spell's duration.
   - `install` computes the link with `link` and sends `update_link` in one poll; on `LinkMissing` it sends `add_link` with that link and, once the add is done, computes the current link with `resolve` and sends one more `update_link` (logged like a `link` call) if it differs from the link added.
   - Why this suffices: a spell's start or end updates `active_extra` and sends its `update_link` in one poll, and so does each `install` step that computes a link, so the simulator processes the requests in the order their links were computed. Once the add is done the link exists, so every later spell update succeeds and lands after the final `install` update, and a spell change before that point is reflected in the link `resolve` computes. The pair ends on its current link. The update path, with the link present, needs no second request.

#### Commutation Proof (4 Interleavings)

Let `P` be a partition/crash driver (`remove_link` / `apply_partition` -> `slow::install` -> `slow::link`), and `S` be a spell on pair `(s, r)` with extra latency `e`. With `install` (step 4 above), a spell step that lands between the two requests of a re-add counts as before `P.readd`:

| Interleaving | Link state on `(s, r)` after each step | Final state |
|---|---|---|
| `S.start`, `P.cut`, `S.end`, `P.readd` | `class+e` -> absent (`active_extra={e}`) -> absent (`active_extra={}`, `update_link` Err) -> `class` | `class` (exact) |
| `S.start`, `P.cut`, `P.readd`, `S.end` | `class+e` -> absent (`active_extra={e}`) -> `class+e` (`link` adds `e`) -> `class` (`update_link`) | `class` (exact) |
| `P.cut`, `S.start`, `P.readd`, `S.end` | absent -> absent (`active_extra={e}`, `update_link` Err) -> `class+e` (`link` adds `e`) -> `class` | `class` (exact) |
| `P.cut`, `S.start`, `S.end`, `P.readd` | absent -> absent (`active_extra={e}`) -> absent (`active_extra={}`) -> `class` | `class` (exact) |
| Any active spell when `gst()` runs | `gst()` stops `run_spells`, clears `active_extra`, heal calls `slow::install` -> `slow::link` | `base` or `underlying` (exact) |

A spell can never revive a cut link, and a cut/re-add can never clobber an active spell or leave stale extra latency after spell end or GST.

### 4.2 Enabling Slow Spells During Marshal Crash Runs

In `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs`:
- At `run_standard_disrupter_workload` and `run_coding_disrupter`, change:
  ```rust
  if runner.is_none() && crash.is_none() {
      slow::spells(&context, &oracle, &participants);
  }
  ```
  to:
  ```rust
  if starts_spells(runner.is_some(), crash.is_some()) {
      slow::spells(&context, &oracle, &participants);
  }
  ```
  where `starts_spells(continuation, crashes)` is `!continuation`: one pure decision for both runners, which a pure test checks (Section 7).
- Why this is safe in Marshal crash runs:
  - Network links are installed at setup via `setup_network_links` -> `slow::link` (populating `active.underlying` for all directed pairs).
  - During the crash lead-in, all links exist and spells act normally.
  - When `Schedule::cut` runs for a crash (`rollback.rs`), it calls `apply_partition(oracle, participants, Some(&plan.cut), &LINK)`. Cut edges are removed (spells become no-ops on those edges while keeping `active_extra`); surviving edges re-install via `slow::link` and preserve any active spell's `active_extra`.
  - When the crashed node restarts behind the cut, its network registrations re-attach to the simulated oracle without altering links.
  - At GST, `progress::heal` calls `slow::gst_to_heal()` (or `slow::gst()` for `SafetyOnly`), which stops the spells task and clears `active_extra`, then heals all edges via `apply_partition(..., None, &LINK)`.
  - Ingress pacing (RD-1 / RD-2): `clog::Receiver`'s per-sender pacer (`core/src/clog.rs`) already bounds every origin's delivery burst after a slow spell to `capacity / 4` (one quota burst); a plain receiver then delivers that origin at the quota's rate, and a held receiver queues the rest and drains it at the receiver-wide pace, at most four messages (at most half of `capacity`) at one instant, so spell releases cannot overflow shard or buffered-broadcast mailboxes.

### 4.3 Scaling Slow Spells in Glue (`glue/fuzz/src/stateful/net_faults.rs`)

In `glue/fuzz/src/stateful/net_faults.rs`:
- Define the shared Glue fault window constant alongside `CLOG_SCALE`:
  ```rust
  /// Every drawn clog and slow spell ends within this window from the network's
  /// start: the clogs' window divided by [`CLOG_SCALE`], 10 s, about the length
  /// of a restart run.
  pub const FAULT_WINDOW: Duration = clog::CLOG_WINDOW.checked_div(CLOG_SCALE).unwrap();
  ```
  It is defined from the clogs' window, so the clog and slow windows cannot drift apart and no equality test is needed.
- In `NetFaults::plans_of(data: &[u8])`:
  ```rust
  let slow = if data.len() <= minimum {
      SlowPlan::default()
  } else {
      let mut plan = SlowPlan::draw(data);
      plan.fit_spells(FAULT_WINDOW);
      plan
  };
  ```
- Properties inherited directly from `SlowPlan::fit_spells` (`core/src/slow.rs`):
  1. Empty and minimal inputs (`data.len() <= minimum`) still return `SlowPlan::default()` -> `slow.is_empty() == true` -> exact equivalence with `stateful_cert_mock_restarts_db` (including I16 when `prune == None`) is preserved.
  2. Speed classes (`classes`), churn mode, pairs, and extra latencies (`extra`) are unchanged.
  3. Every spell's `start` and `length` are scaled by `FAULT_WINDOW / FAULT_PHASE = 1 / 3` (`length` clamped to `>= 1 ms` and `<= FAULT_WINDOW`, `start` clamped to `<= FAULT_WINDOW - length`), so `spell.end() <= FAULT_WINDOW` (10 s) for every spell.
  4. Any spell that the 1 ms floor causes to overlap an earlier spell on the same directed pair is dropped, preserving `SlowPlan`'s non-overlapping per-pair invariant.
  5. Idempotence: calling `fit_spells(FAULT_WINDOW)` a second time is a no-op.
  6. Note that Glue's `restarts_db_clog` has no GST heal when plans are non-empty, and no other link mutation runs in Glue; spells update links in place via `update_link` without dropping in-flight messages, and `clog::Receiver` paces post-spell bursts to preserve I15.

### 4.4 Glue Specification Amendment (`glue/fuzz/src/stateful/SPEC.md`)

- **R28:** Note that both clogs and slow spells are drawn from the consensus fuzzers' 30 s window and scaled into the first 10 s of the run (`CLOG_SCALE = 3` for clogs; `SlowPlan::fit_spells(10 s)` for slow spells, with 1 ms minimum spell length and non-overlapping retention).
- **Section 7.7 item 2 (Faults):** Replace:
  > "It also gives some pairs spells of up to 5 s more latency, each lasting 5 to 100 ms and starting within 30 s."
  with:
  > "It also gives some pairs spells of up to 5 s more latency, drawn over 30 s with lengths of 5 to 100 ms and fitted via `SlowPlan::fit_spells` into the first 10 s of the run (each length scaled by `1/3` with a 1 ms floor, each spell ending by 10 s, and any spell that the floor makes overlap an earlier spell on its pair dropped)."

---

## 5. Invariants and Oracles

| Invariant / Check | Where enforced | Impact of this change |
|---|---|---|
| No spell revives a cut link | `core/src/slow.rs` (`oracle.update_link`) | Preserved and now holds unconditionally in both `attach` and `prepare` modes. |
| Commutation of spells and cuts/crashes | `core/src/slow.rs` (`active_extra` in `link` + `run_spells`, `install`) | Newly enforced for `attach` + `spells` (Marshal crash/compound runs), and for repairs that coincide with a spell boundary in both modes (the Simplex adaptive cuts included). |
| Post-GST link restoration (`check_log`, `check_log_healed`) | `core/src/slow.rs` (`gst`, `gst_to_heal`) | Preserved: `gst()` unconditionally clears `active_extra` before heal links are installed. |
| Marshal RD-1 / RD-2 (no dropped decoded shards/blocks at full ingress mailbox) | `core/src/clog.rs` pacer + `core/src/ingress.rs` | Preserved: every receiver paces per-origin bursts after slow spells. |
| Glue I1-I4, I9, I13, I14, I15, R8/I16 equivalence on empty plans | `glue/fuzz/src/stateful/{invariants.rs,net_faults.rs,restarts.rs}` | Preserved unchanged; empty/minimal inputs still yield empty plans and check I16 when unpruned. |

---

## 6. False-Positive Avoidance and Edge Cases

1. **`slow::check_log_healed` on non-spell links during an active spell:**
   - `check_log_healed` (`core/src/slow.rs`) inspects the last `!after_gst && spell.is_none()` call per pair and expects `table[class].apply(&base)`.
   - Existing callers of `check_log_healed` in `core/src/progress.rs`, `marshal/.../runner.rs`, and `simplex/src/` do **not** call `apply_partition` while a spell is active; their tests pass unchanged.
   - A test of `apply_partition` re-adding a link mid-spell under `attach` compares the pair's links with those of the same run under `prepare` (`attached_spells_and_cuts_commute`), whose values `spells_and_cuts_commute` in `core/src/slow.rs` checks.
2. **Corpus / golden compatibility:**
   - **Glue:** Changing `NetFaults::plans_of` to fit spells into 10 s intentionally changes spell timing on existing Glue inputs longer than `minimum`. All Glue unit tests in `glue/fuzz/src/stateful/net_faults.rs` that check drawn plans must be updated to check the fitted 10 s window (`spell.end() <= FAULT_WINDOW`). Explicit-plan tests (`NetFaults { slow: SlowPlan::new(...), .. }`) do not pass through `plans_of` and remain unchanged.
   - **Marshal:** Removing `&& crash.is_none()` intentionally activates spells on `exp_marshal_e2e_*_compound` runs that draw both `Axes::SLOW` and a crash. Check existing tests in `marshal/src/marshal/end_to_end/compound.rs` (if any pin exact `slowed` counts or display strings across crash+slow seeds, verify whether they still pass or update only if pinned to the old disabled-spell count).
3. **Zero-duration or overlapping spells after scaling:**
   - Handled inside `SlowPlan::fit_spells`: every kept spell has `length >= 1 ms`, `spell.end() <= FAULT_WINDOW`, and strict per-pair non-overlap (`earlier.end() <= spell.start`).
4. **Glue `slowed` counter under `NetFaultsReport`:**
   - `net_faults.rs` (`slowed`) counts `LinkCall` entries with `call.spell.is_some()` or non-default latency/jitter. With spells fitted into 10 s, more spells execute before a run ends; `NetFaults::run` and R28 remain satisfied because R28 permits any `>= 0` count and does not assert a fixed spell count.

---

## 7. Controls and Allowed Tests

All tests MUST stay strictly within the four allowed fuzz-crate test kinds (pure harness tests, live repeatability/equivalence, deterministic planted-fault controls asserting only an invariant ID or panic prefix, and fast no-panic smokes). No live outcome assertions or positive-counter gates on fuzzing runs.

1. **Tests in `consensus/fuzz/experimental/core/src/slow.rs`:**
   - `attached_spells_and_cuts_commute` (live equivalence): runs the spell of `spells_and_cuts_commute` with `slow::attach` + `slow::spells` and with `prepare` + `start`, without a cut and under each of the four interleavings (`S.start`/`P.cut`/`S.end`/`P.readd`, `S.start`/`P.cut`/`P.readd`/`S.end`, `P.cut`/`S.start`/`P.readd`/`S.end`, `P.cut`/`S.start`/`S.end`/`P.readd`), and checks that both runs install the same links on the pair after the `prepare` run's lead-in link, and that the pair has a link just before the repair in neither or both. It compares two runs instead of listing the latencies, so it pins no timed outcome of its own.
   - `a_repair_at_a_spell_boundary_installs_the_current_link` (live equivalence, a control for step 4): for both attach modes, repairs the cut pair at every millisecond from 10 ms before to 10 ms after each boundary of the spell and checks that the last link installed on the pair 500 ms after the boundary is the one the run without a cut ends on. Without `install` a repair 2 ms before the spell's start leaves the pair on its class link for the whole spell.
   - `attached_gst_clears_active_extra` (pure harness): records a spell's extra latency on a pair under `slow::attach`, as the spell task does at a spell's start, checks that a link installed then is the class link plus that extra latency and that another pair keeps its class link, calls `slow::gst()` (or `slow::gst_to_heal()`), then verifies that the extra latency is cleared and that `slow::link` returns `underlying` (or `base` after `gst_to_heal`). After GST `slow::link` never reads the extra latency, so the cleared state is checked directly.
   - In `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs`, `spells_start_in_crash_runs_and_never_in_continuations` (pure harness): `starts_spells`, the decision both runners use, starts spells without a continuation with and without a crash, and never with a continuation. Restoring the crash gate in `starts_spells` makes it fail.
2. **Pure decode tests in `glue/fuzz/src/stateful/net_faults.rs`:**
   - Update `plans_of` decode test to verify that for drawn inputs longer than `minimum`, every spell in `slow.spells()` satisfies `!spell.length.is_zero()` and `spell.end() <= FAULT_WINDOW` (`CLOG_WINDOW / CLOG_SCALE`), pairs have no overlapping spells, classes match `SlowPlan::draw(data)`, and empty/minimal inputs still yield `SlowPlan::default()`.
3. **Repeatability / equivalence tests (existing + verified):**
   - `glue/fuzz/src/stateful/net_faults.rs`: existing `a_faulted_run_is_reproducible` and empty-plan equivalence tests remain passing.
   - `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/compound.rs`: `a_crash_run_with_spells_is_reproducible` runs the checked input twice on each stack with an explicit crash and an explicit spell on every pair that lasts from before the cut to after the restart, and compares the slow links and the end-of-run steps of the two runs. The existing `a_compound_run_is_reproducible` also covers crash and slow compound inputs.
4. **No-panic smoke (live):**
   - Existing `marshal` compound and `glue` `restarts_db_clog` smokes pass without panics.

---

## 8. Local Verification and Acceptance Criteria

Run targeted crate checks locally (whole-workspace `just lint` stays with CI):

1. **Formatting and `Cargo.toml` lint:**
   - `just check-fmt`
   - `just check-toml-fmt`
   - `zepter run check && zepter format features`
2. **Crate clippy and docs:**
   - `just clippy -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal -p commonware-glue-fuzz`
   - `just check-docs -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal -p commonware-glue-fuzz`
3. **Targeted unit tests:**
   - `just test -p commonware-consensus-fuzz-core slow::`
   - `just test -p commonware-consensus-fuzz-marshal compound`
   - `just test -p commonware-glue-fuzz net_faults`
4. **Fuzz target builds and 60 s empty-corpus runs:**
   - Build and run for 60 s each on an empty corpus (zero crashes/panics):
     - `consensus/fuzz/experimental/marshal`: `exp_marshal_e2e_standard_deferred_cert_mock_compound`
     - `consensus/fuzz/experimental/marshal`: `exp_marshal_e2e_coding_cert_mock_compound`
     - `glue/fuzz`: `stateful_cert_mock_restarts_db_clog`

### Acceptance criteria
- Every `NetFaults::plans_of` slow spell ends within `10 s` (`CLOG_WINDOW / CLOG_SCALE`), while empty/minimal inputs remain fault-free and preserve R8/I16 equivalence.
- `slow::attach` + `slow::spells` tracks `active_extra`, commutes with cuts/crashes (a repair at a spell boundary included), clears `active_extra` on `gst()` / `gst_to_heal()`, and Marshal executes slow spells during crash+slow compound runs.
- `glue/fuzz/src/stateful/SPEC.md` (R28, Section 7.7) and `consensus/fuzz/experimental/COMPONENTS.md` (B16) match the implementation.
- All unit tests, lints, docs, fuzz builds, and 60 s empty-corpus runs pass cleanly with zero production-code edits.

---

## 9. Risks and Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Activating slow spells during Marshal crash+slow compound runs triggers RD-1/RD-2 mailbox overflow | Low | Per-sender pacing in `clog::Receiver` caps each origin's spell release burst to `capacity / 4`; a plain receiver then delivers the quota's rate, and a held receiver drains the rest at the receiver-wide pace, at most four messages per instant. |
| Activating slow spells in Glue 10 s window causes unexpected I15 drops or timeout in `restarts_db_clog` | Low | Glue wraps all channels in `clog::Receiver` (paced) and runs `restarts_db_clog` in `HealMode::SafetyOnly(DegradedNetwork)` with bounded `SAFETY_TAIL_WINDOW = 15 s` whenever any plan is non-empty; verified by 60 s empty-corpus run. |
| Existing Marshal compound unit tests assert an exact `slowed` count on a crash+slow seed | Low-Medium | Inspect `compound.rs` tests; if a test pins a pre-change `slowed` count solely because spells were skipped under crash, note it explicitly and keep only allowed repeatability/pure assertions. |
