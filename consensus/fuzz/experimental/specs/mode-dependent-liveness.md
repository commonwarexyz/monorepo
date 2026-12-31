# Design: Mode-Dependent Liveness Expansion for Marshal and Narrow Twins Mutator

Status: Part 1 (Marshal) and Part 2 (Simplex `TwinsRole::Mutator`) are implemented.
Scope: fuzz harnesses only (`consensus/fuzz/experimental/core/`, `consensus/fuzz/experimental/simplex/`, `consensus/fuzz/experimental/marshal/`, `consensus/fuzz/experimental/COMPONENTS.md`). No production crate edits.
Shared table: `consensus/fuzz/experimental/core/src/mode_liveness.rs` (Section 10).
Companion specifications:
- `consensus/fuzz/experimental/specs/unified-gst-model.md`
- `consensus/fuzz/experimental/core/src/workloads/specs/features/liveness.md`

Citations name a file and an item, never a line number.

---

## 1. Goal and Motivation

Several end-to-end consensus fuzz harnesses dropped liveness checks wholesale whenever protocol extensions were sampled, even for extensions whose protocol specification preserves post-GST liveness under `n = 4, f = 1`:

1. **Marshal `Liveness::sampled` (`consensus/fuzz/experimental/marshal/src/marshal/end_to_end/invariants.rs`, `Liveness::sampled`):**
   - Before this change it returned `Liveness::Checked` **only** when all three of the following held:
     - `handoff.is_wait()` (`Handoff::Wait`),
     - `optimistic_views.is_zero()` (zero intra-term lookahead), and
     - `term_length == TermLength::ONE` (single-view rotating terms).
   - Across `MarshalDisrupterInput` (`term_length` in `1..=4`, `handoff` uniform over `{Wait, Stage, Vote}`, `optimistic_views` zero half the time and positive otherwise) and `MarshalTwinsInput`, this single gate disabled post-GST liveness checks on roughly 90% or more of all sampled Marshal runs (including the `disrupter`, `clog`, `slow`, `crash`, `compound`, `twins`, `coding_twins`, `split_header` and `ring` targets).
   - Among those three axes, **only `Handoff::Vote` can lose a term to a Byzantine outgoing leader** (`consensus/src/lib.rs`, `Handoff::Vote`: "If the quorum needs a validator whose window does not reach the vote yet, the incoming term times out"). Under the cyclic round robin that loss is bounded to two consecutive terms (Section 10.2). `Handoff::Stage` (which withholds the proposer's vote until the parent certifies or finalizes, `consensus/src/lib.rs`, `Handoff::Stage`) and `Terms::stable` with `optimistic_views` preserve bounded post-GST progress under `N4F1C3` with honest applications (`ApplicationChoice::AlwaysAccept`).
   - `compound.rs`, `liveness`, mirrors `Liveness::sampled` to decide whether `FaultBudget` enters `Phase::SafetyOnly`, so keeping both sites synchronized extends checked `FaultBudget` liveness to `Handoff::Stage`, multi-view terms and optimistic lookahead as well.

2. **Simplex `TwinsRole::Mutator` (`consensus/fuzz/experimental/simplex/src/lib.rs`, `observe_liveness`):**
   - A blanket liveness check across all `TwinsRole::Mutator` inputs is **not** justified while arbitrary configurations or a `Disrupter` without a fault bound run. A bounded post-prefix liveness contract (`N4F1C3`, a Disrupter that acts only on the fault views it samples, every honest application certifying, a run the shared table checks, post-prefix progress counted strictly after `prefix_end`) holds under every term length, lookahead and handoff the table admits, and a zero-false-alarm probe validates it (Section 4.5).

This design specifies:
- **Marshal:** `Liveness::sampled` checks post-GST / post-prefix liveness under every handoff (`Wait`, `Stage` and `Vote`) across all sampled `term_length` and `optimistic_views` values, while `ApplicationChoice::Faulty` on the disrupter targets and non-zero `HeightOffset` on the block-dissemination target stay `Liveness::SafetyOnly` (a Ring block that honest nodes refuse keeps the basic target's decision, Section 6.6), with the epoch ceiling handled on the Twins wait as on the disrupter (Section 6.7). Simplex and Marshal take the decision from one shared table (Section 10).
- **Simplex:** the Standard liveness decision goes through the shared table (Section 10) and has the same outcome for every scheme. `TwinsRole::Mutator` checks post-prefix liveness on the runs `should_check_twins_mutator_liveness` admits and safety only on every other run (Section 4.5).

---

## 2. Scope and Non-Goals

### In scope (Part 1)
- Updating `Liveness::sampled` and its doc comments / unit tests in `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/invariants.rs`.
- Verifying every caller of `Liveness::sampled` in Marshal (`runner.rs`, `compound.rs`, `twins/mod.rs`, `twins/coding.rs`) and ensuring window sizing, `FaultBudget` mode and the Twins target's room in the epoch (`twins/stack.rs`) stay sound across all newly checked combinations.
- Keeping the Marshal module and target docs (`end_to_end/mod.rs`, `runner.rs`, `compound.rs`, `twins/mod.rs`, `twins/coding.rs`) and `consensus/fuzz/experimental/COMPONENTS.md` consistent with the new `Liveness::sampled` contract.
- Keeping the Ring workload acceptance test `r14_workload_checks_safety_only_not_progress` (`consensus/fuzz/experimental/marshal/src/integration/workloads_acceptance.rs`) on a safety-only run: it makes its run safety-only with `ApplicationChoice::Faulty`.

### In scope (Part 2)
- The post-prefix contract of Simplex `TwinsRole::Mutator` and its zero-false-alarm probe (Section 4.5), separable from Part 1.

### Non-goals
- No changes to production crates (`consensus/src/`).
- **Do NOT** check liveness for `Handoff::Vote` under a scheduled non-cyclic elector with a fault (Section 10.1, rule 11): `Handoff::Vote` trusts the outgoing leader not to equivocate and can legally time out an incoming term if the outgoing leader stalls or if a needed voter's admission window does not reach the early vote (`consensus/src/lib.rs`, `Handoff::Vote`), and such an elector does not bound how many terms that costs.
- **Do NOT** enable liveness for `ApplicationChoice::Faulty` on the disrupter targets or non-zero `HeightOffset` (block-dissemination forged-height runs).
- **Do NOT** alter `MAX_REQUIRED = 19` (`BLOCKS_PER_EPOCH = 20`), the `post_gst_measurement` epoch-ceiling exclusion, the headroom early heal, or the `rollback.rs` pinned input layout.
- **Do NOT** check `TwinsRole::Mutator` liveness outside `should_check_twins_mutator_liveness` (Section 4.5).

---

## 3. Exact Files and Functions

### Part 1: Marshal Mode-Dependent Liveness (implemented)

| File | Symbol | Change |
|---|---|---|
| `consensus/fuzz/experimental/core/src/mode_liveness.rs`, `consensus/fuzz/experimental/core/src/lib.rs` | `SafetyOnlyReason`, `LivenessDecision`, `ElectorKind`, `ModeLivenessInput`, `evaluate`, the `mod` line | The shared table (Section 10.1) and its unit tests: every reason, the precedence of every pair of rules, the three conditions of rule 11, and term length and lookahead deciding nothing. |
| `consensus/fuzz/experimental/simplex/src/lib.rs` | `elector_kind`, `standard_liveness`, `should_bound_standard_liveness_for`, `should_bound_standard_liveness`, `run_standard_once_armed`, `run_audited_standard_once_armed`; tests `elector_kinds_follow_the_elector_mode`, `standard_liveness_follows_the_shared_table` | The Simplex Standard decision goes through the table with the scheme's elector kind (`Dynamic` when `elector::Mode::early` is `None`, else `Cyclic`); `run_standard_once_armed` and `run_audited_standard_once_armed` use the scheme's kind for their `HealMode`, the round-robin-only callers the cyclic one. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/invariants.rs` | `Liveness`, `Liveness::mode`, `Liveness::decide`, `Liveness::sampled` | `Liveness` is the shared table's decision without its reason (`From<LivenessDecision>`). `Liveness::mode` gives a marshal run's modes (the armed committee, `committee::armed`, which is `N4F1C3` unless a certificate-mock disrupter entry draws another, `committee.rs`, `arm`; `ElectorKind::Cyclic`; every other axis liveness-safe; the standard disrupter runner replaces the elector with its engines' kind, `modes::elector_kind`), `Liveness::decide` takes `mode_liveness::evaluate`'s decision, and `Liveness::sampled` returns `Liveness::Checked` for every handoff, `optimistic_views` and `term_length`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/invariants.rs` | tests `liveness_sampled_matches_protocol_contract`, `liveness_keeps_the_table_decision` | Pure unit tests: every handoff x term length `1..=4` x lookahead `0..=term_length + 2` is checked; a rejecting application, a forged workload, a persistent channel cut, an aggressive plan or pruning makes a `Vote` run safety-only. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs` | module docs, `run_standard_disrupter_workload`, `run_coding_disrupter`, target docs | Each runner builds its `ModeLivenessInput` (`accepting_application` from `ApplicationChoice`, `forged_workload` from a nonzero `HeightOffset` on the block-dissemination target or `workload.safety_only()`, `channel_cut_liveness_safe` from `channel_cut::is_persistent()`) and takes the decision through `hetero::Settings::liveness`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/runner.rs` | tests `stage_stall_fails_liveness`, `coding_stage_stall_fails_liveness`, `vote_stall_fails_liveness`, `coding_vote_stall_fails_liveness`, `faulty_vote_stall_stays_safety_only`, `vote_runs_pass_and_repeat` | Planted-fault controls, a live repeatability check and no-panic smokes (Section 7). |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/compound.rs` | `liveness`, module docs, tests `prepare_keeps_checked_budget_for_stage_and_stable_terms`, `a_vote_compound_run_passes_and_repeats` | `liveness` builds the run's modes with `accepting_application = application == AlwaysAccept` and takes the decision through `hetero::Settings::liveness`. A pure unit test confirms `prepare` keeps `FaultBudget` out of `Phase::SafetyOnly` for `Stage` and `Vote` + multi-view term + optimistic lookahead and enters `Phase::SafetyOnly` for `ApplicationChoice::Faulty`. `prepare` takes no stack, so it decides the same for the standard and coding compound runs. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/hetero.rs` | `Settings::liveness`, test `aggressive_plans_check_safety_only_and_vote_handoffs_stay_checked` | `Settings::liveness` sets `hetero_liveness_safe` from the plan and `any_honest_votes_early` from the honest engines' own handoffs, and decides through the shared table. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/multi_epoch.rs` | `liveness` | The run's modes add `prune_completed_epochs` and `channel_cut_liveness_safe`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/twins/mod.rs` | `observe_liveness`, target docs, tests `stage_twins_stall_fails_liveness`, `stage_twins_run_passes`, `vote_twins_stall_fails_liveness`, `vote_twins_runs_pass_and_repeat` | `observe_liveness` passes `Liveness::sampled(self.input.handoff, self.input.optimistic_views, self.input.term_length)` to `wait_for_liveness`. The faulty application acts only inside the scripted prefix (Section 6.2), so the Twins runs keep `accepting_application`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/twins/coding.rs` | `observe_liveness`, target docs | Same as `twins/mod.rs`: `FaultyConfig` acts only inside the scripted prefix (Section 6.2). |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/twins/stack.rs` | `post_prefix_progress`, `PostPrefix`, `post_prefix`, `wait_for_liveness` | The epoch ceiling rule of `post_gst_measurement` for the Twins wait (Section 6.7). `runner.rs` `report_unmeasured` becomes visible to the module. Test `post_prefix_counts_the_epoch_ceiling_as_done` in `twins/mod.rs`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/mod.rs` | module docs | The liveness paragraph follows the new contract. |
| `consensus/fuzz/experimental/marshal/src/integration/workloads_acceptance.rs` | `r14_workload_checks_safety_only_not_progress` | Its safety-only run uses `ApplicationChoice::Faulty`. |
| `consensus/fuzz/experimental/COMPONENTS.md` | B24, B31, D2, D5, D9 and D11 notes | Document the shared table (B31) and the `Liveness::sampled` contract (every handoff, any `term_length`, any `optimistic_views` -> `Checked`). |

### Part 2: Probe-Gated Simplex `TwinsRole::Mutator` Post-Prefix Liveness (implemented)

| File | Symbol | Change |
|---|---|---|
| `consensus/fuzz/experimental/simplex/src/lib.rs` | `should_check_twins_mutator_liveness` | The predicate of Section 4.5, including the bounded Disrupter strategies. |
| `consensus/fuzz/experimental/simplex/src/lib.rs` | `observe_liveness` | `TwinsRole::Mutator` enters post-prefix liveness only when `should_check_twins_mutator_liveness` holds, counting finalized views **strictly after `prefix_end`** as `TwinsRole::Campaign` does. Unchecked runs record `LIVENESS_SAFETY_ONLY`; checked runs that pass record `LIVENESS_CHECKED`. |
| `consensus/fuzz/experimental/simplex/src/lib.rs` | `run_twins_full` | A checked `TwinsRole::Mutator` run gets the runtime timeout `window + progress::DEADLINE_MARGIN`, as a campaign does, so `NO_POST_PREFIX_PROGRESS` fires before the runtime times out. |
| `consensus/fuzz/experimental/simplex/src/lib.rs` | tests `twins_mutator_liveness_follows_its_predicate`, `twins_mutator_without_progress_names_its_failure`, `unchecked_twins_mutator_runs_check_safety_only`, `checked_twins_runs_pass_and_repeat`, `twins_mutator_checks_long_terms_lookahead_and_vote`, `twins_mutator_window_scales_with_the_term_length` | Section 7, item 5. |
| `consensus/fuzz/experimental/COMPONENTS.md` | B18 and C1 notes | The Mutator wait goes through the progress gate. |

---

## 4. Detailed Design

### 4.1 Protocol Soundness Argument for Marshal `Liveness::sampled`

Every Marshal end-to-end target that calls `Liveness::sampled` runs `N4F1C3` (`NUM_VALIDATORS = 4`, 3 honest validators, 1 Byzantine validator, quorum = 3) with `RoundRobin` leadership (`consensus/src/fuzz/simplex/schemes.rs`, `round_robin`): rotating single-view terms (`RoundRobin::default()`, `Terms::rotating`, no optimistic window) for `term_length == 1`, and stable terms (`with_term`, i.e. `Terms::stable`, which requires a length above one, with a 12 s stall timeout) for `2 <= term_length <= MAX_TERM_LENGTH` (`4`, `continuation::MARSHAL_MAX_TERM_LENGTH`); `optimistic_views` in `0..=term_length + 2`, and `handoff` in `{Wait, Stage, Vote}`:

1. **`Handoff::Wait`:** Standard wait-for-parent-certification handoff. Always live after GST.
2. **`Handoff::Stage`:** The incoming leader may build and relay a candidate block for the term-start view while the outgoing term's final view is uncertified, **but withholds its notarize vote until the parent certifies or finalizes** (`consensus/src/lib.rs`, `Handoff::Stage`).
   - If the outgoing leader is Byzantine and stalls, withholds, or equivocates, the parent view times out and nullifies. The incoming honest leader abandons the candidate (`HandoffAbandonedReason::ParentNullify` / `AncestryInvalidated` / `AncestrySuperseded`, `consensus/src/simplex/metrics.rs`), rebuilds on the certified ancestor, and votes normally ("A replacement parent can then be proposed on", `consensus/src/simplex/mod.rs`, Pipelined Handoff).
   - No honest node's vote is cast early, so none is stranded outside an admission window. A `Stage` candidate is relayed once; a validator that loses that copy cannot vote for it before it is notarized, and the view times out. After GST every honest link is loss-free, and each validator's per-sender cache (`DEQUE_SIZE = 10` in the standard stack, `peer_buffer_size = 64` in the coding stack) holds the incoming leader's few sends between its relay and the parent's certification. Therefore `Handoff::Stage` preserves bounded post-GST liveness.
3. **`Handoff::Vote`:** The incoming leader broadcasts its notarize vote *before* parent certification and consensus does not resend that early vote (`consensus/src/lib.rs`, `Handoff::Vote`). Under a Byzantine outgoing leader or post-GST view skew, honest nodes can legally nullify the incoming term. Under the cyclic round robin the term after it has an honest leader with an honest predecessor, so at most two consecutive terms fail to finalize (Section 10.2), and the run stays checked.
4. **Rotating (`term_length == 1`) and stable (`2 <= term_length <= 4`) terms:**
   - Under `RoundRobin`, at most 1 of every 4 terms is led by the Byzantine node.
   - When the Byzantine node leads a term (up to 4 views), honest nodes time out its stalled views (`LEADER_TIMEOUT = 1 s`, `CERTIFICATION_TIMEOUT = 2 s`) and form a nullification quorum (`skip.timeout = 11 s` upper bound on staggered recovery), advancing into the next honest leader's term. A Byzantine stable leader can instead keep every per-view timer satisfied while no finalization forms (`consensus/src/simplex/elector.rs`, `Terms::stable`); the 12 s stall timeout then makes each honest node nullify, which evicts the leader for the rest of its term. Under rotating terms the next view's leader bounds that stall to one view.
   - In an honest leader's term, all 3 honest validators have loss-free post-GST links (`LINK = 100 ms +/- 1 ms`, guaranteed by `progress::heal(..., HealMode::Progress)`, which calls `slow::gst_to_heal()`). Unless the Byzantine validator interferes, every view of the honest term certifies and finalizes within a few hundred milliseconds; the last two bullets of item 5 cover its partial quorums, withheld votes and abstentions, which apply under any lookahead.
5. **`optimistic_views > 0` (intra-term optimistic lookahead):**
   - Lookahead only allows a stable leader to propose mid-term views `v + 1 ..= v + optimistic_views` ahead of parent certification within its own term.
   - Under `ApplicationChoice::AlwaysAccept`, every honest leader's proposals verify and certify `true` on all 3 honest nodes, so optimistic pipelining only accelerates honest terms and never causes an honest term to reject its own parent.
   - If the Byzantine leader proposes invalid or withheld blocks during its term, honest nodes nullify its term via the same view/certification timeouts as `optimistic_views == 0`.
   - Simplex does not promise that every view, or every honest-led term, finalizes under `f > 0`. With quorum three, the Byzantine validator and two honest validators can notarize (and certify) a view while the third honest validator has not voted, and the Byzantine validator can then withhold its finalize vote: that view is notarized but not finalized, and does not count by itself. A voting Byzantine node can also let a leader and one honest peer run past the third honest node's admission window, and an abstention then nullifies a view.
   - The checked property is weaker than per-view finality: each measured honest node must deliver its target height within the window. It holds because the Byzantine validator cannot keep finality from the three honest validators for long. A certificate it helps to form reaches the lagging honest validator over loss-free links (and through the certificate resolver), so every honest validator advances. Once it withholds or abstains, a view needs all three honest validators: after at most one nullified view (a timeout of at most `CERTIFICATION_TIMEOUT`) they are back in step, notarize the honest leader's proposal within a few link delays, well inside `LEADER_TIMEOUT`, and each of them, having notarized and not nullified the view, casts its finalize vote, so the view finalizes from honest votes alone. A view left unfinalized for longer is cut short by the stall timeout (stable terms) or the next leader (rotating terms). Finalizing a block finalizes its ancestry, and marshal delivers the notarized but unfinalized ancestors in height order once a descendant finalizes, so the blocks of partial-quorum views count once a later view finalizes. Section 4.3 bounds the total delay against the windows.

### 4.2 Exact `Liveness::sampled` Implementation

```rust
impl Liveness {
    pub(crate) fn mode(
        handoff: Handoff<()>,
        optimistic_views: ViewDelta,
        term_length: TermLength,
    ) -> ModeLivenessInput {
        let committee = committee::armed();
        ModeLivenessInput {
            configuration_valid: committee.is_valid(),
            faults: committee.faults,
            elector: ElectorKind::Cyclic,
            handoff,
            any_honest_votes_early: handoff == Handoff::Vote(()),
            term_length,
            optimistic_views,
            accepting_application: true,
            forged_workload: false,
            withheld_block: false,
            knobs_liveness_safe: true,
            hetero_liveness_safe: true,
            congestion_liveness_safe: true,
            channel_cut_liveness_safe: true,
            fault_profile_liveness_safe: true,
            prune_completed_epochs: false,
        }
    }

    pub(crate) fn decide(mode: ModeLivenessInput) -> Self {
        mode_liveness::evaluate(mode).into()
    }

    pub(crate) fn sampled(
        handoff: Handoff<()>,
        optimistic_views: ViewDelta,
        term_length: TermLength,
    ) -> Self {
        Self::decide(Self::mode(handoff, optimistic_views, term_length))
    }
}
```

A runner that samples more axes starts from `Liveness::mode` and changes them (`ModeLivenessInput { accepting_application: .., ..Liveness::mode(..) }`).

### 4.3 Post-GST Window Budget Verification

Existing Marshal timeouts cover worst-case multi-view Byzantine terms without resizing:

- Engine timers (`twins/stack.rs`, the engine `config::Config` in the honest stack, and its constants; the coding stack in `coding_stack.rs` uses the same values):
  - `LINK = 100 ms +/- 1 ms`
  - `LEADER_TIMEOUT = 1 s`
  - `CERTIFICATION_TIMEOUT = 2 s`
  - `timeout_retry = 10 s`
  - `skip.timeout = 11 s`
  - stall timeout of stable terms `= 12 s` (`consensus/src/fuzz/simplex/schemes.rs`, `round_robin`)
  - `FETCH_TIMEOUT = 1 s`, `FETCH_RETRY_DELAY = 100 ms`
- Worst-case post-GST recovery to `MAX_REQUIRED = 19` blocks (or `trailing_blocks <= 3` in Twins) with `MAX_TERM_LENGTH = 4`:
  - At worst, post-GST starts inside a Byzantine term (1 term skip <= ~15 s including staggered `timeout_retry` / `skip.timeout`, or the 12 s stall timeout of a Byzantine stable leader that withholds finality), followed by honest terms producing 1 to 4 blocks each in < 2 s per term. Each Byzantine abstention after a partial quorum costs at most one nullified view (<= `CERTIFICATION_TIMEOUT`).
  - With `term_length = 1` (1 in 4 views Byzantine, so at most 7 Byzantine views across 19 blocks, each bounded by per-view timers), total post-GST time is < 50 s. With stable terms the worst case is `term_length = 2`: 19 blocks need about 10 honest terms, interleaved with at most 4 Byzantine terms of at most ~15 s each, so the total stays < 100 s.
  - Under `Handoff::Vote` the honest successor of each Byzantine term can lose its term as well (Section 10.2): at most 4 more terms of at most one stall timeout plus `LEADER_TIMEOUT` plus `CERTIFICATION_TIMEOUT` (15 s) each across 19 blocks, so the total stays below 160 s.
  - The certificate-mock targets of the standard and coding disrupter runners also draw `N4F0C4`, `N5F1C4`, `N6F1C5` and `N7F2C5` (`committee.rs`, `Draw::of`), with the Byzantine validators `0..f` and the honest validators `f..n`. Each drawn committee with faults has as many honest validators as its quorum, so once the Byzantine validators withhold or abstain a view needs every honest validator, as under `N4F1C3`; `N4F0C4` has no fault. The unshuffled round robin elects participant `(epoch + term) % n`, so the Byzantine validators lead consecutive terms, and each cycle of `n` terms has `f` Byzantine terms and `n - f` honest ones, of which the first can fail under `Handoff::Vote`. The largest share of Byzantine terms is that of `N7F2C5` (2 per 5 honest terms): at most 8 Byzantine views across 19 blocks under `term_length = 1`, each bounded by per-view timers, so the total stays < 50 s, and at most 4 Byzantine terms across the 10 honest terms of `term_length = 2`, so the total stays < 100 s. Under `Handoff::Vote` 19 blocks at `term_length = 2` need 10 finalizing terms: `N7F2C5` has at most 3 failing terms per 4 finalizing ones, 9 in all, so the total stays below 160 s, and `N5F1C4` (2 per 3) and `N6F1C5` (2 per 4) fewer.
  - Existing budgets:
    - `MARSHAL_LIVENESS_WINDOW = 360 s` (`runner.rs`): more than 2x margin.
    - `MARSHAL_TWINS_LIVENESS_WINDOW = 360 s` (`twins/stack.rs`): more than 15x margin for `trailing_blocks <= 3`.
  - No window constant needs to be inflated.

### 4.4 Synchronization Across All Marshal Runners

Every Marshal liveness decision site builds the run's `ModeLivenessInput` from `Liveness::mode` (or calls `Liveness::sampled`) and decides through `mode_liveness::evaluate`:

1. **`runner.rs`, `run_standard_disrupter_workload`:**
   - `ApplicationChoice::Faulty` -> `SafetyOnly` (unchanged: the honest application rejects views, so stalls are legal).
   - `broadcast_fault.is_some()` + `height_offset != HeightOffset::Zero` -> `SafetyOnly` (unchanged: forged-height blocks can be rejected).
   - `workload.safety_only()` -> `SafetyOnly`: a hook no workload sets; a Ring block that honest nodes refuse keeps the decision (Section 6.6).
   - A persistent channel cut -> `SafetyOnly`, and an aggressive heterogeneous plan -> `SafetyOnly` (`hetero::Settings::liveness`).
   - Otherwise -> `Checked` for every handoff (`Liveness::mode`, `mode_liveness::evaluate`), with the elector kind of the run's engines (`modes::elector_kind`): `Dynamic` on `exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter`, whose engines run one-view terms, no lookahead and `Wait` (`MarshalDisrupterInput::for_engines`), and `Cyclic` on every other target.
   - A trusted continuation (`hook`), a gray-failure run and a rollback run never reach this decision's liveness wait: the first checks safety only, and the other two run their own phases, a gray-failure run on the term length, lookahead and handoff its input draws and a rollback run on pinned inputs.
2. **`runner.rs`, `run_coding_disrupter`:**
   - The coding disrupter runs the application `input.application` selects (the poison bases force the always-accepting one; the faulty one rejects the last view of every term in the fault window, `FaultyConfig::rejecting_term_ends(MAX_TWINS_ROUNDS, term_length)`) and builds `Liveness::mode(input.handoff, input.optimistic_views, input.term_length)` with `accepting_application` from `ApplicationChoice` and `channel_cut_liveness_safe`, decided through `hetero::Settings::liveness`.
   - `fault_phase`: newly checked slow-only runs (`!crashed`) now enable `headroom = true` (healing early at `HEADROOM_TRIGGER = MAX_REQUIRED - 2 = 17` instead of saturating at `MAX_REQUIRED = 19`), so post-GST progress is measured on more slow and compound runs.
3. **`compound.rs`, `liveness`:**
   - Mirrors `runner.rs` (`accepting_application = input.application == ApplicationChoice::AlwaysAccept`, through `hetero::Settings::liveness`).
   - `FaultBudget` stays in active liveness tracking (does NOT call `budget.enter(Phase::SafetyOnly)`) for every checked run, `Vote` included, matching `runner.rs`'s `HealMode::Progress` heal through `slow::gst_to_heal()`.
4. **`twins/mod.rs` and `twins/coding.rs`, `observe_liveness`:**
   - Both pass `Liveness::sampled(self.input.handoff, self.input.optimistic_views, self.input.term_length)` into `wait_for_liveness`.
   - The `ApplicationChoice::Faulty` interaction, `CasePolicy::AttackLayout` (split-header targets) and `FloorStart` are verified in Section 6.
5. **`multi_epoch.rs`, `liveness`:**
   - `ApplicationChoice::Faulty` (`accepting_application`), `prune_completed_epochs` and a persistent channel cut (`channel_cut_liveness_safe`) on `Liveness::mode`, decided through the armed `hetero::Settings::liveness`.

### 4.5 Part 2 (Probe-Gated): Simplex `TwinsRole::Mutator` Post-Prefix Liveness

1. **Predicate (`should_check_twins_mutator_liveness`):**
   ```rust
   fn should_check_twins_mutator_liveness<P: simplex::Simplex>(input: &FuzzInput) -> bool {
       input.configuration == N4F1C3
           && matches!(
               input.strategy,
               StrategyChoice::SmallScope { .. } | StrategyChoice::FutureScope { .. }
           )
           && !matches!(input.certify, CertifyChoice::RejectView { .. })
           && should_bound_standard_liveness_for::<P>(input)
   }
   ```
   - Excludes other configurations, Disrupter strategies without a fault bound (`AnyScope`, `HeaderScope`, `SplitHeader`: `Strategy::disrupter_faults` returns `None`), `CertifyChoice::RejectView`, and every run the shared table makes safety-only (Section 10.1): withheld blocks (`DropRecipient`), aggressive knobs or heterogeneous settings, and the other mode rules.
   - As in the table, the term length, the lookahead and the handoff decide nothing under a cyclic or a dynamic elector. A `Handoff::Vote` handoff loses at most two consecutive terms to the Byzantine outgoing leader (Section 10.2), and `twins_window` scales with the term length (`prefix_views = clamp(required, 1, 8) * term_length`).
   - `SmallScope` and `FutureScope` return their fault views from `Strategy::disrupter_faults`, at most `required_containers` of them, so the Disrupter stops corrupting after them. A Disrupter without a fault bound keeps acting on every view after the prefix and slows the honest finalizations without stopping them (item 3).
   - `run_twins_full` sets `N4F1C3` and `CertifyChoice::Always` on every Twins run before the run starts, and the Twins backend applies no block filter; the guards keep the predicate correct for any input it is given, and the pure unit test covers each of them.
   - The Twins mutator applies its engine knobs, congestion, heterogeneous settings and channel cut (`composable-fuzz-input-format.md`, Sections 3.12 to 3.15). The shared table excludes the safety-only plans (aggressive knobs or heterogeneous settings, a persistent congestion or channel cut), and the predicate also excludes a plan that gives an honest engine a leader, certification or fetch timeout below the Twins primary's (1 s, 1.5 s and 1 s, `twins_timers_hold`): the liveness-safe knob values are safe on 10 ms links, while a hop on the Twins link takes 500 ms with 500 ms of jitter. A liveness-safe plan stretches `twins_window` by the slowest engine (`FuzzInput::window_scale`) and moves it past the GST at which a temporary congestion or channel cut ends (`gst_after` of the runtime tape).
   - After the prefix, `scenario.partitions()` returns every participant, so both halves of the compromised identity address everyone, and the three honest validators form a quorum on loss-free links. The primary half runs the correct engine, so a term the compromised identity leads either finalizes or times out; a cyclic elector gives it one term in four, and the VRF elector draws leaders at random, which the probe covers (item 3).
2. **Post-prefix measurement (`observe_liveness` in `simplex/src/lib.rs`):**
   - Both roles count finalized views strictly past `prefix_end` (`view > prefix_end`) up to `required`, racing against `twins_window::<P>(...).1` via `progress::race` + `progress::conclude` with prefix `NO_POST_PREFIX_PROGRESS`.
   - A checked run gets the runtime timeout `window + progress::DEADLINE_MARGIN`, so the named failure comes before the runtime times out.
3. **Zero-false-alarm probe:**
   - The probe runs `TwinsRole::Mutator` through the fuzz entry points on inputs of 8 to 127 bytes from a fixed pseudo-random byte stream, decoded as the tuple `(Base, Term, Strategy)` with no engine or network plan, keeping those the predicate admits after the overrides of `run_twins_full`: term lengths 1 to 5, every lookahead up to `term_length + 2`, and each handoff on about a third of the runs. A run that ends with `NO_POST_PREFIX_PROGRESS` is a stall; a passed run records how much of its window it used.

     | Target | Inputs | Admitted runs (`Wait` / `Stage` / `Vote`) | Passed | Stalls | Other failures | Largest share of the window |
     |---|---|---|---|---|---|---|
     | `exp_simplex_cert_mock_twins_mutator` (`fuzz_cert_mock`, both mock schemes) | 1,000 | 886 (304 / 273 / 309) | 886 | 0 | 0 | 0.54 |
     | `exp_simplex_cert_mock_shuffled_twins_mutator` | 1,000 | 886 (304 / 273 / 309) | 886 | 0 | 0 | 0.50 |
     | `exp_simplex_bls12381_vrf_twins_mutator` | 300 | 261 (93 / 78 / 90) | 261 | 0 | 0 | 0.21 |

   - Counterexample, a Disrupter without a fault bound: with `AnyScope` admitted, a probe over single-view terms stalls on 4 of 1,600 runs (3 under `Handoff::Wait`, 1 under `Handoff::Stage`), and passing `AnyScope` runs use up to 0.97 of their window. A stall is slow progress, not a halt: each honest node reaches 17 to 28 of 21 to 29 required finalizations while its view advances past 200, and with four times the window each stalled input completes at 370 to 448 s against a window of 360 to 430 s. The same inputs finish in 98 to 185 s as a campaign and in 120 to 163 s with a `SmallScope` Disrupter. Narrowing the handoff to `Handoff::Wait` keeps the stalls, so the predicate admits only `SmallScope` and `FutureScope`.

---

## 5. Invariants and Oracles

| Invariant / Prefix | Trigger condition | Scope |
|---|---|---|
| `marshal: no post-GST progress` (`NO_POST_GST_PROGRESS`) | Any measurable honest node (`baseline < MAX_REQUIRED`) misses `max(required, baseline + 1).min(MAX_REQUIRED)` within `MARSHAL_LIVENESS_WINDOW` (360 s) after the GST heal | Marshal standard and coding disrupter / clog / slow / crash / compound / block-dissemination / ring targets when `Liveness::Checked` |
| `marshal Twins mutator made no post-prefix progress` | Any honest node fails to deliver `trailing_blocks` blocks with `view > prefix_end` within `MARSHAL_TWINS_LIVENESS_WINDOW` (360 s) | Marshal standard, split-header and coding Twins (and Twins Ring) when `Liveness::Checked`; under the epoch ceiling rule a node at height `MAX_REQUIRED` is done (Section 6.7) |
| `marshal_post_gst_unmeasured_saturated` (`POST_GST_UNMEASURED_SATURATED`) | All honest nodes already at `MAX_REQUIRED` at the heal; on a D6 pre-GST scenario, every correct node at `MAX_REQUIRED` at GST; or, on a Twins wait, every honest node done at `MAX_REQUIRED` with no block past the prefix | Marshal disrupter targets, D6 pre-GST scenarios and Twins waits; reported as unmeasured (with `oracle_liveness_unmeasured`), never silently counted as a pass. The D7 source-state scenarios record only `oracle_liveness_unmeasured` |
| `NO_POST_PREFIX_PROGRESS` | Honest node fails to finalize `required_containers` views past `prefix_end` within `twins_window` | Simplex `TwinsRole::Campaign`, and `TwinsRole::Mutator` under `should_check_twins_mutator_liveness` |

All existing safety invariants (block agreement, delivery order, certification agreement, header mismatch, RD-1/RD-2, RB-1/RB-2, Ring ledger checks, Simplex safety/audit checks) remain active unchanged on both `Checked` and `SafetyOnly` runs.

---

## 6. False-Positive Avoidance and Edge Cases

1. **`Handoff::Vote` is checked under the cyclic round robin:**
   - At most two consecutive terms fail to finalize (Section 10.2), within the window margin of Section 4.3; the probe of Section 10.3 finds no stall. The Simplex `TwinsMutator` contract of Section 4.5 admits every handoff the table checks.
2. **Marshal Twins `FaultyConfig` + `term_length > 1` + `AttackLayout` (verified):**
   - `FaultyConfig` faults are keyed by **term (round)** (`app.rs`, `FaultyConfig`: the table is "indexed by the leader term (round) of a view rather than call order ... so the faults cover a scripted Twins prefix under any term length") and act only on rounds below `fault_rounds` (`FaultyConfig::behavior_index`); after them, proposals and verifications succeed normally (`app.rs`, `ApplicationChoice::Faulty`).
   - The scripted prefix ends at `prefix_end = rounds * term_length` (`core/src/lib.rs`, the Twins campaign driver), where `rounds` is the framework's round count (`twins::cases` emits scenarios of exactly `framework.rounds` rounds).
   - Standard Twins (`twins/mod.rs`, `MarshalTwinsBackend::new` and `framework`): `fault_injection_rounds` and the framework's rounds are both `input.rounds`, or both `input.rounds.max(4)` under `CasePolicy::AttackLayout`. Coding Twins (`twins/coding.rs`, `CodingTwinsBackend::new` and `framework`): both are `input.rounds`. So the faulty application acts exactly on views `1..=prefix_end` and never inside the post-prefix tail.
   - The split-header targets (`CasePolicy::AttackLayout`) run the always-accepting application, so their `FaultyConfig` never rejects, and their verification delay (`ATTACK_VICTIM_VERIFY_DELAY`, `ATTACK_SLOW_VERIFY_DELAY`) applies to one attack view of the prefix. No `AttackLayout` guard is needed.
   - `prefix_end` is a term boundary, so a same-term `nullify` cast inside the prefix never blocks `finalize` votes after it. Under `FaultTable::RejectTermEnds`, the rejected last block of the last prefix term is the uncertified handoff parent of the first post-prefix term: a `Stage` or `Wait` leader then builds on the certified ancestor once that parent nullifies.
3. **Marshal `FloorStart` in Standard and Coding Twins (`twins/mod.rs`, `twins/coding.rs`, `FLOOR_START_DEADLINE`, `observe_liveness`):**
   - `observe_liveness` spawns the held-back floor node (falling back to genesis after `FLOOR_START_DEADLINE = 60 s`) before entering `wait_for_liveness` (`360 s`).
   - A floor anchor is at most `MAX_FLOOR_HEIGHT = 6`. If no honest marshal returns its finalization within `FLOOR_START_DEADLINE`, the node starts from genesis and syncs within `360 s`. The split-header targets and the coding workload target start no floor node.
4. **Marshal `degraded_network` under `Liveness::Checked`:**
   - `progress::run_three_phase`, driven by `DisrupterDriver` (`runner.rs`), passes `HealMode::Progress` to `progress::heal` whenever `liveness == Liveness::Checked`, which calls `slow::gst_to_heal()` and restores every directed pair (degraded edges included) to loss-free `LINK`. Thus no lossy link survives past GST on any newly checked `Stage` / multi-view / optimistic run.
5. **Marshal `block_dissemination` with `HeightOffset != Zero` or `ApplicationChoice::Faulty`:**
   - `run_standard_disrupter_workload` sets `accepting_application` from `ApplicationChoice` and `forged_workload` from a nonzero `HeightOffset` under a broadcast fault on `Liveness::mode`, so forged-height and rejecting-application runs remain strictly `SafetyOnly` (rules 3 and 4 of Section 10.1).
6. **Marshal Ring targets (`ring.rs`):**
   - A Byzantine block that honest nodes refuse, for its operation or for its header, keeps the basic target's decision (workload R15). The Byzantine identity is one of four validators: its view nullifies or the next leader extends the last certified block, and the three honest validators keep their quorum. `RingRun::refused_blocks` only tells the Twins certify observer which refused certifications to exempt from the header-mismatch check; no workload flag changes the liveness decision.
7. **Epoch ceiling saturation (`MAX_REQUIRED = 19`):**
   - `post_gst_measurement` (`runner.rs`) already excludes nodes with `baseline >= MAX_REQUIRED` and records `POST_GST_UNMEASURED_SATURATED` when all honest nodes saturated before GST. Multi-view optimistic terms may reach `MAX_REQUIRED` faster during Phase 1; on checked slow runs without a crash, `HEADROOM_TRIGGER = 17` heals early so post-GST progress is still measured.
   - Twins. The Twins target counts blocks with `view > prefix_end`. Epoch 0 (`BLOCKS_PER_EPOCH = 20`) holds at most `MAX_REQUIRED = 19` fresh heights; after height 19 every marshal wrapper only re-proposes the boundary block (`standard/inline.rs`, the `last_in_epoch` check), so no later block is delivered. With `rounds` in `1..=6` (at least 4 under `AttackLayout`) and `term_length` in `1..=4`, the prefix reaches 24 views, so `rounds * term_length + trailing_blocks > 19` can hit the ceiling. Under single-view terms the prefix is at most 6 views and stays below it. A Twins Ring input with 5 rounds, term length 4, `Wait` and no lookahead finalizes height 19 on every honest node inside its 20-view prefix; every engine then finalizes only re-proposals (about 1,600 views in the window), so no block past the prefix is delivered, and the plain Twins targets do the same on that base input.
   - The rule mirrors `post_gst_measurement` (`twins/stack.rs`, `post_prefix`): on a checked wait with `required <= MAX_REQUIRED`, a node is done once it has `required` blocks past the prefix or has delivered height `MAX_REQUIRED`, so a lagging or floor-started node must still reach height 19. A wait that ends with every honest node done at `MAX_REQUIRED` and no block past the prefix records `POST_GST_UNMEASURED_SATURATED` (`report_unmeasured`) instead of passing silently or panicking. A wait whose window closes with a node below `MAX_REQUIRED` and short of `required` blocks fails as before. A target above `MAX_REQUIRED` is never capped, so the impossible-target controls (`stage_twins_stall_fails_liveness`, the trusted-continuation control `a_twins_continuation_never_waits_for_progress`) still fail. Safety-only waits are unchanged.
8. **Poison, gray-failure, rollback and trusted-continuation bases:** The poison bases force `Wait`, zero lookahead and single-view terms (`force_poison`), because their backfill oracle reads a stall; the Marshal rollback input is pinned to the same values; a trusted continuation checks safety only. The Marshal gray-failure input draws the term length (`1..=4`), the lookahead and the handoff (`draw_lookahead_and_handoff`) after its other base-stream draws: its four honest validators run the always-accepting application, which the shared table checks under every handoff, term length and lookahead, and each of its two phases waits `MARSHAL_LIVENESS_WINDOW` (360 s). The Simplex gray-failure, rollback and Blackout inputs draw the term length, the lookahead and the handoff (`draw_lookahead_and_handoff`): their honest-only committees wait in the Standard runner's post-GST windows (at least 300 s; Blackout 120 s), which already hold every handoff in Standard runs, and a stranded early vote costs one term of at most one stall timeout (12 s).

---

## 7. Controls and Allowed Tests

All tests stay within the four allowed fuzz-crate test kinds (pure harness tests, live repeatability/equivalence, deterministic planted-fault controls asserting only an invariant ID or panic prefix, and fast no-panic smokes). No live outcome assertions or positive-counter gates.

1. **Pure unit test in `invariants.rs`:**
   - `liveness_sampled_matches_protocol_contract`: exhaustively checks `Liveness::sampled(handoff, lookahead, term)` across all `{Wait, Stage, Vote}` x term length `1..=4` x lookahead `0..=term_length + 2`, asserting `Checked`.
   - `liveness_keeps_the_table_decision`: a rejecting application, a forged workload, a persistent channel cut, an aggressive plan or pruning makes a `Vote` run safety-only; the run without them is checked.
2. **Pure unit test in `compound.rs`:**
   - `prepare_keeps_checked_budget_for_stage_and_stable_terms`: `compound::prepare` leaves `FaultBudget` out of `Phase::SafetyOnly` for `handoff = Handoff::Stage(())`, `term_length = 3`, `optimistic_views = 2`, `application = AlwaysAccept`, does the same for `handoff = Handoff::Vote(())`, and enters `Phase::SafetyOnly` for `application = Faulty`. `prepare` takes no stack, so each verdict holds for both stacks.
   - `twins/mod.rs`, `post_prefix_counts_the_epoch_ceiling_as_done`: `post_prefix` counts a checked node at `MAX_REQUIRED` as done, gives `Unmeasured` only when every node is done there with no block past the prefix, keeps waiting while a node is below the ceiling and short of the target, and never caps a target above `MAX_REQUIRED` or a safety-only wait.
3. **Deterministic planted-fault controls.** The planted fault is an impossible target: `required_containers = MAX_REQUIRED + 1` on a disrupter run (height 20 lies in the next epoch) and `trailing_blocks = MAX_REQUIRED + 1` on a Twins run. Neither depends on reaching any event of the run, and an impossible-target run keeps the unclamped target policy (`DisrupterDriver`, `plan_post_gst`).
   - `runner.rs`, `stage_stall_fails_liveness` and `coding_stage_stall_fails_liveness`: a `Handoff::Stage(())`, `term_length = 3`, `optimistic_views = 2` input on the standard deferred and the coding disrupter, `#[should_panic(expected = "marshal: no post-GST progress")]`. Under the former gate these runs were safety-only and did not panic.
   - `runner.rs`, `vote_stall_fails_liveness` and `coding_vote_stall_fails_liveness`: the same controls with `Handoff::Vote(())`, `#[should_panic(expected = "marshal: no post-GST progress")]`.
   - `runner.rs`, `faulty_vote_stall_stays_safety_only`: the stalled standard `Vote` control under `ApplicationChoice::Faulty` completes without panicking (the healthy side: a rejecting application stays safety-only).
   - `twins/mod.rs`, `vote_twins_stall_fails_liveness`: the `Vote` input on the standard Twins target, `#[should_panic(expected = "marshal Twins mutator made no post-prefix progress")]`. The Twins targets have no safety-only side for the faulty application, whose faults end with the scripted prefix (Section 6.2).
   - `compound.rs`, `a_stall_under_a_vote_handoff_names_its_failure`, and `multi_epoch.rs`, `a_node_cut_off_fails_under_vote_handoffs_and_passes_under_an_aggressive_plan`: a plan that gives an honest node `Vote` keeps the verdict on both stacks and across epochs; an aggressive plan is the safety-only side.
   - `twins/mod.rs`, `stage_twins_stall_fails_liveness`: the same `Stage` input on the standard Twins target, `#[should_panic(expected = "marshal Twins mutator made no post-prefix progress")]`.
   - `src/integration/workloads_acceptance.rs`, `r14_workload_checks_safety_only_not_progress`: the impossible-target Ring run uses `ApplicationChoice::Faulty` to stay safety-only.
4. **Live repeatability and fast no-panic smokes:**
   - Existing Marshal disrupter, coding, compound, and Twins repeatability/smoke tests pass unchanged.
   - `runner.rs`, `stage_disrupter_runs_pass`, and `twins/mod.rs`, `stage_twins_run_passes`: a `Handoff::Stage(())`, `term_length = 3`, `optimistic_views = 2` input on the standard deferred and coding disrupters and the standard Twins target, asserting only that nothing panics.
   - `runner.rs`, `vote_runs_pass_and_repeat`, `compound.rs`, `a_vote_compound_run_passes_and_repeats`, `twins/mod.rs`, `vote_twins_runs_pass_and_repeat`, and `multi_epoch.rs`, `a_vote_run_passes_and_repeats`: a `Handoff::Vote(())`, `term_length = 3`, `optimistic_views = 2` run on the standard deferred, standard inline and coding disrupters, both compound entries (through their `FaultEnvelope`), the standard Twins target and an unpruned multi-epoch run passes and repeats its result.
5. **Simplex `TwinsRole::Mutator` tests in `consensus/fuzz/experimental/simplex/src/lib.rs`:**
   - `twins_mutator_liveness_follows_its_predicate`: the pure unit test of `should_check_twins_mutator_liveness` over every axis (every handoff, every other configuration, `SmallScope` and `FutureScope` against `AnyScope`, `HeaderScope` and `SplitHeader`, term 3 with lookahead 2 under a mock and the VRF scheme, `DropRecipient`, `RejectView`, aggressive knobs, aggressive and liveness-safe heterogeneous settings, and persistent and liveness-safe congestion, channel cut and fault profile).
   - `twins_mutator_without_progress_names_its_failure`: the planted-fault control. Through the `tests::unreachable_or` seam (`panic_without_progress_after_gst`), an eligible `TwinsRole::Mutator` input under `Handoff::Wait`, `Handoff::Stage` and `Handoff::Vote`, and a term-3, lookahead-2 `Handoff::Vote` input, fail with `NO_POST_PREFIX_PROGRESS` ("simplex Twins: no post-prefix progress").
   - `unchecked_twins_mutator_runs_check_safety_only`: with the seam set, a `DropRecipient` input and an `AnyScope` input pass and record `LIVENESS_SAFETY_ONLY`.
   - `twins_mutator_checks_long_terms_lookahead_and_vote`: four admitted inputs (term 3; term 3, lookahead 2 and `Handoff::Stage`; `Handoff::Vote`; term 3, lookahead 2 and `Handoff::Vote`) each record `LIVENESS_CHECKED` and no `LIVENESS_SAFETY_ONLY`, and repeat their end state.
   - `twins_mutator_window_scales_with_the_term_length`: at 30 required containers, an admitted term-5 run waits past five times the prefix views of a term-1 run, in a longer window.
   - `checked_twins_runs_pass_and_repeat`: an eligible input passes under `TwinsRole::Mutator` and `TwinsRole::Campaign`, records `LIVENESS_CHECKED`, and repeats its end state.

---

## 8. Local Verification and Acceptance Criteria

Run targeted crate checks locally (whole-workspace `just lint` stays with CI):

1. **Formatting:** `rustfmt` with the pinned nightly on the changed files (`just check-fmt` in CI).
2. **Crate clippy and docs:**
   - `just clippy -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal`
   - `just check-docs` on the marshal fuzz crate
3. **Targeted unit tests:**
   - `just test -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal`
4. **Fuzz target builds and 60 s empty-corpus runs (zero crashes and zero false-alarm liveness panics), with exec/s before and after,** for every target whose liveness decision changes:
   - `exp_marshal_e2e_standard_deferred_cert_mock_disrupter`, `_disrupter_clog`, `_disrupter_crash`, `_disrupter_slow`, `_disrupter_ring`, `_compound`, `_block_dissemination`, `_block_dissemination_ring`, `_twins_split_header`
   - `exp_marshal_e2e_standard_inline_cert_mock_disrupter`, `_disrupter_crash`, `_disrupter_slow`, `_disrupter_ring`, `_twins_split_header`
   - `exp_marshal_e2e_standard_app_cert_mock_twins`, `_twins_clog`, `_twins_ring`
   - `exp_marshal_e2e_coding_app_cert_mock_twins`, `_twins_ring`
   - `exp_marshal_e2e_coding_cert_mock_disrupter`, `_disrupter_clog`, `_disrupter_crash`, `_compound`
   - `exp_simplex_cert_mock_twins_mutator`, and the synthetic probe of Section 4.5.

### Acceptance criteria
- `Liveness::sampled` checks post-GST/post-prefix liveness for every handoff across all sampled `term_length` and `optimistic_views` values, while `ApplicationChoice::Faulty` on the disrupter targets and non-zero `HeightOffset` on the block-dissemination target remain strictly `SafetyOnly`; a Ring run with a forged operation keeps its liveness check (workload R15).
- Planted-fault controls confirm a post-GST stall under `Stage` or `Vote` + multi-view + optimistic lookahead panics with `NO_POST_GST_PROGRESS` (standard and coding) and the post-prefix prefix (standard Twins), while a faulty application does not.
- All 60 s empty-corpus fuzz runs complete with zero crashes/panics (and any unexpected stall uncovered during fuzzing is investigated rather than masked).
- Zero production-code edits; all crate lints, docs, and tests pass.

---

## 9. Risks and Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Real liveness bug or marshal edge case exposed under `Handoff::Stage` or `optimistic_views > 0` during fuzzing | Medium | This is the exact bug class the check is meant to catch. Reproduce deterministically with the failing input; distinguish a genuine protocol/marshal bug from a harness-side configuration issue before adjusting any guard. |
| A long Twins prefix fills the epoch, so no block past the prefix can be delivered | Observed (Section 6.7) | The Twins wait counts a node at the epoch ceiling as done and reports an all-saturated wait as unmeasured, as the disrupter does. |
| `FaultTable::RejectTermEnds` or `AttackLayout` in Marshal Twins rejecting blocks past `prefix_end` when `term_length > 1` | Low (verified, Section 6.2) | The fault rounds equal the framework's rounds in both case policies, so the faulty application acts only inside the scripted prefix; the split-header targets run the always-accepting application. |
| `TwinsRole::Mutator` (Part 2) hitting legal stalls under aggressive `Disrupter` strategies | Medium | The check covers only the runs `should_check_twins_mutator_liveness` admits, and the probe of Section 4.5 finds no stall over its inputs; Part 1 does not depend on Part 2. |

---

## 10. Shared Mode-to-Liveness Table and `Handoff::Vote`

### 10.1 The table (`core/src/mode_liveness.rs`)

Simplex Standard (`simplex/src/lib.rs`, `should_bound_standard_liveness_for`, `should_bound_standard_liveness`) and the Marshal end-to-end runners (`invariants.rs`, `Liveness::decide`; `hetero.rs`, `Settings::liveness`) normalize a run's sampled modes into a `ModeLivenessInput` and take the decision from `mode_liveness::evaluate`. The decision is `LivenessDecision::Checked` or `LivenessDecision::SafetyOnly(SafetyOnlyReason)`; Marshal's `Liveness` keeps the decision without its reason. The first matching rule decides:

| Rule | Condition | Reason |
|---|---|---|
| 1 | the configuration has more faults than the committee tolerates | `InvalidConfiguration` |
| 2 | a Byzantine node withholds its blocks (Simplex `BlockFilterChoice::DropRecipient`) | `WithheldBlock` |
| 3 | the honest application rejects blocks (Marshal `ApplicationChoice::Faulty` on the standard and coding disrupter and compound stacks and on the multi-epoch stack) | `RejectingApplication` |
| 4 | a forged height (block dissemination, nonzero `HeightOffset`) or a workload that makes its run safety-only (`workload.safety_only()`; no Ring target does) | `ForgedWorkload` |
| 5 | an aggressive engine knob (`KnobPlan`), or an aggressive Marshal resolver or shard knob (`MarshalKnobPlan`) | `AggressiveKnobs` |
| 6 | an aggressive heterogeneous plan (`HeteroPlan`) | `AggressiveHetero` |
| 7 | congestion past GST (Simplex `CongestionPlan`) | `PersistentCongestion` |
| 8 | a channel cut past GST (`ChannelCutPlan`, Marshal `channel_cut::is_persistent`) | `PersistentChannelCut` |
| 9 | a fault profile that keeps some fault family past GST (Simplex `FaultProfilePlan`) | `PersistentFaultProfile` |
| 10 | Marshal prunes completed epochs | `CompletedEpochPruning` |
| 11 | a `Vote` handoff, run-wide or on an honest engine, under `ElectorKind::ScheduledNonCyclic` with at least one fault | `EarlyVoteUnsafeElector` |

Every other run is checked. The term length and the lookahead are inputs of the table and decide nothing.

`ElectorKind` names how the elector picks leaders:

- `Cyclic`: a scheduled round robin, shuffled or not; the Byzantine-first-leader elector is round robin after its first term. Every Marshal run but those of `exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter`, and every Simplex scheme but the threshold VRF.
- `Dynamic`: the elector derives each leader from the certificate that unlocks its view (`elector::Mode::early` is `None`, the threshold VRF's `elector::Random`). Consensus never pipelines its handoffs (`consensus/src/simplex/elector.rs`, `Dynamic`), so no honest node casts an early vote, whatever the handoff. Simplex derives the kind from the scheme's elector mode (`simplex/src/lib.rs`, `elector_kind`), and so does the Marshal standard disrupter runner (`marshal/src/marshal/end_to_end/modes.rs`, `elector_kind`), whose threshold VRF target runs this kind.
- `ScheduledNonCyclic`: a scheduled elector that pipelines handoffs without rotating cyclically. No harness runs one; rule 11 keeps such a run safety-only under `Vote`.

A Ring run keeps this decision whatever its Byzantine blocks carry: honest nodes refuse a forged block and finalize without it (Section 6.6). The Twins faulty application acts only inside the scripted prefix (Section 6.2), so a Twins run keeps `accepting_application`.

### 10.2 `Handoff::Vote` under a cyclic elector

Under `N4F1C3` with a cyclic round robin, an accepting honest application, no forged block and loss-free links after GST (or after the Twins prefix):

- The incoming honest leader `H1` of term `t + 1` can cast an early notarize vote on an uncertified block of the outgoing Byzantine leader `B` of term `t`. If that block does not certify, `H1`'s term-start view nullifies and term `t + 1` can fail to finalize.
- Term `t + 2` has the honest leader `H2`, whose predecessor `H1` is honest, and term `t + 3` the honest leader `H3`, whose predecessor `H2` is honest.
- So at most `2 * faults` consecutive terms fail to finalize before a term with an honest leader and an honest predecessor finalizes and delivers a new height. Section 4.3 bounds the added time against the windows.

### 10.3 Probe

The `Handoff::Vote` probe runs the Marshal targets through their fuzz entry points with `Handoff::Vote(())` and labels that record each run's liveness decision and outcome, on inputs decoded from a fixed pseudo-random byte stream (1 to 160 bytes). Every disrupter, compound, multi-epoch and block-dissemination input has the always-accepting application; the block-dissemination inputs also have a zero `HeightOffset`, while the coding disrupter and compound inputs keep their decoded `HeightOffset`, so the coding stacks forge block heights (`LeaderFault::ForgedHeight`) in checked runs. Every multi-epoch input leaves completed epochs unpruned; every Twins input of the main families has the always-accepting application. Liveness-safe clogs, slow links, crashes, temporary channel cuts and heterogeneous settings come from the inputs' own plans.

The columns: a run measured after GST (or after the Twins prefix) reaches its targets in the post-GST (or post-prefix) window; a run that reaches its targets before GST ends its fault phase early and gets no post-GST verdict; an unmeasured run has every honest node at the epoch ceiling (on the multi-epoch target, every honest node already at the target height at the heal); a run that another rule makes safety-only (an aggressive plan, a persistent cut) gets no liveness verdict.

| Family | Runs | Measured after GST or prefix | Targets before GST | Unmeasured (saturated) | Stall | Safety-only by another rule |
|---|---|---|---|---|---|---|
| Standard deferred disrupter | 250 | 108 | 142 | 0 | 0 | 0 |
| Standard inline disrupter | 250 | 116 | 134 | 0 | 0 | 0 |
| Coding disrupter | 250 | 96 | 154 | 0 | 0 | 0 |
| Standard deferred compound | 250 | 165 | 14 | 0 | 0 | 71 |
| Coding compound | 250 | 181 | 5 | 1 | 0 | 63 |
| Standard deferred multi-epoch, unpruned | 250 | 152 | 9 | 21 | 0 | 68 |
| Standard deferred block dissemination | 250 | 105 | 145 | 0 | 0 | 0 |
| Standard Twins | 250 | 240 | 0 | 10 | 0 | 0 |
| Coding Twins | 250 | 241 | 0 | 9 | 0 | 0 |
| Standard deferred disrupter, clogs | 250 | 108 | 142 | 0 | 0 | 0 |
| Standard deferred disrupter, slow links | 250 | 250 | 0 | 0 | 0 | 0 |
| Standard deferred disrupter, crash | 250 | 250 | 0 | 0 | 0 | 0 |
| Standard Twins, faulty application | 250 | 250 | 0 | 0 | 0 | 0 |
| Coding Twins, faulty application | 250 | 246 | 0 | 4 | 0 | 0 |
| **Total** | **3,500** | **2,508** | **745** | **45** | **0** | **202** |

The checked runs cover every term length `1..=4` with every lookahead `0..=term_length + 2`, static and connected partitions, and the `AnyScope`, `FutureScope`, `HeaderScope` and `SmallScope` strategies; 295 checked coding disrupter and compound runs have a nonzero `HeightOffset`. An honest application answers a handoff request with `Vote` in 3,004 of the 3,500 runs. No input stalls, so the table keeps cyclic, accepting-application, liveness-safe `Handoff::Vote` runs checked in both Simplex and Marshal. There is no Standard inline block-dissemination target.
