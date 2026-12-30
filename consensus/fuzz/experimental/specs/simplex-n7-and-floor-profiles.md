# Design: Seven-Node and Finalized-Floor Audited Simplex Profiles

Status: implemented.
Scope: fuzz harnesses only (`consensus/fuzz/experimental/core/`, `consensus/fuzz/experimental/simplex/`, `consensus/fuzz/experimental/README.md`, `consensus/fuzz/experimental/COMPONENTS.md`). No production crate edits.
Companion specifications:
- `consensus/fuzz/experimental/specs/unified-gst-model.md`
- `consensus/fuzz/experimental/specs/mode-dependent-liveness.md`
- `consensus/fuzz/experimental/specs/clean-profile-tracing-oracle.md`

Citations name a file and an item, never a line number.

---

## 1. Goal and Motivation

Every audited Simplex target ran four nodes (`N4F1C3`, `N4F0C4`, `N4F3C1`) and started every engine from the epoch genesis (`Floor::Genesis`). Two parts of the protocol were therefore never fuzzed:

1. **More than one Byzantine signer in a certificate.** With `n = 4` a quorum of 3 holds at most one faulty signer. With `n = 7` (`max_faults(7) = 2`, `quorum(7) = 5`) two Byzantine participants can sign the same certificate, two Disrupters act at once, and every per-signer check of the audit (vote-map folding, certificate backing, accusations of correct signers) sees two faulty signers next to five correct ones.
2. **Engines that start from a finalized floor.** `simplex::Config::floor` (`consensus/src/simplex/config.rs`, `Floor`) lets an engine start from a finalization instead of genesis. The voter (`consensus/src/simplex/actors/voter/actor.rs`, `Actor::run`) then reports the floor finalization, replays its journal while skipping artifacts at or below the floor, and journals the floor unless the journal already holds a finalization at or above it. A later start over the same storage resumes from the highest journaled floor even with a lower configured floor. Late joiners and cold starts from a snapshot both depend on this path.

This design adds two audited targets that exercise these paths with the existing audited Standard oracles, and the harness pieces they need: N = 7 presets, set partitions of up to eight nodes, a floor-aware engine builder and floor-aware invariants.

---

## 2. Scope and Non-Goals

### In scope
- `consensus/fuzz/experimental/core/`: the N = 7 presets, a generalized `SetPartition` (up to 8 nodes) with seven-node sampling, `network_faults_for`, `audit_rejection_view` for the N = 7 presets, and the `Floor::Finalized` engine construction helpers.
- `consensus/fuzz/experimental/simplex/`: the targets `exp_simplex_cert_mock_attributable_n7_audit` (`N7AuditInput`) and `exp_simplex_cert_mock_floor_audit` (`FloorFuzzInput`), the floor-aware invariant extensions, and their tests.

### Non-goals
- No production crate edits.
- No `Floor::Finalized` for the Glue stack, no `Listener` participants and no multi-epoch runs (Section 9).

---

## 3. Exact Files and Symbols

| File | Symbol | Change |
|---|---|---|
| `consensus/fuzz/experimental/core/src/lib.rs` | `N7F2C5`, `N7F1C6`, `N7F0C7`, `N7F5C2` | Seven-node presets: two, one, zero and five Byzantine participants. `N7F5C2` exceeds `max_faults(7)`; like `N4F3C1`, the audited runner checks only the local rules of its honest engines (`HONEST-LOCAL`, `ENGINE-RETURNED`) and its state bounds. |
| `consensus/fuzz/experimental/core/src/utils.rs` | `SetPartition`, `MAX_PARTITION_NODES`, `SetPartition::N4`, `SetPartition::n4`, `from_blocks`, `connected_all`, `isolated_all`, `nodes`, `blocks`, `block_count`, `sample_nontrivial`, `connected` | A set partition of 1 to 8 nodes in canonical block form (blocks numbered in order of first appearance). `N4` and `n4` keep the 15 four-node partitions in the same order; `Debug` prints a four-node partition as the former tuple struct did, so fault summaries read the same. |
| `consensus/fuzz/experimental/core/src/lib.rs` | `network_faults_for` | The per-view partition schedule of an adaptive run of `n` nodes. For `n = 4` it is `network_faults` itself; otherwise it draws the same four-node schedule first, then one `SetPartition::sample_nontrivial(n, ..)` per scheduled view. |
| `consensus/fuzz/experimental/core/src/simplex.rs` | `SimplexCertificateMock::audit_rejection_view`, `SimplexCertificateMockAttributable::audit_rejection_view` | A view of the first term `RoundRobin` gives participant 0 (`BYZANTINE_IDX`) under `EPOCH`, term `n - EPOCH % n`: term 3 for `N4F1C3`, `N6F1C5`, `N7F2C5` and `N7F1C6` (`(333 + 3) % 4`, `% 6` and `% 7` are 0), term 2 for `N5F1C4` (`(333 + 2) % 5 = 0`). The term's index as the view at term length 1; the term's second view (`view_in_term`) at longer terms, so the rejection lands inside a stable term. |
| `consensus/fuzz/experimental/core/src/lib.rs` | `start_validator_engine_with_floor`, `genesis_floor`, `build_filtered_validator_with_floor` | `start_validator_engine_with_settings` delegates to `start_validator_engine_with_floor` with the genesis floor, so its callers are unchanged. `build_filtered_validator_with_floor` builds a `ManagedValidator` over the filterable block relay with a recording reporter and a given floor. |
| `consensus/fuzz/experimental/core/src/lib.rs` | `start_disrupter_with_epoch_relay_and_tag` | Public, so a cluster bootstrap can start its Disrupters with the floor view as their view offset (Section 5.2). |
| `consensus/fuzz/experimental/core/src/strategy.rs` | `sample_network_fault` | Crate-visible, so the `SetPartition` tests compare the four-node draw with it. |
| `consensus/fuzz/experimental/core/src/block_relay.rs` | `mock_block` | Public, so a pre-built floor can carry the payload the fuzz application would propose. |
| `consensus/fuzz/experimental/simplex/src/lib.rs` | `standard_network` | The adaptive schedule comes from `network_faults_for` with the run's node count. |
| `consensus/fuzz/experimental/simplex/src/n7.rs` | `N7AuditInput`, `N7_MAX_REQUIRED_CONTAINERS`, `fuzz_n7_audit` | The seven-node input and entry point (Sections 4 and 5.1). |
| `consensus/fuzz/experimental/simplex/src/floor.rs` | `FloorFuzzInput`, `FloorMode`, `fuzz_floor_audit`, `build_bootstrap_floor`, `bootstrap_parent`, `RESTART_WAIT`, `RESTART_MARGIN`, `restart_deadline`, `RESTART_AFTER_HEAL` | The finalized-floor input, the two modes and their runner (Sections 4 and 5.2). |
| `consensus/fuzz/experimental/simplex/src/invariants.rs` | `FloorAnchor`, `check_with_floor`, `check_recorded_vote_invariants_with_floor`, `check_floor_invariants`, `check_floor_journal_persisted`, `FLOOR_*` prefixes | Floor-aware forms of the existing checks and the new floor invariants (Section 6). With no anchor the existing checks run unchanged. |
| `consensus/fuzz/experimental/simplex/fuzz_targets/` | `exp_simplex_cert_mock_attributable_n7_audit.rs`, `exp_simplex_cert_mock_floor_audit.rs` | The two targets, on `SimplexCertificateMockAttributable`, registered in `consensus/fuzz/experimental/simplex/Cargo.toml` with `required-features = ["base"]`. |

Both targets use `SimplexCertificateMockAttributable` because its certificates carry their signers: the audit's signer-reading checks (B2 in `COMPONENTS.md`) skip a non-attributable scheme, and those checks are where two Byzantine signers matter.

---

## 4. Input Decoding and Existing-Corpus Preservation

Each of the two targets has its own input, so its corpus is its own: the bytes of a four-node target's input decode to another run here.

- **`SetPartition` for four nodes.** `SetPartition::n4(i)` returns the same blocks for every `i` as before, `connected(i, j)` gives the same answer (and `false` outside the node count), and `Debug` prints the same text. An adaptive four-node run draws its schedule through `network_faults` exactly as before, because `network_faults_for` returns it unchanged for `n = 4`, and `sample_nontrivial(4, ..)` is the same single draw as `strategy::sample_network_fault`. Pure tests pin all three.
- **`N7AuditInput`** is the seven-node audit input of the composable format (`catalog::N7Audit`; `composable-fuzz-input-format.md`, Sections 3 and 5) on the `StandardN7` profile: `required_containers` 1 to `N7_MAX_REQUIRED_CONTAINERS` = 16; `N7F2C5` for 10 of the 16 configuration values and `N5F1C4`, `N6F1C5`, `N7F1C6`, a quiet `N7F0C7`, plain `N7F0C7` and `N7F5C2` for one each; a connected, static (of the run's nodes, at least two blocks) or adaptive partition; certification (one honest certifier that never answers or cancels) only under `N7F0C7`, which leaves six certifiers for a quorum of 5. The empty input is a connected `N7F2C5` run.
- **`FloorFuzzInput`** decodes the mode first (25% a late joiner that keeps running, 25% one that restarts with the genesis floor, 50% a cluster bootstrap), then the floor view (1 to 6 for a late joiner, 1 to 12 for a cluster bootstrap), the bootstrap parent selector, the number of views above the floor (1 to 10), the configuration (late joiner: 70% `N4F0C4`, 30% `N7F1C6`; cluster bootstrap: 60% `N4F1C3`, 20% `N4F0C4`, 20% `N7F2C5`), and then the rest of the run shape: term length, lookahead, handoff, a static-partition seed (always drawn, so later bytes keep their position), partition (30% connected, 20% a static partition with at least two blocks, 50% adaptive), degraded links (1%, connected only), strategy, mailbox size, forwarding policy and reporter wiring, with the selectors of `simplex/src/n7.rs` (`pick`, `pick_strategy`, `pick_delivery`). The run shape is carried as a `FuzzInput` in `FloorFuzzInput::base` with `required_containers = floor_view + required_above_floor`, `CertifyChoice::Always`, no withheld block and no slow certifiers. The engine knobs, the congestion, the heterogeneous settings and the channel cut come from a tagged stream of the runtime tape (`draw_tagged_plans`, `composable-fuzz-input-format.md`, Section 6.1), so these selectors decode as before. A late joiner draws its engine knobs and heterogeneous settings in the liveness lane, since its genesis nodes must finalize the floor view before it joins; its congestion and channel cut keep their drawn mode. A replay override that pins a knob value that is not liveness-safe fails a late joiner as it decodes, naming the variable and the plan. The empty input is a connected `N4F0C4` late joiner at floor view 1 with the default plans.

---

## 5. Mode Lifecycle and GST/Liveness Rules

Both targets follow the unified three-phase GST model (`unified-gst-model.md`): a lead-in on the baseline network, one fault onset, one GST with a heal to the baseline, then a progress gate. A run without a network fault has no GST and waits at most `connected_window(required)`. Windows and failure prefixes are the audited Standard runner's: `simplex: no progress` and `simplex: no progress after GST` in the progress gate's format.

### 5.1 Seven nodes

`fuzz_n7_audit` is `fuzz_audit_with` on the converted `FuzzInput`, so the run is `run_audited_standard_once_with`: Disrupters on `0..faults`, audited honest engines on the rest, liveness checked whenever the configuration is valid and no block is withheld, safety only with a withheld block. An invalid configuration (`N7F5C2`, like `N4F3C1`) returns before every cross-node invariant and honest-block check and is checked for the local rules of its honest engines (`invariants::check_engines_running`, and `invariants::check_honest_local`: no invalid certificate reported, no honest equivocation over the exact proposals of the audit histories, no fault report naming an honest signer) and for state bounds. As for the audit targets on the standard profile, `fuzz_audit_with` turns a run whose `RejectCertExt` byte is 3 modulo 4, whose certify choice is `Always` and whose `required_containers` reaches the view into a rejected certification (`CertifyChoice::RejectView`) of the view `audit_rejection_view` names on the presets it names: `View(3)`, or `View(2)` on `N5F1C4`, at term length 1, and the term's second view at longer terms. Under `N7F2C5` both faulty slots then run normal engines as observers, participant 0 proposes a well-formed block in that view, the five correct engines refuse to certify it, and the two observers' certifications are short of a quorum.

Soundness for `n = 7`: with at most two Byzantine participants every honest quorum of 5 is present, so a connected or healed network makes progress, and any two quorums share at least three participants, one of them correct. Under `N7F0C7` a single silent or cancelling certifier leaves six. `N7F5C2` checks neither progress nor cross-node safety: five Byzantine participants form a quorum of their own. Only the rules each honest engine keeps on its own hold there (`HONEST-LOCAL`).

### 5.2 Finalized floor

**Late joiner** (`FloorMode::LateJoiner`). The last participant, an honest one, is the joiner; the faulty participants (`N7F1C6`: participant 0) run Disrupters.
1. The joiner's channels are dropped, as a crashed node's. The other honest participants start from the genesis floor and must all finalize the floor view within `connected_window(floor_view)` on the baseline network. They are an honest quorum on their own (`N4F0C4`: 3 of quorum 3; `N7F1C6`: 5 of quorum 5), which is why `N4F1C3` is not a late-joiner configuration.
2. The floor is the lowest finalization at or above the floor view that the first genesis node retains (it can be above the floor view when that view was nullified). The joiner registers fresh channels and starts from `Floor::Finalized(floor)` over its own storage partition.
3. A network fault, when drawn, starts after a lead-in counted from the floor (`lead_in_blocks + floor` when `lead_in_blocks` is above 0). An adaptive schedule is sampled over `floor + required_above_floor` views and moved by the highest view finalized at the onset, as in the Standard runner: the genesis nodes finalized the floor before the joiner joined, so the offset is at least the floor. Cuts scheduled after the required view still fire, since the fault phase runs until the scheduler passes its last view or GST comes.
4. With `restart_lower_floor`, the joiner is crashed once it finalizes past the floor, after `RESTART_WAIT` (10 s), or `RESTART_MARGIN` (500 ms) before the fault phase's GST, whichever comes first (`restart_deadline`), and restarted over the same storage with the genesis floor, the same recorder and a scheme from `Simplex::restart_scheme`. Before the restart its journal must hold the floor (`FLOOR-JOURNAL-PERSISTED`) and everything it reported (`check_reported_votes_durable`), and the journal frontier must not move back. The crash is a stop point of `check_with_floor` (as a restart is in the Chaos runner), so the audit checks whose verdict a later event can reverse also judge every log as it stood at the crash, the joiner's first incarnation included. The restart runs alongside the end of the fault phase. A restart is a crash. Item 9 of the unified GST model lets an adaptive cut heal early when its schedule ends before GST and it is the run's only network fault; this runner adds an exception for a restarting run, which keeps its fixed GST like the model's crash runs ("Every crash run keeps its fixed GST", its Marshal section), so it turns off that early heal: the heal comes at the scheduled GST even when the joiner is stalled under the cut. A restart takes far less simulated time than a fault phase, which lasts a second or more, so the restart ends before the heal, and `run` fails with the harness error `RESTART_AFTER_HEAL` if it does not. The wait (about half a second or more when a fault phase runs) also lets the voter finish its startup, which reports the floor before it journals it, so both checks judge a started engine. Syncs suspend in this runner (`yielding_sync::SYNC_SUSPEND_TURNS`, as in the Chaos runner), so the crash can land while a journal sync is in flight and the durability check judges what the voter reported before that sync completed; the floor check has its own planted control.
5. After the heal (or from the join, on a connected run) every honest node, the joiner included, must finalize `max(heal target, floor + required_above_floor)`. After a restart the target is also at least one view above the highest finalization in the joiner's journal read at the crash, and a connected run counts its progress window from the restart. That journal holds every finalization the joiner reported before the crash (`check_reported_votes_durable`), and replay reports no more than the journal holds, so only the restarted incarnation can finalize above it: the end-of-run checks then read an incarnation that has replayed its journal and runs, not one the run never polled.

**Cluster bootstrap** (`FloorMode::ClusterBootstrap`). Before the run, `build_bootstrap_floor` signs a finalization of the mock block at the floor view with the first quorum of honest schemes and checks that it verifies. Its parent is `bootstrap_parent`: the preceding view inside a term (a proposal inside a term always extends the preceding view) and, at a term start, `floor - 1 - delta % floor`, a parent whose skipped views were nullified before the snapshot. Every honest engine starts from this floor; the faulty participants run Disrupters that sample their fault views among the `required_above_floor` views above the floor (`start_disrupter_with_epoch_relay_and_tag` with the floor view as its view offset): no view at or below the floor is ever executed, so a fault view there would leave the Byzantine participant inert. A late joiner's Disrupters sample from view 1, as in the Standard runner, because its cluster executes every view from genesis. The lead-in, fault phase and progress gate are as for the late joiner, with target `max(heal target, floor + required_above_floor)`, except that a bootstrap always waits for the floor (`lead_in_blocks + floor`, also when `lead_in_blocks` is 0): its engines report the floor at startup, so the onset's offset is at least the floor and no scheduled cut falls at or below it, where no view is executed. A Disrupter acts in a sampled fault view once it has received a message of that view, at a floor as at genesis (`current_view` is the highest view it has seen), so a fault view at `floor + 1` led by the Disrupter acts only after the honest votes of that view arrive, as view 1 does at genesis.

**Engine and network plans.** In both modes every engine, at its start and at a restart, runs its own settings (`FuzzInput::node_config`): its timers and `EngineSettings::from_knobs`, its elector lookahead, forwarding policy and handoff decision. The genesis wait of item 1, the restart wait of item 4 and the progress windows stretch by the slowest engine (`FuzzInput::window_scale`), and the stall timeout stays above every honest engine's certification timeout. The congestion and the channel cut start and end with the fault phase, as in the Standard runner. A run with an aggressive engine setting, which only a cluster bootstrap draws, or with a persistent congestion or channel cut, has no progress target after the heal (`HealMode::SafetyOnly`): it waits a safety tail and then runs the end-of-run checks.

Soundness: no engine ever needs the joiner, or the floor's history, to reach a quorum. A floored engine starts at the view after its floor and replays nothing at or below it, and a child of the floor's payload verifies because the block relay checks only the round and the parent digest. Restarting with a lower floor is safe by the configuration contract above: the engine resumes from the journaled floor.

`HONEST-TERM`, the quiet-run check and the clean-profile tracing oracle are not run on the floor target: the first two assume every honest engine starts at genesis, and the forbidden tracing sites assume no restarted engine.

---

## 6. Oracles and Floor-Aware Invariants

### 6.1 Seven nodes
The audited Standard oracles, unchanged: `check_no_invalid_certificates`, `check_no_invalid_reports` with no Byzantine participant, `check_recorded_vote_invariants_with_observers`, `invariants::check` (basic, vote and audit checks at the configuration's quorum: 4 for `N5F1C4`, 5 for `N6F1C5` and seven nodes), `HONEST-TERM` on all-honest fault-free runs, `check_honest_blocks` (honest nodes may block participants 0 and 1, never a correct one) and `check_state_bounds`. On `N7F5C2` only `invariants::check_engines_running`, `invariants::check_honest_local` and `check_state_bounds` run, as on `N4F3C1`: both take the runner's early return for an invalid configuration.

### 6.2 Finalized floor
The same oracles, with two changes:

**Anchor exemptions (cluster bootstrap only).** A pre-built floor has no history in the run: nobody proposed, verified, certified or voted for it, and no nullification of its parent's skipped views exists. `FloorAnchor` names its proposal, and `check_with_floor` and `check_recorded_vote_invariants_with_floor` exempt exactly that proposal from items 1 to 3 and 5, and its view from item 4:
1. the nullification coverage of the parent's gap (`finalization_ancestry`), skipped only when some replica finalized exactly the anchor;
2. the notarization behind a finalization (both forms of `finalization_requires_notarization`);
3. the certification behind a finalization certificate (`finalization_certificate_quorum_certified`);
4. the entry evidence of its view (`contiguous_certificate_progression`), for every certificate at that view: the run begins there;
5. the implicit finalize votes of its certificate's signers (vote-map folding, read by `finalize_vote_requires_notarization` and the correct-signer checks): they signed before the run.

A finalization at any other view, and any other proposal at the anchor's view, is judged as before, except for item 4 (on a cluster bootstrap `FLOOR-NO-CONFLICTING-FLOOR` fails any other certificate at the anchor's view anyway); unit tests pin this for an unbacked finalization above the anchor and a different proposal at its view. A late joiner's floor was finalized in the run, so its runs pass no anchor and get no exemption.

**Floor invariants** (`check_floor_invariants`, on every floored engine's log, across incarnations):
- `FLOOR-NO-BELOW-VOTE`: no own notarize, nullify or finalize vote at or below the floor view.
- `FLOOR-NO-BELOW-CONTEXT`: no prepare, propose, verify or certify request for a round at or below the floor view.
- `FLOOR-NO-BELOW-PARENT`: every prepare, propose and verify request names a parent at or above the floor view.
- `FLOOR-NO-CONFLICTING-FLOOR`: no honest reporter retains a finalization at the floor view other than the floor; on a cluster bootstrap none retains a notarization or nullification at or below the floor view, nor a finalization below it. No honest participant signs at or below the floor in a cold start, and a valid certificate needs more signers than there are Byzantine participants.
- `FLOOR-JOURNAL-PERSISTED` (`check_floor_journal_persisted`, before a lower-floor restart): the journal's highest finalization is at or above the floor.

`check_state_bounds` measures a restarted joiner over its last incarnation, which by then has finalized above its journal (Section 5.2, item 5) or, on a safety-only run, run through the safety tail: its gauges belong to that incarnation, and the check reads the events that incarnation recorded (`AuditLog::current_incarnation_events`).

---

## 7. Verification and Calibration Contract

Tests are of four kinds only: pure harness tests, live repeatability tests, planted-fault controls that assert only a failure prefix, and no-panic smokes. No test asserts a live outcome or a count.

- Pure: `SetPartition` against the four-node block table and its `Debug` text, canonical form and bounds, the four-node draw against the strategy's draw, seven-node sampling (always two or more blocks, every shape reached over fixed seeds), the N = 7 bounds, the rejection view's leader, both decoders (empty, short and fixed inputs; profile bounds), `bootstrap_parent`, `build_bootstrap_floor` (verifies; below a quorum it does not assemble), and synthetic logs for every anchor exemption and floor invariant, passing and failing.
- Repeatability: two seven-node audited runs (connected and cut) and two floor runs (a restarting late joiner and a seven-node bootstrap) each run twice give the same auditor state.
- Planted controls: a planted block of an honest peer fails a seven-node run and a floor run with `HONEST-BLOCK`; an unreachable target fails a connected seven-node run with `simplex: no progress`, a cut one with `simplex: no progress after GST`, and connected floor runs of both modes with `simplex: no progress`; a joiner whose journal is removed before its restart fails `FLOOR-JOURNAL-PERSISTED`; a connected restarting run whose restarted joiner is aborted before it runs fails with `simplex: no progress`; a restart that ignores the heal (it keeps the early heal and waits past GST) fails `RESTART_AFTER_HEAL` for a joiner isolated by a static cut (heal at GST) and by an adaptive cut that ends before GST (early heal).
- Decoded smokes: the empty input and two short byte strings per target, decoded, checked for their mode, configuration and partition kind (a pure decoder check), and run, all with the default strategy and a runtime tape: `N7F2C5` connected, under a decoded seven-node static cut and under an adaptive one; a connected late joiner, a restarting late joiner on `N4F0C4` under a static cut and an `N7F2C5` bootstrap under an adaptive one.
- Smokes: `N7F2C5` connected, adaptive and with a rejected view 3, `N7F1C6` cut, `N7F5C2`, a quiet `N7F0C7`; late joiners on `N4F0C4` and `N7F1C6` with and without the restart; bootstraps on `N4F1C3`, `N4F0C4` (cut) and `N7F2C5` (cut), and one at a term start with a skipping parent, lookahead and `Handoff::Vote`; under terms of several views, bootstraps from a floor inside a term on `N7F2C5` (connected and cut) and `N4F1C3` (cut), and late joiners on `N4F0C4` (restart) and `N7F1C6` (adaptive, and cut with the restart); a restarting joiner on `N4F0C4` that an adaptive cut isolates until its schedule ends before GST; with a lead-in of two views above the floor, late joiners on `N4F0C4` (cut) and `N7F1C6` (cut, restart) and bootstraps on `N4F1C3` (cut, also with `SmallScope` fault views above the floor) and `N7F2C5` (adaptive); with no lead-in, bootstraps on `N4F1C3` and `N7F2C5` under an adaptive `SmallScope` cut.

Before merging, each new target runs at least 60 s from an empty corpus with no false alarm, and the existing `exp_simplex_cert_mock_attributable_audit` runs 60 s before and after with the same seed to show its throughput is unchanged. Per-mode counts come from the `CONSENSUS_FUZZ_LOG` output (the floor target prints a `consensus fuzz floor:` line before the base input).

---

## 8. Design Notes Checked Against the Tree

- The audited runner ignores the slow-certifier bit and does not run the quiet-run check, so a quiet `N7F0C7` input is a connected, pipelined, all-honest run checked by `HONEST-TERM`, not by the quiet-run check.
- `FloorFuzzInput` decodes with its own weighted selector (`simplex/src/n7.rs`, `pick`: one byte per pick; the first arm when the bytes run out).
- The seven-node adaptive schedule is a free function (`network_faults_for`) rather than a new `Strategy` method, because other crates implement `Strategy` and would have to change.
- `SetPartition`'s `Debug` is written by hand so that a four-node partition prints as before.
- The cluster bootstrap needs more anchor exemptions than the ancestry, notarization and certification-backing ones: the vote checks' entry evidence for the anchor's view and the implicit votes of its signers fail on a pre-built floor too (Section 6.2, items 4 and 5). The extra exemptions are as narrow as the others: one proposal, or for the entry evidence its view.
- The floor input carries its run shape as `FloorFuzzInput::base` rather than as a flat list of fields, so the audited Standard helpers take it unchanged.
- The planted honest-vote fault of the Standard runner does not reach the audited runner, so the honest-block controls plant the block itself (the check's own planted block).
- The late joiner's first phase waits until every genesis honest node finalizes the floor view, not only one of them. This is still guaranteed on the baseline network, because they form an honest quorum.

---

## 9. Follow-on Phases

- `Floor::Finalized` on the Glue stack, so an application that restarts or joins from a snapshot is fuzzed end to end.
- `Listener` participants that follow certificates without voting.
- Multi-epoch runs, with a floor carried across an epoch change.
- Item 9 of `unified-gst-model.md` can name the restart exception of Section 5.2 (a restarting floor run keeps its fixed GST).
