# Fault Composition and Restart Persistence for Ring Workload Targets

Status: proposed design specification; amends [REQUIREMENTS.md](../REQUIREMENTS.md) ("Out of scope") and [README.md](../README.md).
Scope: fuzz harnesses only (`consensus/fuzz/experimental/core/src/workloads/`, `consensus/fuzz/experimental/marshal/`, `consensus/fuzz/experimental/{README.md,COMPONENTS.md}`, `Cargo.lock` if unchanged). No production crate edits.

---

## 1. Goal and Motivation

The five existing Ring workload targets (`REQUIREMENTS.md` R17) exercise the ring comparison and single-cycle invariants over the basic marshal drivers (`block_dissemination`, `standard_app_cert_mock_twins`, `coding_app_cert_mock_twins`, `standard_deferred_cert_mock_disrupter`, `standard_inline_cert_mock_disrupter`). While those basic drivers already inject static partitions, degraded links, Byzantine disrupters, equivocating twins, and split headers, `REQUIREMENTS.md` ("Out of scope") intentionally deferred two capabilities to a second phase:

1. **Composing the Ring workload with channel-level and crash fault envelopes** (`Clogged`, `Slowed`, `Crashed`, and `FaultEnvelope`).
2. **Checking a restarted honest node's deliveries against its preserved pre-crash ring state** (ensuring replayed blocks match what was already held via `Rule::Redelivery`, and post-restart heights continue cleanly from the pre-crash ring via `Rule::Comparison`, `Rule::DeliveryOrder`, and `Rule::RingCheckAtDelivery`).

A single universal `FaultEnvelope` wrapper cannot be applied blindly across all five Ring families:
- `block_dissemination` explicitly forbids `Crashed` (`marshal/src/marshal/end_to_end/runner.rs` asserts `broadcast_fault.is_none()` when a crash plan is armed).
- The Twins drivers (`twins/mod.rs`, `twins/coding.rs`) wire `clog::attach` / `clog::wrap` / `clog::settle` (as in `exp_marshal_e2e_standard_app_cert_mock_twins_clog`), not `Crashed` or `FaultEnvelope`.
- The Deferred and Inline disrupter drivers (`run_standard_disrupter_workload`) support the full `FaultEnvelope` (`Clogged` + `Slowed` + `Crashed` under `FaultBudget`), including honest-node crash and restart behind a cut before GST.

This design amends `REQUIREMENTS.md` to bring restart persistence and family-matched fault composition into scope, makes `RingRun::node` restart-safe without duplicating per-node ledgers, and adds five dedicated fault-composed Ring fuzz targets (preserving the five existing Ring targets and their corpora untouched).

---

## 2. Scope and Non-Goals

### In scope
- Preserving per-node `NodeLedger` state across honest-node restarts in `RingRun::node` (`consensus/fuzz/experimental/marshal/src/marshal/end_to_end/ring.rs`), plus a tiny read-only `Ledger::held_states` accessor in `consensus/fuzz/experimental/core/src/workloads/ledger.rs`.
- Generalizing `compound::run` / `compound::prepare` in `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/compound.rs` so `FaultEnvelope<RingDisrupterInput>` shares the exact same `FaultBudget`, `Axes`, `Crash`, `ClogPlan`, `SlowPlan`, and RD-2 (`ingress::checked`) logic as `FaultEnvelope<MarshalDisrupterInput>` without code duplication.
- Adding five new libFuzzer targets in `consensus/fuzz/experimental/marshal/` (each with its own corpus and a `fn fuzz(input: FuzzInput)` entrypoint called from `fuzz_target!`):
  1. `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound` (`FaultEnvelope<RingDisrupterInput>`)
  2. `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound` (`FaultEnvelope<RingDisrupterInput>`)
  3. `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog` (`Clogged<RingDisrupterInput>`)
  4. `exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog` (`Clogged<RingTwinsInput>`)
  5. `exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog` (`Clogged<RingTwinsInput>`)
- Amending `REQUIREMENTS.md` ("Out of scope", plus new requirements R26-R28), `workloads/specs/README.md`, `consensus/fuzz/experimental/README.md`, and `consensus/fuzz/experimental/COMPONENTS.md`.

### Non-goals
- No changes to production crates (`consensus/src/`).
- No changes to the five existing basic Ring targets (`*_ring`) or their input decoders/corpora.
- No `Crashed` / `FaultEnvelope` composition on `block_dissemination_ring` (incompatible with `broadcast_fault`) or on Twins Ring targets (Twins does not run a crash driver).
- No new workload-level liveness oracle: each new target inherits its underlying fault-composed driver's liveness contract (R14), and a refused Byzantine block does not make it `SafetyOnly` (R15).
- No Sideband, Simplex, or Glue workload targets (still out of scope per `REQUIREMENTS.md`).

---

## 3. Contract Amendments (`REQUIREMENTS.md`)

Amend `consensus/fuzz/experimental/core/src/workloads/specs/REQUIREMENTS.md`:

1. **Remove the two completed bullets from "Out of scope":**
   - Remove: "A node that restarts inside a run: a later step, after the first targets work. Such a node keeps its ring state, and every delivery after the restart is checked against it."
   - Remove: "The ring together with other fault methods: a later step, with the disrupter or Twins."
   - Keep the remaining three Out-of-scope bullets (no workload progress check, no Sideband/Simplex/Glue targets, no planted-fault campaign comparison).

2. **Add requirements R26-R28:**
   - **R26 -- Restart persistence of a node's ring ledger.** When an honest node restarts inside a run, the workload MUST reuse that node's existing ledger (holding every block it already delivered and its ring state) rather than creating a second genesis ledger. Every delivery after the restart MUST be checked against that preserved ledger: replayed heights MUST match the previously held block digest (`Rule::Redelivery`, or `Rule::DeliveryOrder` at height 0) and apply nothing; new heights MUST arrive strictly in order (`Rule::DeliveryOrder`), pass the comparison against the node's pre-crash ring state (`Rule::Comparison`), and preserve the single-cycle invariant (`Rule::RingCheckAtDelivery` and `Rule::RingCheckAtEnd`).
   - **R27 -- Family-matched fault-composed workload targets.** Fault composition MUST be exposed as separate libFuzzer targets with distinct corpora, leaving the five basic workload targets (R17) unchanged:

     | Basic workload target | Fault wrapper | Composed target |
     |---|---|---|
     | `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring` | `FaultEnvelope` (clogs, slow links, crash/restart) | `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound` |
     | `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring` | `FaultEnvelope` (clogs, slow links, crash/restart) | `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound` |
     | `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring` | `Clogged` (clogs only; no crash) | `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog` |
     | `exp_marshal_e2e_standard_app_cert_mock_twins_ring` | `Clogged` (clogs) | `exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog` |
     | `exp_marshal_e2e_coding_app_cert_mock_twins_ring` | `Clogged` (clogs) | `exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog` |

   - **R28 -- Baseline equivalence and safety-only preservation.** On the empty input, every fault-composed workload target MUST draw an empty fault plan (`Axes::default()` or empty `ClogPlan`) and match its basic workload target's fault-free baseline (with `degraded_network` cleared when `axes.bits() == 0` in compound targets, matching `compound.rs`). R15 and every invariant of the underlying target MUST remain enforced, including RD-2 on the four standard targets; the coding Twins clog target makes the checks of its basic coding Twins target and reads no ingress-drop counter.

3. **Amend R17:** "and no other workload target" becomes "and no other workload target apart from the fault-composed targets of R27". Each R17 and R27 target is a `[[bin]]` of the marshal `Cargo.toml` with its file in `fuzz_targets/`, and the seed registry (`seed_gen_registers_every_fuzz_target_once`) and the campaign manifest (`the_campaign_manifest_covers_every_target`) list every file of `fuzz_targets/`, so a new workload target fails those tests until both lists name it, and `r17_the_seed_registry_holds_exactly_the_workload_targets` (`marshal/src/integration/workloads_acceptance.rs`) requires the ring targets of the seed registry to be exactly the R17 and R27 targets.

---

## 4. Exact Files and Functions

| File | Symbol / Location | Change |
|---|---|---|
| `consensus/fuzz/experimental/core/src/workloads/ledger.rs` | `Ledger::held_states` (new method after `floor_copy`) | Add `pub fn held_states(&self) -> Vec<(D, Ring)>` returning every `(held.digest, held.ring)` in height order so a restarted `RingNode` can immediately seed its `known` cache from its preserved `Ledger`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/ring.rs` | `RingRun::node` | Look up `node` in `self.ledgers.lock()` first. If already present (restart of an honest node), assert `floor.is_none()`, reuse the existing `NodeLedger` without pushing a duplicate, and seed `known` with `(digest, Known::Valid(ring))` from `entry.ledger.held_states()`. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/ring.rs` | New public entrypoints + helpers (each after the entrypoint of its basic workload target) | Add `fuzz_marshal_standard_disrupter_ring_compound`, `fuzz_marshal_standard_inline_disrupter_ring_compound`, `fuzz_marshal_standard_block_dissemination_ring_clog`, `fuzz_marshal_standard_twins_ring_clog`, and `fuzz_marshal_coding_twins_ring_clog` (plus `pub(crate)` run helpers for tests). |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/compound.rs` | `prepare` / `run` / `run_prepared` | Factor generic `prepare_with<I>` / `run_with<I>` (and make `run_prepared` generic) that operate on `FaultEnvelope<I>` given `base: impl Fn(&mut I) -> &mut MarshalDisrupterInput` (so `FaultEnvelope<MarshalDisrupterInput>` passes `|i| i` and `FaultEnvelope<RingDisrupterInput>` passes `|i| &mut i.base`). Keep `fuzz_marshal_standard_compound` and `fuzz_marshal_coding_compound` behavior bit-for-bit identical. |
| `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/mod.rs` & `marshal/mod.rs` | Re-exports | Re-export the five new `fuzz_marshal_*_ring_*` entrypoints. |
| `consensus/fuzz/experimental/marshal/Cargo.toml` | Five new `[[bin]]` entries | Register the five new targets (`test = false`, `doc = false`, `bench = false`). |
| `consensus/fuzz/experimental/marshal/fuzz_targets/exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound.rs` | New target binary | Thin binary: defines `type FuzzInput = FaultEnvelope<RingDisrupterInput>;`, `fn fuzz(input: FuzzInput)`, and `fuzz_target!(\|input: FuzzInput\| { fuzz(input); });`. |
| `consensus/fuzz/experimental/marshal/fuzz_targets/exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound.rs` | New target binary | Same thin `fn fuzz` wrapper calling `fuzz_marshal_standard_inline_disrupter_ring_compound::<SimplexCertificateMock>`. |
| `consensus/fuzz/experimental/marshal/fuzz_targets/exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog.rs` | New target binary | Thin `fn fuzz` wrapper on `Clogged<RingDisrupterInput>` calling `fuzz_marshal_standard_block_dissemination_ring_clog::<SimplexCertificateMock>`. |
| `consensus/fuzz/experimental/marshal/fuzz_targets/exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog.rs` | New target binary | Thin `fn fuzz` wrapper on `Clogged<RingTwinsInput>` calling `fuzz_marshal_standard_twins_ring_clog`. |
| `consensus/fuzz/experimental/marshal/fuzz_targets/exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog.rs` | New target binary | Thin `fn fuzz` wrapper on `Clogged<RingTwinsInput>` calling `fuzz_marshal_coding_twins_ring_clog::<SimplexCertificateMock>`. |
| `consensus/fuzz/experimental/core/src/workloads/specs/{REQUIREMENTS.md,README.md,features/fault-composition.md}` | Spec tree | Commit this design spec, amend `REQUIREMENTS.md`, and add the index row in `README.md`. |
| `consensus/fuzz/experimental/{README.md,COMPONENTS.md}` | Target catalog | List the five new targets in the crate tables. |

---

## 5. Detailed Design

### 5.1 Restart-Safe Per-Node Ring Ledger (`RingRun::node`)

Before this change, the crash path of `run_standard_disrupter_workload` (`runner.rs`) restarts a crashed honest validator by invoking its `start_honest` closure, which calls `workload.application(idx, genesis_commitment, &block_contexts, ...)`. `RingRun::node` (`ring.rs`) unconditionally appended a fresh genesis `NodeLedger` to `self.ledgers`. That left two `NodeLedger` entries with the same `node` index (a stale duplicate at height 0 in `self.ledgers`) and forced the restarted `RingNode` to start with an empty `known` map containing only genesis.

Fix in `RingRun::node`:

```rust
fn node<C>(
    self: &Arc<Self>,
    node: usize,
    genesis: Sha256Digest,
    floor: Option<FloorCopy<Sha256Digest>>,
    block_contexts: BlockContextRegistry<C>,
) -> RingNode<C> {
    let mut ledgers = self.ledgers.lock();
    let (floor, held) = if let Some(entry) = ledgers.iter().find(|entry| entry.node == node) {
        assert!(
            floor.is_none(),
            "restarting honest node {node} must not take a floor"
        );
        (entry.floor, entry.ledger.held_states())
    } else {
        let (ledger, start) = match floor {
            Some(copy) => (Ledger::from_floor(copy), (copy.digest, copy.ring)),
            None => (Ledger::new(self.first.size(), genesis), (genesis, self.first)),
        };
        let floor = ledger.floor();
        ledgers.push(NodeLedger {
            node,
            ledger,
            floor,
        });
        (floor, vec![start])
    };
    drop(ledgers);
    let known = held
        .into_iter()
        .map(|(digest, ring)| (digest, Known::Valid(ring)))
        .collect();
    RingNode {
        index: node,
        run: self.clone(),
        known: Arc::new(Mutex::new(known)),
        children: Arc::new(Mutex::new(HashMap::new())),
        floor,
        origin: None,
        block_contexts,
    }
}
```

Why this is exact:
1. **Single authoritative ledger per honest node:** `self.ledgers` holds at most one `NodeLedger` per honest `node` across any number of crashes/restarts.
2. **Replay verification after restart:** Marshal's restarted actor may redeliver heights `marshal_recovered + 1 ..= pre_crash_height` (or height 0). `RingRun::deliver` passes every delivery to the preserved `Ledger::deliver`:
   - Matching digest at an already-held height returns `Ok(Outcome::Held)` without re-applying the operation (`ledger.rs`, `Ledger::deliver`).
   - A different digest at a held height `> 0` immediately fails with `Rule::Redelivery`; at height `0` with `Rule::DeliveryOrder` (`ledger.rs`, `Ledger::deliver`).
   - A skipped height (`> pre_crash_height + 1`) immediately fails with `Rule::DeliveryOrder` (`ledger.rs`, `Ledger::deliver`).
   - The first new block at `pre_crash_height + 1` is compared against the exact pre-crash ring state (`Rule::Comparison`) and checked for single-cycle integrity (`Rule::RingCheckAtDelivery`).
3. **Seeded `known` cache on restart:** Because `known` is seeded with every `(digest, Valid(ring))` from `entry.ledger.held_states()`, the restarted node's `propose`, `prepare`, and `verify` calls immediately know the ring state of every previously delivered block without needing to walk ancestry all the way back to genesis.
4. **End-of-run check:** `RingRun::check_end` verifies `Rule::RingCheckAtEnd` once on each honest node's single preserved `NodeLedger`.

### 5.2 Generic `compound::run_with` for Disrupter Ring Compound Targets

In `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/compound.rs`:
- Generalize `prepare` and `run` into:
  ```rust
  pub(crate) fn prepare_with<I>(
      mut envelope: FaultEnvelope<I>,
      coding: bool,
      base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
  ) -> (FaultEnvelope<I>, Option<Crash>, FaultBudget)
  ```
  and
  ```rust
  pub(crate) fn run_with<I>(
      envelope: FaultEnvelope<I>,
      coding: bool,
      base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
      f: impl FnOnce(I),
  ) -> Report
  ```
  - Inside `prepare_with`, take the crash stream (`envelope.third(CRASH_TAG)`) first, then access `let input = base(&mut envelope.inner);` for the `axes.bits() == 0 => input.degraded_network = false` baseline reset, `liveness(input, coding)`, `crash.plan(&input.partition)`, `input.partition.set_partition()`, and `input.degraded_network`.
  - `run_prepared` becomes generic over `I` with its body unchanged: `envelope.run_gated(budget, |inner| { Crashed { inner, crash }.run(f); ... })` works for any `I` because `Clogged`, `Slowed`, `FaultEnvelope`, and `Crashed` are all generic over `I`.
  - Existing `prepare` becomes a 1-line delegate calling `prepare_with(envelope, coding, |input| input)`; existing `run` keeps calling `prepare` and then `run_prepared`, so the basic compound targets run the same code.
- In `ring.rs`, add:
  - `pub(crate) fn run_standard_disrupter_ring_compound<P, M>(marshal: MarshalChoice, envelope: FaultEnvelope<RingDisrupterInput>) -> compound::Report`
  - `pub fn fuzz_marshal_standard_disrupter_ring_compound<P: Simplex>(envelope: FaultEnvelope<RingDisrupterInput>) -> compound::Report`
  - `pub fn fuzz_marshal_standard_inline_disrupter_ring_compound<P: Simplex>(envelope: FaultEnvelope<RingDisrupterInput>) -> compound::Report`
  - Both wrap execution in `ingress::checked(|| compound::run_with(envelope, false, |i| &mut i.base, |input| { let _ = run_standard_disrupter_ring::<P, M>(marshal, input); }))`.
  - Note on `liveness`: In both Deferred and Inline disrupter Ring targets, the Byzantine disrupter builds no blocks, so `workload.safety_only()` is always `false`. Thus `compound::liveness(&envelope.inner.base, false)` matches `runner.rs` 100% identically (`FaultBudget` and `runner.rs` never disagree on `SafetyOnly` vs `Checked`).

### 5.3 Clogged Ring Targets (Block Dissemination and Twins)

In `ring.rs`, add three thin library entrypoints matching existing Marshal `_clog` targets:

1. **Block-dissemination Ring + Clogs (`fuzz_marshal_standard_block_dissemination_ring_clog<P>`):**
   - Input type: `Clogged<RingDisrupterInput>`.
   - Body: `ingress::checked(|| input.run(fuzz_marshal_standard_block_dissemination_ring::<P>));`.
   - No `Crashed` is armed (honoring `runner.rs`'s `broadcast_fault.is_none()` assertion).
   - Preserves `LateEvict` (`base.degraded_network = false`, all Byzantine ops valid) and the basic target's liveness decision (R15).
   - Clogs are attached in `runner.rs` (`setup_network` -> `clog::attach`, `clog::wrap`, `clog::open_when`) and released at GST (`progress::heal` -> `clog::release_all`).

2. **Standard Twins Ring + Clogs (`fuzz_marshal_standard_twins_ring_clog`):**
   - Input type: `Clogged<RingTwinsInput>`.
   - Body: `ingress::checked(|| input.run(fuzz_marshal_standard_twins_ring));`.
   - Clogs wrap all channels in `twins/stack.rs` (`backfill_receiver`, `broadcast_receiver`, consensus channels) and settle via `clog::settle().await` (`core/src/lib.rs`, `run_twins_with_backend_and_hook`) before `observe_liveness`.
   - `FLOOR_START_DEADLINE = 60 s` > `CLOG_WINDOW = 30 s`, so clogs cannot starve floor start past the deadline without leaving >= 30 s to anchor (or cleanly falling back to genesis).

3. **Coding Twins Ring + Clogs (`fuzz_marshal_coding_twins_ring_clog<P>`):**
   - Input type: `Clogged<RingTwinsInput>`.
   - Body: `input.run(fuzz_marshal_coding_twins_ring::<P>);`.
   - Clogs wrap `backfill_receiver` and `shard_receiver` (`coding_stack.rs`, `setup_validator_coding_reporting`) and consensus channels (`twins/stack.rs`, `register_engine_networks`), settling via `clog::settle().await` before `observe_liveness`.
   - It runs the checks of its basic target (`exp_marshal_e2e_coding_app_cert_mock_twins`) plus the Ring workload checks and reads no ingress-drop counter (RD-1, RB-1, and RB-2 run only on the coding disrupter runner, not on coding Twins); `clog::Receiver` per-origin pacing bounds shard release bursts.

### 5.4 Fuzz Target File Convention

Every new file in `consensus/fuzz/experimental/marshal/fuzz_targets/` MUST follow the `fn fuzz` wrapper convention:

```rust
#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, fault_envelope::FaultEnvelope};
    use commonware_consensus_fuzz_marshal::marshal::{
        RingDisrupterInput, fuzz_marshal_standard_disrupter_ring_compound,
    };
    use libfuzzer_sys::fuzz_target;

    type FuzzInput = FaultEnvelope<RingDisrupterInput>;

    fn fuzz(input: FuzzInput) {
        let _ = fuzz_marshal_standard_disrupter_ring_compound::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
```

(And analogously with `Clogged<RingDisrupterInput>` / `Clogged<RingTwinsInput>` for the three `_clog` targets.)

---

## 6. Invariants and Oracles

| Invariant / Oracle | Targets | Notes |
|---|---|---|
| Ring delivery checks (`Rule::DeliveryOrder`, `Rule::Redelivery`, `Rule::Comparison`, `Rule::RingCheckAtDelivery`, `Rule::RingCheckAtEnd`) | All 5 new targets | On the two `_ring_compound` targets, checked continuously across single-node crash and restart against the single preserved `NodeLedger` (R26). |
| RD-2 (`ingress::checked` -- zero dropped decoded messages at full ingress mailbox) | Deferred/Inline `_disrupter_ring_compound`, `_block_dissemination_ring_clog`, `_standard_app_cert_mock_twins_ring_clog` | Precondition holds on all four: buffered broadcast engine handles blocks without network waits; leaders (and Twins halves / `block_disrupter`'s <= 11 view-1 blocks) stay far below mailbox capacity (4,096) under `TEST_QUOTA`; `clog::Receiver` paces releases past one quota burst (1,024); crashed nodes are sampled before abort. |
| Coding Twins safety and Ring workload checks (no ingress-drop counter) | `_coding_app_cert_mock_twins_ring_clog` | Inherits the basic coding Twins checks plus the Ring checks (RD-1/RB-1/RB-2 run only on the coding disrupter runner); `clog::Receiver` per-origin pacing bounds shard release bursts. |
| `FaultBudget` admission & heal verification | Deferred/Inline `_disrupter_ring_compound` | Enforced via `compound::run_with` (`prepare_with` + `envelope.run_gated`). |
| Marshal safety & durability invariants (`check_all_blocks`, `check_local_blocks`, `check_reported_durable`, `CertificationAgreementInvariant`, `HeaderMismatchInvariant`, restart markers) | All 5 new targets | Inherited intact from underlying runners. |
| Post-GST / post-prefix liveness | All 5 new targets (subject to R15 & `Liveness::sampled`) | No new liveness oracle added (R14); a refused Byzantine block keeps the basic target's liveness check (R15). |

---

## 7. False-Positive Avoidance and Edge Cases

1. **Block-dissemination crash exclusion:**
   - `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog` wraps in `Clogged<RingDisrupterInput>`, never `Crashed` or `FaultEnvelope`, avoiding the `assert!(broadcast_fault.is_none())` panic in `runner.rs`.
2. **Empty-input baseline preservation (`size_hint`):**
   - `RingDisrupterInput::size_hint(0).0 == 0` and `RingTwinsInput::size_hint(0).0 == 0`.
   - `FaultEnvelope::arbitrary_take_rest` and `Clogged::arbitrary_take_rest` check `data.len() <= I::size_hint(0).0`, so `data = &[]` produces `Axes::default()` (no axis) / `ClogPlan::default()`, matching the basic Ring target's baseline.
   - Note: `RingDisrupterInput` and `RingTwinsInput` should also verify in pure decode tests that `arbitrary_take_rest` yields the identical inner input as `arbitrary` (currently `arbitrary_take_rest` defaults to calling `arbitrary(&mut u)`, which peeks `u.len().min(MAX_RAW_BYTES)` and decodes `base` cleanly).
3. **Inline marshal `RingApp::verify` vs delivery check:**
   - On `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound`, all blocks are honest (valid operations), so Inline verify succeeds and `RingRun::deliver` checks every delivery including post-restart replays and new heights.
4. **Crashed node redelivery of height 0 or heights `1..=h`:**
   - `Ledger::deliver` already treats redelivering a held height with the exact same digest as `Ok(Outcome::Held)` without re-applying the operation (`ledger.rs`, `Ledger::deliver`). Thus honest redelivery after restart never triggers a false alarm, while replaying a *conflicting* block digest immediately panics with `Rule::Redelivery` (or `Rule::DeliveryOrder` at height 0).
5. **Re-verify after restart when a node's `known` cache is consulted:**
   - Seeding `known` from `entry.ledger.held_states()` guarantees every height already delivered before the crash is immediately known `Valid(ring)` after restart; any un-delivered certified ancestor is resolved by walking `ancestry` back to the nearest held block or genesis (`state_of_head`).
6. **Twins Ring `SecondInstance::Engine` under clogs + RD-2:**
   - Both twin halves run full engines proposing at most ~1 block per view through `TEST_QUOTA`, far below the 4,096-slot buffered broadcast mailbox, and `clog::Receiver` paces releases. No mailbox overflow can occur on correct code.

---

## 8. Controls and Allowed Tests

All tests MUST stay strictly within the four allowed fuzz-crate test kinds (pure harness tests, live repeatability/equivalence, deterministic planted-fault controls asserting only an invariant ID or panic prefix, and fast no-panic smokes). No live outcome assertions or positive-counter gates.

1. **Pure unit tests in `consensus/fuzz/experimental/core/src/workloads/ledger.rs`:**
   - `held_states_returns_genesis_and_applied_blocks_in_order`: verifies `held_states()` matches genesis plus every applied height's `(digest, ring)`.
   - Verify existing `Ledger::deliver` tests cover exact-digest redelivery (`Ok(Outcome::Held)`), conflicting-digest redelivery (`Err(Rule::Redelivery)`), and skipped height (`Err(Rule::DeliveryOrder)`).
2. **Pure harness tests in `consensus/fuzz/experimental/marshal/src/marshal/end_to_end/ring.rs`:**
   - `ring_run_node_reuses_ledger_across_restart`: creates a `RingRun`, calls `run.node(1, genesis, None, ...)`, delivers heights 1 and 2, calls `run.node(1, genesis, None, ...)` a second time (simulating restart), asserts `run.ledgers.lock().len() == 1`, asserts redelivering height 2 with the same digest succeeds (`Held`), asserts delivering height 3 with a valid operation advances the preserved ledger, and verifies `known` contains heights 0, 1, 2.
   - `fault_wrapped_ring_inputs_decode_the_inner_input_unchanged`: decodes `&[]` through `FaultEnvelope<RingDisrupterInput>`, `Clogged<RingDisrupterInput>`, and `Clogged<RingTwinsInput>` via `arbitrary_take_rest`, asserting no axis, empty `clogs`, empty `slow`, no crash stream and an empty clog plan; for the empty input and fixed short inputs it asserts inner equality with direct decoding.
   - `compound_prepare_with_matches_marshal_prepare`: verifies `compound::prepare_with` on `FaultEnvelope<RingDisrupterInput>` produces the exact same `Axes`, `Crash`, `ClogPlan`, `SlowPlan`, and `FaultBudget` as `compound::prepare` on `FaultEnvelope<MarshalDisrupterInput>` for the same raw bytes.
3. **Deterministic planted-fault controls in `ring.rs`:**
   - `restarted_node_conflicting_redelivery_fails_redelivery_rule`: creates a `RingRun`, delivers height 1 to node 1, restarts node 1 via `run.node(1, ...)`, and delivers a conflicting digest at height 1; asserts `#[should_panic(expected = "workload: redelivery")]` (the exact `failure_text` prefix for `Rule::Redelivery` in `core/src/workloads/report.rs`).
   - `restarted_node_stale_operation_fails_comparison_rule`: delivers height 1 to node 1, restarts node 1, and delivers height 2 with an operation valid only on genesis (stale read); asserts `#[should_panic(expected = "workload: comparison")]` (the exact `failure_text` prefix for `Rule::Comparison`).
4. **Live repeatability and equivalence tests in `ring.rs`:**
   - `disrupter_ring_compound_replays_the_same_run`: runs fixed non-empty inputs twice through the compound disrupter run (`compound::run_with` under `ingress::checked`, as the two entrypoints run it), Deferred and Inline, asserting the same `compound::Report`, auditor state, end time and counters (deterministic replay per R18).
   - `empty_inputs_run_the_fault_free_baseline`: the empty input of each of the five targets gives the run of its basic workload target (for the compound targets with `degraded_network` cleared, R28): same auditor state and end time.
5. **Fast no-panic smoke test in `ring.rs`:**
   - `fault_composed_ring_targets_smoke`: each of the five entrypoints on the empty input and one short input with a fault plan (asserting only that nothing panics).

---

## 9. Local Verification and Acceptance Criteria

Run targeted crate checks locally (whole-workspace `just lint` stays with CI):

1. **Formatting and `Cargo.toml` lint:**
   - `just check-fmt`
   - `just check-toml-fmt`
   - `zepter run check && zepter format features`
2. **Crate clippy and docs:**
   - `just clippy -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal`
   - `just check-docs -p commonware-consensus-fuzz-core -p commonware-consensus-fuzz-marshal`
3. **Targeted unit tests:**
   - `just test -p commonware-consensus-fuzz-core workloads`
   - `just test -p commonware-consensus-fuzz-marshal ring`
   - `just test -p commonware-consensus-fuzz-marshal compound`
4. **Fuzz target builds and 60 s empty-corpus runs (all 5 new targets):**
   - Build and run each for 60 s on an empty corpus (zero crashes/panics):
     - `exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound`
     - `exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound`
     - `exp_marshal_e2e_standard_deferred_cert_mock_block_dissemination_ring_clog`
     - `exp_marshal_e2e_standard_app_cert_mock_twins_ring_clog`
     - `exp_marshal_e2e_coding_app_cert_mock_twins_ring_clog`

### Acceptance criteria
- `RingRun::node` preserves a restarted honest node's single `NodeLedger` and seeds `known` from its held states; planted controls prove conflicting redeliveries and stale post-restart operations panic with `Rule::Redelivery` and `Rule::Comparison`.
- All five new fault-composed Ring targets build cleanly, use the `fn fuzz(input: FuzzInput)` wrapper, preserve empty-input baseline equivalence, keep the five existing basic Ring targets unchanged, and run 60 s on an empty corpus with zero crashes/panics.
- `REQUIREMENTS.md`, `workloads/specs/README.md`, `consensus/fuzz/experimental/README.md`, and `consensus/fuzz/experimental/COMPONENTS.md` are updated consistently.
- Zero production-code edits; all crate lints, docs, and tests pass.

---

## 10. Risks and Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Restarted node in `disrupter_ring_compound` triggers a genuine Ring violation or replay bug in Marshal | Low-Medium | Repro deterministically; confirm via `NodeLedger` trace whether Marshal replayed a mismatched digest or skipped a height vs a harness wiring defect. |
| Failure text prefix mismatch in planted controls | Low | Exact prefixes are `"workload: redelivery"` and `"workload: comparison"` (`core/src/workloads/report.rs`, `Rule` as `Display` and `failure_text`). |
| RD-2 mailbox drop under `twins_ring_clog` with two block-building twin engines | Low | Both halves run behind `TEST_QUOTA` and `clog::Receiver` per-origin pacing; validated directly by the 60 s empty-corpus run. |
| `FaultEnvelope` + `RingDisrupterInput` `degraded_network` mismatch on empty input | Low | `prepare_with` resets `envelope.inner.base.degraded_network = false` whenever `axes.bits() == 0`, matching `compound.rs` and verified by pure unit test. |
