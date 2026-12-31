# Glue Stateful Fuzzing — Specification

This document is the technical specification for the glue stateful fuzzing feature.
It states *what* the feature must do and *which properties
and invariants must hold*; it deliberately omits *how* the code achieves them.

## Definitions

Used throughout this document with exactly these meanings.

- **Stateful** — the actor defined in `glue/src/stateful/mod.rs` that maintains speculative
  database state for every pending fork above the finalized tip on behalf of an inner application.
- **Application** — the trait in `glue/src/stateful/mod.rs` that Stateful drives: `genesis`,
  `prepare`, `propose`, `process`, `capture`, `finalized`, `sync_targets`. The system under test
  is Stateful's handling of that trait, not the trait's implementations.
- **Identity** — one signing key in the validator set. There are four, except on the committee
  target (§7.10), whose committee has five to seven.
- **Byzantine identity** — on the committee target, one of the identities `0..f` of a committee
  of `n` identities with `f` faults, which runs the Disrupter of `commonware-consensus-fuzz-core`
  in place of an engine (§7.10).
- **Engine** — one running node stack. There are five: three correct identities with one engine
  each, and the compromised identity with two.
- **Compromised identity** — the single identity that runs two engines, its **primary half** and
  **secondary half**, both signing with the same key and distinguished only by their storage
  partitions. This is R4's *virtual faulty node*.
- **Correct node** — an engine belonging to a non-compromised identity. All agreement claims in §8
  are about correct nodes only; both halves of the compromised identity are excluded.
- **Correct application** — the deterministic `Application` implementation run by every correct
  node and by the primary half.
- **Faulty application** — the `Application` implementation run by the secondary half, which
  deviates within the bounds of §6.
- **SimplexCertMock** — this document's name for the mock certificate scheme
  `commonware_consensus::simplex::mocks::scheme::Scheme`, whose signatures and certificates are
  synthetic identifiers recorded in shared state rather than results of signature math. R9's
  requirement is a requirement to use it.
- **Twins scenario** — a per-view assignment of which identities each half of the compromised
  identity may exchange messages with, drawn from the twins case generator in
  `commonware_consensus::simplex::mocks::twins`.
- **Prefix** — the scripted adversarial part of a run: the leading rounds for which the twins
  scenario prescribes a partition. A round is one leader term. The input chooses the prefix: from
  1 to 16 rounds, or no bound, in which case the scenario prescribes a partition for every round
  of the run by starting over whenever its 16 rounds end.
- **Suffix** — the part of a run after a bounded prefix, during which the scenario prescribes no
  partition and the network is whole. A run whose prefix has no bound has no suffix.
- **Measurement point** — the point at which the invariants in §8 are checked: the end of the
  suffix, or the run's bounded timeout, whichever comes first. A run without a suffix ends once
  the required heights are applied past the first 16 rounds, or at the timeout.
- **Pending tip** — a merkleized database batch Stateful holds in memory, keyed by block digest,
  representing the speculative state of one fork.
- **Lazy recovery** — Stateful's reconstruction of a missing pending tip by walking back the block
  DAG through marshal and replaying forward through `Application::apply`.
- **Restart** — a crash of a correct node, by an abort of its engine or a crash of its host,
  followed by re-initialisation under the same identity against its retained storage.
- **Rollback** — the environment fault of §7.6 on four correct identities. The **target term** is
  one leader term; `L` is its leader, `P` one other identity, and `O1` and `O2` the remaining two.
  `L`'s proposal for the target term reaches `P` alone; `P`, `O1` and `O2` supersede the term
  without it; and `L`, crashed and restarted or kept running, rejoins a chain that does not hold
  its proposal.
- **Early handoff** — an application's response from `Application::prepare` on a term-start
  proposal whose parent is not yet certified: `Handoff::Wait` (defer until parent certification),
  `Handoff::Stage` (build and relay the candidate while withholding the proposer's vote), or
  `Handoff::Vote` (build, relay, and cast the proposer's notarize vote early).
- **Optimistic lookahead** — the elector's `optimistic_views` setting for multi-view terms, which
  allows participants to propose and vote within a term ahead of certified ancestry. Single-view
  terms (`Terms::rotating`) always have zero optimistic lookahead.

The invariants in §8 belong to the fuzz crate. Nothing under `glue/src` or `consensus/src` is held
to them, and nothing under those trees is modified to satisfy them.

## 1. Purpose

A stateful application built on consensus must maintain speculative state for every pending chain
above the finalized tip. Stateful automates that bookkeeping: it forks batches from a parent's
pending state before each proposal and verification, stores the merkleized result as a new pending
tip, applies the winning tip on finalization, prunes dead forks, and rebuilds pending state lazily
after a restart.

The entire Commonware stack, glue included, must work in a byzantine environment.

Consensus-layer fuzzing does not cover this. The end-to-end marshal targets in `consensus/fuzz/experimental/marshal`
assert that honest nodes agree on finalized block digests; they never assert anything about the
database state those blocks produce, because at that layer there is none. A defect in which two
correct nodes finalize the same chain and arrive at different database state is invisible to every
existing target.

This feature runs a Twins cluster over the real glue stack — Simplex, marshal, Stateful, and QMDB —
in which the compromised identity's two halves run a correct and a faulty application respectively,
and checks safety: the correct nodes must agree on the chain, on the database state that chain
produces, and on whether a block verifies.

## 2. Goals

- **G1.** Provide a fuzz target for Stateful that exercises the real actor against real
  storage under byzantine pressure.
- **G2.** Apply the Twins method at the application layer: the compromised identity's two halves
  differ not only in what they are told, but in the application they run.
- **G3.** Detect disagreement among correct nodes on the chain, on database state, and on
  verification verdicts.
- **G4.** Reach the pending-tip bookkeeping that only restarts expose — fork pruning, lazy
  recovery, and replay through `apply`.
- **G5.** Achieve all of the above without modifying `glue/src`, `storage/src`, and `consensus/src`.
- **G6.** Keep the target fast enough to be worth running: throughput is an acceptance criterion,
  not an afterthought.
- **G7 — Stateful database diversity.** Exercise Stateful with every supported database-adapter
  class relevant to this feature—`any`, `current`, immutable standard and compact, and keyless
  standard and compact—so adapter-specific correctness defects are not hidden by testing only one
  database construction. This is a behavioral coverage goal, not a requirement for 100% line
  coverage.
- **G8 — Stateful floor probe.** Exercise the real Stateful `Probe` actor through discovery and
  service under adversarial peer input, ensuring that floor selection depends only on valid
  responses from distinct committee members and remains safe across retries and subscription or
  attachment ordering.
- **G9 — Retention.** Exercise periodic marshal and database pruning under restarts, so that a
  prune reaching into the state a restarted node still needs is a detectable defect.
- **G10 — State sync.** Exercise one-time peer state sync at both of its layers: the database-set
  coordinator, sync engines, prune, and recovery over every adapter class and over multi-database
  tuples with no consensus above them; and the full late-joiner path through the probe, the p2p
  sync source, the stateful actor's syncing mode, and its handoff to marshal-driven processing,
  including a sync interrupted by a crash and a node restarted after its sync completed.
- **G11 — Rollback.** Exercise the pending tips of a proposal that only two identities saw: the
  leader and one peer build speculative state for it, the other three identities finalize past
  it, and Stateful must keep that state out of the chain, whether the leader crashes and
  recovers lazily or runs on, over every adapter class and under pruning.
- **G12 — Early handoff and optimistic lookahead.** Exercise Stateful's `prepare` handoff path
  (`Handoff::Wait`, `Handoff::Stage`, `Handoff::Vote`) and Simplex's intra-term optimistic
  lookahead across the cluster targets, so speculative pending-tip trees built ahead of parent
  certification are checked under every cluster safety invariant.

## 3. Technical requirements

- **R1 — Focused fuzz targets.** The feature MUST expose independently runnable libFuzzer targets
  for Twins over the standard marshal, Twins over the coding marshal, restart
  recovery, database-adapter coverage under restart recovery, the same under clogs and slow
  links, the restart cluster across epoch boundaries, rollback over every database adapter,
  whole-cluster torn crashes over every database adapter, late-joiner state sync, database-set
  state sync, the Stateful probe protocol, and restart recovery over every database adapter in
  committees of five to seven identities beside one or two Byzantine identities.
  Targets MAY share library machinery, but each distinct search space MUST retain its own corpus so
  progress in one does not displace inputs for another.
- **R2 — Thin targets.** Every fuzz-target file MUST only instantiate libFuzzer and invoke a
  library entry point. Target files MUST contain no harness logic or fuzzing primitives; all such
  code belongs in `glue/fuzz/src/stateful`.
- **R3 — Architectural conformance.** Every target MUST follow the established fuzz-crate
  architecture: a thin `#![no_main]` target over library logic, an input in the composable
  static-extension format (`framing.rs`), deterministic execution driven only by the input's
  controls and byte tape, target-specific safety predicates implemented in the library, and a
  panicking oracle that identifies the reproducing input. The format places bounded typed config
  extensions at fixed offsets from byte 0, with no tag or length on the wire, followed by a byte
  tape of at most 32 KiB. A short non-empty input completes each region it does not cover from a
  `FuzzRng` over the input XOR the region's tag, keeping its literal bytes in place, and gets a
  tape of 8 bytes; the empty input gives every extension its mild default and an empty tape. The
  probe target places its variable event program between its fixed 3-byte header and its tape.
- **R4 — Twins topology.** The cluster MUST consist of five engines over four identities: three
  correct, and one virtual faulty identity composed of two engines instantiated from the real
  consensus codebase, sharing one signing key. Twins method is implemented via networking and the stateful application.
  Twins faults are not introduced via `marshal` or `simplex` as it is implemented in the fuzzer of `consensus`.
- **R5 — Correct application.** A stateful application implementing the `Application` trait MUST
  be provided and MUST be deterministic: if a correct node does not verify a block then no correct
  node verifies it, and if one correct node verifies a block then all correct nodes verify it.
  Every correct node and the Twins' primary half MUST run this application, identically configured
  but for a handoff decision the engine settings give a correct node of its own (§11).
- **R6 — Faulty application.** A faulty application MUST be provided that from time to time
  introduces faults through the supported interface, within the bounds of §6.
- **R7 — Twins semantics.** The compromised identity MUST comprise the correct application on one
  half and the faulty application on the other, so that the pair sometimes behaves correctly and
  sometimes does not. The two halves MUST be subject to different partitions. The message-level
  Twins logic MUST match that of `consensus/fuzz`: per-view partitions drawn from a twins scenario,
  applied by splitting each identity's channels rather than by manipulating network links.
- **R8 — Safety and conditional post-GST liveness.** The Twins cluster targets
  (`stateful_cert_mock_twins`, `stateful_cert_mock_twins_coding`, `stateful_cert_mock_twins_db`
  and `stateful_cert_mock_twins_coding_db`) MUST assert post-prefix liveness (I16) on a run whose
  prefix has a bound, whose engines run neither `Handoff::Vote` nor an aggressive engine
  setting, and whose storage fault plan did not leave its victim out (§7.1), and are safety-only
  on every other run. The clogged
  database-adapter target (`stateful_cert_mock_restarts_db_clog`) and the multi-epoch target are
  safety-only whenever their clogs or slow links persist past GST (R28). A run of those
  safety-only targets or modes that makes no progress MUST NOT be reported as a failure.
  The all-correct recovery targets (`stateful_cert_mock_restarts`,
  `stateful_cert_mock_restarts_db`, `stateful_cert_mock_restarts_db_clog` as R28 allows,
  `stateful_cert_mock_rollback_db`, and `stateful_cert_mock_state_sync`) MUST assert bounded
  post-GST liveness (I16) following the
  unified three-phase GST model (Phase 0 lead-in, Phase 1 fault phase, Phase 2 heal barrier with
  in-flight drain and processing allowance, fresh `Application::finalized` baselines,
  `TargetPolicy::AdvanceGlobalMax`, and a separate timer-derived recovery window):
  - The mode of a `restarts`, `restarts_db`, `restarts_db_clog`, `state_sync` or `multi_epoch`
    run follows `liveness::classify_prune_mode`, the first rule that matches deciding:
    1. clogs or slow links are armed and persist past GST: `HealMode::SafetyOnly(DegradedNetwork)`;
    2. `prune == Some(_)`, and clogs or slow links are armed (healing at GST) or more than one
       identity is prune-vulnerable: `HealMode::SafetyOnly(PruneEnabled)`;
    3. otherwise `HealMode::Progress`.

    The prune-vulnerable identities are the distinct victims of the run's restart schedule, which
    each target draws from its input before the runtime starts, and on `state_sync` its joiner.
    `PruneControls` retains only `W + 1 + retained_marshal_blocks`, where `W` is the run's
    acknowledgement window (2, or 1 or 4 under a size plan; `sizes.rs`), so 2 to 11 blocks, which
    can legally strand a restarted or late-joining node behind the prune boundary. One
    prune-vulnerable identity leaves three nodes that never crash, a quorum; two leave two. A
    clog or a slow link can hold any node behind the prune boundary before GST, so a pruned run
    with one armed is safety-only.
  - Under `HealMode::Progress` with `prune == None`, `restarts`, `restarts_db` and
    `restarts_db_clog` assert I16 over all four nodes, and `state_sync` over its three serving
    nodes and over its joiner when the joiner's sync finished before GST or the run holds the
    joiner to a fixed tip (§7.4). With
    `prune == Some(_)`, they assert it over the nodes that never crash, and wait for the
    prune-vulnerable identity without watching it (`excluded: Some(PruneEnabled)`); on
    `state_sync` that identity is the joiner, and no serving node restarts.
  - `rollback_db` asserts I16 on every run whose engine settings are liveness-safe: over all four
    nodes when `prune == None` or `L` does not crash, and over the surviving 3-node quorum (`P`,
    `O1`, `O2`) when `prune == Some(_)` and `L` crashes (since `L` can legally fall behind the
    marshal prune boundary while down, whereas `P`, `O1`, and `O2` never crash and hold a quorum).
    The crashed `L` is then waited for without being watched (`excluded: Some(PruneEnabled)`).
  - Clogs and slow links that heal at GST are healed before the heal barrier to the baseline
    full-mesh `LINK` (R28), so an unpruned run is held to I16 as one without them; a pruned run
    with any clog or slow link armed stays safety-only under rule 2 above.
  - Under `HealMode::SafetyOnly`, Phase 2 also waits for every node restarted in Phase 1, and on
    `state_sync` for the joiner, to apply one height above its baseline at GST, at most
    `SAFETY_TAIL_WINDOW` (15 s) after GST, so the end-of-run checks see its state after the
    restart. Missing it fails nothing.
  - On `restarts_db`, `restarts_db_clog`, `state_sync` and `multi_epoch`, the victim of the
    storage fault plan (§7.2) takes over one event of the restart schedule before the mode is
    decided, so it is prune-vulnerable as every restarted identity is. When the plan flipped a
    bit of the victim's storage, a failed read-back after a faulty restart left the victim down,
    or a failure of an I/O error plan had not reached the victim's code at GST, the victim is
    left out of I16 from GST and out of the safety-only wait for restarted nodes, and the other
    three, a quorum, are watched; every end-of-run check still covers all four nodes' records.
    On an unpruned `state_sync` run whose victim so left out is a serving node and whose joiner
    is still syncing at GST, fewer than three synced nodes are watched, so the run is
    `HealMode::SafetyOnly(SyncInProgress)` from GST (§7.4).
  - Every cluster target draws engine settings from its tape (§11, Engine settings). After the
    target's own mode rules, `liveness::apply_settings` moves a `HealMode::Progress` run whose
    settings are not liveness-safe to `HealMode::SafetyOnly(AggressiveKnobs)`, on every target
    named here and on `multi_epoch` and `torn_crash_db`. An aggressive value, such as a 1-view
    retention, a 20 ms leader timeout or a 3 s timeout retry, can delay recovery past any fixed
    window, so such a run is held to every safety check and not to I16. A run whose settings are
    liveness-safe keeps its mode, and its window is stretched by its settings (R13).

  `stateful_cert_mock_multi_epoch` (§7.8) is all-correct as well and asserts I16 over its
  watched nodes under `HealMode::Progress`, with `TargetPolicy::AdvanceGlobalMax`: every watched
  node must apply at least the run's target height in its last epoch, so the check covers each
  boundary on the way, and one height past the highest any node applied before GST. Epoch 4, the
  last with a scheme, spans more heights than any run applies (§7.8), so no node is left unwatched
  for the height it reached.

  `stateful_cert_mock_torn_crash_db` (§7.9) is all-correct as well and crashes all four
  identities with the runtime, so every identity is prune-vulnerable. With `prune == None` it
  runs in `HealMode::Progress` and asserts I16 over all four nodes; with `prune == Some(_)` it
  runs in `HealMode::SafetyOnly(PruneEnabled)` and waits for all four nodes as a restarted node is
  waited for above. It reads the database-adapter input, so `prune == None` in 1/2 of its inputs.

  `stateful_cert_mock_cluster_n7` (§7.10) runs `n - f` correct identities beside `f` Byzantine
  ones, and `n - f` is the quorum of its committee. It MUST assert I16 over its `n - f` correct
  identities, with `TargetPolicy::AdvanceGlobalMax`, on a run that does not both prune and
  restart (`prune == None`, or a schedule of no event) and whose engine settings are
  liveness-safe, and is safety-only on every other run: a run that prunes and restarts runs in
  `HealMode::SafetyOnly(PruneEnabled)`, since the quorum needs every correct identity and a
  restarted one can legally fall behind the prune boundary, and `liveness::apply_settings` then
  applies as above. Its schedule ends before GST, so every restart is complete at GST. It reads
  pruning as the database-adapter input does, so `prune == None` in 1/2 of its inputs.

  Every run MUST report whether liveness was checked (including watched count, target height,
  simulated GST-to-target duration, and why a node waited for was not watched, if one was not) or
  skipped with its reason; an empty eligible set, or one with no watched node, is reported as
  skipped, never passed.

  The Twins targets check post-prefix I16 on a run whose prefix has a bound, whose engines run
  no `Handoff::Vote` and whose storage fault plan left no victim out, and safety only on every
  other run. The restart-based targets (`restarts`,
  `restarts_db`, `restarts_db_clog`, `state_sync` and `multi_epoch`) check I16 whenever their
  network heals at GST and at most one identity can fall behind the prune boundary, and
  `rollback_db` on every run, and `cluster_n7` on every run that does not both prune and
  restart; on every target, only a run whose engines run liveness-safe settings.
  The `prune == None` share is 1/4 in the restart and rollback inputs, and 1/2 in the
  database-adapter inputs.
  Empty-plan `restarts_db_clog` runs are exactly equivalent to `restarts_db` under R28, including
  I16.
- **R9 — Mock certificate scheme.** SimplexCertMock MUST be used. No real cryptography may be used
  in the signing or certificate path, because it is too slow for fuzzing.
- **R10 — Fuzz-only implementation.** Every file changed by this feature MUST be under
  `glue/fuzz/`. No file outside that directory—including crate sources, workspace metadata, or CI
  configuration—may be modified, with one exception: adding a dependency to `glue/fuzz/Cargo.toml`
  necessarily records it in the workspace `Cargo.lock`, and that lockfile entry is the only change
  permitted outside `glue/fuzz/`. All exercised behavior MUST be reached through public APIs
  exposed by the existing crates. Pre-existing unrelated working-tree changes MUST be preserved.
- **R11 — Cluster node stack.** In the Twins, restart, and database-adapter targets, every engine
  MUST run the real stack: a Simplex engine, a marshal actor, the real Stateful actor, and a real
  QMDB-backed database selected for that target. The restart, database-adapter, and standard Twins
  targets run marshal in the Standard `Deferred` configuration; the coding Twins target runs it in
  the Coding `Marshaled` configuration, with blocks disseminated as erasure-coded shards. Stateful
  is incompatible with `Inline`, which does not verify the embedded context, so `Inline` is
  excluded. Each node MUST use a single database. In the Twins, restart, and database-adapter
  targets every node starts with no finalized floor attached, so startup uses marshal
  reconciliation and does not enter peer state sync; the state-sync target's late joiner is
  governed by R25. The probe target is governed separately by R20 and R21.
- **R12 — Restart scope.** The restart targets, plain and database-adapter, MUST accept a
  fuzz-controlled schedule that can crash and restart correct identities while retaining their
  storage, so lazy recovery is exercised. Restarts apply only to correct identities, and at most
  one correct identity may be down at a time. The Twins targets MUST NOT restart either half of
  the compromised identity: their only restart is the one a storage fault plan takes over, of
  one of their three correct identities (§7.1).
  A restart run with no storage fault plan runs each identity on a host of its own (§7.2), so a
  restart crashes the victim's host and tears its unsynced writes while the other identities keep
  running. The whole-cluster torn-crash target crashes the whole runtime instead (§7.9): every
  identity goes down and restarts at once on what its storage kept.

  Decision: a run that restarts no longer needs every identity correct: the committee
  target (§7.10) restarts its correct identities, one at a time, beside its Byzantine ones.
- **R13 — Bounded runs.** Every target MUST bound its node count, input consumption, event count,
  simulated duration, and allocated storage so execution remains suitable for continuous fuzzing
  and meets any applicable throughput floor in §10. Within a target, each bound MUST be fixed
  across all selected scenarios and database adapters; no configuration may receive relaxed
  limits. The prefix, cluster suffix heights, and leader term length MAY vary with the fuzz input
  only within those fixed bounds. Distinct targets may use different bounds because they exercise
  different search spaces.

  For the recovery targets (`restarts`, `restarts_db`, `restarts_db_clog`, `rollback_db`,
  `state_sync`, and `cluster_n7`), the Phase-2 post-GST window and the deterministic runtime
  deadline are fixed deterministic functions of the decoded liveness mode, `term_length`,
  `required_heights`, `restarts` (for the restart, state-sync and committee targets), the
  committee (for `cluster_n7`), whether a storage fault plan is armed (for
  `restarts_db`, `restarts_db_clog`, `state_sync` and the Twins targets), the rollback plan's
  crash, stage delay, and downtime (for `rollback_db`), and the run's engine settings (§11),
  independent of database adapter, capped by a fixed per-target maximum derived from the stack
  timers:
  - Twins targets: a run with an armed storage fault plan runs its single crash and restart first
    (at most 17.02 s: 10 s `runner::latest_restart_phase(1)` + 7.02 s
    `storage_io::STORAGE_IO_EXTRA`). A run that checks I16 (§7.1) then waits at most its
    post-prefix window (`twins_post_prefix_window`, 28.75 s to 138.5 s), and its runtime deadline
    lies `DEADLINE_MARGIN` (60 s) past that window (plus 17.02 s when a storage fault plan is
    armed, at most 215.52 s under default settings); every other run waits at most `RUN_TIMEOUT`
    (30 s) after the restart phase (if armed).
  - `restarts`, `restarts_db`, `restarts_db_clog`: post-GST window at most 35.25 s (15 s in
    `SafetyOnly`); runtime deadline at most 125.25 s on `restarts` (worst-case 3 restarts, each
    charged the longest downtime of §7.2: 30 s Phase 1 + 35.25 s window + 60 s
    `DEADLINE_MARGIN`), at most 132.27 s on `restarts_db`, whose latest GST also counts an armed
    storage fault plan (`storage_io::STORAGE_IO_EXTRA`, 7.02 s: 1 s `STOP_WINDOW` + 20 ms of
    polls + the 3 s longest downtime + the 3 s restart wait), and at most 148.52 s on
    `restarts_db_clog`, whose latest GST counts the same plan and the heal at GST of R28
    (`net_faults::drain_bound`, at most 16.25 s: 6.15 s for the slowest link, 5.31 s latency plus
    14 times 60 ms jitter, + 10 s `CLOG_DRAIN_BOUND` + 100 ms `PROCESSING_ALLOWANCE`).
  - `rollback_db`: post-GST window at most 37.25 s (including up to 2.0 s rollback term tail);
    runtime deadline at most 123.20 s (worst-case crashing rollback: 25.95 s Phase 1 + 37.25 s
    window + 60 s `DEADLINE_MARGIN`).
  - `state_sync`: post-GST window at most 50.25 s (15 s in `SafetyOnly`); runtime deadline at
    most 161.25 s (worst-case 3 restarts + joiner crash, each charged the longest downtime of
    §7.2: 51.0 s Phase 1 + 50.25 s window + 60 s `DEADLINE_MARGIN`), and at most 168.27 s with an
    armed storage fault plan, whose latest GST also counts `storage_io::STORAGE_IO_EXTRA`
    (7.02 s).
  - `cluster_n7`: post-GST window at most 82.75 s (15 s in `SafetyOnly`): the restart targets'
    window (`liveness::post_gst_window`) plus, for each of the `3 + ceil(required_heights /
    (n - f))` leader cycles, an allowance for each of the `f` Byzantine-led terms of a cycle
    (`liveness::committee_post_gst_window`). The allowance (`byzantine_term_allowance`) is the
    first view's timeout, `TERM_STALL_TIMEOUT` (3 s) when `term_length > 1` and else
    `LEADER_TIMEOUT` (250 ms), plus `CERTIFICATION_TIMEOUT` (500 ms), `TIMEOUT_RETRY` (250 ms),
    `FETCH_TIMEOUT` (500 ms) and `RESOLVER_TIMEOUT` (500 ms): 4.75 s or 2.0 s. The maximum is
    that of `N7F2C5` with `term_length > 1` and 10 required heights (35.25 s + 5 cycles of two
    4.75 s allowances). Runtime deadline at most 172.75 s (worst-case 3 restarts, each charged
    the longest downtime of §7.2: 30 s Phase 1 + 82.75 s window + 60 s `DEADLINE_MARGIN`).
  - `torn_crash_db`: post-GST window at most 35.25 s (15 s in `SafetyOnly`), a function of the
    mode, `term_length` and `required_heights`; runtime deadline at most 105.30 s (worst-case 3
    crashes, each charged a 3 s progress wait and a 16 ms plan wait, + 1 s `PHASE_BOUND_MARGIN`:
    10.05 s latest GST + 35.25 s window + 60 s `DEADLINE_MARGIN`).
  - Engine settings: the maxima above are those of the default settings. A run whose settings
    are liveness-safe stretches its `HealMode::Progress` window, and the Twins post-prefix window,
    by its window scale, 100 % to 209 % (`knobs::MAX_SCALE_PCT`), and its runtime deadline moves
    with the window; every `SafetyOnly` window, `RUN_TIMEOUT` and every bound on the phases before
    GST stay as above. The largest windows are then 289.465 s on the Twins targets (deadline
    349.465 s, or 366.485 s with an armed storage fault plan); 73.6725 s on `restarts`,
    `restarts_db` and `restarts_db_clog` (deadlines 163.6725 s, 170.6925 s and 186.9425 s);
    77.8525 s on `rollback_db` (163.8025 s); 105.0225 s on `state_sync` (216.0225 s, 223.0425 s
    with a storage fault plan); 73.6725 s on `torn_crash_db` (143.7225 s); and 172.9475 s on
    `cluster_n7` (262.9475 s), whose window scale is taken over its `n - f` correct nodes. The
    multi-epoch window of §7.8 stretches by the same scale.
- **R14 — Deterministic execution.** Every target MUST reproduce the same behavior and observations
  from the same input. Scheduling and randomized choices MUST depend only on the input bytes and
  execute under the deterministic runtime, without entropy-backed randomness or wall-clock time.
  Cluster targets MUST use SimplexCertMock, and no target may depend on real cryptography.
- **R15 — Deterministic regression suite.** Every fuzz target MUST have ordinary tests in the fuzz
  crate, driven by fixed representative inputs, that exercise its required modes and applicable §8
  invariants. These tests MUST use the same library entry points and oracles as libFuzzer. The suite
  is the primary regression gate; fuzzing extends it rather than replacing it.
- **R16 — Self-contained.** The feature MUST NOT depend on `commonware-consensus-fuzz-*`. The twins
  driver and channel-splitting logic are re-derived in `glue/fuzz` from the published crates. The
  corresponding code in `consensus/fuzz` is a reference to model on, not a dependency, and this
  duplication is deliberate. There is one exception (R28): the clogged database-adapter target
  uses the consensus fuzzers' clogs and slow links from `commonware-consensus-fuzz-core` as they
  are, through an optional dependency that only its feature enables. The multi-epoch target
  (§7.8) uses the same clogs and slow links through the same dependency, which its own feature
  also enables. The committee target (§7.10) runs the consensus fuzzers' Disrupter as it is on
  its Byzantine identities, through the same dependency, which only its feature
  (`stateful-cert-mock-cluster-n7`) enables. Every other target builds without it. The storage
  faults of §7.2 are the feature's own and do not use it.
- **R17 — Non-blocking peer policy.** Simulated networks carrying adversarial traffic MUST set
  `disconnect_on_block` to `false` so blocking one peer does not prevent the harness from continuing
  to explore later faulty messages.
- **R18 — Database-adapter matrix.** One database-adapter target MUST exercise the restart cluster
  of §7.2. Its structured input MUST select among `any`, `current`, immutable standard, immutable
  compact, keyless standard, and keyless compact. Each run MUST instantiate one real database of
  the selected class behind `Single` and drive it through Stateful's genesis, batch creation and
  forking, application mutation, merkleization, apply, finalize, and crash/restart recovery paths
  under the existing safety invariants. The standard and coding Twins targets MUST use the
  representative `any` adapter. Two Twins database-adapter targets run the Twins cluster of
  section 7.1, one over the standard and one over the coding marshal, with the adapter class their
  structured input selects from the same list, so a compromised identity's sibling blocks meet
  every adapter's state model under both marshal variants; restart recovery stays in the restart
  database-adapter target. Merely
  constructing an adapter or testing the underlying storage directly does not satisfy this
  requirement.
- **R19 — Adapter-correct workload.** The fuzz application MUST respect the selected database
  model: immutable adapters receive only fresh-key inserts, keyless adapters receive appends, and
  compact adapters are not assumed to support historical reads. The keyed adapters, `any` and
  `current`, receive updates and deletes: each block bumps a counter, records its height, moves a
  balance between two of a fixed set of accounts, and inserts, deletes, or re-inserts one key of a
  small pool, each a function of the height. Under the run's branch key (R29), every block also
  records a tag of its parent and its view: the keyed adapters write it under one branch key, and
  the append-only adapters write it in the eight bytes after the value. Two siblings at one height
  differ in their parent or their view, so they leave different states, and a batch built on a
  losing sibling leaves a state off the block's commitment, which Stateful's own commitment checks,
  I2, and I14 can each see.
  Without the branch key, siblings on one parent leave the same state, the case Stateful's own
  ancestry check alone guards; the immutable adapters' fresh key names the parent and the view
  either way. Every proposed or verified block
  MUST commit to the selected adapter's exact sync target. For `current`, the application MUST
  additionally commit to and verify the canonical state root separately because its sync target
  covers the operations root and range rather than the canonical root. Application behavior MUST
  remain within the `Application` contract for every adapter.
- **R20 — Real probe boundary and floor oracle.** The probe target MUST run real
  `stateful::probe::Probe` actors over the deterministic simulated network. Source probes MUST serve
  finalizations from real marshal mailboxes, and the discovering probe MUST be driven only through
  its public mailbox and P2P receiver boundary. Fuzz-controlled malformed traffic MUST enter as raw
  network bytes. The harness MUST NOT reimplement floor selection, response verification, or probe
  state transitions. Whenever the probe derives a floor `F`, at least `f + 1` distinct committee
  members MUST have contributed valid finalizations to the resolving sample, `F` MUST equal the
  highest finalization in that sample, and the modeled state of the peer that supplied `F` MUST
  contain that finalization.
- **R21 — Probe adversary program.** The probe target's structured input MUST bound and control the
  finalization held by each source, message delivery order, delay, drop and duplication, malformed
  raw payloads, participant or non-participant origin, retry advancement, subscription cancellation
  or repetition, and marshal attachment timing. Peer count, event count, message size, and simulated
  duration MUST remain bounded.
- **R22 — Shared backend machinery.** The database-adapter target MUST reuse the existing
  deterministic restart driver, the real Stateful stack, and the safety predicates through a
  statically dispatched, harness-local backend abstraction. Adapter-specific
  code MUST be limited to database types and configuration, valid batch operations, sync-target
  construction, canonical-commitment extraction, and reading back the workload's state for
  I14. The feature MUST NOT duplicate the complete
  runner or node stack for each adapter or add dynamic dispatch to the path through the Stateful
  actor and its adapter; the only erasure is the one R23 places at the consensus boundary.
- **R23 — Consensus monomorphized per marshal variant.** The block type consensus carries MUST be
  generic over the marshal variant and over nothing else: every database backend commits through
  one commitment type, and the stateful actor's mailbox is type-erased before it reaches the
  marshal wrapper and the marshal actor. Simplex, marshal, and the wrapper are then compiled once
  per variant in a binary, and only the Stateful actor and the adapter it manages vary with the
  backend. The erasure sits on the consensus side of the boundary; the Stateful actor is driven
  through its real mailbox without indirection.
- **R24 — Fuzz-controlled pruning.** The restart and database-adapter targets MUST accept
  fuzz-controlled periodic pruning: the maintenance interval and the marshal and QMDB retention
  windows beyond the acknowledgement window, or no pruning at all. QMDB retention MUST NOT exceed
  marshal retention, which the actor asserts. The Twins targets do not prune.

  Pruning is a fixed 2-byte extension whose all-zero value is no pruning. Its first byte gives
  `prune == None` for 1/4 of its values on the restart and rollback targets, and for 1/2 on the
  database-adapter, clogged, torn-crash, state-sync and multi-epoch targets. The empty input does
  not prune.
- **R25 — Late-joiner state sync.** The state-sync target MUST run three correct identities from
  genesis and start the fourth once they have applied a fuzz-selected number of heights or the
  lead-in cap (`LEAD_IN_TIMEOUT`, 10 s) expires, requesting peer state sync. The joiner MUST
  discover its floor through the real `Probe` from the serving nodes, sync its database set
  through the real p2p sync source from their resolvers, and hand off to marshal-driven processing
  through the real Stateful actor. Every node serves floors and sync operations. The input MUST
  control the sync batch size (the run's size plan, `sizes.rs`, may take a fetch batch of 1 or 2
  and an apply batch of 1 instead), an optional crash of the joiner at a chosen stage of its sync and
  handoff, the general restart schedule over every node, and pruning per R24. A restarted joiner
  MUST request state sync again and leave the startup plan to decide: an interrupted sync resumes
  from its persisted floor or a newer discovered one, and a completed sync is never repeated.

  Decision, 2026-12-18: capped Phase 0 lead-in at `LEAD_IN_TIMEOUT` (10 s) so the joiner starts
  and Phase 1 stays bounded for I16 even if the serving nodes stall before reaching `join_after`.
- **R26 — Database-set state sync.** The database-set target MUST drive a `DatabaseSet` through
  `StateSyncSet::sync`, `prune`, `init` at the anchor, and re-execution with no consensus above
  it. A serving set of the selected shape applies a tape-driven history and serves the sync
  through the `Source` implemented by its published database snapshots; a divergent set applies a different
  workload over the same history. The set shapes MUST cover the single-database implementation
  for every adapter class and the tuple implementation over mixed adapter classes. The input MUST
  control the sync engine tuning, the heights served before, during, and after the sync, and the
  densities of delayed and divergent answers. The peer wrapper models the p2p resolver: a database
  that cannot serve a request is retried, never surfaced to the engine as a source error, and a
  divergent answer is delivered with a feedback channel so the engine's verdict is observable.
- **R27 — Rollback.** The rollback target MUST run the cluster of §7.2: four correct identities,
  the real stack of R11 with the Standard `Deferred` marshal, the adapter its structured input
  selects among the six of R18, and pruning per R24. Each run MUST stage one rollback (§7.6),
  from a plan decoded from the input. The plan names the target term by its place among the
  leader terms that begin at view 3 or later. It also names `P`, whether `P`'s votes are confined
  too, and whether `L` crashes; for a crash, it names the delay after `L`'s vote and the
  downtime. The harness MUST compute `L` from the elector configuration the engines run, as the
  engines compute it. Over the views of the target term, `L`'s messages MUST reach `P` alone, so
  its proposal reaches at most two identities, below the quorum of three. The partition is an
  environment fault: it drops messages and never delays, alters or redirects one, and it takes
  the view from the message (§11). R8, R12 and R16 apply:
  - post-GST liveness (I16) applies on every run whose engine settings are liveness-safe
    (`HealMode::Progress`, R8): over all four nodes when `prune == None` or `L` does not crash,
    and over the surviving 3-node quorum (`P`, `O1`, `O2`) when `prune == Some(_)` and `L`
    crashes, `L` then waited for but not watched;
  - all four identities are correct, and `L`'s restart is the run's only one;
  - the plan and the partition are re-derived in `glue/fuzz`.

  Every run MUST report whether its rollback staged and whether it was superseded. A run whose
  rollback did not stage is vacuous and is not a failure on its own.
- **R28 — Clogs and slow links.** The clogged database-adapter target MUST run the
  database-adapter target's run (§7.2) with two time-based environment faults at the channel
  layer, drawn from the input's 16-byte plan slot (§7.7):
  - clogs, which hold what one node sends or receives for a while and then deliver it in arrival
    order;
  - slow links, which give every directed pair a speed class, until GST on a run whose faults
    heal there and for the whole run otherwise, with short spells of extra latency on some pairs.
    Spells update a pair's link in place via `update_link` without dropping in-flight messages,
    adding extra latency for the duration of the spell and then restoring the pair's class link.

  Both are drawn over the consensus fuzzers' 30 s fault phase and fitted into the first 10 s of
  the run (`FAULT_WINDOW`): the clogs scaled by `CLOG_SCALE = 3`, the spells by
  `SlowPlan::fit_spells(FAULT_WINDOW)`, with a 1 ms minimum spell length and without overlapping
  spells on a pair.

  The same slot draws whether the faults are temporary or persistent (`heal_at_gst`): seven slots
  in eight heal at GST, and the empty input heals. A persistent run keeps its clogs and slow links
  past GST. A temporary run whose restart schedule is empty MUST keep its clogs and slow links
  for `FAULT_WINDOW` after its engines start, before it reaches GST: every drawn clog and spell
  ends within `FAULT_WINDOW` of the network's start, which comes before the engines' start
  (`net_faults::fault_window_without_restarts`), and its latest GST counts that window. A run
  that restarts a node reaches GST when its paced restarts end. A temporary run heals at GST
  (`net_faults::heal_at_gst`), before the heal barrier:
  1. it ends the slow links (`slow::gst_to_heal`): no spell starts later, and every link the slow
     plan gives from then on is the baseline `LINK`; a pair keeps the link it has until step 2;
  2. it installs the baseline `LINK` on every ordered pair in place via `update_link`, which keeps
     the messages in flight and replaces any class or spell link;
  3. it releases every clog, paced, so a held message is delivered in arrival order;
  4. under `HealMode::Progress`, it waits for every message sent before GST to cross its link
     (the longest latency of the slowest link before the heal) and for every node held to I16 to
     read what the network delivered to it (`clog::drain`), within `CLOG_DRAIN_BOUND` (10 s); on
     `restarts_db_clog` and `multi_epoch` a storage fault victim left out of I16 (R8) is not
     waited for. A node that
     has not read it by then fails the run with `I16 violated: glue: blind after GST`, because no
     fresh baseline can be read: the run skips the heal barrier and the post-GST wait, runs its
     end-of-run safety checks (I15, I17, and I1-I14 as they apply), and raises that failure only
     after them, so a safety violation fails with its own invariant ID first.

  The heal barrier then runs on the full loss-free mesh. The runtime deadline makes room for the
  heal: the latest GST counts the in-flight wait of the plan's slowest link, `CLOG_DRAIN_BOUND`
  and `PROCESSING_ALLOWANCE`.

  These are the only faults that change delivery by time rather than by the view a message names.
  Besides this target, only the multi-epoch target (§7.8) arms them, and only when its
  `network_faults` knob is on: the Twins targets and the rollback target keep their view-derived
  routing (§11). R8, R12 and R16's exception apply:
  - no progress is asserted whenever a clog or slow plan is armed and persists past GST; a run
    whose plans heal at GST asserts I16 as R8 decides; when both plans are empty, the run is
    identical to the database-adapter target, including I16, since every degraded-network reason
    requires a non-empty plan;
  - all four identities are correct, and at most one is down at a time;
  - the faults are the consensus fuzzers' own (R16).

  Every run MUST report how many messages a clog held and how many links the slow plan changed. A
  run whose plans held or slowed nothing is not a failure and is not unmeasured: a clog can start
  after a fast run has ended.
- **R29 — Early handoff and optimistic lookahead.** Every cluster target (§7.1, §7.2, §7.4,
  §7.6-§7.10) MUST draw one deterministic per-run pipeline configuration from a tagged byte stream
  seeded by the run's decoded structured knobs followed by its byte tape (each byte XORed with a
  fixed tag distinct from the rollback plan's tag), so inputs with the same tape still vary across
  handoff decisions and optimistic lookahead values. Every non-empty input has a tape of at least
  8 bytes (R3), so short inputs also seed different runtimes.
  - The configuration chooses one handoff decision uniformly from `Handoff::Wait`,
    `Handoff::Stage`, and `Handoff::Vote`, and one optimistic intra-term lookahead
    (`optimistic_views`): zero when `term_length == 1`, and sampled over `0..=term_length + 2`
    when `term_length > 1`. The maximum sampled lookahead MUST stay within the coding shard
    engine's commitment-record bound (`records >= 2 * (max(1, optimistic_views) + 2)`).
  - After the handoff decision and the lookahead, the same stream draws the branch key (R19),
    armed in three runs of four; drawn last, it leaves the earlier draws unchanged.
  - Every correct node and the Twins primary half MUST receive the same handoff decision and
    elector lookahead (P1), except a correct node the run's engine settings give its own (§11),
    and every engine the same branch key.
  - `CorrectApp::prepare` MUST return `Handoff::Wait` immediately when the run's decision is
    `Wait`, and otherwise reuse `CorrectApp::propose` and wrap any built proposal in that decision
    (returning `Handoff::Wait` if `propose` declines).
  - `FaultyApp::prepare` MUST return `Handoff::Wait` immediately when the run's decision is `Wait`,
    and otherwise reuse `FaultyApp::propose` and wrap any built proposal in that decision, so
    `DeclineProposal` maps to `Handoff::Wait` and `DivergentProposal` produces a
    commitment-consistent divergent block inside A2 and A3.
  - Every cluster safety invariant (I1-I4, I9, I10, I12-I15) MUST remain active without weakening
    under all handoff decisions and lookahead values.

  Decision, 2026-12-18: cluster targets sample per-run early handoff and optimistic lookahead from
  a tagged stream rather than fixing `Handoff::Wait` and zero lookahead, so Stateful's `prepare`
  and multi-view speculative pending-state paths are exercised.

## 4. Properties

The feature must exhibit the following qualitative guarantees. These are the audit's acceptance
criteria; the checkable predicates are enumerated in §8.

- **P1 — Correct-node symmetry.** Within each cluster run, every correct node runs the same
  application, stack, and selected database configuration, and, unless the run's engine settings
  (§11) give a node its own values, the same handoff decision, elector lookahead, and engine
  timers. A node's own values stay within what the engine and the application permit every node,
  and the elector's leader depends on the term length alone, so every node still agrees on each
  view's leader. A disagreement among them (I1-I3) is therefore attributable to the exercised
  system rather than a distinguishing harness setting; a difference in their timing or progress
  may come from their own settings. This property does not apply to the probe target, whose
  source finalizations are intentionally fuzz-controlled under R21.
- **P2 — Uniform per-target bounds.** See R13.
- **P3 — Adversary confinement.** For the Twins, restart, and rollback targets, see R5-R7, R12,
  and R27. Probe adversarial input is confined to the public boundaries and controls listed in
  R20 and R21, without altering the recorded source-state model.
- **P4 — Contract-bounded application adversary.** In the Twins targets, the faulty application
  stays within what the `Application` trait permits. A run that fails only because the harness
  supplied behavior outside that contract is not a finding; §6 states the boundary and §9 records
  what is excluded.
- **P5 — Determinism and minimization.** Any failure must be reproducible from the crashing input
  and minimizable by the fuzzer, with no cross-run state leakage. The input's byte tape MUST NOT
  be printed in `Debug` output; its length may be. A failing input replayed MUST fail identically.
  A failure that does not reproduce is itself a defect, in the harness rather than in glue.
- **P6 — Search-space isolation.** Adding database-adapter and probe targets MUST NOT change the
  existing Twins or restart targets' input decoding, topology, scheduling, fault model, or safety
  predicates. Shared machinery MAY be refactored only when the existing targets remain behaviorally
  equivalent. The Twins targets take their prefix from the input (the definition of the prefix,
  7.1), a control decoded before their fault controls, where they had a fixed prefix of three
  rounds, and their run end counts past the script's last round (7.1, step 4). Adding the
  rollback target MUST likewise leave every existing target's decoding, topology, scheduling,
  fault model, safety predicates and pinned measurements unchanged. Drawing the per-run pipeline
  configuration of R29 from a tagged stream preserves every target's structured input decoding
  while extending the exercised execution modes across the cluster targets. No corpus compatibility
  is promised: no corpus is kept, and every campaign starts from an empty corpus.

## 5. Files and interfaces

### 5.1 Feature module — `glue/fuzz/src/stateful/`

The decomposition below is indicative: it records the structure the feature is expected to have
and is not itself a requirement. The target names in §5.2 are normative (R1, R2).

- `mod.rs` — module wiring; re-exports the input type and the entry function.
- `framing.rs` — the composable static-extension codec of R3: the config and plan extension
  traits, fixed-offset decoding, the index-aligned short-input fallback, and the `encode` helpers.
- `input.rs` — the fuzz input types, their config extensions, and their decoders and encoders.
- `network.rs` — the per-channel split forwarders and routers that realise the twins partition.
- `stack.rs` — construction of one engine: channels, dissemination, archives, marshal, Stateful,
  QMDB, and the Simplex engine, plus the restart path. The engine runs as one task, which ends
  when its marshal, its Stateful actor, its Simplex engine (in the multi-epoch target, its epoch
  orchestrator, §7.8), its database resolver, its block dissemination engine or its probe ends.
- `knobs.rs` — the engine settings of §11: the knob registry and its rows, the run's draw, the
  per-node plan, the window scale, the resolved summary a failure prints, and the
  `GLUE_FUZZ_KNOB_OVERRIDE` replay override.
- `marshal.rs` — the standard and coding marshal variants (payload, dissemination, wrapper, and
  dissemination-channel routing) and the type-erased application and reporter of R23.
- `app.rs` — the correct application, the proposal pause of a fixed tip (§7.4), and the faulty
  application.
- `backend.rs` — statically dispatched database types, configurations, valid workload operations,
  the shared commitment with its conversion to each adapter's sync target, and the closed form of
  the workloads with their read-backs (I14).
- `probe.rs` — deterministic Probe topology, adversarial event driver, global source-state model,
  and Probe-specific oracles.
- `state_sync.rs` — the late-joiner driver of R25.
- `db_sync.rs` — the database-set driver of R26: set shapes, the serving and divergent history,
  the peer wrapper, and the convergence, prune, replay, crash, reopen, and read-back checks.
- `torn_crash.rs` — the runtime crash with torn writes of §7.5 and §7.9: the crash plan, its
  fault configuration, and the phase loop that crashes and recovers the runtime.
- `hosts.rs` — the hosts of a restart run with no storage fault plan (§7.2) and of the committee
  target (§7.10): one host per node,
  the host plans, the crash barrier, and the rejoin that tracks the validators again.
- `cluster_torn_crash.rs` — the whole-cluster torn-crash driver of §7.9: the crash phases, each
  arming its crash plan, pacing its crash and crashing the runtime, and the final phase.
- `rollback.rs` — the rollback driver of §7.6: the plan and its decoding, the leader lookup, the
  view-scoped partition, the leader's crash, and the report of whether the rollback staged.
- `net_faults.rs` — the clogged database-adapter target of §7.7: its input, the two plans and the
  heal at GST drawn from it, the hooks through which the network and the channels take them, the
  heal at GST of R28, and its report.
- `multi_epoch.rs` — the multi-epoch target of §7.8: its input, the per-epoch schemes, the epoch
  orchestrator each node runs in place of one Simplex engine, I18, I19, and its report.
- `cluster_n7.rs` — the committee target of §7.10: its input, the committees, the Disrupter
  strategies, the Byzantine identities' channels and Disrupters, the paced restarts of its correct
  identities, and its report.
- `runner.rs` — deterministic cluster execution and measurement shared by the Twins, restart,
  database-adapter, torn-crash, rollback, and committee targets, and the check that the task of
  every correct engine the harness has not stopped still runs: in the Twins, restart,
  database-adapter, clogged database-adapter, state-sync, rollback, multi-epoch, whole-cluster
  torn-crash and committee targets, when the harness crashes a correct engine outside a storage
  fault plan's judgment (§7.2 step 5) or the whole runtime (§7.9), and at the end of the run, a
  task that ended fails the run with `ACTOR-LIVENESS violated`. A storage fault plan's victim is
  left to that judgment.
- `soak.rs` — the multi-cycle soak test of §10: repeated network cuts, heals and restarts of the
  restart cluster, then a read-back of every node's reopened database.
- `clean_faulty_clean.rs` — the clean, faulty, clean sequence test of §10: three stages of the
  restart cluster, each on its own runtime over the storage the one before left, and the
  cross-stage check of the roots applied at every height and of every node's reopened database
  against a clean run of the sequence.
- `liveness.rs` — the unified three-phase GST heal barrier, the mode rules of R8
  (`classify_prune_mode`, `apply_settings`), fresh `Application::finalized` baseline capture,
  target policy, timer-aware post-GST recovery window, the safety-only wait for restarted nodes,
  and I16 progress gate.
- `trace_oracle.rs` — the forbidden processor events of I17, the scoped collector that gathers
  each all-correct run's `WARN` and `ERROR` events, and their exact-match check.
- `storage_io.rs` — the storage faults of §7.2, which §7.1, §7.4 and §7.8 draw too: the plan and
  its decoding, the controller and the storage wrapper that fail the victim's storage, the panic
  hook that tells the victim's stops from stray panics, the bit flip in closed blobs, and the
  driver that arms the plan and judges every engine's end.
- `invariants.rs` — the checks in §8; `invariants/carry.rs` gives an engine's records as text
  fields and reads them back, so a release fixture carries them to a restart in another process.
- `reach.rs` — the reach counts of §5.6: the labels of what each audited stateful run decides before
  its runtime starts and of the oracles its end-of-run checks reach, in a recorder of its own (a run
  of the committee target records only its oracles there), so no target depends on
  `commonware-consensus-fuzz-core` for them (R16). Each stateful entry starts from
  cleared counts (`runner::report_input`).
- `release.rs` — the restart cluster on a release's storage: the capture, which stops every
  engine, snapshots their partitions and carries their records, and the restart, which restores
  them into a fresh runtime and requires new heights. Each runs I20, I17 and the end-of-run checks
  of `runner::check_invariants` (I1-I3, I9, I10, I13, I14), the restart's over the records of both
  runs; `release/ledger.rs` records the signatures and certificates of the mock scheme the
  snapshot's journals hold, and issues every one again, at its recorded id, before a restart's
  engines start.
- `tags.rs` — the tags of the byte streams a run draws from its tape: each draw (a restart
  schedule, a fault schedule, a plan, the short-input fallback of each extension) reads the tape
  with every byte XORed with a tag of its own, while the deterministic runtime's seed reads it
  untagged, and one table lists every tag, all distinct.

### 5.2 Fuzz targets

- `glue/fuzz/fuzz_targets/stateful_cert_mock_twins.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_twins_coding.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_twins_db.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_twins_coding_db.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_restarts.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_restarts_db.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_restarts_db_clog.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_multi_epoch.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_rollback_db.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_torn_crash_db.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_cluster_n7.rs`
- `glue/fuzz/fuzz_targets/stateful_cert_mock_state_sync.rs`
- `glue/fuzz/fuzz_targets/stateful_db_sync.rs`
- `glue/fuzz/fuzz_targets/stateful_probe.rs`
- A corresponding `[[bin]]` entry for every target in `glue/fuzz/Cargo.toml`.
- `glue/fuzz` remains a workspace member and fuzz-matrix entry; target discovery runs each target
  with its own corpus.

### 5.3 Consumed dependencies (pre-existing; named, not defined here)

The existing infrastructure must be reused as much as possible.

- SimplexCertMock and the twins scenario generator, from
  `commonware_consensus::simplex::mocks`, behind the consensus `mocks` feature. The generator
  counts the scenarios of a length exactly and cannot count a sampled scenario of more than about
  twelve rounds, so a prefix of more than 8 rounds is scripted by two generated scenarios, the
  second drawn from entropy of its own; a sustained scenario is generated whole at any length.
  Leader election follows the script through the harness's own elector, which names the leader
  of every scripted round, across both scenarios and each time the script starts over, and asks
  the round-robin elector in every other round.
- The simulated network and its split-channel plumbing, from `commonware_p2p::simulated`.
- The deterministic runtime and its storage, from `commonware_runtime::deterministic`.
- The database-set traits and QMDB adapters in `glue::stateful::db`, and the QMDB implementations
  they wrap in `commonware_storage::qmdb`.
- The consensus fuzzers' clogs (`clog`) and slow links (`slow`), from
  `commonware-consensus-fuzz-core`, for the clogged database-adapter target only (R16, R28).
- The consensus fuzzers' Disrupter (`disrupter`) and committee configurations, from
  `commonware-consensus-fuzz-core`, for the committee target only (R16).
- The parts of `commonware_glue::simulate`, behind the `test-utils` feature, that fit. Note the
  limit: that harness keys engines one-per-identity and does not split channels, so it cannot host
  Twins and is not the driver.

`glue` exposes no `mocks` feature, so the mocks are enabled on the consensus, cryptography, p2p and
resolver dependencies directly.

Any change to a consumed interface that alters its contract is a change to this feature's
dependencies and must be re-audited against this document.

### 5.4 Seed generation — `glue/fuzz/src/seed_gen.rs`

`glue/fuzz/examples/glue_seed_gen.rs` writes and checks the seeds of every Glue fuzz target through
`commonware_consensus_fuzz_core::seed_gen`: 24 per target by default, under
`<out>/<target>/seed-NN`, with `<out>/manifest.txt`. The registry builds only with
`stateful-all`; without that feature the tool exits with the usage code 2.

```text
cargo run --release -p commonware-glue-fuzz --example glue_seed_gen -- \
    [--list-targets] [--out <dir>] [--target <name>] [--count <N>] [--strict-count] \
    [--verify none|decode|execute] [--max-seed-secs <S>] [--json] [--append-manifest]
```

- `TARGETS` lists every target of §5.2 and `transfers_invariants` once; a test compares it with
  `glue/fuzz/fuzz_targets/`.
- A framed seed is a typed input encoded with its own `encode` (`encode_with_slot` on the clogged
  and multi-epoch targets), its tape keyed by the target name and the seed index. Every field steps
  through its values, the independent ones with coprime periods or shifted blocks, so no two move
  in phase: every `DatabaseKind` within the first nine seeds and every `SetShape` within the first
  eight (four and three of each in 24 seeds), every term, restart count, pruning mode, Twins fault
  lane and probe event kind. Every batch of 20 to 30 seeds reaches every required axis.
- A clogged or multi-epoch seed's plan slot is all zero for every twelfth seed, else the first
  keyed slot whose plans reach the seed's case: clogs unless the seed index is a multiple of 5,
  and a heal at GST on three seeds of every seven, so the batch has unpruned seeds whose clogs
  heal at GST. Every slot, the all-zero one included, draws its slow plan from its last eight
  bytes (§7.7): the all-zero slot decodes to clogs, slow links and no heal at GST, and an empty
  slow plan has a probability of about 4^-24 for any other slot, so the batch requires no
  clog-only or plan-free slot. Without network faults the multi-epoch runner drops the plans,
  and the generator reads such a seed without them.
- A committee seed steps through the three committees, restart counts 0 to 3, pruning and the
  four Disrupter strategy kinds; every batch of 20 seeds crosses each committee with an unpruned
  run that restarts, a pruned run that restarts and a pruned run that does not.
- A rollback seed's tape is the first keyed tape whose `RollbackPlan` reaches the seed's crash
  and confinement case: a crash on two seeds of every three, confinement on two of every five.
- Every fourth probe seed, from the first, attaches the three sources, subscribes, and releases
  two distinct sources that the discovering probe can verify, at heights in the two epochs it
  knows and not below the minimum epoch: the `f + 1` valid sample a floor needs (§7.3). The
  release order, the minimum epoch and the released heights step with the seed index; the
  third source holds any height and is unverifiable on one such seed in three.
- The `transfers_invariants` seeds are keyed candidates that `transfers::FuzzInput` decodes,
  chosen to reach empty and populated accounts and the `Verify`, `Build` and `Bulk` blocks.
  `glue/fuzz/src/transfers.rs` holds that harness; its fuzz target only wraps `transfers::fuzz`.
- `covering_seeds` is not a registry batch: one seed per 2-wise covering row of each joint
  profile of §5.6, the first keyed candidate whose decode-time labels take every value of the row
  and the planned heal mode of its class. The registry's runs add each run's Glue counts to the
  shared ones (`reach_audit::bridged`), so `--verify execute` reports the verdicts.

### 5.5 Unsanitized runner — `glue/fuzz/examples/glue_minifuzz.rs`

`glue/fuzz/examples/glue_minifuzz.rs` searches one target of the §5.4 registry (`TARGETS`) without
sanitizers through `commonware_consensus_fuzz_core::minifuzz`, which runs
`commonware_invariants::minifuzz` over the target's library entry. It builds only with the feature
`minifuzz`, which enables `stateful-all` and the `minifuzz` feature of
`commonware-consensus-fuzz-core`. No fuzz target enables `minifuzz`, so R16 holds for every target.

```text
RUSTFLAGS="--cfg commonware_stability_WIP -C debug-assertions=yes" \
    cargo build --release -p commonware-glue-fuzz --example glue_minifuzz \
    --features stateful-all,minifuzz
glue_minifuzz --list-targets [--all-targets]
glue_minifuzz --target <name> [--budget <secs>] [--limit <N>] [--min-iterations <N>]
    [--seed <u64>] [--partition <k>/<total>] [--reproduce <hex-branch>]
    [--replay-file <path>] [--crash-out <path>] [--report-json <path>]
```

- The command line, the exit codes and the JSON report are those of the Simplex and Marshal
  runners, which the module documentation of `commonware_consensus_fuzz_core::minifuzz` defines.
- `--list-targets` prints the targets of `TARGETS` that add no coverage feedback and run no real
  cryptography; `--target` takes any target of `TARGETS`.
- Each input runs through the target's library entry under the deterministic runtime (R14), so the
  crash file of a failure replays through `--replay-file` and `cargo fuzz run`.

### 5.6 Reach audit — `glue/fuzz/src/reach_audit.rs`

`glue/fuzz/examples/glue_reach_audit.rs` adds up the reach labels of a corpus directory of one
target through `commonware_consensus_fuzz_core::reach::audit`, with the command line, the reports
and the exit codes of the Simplex and Marshal reach audits. The audit module builds only with
`stateful-all`; without that feature the tool exits with the usage code 2. No fuzz target uses it, so R16 holds
for every target.

```text
cargo run --release -p commonware-glue-fuzz --example glue_reach_audit -- --list-targets
cargo run --release -p commonware-glue-fuzz --example glue_reach_audit -- \
    --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] \
    [--json] [--joint]
```

- The stateful targets record their labels with the recorder of `stateful/reach.rs`, and the audit
  copies each run's counts into the counts of `commonware_consensus_fuzz_core::reach`. The labels
  the consensus fuzzers also record keep their strings.
- Before its runtime starts, a cluster run of an audited target records its driver, its backend, its
  handoff and term class, its pruning (off, on, or on and safety-only by the rule of
  `classify_prune_mode` without a persistent network fault), whether it restarts nodes, whether it
  crashes the whole runtime (each such crash draws at runtime whether it tears the unsynced writes),
  a storage plan and a bit flip, armed clogs and slow links, and the heal mode it plans (R8). After
  the end-of-run checks passed, `runner::build_report` records the I16 verdict
  (`oracle_liveness_checked` or `oracle_liveness_safety_only`), and `oracle_safety_measured` only
  when the checks compared something (`Counts::measured`): a run that measured nothing executed its
  cells and witnesses none. A run of the committee target records only these oracles on that
  recorder.
- `stateful_db_sync` and `stateful_probe` run no consensus cluster and have no heal mode or
  liveness verdict. Before its runtime starts, a database-sync run records its driver and the
  backend of a single database, or the shape of a pair or a triple; a probe run records its
  driver. Each records `oracle_safety_measured` after its checks passed, only when its report
  measured something (`DbSyncReport::measured`, `ProbeReport::measured`), and no other oracle label.
- Decode mode records the same labels through the drivers' own helpers, without a runtime.
- `TARGETS` lists the 13 audited targets, every stateful target of §5.2 but the committee target:
  the Twins, restart, database-adapter, clogged, torn-crash, rollback, state-sync and multi-epoch
  targets, whose runs require `oracle_safety_measured` and both verdicts, and `stateful_db_sync` and
  `stateful_probe`, whose runs require `oracle_safety_measured`. No joint profile names the last two.
  The committee target `stateful_cert_mock_cluster_n7` has no audit entry: its run records only its
  oracles on the recorder of `stateful/reach.rs` (`runner::build_report`).
- `GLUE_MODES` is the joint mode space: the six backends, the fault families (restarts alone, a
  storage plan, crashes of the whole runtime, clogs or slow links) and the pruning (off, on with a
  progress check, safety-only). Pruning with clogs, slow links or crashes of the whole runtime is
  safety-only, so those pairs with pruning on are excluded, and a cell with safety-only pruning
  takes a safety-only witness. `JOINTS` gives the restart, database-adapter, clogged, torn-crash and
  rollback targets each a profile of the cells they run; together they have the valid cells of
  `GLUE_MODES`.

## 6. Adversary model (normative)

Each target has a confined fault model. A1–A4 define the Twins adversary: one compromised identity
is Byzantine at the message and application layers, while correct nodes are never adversarial. The
probe adversary is limited to R20, R21, and I8. The restart targets, plain and database-adapter,
contain no Byzantine participants; their crash schedule is an environment fault. The rollback
target contains none either: its partition and its leader's crash are environment faults.
The whole-cluster torn-crash target contains none either: its runtime crashes and the writes they
tear are environment faults. The committee target (§7.10) contains `f` Byzantine identities, each
running the consensus fuzzers' Disrupter, which sends votes, certificates and resolver messages of
its own choosing under its own key and builds no block; its restarts of correct identities are an
environment fault.

- **A1 — Message layer.** Each of the compromised identity's channels that carries
  view-addressable traffic MUST be split in two, with the twins scenario deciding, per view, which
  identities each half may send to and which half receives a given inbound message. Because both
  halves sign with the same key, this is what produces equivocation: the identity can vote one way
  in one partition and another way in the other. Traffic on a channel from which no view can be
  determined MUST be handled by a single stated rule, uniform across channels; leaving it implicit
  is a defect.
- **A2 — Application layer.** The secondary half MUST run the faulty application, which may
  deviate only where the `Application` trait permits:
  - return no verdict for a block a correct node accepts, which the trait models as permanent
    invalidity;
  - return a merkleized result that matches the block's sync targets but whose content differs
    from what the correct application would produce;
  - decline to resolve a verification, which the trait defines as abstention, by holding the
    verdict for the leader plus the certification timeout of the half's own engine settings (§11);
  - decline to build a proposal.

  Which of these is armed, and how often, MUST be derived from the run's input tape. On
  `Application::prepare`, the faulty application reuses `propose` when the run's handoff decision
  is not `Handoff::Wait`, so declining a proposal returns `Handoff::Wait` and a divergent proposal
  is wrapped in the run's handoff decision with matching commitments.
- **A3 — Excluded deviations.** The faulty application MUST NOT return a proposal (from either
  `propose` or `prepare`) whose commitments disagree with its merkleized result, and MUST NOT
  return a replay result that disagrees with the block being replayed. Both are documented as
  conditions under which Stateful panics deliberately. Admitting them would require allowlisting
  panics on the compromised identity, which would weaken I4 for every run in the corpus. They are
  recorded in §9.
- **A4 — Non-shadowing.** The two layers act on disjoint surfaces: A1 decides who hears a message,
  A2 decides what the secondary half's application computes. The primary half runs the correct
  application, so the pair's disagreement is genuine application-level equivocation under one
  identity and not an artefact of both halves being told to misbehave.

Crash and restart of correct identities is an environment fault, not adversarial behaviour; it is
specified in §7. So is the rollback partition (§7.6): it drops some messages that `L` sends
and, when the plan confines `P`, some votes that `P` sends. It never alters a message, and never
sends one to an identity the engine did not address. So are the clogs and slow links of the
clogged database-adapter target (§7.7) and of the multi-epoch target (§7.8). They delay messages; a spell updates a pair's link in
place via `update_link`, and no in-flight message is lost. They never alter a message, and never
send one to an identity the engine did not address.

## 7. Run structures

Every target MUST use its bounded, deterministic structure below. Every cluster target (§7.1,
§7.2, §7.4, §7.6-§7.10) draws its per-run handoff decision and optimistic lookahead per R29 and
installs them on every engine, then its engine settings (§11), which give every engine its timers
and may give a correct node its own handoff decision, lookahead and timers. In the Twins targets,
the fallback elector inside each engine's scripted elector carries that engine's lookahead and term
stall timeout. In the rollback target, the target-term filter covers every view of the target term,
so early handoffs at the target view and optimistic proposals within the target term are confined
to `P` alike.

### 7.1 Twins

1. **Setup.** Four identities and five engines are constructed per R4 and R11 using the
   representative `any` adapter, or, in the two database-adapter Twins targets, the adapter class
   the input selects. The compromised identity's channels are split per A1. The
   standard and coding targets differ only in the marshal variant every engine runs; under the
   coding marshal the dissemination channel carries shards, which name no view and so reach both
   halves.
2. **Prefix.** The engines execute the selected Twins scenario for the prefix the input draws,
   1 to 16 rounds or every round of the run, while the secondary half's faulty application is
   active.
3. **Suffix.** After a bounded prefix, the network is whole and both compromised halves address
   every identity. A run whose prefix has no bound has no suffix: the compromised identity's
   halves stay partitioned, and the three correct identities exchange every message among
   themselves.
4. **Measurement.** The run ends when every correct node applies the required heights past the
   script's last round, or its wait expires. Without a bound that is past the first 16 rounds.
   A run whose prefix has a bound and whose handoff is not `Handoff::Vote`
   (`twins_liveness_checked`) checks post-prefix progress (I16): its wait is the post-prefix
   window (`twins_post_prefix_window`), stretched by the run's window scale (R13), and a miss
   fails the run. Such a run checks safety only, and waits `RUN_TIMEOUT`, when its engine settings
   give a correct node `Handoff::Vote` (`SafetyOnlyTarget`), or else give an engine an aggressive
   value (`AggressiveKnobs`). Both compromised halves run the run's settings without any node's own
   values, so values a per-node plan draws for the compromised identity reach no engine and decide
   nothing; the window scales with the settings of the engines that run. The faulty application
   stays armed in the suffix, so the compromised identity can still cost its own leader terms; the
   three correct identities form a quorum on loss-free links. Under `Handoff::Vote` an incoming
   leader's early vote on a parent the compromised identity leaves uncertified can cost the term,
   and an unbounded prefix keeps the halves partitioned, so those runs wait `RUN_TIMEOUT` and a
   stalled run there is not a liveness failure. I1-I4 and I14 are checked over everything
   observed, and I13 over a correct identity a storage fault plan restarted (step 5), before a
   checked run's I16 failure. Both halves of the compromised identity run the
   correct application's read-back too, so the primary half stays configured like the correct
   nodes; their reads are not judged.
5. **Storage faults.** A run with a Twins case draws the storage fault plan of §7.2 step 5; the
   empty input has none. The plan's victim is one of the three correct identities, never a half
   of the compromised identity (R12): its victim selector modulo 3 picks one in increasing
   identity order. The run's record prints the drawn plan beside the input, and its restart record
   names the victim. A plan that acts takes over one crash and restart of the victim, the first
   event of the restart stream of §7.2, paced by the victim's progress and with the downtime it
   draws, and its modes, its stop rule and its judgments are those of §7.2. That single crash and
   restart runs first as Phase 1, from the engines' start (at most 17.02 s, §7.2 pacing and
   `storage_io::STORAGE_IO_EXTRA`). When Phase 1 ends, the plan stops drawing faults and records
   whether the victim was flipped, left down, or still has an undelivered failure; any of those
   makes the run safety-only (`LivenessSkip::StorageFault`): such a victim is not waited for,
   and beside the compromised identity it leaves two correct identities, below the quorum of
   three. The step-4 wait then begins from that point: every watched correct node (all three
   correct identities in a checked run, including the restarted victim; the surviving correct
   identities in a safety-only run) MUST reach both `required_heights` distinct heights past the
   script's last round and at least `required_heights` fresh heights above the highest height any
   watched correct node had applied when Phase 1 ended. Heights applied before Phase 1 ended do
   not satisfy this fresh-progress target on their own. With a plan, every storage sync waits 16
   scheduler turns and the victim restarts inside the runtime, as in §7.2 step 4.

Twins observations MUST be keyed by engine because the compromised halves share an identity.

Input: `RunBaseExt` and `TwinsExt`, a 5-byte prefix with the tape from byte 5; the
database-adapter Twins targets put `DatabaseExt` first, a 6-byte prefix with the tape from
byte 6. Each draws its storage fault plan and its restart from the tape without adding a byte.

### 7.2 Restart and database-adapter targets

1. **Setup.** Four correct identities are constructed. The restart target uses its existing
   database configuration; the restart-based database-adapter target uses the backend selected by
   its structured input.
2. **Execution and restarts (Phases 0 and 1).** Correct nodes execute the real stack on the
   baseline full-mesh `LINK`, pruning per the input (R24, with `prune == None` drawn in 1/4 of
   restart inputs and 1/2 of database-adapter inputs), while a bounded schedule crashes and restarts at most one identity at a time. Storage
   partitions are retained, forcing reconciliation and lazy recovery. Each restart is paced by
   its victim's progress rather than by time: an event drawn with a delay of 50 to 800 ms
   restarts its victim once the victim has applied one to four heights (one per 200 ms of the
   delay past 50 ms) above the highest it had applied, across restarts, when the event before it
   ended, or after 3 s when it has not, so a stalled node never hangs the run. The victim stays
   stopped between its crash and its restart for a downtime the event draws from eight values,
   each for one byte value in eight: 0 ms (an instant reboot), 50 ms and 100 ms (within one
   leader timeout), 250 ms (one leader timeout), 500 ms (one certification timeout), 1000 ms
   (several views), 2000 ms (one skip timeout) and 3000 ms (one term-stall timeout). The
   tape-seeded restart stream gives each event three bytes: its delay, its victim and its
   downtime. The schedule is drawn from the input before the runtime starts, so the run's mode
   (R8) knows its victims. A failing run prints its drawn restart events beside its input. The
   schedule then
   waits, for at most 3 s, until the restarted node has recorded its new start, so the checks of
   that start (I10, I13) see every restart, even one paced past the run's goal. The completion of
   all scheduled restarts is the run's GST.
   Every run reports how many of its restarts met a victim with state from its current start: it
   had been delivered a block above genesis (applied or still in flight) or applied a height since
   that start, or that start chose peer state sync.
3. **Post-GST recovery and measurement (Phase 2).** At GST, under `HealMode::Progress` (R8), the
   driver waits for pre-GST in-flight messages (`longest_latency(&LINK)`) plus
   `PROCESSING_ALLOWANCE`, reads fresh per-node `max_applied` baselines from
   `Application::finalized`, and requires every watched node to advance to
   `max(global_max + 1, required_heights)` within the timer-aware post-GST recovery window (I16).
   Every node is watched when `prune == None`; when `prune == Some(_)`, the three nodes that never
   crash are watched, and the one restarted identity is waited for without being watched. Under
   `HealMode::SafetyOnly`, the driver runs a bounded safety-only tail until every node applies the
   required heights and every restarted node one height above its baseline at GST, or the tail
   cap expires, reporting `LivenessOutcome::Skipped` with its reason and never failing on timeout.
   I1-I4, I9 and I14 are checked using the same observations and predicates as before.
4. **Durability.** Every storage sync of an engine waits 16 scheduler turns before it reaches
   storage, so a crash can land while one is in flight; I13 is checked. A run with a storage fault
   plan restarts a victim inside one runtime: the restart aborts the engine and awaits its task
   before the partitions reopen, and each reopened blob keeps or discards its dropped open's
   unsynced writes whole, never torn (`reopen_flush_rate`). A run with no plan runs the
   network and the driver on a simulator host and each identity on a host of its own of one
   orchestrated runtime (`hosts`). Each identity's host draws a crash plan from the tape when it
   starts and again at each restart: clean (keeps no unsynced byte) in one of four, whole (keeps
   every unsynced write) in one of four, and torn (keeps the subset of each unsynced write the
   runtime draws at 0 to 100 percent) otherwise, with a wait of 0 to 16 ms. A restart waits the
   plan's wait, crashes the victim's host, which stops every task of it at once and settles its
   storage under the plan, and in the same step resets the victim's peer sets in the network, so
   the traffic in flight to and from it is discarded and it tracks no peer set while it is down.
   The restarted host registers the victim's channels again, the victim tracks the validators
   again through its own manager, and its engine then starts on what the crash kept. The other
   hosts' storage does not change.
5. **Storage faults (database-adapter target).** Each run draws a storage fault plan from two
   bytes of its tape's own stream (`storage_io`); the empty input and the restart target have
   none. The state-sync (§7.4), multi-epoch (§7.8) and Twins (§7.1) targets draw the same plan.
   The plan picks one of the four identities as its victim and one event of the restart
   schedule, whose victim it takes over. Its faults hit every partition named by the victim's
   prefix, alone or followed by a dash: the Simplex voter journal, the marshal archives and
   metadata, the startup plan, the Stateful actor's metadata and the database's partitions, but
   no scan of the marshal's epoch-cache partitions (`-cache-cache-`): at its start the marshal
   takes a scan error on one of them for a present partition and goes on. Half
   of the plans are off, a quarter fail the victim's storage operations of one of eight classes,
   an eighth flip bits, and an eighth fail its opens, reads and scans at a restart:
   - **I/O error.** From the event on, the first operation of the class that the plan's draw
     at its rate (5 to 100 percent) hits fails. The failure reaches the victim's code when its
     error is delivered: at the call, or for a started sync when its handle is first polled. The
     victim's engine MUST stop within 1 s of that moment through a panic of one of its tasks: the
     panic in the poll that received the failure, or a panic of any of its tasks whose message
     carries the delivered failure's exact error, since one task's failure can stop the engine
     through another. The first such panic is the engine's stop, as on a runtime that does not
     catch panics, where the first task panic ends the node; the driver then crashes the victim,
     and it restarts on its durable storage. A failure drawn and not yet delivered asks no stop;
     a crash of the victim drops it undelivered. A failure undelivered at GST may still reach the
     victim: the victim is then left out of I16 from GST (R8), its stop after a later delivery is
     judged at the end of the run, and it then stays down; a failure that no code received by the
     end of the run asks no stop, and the victim is then crashed and stays down, so no code
     receives it later. The storage judgment at the end of the run comes before the run's last
     checks, which see every stop, panic, block and event of the run. A started sync whose handle
     is dropped unpolled delivers nothing: the plan does not tell it from one still parked, and
     its failure counts as never delivered.
   - **Failure at a restart.** The victim's restart at the event runs three incarnations. Its
     voter journal, read after its crash, is the ground truth. The restart then fails the first
     open, read or scan the draw hits, and the victim's engine MUST stop within 1 s when one
     failed; at the end of that window the victim is crashed, stopped or not. The journal is then
     read back. A read that fails leaves the victim down for the rest of the run, outside R12's
     bound as after a flip, and I16 watches the other three nodes (R8). A read that returns
     records MUST keep the ground truth: its records in strictly increasing order, records in the
     newest section the ground truth held or above, no held section missing above the oldest
     section it returns, and every held section that returns records starting with the records
     it held, each at the same offset with the same bytes, so only appended records and pruned
     oldest sections differ. The victim then restarts without faults, and no panic of that
     incarnation is excused.
   - **Bit flip.** At the victim's crash at the event, the plan's bit select picks what flips.
     Bit select 0 or 2 flips one bit of a non-final page of one of its closed blobs of more than
     one page. Bit select 1 or 3 flips one bit in each of the two copies of one of its metadata
     stores whose copies both hold at least 12 bytes, a version and a checksum, and when it has
     no such store, one bit of such a closed blob. When the victim has nothing the flip may land
     in, nothing flips: the plan is spent, and the victim restarts with no panic excused and stays
     watched under I16.
     The flip slices a blob in the pages its partition is opened with: 128 data bytes in the
     database's partitions, 1024 in the voter journal and marshal's archive keys. Marshal's
     archive values are framed blobs without pages, sliced at the same 1036-byte stride with the
     last stride excluded. A closed blob of every adapter's
     operation log (its witness journal in a compact adapter) spans more than one page and can
     flip. An empty blob and a blob of one page or less never flip: all of it lies in its last
     page, which recovery trims when it fails its check, as after a torn write. No flip of one
     blob lands in a metadata store: each of its two blobs holds a whole copy of the store under
     one checksum, and its open falls back to the other copy when one fails validation, as after
     a torn write of one copy. A flip of both copies lands only where both copies hold at least
     a version and a checksum: a copy that passed validation then fails it, since its checksum
     catches any one flipped bit, and the open of a store whose two copies both passed
     validation fails with a corruption error and falls back to neither copy. An empty copy
     opens as an empty store, so a store with an empty copy takes no flip of both copies. The
     keys and values of marshal's finalized-block archive (`-blocks-key`, `-blocks-value`) never
     flip: their recovery truncates a section at the first key page or value that fails its
     check, as after a torn write, so it cannot tell a flip from one. Every one of these
     partitions stays in the list of the victim's partitions, which names every partition of a
     node. A flip
     changes bytes that are durable after the crash, a fault beyond the durability contract of
     `runtime::Blob`: it tests that the victim stops on the corruption its stack reports and that
     the other nodes go on without it, not that synced bytes survive, and a truncation or a
     fallback after it is no defect. Recovery of marshal's other archives can still truncate a
     section at the flipped page: at or above a section's commit marker, which trails completed
     syncs, it truncates the section at the first key page or value that fails its check and
     reports no error. After a flip in the voter journal, the journal's replay MUST fail, or
     return the records it held before the flip in their order, with every other section
     unchanged and the flipped section a prefix of what it held; the victim stays down for the
     rest of the run. After any other flip the victim restarts, and from then to the end of the
     run a panic of any of its tasks is accepted when its message holds a corruption error (a
     journal's checksum mismatch or corruption, a failed page checksum, an archive record that
     fails its check, a variable journal whose offsets and data disagree, a database or Merkle
     structure that fails a consistency check, a metadata store whose two copies both fail
     validation, or a database that recovers to another target than the one it synced) or equals
     a fixed stop message that drops one (an epoch-cache
     archive that fails to initialize); a victim that stops on one stays down. A victim down
     after a flip is outside R12's bound of one identity down at a time: the schedule's restarts
     of the other identities go on. On a run with a flip, I16 watches the other three nodes (R8).

   A panic outside the victim, a victim panic before any delivered failure or flip, a victim
   panic outside a poll that received a failure (such as a failed assertion) whose message
   neither carries a delivered failure's exact error, nor, after a flip, holds a corruption error
   or equals a fixed stop message that drops one, nor, once a panic of its incarnation was
   accepted, equals a fixed stop message of a task that joins a victim task that panicked (the
   stateful start joining its state sync task), a failure the victim survives, and any other end
   of an engine fail the run. Nothing is drawn while another
   identity is down for a restart, and the engines are judged after every restart. GST ends the
   plan's draws. The plan is printed beside the input and in the restart record of a failing run; an
   off plan leaves the run unchanged.

Input: the restart target reads `RunBaseExt`, `RestartsExt` and `PruneExt`, a 4-byte prefix with
the tape from byte 4; the database-adapter target puts `DatabaseExt` first, a 5-byte prefix with
the tape from byte 5, and draws its storage fault plan from the tape without adding a byte.

### 7.3 Probe target

1. **Setup.** The deterministic network is populated with real source Probe actors attached to real
   marshal mailboxes and one discovering Probe actor.
2. **Source state.** Each source marshal is seeded from the structured input, and the harness records
   the exact finalization held by each source.
3. **Adversarial execution.** The bounded event program drives subscriptions, attachment, retries,
   network delivery, and raw malformed traffic through public boundaries.
4. **Measurement.** If a floor is emitted, I7 and I8 are checked against the recorded source state
   and resolving sample. No floor is required when a sufficient valid sample was not collected. I4
   applies throughout.

Input: the 3-byte `ProbeHeaderExt`, an event count at byte 3 (at most 24 events), the events,
and the tape after them, completed to 8 bytes when fewer remain.

### 7.4 State-sync target

1. **Setup.** Four correct identities are constructed over the representative `any` adapter, with
   pruning per the input. Three start at genesis; every engine owns a probe channel and serves
   floors once its marshal is attached. Sync concurrency inherits
   `SYNC_CONFIG.max_outstanding_requests` (8), like the other Glue configurations, while
   `fetch_batch_size` and `apply_batch_size` come from `sync_batch`.
2. **Join (Phase 0).** Once the first serving node has applied the input's join height (or the
   lead-in timer expires), the fourth engine starts requesting peer state sync (R25). Its probe
   subscribes for a floor, the plan attaches it, the database set syncs from the serving nodes'
   resolvers, and the actor hands off.
3. **Crashes (Phase 1).** If the input names a joiner crash, its steps pick the stage of the
   joiner's life it meets: below 14 steps, during its sync, that many steps of 10 ms after it
   started, so an in-flight sync is interrupted and resumed; below 28, at its handoff, its first
   applied height; from 28 on, once it has applied two to five heights, at most one fewer than
   the run requires (at once, during the sync, when the run requires one height). A stage the
   joiner has not reached within 3 s crashes it where it is. The joiner's downtime is drawn from
   the values of §7.2, from the restart stream before the general schedule's events, and both
   are drawn from the input before the runtime starts. The general restart schedule then runs
   over every node, paced as in §7.2. The completion of all scheduled crashes is GST. A run with
   general restarts draws the storage fault plan of §7.2 step 5: it takes over one event of the
   general schedule, never the joiner crash, and its victim is any of the four identities, the
   joiner included. A run without general restarts has no plan. With an armed plan, the latest
   GST counts `storage_io::STORAGE_IO_EXTRA` (7.02 s, R13).
4. **Post-GST recovery and measurement (Phase 2).** When `prune == None`, the driver enters
   `HealMode::Progress`: it waits `longest_latency(&LINK)` plus `PROCESSING_ALLOWANCE`, reads fresh
   per-node `max_applied` baselines, and requires every watched node to reach
   `max(global_max + 1, required_heights)` and apply `required_heights` heights itself within the
   timer-aware sync recovery window (I16). The three serving nodes are always watched. The joiner
   is watched if its sync finished before GST, or if its run holds it to a fixed tip (below). Its
   sync has finished when, at GST, the instant `heal.at` records before the drain, either its
   current start recorded a plan that did not choose peer state sync, which follows a completed
   sync, or that start chose it and its stateful actor's `sync_done` gauge reads 1, which a syncing
   start sets only after persisting its completed sync. A joiner stopped for a restart whose new
   start has not recorded its plan has not finished. A joiner still syncing at GST is held to a
   fixed tip on a run whose tape draws one: half of the tapes, from a stream with every byte XORed
   with `STATE_SYNC_FIXED_TIP_TAG` (0x6f), drawn before the runtime starts, so no input field
   moves. From GST on, no correct application returns a proposal, also one it was building at GST,
   so the finalized tip stops moving once the blocks proposed before GST settle. The joiner is
   watched: within the state-sync allowance of I16 stretched by the run's window scale (15 s at the
   default settings), counted from GST, it must finish its sync, as above, and hold the state of
   the serving tip. A node holds state through the higher of the highest height its current start
   applied and its marshal's `processed_height` gauge, which also counts the heights a completed
   sync covered without applying them and the heights a restart recovered; a height an earlier
   start applied before a crash does not count. The height the joiner holds must reach the serving
   tip, the highest height a serving node holds, read anew at every check, so the joiner is never
   held to a height no live serving node holds. A joiner that misses it fails the run with
   `I16 violated: glue: state-sync joiner did not finish its sync to a fixed tip`, raised after the
   end-of-run safety checks. Once it holds the tip, proposals resume, and every node must reach the
   higher of the target above and one height above the serving tip by then, and apply
   `required_heights` heights, before the end of the window. On a run that keeps the tip moving, a
   joiner still syncing at GST is not watched, because the target bounds neither its block rate nor
   how long a serving node takes to serve a fetch (a fetch for operations past a serving node's
   latest published snapshot waits for at most one publication while an apply is pending, and
   otherwise fails and is retried), so no sync settings guarantee that the joiner catches up. Such
   a joiner is waited for, after the watched nodes reach the target, until `SAFETY_TAIL_WINDOW`
   (15 s) after GST or the end of the window, whichever comes first; missing it fails no I16 check,
   every safety invariant still applies to it, and the run records
   `LivenessOutcome::Checked { excluded: Some(SyncInProgress), .. }` (`excluded=sync-in-progress`
   in the run record). When `prune == Some(_)`, the joiner is prune-vulnerable (R8): a joiner whose
   sync or backfill stalls because the serving nodes pruned what it needed is a healthy timeout.
   If the restart schedule takes down no serving node, the run stays in `HealMode::Progress`, the
   three serving nodes are watched, and the joiner is waited for without being watched, whatever
   its sync state (`excluded: Some(PruneEnabled)`). Otherwise the driver runs a bounded
   safety-only tail that also waits for the joiner and every restarted node to apply one height
   above its baseline at GST, and reports `LivenessOutcome::Skipped(PruneEnabled)`.
   A storage fault victim left out of I16 (R8) is not watched, and a joiner so left is not held
   to a fixed tip. When the victim so left is a serving node and the joiner is still syncing at
   GST on an unpruned run, fewer than three synced nodes are watched, so the run is
   `HealMode::SafetyOnly(SyncInProgress)` from GST: its safety-only tail waits for the joiner and
   every restarted node to apply one height above its baseline, and the run reports
   `LivenessOutcome::Skipped(SyncInProgress)`.
   I1-I4, I9, I10, and I14 are checked. The joiner's first read-back, at the height above its sync
   anchor, reads every key the sync brought in.
5. **Durability.** As in §7.2: syncs wait 16 scheduler turns, a restart awaits the aborted
   engine, and I13 is checked.

Input: `RunBaseExt`, `StateSyncExt` and `PruneExt`, a 6-byte prefix with the tape from byte 6.

### 7.5 Database-set target

1. **Setup.** The serving and divergent sets of the selected shape are initialized on separate
   partitions and apply the served history, the serving set durably. Every height's anchor,
   transition, targets, and roots are recorded.
2. **Sync.** A fresh set of the same shape syncs from the serving set through the peer wrapper
   (R26). If heights are served during the sync, the first is announced before the sync starts so
   the coordinator retargets in every such run; the rest are announced live, some twice, some
   not at all, and a stale announcement precedes the real one for its height so the coordinator
   ignores it without it displacing anything. The last height served during the sync MUST be
   announced, and nothing MUST be sent after it: a compact database serves only its current size
   and last commit, so a coordinator left chasing a target older than the serving set holds would
   wait on modeled unavailability, not on a defect, and the convergence check below would report
   a false failure. The tip channel is then closed or left idle.
3. **Convergence.** The sync MUST converge within the bounded simulated time: the peers answer
   honestly eventually and the history is finite, so a timeout or a sync error is a failure. This
   is the one bounded liveness check in the feature, and it applies to this target only.
4. **Use.** The synced set is checked against the recorded history (I11), pruned to its anchor,
   and advanced through the rest of the history by re-execution. If the history ends at the
   anchor, nothing is left to advance through, and the set is reopened there. Otherwise a runtime
   crash comes in a second pass (step 5), and the set is then rewound to the anchor and advanced
   again. Every re-executed height MUST reproduce the recorded targets and roots. The synced
   set's members are read back (I14) after convergence, after the prune, after every re-executed
   height, and after every reopen. The serving and divergent sets are not read.
5. **Crash.** A height above the anchor and a crash point are drawn from the runtime RNG. The
   set is reopened at the anchor on a context whose syncs suspend, a crash plan is drawn and
   armed, and the set re-executes the heights below the drawn one, each finalization awaited,
   then executes and applies the drawn height. In half the runs its finalization then starts.
   After the plan's wait, at most one sync's suspension, the runtime crashes. A crash before that
   finalization checks the durability barriers: a database's next write waits for its previous
   sync, so once the drawn height's finalization flushes, the height before is durable whatever
   its barrier reported. Nothing of the drawn height reaches storage there unless applying it
   filled a blob. A crash after the finalization starts finds the flushed writes in flight. A
   clean plan loses every write no completed sync covered; a torn plan keeps a scattered part of
   each.
   On the recovered runtime the set reopens at the height before the crash height, the last
   durable one, which MUST restore its recorded targets and roots and pass the read-back of I14,
   with the crash height's keys absent; it then re-executes the rest of the history and goes on
   with the rewind of step 4.

Input: the 5-byte `DbSyncExt`, with the tape from byte 5.

### 7.6 Rollback target

1. **Setup.** As in §7.2, with four correct identities over the selected adapter and pruning per
   the input. The structured controls are `DatabaseExt`, `RunBaseExt` and `PruneExt`, a 4-byte
   prefix with the tape from byte 4: the database-adapter target's, without a restart count. The
   plan is drawn from the tape with each byte XORed with a fixed tag, so the
   plan and the runtime's seed do not read the bytes alike. The target view `v` is the first
   view of the target term. `L` is the leader the round-robin elector of the run gives `v`.
   `P` is one of the three other identities, and `O1` and `O2` are the other two.
2. **Stage.** `L`'s channels are filtered from its first start:
   - a message `L` sends whose view lies in the target term goes only to those of its
     addressed recipients that are `P`;
   - every other message `L` sends goes where `L`'s engine addressed it. This includes a
     message that names no view, and one that does not decode.

   If the plan confines `P`, then `P`'s notarize and finalize votes whose view lies in the
   target term likewise go only to `L`. Its nullify votes, and every other message, go as
   addressed, so that `O1` and `O2` collect the votes that nullify the term themselves rather
   than only through `P`'s nullification certificate. A peer verifies a proposal only
   from the leader's own notarize vote, so the proposal reaches at most `L` and `P`.
3. **Supersede (Phase 1).** `P`, `O1` and `O2` nullify the target term (a nullification covers the
   rest of its term) and finalize past it. If the plan crashes `L`, the harness:
   1. waits until `L` sends its notarize vote for `v`, or until a bounded deadline passes;
   2. waits the decoded stage delay, which is below the default leader timeout (engine settings
      with a 150 ms leader timeout put the 150 ms and 200 ms delays at or past theirs, and the
      aggressive 20 ms one every delay from 20 ms, §11);
   3. aborts `L`'s engine and awaits its task;
   4. waits the decoded downtime;
   5. restarts `L` on its retained storage, under the same filter, and waits for its new start to
      be recorded (at most 3 s).

   Syncs wait as in §7.2 step 4, so the abort may land in one. The runtime is never crashed
   whole, so no write tears. After `L` restarts (or immediately when the plan does not crash `L`),
   Phase 1 ends once any node applies a height in a view after the target term or the fault-phase
   cap (`ROLLBACK_FAULT_PHASE_TIMEOUT`, 10 s) expires. If a node passed the target term, the
   view-scoped rollback filter is inert on all later views; if the cap expired first, the
   remainder of the target term plays out inside the post-GST window (where `P`, `O1`, and `O2`
   still hold a 3-of-4 quorum). The end of Phase 1 is GST.

   Decision, 2026-12-18: `rollback_db` still enters Phase-2 I16 when Phase 1 exits on its 10 s
   cap without passing the target term, because `P`'s nullify votes and certificates and all
   traffic from `O1` and `O2` remain unfiltered (a 3-of-4 quorum), so staying inside the target
   term past the cap plus the post-GST window is the deadlock the rollback target exists to catch.
4. **Post-GST recovery and measurement (Phase 2).** With liveness-safe engine settings (R8) the
   driver enters `HealMode::Progress` and waits for all four nodes, watching all four when
   `prune == None` or `L` did not crash, and watching the surviving 3-node quorum (`P`, `O1`,
   `O2`) when `prune == Some(_)` and `L` crashed, `L` then waited for but not watched. It waits
   `longest_latency(&LINK)` plus `PROCESSING_ALLOWANCE`, reads fresh per-node `max_applied`
   baselines, and requires every watched node to advance strictly above
   `global_max` and apply `required_heights` distinct heights in views after the target term
   within the timer-derived post-GST recovery window (I16). Otherwise it enters
   `HealMode::SafetyOnly(AggressiveKnobs)`: every node is watched, and the tail waits, at most
   `SAFETY_TAIL_WINDOW`, until every node applies `required_heights` distinct heights in views
   after the target term and a crashed `L` one height above its baseline at GST; the run reports
   `LivenessOutcome::Skipped` and never fails on timeout. I1-I4, I9, I13 and I14 are checked over
   all four nodes as in §7.2.
5. **Report.** The rollback **staged** if all of these hold:
   - `L` sent its notarize vote for a proposal of `v`;
   - `P`'s application accepted that proposal;
   - neither `O1`'s nor `O2`'s application judged it;
   - no node applied a height in a view of the target term.

   It was **superseded** if it staged and `O1` or `O2` applied a height in a view after the
   target term. The report also counts the messages the filter withheld.

### 7.7 Clogged database-adapter target

1. **Setup.** As in §7.2. The input is the database-adapter target's 5-byte config prefix, then a
   16-byte plan slot, with the tape from byte 21. The two plans come from disjoint halves of the
   slot:
   - the clog plan, from its first 8 bytes;
   - the slow plan, from its last 8 bytes.

   A mutation of one half moves neither the other plan, the config nor the tape. A short
   non-empty input completes the slot as every region (R3), so it already draws both plans. The
   empty input has neither plan and runs the database-adapter target's baseline, without
   faults. The heal at GST is drawn from the first byte of each half: it heals unless the two
   bytes agree in their three lowest bits (R28), and the empty input heals.
2. **Faults.**
   - The clog plan is empty for half of the inputs and otherwise holds one to three clogs. Each
     holds what one node sends, receives, or both, from a start to an end within 10 s of the
     network's start: the consensus fuzzers draw it for a 30 s fault phase, and the start and the
     length of every clog are divided by 3 (a length is at least 1 ms), because a restart run ends
     within about 10 s. The clogs keep their strict order of start and of end (two that end
     together may end up to 1 ns apart). A held message waits at its receiver and is delivered,
     in arrival order, when no clog holds it any longer.
   - No clog holds anything before the cluster's first applied height, or before 1 s after the
     network's start when that comes later. Then the clogs active at that time start together,
     and every clog keeps its drawn end, so one drawn to end before then holds nothing.
   - The slow plan gives each directed pair one of four classes of added latency and jitter (the
     marshal classes, up to 300 ms / 59 ms more than the 10 ms / 1 ms link), until GST on a
     temporary run and for the whole run on a persistent one.
     It also gives some pairs spells of up to 5 s more latency, drawn over 30 s with lengths of 5
     to 100 ms and fitted via `SlowPlan::fit_spells` into the first 10 s of the run: each start
     and length is scaled by 1/3 (a length is at least 1 ms), each spell ends by 10 s, and a spell
     that the 1 ms floor makes overlap an earlier spell on its pair is dropped.

   A persistent run heals nothing at GST. A temporary run heals at GST as R28 states. A restart
   re-registers the node's channels behind the same clogs. No other link change happens before
   GST, so a spell never meets another one.
3. **Measurement.** As in §7.2: I1-I4, I9, I13 and I14 are checked. I15 is checked before
   each restart and at the measurement point. Whenever a
   non-empty clog or slow plan persists past GST, Phase 2 runs in
   `HealMode::SafetyOnly(DegradedNetwork)`: a stalled run is not a liveness failure. A run whose
   plans heal at GST runs Phase 2 as §7.2 does, except that a pruned one is safety-only
   (`PruneEnabled`). The storage fault plan of §7.2 is drawn and applied as on the
   database-adapter target. When both plans are empty, the run behaves identically to the
   database-adapter target on the same input.
4. **Report.** The run's report, plus the messages the clogs held and the links the slow plan
   changed (class links and spell links).

### 7.8 Multi-epoch target

1. **Setup.** As in §7.2, over the `any` backend, with short epochs. The input is the 2-byte
   `MultiEpochExt`, the 2-byte `PruneExt`, then the 16-byte plan slot of §7.7, with the tape from
   byte 20. The first byte gives `restarts` in `0..=3`, `term_length` in `1..=4`,
   `network_faults` (bit 4) and `post_boundary_blocks` in `1..=epoch_length`; the second gives
   `epoch_length` in `2..=4` and `boundaries` in `1..=3`. Every one-byte input already varies the
   restarts, the pruning and the network faults. A run whose `network_faults` is off runs without
   the plans, so unpruned runs with restarts check I16 at a useful rate. The target height is the
   `post_boundary_blocks`-th height of epoch `boundaries` (an epoch `e` below 4 spans heights
   `e * epoch_length` to `(e + 1) * epoch_length - 1`), so `2..=15`. The empty input runs two
   heights per epoch across one boundary to height 2, with no restart, pruning, clog or slow
   link.
2. **Epochs.** Every node holds a scheme for each epoch `0..=4`, all over the four identities and
   one signing ledger, each under the namespace `_COMMONWARE_GLUE_FUZZ_MULTI_EPOCH_E<epoch>`, so a
   certificate verifies under the scheme of its epoch only. The round-robin elector shifts the
   leader order by one participant per epoch. Marshal places heights in epochs by the harness's
   tail-open epocher (`FuzzEpocher::TailOpen`): epochs `0..=3` hold the heights
   `FixedEpocher::new(epoch_length)` gives them, and epoch 4 holds `u32::MAX` heights from its
   first, more than any run applies, so a cluster in epoch 4 never reaches the end of an epoch
   with no scheme above it. Marshal verifies certificates under the scheme of their epoch.
   Each node's engine runs an epoch orchestrator in place of one Simplex engine:
   - a `Muxer` splits the vote, certificate and Simplex resolver channels into one subchannel per
     epoch; a vote or certificate on the subchannel of a later epoch (up to 4) goes to the backup,
     which hints marshal at the last height of the current epoch with the sender as target;
   - on every start the node enters the epoch of the height after marshal's processed one (at
     most 4). An engine above epoch 0 starts from the block at the last height of the epoch
     before, read from marshal, or from the boundary payload the node recorded when it crossed,
     which survives its restarts;
   - marshal's reporter holds the delivery of the last height of an epoch below 4 unacknowledged
     while the node checks I19 over the epoch's heights, records the boundary payload, stops the
     epoch's engine and starts the next epoch's, each engine journaling into its own partition
     (`<prefix>-simplex-e<epoch>`); then the node acknowledges it. Until then marshal's processed
     height stays below the boundary, so neither pruning nor a restart passes the boundary before
     the node entered the next epoch.

   The node ends when its marshal, its Stateful actor, its database resolver, its block
   dissemination engine, its probe or the engine of its current epoch ends.
3. **Faults.** Paced restarts as in §7.2, and the clogs and slow links of §7.7, healed at GST
   when they are temporary. A run with restarts draws the storage fault plan of §7.2 step 5,
   which takes over one event of its schedule; a run without restarts has none. The plan's
   faults hit every partition of the victim, among them the journal of each epoch's engine
   (`<prefix>-simplex-e<epoch>`) and each epoch's marshal cache, and §7.2's rules for the voter
   journal apply to each epoch's journal: a flip in one keeps the victim down after the judged
   replay, and a faulty restart reads each one before and after. With an armed plan, the latest
   GST counts `storage_io::STORAGE_IO_EXTRA` (7.02 s). Pruning, when drawn, is the stateful
   actor's periodic marshal and QMDB pruning, so it removes completed epochs' blocks. A run with
   no restart keeps a temporary plan for its fault window (R28) after its engines start, then
   reaches GST and heals it.
4. **Measurement.** I1-I4, I9, I13, I14, I15 and I17 as in §7.7, and I19 at every boundary a
   node crosses. At the heal, `TargetPolicy::AdvanceGlobalMax` sets the height
   `h = max(global_max + 1, target)`, where `global_max` is the highest height any node applied,
   and watches every node. Phase 2 then waits at most
   `multi_epoch_post_gst_window(term_length, min(h, b), epoch(h))`, where
   `b = 5 * epoch_length - 1`: the §7.2 window for `min(h, b)` plus, per boundary up to `h`, a
   fetch and resolver round trip after a hint, the next engine's first view (a term stall for
   multi-view terms, a leader timeout otherwise), its certification, a timeout retry and 1 s of
   slack. Every height above `b` but `h` itself is one the cluster finalized, which a node
   catches up on through marshal's backfill, so the window is never longer than that of `b` and
   four boundaries, which the runtime deadline counts.
   - Under `HealMode::Progress` (R8), every watched node MUST apply `h` after GST within that
     window (I16). On a pruned run with one restarted identity, that identity is waited for
     without being watched; with no restart, every node is watched. A wait that did not stall,
     including one with no watched node, is followed by up to 5 s for the epoch entries of I18
     before the end-of-run checks, so those checks also cover that tail. I18 covers every node
     but one waited for without being watched and a storage fault victim left out of I16 (R8).
   - Under `HealMode::SafetyOnly`, Phase 2 is a safety-only tail. It waits at most
     `SAFETY_TAIL_WINDOW` (15 s) after GST, in place of that window, until every watched node
     applied `target` heights, counting heights applied before GST, and every restarted node one
     height above its baseline at GST, so it may end at once or on timeout,
     and asserts no liveness. It reports its own skip reason (`PruneEnabled`, `DegradedNetwork` or
     `AggressiveKnobs`), also when no node is watched.
5. **Report.** The run's report with the clogs' and slow links' counts, the target height, the
   highest epoch each node entered, the engines started from a recorded boundary payload
   (`anchor_floors`), and the finalizations checked under I19.

### 7.9 Whole-cluster torn-crash target

1. **Setup.** Four correct identities are constructed over the backend the database-adapter
   input selects, with its pruning (R24) and pipeline configuration (R29). The restart schedule of
   §7.2 is drawn from the input before the runtime starts; each of its one to three events paces
   one crash, and its downtime is unused.
2. **Crashes (Phases 0 and 1 of R8).** Each of the one to three crash runtimes draws a crash plan
   from the runtime RNG and arms it before its engines start, so every write the runtime issues
   carries the plan's fault. It starts all four engines on their retained partitions and waits until
   the event's victim has applied one to four heights above the highest it had applied when the
   runtime started, paced as §7.2 paces a restart, or for 3 s when it has not. After the plan's
   wait, at most one sync's suspension (16 ms), the whole runtime crashes. A torn plan, drawn in
   three crashes of four, keeps a scattered part of each unsynced write on every node's partitions,
   retaining 0 to 100 percent of its bytes; a clean plan keeps none. Only plain data crosses the
   crash: the identities, their schemes, the genesis block, the observations, the schedule, the next
   crash's index, and the plans so far; every subscriber of an observation is dropped. The next
   runtime resumes on the crashed storage, clock and RNG with every storage fault off, rebuilds the
   network, and starts all four engines again. A failing run prints its drawn restart events and the
   plans of its crashes beside its input.
3. **Post-GST recovery and measurement (Phase 2 of R8).** The last runtime arms no plan. Once its
   four engines start, the heal barrier of §7.2 step 3 runs over all four nodes with
   `TargetPolicy::AdvanceGlobalMax`; it is the run's GST. With `prune == None` and liveness-safe
   engine settings (`HealMode::Progress`, R8) every node is watched and must reach `max(global_max
   + 1, required_heights)` within the post-GST window (I16). With `prune == Some(_)`
   (`HealMode::SafetyOnly(PruneEnabled)`), or else with an aggressive engine setting
   (`HealMode::SafetyOnly(AggressiveKnobs)`), the tail waits, at most `SAFETY_TAIL_WINDOW`, until
   every node applies the required heights and one height above its baseline at GST, reports
   `LivenessOutcome::Skipped`, and never fails on timeout. I17, then I1-I3, I9, I13, and I14 are
   checked before a missed post-GST window fails I16.
4. **Durability.** Every storage sync of an engine waits 16 scheduler turns before it reaches
   storage, so a crash lands while syncs are in flight and can tear the writes they cover. Every
   crash counts as a stop and a restart of every node, and I13 is checked over each.

Input: the database-adapter target's, `DatabaseExt` first, a 5-byte prefix with the tape from
byte 5.

### 7.10 Committee target

1. **Setup.** The input selects a committee of `n` identities with `f` faults: five with one
   (`N5F1C4`), six with one (`N6F1C5`) or seven with two (`N7F2C5`), from
   `commonware-consensus-fuzz-core`. Its quorum is `n - f`, four or five. Identities `0..f` are
   Byzantine and `f..n` correct, and every identity runs on a host of its own (§7.2). The correct
   identities run the database-adapter target's stack over the backend the input selects, with
   its pruning (R24), its pipeline configuration (R29) and engine settings (§11) drawn for
   `n - f` nodes; the per-node plan picks its nodes by their position among the correct
   identities, from identity `f`.
2. **Byzantine identities.** Each runs the Disrupter of `commonware-consensus-fuzz-core` at epoch
   zero over its vote, certificate and Simplex resolver channels, under the strategy the input
   selects (a small, any, future or header-mutation scope) and the Disrupter plan its tape draws,
   and runs no Glue stack. It registers no other channel, so the network drops what the correct
   nodes send it on the others. It has no block relay and no publisher, so it builds no block: in
   a view it leads, the correct nodes receive no block they can verify and nullify the view. No
   Byzantine identity restarts.
3. **Restarts (Phases 0 and 1 of R8).** The restart schedule of §7.2, of zero to three events
   over the correct identities, is drawn from the tape before the runtime starts. Each event
   crashes its victim's host and restarts it after its downtime, paced and waited for as §7.2
   paces and waits for a restart, and the events run one after another, so at most one correct
   identity is down at a time. While one is down, the other correct identities hold no quorum of
   their own and finalize only with votes a Byzantine identity signs. The completion of the
   schedule is the run's GST.
4. **Post-GST recovery and measurement (Phase 2 of R8).** The heal barrier of §7.2 step 3 runs
   over the `n - f` correct identities with `TargetPolicy::AdvanceGlobalMax`. A run that prunes
   and restarts runs in `HealMode::SafetyOnly(PruneEnabled)`; every other run in
   `HealMode::Progress`, before `liveness::apply_settings` (R8). Under `HealMode::Progress` every
   correct identity is watched and must reach `max(global_max + 1, required_heights)` within the
   post-GST window, which adds an allowance per Byzantine-led term (R13), or I16 fails. Under
   `HealMode::SafetyOnly` the tail waits, at most `SAFETY_TAIL_WINDOW`, until every correct
   identity applies the required heights and every restarted one a height above its baseline at
   GST, reports `LivenessOutcome::Skipped`, and never fails on timeout.
5. **End-of-run checks.** The run fails when the network reports a block of a correct identity,
   with I20's message, while a block of a Byzantine identity fails nothing. Then the forbidden
   processor events of I17 are checked over every engine: the Byzantine identities build no
   block, so every block a correct node processes is one a correct node built. Then I1-I3, I9,
   I13 and I14 are checked over the correct identities as on the database-adapter target, all
   before a missed post-GST window fails I16. Every correct node's database resolver checks I12.
   The report names the committee, the number of Byzantine identities, the Disrupter plan and
   how many Disrupter messages the network accepted.

Input: a 2-byte `ClusterExt` (the restart count, 0 to 3, the committee and the Disrupter
strategy) first, then `DatabaseExt`, `RunBaseExt` and `PruneExt` as on the database-adapter
target, which prunes in half of its inputs: a 6-byte prefix with the tape from byte 6. The
`ClusterExt` fallback draws from tag `0x3b`, and the Disrupter plan from its own tag `0x8e`.

## 8. Invariants (must hold at the measurement point)

At each target's measurement point, every applicable invariant below MUST hold; a violation is a
reportable defect. I1-I3 apply to correct nodes in the Twins, restart, database-adapter,
state-sync, and rollback targets, with both compromised halves excluded from the Twins
comparisons. I4 applies
to every target. I7-I8 apply to the probe target. I9 applies to every cluster target that prunes,
I10 to the state-sync target, and I11 to the database-set target. I12 applies to the probe target
and to every cluster target. I13 applies to the Twins (when a storage-fault plan restarts a
correct identity), restart, database-adapter, state-sync, and rollback targets. I14 applies to
correct nodes in the Twins, restart, database-adapter, state-sync, and rollback targets, and to
every member of the synced set in the database-set target. The compact adapters support no
historical reads (R19), so they read no key or write.
I15 applies to the correct nodes of the clogged database-adapter and multi-epoch targets. I16
applies to the Twins runs whose prefix has a bound, whose engines run neither `Handoff::Vote`
nor an aggressive engine setting and whose storage fault plan left no victim out (§7.1), over
the three correct identities, and to the runs of
the restart, database-adapter, clogged database-adapter, state-sync and multi-epoch targets in
`HealMode::Progress` (R8): over all four correct nodes, except the state-sync joiner when its
sync had not finished at GST and its run keeps the tip moving (§7.4), when `prune == None`, and
over the nodes that never crash
when `prune == Some(_)`, in each case without a storage fault victim R8 leaves out (an unpruned
state-sync run whose victim so left out is a serving node beside a joiner still syncing at GST
is safety-only, §7.4); and to the `rollback_db` runs in `HealMode::Progress`, every run with
liveness-safe engine settings (all four nodes when `prune ==
None` or `!plan.crash`; the surviving 3-node quorum `P`, `O1`, `O2` when `prune == Some(_)` and
`plan.crash`). I17 applies to every run of the restart, database-adapter, clogged
database-adapter, multi-epoch, rollback, and state-sync targets. I18 applies to the multi-epoch
target's runs whose post-GST wait under `HealMode::Progress` did not stall, over every node
except one waited for without being watched (§7.8) or a storage-fault victim left out of I16
(R8), and I19 to every run of the multi-epoch target. I1-I3, I13 and I14
apply to the multi-epoch target's correct nodes as to the restart target's. I20 applies to every
run of the Twins, restart, database-adapter, clogged database-adapter, state-sync, rollback,
multi-epoch and whole-cluster torn-crash targets.
I1-I3, I9, I13, I14 and I17 apply to the whole-cluster torn-crash target as to the
database-adapter target, and I16 to its runs in `HealMode::Progress` (`prune == None` and
liveness-safe engine settings), over all four correct nodes.
I1-I3, I9, I12, I13, I14, I17 and I20 apply to the correct identities of the committee target as
to the database-adapter target, and I16 to its runs in `HealMode::Progress` over its `n - f`
correct identities.

- **I1 — Chain of blocks.** The finalized chains observed at the correct nodes MUST be consistent
  in the sense of the chain-of-blocks method: at most one distinct block per height across all
  correct nodes; each block's recorded parent, and the parent its embedded consensus context
  names, is the block at the preceding height, rooted at genesis; and each node's delivery
  sequence advances by one height at a time from its starting anchor. Delivery is at-least-once
  and restarts make repeats normal, so an exact repeat of a
  height already delivered MUST be accepted and a differing repeat MUST NOT. A node that peer
  synced starts its sequence at the floor it synced from, and its first block MUST be the child
  of the block the other correct nodes delivered below it; if no correct node has delivered that
  height by the measurement point, which nodes' in-order delivery makes possible only when the
  synced node is ahead of every other node, the anchor cannot be compared and the run MUST be
  reported as unmeasured rather than as passing. A sync resumed after a crash begins a new
  sequence at its floor, which MUST NOT lie below an earlier one, and the first block of that
  sequence MUST be the child of the block the other correct nodes delivered below it, as a synced
  node's first block is; when none delivered that height, the run is unmeasured.
- **I2 — Database-state agreement.** For every height finalized by two or more correct nodes,
  those nodes' committed database state for that height MUST be identical. The observable is the
  per-height canonical state commitment each node reaches once the height is applied, recorded per
  node at the moment it is applied rather than sampled globally, so that nodes progressing at
  different rates are compared at the same height and not at the same instant. For `current`, this
  canonical commitment MUST remain distinct from the operations sync target described by R19.
  Application is at-least-once and restarts replay heights, so an exact repeat of a commitment
  already recorded for a height MUST be accepted and a differing repeat MUST NOT. This is the
  invariant the feature exists for; I1 holding while I2 fails is the defect class no existing
  target can see.
- **I3 — Verification-verdict agreement.** No correct node's application may accept a block that
  another correct node's application rejected. R5 makes the correct application deterministic and
  P1 makes every correct node run it identically, so a violation is attributable to Stateful
  presenting different inputs to the same deterministic function.
- **I4 — No panic.** No actor, engine, or harness task may panic. In the Twins targets, A3 keeps
  the faulty application inside the `Application` contract. In the probe target, all malformed or
  adversarial input is delivered through interfaces required to handle it safely. There is no panic
  allowlist: any panic in any target is a finding.
- **I5 — Fuzz-only change scope.** Not a runtime check; see R10.
- **I6 — Reproducibility.** Not a runtime check; see P5 and R14.
- **I7 — Probe floor provenance.** If the discovering probe emits floor `F`, the oracle MUST
  establish that the resolving sample contains valid responses from at least `f + 1` distinct
  members of the solicited committee, that `F` is the highest-round finalization in that sample,
  and that the source-state model for the peer supplying `F` contains that exact finalization. A run
  that never collects a sufficient sample MAY terminate without producing a floor.
- **I8 — Probe response isolation.** Every response admitted to the sample MUST decode, meet the
  minimum epoch, have an available verifier, verify successfully, and come from a solicited
  committee member. At most one response per peer MAY contribute. A pending peer that sends
  malformed or unverifiable data, or a non-participant that sends an otherwise valid finalization,
  MUST be blocked. Stale or unjudgeable responses and traffic from an already-counted peer or after
  floor selection MUST NOT change the sample or selected floor.
- **I9 — Retention.** Pruning MUST NOT discard operations inside the retention window. The
  observable is the oldest operation location a node's database still retains, recorded by the
  application each time a height is applied, for adapters that expose operation history. The
  record is taken in `finalized`, which the actor awaits before scheduling the prune that
  finalizing the same height may trigger. An observation that raises the node's maximum applied
  height to `h` can therefore reflect prunes triggered by heights up to `h - 1`, the newest of
  which targeted height `h - 1 - w`, where `w` is the acknowledgement window plus the configured
  QMDB retention; an observation below an existing maximum `m`, a restarted node replaying, can
  reflect the prune `m` itself triggered before the crash, so its bound is height `m - w`.
  Inactivity floors are monotone in height, so the oldest retained location MUST NOT exceed the
  prune floor of the bounding height, and below the window nothing may have been pruned. A
  database populated by peer state sync starts at the floor of the height it synced to, the one
  below the first height the node applied afterwards, and is bounded by that floor until pruning
  moves past it. Prune floors are chain properties, so any correct node's record serves; a height
  no correct node applied by the measurement point is bounded by the floor of the nearest applied
  height above it, which floors' monotonicity makes a sound, looser bound rather than a failure.
- **I10 — Single, durable state sync.** Across a node's starts, in order: the plan MUST NOT
  choose peer state sync unless the driver requested it or an interrupted sync had to resume; the
  durable sync height, once recorded, MUST be present at every later start, MUST NOT decrease,
  and the plan MUST NOT choose peer state sync again; a resumed sync MUST NOT move its floor
  backward; and every height applied after a start MUST lie above the sync height that start
  carried. A node counts as peer synced once it applied a height after a start that chose to
  sync; the fixed-input suite requires exactly one such node.
- **I11 — Synced-set fidelity.** A converged sync MUST return an anchor the serving set actually
  produced, at or above the anchor it started from; the synced set's committed targets and every
  database's root MUST equal the serving set's at that anchor; the engine MUST NOT reject an
  answer served from the serving set; pruning to the anchor MUST leave its targets and roots
  unchanged; re-executing the serving set's later history on the synced set MUST reproduce the
  recorded targets and roots at every height; and reopening the set at the anchor MUST restore
  its targets and roots exactly, after which re-execution MUST reproduce them again.
- **I12 — Payload limits.** Every payload a real probe handed to the network in the probe target
  MUST fit `stateful::probe::max_payload_size` for the committee, and every payload a node's
  database resolver handed to the network in a cluster target MUST fit
  `stateful::db::p2p::max_payload_size` for the resolver's configuration. An application sizes
  its network from these limits, so a larger payload is one the network refuses.
- **I13 — Durability bracket across a restart.** In the Twins (for a correct identity restarted by
  a storage-fault plan), restart, database-adapter, state-sync, and rollback targets, at every
  start after the first that does not choose peer state sync, the node MUST resume at or above
  what was durable and at or below what was in flight. `Applied` is
  recorded before the database's durability barrier and before the acknowledgement, so it is in
  flight, not durable; genesis (height 0) is acknowledged through redelivery without being applied.
  `marshal_durable` is the higher of the previous start's recovered marshal processed height and,
  when the previous incarnation did not sync and was delivered strictly more than
  `W` (the run's acknowledgement window, `sizes::max_pending_acks`) distinct heights, its `(len - W)`-th delivered height; `min_durable` is
  the higher of `marshal_durable` and the previous start's sync height. The sync height is the
  stateful actor's own record, which it may persist before marshal syncs the matching
  acknowledgement (genesis when nothing was processed, or a completed peer sync), so it bounds
  the pair but not marshal alone. The higher of the start's sync height and marshal processed
  height MUST be at least `min_durable`, and the marshal processed height MUST be at least
  `marshal_durable`. The sync anchor is this start's sync height when the previous start chose
  peer state sync (a sync acknowledges the blocks its anchor covers without applying them). If
  the node was never delivered a block, the previous start carried no sync height or the genesis
  sync height 0, and this start has no sync anchor, the marshal processed height MUST be absent
  and the sync height at most 0, and there is no `max_inflight`. Otherwise `max_inflight` is the
  highest of the previous start's sync height, the sync anchor, every height applied before the
  start, and 0; the marshal processed height and the sync height MUST be at most `max_inflight`.
  The first delivery after the start MUST be at least `marshal_durable + 1`, or 0 when
  `marshal_durable` is absent, and at most `max_inflight + 1`, or 0 when there is no
  `max_inflight`.
- **I14 — Applied-state fold.** The keyed workload of `any` and `current` writes, at height `k`:
  the counter key with the counter's value plus the transition's bump; the height key of `k`
  with `k`; at height 1, every one of four account keys with a fixed opening balance, and above
  it, a transfer of an amount that depends on `k` from one account to another, both named by
  `k`; and one key of a pool of three, chosen by `k`, which the workload inserts with the value
  `k` and deletes in turn, so each pool key is inserted, deleted, and re-inserted with a new
  value. Every correct block applies the bump 1, so a node that applied height `h` MUST hold the
  counter key with `h`, every account with its balance after the transfers of `2..=h`, the four
  together with four opening balances, every pool key with the value of its last insert at or
  below `h` or absent if a delete followed it, the height key of every `k` in `1..=h` with `k`,
  and no height key of `h + 1..=m`, where `m` is the highest height the node applied before.
  Under the branch key it MUST also hold the branch key with the tag of the block it applied at
  `h`.
  The append-only workloads write, at height `k`, one value, `k` plus the bump, under a fresh
  key or as an append, and commit: a node of immutable or keyless standard that applied `h` MUST
  hold that value in the write at location `2k - 1` for every `k` in `1..=h` its log retains,
  and exactly `2h + 1` operations. A node of immutable or keyless compact that applied `h` MUST
  hold exactly `2h + 1` operations and, in `finalized`, the root the block it applied at `h`
  committed to. Under the branch key the write of `h` MUST carry the tag of
  the block applied at `h`; an older write carries the tag of a block the read-back does not
  name, so only its value is judged. Apart from the tag of the block at `h`, these closed forms
  are functions of `h` alone. A fold over a
  node's `finalized` calls is not the model: those calls skip the heights a peer sync brings in
  and repeat heights after a crash. The observable is the value the database's own reads return
  for each key or write, read by the correct application in `finalized` while the database holds
  exactly height `h`, and recorded with the height. On `any` and `current`, every application
  of a height reads the counter, the accounts, the pool, the height key of `h`, and the height
  keys of `h + 1..=m`. On immutable and keyless standard, every application of a height reads
  the write of `h`, proven against the database's root, and the log's size. On the compact
  adapters, every application of a height reads the log's size and the database's root, and
  no write: they keep no history. The first application after each start, and every application
  of a height that is a power of two, sweep: they read every height key, or every retained
  write, of `1..=h`, and the keyed adapters then prove what they read against the database's
  root. On `any` the sweep proves every operation from the inactivity floor to the tip and
  folds them into the state they leave, which MUST equal the closed form's whole state, no key
  more or less; on `current` it proves each key the closed form holds against the canonical
  root, and finds no proof for each key it does not hold. A read or a proof that fails, accounts
  whose total is not the opening total, a key or write the closed form holds that is absent or
  holds another value, a key it does not hold that is present, and a log of another size each
  violate I14, and so does a compact database whose root is not the one its block committed
  to. In the database-set target the same closed forms hold for every synced member, at every
  point §7.5 names, each read a sweep, with the absent keys running to the newest height the
  serving set applied; a compact member's root is held to the served one by I11, so its
  read-back judges the log's size alone. The canonical root authenticates the operation
  log but not the index that `get` searches, so a key the index lost or kept after a rewind
  leaves every root, and with it I2, unchanged. A state that every correct node holds
  identically wrong is invisible to I2; I14 checks it against the model.

  An I14 failure while I1 and I2 pass means every correct node holds the same wrong state, so the
  model or the system under test is wrong. It is reported as a candidate defect once it
  reproduces on a minimal input, its expected values are checked against the closed form for
  that height, and harness timing is ruled out. A read of the same key after a fresh reopen of
  the same partitions then classifies it: a fault the reopen clears is in the in-memory index, a
  fault it reproduces is in the stored state. Both classes are candidate defects. A mismatch
  traced to the harness, such as a read at a height the database does not hold, is fixed in the
  harness.

- **I15 — No decoded message dropped at a full ingress mailbox.** In the clogged database-adapter
  target (§7.7) and the multi-epoch target (§7.8), no correct node MUST drop a decoded message at a full ingress mailbox. Every
  ingress mailbox of the p2p codec's background receiver holds as many decoded messages as its
  network receiver reports through `capacity`, drops one that arrives when it is full, and counts
  it under a counter whose name ends with `ingress_decode_total`, with the status `Dropped`. The
  sum of the `Dropped` samples of the correct nodes MUST be 0 before each restart stops a node,
  for that node, and at the measurement point, for every correct node. At the measurement point
  at least one sample of that counter of a correct node MUST exist; a run without one fails as
  blind, because a renamed counter or a wrong node filter would hide every drop.

  Precondition. The production receiver drops by design when its consumer stalls, so I15 holds
  only where the run keeps two things: every consumer behind such a mailbox is responsive (it
  handles each message without waiting on the network, and nothing stalls it), and every arrival
  is quota-bound (every sender goes through the simulated network's quota, and every fault layer
  between the network and the receiver releases what it holds paced, at most half the mailbox's
  capacity at one instant). The target keeps both: the only such mailbox is each node's buffered
  broadcast engine's, every node is correct and sends about one block per view (even with early
  handoff and bounded optimistic lookahead), and under a forwarding policy (§11) at most one
  forwarded copy per peer per view, far below the mailbox's capacity, a clog releases what it
  holds paced and every receiver's capacity is at least two (4,096 or more from the network, 2
  under the drop-check controls), and a slow link or spell changes only the simulated network's
  links.

  Decision, 2026-12-13: added I15 for the clogged database-adapter target, with the precondition
  above, after a clogged run dropped decoded messages that a clog released in one poll.

- **I16 — Post-GST liveness.** In the restart, database-adapter, clogged database-adapter,
  state-sync and multi-epoch targets whenever the run is in `HealMode::Progress` (R8: the engine
  settings are liveness-safe, no clog or slow link persists past GST, and on a pruned run none is
  armed and at most one identity is prune-vulnerable), over all four nodes when `prune == None`,
  except that the state-sync target
  watches its joiner only when the joiner's sync finished before GST or its run holds it to a
  fixed tip (§7.4), and over the nodes
  that never crash when `prune == Some(_)` (the multi-epoch target with the target and window
  of §7.8), in each case without a storage fault victim R8 leaves out (an unpruned
  state-sync run whose victim so left out is a serving node beside a joiner still syncing at GST
  is in `HealMode::SafetyOnly`, §7.4), and in the rollback target
  on every run in `HealMode::Progress`, one with liveness-safe engine settings (all four nodes
  when `prune == None` or `!plan.crash`, and `P`, `O1`, `O2` when
  `prune == Some(_)` and `plan.crash`), and in the committee target on every run in
  `HealMode::Progress` (R8: one that does not both prune and restart, with liveness-safe engine
  settings) over its `n - f` correct identities, every eligible correct node MUST make fresh applied-state
  progress after Phase 1 completes (GST) within the target's timer-derived post-GST recovery
  window.
  - **Completed heal and fresh baselines.** At GST (zero nodes down, all scheduled restarts
    recorded, baseline full-mesh `LINK` intact, temporary clogs and slow links healed as R28
    states), the driver waits `longest_latency(&LINK)`
    (`LINK.latency + 14 * LINK.jitter`, 24 ms) for pre-GST in-flight messages to cross their links
    plus `PROCESSING_ALLOWANCE` (100 ms) for engines to apply any pre-GST finalizations. Both waits
    count inside the post-GST window. It then reads each watched node's `max_applied` from
    `EngineObservations`, which is recorded strictly inside `Application::finalized` after database
    batch application (never from marshal delivery or tip notifications).
  - **Fresh target.** Every watched node MUST advance to at least `max(global_max + 1, required)`
    where `global_max` is the highest post-heal baseline across watched nodes, and satisfy the
    target's `required_heights` count past `scripted_through` (or above its sync anchor for a late
    joiner).
  - **Timer-derived window and runtime margin.** The post-GST window is separate from Phase 1 and
    is computed in `liveness.rs` from the `stack.rs` timer constants, which are the defaults of
    the engine settings, then stretched by the run's window scale (R13, §11). The values below
    are those of the default settings:
    - rotating base (`term_length == 1`): `3 * (LEADER_TIMEOUT + CERTIFICATION_TIMEOUT + SKIP_TIMEOUT + FETCH_TIMEOUT + RESOLVER_TIMEOUT)` = 11.25 s;
    - stable base (`term_length > 1`): rotating base `+ 3 * TERM_STALL_TIMEOUT` = 20.25 s;
    - per-height allowance: `2 * (LEADER_TIMEOUT + CERTIFICATION_TIMEOUT)` = 1.5 s per required
      height;
    - rollback term-tail allowance: `term_length * (LEADER_TIMEOUT + TIMEOUT_RETRY)` = 0.5 s to
      2.0 s, covering nullification of any remaining target-term views when Phase 1 exits on its
      cap;
    - state-sync extra allowance: `6 * PROBE_RETRY + 24 * RESOLVER_TIMEOUT` = 15 s; stretched by
      the window scale, it is also how long after GST a joiner held to a fixed tip has to finish
      its sync and hold the state of the tip (§7.4).
    Unlike the Simplex unified GST model's 300 s floor (which covers multi-second slow links and
    partition recovery with longer timeouts), Glue runs a 10 ms / 1 ms full-mesh healthy network
    after GST with a 3 s maximum timer (`TERM_STALL_TIMEOUT`); deriving the window from those
    timers keeps recovery margins wide while keeping planted-stall and timeout bounds tight.
    Across local empty-corpus and wide-length replays (434 checked runs total), the largest
    observed simulated GST-to-target duration was 0.85 s on `restarts`, 0.83 s on `restarts_db`,
    1.04 s on `rollback_db`, and 1.54 s on `state_sync` (leaving at least a 12x margin below the
    corresponding 12.75 s to 50.25 s post-GST windows). The deterministic runtime deadline lies
    `DEADLINE_MARGIN` (60 s) past the end of the worst-case Phase 1 plus post-GST window so an
    I16 panic precedes any runtime timeout.
  - **Failure reporting and explicit unmeasured outcomes.** Missing the window panics with
    `I16 violated: glue: no progress after GST within <window>: phase=<name>;` followed by each
    watched node's `node<i>={baseline=.. target=.. current=..}` and the run's pipeline (and
    rollback) configuration. A heal at GST that leaves a node blind (R28) panics with
    `I16 violated: glue: blind after GST:` followed by the drain bound and the run's pipeline
    configuration. A joiner held to a fixed tip that does not finish its sync and hold the state
    of the tip in time (§7.4) panics with `I16 violated: glue: state-sync joiner did not finish
    its sync to a fixed tip within <bound>: tip=..` followed by whether the joiner's sync
    finished, the height it holds, its highest applied height, and the run's pipeline
    configuration. The panic is raised only after end-of-run safety checks (I9, I10, I13, I1-I3,
    I14, I15 where armed, and I17) complete, so any safety violation on a stalled run fails with its
    own invariant ID first. Passing runs record
    `LivenessOutcome::Checked { watched, target, elapsed, excluded }`, where `watched` counts the
    watched nodes and `excluded` names why a node that was waited for was not watched, if one was
    not. Runs excluded by contract (safety-only targets, runs R8 puts in `HealMode::SafetyOnly`,
    skipped runs, or no watched node) MUST record `LivenessOutcome::Skipped(reason)` on
    `RunReport` rather than claiming a liveness pass.

  - **Twins targets.** A Twins run whose prefix has a bound, whose handoff is not `Handoff::Vote`,
    and whose running engines (the correct nodes on their own settings and both compromised halves
    on the run's, §7.1) neither give a correct node `Handoff::Vote` nor hold an aggressive value,
    has no GST: its suffix starts after the script's last round (`scripted_through`). Every correct
    identity MUST apply `required_heights` distinct heights past `scripted_through` within
    `twins_post_prefix_window`, stretched by the window scale of the running engines (R13, §11).
    Before that stretch the window is derived from `stack.rs` timer constants: one scripted-round
    budget per round of the script (`rounds` brought into `1..=16`), `LEADER_TIMEOUT +
    CERTIFICATION_TIMEOUT + SKIP_TIMEOUT + FETCH_TIMEOUT` = 3.25 s for a single-view term and
    `TERM_STALL_TIMEOUT + LEADER_TIMEOUT + CERTIFICATION_TIMEOUT + FETCH_TIMEOUT` = 4.25 s for a
    longer one, plus twice the post-GST recovery window above for `term_length` and
    `required_heights`. The runtime deadline lies `DEADLINE_MARGIN` (60 s) past the stretched
    window, and 17.02 s more on a run with an armed storage fault plan, whose restart phase
    (§7.1, R13) comes before the window and is not stretched. A miss panics with `I16 violated:
    glue twins: no post-prefix progress within <window>: scripted_through=.. required=..`
    followed by each correct node's `node<i>={max_applied=..}` and the run's pipeline
    configuration, raised only after I1-I4 and I14 complete. A passing run
    records `LivenessOutcome::Checked { watched: 3, target: required_heights, elapsed, excluded:
    None }`; a run whose prefix has no bound, or whose handoff or a correct node's own handoff is
    `Handoff::Vote`, records `LivenessOutcome::Skipped(SafetyOnlyTarget)`; a run whose running
    engines hold an aggressive value records `Skipped(AggressiveKnobs)`; a run whose storage fault
    plan left its victim out (§7.1) records `Skipped(StorageFault)`; and a run with no selected
    Twins case records `Skipped(SkippedRun)`. Across 2,112 synthetic checked runs on the default
    engine settings (1,056 per marshal variant, every adapter, prefix 1 to 16, term length 1 to 4,
    every drawn lookahead, `Wait` and `Stage`, every `FaultArming` combination), every run reached
    its target and the largest simulated elapsed time was 0.10 of its window.

  I16 holds under the unified three-phase GST model for all-correct recovery runs: all four nodes
  on unpruned restart-based and state-sync runs and on unpruned or non-crashing rollback runs; the
  nodes that never crash on pruned restart-based and state-sync runs with at most one
  prune-vulnerable identity and on pruned crashing rollback runs; on the restart-based, state-sync
  and multi-epoch runs, all but a storage fault victim R8 leaves out. Twins runs whose prefix has
  no bound, whose handoff is `Handoff::Vote` or whose storage fault plan left its victim out,
  runs with persistent clogs or slow links, pruned runs with more than one prune-vulnerable
  identity or with clogs or slow links armed, and unpruned state-sync runs whose storage fault
  victim left out is a serving node beside a joiner still syncing at GST stay safety-only.

- **I17 — No forbidden processor event.** In the restart, database-adapter, clogged
  database-adapter, multi-epoch, rollback, state-sync, and committee targets, on every run, an
  engine MUST NOT emit a tracing event at any of the sites below. Every engine of these targets
  runs the correct application (and on the committee target the Byzantine identities run only the
  consensus disrupter with no block publisher), so every block a correct node processes was built
  by a correct node and each site is reachable only through a defect in the stack beneath it.
  A site is matched exactly
  on level, target (`commonware_glue::stateful::actor::processor`), and message; a prefix,
  substring, or field match is not a match.
  - `WARN` `application rejected block`: the correct application declines a candidate only when
    executing it yields a commitment other than the one the block carries, and every proposer runs
    the same deterministic execution over the same parent.
  - `WARN` `block execution is invalid`: the correct application raises no
    `ExecutionError::Invalid` itself, and the databases raise it only for a floor or location
    misuse (a regressed floor, a floor beyond the commit, a read below the inactivity floor, an
    out-of-bounds or out-of-order location), which correct execution over a correctly linked
    parent does not make.
  - `WARN` `processed state must match block commitments`: the correct application accepts a
    candidate only when its commitment matches, and the sync targets are derived from that
    commitment.
  - `WARN` `received non-contiguous ancestry`: the standard marshal fetches a parent by the digest
    its child commits to, and every correct block carries the height after its parent's.

  The run collects every `WARN` and `ERROR` event through a dispatcher scoped to the thread that
  runs the deterministic runtime, which polls every task there, and checks them at the
  measurement point after I15 (where armed) and before I9, I10, I13, I1-I3, and I14. A run that
  emitted a forbidden event panics with
  `I17 violated: forbidden tracing event [<level>] <target>: <message> (fields=<fields>)`. Other
  warnings of the stateful actor, such as `stopped mid-finalization` and
  `candidate processing failed`, are legal in correct runs and are not checked. The Twins and
  probe targets, whose faulty application or adversarial peers may cause these events, and the
  database-set target, which runs no processor, do not check I17.

  Decision, 2026-12-19: added I17 over the all-correct cluster targets with four forbidden
  processor sites, each calibrated by at least 60 s of fuzzing per target with no hit; a site
  that fires in a correct run leaves the list rather than being matched more loosely.

- **I18 — Every epoch entered.** In the multi-epoch target, on a run whose post-GST wait under
  `HealMode::Progress` did not stall, every correct node except one waited for without being
  watched (§7.8) and any storage-fault victim left out of I16 (R8) MUST have started the engine of
  every epoch `0..=boundaries` within 5 s of the wait's end, since a node can apply heights past a
  boundary before its orchestrator releases it. A run that fails it panics with `I18 violated: engine <index> never
  entered epoch <epoch>`.

- **I19 — Finalizations belong to their epoch.** In the multi-epoch target, when a node crosses
  the boundary of an epoch, every finalization its marshal serves for a height of that epoch MUST
  be of that epoch, MUST verify under the epoch's scheme, and MUST NOT verify under the scheme of
  an adjacent epoch. A height whose finalization marshal no longer serves (pruned, or finalized
  only through a descendant) is skipped. A run that fails it panics with `I19 violated: the
  marshal of <identity> serves a finalization ...`.

- **I20 — No correct identity blocked.** In the cluster targets this section's opening lists, a
  node MUST NOT block a correct identity: every `(blocker, blocked)` pair the network reports
  (`Oracle::blocked`) MUST name the Twins compromised identity, or on the committee target one of
  its Byzantine identities, as the blocked peer, so a run without one blocks nobody. A peer
  blocks another when it judges what that peer sent invalid,
  and a correct identity sends only what its correct stack produces. With `disconnect_on_block`
  off (R17) a block cuts no traffic, so a run with a wrongful block runs on and only this check
  sees it. It is checked with the end-of-run checks of every run, and on the whole-cluster
  torn-crash target also at the end of each crash phase, whose network the crash ends. A run
  that fails it panics with `I20 violated: identity<blocker> blocked the correct
  identity<blocked>`.

An invariant MUST NOT be disabled, weakened, or narrowed to make a configuration pass. A
configuration that cannot satisfy one is either a reportable defect or an exclusion recorded in §9;
no exclusion may be introduced in code.

## 9. Out of scope

- **Fuzzers for all components of the glue.** This feature covers the Stateful module only.
- **100% coverage.**
- **Unconditional liveness.** Twins runs whose prefix has no bound (`prefix == None`) or whose
  handoff is `Handoff::Vote` (an early vote under a Byzantine outgoing leader), runs whose clogs
  or slow links persist past GST, pruned runs
  with clogs or slow links armed or with more than one prune-vulnerable identity (`PruneControls`
  can legally prune blocks or QMDB operations a restarted or late-joining node needs), the one
  prune-vulnerable identity of a pruned run, the crashed leader `L` in a pruned crashing rollback
  run, a state-sync joiner still syncing at GST on a run that keeps the tip moving (§7.4), a
  storage fault victim left out of I16, a Twins run whose storage fault plan left its victim out
  (§7.1), an unpruned state-sync run whose victim so left is a serving node beside a joiner
  still syncing at GST (§7.4), and committee runs that both prune and restart (§7.10) remain
  excluded from I16 per R8;
  stalled runs there are healthy.
- **Contract-violating application faults.** Proposals whose commitments disagree with their
  merkleized result, and replays that disagree with the block replayed, are excluded by A3.
- **Restarting the compromised identity or a Byzantine identity.** Excluded by R12.
- **Requiring a rollback to stage, or requiring a crashed pruned leader to recover.** A run whose
  rollback did not stage is reported as vacuous and is not a failure on its own. When a rollback
  run prunes and crashes `L`, `L` is excluded from I16 while the surviving 3-node quorum (`P`,
  `O1`, `O2`) remains held to I16.
- **Delayed delivery in the rollback target.** The rollback partition drops. It never holds a
  message to deliver it at the rejoin: that would route by time rather than by the message's
  view (§11). The consensus rollback targets in `consensus/fuzz/experimental` cover held stale
  messages.
- **Torn writes at the rollback's leader.** The rollback target keeps an in-runtime abort for
  `L`'s crash, after which each reopened blob keeps or discards `L`'s unsynced writes whole and
  never tears one. The restart targets' runs with no storage fault plan crash the victim's own
  host instead (§7.2), which tears the victim's writes alone.
- **Peer state sync in the Twins, restart, database-adapter, and rollback targets.** Those nodes
  never attach a finalized floor; the state-sync target (R25) and the database-set target (R26)
  cover the sync path.
- **Marshal variants other than Standard `Deferred` and Coding `Marshaled`.** `Inline` is
  unsupported by Stateful. The restart, database-adapter, state-sync, rollback, and committee
  targets run the standard marshal only.
- **Multi-database sets under consensus.** Each cluster node manages a single database; the
  database-set target syncs, prunes, and reopens tuple sets with no consensus above them.
- **Pruning in the Twins targets.** The restart, database-adapter, state-sync, and rollback
  targets prune per R24.
- **Liveness of a late joiner.** When `prune == Some(_)`, a joiner whose sync or backfill
  stalls because its serving nodes pruned the operations or marshal blocks it needs is a healthy
  timeout: the joiner is waited for without being watched (`excluded: Some(PruneEnabled)`), or
  the run is safety-only (`LivenessOutcome::Skipped(PruneEnabled)`) when a serving node also
  restarts. When `prune == None`, the serving nodes are
  held to I16, and the late joiner when its sync finished before GST. A joiner still syncing at
  GST is held to I16 on a run that fixes the tip at GST (§7.4), so a stall of its sync there is
  detected; on a run that keeps the tip moving it is not, while its safety invariants are still
  checked. The database-set target's bounded convergence check (§7.5) continues to assert
  progress without consensus.
- **Real cryptography and non-deterministic runtimes.** Excluded by R9 and R14.
- **Modifying any file outside `glue/fuzz/`.** Excluded by R10.

## 10. End-to-end verification

The following sequence proves the feature works. Each step names the observable outcome an auditor
should confirm. `cargo fuzz` requires a nightly toolchain; set it as a directory override for
`glue/fuzz` rather than changing the repository's pinned default.

1. **Source tree is untouched.**
   `git status --porcelain glue/src consensus/src` prints nothing (I5, R10).

2. **The crate is registered.**
   `glue/fuzz` appears in the workspace members and in the CI fuzz matrix, and
   `cargo metadata --no-deps` lists `commonware-glue-fuzz`.

3. **The target is thin.**
   The target file contains only the libFuzzer entry point and a call into the library; reading
   the file confirms that no fuzzing logic or primitive is defined in it (R2).

4. **Everything compiles and lints clean.**
   `cargo check -p commonware-glue-fuzz --tests` succeeds and
   `cargo clippy -p commonware-glue-fuzz --tests` reports no warnings. `just lint` remains clean
   for the workspace.

5. **The regression suite passes.**
   `cargo nextest run -p commonware-glue-fuzz stateful::` runs every fixed-input scenario and
   reports all tests passing, exercising I1-I4, I6, I9-I11, I13, and I14 (R15; acceptance
   criterion 2). Every fixed input's report, without the read-back counts, is pinned: reading the
   state back must not change what any run measures.
   The state-sync scenarios include one that interrupts the joiner's sync and one that restarts
   the joiner after its sync completed; the database-set scenarios run every set shape against
   a static history, a moving tip, and peers that answer almost only from the divergent set, and
   keep the fuzzer-found input whose final served height went unannounced as a fixed regression
   case for the terminal-tip rule of §7.5. The rollback scenarios pin the empty input and three
   fixed inputs. Each of them stages its rollback and sees it superseded. The clogged
   database-adapter scenarios pin the empty input, which runs without faults, and seven faulted
   inputs:
   - six explicit plans, one for each adapter, whose clogs and spells all fall early in the run,
     healing at GST and persisting past it in turn;
   - one decoded input whose scaled clog plan holds messages.

   Each explicit plan runs with pruning, holds messages, slows links by class, installs spells,
   and restarts nodes. Each reads state back (I14), over the compact adapters their size and root
   alone. The plan over `any` also moves its oldest retained height. A run without plans
   measures exactly what the database-adapter target measures on the same input. Unit tests and
   controls verify that the tagged pipeline stream reaches every handoff decision and lookahead
   range, that `round_robin` and `Scripted` propagate optimistic lookahead into `Terms`, and that
   `CorrectApp::prepare` and `FaultyApp::prepare` return early handoffs while keeping faulty
   deviations inside A2 and A3.

   The extreme sweep runs every liveness-safe extreme of the knob registry, the smallest and the
   largest liveness-safe value of each time and view count and every liveness-safe forwarding and
   skip policy, on every node of an unpruned restart run, quiet and with one restart before GST:
   each run holds I16, checked over all four nodes, and its restart, if any, meets a node with
   state. It runs three corners where the knobs compound the same way: every time and view count
   at its smallest liveness-safe value, every one at its largest with skips disabled, which
   stretches the windows by the largest factor, and every one at its smallest with half the nodes
   taking liveness-safe timers of their own. With a 1 ms leader timeout, below one link's
   latency, filed as the leader timeout's first liveness-safe value, the quiet run of that extreme
   holds I16 without the fault and panics with `I16 violated` with it. Unit tests verify that
   every knob vector and per-node plan a run prints replays as itself through
   `GLUE_FUZZ_KNOB_OVERRIDE`, that a single knob replaces that knob alone, that a value outside
   the registry or a vector or plan not as it prints is rejected, and that the summary a failure
   prints names every knob of every node.

   The knobs pairwise set holds every pair of levels of two factors: each knob at its smallest and
   its largest liveness-safe value, or at each liveness-safe forwarding and skip policy; each size
   of the size plan but the sync engine's batches at its default and its smallest value; and the
   sync engine's fetch batch (16 or 1), apply batch (16 or 1) and outstanding requests (8 or 1).
   Every row runs the unpruned restart run quiet and with one restart before GST under its knobs and
   sizes, and the unpruned state-sync run under its knobs, sizes and sync settings; each factor
   alone at each of its levels runs the state-sync run. Every run holds I16, and every state-sync
   run's joiner syncs. Each size but the sync engine's batches alone at its smallest value runs the
   restart run as the extremes do. A unit test verifies that every row's knobs, sizes and sync
   settings reach the configurations the state-sync driver builds. With the planted leader timeout
   above, the quiet restart run of a row with the smallest leader timeout and a small size panics
   with `I16 violated`. Unit tests verify that under `GLUE_FUZZ_KNOB_OVERRIDE` every target of the
   seed registry stops at its start: a target that draws engine settings on a value it cannot parse,
   and each target that draws none (`stateful_probe`, `stateful_db_sync` and `transfers_invariants`)
   whatever the variable holds, the empty text included.

   The soak runs the restart cluster, unpruned, over `any`, immutable compact and keyless
   standard through three cycles, each cutting one node's links while the other three apply new
   heights, restoring them until every node applies new heights, then crashing and restarting
   another node until every node applies new heights again. Every link is then cut, and the soak
   waits until every node applied every height it was delivered and none recorded anything for a
   quiet period, so no engine is applying a height it has not recorded. I20 is checked, every
   engine stops, the end-of-run checks run, and every node's database is opened at its latest
   checkpoint outside its engine: the soak checks that its root is one a correct node
   applied (I2), that height no lower than the highest the node applied less `W`, since marshal
   hands out a height only while fewer than `W` acknowledgements are outstanding and the
   application acknowledges a height only once it is durable, and no higher than that highest,
   since no soak node peer syncs and every node settled before it stopped (I13), and its state the
   closed form of that height (I14). Each negative control first runs the same soak without its
   fault, which passes. With the root one node's reopened read-back checks against flipped by one
   byte, the soak fails I14 on that node; with one node's reopened database read as the
   checkpoint of the lowest height it applied, or with its highest application unrecorded, it
   fails I13 on that node.

   The clean, faulty, clean sequence runs the restart cluster, unpruned, over `any` without the
   branch key through three stages, each on a runtime of its own over the storage the stage
   before left: the first to height 8, the middle to a planted height four above the highest
   height of the first stage plus the acknowledgement window and two more heights, so every node
   made the planted height durable, and the last four heights past the middle stage's target.
   Every target follows from the first stage's highest height, so a clean and a faulty run share
   them. Every stage cuts every link, settles as the soak does and stops every engine. The last
   stage reopens every node's database before its engines start and again after they stop, and
   runs the end-of-run checks. The cross-stage check then compares, with a clean run of the same
   sequence, the roots the correct nodes applied at every height through the last stage's
   target, naming the first height that differs, the stage that first applied it and both roots,
   and each node's database as the last stage recovered it and as it left it: the height it
   reopened at, then the value of every key the keyed read-back reads at that height, naming the
   first key that differs, then its root. One failure names every divergence it found. The check
   fails as blind when either run did not apply a height it compares, when the last stage's
   target is not above both runs' middle stages, or when the runs reopened no database or
   different numbers of them. Two clean runs apply the same roots and stage heights and reopen
   the same databases. Its negative control rewrites, in the middle stage at the planted height
   on every node, one account with its own balance: the state is unchanged and every check of the
   run holds, and the cross-stage check fails.

6. **The fuzz targets build.**
   `cargo +nightly fuzz build --fuzz-dir glue/fuzz <target>` completes with no warnings and no
   errors for `stateful_cert_mock_twins`, `stateful_cert_mock_twins_coding`,
   `stateful_cert_mock_state_sync`, `stateful_cert_mock_restarts_db_clog`,
   `stateful_cert_mock_multi_epoch`, `stateful_cert_mock_torn_crash_db`, and `stateful_db_sync`
   (acceptance criterion 1). The coding target is built with only its own feature enabled, so the
   standard targets are confirmed not to pull in the erasure coding stack.

7. **Throughput clears the floor.**
   A short smoke run of each target in step 6, `cargo +nightly fuzz run --fuzz-dir glue/fuzz
   -s none <target> -- -max_total_time=8` over its own corpus, completes with no crash, hang, or
   out-of-memory, and libFuzzer's reported `exec/s` is above 10 (acceptance criterion 3, R13). If
   it is not, the run bounds in R13 are what move; the invariants are not.

   The floor is a throughput measurement and is taken with the sanitizer disabled; it says
   nothing about memory safety. A sanitized smoke run of each target, the same command without
   `-s none`, MUST also complete with no crash, hang, or out-of-memory, with no `exec/s`
   requirement: the exercised path is not free of unsafe code (the deterministic runtime's memory
   storage initializes buffers unsafely, and SHA-256 dispatches to SIMD intrinsics), so the
   address sanitizer keeps its value for campaigns and the smoke run keeps its findings. It costs
   the cluster targets roughly five times their throughput: on the reference machine the restart
   and state-sync targets run at 6-9 exec/s sanitized and at 30-40 exec/s without, and the
   database-set target at about 70 and 400. On macOS the `crc-fast` dependency builds a dynamic
   library whose sanitizer-coverage hooks cannot be resolved at link time without the sanitizer
   runtime; pass `RUSTFLAGS="-C link-arg=-Wl,-undefined,dynamic_lookup"` to the `-s none` build
   so they bind at load time.

8. **The checks are not vacuous.** A test can pass because nothing was wrong, or because nothing
   was checked. This step rules out the second case.

   Each run reports how many correct nodes were observed, how many heights were compared under I1,
   how many database-state comparisons were made under I2, how many verdict pairs were compared
   under I3, how many restarts were executed, and how many read-backs and keys were checked under
   I14 (`fold_checks`, `fold_keys`; the database-set target reports `read_backs`). Across the
   suite every one of these counts MUST be above zero. A run that stalled and measured nothing
   MUST be reported as unmeasured, with its reason, and never counted as passing; a cluster run
   and a database-set run with no I14 read-back is unmeasured too.

   As a negative control, an auditor perturbs the database root observed for one correct engine at
   one height, after Stateful's sync-target validation, and confirms the suite fails under I2 while
   I1 still passes. This demonstrates that the database-state check carries signal that the chain
   check does not without relying on an application-level divergence, which Stateful rejects
   earlier. `invariants.rs` MUST NOT be changed for this control: the defect is introduced at the
   observation boundary, not in the check.

   I14 has negative controls of its own, each a test-only fault that no fuzz input can reach.
   The shared workload, at one height and on every node, writes the counter one above its
   value, skips the height key, debits a transfer without crediting it, keeps a pool key it
   should delete, skips a pool key's re-insert, or writes an append-only value one above the
   correct one: every correct node then holds the same wrong state, so I1 and I2 pass and I14
   fails, with the accounts' total for the transfer, in a cluster target and in the
   database-set target, where the serving and synced sets agree and I11 passes too. At the
   observation boundary, after the database answered, the value one engine reads at one height
   is perturbed, or the root its proofs, or a compact adapter's committed root, are checked
   against has one byte flipped: I14 fails, I1 and I2 pass, and `invariants.rs` is unchanged.

   The branch key has an ancestry control: on an unpruned restart run under the branch key, the
   first engine to execute height 2 builds and processes every block at that height as a sibling
   on the same parent in the next view would, and takes the result as the block's, as an engine
   that reused a build of a losing sibling does. Its state departs from the block's commitment,
   and Stateful's own check of the finalized block's reconstruction stops the run. The same plant
   without the branch key leaves the block's own state, and the run passes: a build on a losing
   sibling is then visible to no check but Stateful's ancestry check. That ancestry check is
   production code, which the harness does not change, so it stays in place: the plant does not
   bypass it but hands the engine the state a reused sibling build leaves, which is all its
   absence would let through.

   Every other runtime invariant has a live control as well: a test-only fault, planted for one
   test and removed when the test ends, also on unwind, in what one engine reports or records on
   a fixed input whose unplanted run passes. The run then fails under the planted invariant with
   its own message, so no check that runs before it fired:
   - I1: one engine records a delivered block whose parent link is broken; only its recorded
     copy changes, the block it delivered does not. Unit tests of the check also give a node's
     first block an embedded consensus parent other than genesis, and give the first block of a
     resumed sync a parent or an embedded consensus parent other than the block the other nodes
     delivered below it.
   - I2: one engine reports a root with one bit flipped after applying a height.
   - I3: one engine records rejecting a block it accepted.
   - I9: one engine reports retaining operations only from above its prune floor.
   - I10: a resumed sync is recorded with its floor moved back to the first view of its epoch,
     and the first start after a completed sync is recorded choosing to sync again.
   - I11: the synced set's roots read after convergence have one bit flipped, for every set
     shape.
   - I13: a restarted engine reports a marshal processed height it lost, or one above every
     height it applied.
   - I15: every held receiver reports a capacity of 2, and a clog's release frees everything
     it holds in one poll; the same run with the release paced passes at that capacity.
   - I16: one eligible node is isolated at GST by removing all of its links right at the heal
     barrier; on unpruned restart, state-sync, and rollback runs the driver panics with
     `I16 violated`, and when a workload fault (I14) is planted on the same stalled unpruned
     restart run, `I14 violated` fires before `I16 violated`. On the state-sync target, the
     isolated node is a joiner whose sync finished before GST; `JOINER_SYNCING_AT_GST`
     (`state_sync.rs`), whose joiner is still syncing at GST, runs without panicking and records
     `excluded=sync-in-progress`. A joiner cut off from every other node from before its start
     until the heal barrier has read its baselines is still syncing at GST: under a fixed tip it
     finishes its sync and the run checks I16 over all four nodes. Cut off for the whole run, the
     same run passes under a moving tip, the joiner waited for and not watched, and panics with
     `I16 violated: glue: state-sync joiner did not finish its sync to a fixed tip` under a fixed
     tip. A joiner whose peer sync starts with every link up is still syncing at GST, with no
     database fetch request made: uncut, the run checks I16 over all four nodes under a fixed tip;
     cut off from every other node for the rest of the run once the heal barrier has read its
     baselines and it has made one, the same run passes under a moving tip, recording
     `excluded=sync-in-progress`, and panics with the same message under a fixed tip.
     On a pruned restart run whose restarts take down one identity,
     on a pruned state-sync run that restarts no serving node, and on a pruned multi-epoch run
     with one restart, isolating the prune-vulnerable identity at GST passes with
     `LivenessOutcome::Checked { excluded: Some(PruneEnabled), .. }` while isolating a node that
     never crashes panics with `I16 violated`. On a pruned restart run that restarts two
     identities, on a pruned state-sync run that also restarts a serving node, and on a clogged
     run whose clogs and slow links persist past GST, the run passes without panicking and reports
     `LivenessOutcome::Skipped`. A clogged run and a multi-epoch run whose slow links and a
     clog on one node, lasting longer than the post-GST window, heal at GST check I16 with no
     node excluded, give every ordered pair the baseline link exactly once after GST
     (`slow::check_log_healed`), and panic with `I16 violated` when a node is isolated after the
     heal. Safety-only restart runs, with restarts of two nodes and a persistent plan whose one
     clog ends before GST, end their post-GST wait only once each restarted node applied a height
     above its baseline at GST or at `SAFETY_TAIL_WINDOW`, also with the last victim isolated at
     GST, pass and replay identically; the waiter test in `liveness.rs` checks the wait and its
     bound in isolation. The database-adapter target shares `restarts::execute` and is covered by both
     the restart control and live equivalence tests. On a pruned crashing rollback run, isolating
     the crashed leader `L` at GST still passes with `LivenessOutcome::Checked { watched: 3, .. }`,
     `L` waited for but not watched, while isolating `P` panics with `I16 violated`. On the standard
     and coding Twins targets, a checked run (bounded prefix, `Wait` or `Stage`) whose correct nodes
     cannot reach their post-prefix height count panics with
     `I16 violated: glue twins: no post-prefix progress`; with a workload fault (I14) planted on the
     same stalled run, `I14 violated` fires first; and with the same unreachable count, a run
     without a bound and a `Vote` run pass and record `LivenessOutcome::Skipped(SafetyOnlyTarget)`.
     On an unpruned whole-cluster torn-crash run, isolating one node at GST panics with
     `I16 violated`, and with a workload fault (I14) planted on the same run, `I14 violated` fires
     first.
   - I17: the correct application declines the first candidate it processes, whose commitment
     matches, on restart, state-sync, and rollback runs; on a restart run it executes that
     candidate with its bump one above the correct one and hands it on as accepted, so the
     processor finds its state off the block's sync targets. Each run panics with
     `I17 violated` naming the processor site the fault reaches.
   - I20: one correct identity blocks another through its network control once the network
     starts; a restart run panics with `I20 violated`. On the standard and coding Twins targets,
     a correct identity's block of the compromised identity passes, and its block of another
     correct identity panics with `I20 violated`.
   - I7, I8, I12: the probe records a finalization floor one view above the one it sampled,
     leaves the first block it places unrecorded, or records the first message it takes as
     blocked as well; the probe and the database resolver each measure one payload one byte over
     its limit.

Passing steps 1-7, plus the negative control in step 8, constitutes acceptance of this
specification.

## 11. Construction rules (normative)

The rules in this section are normative. The components and mechanisms they name describe the
reference implementation and may change without amending this document.

- **Correct application.** It MUST be a pure function of the context, ancestry and batches it is
  given, with all mutable state carried in those batches, so that clones invoked concurrently
  agree. It MUST commit to its execution result in the block it proposes (in both `propose` and
  `prepare`) and MUST reject a block whose committed state disagrees with the result of executing
  it. Its `prepare` decision MUST be a deterministic `Handoff<()>` value fixed for the run and
  shared across all correct nodes (P1, R29), except a node the engine settings give its own. R5's
  agreement property then holds by construction of the harness, which is what makes a violation of
  I3 a glue defect rather than a harness defect. While a state-sync run holds a joiner to a fixed
  tip (§7.4), its `propose`, and so its `prepare`, decline every proposal, also one begun before the
  pause started; what it builds otherwise and how it judges a block do not change, so every correct
  node stays configured alike (P1).
- **Faulty application.** Its fault decisions MUST derive solely from the run's input tape, never
  from wall-clock time, task scheduling order, addresses, or iteration order over an unordered
  collection. Its `prepare` MUST reuse its `propose` under the run's handoff decision so every
  prepared block stays within A2 and A3. It MUST be confined to the secondary half; sharing an
  instance or a fault schedule with any other engine is a defect under P3.
- **Channel splitting.** Every channel carrying view-addressable traffic MUST be split, and the
  split MUST derive the view from the message itself rather than from ambient state, so that
  routing a message never depends on when it is routed. Channels whose traffic carries no
  determinable view MUST follow the single stated rule required by A1.
- **Clogs and slow links.** They change delivery by time, never by view, and only in the clogged
  database-adapter target and the multi-epoch target. Their hooks sit in the network and channel construction every target
  shares, and do nothing unless that target armed a plan on the run's thread. In a build without
  its feature, they are not compiled at all. A clog holds messages at the receivers and leaves
  the links as they are. A slow link replaces the link the harness installs. Neither changes a
  message or its recipients.
- **Rollback partition.** The rollback partition is not a split. It filters what `L` sends on
  every view-addressable channel and, when the plan confines `P`, `P`'s notarize and finalize
  votes. It narrows the recipients of such a message whose view lies in the target term, and
  takes that view from the message itself. Every other message, including every message whose
  view cannot be determined, goes where the engine addressed it. The partition never adds a
  recipient.
- **Restarts.** A restart MUST retain the node's storage and MUST reuse the identity's key and
  channel registrations. The restart schedule MUST come from the input tape, and the harness MUST
  enforce R12's bound of one correct identity down at a time rather than relying on the schedule to
  respect it. In the rollback target the leader's restart is the run's only one, and the
  harness asserts that no identity was restarted before it.
- **Storage faults.** A storage fault plan MUST come from the input tape and MUST hit the storage
  of one identity only, matched by its partition prefix. Every failure it injects that reaches the
  victim's code MUST stop the victim's engine through a panic of one of its tasks; a failure the
  victim survives, a panic of any task outside the victim, a victim panic before any delivered
  failure or flip, a victim panic outside a poll that received a failure whose message neither
  carries a delivered failure's exact error, nor, after a flip, holds a corruption error or equals
  a fixed stop message that drops one, nor, once a panic of its incarnation was accepted, equals a
  fixed stop message of a task that joins a victim task that panicked, and an end of any other
  engine fail the run, because a storage failure is fatal and never a miss. A bit flip lands only
  between a crash and a restart: in a non-final page of a closed blob of more than one page,
  outside the metadata stores and marshal's finalized-block archive, or in both copies of a
  metadata store whose copies both hold at least a version and a checksum (§7.2). It is beyond the
  durability contract of `runtime::Blob` and tests only error propagation and cluster isolation:
  a truncation of the section at the flipped page, which recovery of marshal's archives can
  make, is no defect. After a flip in the voter
  journal, the journal's replay MUST fail, or return the records it held before the flip in their
  order, with every other section unchanged and the flipped section a prefix of what it held; the
  victim stays down for the rest of the run. A plan that fails a restart MUST crash the faulty
  incarnation at the end of its 1 s window, stopped or not; the read-back of the voter journal
  after that crash MUST fail, and the victim then stays down for the rest of the run, or keep the
  records the journal held before the faulty incarnation, with only appended records and pruned
  oldest sections differing; the clean incarnation after it excuses no panic. The storage wrapper
  sits in every target's engine stack and does nothing unless the run armed a plan on its thread.
- **Whole-runtime crashes.** In the whole-cluster torn-crash target the runtime crash replaces
  R12's bound of one identity down at a time. A crash plan MUST be armed before its runtime's
  engines start, and no context, task handle, channel, or waker of a crashed runtime may reach the
  next one: only plain data crosses a crash. Every node's observations record each crash as a stop
  and a restart.
- **Engine settings.** Every cluster target MUST draw its engine settings from its tape alone,
  through streams tagged `GLUE_KNOBS_TAG` (0x5e) and `GLUE_HETERO_TAG` (0x5f), distinct from every
  other stream, so no target's structured input or prefix changes, except that when the replay
  variable `GLUE_FUZZ_KNOB_OVERRIDE` is set its replacements (a printed knob vector, a printed
  per-node plan, or single knobs) then apply to the drawn settings; unset, it changes nothing, and
  a value it cannot parse stops the run. A target of the crate that draws no engine settings
  (`stateful_probe`, `stateful_db_sync`, `transfers_invariants`) stops at its start when the
  variable is set, to any text, with a message naming the variable and the target.
  An empty tape draws the defaults, the stack constants.
  The settings fix eleven knobs of every engine: the leader timeout,
  the certification timeout as a gap above it, the timeout retry, the skip timeout as a margin
  above the larger of the certification timeout and the timeout retry, the Simplex fetch timeout
  and fetch retry delay, the resolver timeout and retry of marshal and the database resolver, the
  view retention of Simplex and marshal, the forwarding policy, and the skip policy with
  historical-vote tracking. Each knob holds its default, a liveness-safe value or an aggressive
  value of a fixed row, and every combination MUST keep the engine's timeout rules: the
  certification timeout above the leader timeout, the skip timeout above the certification timeout
  and the timeout retry, and a non-zero retention. A run keeps every knob at its default in four
  inputs of eight, takes one to three liveness-safe values in three, and an aggressive value in
  one. A per-node plan, homogeneous in four inputs of eight, liveness-safe in three and aggressive
  in one, then gives the correct nodes its pattern picks (one node, half the nodes, every node,
  or nodes 1 and 2, the round-robin leaders of the first two terms of epoch 0) their own
  lookahead, timers, retention, forwarding policy or handoff decision. Each node's term stall
  timeout is at least three of its certification timeouts. A run is liveness-safe when no knob
  and no node's own value is aggressive. Its window scale is the largest, over its nodes, of the
  ratios of a node's recovery cycle (the cycle of the rotating I16 base), per-height timers,
  resolver round and fetch round to those of the defaults, at least 150 % when the node disables
  skips, rounded up to a whole percent and at most 209 %. The Twins round budget at a term length
  of one, the rollback term tail, the state-sync allowance for resolver timeouts, the committee
  target's allowance per Byzantine-led term and the epoch-transition allowance, the last two of
  which count the timeout retry, are not among these ratios, and can grow faster than the scale
  under some liveness-safe settings. On a Twins target its nodes are
  those the engines run: both halves of the compromised identity run the run's settings (§7.1). On
  the committee target its nodes are the correct identities by their position from identity `f`
  (§7.10). A restarted node keeps its settings. The draw is the same in every build; a test pins a run's
  settings only through an explicit test-only override.
- **Observation.** The oracle MUST record what each engine actually delivered and applied, taken
  from the engine's own reporting path, and MUST NOT infer agreement from harness-side bookkeeping
  about what should have been delivered. Records MUST be keyed by engine.
- **Failure reporting.** A violated invariant MUST panic with a message naming the invariant, the
  engines involved, and the height at which they diverged, and the harness MUST print the
  reproducing input bytes before the process aborts, and on a cluster target every node's
  resolved engine settings: each knob's value, the lookahead and the handoff decision.
