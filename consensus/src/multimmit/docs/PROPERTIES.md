# Multimmit properties and evidence

Two honest replicas of the same log can deliver blocks at different times. Within the fault
bound, they must agree on the block at every index both have reached.
[Agreement across replicas](#agreement-across-replicas) connects that guarantee to leader
finality, proof recovery, and ordered delivery.

The [specification crosswalk](#specification-crosswalk) maps the [Multimmit paper] to the
[properties](#properties) and their tests. The [state machine] describes the transitions and
defines the [terminology].

## Assumptions and evidence

Progress requires at most `f` faulty, crashed, or unavailable participants in total. After
global stabilization, correct participants must be able to exchange messages within the
network delay bound. The runtime and storage must keep making progress. Every correct
validator must eventually verify and take custody of each correct producer's block.

With `ProposalPolicy::TipAnchored`, placing the proposed path in the same sweep also
requires at least `3f + 1` votes in the finalizing pool to support the contiguous path from
the parent tip. Otherwise [placement can wait for another view][Proposal].

Tests exercise particular inputs and schedules. Fuzz targets vary the inputs and let a
failure be replayed. Neither proves the general protocol claim. Some checks require reading
the types and ownership paths, such as which task can write a store. The runtime,
application, and network supply the environmental assumptions.

## Deviations from the specification

### Availability and proposal paths

In Section 4.1 the paper measures the pipeline from the highest certified height below a
candidate. A validator here votes only above its current certified anchor. It requires a
contiguous path and application custody. If a certificate arrives first, the validator can
skip the vote. The block can still be placed, but the producer may miss a receipt.

`ProposalPolicy::Endorsed` follows Section 4.2. It starts from the highest held certificate
above the parent tip, if any, and appends a contiguous DA-voted path of at most `d` blocks.
`ProposalPolicy::TipAnchored` omits the certificate if the leader can reach the same block
from the parent tip within `d`. Validation accepts either form. A validator that missed a DA
vote below its anchor can fall short on the longer path. See [Proposal] and [P-PIPE-1].

### Finality and delivery

- **Settled tips.** The paper counts all votes beyond the finalized tip in `beta`. The
  implementation counts the most support for any one child. Competing branches cannot
  combine their support. [Leader finality] gives the argument for [P-TIPS-1].
- **Late votes.** The set `S` in Section 4.2 is unbounded. Here an unfinished pool retires
  with its view. A vote sent before stabilization can arrive too late for local finality.
  A covering L-QC can still advance the node within the fault bound. See [P-RET-1] and
  [P-LEAD-1].
- **Extension threshold.** The implementation keeps the Section 4 threshold of `n - f`.
  This is exact at `n = 5f + 1`. Theorem 5 permits a lower threshold for some larger
  committees.
- **Portable proofs.** A node can finalize a leader block from `n - f` votes before it
  assembles an L-QC. Marshal waits for a durable L-QC, connected history, and the blocks.
  Another node can recover the order from those proofs. See [P-MATTACH-1] and [P-MSYNC-1].
- **Certificate IDs.** Leader blocks name their parent V-QC by its artifact ID. The ID binds
  the certificate kind and its canonical encoding. See [P-ADM-1].

### Optional mechanisms

Each view has one scheduled leader. Timeout and nullification handle a missing proposal.
The implementation omits backup proposals and reputation-based ordering. Marshal visits
chains in a fixed order within each pass.

The FN-DSA and ML-DSA suites use one key per participant with a namespace per signed message
kind. Certificates and bundles list individual signatures in signer order. Verification can
process batches of artifacts. The network sends complete votes and certificates without a
separate advertisement and retrieval step.

### Payments and committee changes

A chain with zero proposal depth and zero extension bound is a payment chain when payments
are enabled. Its producer can assemble a receipt from `n - f` identifiable votes. A closing
quorum reports the payment history. The successor selects one ending. New payments wait for
adoption and a local L-QC from the current epoch. The first payment parent commits to the
selected cut. The application checks references, executes accounts, and transfers state.

For ordinary chains, the implementation interprets Section 7.6 across key rotation as
preserving the original block and each returning validator's earlier choices. A new DA vote
binds the current epoch and slot to the original header. Only current-committee evidence
can establish a new anchor. Carried blocks need a current DA certificate to enter proposals.
The compact paths of payload digests reconstruct only native headers. See [P-CARRY-1].

## Properties

Follow a property to its [evidence](#evidence-index). The [specification crosswalk](#specification-crosswalk)
uses the same identifiers.

| Property | Guarantee |
| --- | --- |
| [P-CONS-1] | Honest replicas finalize compatible leader histories and deliver compatible log prefixes. |
| [P-LEAD-1] | A retained pool of `n - f` votes for one leader block establishes local finality. |
| [P-TIPS-1] | The core counts support on each branch separately. |
| [P-COMMIT-1] | A leader authenticates the safe positions inherited from its parent. |
| [P-VIEW-1] | A validator can vote or sign a novote in a view. Nullification has a separate signing slot. |
| [P-VQC-1] | A V-QC accounts for `n - f` through `n` distinct participants and designates one leader block with at least `2f + 1` votes. |
| [P-SIGN-1] | At most one signed subject per slot can leave a validator, even across restarts. |
| [P-ACCT-1] | Only authenticated conflicting claims can implicate a participant. |
| [P-ADM-1] | Malformed inputs cannot acquire signing authority, displace a valid copy permanently, or implicate a relay. |
| [P-OBS-1] | The core chooses among competing messages by observation order. |
| [P-OWNER-1] | The synchronous core decides which changes become durable. |
| [P-ASYNC-1] | A completion can consume only the reservation that requested it. |
| [P-EXP-1] | A local signature can be used privately before the covering journal acknowledgement. Publication waits for it. |
| [P-PUB-1] | A durable publication keeps its effect ID across attempts and restarts. |
| [P-REP-1] | Restoring a durable prefix reproduces the protocol state at that prefix. |
| [P-SNAP-1] | A checkpoint replaces only acknowledged events. |
| [P-STOP-1] | A failure panics with its cause, and a joined engine holds no key material or storage. |
| [P-BND-1] | Validated limits bound queues, retained objects, jobs, publications per turn, and the journal suffix. |
| [P-RET-1] | Retiring a view preserves all live dependencies. |
| [P-RES-1] | A covering L-QC can restore agreement without fetching the entire producer history. |
| [P-AUTO-1] | The application verifies producer payloads. Consensus verifies protocol proofs. |
| [P-CUST-1] | The engine rechecks every payload still needed for recovered signing or publication. |
| [P-PIPE-1] | Producers sign headers in height order. Validators DA-vote on a contiguous path from the certified anchor. |
| [P-DA-1] | Each validator chooses at most one header per chain height. |
| [P-LIVE-1] | One stalled producer cannot exhaust another chain's DA signing capacity. |
| [P-BOUND-1] | Consensus reports agreement facts without owning the application log. |
| [P-MATTACH-1] | Activity can help Marshal fetch data before a portable proof authorizes delivery. |
| [P-MSTORE-1] | One Marshal task owns all store mutations. A failed mutation stops the service. |
| [P-MRES-1] | Every response must match the requested key and the protocol limits. |
| [P-MSYNC-1] | Every node derives the same order from connected records and the final sweep of the target L-QC. |
| [P-MDEL-1] | A restart can repeat work after the last durable acknowledgement, but cannot skip an output. |
| [P-MBOUND-1] | The delivery window and outstanding fetches stay bounded as the distance to the target grows. |
| [P-CLOSE-1] | A closing L-QC fixes a candidate log relative to the frozen prefix. |
| [P-OPEN-1] | Only an L-QC from the successor selects the exact closing proof. |
| [P-CARRY-1] | A carried block keeps its original identity across a change of committee or producer slot. |

## Evidence index

Each entry explains where the guarantee comes from. Focused tests isolate a rule. Integration
tests exercise it across components or nodes. The paths are relative to `commonware-consensus`.
A test group can add a suffix to the name printed by the test runner.

### Agreement across replicas

The view and finality rules link each leader to an exact parent V-QC. Reports for the same
finality evidence must agree. Marshal checks the L-QC and history commitments and extends the
ordered prefix. Consensus stores the finality facts and parent IDs. Marshal persists the proofs,
records, and acknowledged position.

**Focused tests**

- `multimmit::twins::randomized::reporter_oracle_rejects_conflicting_finality`
- `multimmit::twins::randomized::reporter_oracle_rejects_cross_height_forks`
- `multimmit::twins::randomized::reporter_oracle_rejects_cross_view_leader_forks`
- `multimmit::twins::randomized::reporter_oracle_rejects_conflicting_exact_evidence`
- `multimmit::order::fuzz::tests::expansion_matches_explicit_order_across_resumed_cuts`

**Integration tests**

- `multimmit::twins::randomized::randomized_twins_smoke`
- `multimmit::marshal::tests::scenarios::a_node_delivers_its_staged_blocks_in_proven_order`

### Local leader finality

The core keeps the first valid vote from each signer in observation order. A growing pool can
advance a finalized tip without retracting an earlier choice. The journal records the finalized
floor. Assembly can produce an L-QC later.

**Focused tests**

- `multimmit::machine::tests::finality::pool_finality_precedes_lqc_assembly_and_grows_monotonically`

**Integration tests**

- `multimmit::marshal::tests::faulty::tests::a_vote_shown_only_in_v_qcs_stops_no_finality`
- `multimmit::tests::finality_keeps_pace_with_production`
- `multimmit::twins::scripted::twin_halves_equivocate_without_extra_weight`
- `multimmit::twins::scripted::well_disseminated_block_survives_byzantine_leader_censorship`

### Safe and finalized tips

The tip algebra takes the `(f + 1)`-th highest position among all designated votes in a V-QC and
follows extensions with `2f + 1` supporters. Finality uses rank `3f + 1`. Only a position that
reaches the proposed tip can carry a further extension, with `n - f` supporters. The core
records the finalized floor. [Leader finality] explains why a split among competing children can
settle a tip.

**Focused tests**

- `multimmit::algebra::tests::safe_tips_use_every_designated_vote_in_a_larger_vqc`
- `multimmit::algebra::tests::final_tips_match_materialized_reference`
- `multimmit::algebra::tests::cross_certificate_safe_and_final_tips_match_reference`
- `multimmit::algebra::tests::cross_certificate_safe_tips_match_reference_across_designated_tallies`
- `multimmit::algebra::fuzz::tests::attributed_histories_match_reference`

**Integration tests**

- `multimmit::twins::scripted::twin_halves_equivocate_without_extra_weight`
- `multimmit::twins::randomized::randomized_twins_smoke`

### Tip history

The view logic checks the history commitment before voting directly. Each new tip record binds
the previous commitment, the safe tips, and the proposed heights. The leader signs the
commitment as part of its block. A closing proposal carries the frozen record.

**Focused tests**

- `multimmit::types::history::tests::commitment_is_domain_separated`
- `multimmit::machine::tests::proposal::proposal_accepts_exact_tip_history_and_rejects_an_incorrect_commitment`

**Integration tests**

- `multimmit::tests::validator_beyond_retention_resumes_from_covering_lqc_before_new_epoch_bootstrap`

### Votes and timeouts

Before voting directly, a validator checks the proposal's exact parent and every intervening
nullification, even when it holds a higher V-QC. A V-QC for the current view also lets a
validator vote on the strength of the designation quorum. See [Direct vote].

The core journals the vote or novote and any nullify share. A timeout without an eligible
proposal reserves a novote and a nullify share together. A validator that voted can still
nullify after `2f + 1` distinct participants oppose that vote. A V-QC or nullification lets
the validator leave the view.

**Focused tests**

- `multimmit::machine::view::slot::tests::slot_transition_table_is_exhaustive`

**Integration tests**

- `multimmit::actors::voter::tests::resolver::skipped_view_nullification_resolves_from_a_peer_node`
- `multimmit::machine::tests::proposal::a_proposal_after_retention_recovers_the_exact_lost_parent`
- `multimmit::tests::all_validators_recover_durable_timeout_batch_before_certificate`
- `multimmit::tests::resolver_recovers_exact_view_proof_after_rearmed_restart`
- `multimmit::actors::voter::tests::timeout::inactivity_timeout_requires_a_recent_quorum_of_transport_peers`
- `multimmit::actors::voter::tests::timeout::inactivity_timeout_never_skips_the_local_leader`

### View certificates

The tally separates votes for the designated proposal, votes for other proposals, and novotes.
It preserves each complete signed ballot. Votes for other proposals must match the phase, but
only designated votes contribute payment reports. The core records the first V-QC it forwards
for that view. A proposal must include its chosen parent if that exact broadcast has expired or
covered a different certificate.

A node that holds a later exit but not its own enters the view of the furthest one once it voted or
timed out in its view, and leaves that view like any other. It never signs in a view it skipped or
before it entered, and does not vote or propose across views it cannot prove nullified. The result
of a repair is durable. See [Catching up from a later exit].

**Focused tests**

- `multimmit::machine::nullified::tests::one_open_gap_loses_no_proof`
- `multimmit::machine::tests::stranded::a_node_never_loses_what_it_proved`
- `multimmit::machine::tests::stranded::a_node_never_loses_what_it_proved_over_many_gaps`
- `multimmit::machine::tests::stranded::a_node_skips_to_the_furthest_vqc_and_votes_for_it`
- `multimmit::machine::tests::stranded::later_exits_between_the_steps_of_a_skip_do_not_exhaust_the_duties`
- `multimmit::machine::tests::stranded::a_skip_into_a_closing_view_fences_da_votes_before_the_closing_vote`
- `multimmit::epoch::tests::handoff::a_conflicting_vote_does_not_require_the_losing_candidate`
- `multimmit::machine::tests::crypto::inbound_larger_vqc_decodes_verifies_admits_and_uses_every_vote_for_tips`
- `multimmit::machine::tests::view::local_vqc_emits_quorum_then_grows_to_the_full_sticky_transcript`
- `multimmit::machine::tests::proposal::proposal_accepts_exact_lower_parent_with_complete_gap`
- `multimmit::machine::tests::floors::a_node_votes_on_the_anchor_an_lqc_proves`
- `multimmit::machine::tests::durability::replay_requires_the_views_first_vqc_forwarding_before_a_current_lqc_floor`
- `multimmit::actors::voter::egress::tests::previously_broadcast_parent_is_omitted_from_proposal`
- `multimmit::actors::voter::egress::tests::updated_broadcast_parent_is_attached_to_proposal`

**Integration tests**

- `multimmit::actors::voter::tests::recovery::attached_observer_matches_the_synchronous_core`
- `multimmit::actors::voter::tests::recovery::updated_broadcast_parent_is_attached_to_a_live_proposal`
- `multimmit::actors::voter::tests::recovery::exact_broadcast_parent_is_attached_to_a_live_proposal`
- `multimmit::actors::voter::tests::recovery::exact_broadcast_parent_is_reattached_after_a_gap`

### Signing choices across crashes

Signing slots cover leader proposals, the vote or novote in each view, and producer headers and
DA choices at each chain height. Private signing can overlap journal I/O. Both the reservation
and the signed event must be durable before publication. Recovery restores the durable prefix.

**Focused tests**

- `multimmit::machine::tests::view::timeout_choice_recovers_at_each_durable_crash_prefix`

**Integration tests**

- `multimmit::tests::all_validators_recover_durable_timeout_batch_before_certificate`

### Equivocation

The accountability index compares producer headers, leader blocks, votes, novotes, and DA
shares. The voter quarantines the signer. Relaying a claim, timing out, omitting a message, or
rejecting a payload cannot supply either half of the proof. This assumes correct key
registration. Evidence comes from verified artifacts and certificate transcripts. The bounded
index is volatile.

**Focused tests**

- `multimmit::scheme::tests::signing::ordinary_signatures_are_role_and_domain_bound_for_both_variants`
- `multimmit::scheme::tests::subjects::every_subject_kind_signs_under_its_own_namespace`
- `multimmit::machine::tests::stranded::an_exit_from_beyond_the_horizon_still_proves_equivocation`
- `multimmit::machine::tests::crypto::objective_equivocation_is_attributed_for_fn_dsa_512`
- `multimmit::machine::tests::crypto::objective_equivocation_is_attributed_for_fn_dsa_1024`
- `multimmit::machine::tests::crypto::objective_equivocation_is_attributed_for_ml_dsa_65`
- `multimmit::machine::tests::crypto::real_crypto_effects_execute_for_fn_dsa_512`
- `multimmit::machine::tests::crypto::real_crypto_effects_execute_for_fn_dsa_1024`
- `multimmit::machine::tests::crypto::real_crypto_effects_execute_for_ml_dsa_65`
- `multimmit::machine::tests::proposal::proposal_equivocation_suppresses_direct_vote`
- `multimmit::scheme::fuzz::tests::structured_artifact_campaign`

**Integration tests**

- `multimmit::actors::voter::tests::admission::relayed_double_vote_blocks_its_signer_not_the_relays`
- `multimmit::actors::voter::tests::admission::an_invalid_da_share_is_discarded_and_the_quorum_still_certifies`
- `multimmit::actors::voter::tests::admission::a_forged_da_share_is_not_reported`
- `multimmit::actors::ingress::tests::a_relayed_da_vote_is_dropped_without_blocking_its_sender`
- `multimmit::twins::scripted::twin_halves_equivocate_without_extra_weight`
- `multimmit::twins::randomized::randomized_twins_correlates_blocks_with_observer_evidence`
- `multimmit::twins::randomized::randomized_twins_counts_evidence_fetched_through_the_resolver`
- `multimmit::twins::randomized::accountability_oracle_expands_authenticated_certificate_transcripts`

### Admission

Ingress checks frame sizes and the verifier checks signatures. The core ties verdicts and
resolved dependencies to observed artifacts. Recovery readers enforce byte and structure limits
before accepting state. Rejected input creates no durable decision.

**Focused tests**

- `multimmit::wire::tests::exact_derived_frame_caps_reject_before_parsing`
- `multimmit::actors::ingress::lanes::tests::replaying_faulty_peer_cannot_take_the_correct_peers_lane_share`
- `multimmit::scheme::tests::batch::artifact_batches_isolate_invalid_items_for_both_variants`
- `multimmit::scheme::tests::batch::batched_verdicts_match_for_every_artifact_kind_for_both_variants`
- `multimmit::storage::journal::tests::oversized_record_is_rejected`
- `multimmit::storage::journal::tests::recovery_rejects_complete_invalid_tail_record`
- `multimmit::storage::snapshot::tests::checksum_mismatch_recovers_current_snapshot`

**Integration tests**

- `multimmit::actors::ingress::tests::rejects_malformed_and_wrong_epoch_traffic_without_blocking`
- `multimmit::actors::ingress::tests::byzantine_replay_saturation_preserves_correct_peer_service`
- `multimmit::actors::ingress::tests::a_da_vote_is_dropped_unless_its_sender_is_its_signer`
- `multimmit::engine::tests::recovery_verification_precedes_actor_construction_and_dependent_effects`
- `multimmit::storage::recovery::tests::recovery_rejects_a_retained_certificate_from_another_signature_domain`

### Observation order

Each artifact gets an ID before verification. Its verdict must match that ID. A later proposal
cannot displace a selected proposal with an authenticated parent. Timing can still affect
whether the node casts a direct vote. A second verified proposal can suppress that vote before
reservation. See [Direct vote].

**Focused tests**

- `multimmit::machine::tests::proposal::pending_proposal_equivocation_blocks_direct_vote`
- `multimmit::machine::tests::proposal::later_pending_proposal_does_not_delay_direct_vote`
- `multimmit::machine::tests::finality::completion_permutations_preserve_sticky_selection`
- `multimmit::machine::tests::da::da_fork_selection_does_not_depend_on_verification_completion_order`

**Integration tests**

- `multimmit::machine::testing::world::tests::honest_replicas_keep_compatible_finality_under_replayable_faults`
- `multimmit::actors::voter::tests::recovery::attached_observer_matches_the_synchronous_core`

### Decision ownership

The voter gives `CoreState` typed inputs and executes the capabilities the machine returns. A
chain plane holds volatile block copies and offers eligible DA votes. The core checks the
generation of each offer before reserving a choice or advancing an anchor. Producer and leader
work enter separately. The ordered `DomainEvent` sequence records the decisions.

**Focused tests**

- `multimmit::machine::core_state::tests::core_services_simultaneous_five_source_flood_with_exact_weights`

**Integration tests**

- `multimmit::actors::voter::tests::recovery::attached_observer_matches_the_synchronous_core`
- `multimmit::actors::voter::tests::tracing::ready_application_work_precedes_later_mailbox_traffic`
- `multimmit::actors::voter::tests::admission::live_admission_preserves_core_local_priority_under_peer_flood`

### Asynchronous results

The core checks the generation, job, request, and subject or transcript. Jobs for different
views or heights may finish out of order. A stale result cannot release another job's capacity.
Recovery rebuilds outstanding work from the durable events.

**Focused tests**

- `multimmit::machine::tests::admission::mismatched_completion_does_not_consume_job`
- `multimmit::machine::tests::producer::recovered_chain_signing_reservations_use_global_capacity`

**Integration tests**

- `multimmit::actors::verifier::tests::executes_machine_issued_jobs_with_exact_tickets`
- `multimmit::actors::resolver::tests::stalled_codec_worker_keeps_control_and_queries_live`
- `multimmit::tests::duplicated_reordered_certificates_converge_after_healing`
- `multimmit::tests::seed_swept_jittered_cluster_stays_live`

### Release of local signatures

The node can use a fresh signature locally. Before sharing it in a message, proof, receipt,
or resolver response, the node waits for the journal to acknowledge the event that recorded
it. A producer also waits for its DA certificate advance to become durable. The core matches
the generation, barrier, and last cursor against the oldest issued batch. A delayed report
retains its required cursor.

Digest-only `TransactionProposed`, direct finality, and `Placed` reports can precede the
acknowledgement. A crash can discard an unsynced vote they counted. Marshal relies on `Proven`
for delivery.

**Focused tests**

- `multimmit::machine::tests::durability::barrier_acknowledgements_are_exact_and_ordered`
- `multimmit::machine::tests::durability::receipt_reports_follow_the_covering_signature_barrier`
- `multimmit::machine::tests::carry::a_payment_build_carries_an_l_qc_only_once_it_may_be_exposed`
- `multimmit::machine::tests::da::producer_recovers_the_canonical_da_quorum_and_retains_the_certificate`
- `multimmit::machine::tests::durability::a_peer_proof_cannot_overtake_an_earlier_withheld_history`

**Integration tests**

- `multimmit::actors::voter::tests::durability::durability_cut_matrix_reissues_and_retires_exact_obligations`
- `multimmit::actors::voter::tests::durability::payment_receipt_waits_for_the_da_advance_after_signing`

### Publication and retry

The core can release independent work at staging. A forward without a pending signature
dependency can leave after journal enqueue and resolver custody. Best-effort hints about
unplaced certificates carry no replay obligation. Egress can retry an outbox entry until a
durable event supersedes it. Neither a send nor its transport feedback retires the obligation.

**Focused tests**

- `multimmit::machine::tests::durability::durable_broadcast_replays_with_stable_id`
- `multimmit::machine::tests::view::vqc_forwarding_waits_for_the_earliest_observation_cohort`
- `multimmit::machine::tests::chain_limits::a_producer_does_not_forward_its_own_certificate`

**Integration tests**

- `multimmit::actors::voter::tests::discharge::successor_barrier_retains_installs_then_retires`
- `multimmit::engine::tests::engine_restart_preserves_every_active_publication_family`
- `multimmit::tests::duplicated_reordered_certificates_converge_after_healing`

### Journal replay

The core restores a snapshot at an acknowledged cursor, if present, then replays the
contiguous journal suffix through the same reducer as live staging. A restart opens a new
generation before releasing recovered work.

**Focused tests**

- `multimmit::machine::testing::driver::tests::runner_models_before_and_after_append_crash_cuts`
- `multimmit::machine::tests::durability::a_full_window_restores_under_a_smaller_retention`
- `multimmit::machine::testing::world::tests::honest_replicas_keep_compatible_finality_under_replayable_faults`
- `multimmit::machine::testing::world::tests::restart_at_aggregation_drains_replayed_work`

**Integration tests**

- `multimmit::actors::voter::tests::recovery::attached_observer_matches_the_synchronous_core`
- `multimmit::engine::tests::recovery_verification_precedes_actor_construction_and_dependent_effects`
- `multimmit::tests::n7_f1_cluster_survives_crash_and_recovery`
- `multimmit::actors::voter::tests::recovery::repeated_pre_ack_recovery_crashes_keep_the_suffix_bounded`

### Checkpoint cuts

The core pauses new writes and drains the staged prefix before taking a snapshot. This
guarantees a cut even under continuous load. The journal retains all records above the cut.
Pruning waits until both copies of the replacement checkpoint are durable.

**Focused tests**

- `multimmit::machine::durability::codec::tests::snapshot_rejects_unsorted_maps`
- `multimmit::machine::durability::codec::tests::snapshot_bounds_reservations_and_publications_together`
- `multimmit::storage::journal::tests::rolled_sections_prune_behind_a_checkpoint`
- `multimmit::machine::tests::proposal::a_proposal_on_another_vqc_than_the_exit_leaves_a_restorable_checkpoint`
- `multimmit::storage::snapshot::tests::crash_during_replacement_recovers_old_then_completed_replacement_recovers_new`
- `multimmit::storage::snapshot::tests::crash_during_second_copy_recovers_replacement_and_open_restores_redundancy`
- `multimmit::storage::recovery::tests::checkpoint_bit_flip_after_prune_preserves_latest_checkpoint_and_heals_mirror`
- `multimmit::storage::recovery::tests::recovery_mirrors_interrupted_second_copy_before_pruning`
- `multimmit::storage::recovery::tests::recovery_fails_closed_when_surviving_copy_flips_after_interrupted_mirror`

**Integration tests**

- `multimmit::actors::voter::tests::production::checkpoint_roll_and_prune_keep_control_live`
- `multimmit::tests::checkpoint_compaction_soak_survives_a_bounded_restart`

### Failure and shutdown

The task that finds a failure panics with its cause. A task that finds a dependency gone stops
quietly. Every task and every job on a compute pool keeps a tether until its state is dropped, and
`Running::join` waits for the last one.

**Focused tests**

- `multimmit::actors::util::offload::tests::a_worker_panic_reaches_the_caller_with_its_cause`
- `multimmit::actors::util::tether::tests::release_follows_the_state_of_every_task`
- `multimmit::actors::util::tether::tests::release_waits_for_a_running_poll_and_an_abandoned_job`
- `multimmit::actors::voter::persistence::tests::a_failed_sync_panics_on_the_root_it_covers`

**Integration tests**

- `multimmit::engine::tests::every_storage_fault_panics_with_its_cause`
- `multimmit::engine::tests::an_engine_stops_quietly_without_a_failure`
- `multimmit::marshal::tests::owner::a_failed_peer_read_panics_and_an_interrupted_one_stops_quietly`
- `multimmit::engine::tests::a_joined_engine_reopens_at_once`

### Resource limits

The profile reserves completion capacity for admitted work. An index derived from a bounded
owner must hold everything the owner admits. Scheduling state is volatile. Snapshots and events
retain protocol state. Retry turns rotate among equal deadlines, and startup compacts a long
replay before beginning a new generation. See [Resource bounds].

**Focused tests**

- `multimmit::machine::tests::capacity::a_deep_pipeline_producer_holds_at_most_its_height_window`
- `multimmit::actors::voter::chain_plane::tests::cancelled_validations_hold_capacity_until_reaped`
- `multimmit::machine::tests::admission::ingress_bounds_apply_before_verification`
- `multimmit::machine::tests::admission::a_same_view_flood_of_certificates_keeps_one_vote_per_signer`
- `multimmit::machine::tests::admission::a_retired_vqc_lives_only_while_something_names_it`
- `multimmit::machine::tests::admission::an_evicted_future_certificate_leaves_no_record`
- `multimmit::machine::tests::stranded::exits_beyond_the_horizon_leave_only_the_furthest`
- `multimmit::machine::tests::admission::a_resigned_block_does_not_take_the_slot_of_a_conflicting_one`
- `multimmit::machine::tests::admission::forged_certificates_do_not_drop_early_votes`
- `multimmit::actors::ingress::tests::unit::frame_credit_limits_data_and_reserves_a_critical_worker`
- `multimmit::machine::tests::view::memory_plateaus_while_finality_stalls`
- `multimmit::machine::tests::producer::recovered_chain_signing_reservations_use_global_capacity`
- `multimmit::machine::tests::config::extreme_accepted_artifact_ceiling_does_not_preallocate_scratch`
- `multimmit::actors::voter::egress::tests::saturated_deadline_rotates_across_bounded_turns`
- `multimmit::actors::ingress::lanes::tests::exercises_random_schedules`

**Integration tests**

- `multimmit::actors::ingress::tests::stalled_ingress_worker_does_not_block_control`
- `multimmit::tests::a_small_mailbox_keeps_a_large_committee_live`
- `multimmit::tests::authenticated_flood_services_engine_control_and_every_da_chain`
- `multimmit::tests::retained_artifacts_plateau_across_retention_windows`
- `multimmit::tests::checkpoint_compaction_soak_survives_a_bounded_restart`
- `multimmit::tests::seed_swept_jittered_cluster_stays_live`
- `multimmit::actors::voter::tests::recovery::repeated_pre_ack_recovery_crashes_keep_the_suffix_bounded`
- `multimmit::marshal::tests::faulty::tests::copies_of_one_statement_stop_no_view`
- `multimmit::marshal::tests::faulty::tests::votes_for_unknown_leaders_and_replays_stop_no_view`
- `multimmit::marshal::tests::faulty::tests::two_faulty_validators_stop_nothing_together`

### Retirement

The core follows references from current floors, views, jobs, signing choices, publications, and
recovery proofs. A retirement pass removes obsolete entries. The next snapshot contains the
retained set.

**Focused tests**

- `multimmit::machine::tests::view::memory_plateaus_while_finality_stalls`
- `multimmit::machine::tests::producer::certified_chain_state_plateaus_without_ordering`
- `multimmit::machine::tests::proposal::retired_leader_dependencies_plateau`

**Integration tests**

- `multimmit::tests::retained_artifacts_plateau_across_retention_windows`
- `multimmit::tests::stalled_producer_does_not_block_other_chains`
- `multimmit::tests::checkpoint_compaction_soak_survives_a_bounded_restart`

### Proof recovery

The resolver keeps requesting missing view exits and DA certificates until a proof, certificate,
or finality floor satisfies the request. A refused answer leaves the same request and fetch open,
so a faulty peer can delay it but not end it. A stranded node always has a request open. Old exits
can retire. A node that needs one catches up through a later exit or a covering L-QC. After a gap of
nullifications only, `2f + 1` correct nodes must still be able to prove it.

On a chain with `d = 0` and `e = 0`, an anchor above all locally held certificates implies a
missing certificate. If the gap lasts a view, the node requests a newer certificate. Peers serve
their highest durable one. Request and retry state is volatile.

**Focused tests**

- `multimmit::machine::tests::certificate_resolution::a_placement_with_extensions_does_not_imply_a_certificate`
- `multimmit::machine::tests::carry::exhausted_carry_probes_a_recent_vqc_exit_and_resumes_on_its_lqc`
- `multimmit::actors::resolver::tests::floor_probe_bypasses_local_exits_and_fetches_a_covering_lqc`
- `multimmit::actors::resolver::tests::control_overflow_keeps_live_jobs_and_the_final_retention`
- `multimmit::machine::tests::stranded::a_node_repairs_a_long_gap_from_the_proofs_it_asks_for`
- `multimmit::machine::tests::view::a_request_outlives_an_invalid_exit_and_accepts_a_valid_one`
- `multimmit::machine::testing::world::tests::a_stranded_machine_asks_before_its_journal_acknowledges`
- `multimmit::actors::resolver::tests::wrong_view_response_is_rejected_without_blocking_its_peer`
- `multimmit::actors::resolver::tests::a_fetched_certificate_must_lie_above_the_requested_height`
- `multimmit::actors::resolver::tests::a_retained_certificate_is_served_only_above_the_requested_height`
- `multimmit::machine::tests::certificate_resolution::a_node_placed_above_every_certificate_it_holds_fetches_one_after_a_view`
- `multimmit::machine::tests::certificate_resolution::a_certificate_a_view_certificate_carries_is_admitted_without_its_leader_block`
- `multimmit::machine::tests::floors::future_lqc_advances_signing_and_proposal_floors_without_resolution_and_restores`
- `multimmit::machine::tests::view::view_retention_retires_history_while_finality_stalls`

**Integration tests**

- `multimmit::actors::resolver::tests::stalled_codec_worker_keeps_control_and_queries_live`
- `multimmit::actors::voter::tests::resolver::a_faulty_peer_does_not_starve_recovery`
- `multimmit::tests::a_nullified_gap_does_not_strand_the_committee`
- `multimmit::tests::validators_that_skipped_views_still_prove_the_run_before_them`
- `multimmit::tests::a_validator_away_past_retention_restores_finality`
- `multimmit::marshal::tests::faulty::tests::an_abstaining_validator_lets_a_stranded_node_return`
- `multimmit::marshal::tests::faulty::tests::a_node_stranded_below_nullifications_returns`
- `multimmit::marshal::tests::faulty::tests::forged_answers_let_a_restarted_node_return`
- `multimmit::tests::resolver_recovers_exact_view_proof_after_rearmed_restart`
- `multimmit::tests::a_validator_recovers_the_certificate_of_a_placed_payment_tip`
- `multimmit::tests::validator_beyond_retention_resumes_from_covering_lqc_before_new_epoch_bootstrap`

### Application verification

The application receives a context and a payload digest. The engine checks ancestry by the full
header identity. A matching application verdict must establish custody before producer signing
or a DA vote. Leader blocks, V-QCs, nullifications, and L-QCs stay within consensus. The
resulting reservation records the signing choice.

**Focused tests**

- `multimmit::machine::eligibility::tests::concluded_validation_is_single_shot_across_envelopes`
- `multimmit::machine::tests::da::application_digest_collision_retains_distinct_header_ancestry`
- `multimmit::machine::tests::crypto::vqc_accepts_a_reused_application_digest_on_distinct_ancestry`
- `multimmit::machine::tests::crypto::lqc_accepts_a_reused_application_digest_on_distinct_ancestry`

**Integration tests**

- `multimmit::actors::voter::tests::admission::application_eventual_validity_restores_correct_chain_liveness`

### Custody on restart

Recovery derives a bounded, sorted set of distinct contexts and payload digests from retained
headers. Each `Automaton::verify` must confirm the payload and required ancestry are available.
The application handles retrieval. The voter cannot release dependent work until every check
succeeds.

**Focused tests**

- `multimmit::machine::tests::producer::recovered_payloads_are_the_exact_local_producer_and_da_union`
- `multimmit::storage::recovery::tests::recovered_payload_verification_fails_closed`

**Integration tests**

- `multimmit::engine::tests::recovery_verification_precedes_actor_construction_and_dependent_effects`
- `fuzz::multimmit::tests::seeded_repeated_custody_recovery`

### Per-chain limits

Each chain has its own pipeline window. Validators measure it from the certified anchor.
The producer can also build from a higher finalized height. The window defaults to
`max(d, 1)` and can be wider. A proposal can add at most `d` blocks above its anchor.
A vote can add at most `e` more from its position. Custody checks can finish out of order,
but signing reservations follow the path in height order.

**Focused tests**

- `multimmit::machine::eligibility::tests::a_held_run_is_offered_in_height_order`
- `multimmit::machine::tests::producer::recovery_reissues_the_exact_durable_producer_choice`
- `multimmit::machine::tests::chain_limits::certified_only_chain_proposes_only_its_highest_certificate`
- `multimmit::machine::tests::chain_limits::vote_bodies_extend_each_chain_to_its_own_bound`
- `multimmit::machine::tests::chain_limits::view_entry_forwards_an_unplaced_certificate_to_the_next_leader`
- `multimmit::machine::tests::chain_limits::only_the_views_forwarders_send_an_unplaced_certificate`
- `multimmit::machine::tests::chain_limits::forwarders_rotate_through_every_validator`
- `multimmit::machine::tests::chain_limits::forwarding_resumes_after_restart`
- `multimmit::machine::tests::chain_limits::a_widened_window_snapshot_restores`
- `multimmit::scheme::tests::limits::chains_are_held_to_their_own_pipeline_depth_for_both_variants`
- `multimmit::scheme::tests::limits::chains_are_held_to_their_own_extension_bound_for_both_variants`
- `multimmit::scheme::tests::limits::certificates_carrying_an_out_of_bound_vote_are_rejected_for_both_variants`

**Integration tests**

- `multimmit::tests::stalled_producer_does_not_block_other_chains`
- `multimmit::tests::validator_recovers_durable_state_within_retention_window`
- `multimmit::tests::certified_only_chain_stays_live`
- `multimmit::actors::voter::tests::forwarding::view_entry_forwards_an_unplaced_certificate_to_the_next_leader_on_the_wire`

### Availability and receipts

A producer assembles a DA certificate from exactly `n - 2f` votes for the same header. The core
advances the certified anchor monotonically and records DA choices and certificates. On a
payment chain the producer can assemble a receipt from `n - f` votes. Certification can stop
further voting, so a receipt is best effort.

**Focused tests**

- `multimmit::machine::tests::da::producer_recovers_the_canonical_da_quorum_and_retains_the_certificate`
- `multimmit::scheme::tests::quorum::attributable_suites_form_receipts_from_n_minus_f_votes`
- `multimmit::scheme::tests::quorum::fn_dsa_runs_payment_epochs`
- `multimmit::machine::tests::chain_limits::payment_chain_votes_reach_only_their_producer`
- `multimmit::machine::tests::chain_limits::payment_chains_need_the_toggle_zero_depth_and_zero_extension`
- `multimmit::machine::tests::chain_limits::a_validator_sends_its_payment_chain_share_to_the_producer_only`
- `multimmit::actors::voter::actor::tests::every_da_vote_goes_to_its_producer_alone`
- `multimmit::actors::voter::da_recovery::tests::a_payment_producer_assembles_a_receipt_after_its_certificate`
- `multimmit::actors::voter::da_recovery::tests::late_shares_pool_only_into_certified_headers_within_the_receipt_window`

**Integration tests**

- `multimmit::tests::finality_keeps_pace_with_production`
- `multimmit::tests::n7_f1_cluster_survives_crash_and_recovery`
- `multimmit::tests::a_payment_producer_forms_receipts`
- `multimmit::tests::payment_chain_stalls_when_its_producer_receives_no_vote`
- `multimmit::tests::chain_without_payments_stalls_when_its_producer_receives_no_vote`
- `multimmit::machine::tests::da::a_delayed_offer_must_extend_the_current_certified_parent`
- `multimmit::actors::voter::da_recovery::tests::late_shares_are_bounded_by_signer_across_queued_anchors`

### Progress on other chains

Each chain has its own validation and publication limits. Correct chains can continue to certify
blocks while views and leader finality advance. This assumes that every correct validator
eventually accepts and takes custody of each correct producer's block. The resulting
certificates and view exits show progress.

**Focused tests**

- `multimmit::machine::eligibility::tests::in_flight_validations_are_bounded_and_resume_on_release`
- `multimmit::machine::tests::da::a_chain_with_a_full_duty_family_does_not_hold_back_another_chains_da_votes`
- `multimmit::machine::tests::durability::each_chain_bounds_its_own_data_availability_duties`

**Integration tests**

- `multimmit::actors::voter::tests::admission::application_eventual_validity_restores_correct_chain_liveness`
- `multimmit::tests::stalled_producer_does_not_block_other_chains`
- `multimmit::twins::scripted::well_disseminated_block_survives_byzantine_leader_censorship`

### Consensus and application state

The engine snapshot and inspection types contain headers, commitments, and protocol decisions.
Bodies, ordered delivery, and acknowledgements belong to Marshal and the application. Reporter
feedback cannot authorize a transition. The application decides how to handle duplicate
transactions within opaque bodies.

**Focused tests**

- `multimmit::types::block::tests::transaction_header_identity_binds_complete_ancestry`
- `multimmit::machine::durability::codec::tests::snapshot_round_trips_every_state_field`
- `multimmit::machine::tests::producer::recovered_payloads_are_the_exact_local_producer_and_da_union`

**Integration tests**

- `multimmit::actors::voter::tests::relay::reporter_feedback_does_not_block_remote_block_admission`

### From consensus to Marshal

The core reports each verified L-QC through `Activity::Proven` with its independent finality. It
reports a leader's history record through `HistoryAccepted` as soon as it can reconstruct it, so
the correct nodes' Marshals hold the finalized history between them. `Placed` supplies fetch
hints. `CertificateRecorded` reports durable DA advances and seeds the latest ones at startup. A
lost certificate report can delay reclamation.

The feed can discard hints and older proofs under pressure. Marshal panics when the records exceed
their budget. The proofs store connects records by commitment and fetches missing links from
peers. Consensus does not wait for the feed.

**Focused tests**

- `multimmit::machine::tests::placement::certificate_finality_places_only_once_the_leaders_history_is_known`
- `multimmit::machine::tests::placement::direct_finality_places_the_final_sweep_above_the_leaders_history`
- `multimmit::machine::tests::placement::every_record_of_a_long_unproven_run_is_reported`
- `multimmit::machine::tests::placement::recovery_reports_the_signing_floor_proof`
- `multimmit::marshal::store::proofs::tests::only_proven_records_join_the_chain`

**Integration tests**

- `multimmit::actors::voter::tests::relay::reporter_feedback_does_not_block_remote_block_admission`
- `multimmit::marshal::tests::scenarios::a_proof_without_records_walks_the_history_from_peers`
- `multimmit::marshal::tests::scenarios::an_unproven_record_fills_a_peers_gap`
- `multimmit::tests::a_withheld_vote_cannot_stop_proven_finality`

### Durable storage

The Blocks store indexes custody and bulk logs by exact block reference. Proofs holds immutable
L-QCs, records, and cut entries. Meta records progress. A log cut makes the covered parts
durable. On pruning or floor installation, write the new base and retention to Meta before
deleting data.

On open, discard disconnected parts and blocks below retention. A segment can be removed once no
retained row and no active reader needs it. The stores and their manifests record what survived.

**Focused tests**

- `multimmit::marshal::store::log::tests::appends_roll_segments_and_survive_reopen`
- `multimmit::marshal::store::log::tests::uncut_appends_are_not_durable_and_unnamed_segments_reset`
- `multimmit::marshal::store::log::tests::released_segments_are_reclaimed_unless_pinned`
- `multimmit::marshal::store::log::tests::a_long_history_reads_its_manifest_back`
- `multimmit::marshal::tests::owner::acknowledged_custody_survives_any_held_sync`
- `multimmit::marshal::store::blocks::tests::floors_drop_blocks_and_reclaim_segments`
- `multimmit::marshal::store::proofs::tests::rebase_drops_older_and_unconnected_parts`
- `multimmit::marshal::store::meta::tests::writes_replace_the_durable_state`

**Integration tests**

- `multimmit::marshal::tests::scenarios::pruning_drops_old_blocks_but_keeps_the_floor_servable`

### Authenticated retrieval

For a block range, check the head, up to `len - 1` parent links, and body commitments. For
records, walk backward from the requested commitment. For a proof after a history, verify the
record commitment and the certificate. The peer returns the proof that covers the most of the
order, or says without one that it is level with that history and output index. For an L-QC by ID,
check the digest
of the encoded certificate.

The resolver bridge decodes bounded responses. Peer service reads snapshots of held data without
fetching. Local subscriptions start no network work. Durable data comes from the Blocks and
Proofs stores.

**Focused tests**

- `multimmit::marshal::wire::tests::keys_round_trip_and_bound_their_lengths`
- `multimmit::marshal::tests::owner::quiet_follower_can_recover_when_servers_pruned_its_starting_history`
- `multimmit::marshal::wire::tests::blocks_authenticate_against_the_head`
- `multimmit::marshal::wire::tests::records_authenticate_newest_first`
- `multimmit::marshal::wire::tests::a_request_leaves_room_for_the_count_of_a_full_reply`
- `multimmit::marshal::tests::owner::bridge_holds_every_response_to_one_limit`

**Integration tests**

- `multimmit::marshal::tests::scenarios::a_node_fetches_every_body_from_a_peer`
- `multimmit::marshal::tests::live::live_schedules_cover_retry_install_and_interrupted_append`
- `multimmit::marshal::tests::scenarios::a_subscription_is_satisfied_by_the_broadcast_buffer`
- `multimmit::marshal::tests::scenarios::a_floor_with_a_forged_boundary_is_rejected`
- `multimmit::marshal::tests::scenarios::a_corrupting_peer_is_blocked_and_never_changes_the_stream`
- `multimmit::marshal::tests::owner::a_replacement_caller_joins_the_running_certificate_verification`
- `multimmit::marshal::tests::owner::invalid_certificate_retries_follow_the_last_live_caller`
- `multimmit::marshal::tests::owner::serving_fits_the_longest_encoded_block_and_record_prefix`
- `multimmit::marshal::tests::owner::nodes_with_different_limits_fetch_from_each_other`
- `multimmit::marshal::tests::scenarios::a_relabelled_copy_in_the_buffer_answers_the_order_and_subscriptions`
- `multimmit::marshal::tests::owner::a_proof_that_moves_nothing_leaves_the_query_open`
- `multimmit::marshal::tests::owner::an_invalid_quiet_proof_preserves_the_immediate_retry`
- `multimmit::marshal::tests::owner::pruning_replies_cannot_advance_or_reset_the_current_walk`
- `multimmit::marshal::tests::owner::newer_proofs_keep_the_fetch_and_timer_for_the_same_missing_record`

### Ordering from proofs

Starting at the cut in Meta, open records oldest first. Visit payments first, then ordinary
proposal positions, then extensions. Within a pass, visit each offset in chain order. An
ordinary chain short of its proposed position or still unsettled can halt a sweep after the
payments. All nodes derive the payment chains from the epoch parameters.

A later or stronger target can replace a sweep. Skip heights already emitted. Resolve each
position from its own authenticated tip, even after a jump to another branch. The global index
adds earlier outputs from departed chains to the sum of active emitted heights.

**Focused tests**

- `multimmit::order::sweep::tests::horizontal_is_offset_major`
- `multimmit::order::sweep::tests::horizontal_places_positional_slots_before_extensions`
- `multimmit::order::sweep::tests::final_sweep_reuses_authenticated_lqc_algebra`
- `multimmit::order::sweep::tests::payment_pass_precedes_ordinary_passes`
- `multimmit::order::sweep::tests::an_unsettled_or_short_ordinary_chain_does_not_stop_the_payment_pass`
- `multimmit::order::sweep::tests::payment_chains_never_interfere_with_ordinary_chains`
- `multimmit::order::cut::tests::a_superseded_sweep_resumes_through_the_next_opening`
- `multimmit::order::cut::tests::payment_chains_lead_every_step_and_resume_mid_payment_pass`
- `multimmit::marshal::ledger::order::tests::a_later_target_abandons_the_sweep_and_skips_what_it_yielded`
- `multimmit::marshal::ledger::order::tests::records_then_sweep_resolve_through_held_parents`

**Integration tests**

- `multimmit::marshal::tests::scenarios::a_stronger_proof_of_the_same_leader_continues_a_shorter_sweep`
- `multimmit::marshal::tests::scenarios::a_stronger_same_view_certificate_extends_the_installed_prefix`
- `multimmit::marshal::tests::scenarios::views_that_emit_nothing_still_advance_the_history`
- `multimmit::marshal::tests::scenarios::a_fresh_node_resumes_from_a_served_floor`
- `multimmit::marshal::tests::scenarios::a_floor_overtaken_during_verification_cannot_rewind_delivery`
- `multimmit::marshal::tests::scenarios::payment_chains_are_delivered_first_in_every_sweep`
- `multimmit::marshal::tests::scenarios::a_floor_after_a_payment_pass_installs_only_where_payments_are_ordered_first`
- `multimmit::marshal::tests::engine::payment_pass_survives_delayed_body_and_restart_at_an_open_boundary`
- `multimmit::marshal::tests::jump::certified_jump_preserves_inherited_positions_across_replicas_and_restart`

### Acknowledged delivery

Marshal dispatches the next complete block only when its proof, identity path, and body are
durable and the delivery window has space. Several `Exact` acknowledgements can be outstanding.
Only the contiguous acknowledged prefix advances the cut, one Meta write at a time.

**Focused tests**

- `multimmit::marshal::ledger::order::tests::missing_headers_and_durability_hold_the_front`

**Integration tests**

- `multimmit::marshal::tests::faulty::tests::relabelled_blocks_stop_no_delivery`
- `multimmit::marshal::tests::faulty::tests::stale_answers_let_a_marshal_follow_without_its_engine`
- `multimmit::marshal::tests::scenarios::a_restart_redelivers_only_after_the_durable_acknowledgement`
- `multimmit::marshal::tests::delivery::split_validator_delivery_replays_only_unacknowledged_indices`
- `multimmit::marshal::tests::scenarios::crashes_during_catch_up_never_change_the_stream`
- `multimmit::marshal::tests::scenarios::a_direct_finality_fact_alone_delivers_nothing`

### Marshal resource limits

The order window holds `4 * chains * max(maximum proposal depth, 1)` positions. Marshal
separately limits hot bodies, fetches, peer service, and the consensus feed. It bounds the records
that are not durable by bytes. Delivery that stands still, for a missing record or a slow
application, leaves what Marshal holds constant while views go on.
Retained indexes grow with stored blocks and proofs until the application prunes them. Meta
records the retention floors.

**Focused tests**

- `multimmit::marshal::store::blocks::tests::appends_respect_the_byte_bound_but_always_take_one_block`
- `multimmit::marshal::store::log::tests::history_does_not_grow_the_open_segments`
- `multimmit::marshal::ledger::requests::tests::budget_yields_from_the_weakest_claim_up`
- `multimmit::marshal::ledger::hot::tests::reads_share_the_byte_bound_but_one_caller_always_starts`
- `multimmit::machine::placement::tests::retained_views_are_bounded`
- `multimmit::machine::placement::tests::leaders_and_facts_of_one_view_are_bounded`

**Integration tests**

- `multimmit::marshal::tests::faulty::tests::fresh_proofs_do_not_accumulate_while_an_application_stalls`
- `multimmit::marshal::tests::scenarios::crashes_during_catch_up_never_change_the_stream`
- `multimmit::marshal::tests::owner::a_stalled_append_keeps_its_fetch_credit_until_storage_finishes`
- `multimmit::marshal::tests::owner::local_custody_returns_the_last_order_fetch_credit`
- `multimmit::marshal::tests::owner::stalled_delivery_holds_a_constant_amount`
- `multimmit::marshal::tests::owner::a_stalled_proof_store_holds_the_feed_to_its_budget`
- `multimmit::marshal::tests::owner::a_valid_backlog_carries_the_records_it_must`
- `multimmit::marshal::tests::owner::records_that_emit_nothing_wait_for_acknowledgements`
- `multimmit::marshal::tests::owner::unacknowledged_outputs_do_not_stop_the_fetches_behind_them`
- `multimmit::marshal::tests::owner::only_l_qcs_that_prove_more_of_the_order_are_stored`
- `multimmit::marshal::tests::owner::custody_of_a_payment_includes_the_l_qc_it_names`
- `multimmit::marshal::tests::owner::redundant_l_qcs_leave_their_room_in_the_store_to_others`
- `multimmit::marshal::tests::owner::a_peer_is_asked_again_only_once_its_answer_is_durable`
- `multimmit::marshal::tests::owner::a_quiet_node_paces_unhelpful_answers_and_follows_a_server_that_is_ahead`
- `multimmit::marshal::tests::owner::a_backlog_read_from_disk_does_not_hold_up_a_subscription`
- `multimmit::marshal::tests::owner::every_open_wakes_its_requests_and_counts_until_it_ends`
- `multimmit::marshal::tests::owner::the_relay_publishes_what_custody_holds`
- `multimmit::marshal::tests::owner::only_a_parked_request_opens_a_segment`
- `multimmit::marshal::tests::scenarios::a_floor_install_takes_back_budget_from_unanswerable_requests`

### Closing an epoch

Entering the journaled closing view stops new DA reservations. Each closing leader carries the
frozen record. Each vote signs ordered payment reports with an inherited tip or certified base
and a contiguous suffix. Verification is independent of local candidate preference.

Only certified paths can require more ancestors. The cut counts each quorum signer once per
ancestor and follows only paths that reach the exact frozen tip. At least `n - 3f` reports must
cover each added block. See `machine/vote_body.rs`, `scheme/generic/closing.rs`, and
`epoch/cut.rs`.

**Focused tests**

- `multimmit::epoch::tests::closing::inherited_base_above_floor_or_at_rival_floor_causes_no_fetch_and_no_poisoning`
- `multimmit::epoch::cut::tests::long_payment_cut_keeps_sparse_frontier_bounded`
- `multimmit::epoch::tests::closing::coverage_on_a_rival_branch_cannot_extend_or_poison_the_frozen_prefix`
- `multimmit::machine::tests::da::remote_da_certificate_retires_vote_without_rebroadcast_and_replays`
- `multimmit::epoch::tests::closing::implicit_ancestors_count_and_a_forged_link_is_rejected`
- `multimmit::epoch::tests::closing::closing_rescue_vote_has_the_same_reports_as_the_scheduled_vote`
- `multimmit::epoch::tests::closing::well_signed_malformed_reports_cannot_contribute_to_a_quorum`
- `multimmit::epoch::tests::closing::the_minimum_honest_overlap_preserves_a_withheld_receipt`
- `multimmit::order::fuzz::tests::expansion_matches_explicit_order_across_resumed_cuts`

**Integration tests**

- `multimmit::marshal::handoff::tests::long_multi_chain_tail_streams_in_bounded_chunks_and_skips_rewalk_after_commit`
- `multimmit::epoch::tests::closing::closing_votes_freeze_and_keep_every_report_after_restart`
- `multimmit::marshal::tests::engine::a_late_closing_proof_opens_the_same_boundary_without_its_parent`

### Selecting an ending

One engine shares view slots across all candidates. Either voting route requires local
possession. A secondary can obtain a candidate before selection. One speculative ID per leader
bounds requests. Quorum references bypass this limit.

A returning node requests both proofs by old epoch and checks their link before retrieving
ancestry. It needs reachable copies of the proofs, records, and blocks. Marshal stores the
backward walk before delivering payments. The handoff resumes at the first pending payment or
end marker. The epoch checkpoint binds the selected base, index, producer continuity, and
participation history. See `epoch/transition.rs` and `marshal/{boundary,handoff,epochs}.rs`.

**Focused tests**

- `multimmit::epoch::fuzz::payments::competing_cuts_resume_at_each_acknowledgement`
- `multimmit::epoch::tests::handoff::opening_claims_survive_equivocation_and_restart_without_blocking_quorums`
- `multimmit::epoch::tests::checkpoint::resume_from_trusted_checkpoint_matches_full_replay_and_drops_orphans`
- `multimmit::epoch::tests::checkpoint::resume_rejects_mismatched_parameters_and_suite_confusion`
- `multimmit::epoch::tests::handoff::successor_selects_the_exact_quorum_after_transfer`
- `multimmit::epoch::tests::handoff::the_first_successor_lqc_can_itself_be_a_closing_proof`
- `multimmit::machine::tests::opening::an_opener_votes_for_leaders_that_carry_certificates`
- `multimmit::machine::tests::opening::an_adopted_engine_makes_no_new_choice_on_the_losing_predecessor`
- `multimmit::epoch::tests::handoff::a_closing_report_extends_the_named_candidate_regardless_of_local_preference`

**Integration tests**

- `multimmit::marshal::tests::boundary::bootstrap::a_closing_query_verifies_only_the_close_and_returns_before_history_connects`
- `multimmit::marshal::tests::boundary::bootstrap::reported_closes_are_bounded_and_a_recovered_one_is_served`
- `multimmit::marshal::tests::boundary::bootstrap::secondary_observers_bootstrap_a_disjoint_committee_and_recover_a_withheld_payment`
- `multimmit::marshal::tests::boundary::offline_validator_catches_up_across_fn_dsa_parameter_changes`
- `multimmit::marshal::tests::boundary::offline_validator_catches_up_across_fn_dsa_and_ml_dsa`
- `multimmit::marshal::tests::boundary::backfill_from_epoch_zero_through_twenty_with_known_rosters`
- `multimmit::marshal::tests::boundary::a_retained_link_recovers_missing_ancestors_and_waits_for_the_empty_boundary`
- `multimmit::marshal::handoff::tests::crashes_before_commit_never_expose_partial_and_rewalk_cleanly`
- `multimmit::storage::recovery::carry_tests::losing_opening_checkpoint_recovers_after_journal_pruning_without_replaying_from_zero`
- `multimmit::epoch::tests::handoff::boundary_reopens_with_the_same_prefix_and_new_keys`
- `multimmit::epoch::tests::handoff::a_losing_opener_acquires_the_winner_and_reopens_its_checkpoint`
- `multimmit::epoch::fuzz::live::members_adopt_one_at_a_time_while_payments_build`
- `multimmit::marshal::tests::scenarios::indexed_certificates_survive_peer_fetch_and_cold_reopen`
- `multimmit::marshal::tests::engine::successor_delivery_keeps_the_departed_chains_indices_after_restart`

### Continuing ordinary chains

A finite-epoch validator checkpoints choices above the durable final tips. A full horizon pauses
new choices on that chain. Sealing disables the old partition before completing missing
signatures. Without a closing proof the durable ordered heights limit what the validator may
release.

The successor imports choices durably. They prevent conflicting votes after restart, but a
current vote still needs the inherited boundary or a current certificate and a contiguous
current path. See `epoch/seal.rs`, `machine/durability/state.rs`, `machine/da.rs`, and
`types/block.rs`.

**Focused tests**

- `multimmit::epoch::fuzz::live::live_carry_survives_restarts_and_rotations`
- `multimmit::machine::tests::carry::full_carry_horizon_pauses_only_ordinary_data_until_finality`
- `multimmit::machine::tests::carry::finite_epoch_carry_retains_unsigned_reservations_and_retired_choices_across_checkpoint`
- `multimmit::epoch::tests::ordinary::carried_header_preserves_identity_and_rejects_foreign_availability`
- `multimmit::epoch::tests::ordinary::a_rejoining_voter_keeps_its_ordinary_lock_across_an_absence`

**Integration tests**

- `multimmit::epoch::tests::authority::sealing_without_a_closing_proof_trims_imported_choices_at_the_inherited_floor`
- `multimmit::epoch::tests::authority::crash_restart_after_import_hydrates_without_predecessor_access`
- `multimmit::epoch::tests::authority::two_phase_fencing_precedes_lost_signature_and_recovers_from_fenced_crash`
- `multimmit::epoch::tests::authority::two_rotations_preserve_original_signatures_and_handle_envelope_retries`
- `multimmit::epoch::tests::ordinary::isolated_ordinary_producer_resumes_its_sealed_tail`
- `multimmit::epoch::tests::ordinary::an_offline_signer_can_seal_once_even_without_a_journal_entry`

## Specification crosswalk

Each row links a part of the [Multimmit paper] to the implementation and the tests above.
The [deviations](#deviations-from-the-specification) explain differences that affect what a
validator can observe.

| Paper | Properties | Implementation |
| --- | --- | --- |
| Model and cryptographic assumptions | [P-ADM-1], [P-SIGN-1], [P-ASYNC-1] | The scheme binds signatures to the committee, context, and subject. The fault model requires `n >= 5f + 1`. |
| Section 4.1, transaction blocks and Algorithm 1 | [P-AUTO-1], [P-PIPE-1], [P-DA-1], [P-LIVE-1] | The core reserves DA choices in height order after custody checks. A newly arrived certificate can suppress a late vote. |
| Section 4.2, leader blocks, proposals, and Algorithm 2 | [P-COMMIT-1], [P-PIPE-1], [P-SIGN-1], [P-VIEW-1], [P-VQC-1] | The scheduled leader selects a highest-view parent. Voters check the referenced parent, skipped views, paths, and history. See [Proposal] for the two anchor policies. |
| Section 4.2, V-QCs and L-QCs | [P-VQC-1], [P-LEAD-1] | A V-QC needs a designation quorum. An L-QC contains exactly `n - f` votes. A local finality pool can keep growing. |
| Section 4.2, `Tips` and `Tips*` | [P-DA-1], [P-TIPS-1], [P-LEAD-1] | Safe and final positions use ranks `f + 1` and `3f + 1`. Extension support must reach `2f + 1` and `n - f`, respectively. |
| Section 4.2, pool settledness | [P-TIPS-1], [P-LEAD-1] | The implementation counts support for each immediate child separately. The tests compare competing branches with a reference implementation. |
| Section 4.2, `Ord` and `Emit` | [P-CONS-1], [P-MATTACH-1], [P-MSYNC-1], [P-MDEL-1] | Marshal derives the order from durable proofs. Each position follows its own authenticated tip, even after an anchor changes branches. |
| Lemma 1, certified blocks are compatible | [P-DA-1], [P-PIPE-1] | One DA choice per height, contiguous ancestry, exact certificate transcripts, and monotone anchors keep certified blocks compatible. |
| Lemmas 2-5, voting, designation, and nullification | [P-SIGN-1], [P-VIEW-1], [P-VQC-1] | Durable signing choices and quorum checks enforce the voting rules. Tests vary the signer, category, context, and designation independently. |
| Lemma 6, the leader chain | [P-CONS-1], [P-LEAD-1], [P-VIEW-1] | The proposal identifies its exact parent V-QC. Twins checks finalized leader ancestry against the proposals and votes it observed. |
| Lemma 7, safe extension | [P-DA-1], [P-TIPS-1], [P-LEAD-1] | The rank and extension rules preserve tip dominance. See [Leader finality] for the additional argument about settlement. |
| Lemma 8, emission is a prefix | [P-CONS-1], [P-TIPS-1], [P-MSYNC-1] | The algebra tests compare final tips with a reference computation. Ordering tests compare sweeps and replay with an explicit sequence. |
| Theorem 1, consistency | [P-CONS-1], [P-LEAD-1], [P-MSYNC-1], [P-MDEL-1] | Twins checks that finalized leaders and evidence agree. Marshal tests compare ordered prefixes across delivery and restart. |
| Lemmas 9-10 and Corollary 1, view synchronization and exit | [P-PUB-1], [P-RES-1], [P-VIEW-1], [P-VQC-1], [P-LIVE-1] | Forwarding and resolution supply exit proofs. Timers and evidence against a vote allow nullification. Normal exits advance one view at a time. A stranded node skips to the furthest exit it verified. |
| Lemma 11, correct-leader views | [P-PIPE-1], [P-PUB-1], [P-VIEW-1], [P-VQC-1], [P-LEAD-1], [P-LIVE-1] | After communication stabilizes, a correct leader can disseminate its parent and proposal. Either voting route can contribute to finality. |
| Theorem 2, liveness | [P-AUTO-1], [P-CUST-1], [P-PIPE-1], [P-DA-1], [P-VIEW-1], [P-LEAD-1], [P-LIVE-1], [P-MRES-1], [P-MSYNC-1], [P-MDEL-1] | Progress requires repeated views, correct-leader finality, production, certification, custody, and retrieval. See [Assumptions and evidence](#assumptions-and-evidence) for the network and proposal conditions. |
| Lemma 12, availability | [P-AUTO-1], [P-CUST-1], [P-DA-1], [P-TIPS-1], [P-LEAD-1], [P-MRES-1] | DA votes establish holders. Tip extraction determines the applicable holder bound. Marshal retrieves blocks by authenticated reference. |
| Lemma 13, exclusion | [P-DA-1], [P-TIPS-1], [P-LEAD-1] | Above the proposal base, `3f + 1` endorsements exclude a conflicting certificate. Endorsing the base alone does not imply a DA vote for that block. |
| Theorem 3, block inclusion | [P-DA-1], [P-TIPS-1], [P-LEAD-1], [P-LIVE-1], [P-MSYNC-1] | If all correct voters DA-voted an honest producer's block and its ancestors above the parent tip before voting, and the gap fits `e`, a leader quorum in that view ensures inclusion by the next finalized leader. Delivery also needs the proofs and bodies. |
| Theorem 4 and Corollary 2, prefix thresholds | [P-CONS-1], [P-TIPS-1], [P-LEAD-1] | The ranks `f + 1` and `3f + 1` differ by `2f`. The well-circulated prefix result applies to positions in the proposal. |
| Accountability | [P-ACCT-1], [P-SIGN-1] | Conflicting verified claims establish [equivocation]. Check DA shares individually when a pair could prove a conflict. Challenges over junk entries, slashing, and reputation belong outside consensus. |
| Theorem 5, exact extension threshold | [P-TIPS-1] | The `n - f` extension threshold is exact at `n = 5f + 1`. Larger committees retain the Section 4 rule. |
| Section 6, backup proposals | [P-VIEW-1], [P-LEAD-1] | One leader proposes. A timeout and nullification can skip a failed leader. |
| Section 6, skipping leaders that appear crashed | [P-VIEW-1], [P-LIVE-1] | `Tuning::skip_timeout` defaults to five view timeouts when that duration fits. At entry, an active quorum including the local validator can trigger an early timeout for a silent remote leader. A validator never skips itself. |
| Section 6, ordering by reputation | [P-CONS-1], [P-MSYNC-1] | The chain order is fixed. There is no reputation shuffle or blame set. |
| Section 6, the proposal before the extensions | [P-CONS-1], [P-MSYNC-1] | Place payments first. Then visit ordinary proposal positions before extensions. A halt in the extension pass only delays extensions. |
| Section 6, anchor choice and larger V-QCs | [P-TIPS-1], [P-VQC-1] | A leader can choose a different V-QC at the same highest view if it supplies that certificate. Use all designated votes and break branch ties deterministically. |
| Section 6, tip commitments | [P-COMMIT-1], [P-MATTACH-1] | Recursive commitments let Marshal verify history openings without replaying old V-QCs. |
| Section 6, one signature scheme | [P-DA-1], [P-VIEW-1] | FN-DSA and ML-DSA list signatures for all three roles. DA certificates identify the signers of a receipt. |
| Sections 7.4-7.7, closing and opening | [P-CLOSE-1], [P-OPEN-1], [P-CARRY-1] | Count `n - 3f` reports on a single closing L-QC. The successor selects that candidate with an L-QC. Theorem 6 also assumes application reference checks, synchronization, transfer, and account execution. |
| Section 6, batch verification and transport | [P-ADM-1], [P-OBS-1], [P-ASYNC-1] | Batch checks isolate invalid artifacts. Votes and certificates travel as complete messages. |

## Fuzz campaigns

The [fuzzing guide] lists the commands and input formats. Each campaign checks one bounded
scenario per input.

### `multimmit_twins`

The harness matches finality reports to proposals, votes, blocks, and certificates. It checks
that the authenticated leader and producer histories are complete and compatible. When an
honest node blocks a peer, the harness checks that decision independently against messages
the node had received by then, including proofs it fetched through the resolver.

An input can finish without exposing a conflict. A separate test checks that the observer
blocks a proven signer exactly once. These checks cover [P-ACCT-1], the consensus part of
[P-CONS-1], [P-TIPS-1], [P-LEAD-1], [P-LIVE-1], and Lemma 6.

### `multimmit_faulty`

The largest faulty minority follows drawn policies until the run ends, so no check relies on
those validators stopping. Every honest node must keep raising its view, its finality floor, the
view it holds an L-QC for and its delivered index, including a node that fell behind. The peak of
each count in the engine's inspection may not grow with the length of the run, and Marshal must
stay within its limits. After the producers stop, every node delivers every block they built.

The mock suite signs, so nothing here tests a signature scheme. The faulty validator can issue any
number of valid signatures for one statement. It never proposes a leader block or produces a
transaction block. `multimmit_twins` covers both. These checks cover [P-CONS-1], [P-BND-1],
[P-RES-1], [P-MDEL-1], and [P-MBOUND-1].

### Machine and engine recovery

`multimmit_machine` compares replay with the durable prefix of a symbolic journal. It checks
when publications, reports, resolver copies, and forwards can expose a local signature,
including votes embedded in V-QCs and L-QCs.

`multimmit_engine_fn_dsa_512` and `multimmit_engine_fn_dsa_1024` interrupt custody recovery
and check what live engines release after restarting. Only the symbolic campaign compares
the replayed snapshot with the state at the same cut. Focused tests cover DA recovery and
receipts. See [P-SIGN-1], [P-CUST-1], [P-EXP-1], [P-REP-1], [P-PUB-1], and [P-BND-1].

### `multimmit_epochs`

Two signed quorums can report different payment paths. The harness counts the signers on
each path and checks that both quorums cover every receipt, even if the producer withholds
a certificate or reports a competing path.

Each input spans two to five epochs with one payment chain and FN-DSA-512. The harness
checks the delivery indices, block references, and end marker across restarts, then resumes
from the encoded checkpoint. See [P-CLOSE-1], [P-OPEN-1], and [P-MDEL-1].

### `multimmit_epochs_live`

One producer continues across two to five epochs using FN-DSA-512 or FN-DSA-1024. The harness
supplies verified candidates and transfers. It compares DA votes, retained choices, producer
signatures, and the final certificate with the original unplaced block. The last epoch has
reliable links so validators can agree on the ending. See [P-OPEN-1], [P-CARRY-1], [P-REP-1],
and [P-LIVE-1].

### `multimmit_artifacts`

The harness counts support in a signed closing quorum, then changes a report under its
original signature. Each mutation predicts a verdict. Verification with and without cached
messages must agree with that verdict.

This exercises certificate validity in Section 4, including [P-CLOSE-1], [P-ADM-1],
attribution in [P-ACCT-1], [P-VQC-1], and [P-LEAD-1]. Machine tests cover voting choices
and admission.

### `multimmit_algebra`

Incremental tip extraction must agree with explicit path counts and with batch insertion in
reverse order. The fixture shares protocol constructors with the implementation and can
generate tallies that no execution would reach. The comparison covers Section 4 tip extraction
([P-TIPS-1] and [P-LEAD-1]). It leaves certifiability and the final order to other tests.

### `multimmit_marshal`

An independent enumeration of forked paths checks the payment cut. Each round resumes
ordering from a random cut and compares the resulting slots with explicit
`(pass, offset, chain)` positions, with and without payments.

Each run checks one instance of Section 4 ordering. See [P-CLOSE-1], the ordering part of
[P-CONS-1], and [P-MSYNC-1]. Live tests cover agreement, storage recovery, and application
acknowledgements.

### `multimmit_marshal_live`

A scripted committee checks output indices, payment passes, and pruning boundaries under
stalled writes, replacement requests, reordered proofs, and crashes with pending
acknowledgements. The harness supplies trusted proofs and injects a rejection at the verifier.
See [P-MBOUND-1], [P-MRES-1], [P-MSYNC-1], and [P-MDEL-1].

### `multimmit_delivery`

One split validator and two honest producers run through a period of selective routing.
Once delivery is reliable, each honest application's log must match the block identities
and order implied by the first nonempty history record and subsequent finalizations.
After a restart, delivery resumes at the first unacknowledged index.
See [P-CONS-1], [P-MDEL-1], and [P-MBOUND-1].

### `multimmit_marshal_wire`

Replacing a block or record in a generated range must break authentication against the original
head. This checks canonical encoding and content links for [P-MRES-1]. Live service tests
cover request lifetimes and capacity.

### `multimmit_wire`

The harness decodes data, consensus, and certificate envelopes under protocol limits. Every
accepted frame must encode to its original bytes. This covers framing in Sections 4.1 and 4.2
and the decoding checks in [P-ADM-1]. The artifact campaign checks certificate validity.

## Keeping this document current

Run `python3 .github/scripts/check_multimmit_properties_evidence.py` from the workspace root.
CI checks that the cited names exist. Read each test to confirm that it reaches the relevant
code and checks the stated result.

[Multimmit paper]: https://arxiv.org/abs/2607.21021v7
[state machine]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md
[terminology]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#terminology
[Proposal]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#proposal
[Direct vote]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#direct-vote
[Catching up from a later exit]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#catching-up-from-a-later-exit
[Leader finality]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#leader-finality
[equivocation]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#objective-equivocation
[Resource bounds]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#steady-state-resource-proof
[fuzzing guide]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/fuzz/README.md#multimmit-fuzzing
[P-CONS-1]: #agreement-across-replicas
[P-LEAD-1]: #local-leader-finality
[P-TIPS-1]: #safe-and-finalized-tips
[P-COMMIT-1]: #tip-history
[P-VIEW-1]: #votes-and-timeouts
[P-VQC-1]: #view-certificates
[P-SIGN-1]: #signing-choices-across-crashes
[P-ACCT-1]: #equivocation
[P-ADM-1]: #admission
[P-OBS-1]: #observation-order
[P-OWNER-1]: #decision-ownership
[P-ASYNC-1]: #asynchronous-results
[P-EXP-1]: #release-of-local-signatures
[P-PUB-1]: #publication-and-retry
[P-REP-1]: #journal-replay
[P-SNAP-1]: #checkpoint-cuts
[P-STOP-1]: #failure-and-shutdown
[P-BND-1]: #resource-limits
[P-RET-1]: #retirement
[P-RES-1]: #proof-recovery
[P-AUTO-1]: #application-verification
[P-CUST-1]: #custody-on-restart
[P-PIPE-1]: #per-chain-limits
[P-DA-1]: #availability-and-receipts
[P-LIVE-1]: #progress-on-other-chains
[P-BOUND-1]: #consensus-and-application-state
[P-MATTACH-1]: #from-consensus-to-marshal
[P-MSTORE-1]: #durable-storage
[P-MRES-1]: #authenticated-retrieval
[P-MSYNC-1]: #ordering-from-proofs
[P-MDEL-1]: #acknowledged-delivery
[P-MBOUND-1]: #marshal-resource-limits
[P-CLOSE-1]: #closing-an-epoch
[P-OPEN-1]: #selecting-an-ending
[P-CARRY-1]: #continuing-ordinary-chains
