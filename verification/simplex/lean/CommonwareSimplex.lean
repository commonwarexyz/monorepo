import CommonwareSimplex.Holds
import CommonwareSimplex.Interfaces
import CommonwareSimplex.Lawful

/-! # Simplex verification

Checks every extracted claim in `consensus/src/simplex/formal/claims.rs`, every guarantee in
`formal/impl-spec.rs`, and every law of every extracted implementation of a lawful trait.
Checked; nothing here is trusted.
-/

/--
info: checked the claims [causal_rotating_prefix,
 certified_quorum_exclusion,
 conditional_collector_progress,
 crash_preserves_vote_discipline,
 durable_anchor_survives_floor,
 finalization_has_matching_notarization,
 finalize_other_notarized_subject,
 finalized_rotating_prefix,
 fixed_epoch_contains_height,
 handoff_finality_has_anchored_signer,
 handoff_finality_requires_parent,
 permissive_signing,
 pruning_preserves_anchor,
 publication_waits_for_sync,
 replay_preserves_signing_reservations,
 signer_discipline,
 skipped_vote_stays_retired,
 stable_cover_exclusion,
 stable_term_finalize_heals,
 sync_releases_publication,
 vote_subjects_follow_round_evidence,
 withhold_finalize_on_equivocation]
of commonware_verification_simplex.formal.claims
-/
#guard_msgs in
#check_claims commonware_verification_simplex.formal.claims

/--
info: 'CommonwareSimplex.accepted_certificate_epoch' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in
#print axioms CommonwareSimplex.accepted_certificate_epoch

/--
info: checked the claims [admitted_epoch_contains_height,
 catch_up_deadline,
 crash_frontier_safety,
 epoch_parameter_agreement,
 follower_forkchoice,
 frame_admissibility,
 mode_validity,
 multi_epoch_consistency,
 restart_authority,
 retention_covers_lag,
 scheme_upgrade_integrity,
 sign_verify_agreement,
 timing_admissibility,
 verification_verdicts]
of commonware_verification_simplex.impl_spec.guarantees
-/
#guard_msgs (whitespace := lax) in
#check_claims commonware_verification_simplex.impl_spec.guarantees

/--
info: 'CommonwareSimplex.InterfaceProof.serviced_rounds_reach_target' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in
#print axioms CommonwareSimplex.InterfaceProof.serviced_rounds_reach_target

/--
info: checked the laws of
commonware_verification_simplex.formal.environment.harness.FixedEpochs.Insts.Commonware_verification_simplexImpl_specLawfulEpocher
  [contains_height, monotone, adjacent]
commonware_verification_simplex.formal.environment.harness.ThreeFPlusOne.Insts.Commonware_verification_simplexImpl_specLawfulFaults
  [quorum_within, quorum_complements_faults, quorum_exceeds_faults, quorums_share_honest, quorum_honest_exceeds_faults]
-/
#guard_msgs (whitespace := lax) in
#check_lawful commonware_verification_simplex

/--
info: 'CommonwareSimplex.LawfulProof.admitted_height_in_epoch' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in
#print axioms CommonwareSimplex.LawfulProof.admitted_height_in_epoch

/--
info: 'CommonwareSimplex.LawfulProof.fixed_admitted_epoch' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs (whitespace := lax) in
#print axioms CommonwareSimplex.LawfulProof.fixed_admitted_epoch
