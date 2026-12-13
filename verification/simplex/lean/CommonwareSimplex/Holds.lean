import CommonwareSimplex.EpochBinding
import CommonwareSimplex.Signer
import CommonwareSimplex.Replay
import CommonwareSimplex.Quorum
import CommonwareSimplex.Ancestry
import CommonwareSimplex.CausalAncestry
import CommonwareSimplex.StableTerm
import CommonwareSimplex.Collector

/-! # Simplex claim theorems

Names the checked theorems for the claims in `consensus/src/simplex/formal/claims.rs`.
Checked; nothing here is trusted.
-/

namespace commonware_verification_simplex.formal.claims

theorem signer_discipline.holds : claim% signer_discipline := proofs.signer_discipline_true
theorem permissive_signing.holds : claim% permissive_signing := proofs.permissive_signing_true
theorem finalize_other_notarized_subject.holds : claim% finalize_other_notarized_subject := proofs.finalize_other_notarized_subject_true
theorem vote_subjects_follow_round_evidence.holds : claim% vote_subjects_follow_round_evidence := proofs.vote_subjects_follow_round_evidence_true
theorem withhold_finalize_on_equivocation.holds : claim% withhold_finalize_on_equivocation := proofs.withhold_finalize_on_equivocation_true
theorem publication_waits_for_sync.holds : claim% publication_waits_for_sync := proofs.publication_waits_for_sync_true
theorem sync_releases_publication.holds : claim% sync_releases_publication := proofs.sync_releases_publication_true
theorem pruning_preserves_anchor.holds : claim% pruning_preserves_anchor := proofs.pruning_preserves_anchor_true
theorem skipped_vote_stays_retired.holds : claim% skipped_vote_stays_retired := proofs.skipped_vote_stays_retired_true
theorem durable_anchor_survives_floor.holds : claim% durable_anchor_survives_floor := proofs.durable_anchor_survives_floor_true
theorem replay_preserves_signing_reservations.holds : claim% replay_preserves_signing_reservations := proofs.replay_preserves_signing_reservations_true
theorem crash_preserves_vote_discipline.holds : claim% crash_preserves_vote_discipline := proofs.crash_preserves_vote_discipline_true
theorem certified_quorum_exclusion.holds : claim% certified_quorum_exclusion := proofs.certified_quorum_exclusion_true
theorem finalization_has_matching_notarization.holds : claim% finalization_has_matching_notarization := proofs.finalization_has_matching_notarization_true
theorem finalized_rotating_prefix.holds : claim% finalized_rotating_prefix := proofs.finalized_rotating_prefix_true
theorem causal_rotating_prefix.holds : claim% causal_rotating_prefix := proofs.causal_rotating_prefix_true
theorem stable_term_finalize_heals.holds : claim% stable_term_finalize_heals := proofs.stable_term_finalize_heals_true
theorem stable_cover_exclusion.holds : claim% stable_cover_exclusion := proofs.stable_cover_exclusion_true
theorem handoff_finality_requires_parent.holds : claim% handoff_finality_requires_parent := proofs.handoff_finality_requires_parent_true
theorem handoff_finality_has_anchored_signer.holds : claim% handoff_finality_has_anchored_signer := proofs.handoff_finality_has_anchored_signer_true
theorem conditional_collector_progress.holds : claim% conditional_collector_progress := proofs.conditional_collector_progress_true

end commonware_verification_simplex.formal.claims
