//! Run extracted claims through their Rust entry points.

use super::claims::{self, inputs};

#[derive(arbitrary::Arbitrary)]
pub enum Claim {
    SignerDiscipline(inputs::SignerDiscipline<(), ()>),
    PermissiveSigning(inputs::PermissiveSigning),
    FinalizeOtherNotarizedSubject(inputs::FinalizeOtherNotarizedSubject),
    VoteSubjectsFollowRoundEvidence(inputs::VoteSubjectsFollowRoundEvidence),
    WithholdFinalizeOnEquivocation(inputs::WithholdFinalizeOnEquivocation),
    PublicationWaitsForSync(inputs::PublicationWaitsForSync),
    SyncReleasesPublication(inputs::SyncReleasesPublication),
    PruningPreservesAnchor(inputs::PruningPreservesAnchor),
    SkippedVoteStaysRetired(inputs::SkippedVoteStaysRetired),
    DurableAnchorSurvivesFloor(inputs::DurableAnchorSurvivesFloor),
    ReplayPreservesSigningReservations(inputs::ReplayPreservesSigningReservations),
    CrashPreservesVoteDiscipline(inputs::CrashPreservesVoteDiscipline),
    FixedEpochContainsHeight(u64, u64),
    CertifiedQuorumExclusion(inputs::CertifiedQuorumExclusion),
    FinalizationHasMatchingNotarization(inputs::FinalizationHasMatchingNotarization),
    FinalizedRotatingPrefix(inputs::FinalizedRotatingPrefix),
    CausalRotatingPrefix(inputs::CausalRotatingPrefix),
    StableTermFinalizeHeals(inputs::StableTermFinalizeHeals),
    StableCoverExclusion(inputs::StableCoverExclusion),
    HandoffFinalityRequiresParent(inputs::HandoffFinalityRequiresParent),
    HandoffFinalityHasAnchoredSigner(inputs::HandoffFinalityHasAnchoredSigner),
    ConditionalCollectorProgress(inputs::ConditionalCollectorProgress),
}

pub fn check(claim: Claim) -> bool {
    match claim {
        Claim::SignerDiscipline(input) => claims::signer_discipline(input),
        Claim::PermissiveSigning(input) => claims::permissive_signing(&input),
        Claim::FinalizeOtherNotarizedSubject(input) => {
            claims::finalize_other_notarized_subject(&input)
        }
        Claim::VoteSubjectsFollowRoundEvidence(input) => {
            claims::vote_subjects_follow_round_evidence(&input)
        }
        Claim::WithholdFinalizeOnEquivocation(input) => {
            claims::withhold_finalize_on_equivocation(&input)
        }
        Claim::PublicationWaitsForSync(input) => claims::publication_waits_for_sync(&input),
        Claim::SyncReleasesPublication(input) => claims::sync_releases_publication(&input),
        Claim::PruningPreservesAnchor(input) => claims::pruning_preserves_anchor(&input),
        Claim::SkippedVoteStaysRetired(input) => claims::skipped_vote_stays_retired(&input),
        Claim::DurableAnchorSurvivesFloor(input) => claims::durable_anchor_survives_floor(&input),
        Claim::ReplayPreservesSigningReservations(input) => {
            claims::replay_preserves_signing_reservations(input)
        }
        Claim::CrashPreservesVoteDiscipline(input) => {
            claims::crash_preserves_vote_discipline(&input)
        }
        Claim::FixedEpochContainsHeight(length, height) => {
            claims::fixed_epoch_contains_height(length, height)
        }
        Claim::CertifiedQuorumExclusion(input) => claims::certified_quorum_exclusion(&input),
        Claim::FinalizationHasMatchingNotarization(input) => {
            claims::finalization_has_matching_notarization(&input)
        }
        Claim::FinalizedRotatingPrefix(input) => claims::finalized_rotating_prefix(&input),
        Claim::CausalRotatingPrefix(input) => claims::causal_rotating_prefix(&input),
        Claim::StableTermFinalizeHeals(input) => claims::stable_term_finalize_heals(&input),
        Claim::StableCoverExclusion(input) => claims::stable_cover_exclusion(&input),
        Claim::HandoffFinalityRequiresParent(input) => {
            claims::handoff_finality_requires_parent(&input)
        }
        Claim::HandoffFinalityHasAnchoredSigner(input) => {
            claims::handoff_finality_has_anchored_signer(&input)
        }
        Claim::ConditionalCollectorProgress(input) => {
            claims::conditional_collector_progress(&input)
        }
    }
}
