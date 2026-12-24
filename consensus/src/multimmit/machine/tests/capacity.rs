//! Bounded capacity tests for self-certifying view proofs, re-anchoring, and chain positions.

use super::fixtures::{
    Harness, TEST_RESOURCES, TestMachine, admit, attestation, digest, drain_da_choices,
    durable_effect, frontier_chain, leader, leader_extending_vqc, lqc, no_vote, nullify, observe,
    offer_eligible, resigned, role_attestation, self_certifying_view_proofs, sign_job,
    sign_request, start_profile, symbolic_da_certificate, symbolic_nullification, view_messages,
    view_vote, vqc, vqc_variant,
};
use crate::{
    Epochable as _,
    multimmit::{
        config::{
            EARLY_ARTIFACTS_PER_SIGNER, HEIGHT_WINDOW_PIPELINES, Profile, ResourceLimits, Role,
            Tuning, VERIFIED_BLOCKS_PER_HEIGHT,
        },
        machine::{
            capability::{Capability, ObservedBlock, ValidatorCommand},
            durability::{DurableEffect, SignEffect, SignRequest, SigningCompletion},
            input::{Input, ObservationStatus, Rejection, Step, StepStatus},
            testing::{
                CapabilitiesExt as _, CapabilityExt as _, Drive as _, EffectExt, MachineExt as _,
                SymbolicVerifier, Until, cohort, fixtures::TestConfig,
            },
        },
        mocks::FnDsa,
        types::{
            Artifact, ChainId, DaVote, LeaderBlock, PathLimits, SignedLeaderBlock,
            SignedTransactionBlock, TransactionBlockHeader, Vote,
        },
    },
    types::{Height, Participant, Round, View, ViewDelta},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_utils::NZUsize;
use core::num::NonZeroUsize;
use std::sync::Arc;

#[test]
fn far_future_lqc_reanchors_a_lagging_machine() {
    // A validator stuck at its first view receives an L-QC from a view far past its retention
    // window. An L-QC is self-certifying finality evidence, so holding one must re-anchor the
    // machine at the newer frontier.
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    assert_eq!(machine.inspect().view(), View::new(1));

    let proposed = leader(&machine, 300);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &proposed, signer))
        .collect::<Vec<_>>();
    let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
    let verification = observe(&mut machine, certificate);
    let completed = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(completed);

    let inspection = machine.inspect();
    assert!(
        inspection.finality_floor() >= View::new(300),
        "a far-future L-QC must re-anchor the machine: floor {} view {}",
        inspection.finality_floor(),
        inspection.view()
    );
}

#[test]
fn future_vote_flood_does_not_starve_reanchoring_lqcs() {
    // A node far behind the cluster receives enough future-view votes to fill the bounded future
    // index before the once-per-view L-QC arrives. The L-QC must still be admitted, because only a
    // new anchor drains the future index and a node that rejected it would never catch up.
    let limits = TEST_RESOURCES
        .with_max_inflight_verifications(NZUsize!(3))
        .with_max_future_view_distance(64)
        .with_max_future_artifacts(NZUsize!(8))
        .with_max_finality_pools(NonZeroUsize::new(69).unwrap());
    let profile = Harness::validator(5)
        .participants(6)
        .resources(limits)
        .retention(ViewDelta::new(2))
        .profile();
    let (mut machine, _) = start_profile(profile);
    assert_eq!(machine.inspect().view(), View::new(1));

    // Eight future votes for distinct far views exhaust the future index.
    for view in 30..38u64 {
        let proposed = leader(&machine, view);
        let artifact = Artifact::Vote(view_vote(&machine, &proposed, 0));
        let verification = observe(&mut machine, artifact);
        machine.verify(&verification, true, Until::CursorAdvance);
    }

    // The re-anchoring L-QC arrives after the flood and must be admitted and advance the machine.
    let proposed = leader(&machine, 60);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &proposed, signer))
        .collect::<Vec<_>>();
    let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
    let step = machine
        .step(cohort::<Sha256, _>(vec![certificate]))
        .unwrap();
    let StepStatus::Observed(results) = step.status() else {
        panic!("one observed artifact must return an observation result");
    };
    assert_eq!(
        results[0].status(),
        ObservationStatus::Scheduled,
        "a full future index must not reject self-certifying finality evidence"
    );
    let [Capability::Verify(job)] = step.capabilities() else {
        panic!("the admitted L-QC must emit one verification job");
    };
    let job = job.clone();
    let completed = machine.verify(&job, true, Until::CursorAdvance);
    machine.drain_persisting(completed);
    let inspection = machine.inspect();
    assert!(
        inspection.finality_floor() >= View::new(60),
        "an admitted L-QC must re-anchor the machine: floor {} view {}",
        inspection.finality_floor(),
        inspection.view()
    );
}

#[test]
fn producer_saturation_preserves_critical_and_proof_admission() {
    for (cache, jobs, rejection) in [
        (32, 3, Rejection::VerificationJobsFull),
        (9, 32, Rejection::ArtifactCacheFull),
    ] {
        for proof in 0..3 {
            let resources = ResourceLimits::new(
                NonZeroUsize::new(16 * 1024).unwrap(),
                NonZeroUsize::new(cache).unwrap(),
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(jobs).unwrap(),
                2,
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(8).unwrap(),
                NonZeroUsize::new(32).unwrap(),
            );
            let (mut machine, _) = Harness::observer()
                .participants(6)
                .resources(resources)
                .start();

            // DA certificates fill either the verification jobs or the artifact cache.
            let mut saturated = false;
            for header in frontier_chain(&machine, 32) {
                let artifact = Artifact::DaCertificate(symbolic_da_certificate(header, 0));
                let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
                let StepStatus::Observed(results) = step.status() else {
                    panic!("one observed certificate must return an observation result");
                };
                if results[0].status() == ObservationStatus::Rejected(rejection) {
                    saturated = true;
                    break;
                }
                assert_eq!(results[0].status(), ObservationStatus::Scheduled);
            }
            assert!(saturated);

            // A view message and each self-certifying view proof are still scheduled within
            // both bounds.
            let message = Artifact::NoVote(no_vote(&machine, View::new(1), 0));
            let proof = self_certifying_view_proofs(&machine, View::new(2))[proof].clone();
            for artifact in [message, proof] {
                let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
                let StepStatus::Observed(results) = step.status() else {
                    panic!("one observed view artifact must return an observation result");
                };
                assert_eq!(results[0].status(), ObservationStatus::Scheduled);
                assert!(machine.inspect().cached_artifacts() <= cache);
                assert!(machine.inspect().verification_jobs().len() <= jobs);
            }
        }
    }
}

#[test]
fn verification_capacity_does_not_starve_self_certifying_view_proofs() {
    for proof in 0..3 {
        let profile = Harness::validator(5)
            .participants(6)
            .resources(TEST_RESOURCES.with_max_inflight_verifications(NZUsize!(2)))
            .profile();
        let (mut machine, _) = start_profile(profile);

        // The no-vote fills the verification capacity open to view messages, so the nullify is
        // rejected.
        let first = machine
            .step(cohort::<Sha256, _>(vec![Artifact::NoVote(no_vote(
                &machine,
                View::new(1),
                0,
            ))]))
            .unwrap();
        assert!(matches!(
            first.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Scheduled
        ));

        let second = machine
            .step(cohort::<Sha256, _>(vec![Artifact::Nullify(nullify(
                &machine,
                View::new(1),
                1,
            ))]))
            .unwrap();
        assert!(matches!(
            second.status(),
            StepStatus::Observed(results)
                if results[0].status()
                    == ObservationStatus::Rejected(Rejection::VerificationJobsFull)
        ));

        // A self-certifying view proof is still scheduled.
        let artifact = self_certifying_view_proofs(&machine, View::new(2))[proof].clone();
        let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Scheduled
        ));
        assert_eq!(machine.inspect().verification_jobs().len(), 2);
    }
}

#[test]
fn artifact_capacity_does_not_starve_self_certifying_view_proofs() {
    let resources = ResourceLimits::new(
        NonZeroUsize::new(16 * 1024).unwrap(),
        NonZeroUsize::new(9).unwrap(),
        NonZeroUsize::new(9).unwrap(),
        NonZeroUsize::new(2).unwrap(),
        2,
        NonZeroUsize::new(8).unwrap(),
        NonZeroUsize::new(8).unwrap(),
        NonZeroUsize::new(32).unwrap(),
    );
    for proof in 0..3 {
        let (mut machine, _) = Harness::validator(5)
            .participants(6)
            .resources(resources)
            .start();
        let view = View::new(1);

        // Ordinary view messages fill every cache slot open to them.
        let mut artifacts = (0..6)
            .map(|signer| Artifact::NoVote(no_vote(&machine, view, signer)))
            .collect::<Vec<_>>();
        artifacts.extend((0..3).map(|signer| Artifact::Nullify(nullify(&machine, view, signer))));
        let step = machine.step(cohort::<Sha256, _>(artifacts)).unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results.iter().filter(|result| {
                    result.status() == ObservationStatus::Scheduled
                }).count() == 6
                    && results[6].status()
                        == ObservationStatus::Rejected(Rejection::ArtifactCacheFull)
        ));
        let inspection = machine.inspect();
        assert_eq!(inspection.cached_artifacts(), 6);
        assert_eq!(inspection.future_artifacts(), 0);

        // Two reserved local signatures take cache slots of their own.
        let round = Round::new(machine.profile().protocol().epoch(), view);
        machine
            .reserve_test_effect(DurableEffect::Sign(SignEffect::new(Arc::from([
                SignRequest::NoVote { round },
                SignRequest::Nullify { round },
            ]))))
            .unwrap();
        assert_eq!(machine.local_artifact_reservations(), 2);

        // A self-certifying view proof still fits, and its slot covers its durable publication.
        let artifact = self_certifying_view_proofs(&machine, View::new(2))[proof].clone();
        let step = machine
            .step(cohort::<Sha256, _>(vec![artifact.clone()]))
            .unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Scheduled
        ));
        let inspection = machine.inspect();
        assert_eq!(
            inspection.cached_artifacts() + machine.local_artifact_reservations(),
            resources.max_cached_artifacts()
        );
        assert!(inspection.verification_jobs().len() <= resources.max_inflight_verifications());
        machine
            .reserve_test_effect(DurableEffect::broadcast(Arc::new(artifact)))
            .expect("the proof's reserved cache slot must cover durable publication");
    }
}

#[test]
fn proof_capacity_does_not_invalidate_reserved_local_completion() {
    let resources = ResourceLimits::new(
        NonZeroUsize::new(16 * 1024).unwrap(),
        NonZeroUsize::new(9).unwrap(),
        NonZeroUsize::new(9).unwrap(),
        NonZeroUsize::new(4).unwrap(),
        2,
        NonZeroUsize::new(8).unwrap(),
        NonZeroUsize::new(8).unwrap(),
        NonZeroUsize::new(32).unwrap(),
    );
    let (mut machine, _) = Harness::validator(5)
        .participants(6)
        .resources(resources)
        .start();
    let view = View::new(1);

    // Ordinary nullifies and a self-certifying view proof are scheduled.
    let ordinary = (0..6)
        .map(|signer| Artifact::Nullify(nullify(&machine, view, signer)))
        .collect();
    let observed = machine.step(cohort::<Sha256, _>(ordinary)).unwrap();
    assert!(matches!(
        observed.status(),
        StepStatus::Observed(results)
            if results.iter().all(|result| result.status() == ObservationStatus::Scheduled)
    ));

    let proof = self_certifying_view_proofs(&machine, View::new(2))[0].clone();
    let observed = machine.step(cohort::<Sha256, _>(vec![proof])).unwrap();
    assert!(matches!(
        observed.status(),
        StepStatus::Observed(results)
            if results[0].status() == ObservationStatus::Scheduled
    ));

    // A reserved no-vote signature takes a cache slot, and a second proof fills the cache.
    let round = Round::new(machine.profile().protocol().epoch(), view);
    let reserved = machine
        .reserve_test_effect(DurableEffect::sign(SignRequest::NoVote { round }))
        .unwrap();
    let sign = sign_job(&reserved);
    assert_eq!(machine.local_artifact_reservations(), 1);

    let proof = self_certifying_view_proofs(&machine, View::new(3))[2].clone();
    let observed = machine.step(cohort::<Sha256, _>(vec![proof])).unwrap();
    assert!(matches!(
        observed.status(),
        StepStatus::Observed(results)
            if results[0].status() == ObservationStatus::Scheduled
    ));
    assert_eq!(
        machine.inspect().cached_artifacts() + machine.local_artifact_reservations(),
        resources.max_cached_artifacts()
    );

    // The signed no-vote still lands in its reserved slot and becomes ready.
    let artifact = Artifact::NoVote(no_vote(&machine, view, 5));
    let id = artifact.id::<Sha256>();
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(artifact)],
        )))
        .unwrap();
    machine.settle(completed, Until::CursorAdvance);
    assert!(machine.inspect().ready_artifacts().contains(&id));
    assert!(
        machine.inspect().cached_artifacts() + machine.local_artifact_reservations()
            <= resources.max_cached_artifacts()
    );
}

/// Sends the machine everything peers can legally make it hold for `view`, with many valid
/// encodings of each statement that has more than one, starting at `coins`.
///
/// Every signer contradicts itself, and the leader proposes twice. The abstentions arrive first, so
/// no quorum forms around either proposal.
fn fill_view(machine: &mut TestMachine, view: View, coins: u64) {
    let copies = 2 * machine.profile().codec().participants() as u64;
    let participants = machine.profile().codec().participants() as u32;
    let owner = machine.profile().protocol().leader(view);
    let base = leader(machine, view.get());
    let forked = LeaderBlock::new(
        base.round(),
        base.parent(),
        digest(b"history nobody holds"),
        base.proposals().to_vec(),
        machine.profile().codec(),
    )
    .unwrap();
    let mut artifacts = (0..participants)
        .map(|signer| Artifact::NoVote(no_vote(machine, view, signer)))
        .collect::<Vec<_>>();
    for block in [&base, &forked] {
        let signed = SignedLeaderBlock::new(block.clone(), attestation(owner.get()));
        artifacts.push(Artifact::LeaderBlock(signed));
    }
    for signer in 0..participants {
        // The second vote is the signer's third statement, so it must not be held.
        artifacts.push(Artifact::Vote(view_vote(machine, &base, signer)));
        artifacts.push(Artifact::Vote(view_vote(machine, &forked, signer)));
    }
    for coins in coins..coins + copies {
        artifacts.extend((0..2).map(|signer| resigned(machine, view, signer, coins)));
        let proof = symbolic_nullification(machine, view, coins);
        artifacts.push(Artifact::Nullification(proof));
        artifacts.push(vqc_variant(machine, &base, coins));
    }
    for artifact in artifacts {
        admit(machine, artifact);
    }
}

/// The chain whose producer stays honest while peers fill the cache.
const HONEST_CHAIN: ChainId = ChainId::new(2);

/// Fills the height window of every chain but [`HONEST_CHAIN`] with forks, and this node's own
/// chain with a vote from each peer at every height.
fn fill_chains(machine: &mut TestMachine) {
    let protocol = machine.profile().protocol().clone();
    let chains = protocol.codec_config().chain_ids();
    for chain in chains.filter(|chain| *chain != HONEST_CHAIN) {
        let producer = protocol.producer(chain).unwrap();
        for height in 1..=machine.profile().height_window(chain) {
            let headers = (0..=VERIFIED_BLOCKS_PER_HEIGHT)
                .map(|marker| {
                    TransactionBlockHeader::new(
                        protocol.epoch(),
                        chain,
                        Height::new(height),
                        digest(format!("fork parent {height}").as_bytes()),
                        digest(format!("fork {height} {marker}").as_bytes()),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            for header in &headers {
                let block =
                    SignedTransactionBlock::new(header.clone(), attestation(producer.get()));
                admit(machine, Artifact::TransactionBlock(block));
            }
            for header in &headers {
                for signer in 0..protocol.codec_config().participants() as u32 {
                    let vote = DaVote::new(header.clone(), role_attestation(signer));
                    admit(machine, Artifact::DaVote(vote));
                }
            }
        }
    }
}

#[test]
fn a_cache_holding_every_legal_input_still_makes_progress() {
    // Derive the limits as production does, with a short window so the fill stays small.
    let profile = Profile::new::<FnDsa>(
        TestConfig::new(6).build(),
        Role::Validator(Participant::new(5)),
        Tuning {
            view_retention: ViewDelta::new(4),
            ..Tuning::default()
        },
    )
    .unwrap();
    let (mut machine, start) = start_profile(profile);
    machine.drain_persisting(start);

    // Leave views by nullification only, so finality frees nothing, and keep filling the current
    // view and the ones ahead. Held artifacts must stop growing once the window is full.
    fill_chains(&mut machine);
    let holds = |machine: &TestMachine| {
        machine.assert_artifact_indices();
        assert_eq!(machine.inspect().finality_floor(), View::zero());
        (
            machine.inspect().cached_artifacts(),
            machine.views.retained_records(),
        )
    };
    let distance = machine.profile().resources().max_future_view_distance();
    let mut held = Vec::new();
    for view in 1..=12u64 {
        // Send every statement again in other encodings until every place is taken. Proofs may
        // first displace messages from the future index.
        let mut full = holds(&machine);
        for pass in 1.. {
            for view in view.saturating_sub(4).max(1)..=view + distance {
                fill_view(&mut machine, View::new(view), pass * 1_000);
            }
            let now = holds(&machine);
            if now == full {
                break;
            }
            assert!(
                pass < 4,
                "another encoding must take no place: {full:?} {now:?}"
            );
            full = now;
        }
        held.push(full);
        let exit = symbolic_nullification(&machine, View::new(view), 0);
        admit(&mut machine, Artifact::Nullification(exit));
        assert!(machine.inspect().view() > View::new(view));
    }

    // The leader schedule repeats, so a full window holds the same after each round of it.
    let round = machine.profile().codec().participants();
    let full = held[held.len() - 1];
    assert!(
        held.iter().zip(&held[round..]).all(|(a, b)| a == b),
        "a full window must hold no more however long the flood lasts: {held:?}"
    );

    // The limit covers everything peers can make the machine hold at once.
    let resources = machine.profile().resources();
    assert!(
        full.0 + machine.local_artifact_reservations() < resources.remote_artifact_capacity(),
        "{} held artifacts must leave room in {}",
        full.0,
        resources.remote_artifact_capacity()
    );
    assert_honest_progress(&mut machine, full.0);
}

/// Checks that a machine holding `pinned` Byzantine artifacts still makes honest progress:
/// it follows the network through external view proofs, assembles a view certificate from a
/// quorum of honest votes, and admits another producer's block.
fn assert_honest_progress(machine: &mut TestMachine, pinned: usize) {
    let protocol = machine.profile().protocol().clone();

    // The machine must still follow the network through external view proofs.
    let first = machine.inspect().view().get();
    let target = View::new(first + 8);
    let mut proof_statuses = Vec::new();
    for view in first..target.get() {
        let proof = symbolic_nullification(machine, View::new(view), view);
        let (status, _) = admit(machine, Artifact::Nullification(proof));
        proof_statuses.push(status);
    }
    let view = machine.inspect().view();

    // A quorum of honest votes must still assemble a view certificate in the current view.
    let proposed = leader(machine, view.get());
    let proposal = SignedLeaderBlock::new(proposed.clone(), attestation(0));
    let (proposal_status, _) = admit(machine, Artifact::LeaderBlock(proposal));
    let mut vote_statuses = Vec::new();
    let mut aggregated = false;
    for signer in 0..5 {
        let vote = Artifact::Vote(view_vote(machine, &proposed, signer));
        let (status, capabilities) = admit(machine, vote);
        vote_statuses.push(status);
        aggregated |= capabilities.has(|capability| capability.is_aggregate_vqc());
    }

    // Another producer's chain must still make progress.
    let honest_producer = protocol.producer(HONEST_CHAIN).unwrap();
    let honest = TransactionBlockHeader::new(
        protocol.epoch(),
        HONEST_CHAIN,
        Height::new(1),
        protocol.genesis().tips()[HONEST_CHAIN.index()].digest(),
        digest(b"honest body"),
    )
    .unwrap();
    let honest = SignedTransactionBlock::new(honest, attestation(honest_producer.get()));
    let (honest_status, _) = admit(machine, Artifact::TransactionBlock(honest));

    let scheduled = |status: &ObservationStatus| *status == ObservationStatus::Scheduled;
    assert!(
        view >= target
            && scheduled(&proposal_status)
            && vote_statuses.iter().all(scheduled)
            && aggregated
            && scheduled(&honest_status),
        "honest admission must survive {pinned} pinned artifacts from one participant: \
         nullifications {proof_statuses:?} reach view {view}, view {view} proposal \
         {proposal_status:?}, votes {vote_statuses:?}, V-QC aggregation {aggregated}, chain {} \
         block {honest_status:?}",
        HONEST_CHAIN.get(),
    );
}

#[test]
fn a_byzantine_producer_holds_at_most_its_height_window() {
    // The producer of chain 1 forks at every height of its window, more times than a position
    // keeps. This is the most a producer can pin inside its window.
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let protocol = machine.profile().protocol().clone();
    let chain = ChainId::new(1);
    let producer = protocol.producer(chain).unwrap();
    let window = protocol.codec_config().pipeline_depth() as u64 * HEIGHT_WINDOW_PIPELINES;
    let fork = |height: u64, marker: usize| {
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            chain,
            Height::new(height),
            digest(format!("fork parent {height}").as_bytes()),
            digest(format!("fork {height} {marker}").as_bytes()),
        )
        .unwrap();
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            header,
            attestation(producer.get()),
        ))
    };
    for height in 1..=window {
        let forks = (0..=VERIFIED_BLOCKS_PER_HEIGHT)
            .map(|marker| fork(height, marker))
            .collect::<Vec<_>>();
        let step = machine.step(cohort::<Sha256, _>(forks)).unwrap();
        let job = step
            .find(|capability| match capability {
                Capability::Verify(job) => Some(job.clone()),
                _ => None,
            })
            .expect("in-window forks must enter verification");
        machine.verify(&job, true, Until::CursorAdvance);
    }

    // A fork one height past the window is rejected.
    let (beyond, _) = admit(&mut machine, fork(window + 1, 0));
    assert_eq!(beyond, ObservationStatus::Rejected(Rejection::FutureHeight));

    // The cache holds one position's worth of forks per height, and honest work still progresses.
    let pinned = machine.inspect().cached_artifacts();
    assert_eq!(pinned, VERIFIED_BLOCKS_PER_HEIGHT * window as usize);
    assert_honest_progress(&mut machine, pinned);
}

#[test]
fn a_deep_pipeline_producer_holds_at_most_its_height_window() {
    // Chain 1 runs a pipeline far deeper than the view retention, so its height window is wider
    // than the block slots the per-participant cache budget sets aside for one chain.
    let chain = ChainId::new(1);
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[chain.index()] = PathLimits::new(2048, 1);
    let profile = Profile::new::<FnDsa>(
        TestConfig::new(6).chain_limits(limits).build(),
        Role::Validator(Participant::new(5)),
        Tuning::default(),
    )
    .unwrap();
    let window = profile.height_window(chain);
    let (mut machine, start) = start_profile(profile);
    machine.drain_persisting(start);
    let protocol = machine.profile().protocol().clone();
    let producer = protocol.producer(chain).unwrap();

    // One linked run with withheld bodies pins every header in the window without proving
    // equivocation, so the producer is never quarantined.
    let mut parent = protocol.genesis().tips()[chain.index()].digest();
    for height in 1..=window {
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            chain,
            Height::new(height),
            parent,
            digest(format!("body {height}").as_bytes()),
        )
        .unwrap();
        parent = header.digest::<Sha256>();
        let block = SignedTransactionBlock::new(header, attestation(producer.get()));
        let (status, effects) = admit(&mut machine, Artifact::TransactionBlock(block));
        assert_eq!(
            status,
            ObservationStatus::Scheduled,
            "height {height} must be scheduled"
        );
        assert!(!effects.has(|effect| effect.is_quarantine()));
    }
    let pinned = machine.inspect().cached_artifacts();
    assert_eq!(pinned, window as usize);
    assert_honest_progress(&mut machine, pinned);
}

#[test]
fn verified_forks_per_height_are_bounded() {
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let protocol = machine.profile().protocol().clone();
    let chain = ChainId::new(1);
    let producer = protocol.producer(chain).unwrap();
    let parent = protocol.genesis().tips()[chain.index()].digest();
    let fork = |marker: usize| {
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            chain,
            Height::new(1),
            parent,
            digest(format!("fork {marker}").as_bytes()),
        )
        .unwrap();
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            header,
            attestation(producer.get()),
        ))
    };

    // Unverified blocks do not count toward the bound, so a whole batch of forks is scheduled.
    let forks = (0..=VERIFIED_BLOCKS_PER_HEIGHT)
        .map(fork)
        .collect::<Vec<_>>();
    let step = machine.step(cohort::<Sha256, _>(forks)).unwrap();
    let StepStatus::Observed(results) = step.status() else {
        panic!("observed forks must return observation results");
    };
    assert!(
        results
            .iter()
            .all(|result| result.status() == ObservationStatus::Scheduled)
    );
    let verified = machine.verify(&step.verify_job(), true, Until::CursorAdvance);

    // The forks prove the producer equivocated, and only the bound stays retained.
    assert!(verified.has(|capability| matches!(
        capability,
        Capability::Quarantine(participants) if participants == &[producer]
    )));
    assert_eq!(
        machine.inspect().cached_artifacts(),
        VERIFIED_BLOCKS_PER_HEIGHT
    );
    let step = machine
        .step(cohort::<Sha256, _>(vec![fork(
            VERIFIED_BLOCKS_PER_HEIGHT + 1,
        )]))
        .unwrap();
    assert!(matches!(
        step.status(),
        StepStatus::Observed(results)
            if results[0].status() == ObservationStatus::Rejected(Rejection::PositionFull)
    ));
}

#[test]
fn forged_pending_blocks_cannot_crowd_out_the_honest_block() {
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let protocol = machine.profile().protocol().clone();
    let chain = ChainId::new(1);
    let producer = protocol.producer(chain).unwrap();
    let parent = protocol.genesis().tips()[chain.index()].digest();
    let header = |label: &str| {
        TransactionBlockHeader::new(
            protocol.epoch(),
            chain,
            Height::new(1),
            parent,
            digest(label.as_bytes()),
        )
        .unwrap()
    };
    let block = |header| {
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            header,
            attestation(producer.get()),
        ))
    };
    let verify_job = |step: &Step<FnDsa, Digest>| {
        let StepStatus::Observed(results) = step.status() else {
            panic!("observed blocks must return observation results");
        };
        assert!(
            results
                .iter()
                .all(|result| result.status() == ObservationStatus::Scheduled)
        );
        step.verify_job()
    };

    // Before the honest block verifies, a forger sends more blocks than the bound, each claiming
    // the producer's signature.
    let forged = (0..=VERIFIED_BLOCKS_PER_HEIGHT)
        .map(|marker| block(header(&format!("forged {marker}"))))
        .collect::<Vec<_>>();
    let forged_job = verify_job(&machine.step(cohort::<Sha256, _>(forged.clone())).unwrap());

    // Pending blocks do not count toward the bound, so the honest block is still admitted.
    let honest = header("honest");
    let honest_job = verify_job(
        &machine
            .step(cohort::<Sha256, _>(vec![block(honest.clone())]))
            .unwrap(),
    );
    let mut verifier = SymbolicVerifier::new(true);
    for artifact in &forged {
        verifier.set(artifact.id::<Sha256>(), false);
    }
    let rejected = machine
        .step(Input::Verified(verifier.complete(&forged_job)))
        .unwrap();
    machine.settle(rejected, Until::CursorAdvance);
    let verified = machine
        .step(Input::Verified(verifier.complete(&honest_job)))
        .unwrap();
    let verified = machine.settle(verified, Until::CursorAdvance);
    assert_eq!(machine.inspect().cached_artifacts(), 1);

    // The node DA-votes the honest block.
    let routed = verified
        .find(|capability| match capability {
            Capability::Validator(
                _,
                ValidatorCommand::Observe(ObservedBlock {
                    id,
                    observation,
                    block,
                    custodied,
                }),
            ) => Some((*id, *observation, Arc::clone(block), *custodied)),
            _ => None,
        })
        .expect("the verified honest block must route to its chain plane");
    let opened = offer_eligible(&mut machine, chain.get(), &[routed]);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, vec![honest]);
}

#[test]
fn evicting_a_waiting_vote_discards_its_view_record() {
    let limits = TEST_RESOURCES
        .with_max_future_view_distance(16)
        .with_max_future_artifacts(NZUsize!(16))
        .with_max_finality_pools(NZUsize!(64));
    let profile = Harness::observer()
        .participants(6)
        .resources(limits)
        .profile();
    let (mut machine, _) = start_profile(profile);
    let baseline = machine.views.retained_records();
    let count = EARLY_ARTIFACTS_PER_SIGNER as u64;
    let farthest_view = View::new(3 + count - 1);

    let mut farthest_id = None;
    for offset in 0..count {
        let view = 3 + offset;
        let proposed = leader(&machine, view);
        let vote = Artifact::Vote(view_vote(&machine, &proposed, 0));
        farthest_id = Some(vote.id::<Sha256>());
        let verification = observe(&mut machine, vote);
        machine.verify(&verification, true, Until::CursorAdvance);
    }
    let farthest_id = farthest_id.unwrap();
    assert!(machine.store.artifacts.contains_key(&farthest_id));
    assert!(machine.views.recorded_views().contains(&farthest_view));
    assert_eq!(
        machine.views.retained_records(),
        baseline + EARLY_ARTIFACTS_PER_SIGNER
    );

    // A closer waiting vote from the same signer evicts its farthest-ahead waiting vote through
    // surplus_early. The evicted vote's view record must be discarded with it.
    let closer_leader = leader(&machine, 2);
    let closer = Artifact::Vote(view_vote(&machine, &closer_leader, 0));
    let verification = observe(&mut machine, closer);
    machine.verify(&verification, true, Until::CursorAdvance);

    assert!(!machine.store.artifacts.contains_key(&farthest_id));
    assert!(!machine.views.recorded_views().contains(&farthest_view));
    assert_eq!(
        machine.views.retained_records(),
        baseline + EARLY_ARTIFACTS_PER_SIGNER
    );
}

#[test]
fn withheld_da_certificates_on_a_deep_pipeline_leave_room_for_view_signing() {
    let chain = ChainId::new(1);
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[chain.index()] = PathLimits::new(2, 1).with_pipeline_window(400).unwrap();
    let profile = Profile::new::<FnDsa>(
        TestConfig::new(6).chain_limits(limits).build(),
        Role::Validator(Participant::new(5)),
        Tuning::default(),
    )
    .unwrap();
    let (mut machine, start) = start_profile(profile);
    machine.drain_persisting(start);
    let protocol = machine.profile().protocol().clone();
    let producer = protocol.producer(chain).unwrap();

    // Drip 400 valid available blocks on chain 1 without ever publishing a DA certificate. Each
    // block generates one durable DA-vote publication whose discharge waits on a certificate.
    let mut parent = protocol.genesis().tips()[chain.index()].digest();
    let mut all_routed = Vec::new();
    for height in 1..=400 {
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            chain,
            Height::new(height),
            parent,
            digest(format!("withheld cert block {height}").as_bytes()),
        )
        .unwrap();
        parent = header.digest::<Sha256>();
        let block = SignedTransactionBlock::new(header, attestation(producer.get()));
        let (_, effects) = admit(&mut machine, Artifact::TransactionBlock(block));
        let routed = effects
            .find(|capability| match capability {
                Capability::Validator(
                    _,
                    ValidatorCommand::Observe(ObservedBlock {
                        id,
                        observation,
                        block,
                        custodied,
                    }),
                ) => Some((*id, *observation, Arc::clone(block), *custodied)),
                _ => None,
            })
            .expect("the verified block must route to its chain plane");
        all_routed.push(routed);
        let opened = offer_eligible(&mut machine, chain.get(), &all_routed);
        let released = machine.drain_persisting(opened);
        let sign = released
            .find(|capability| match capability {
                Capability::Released(job) if job.request().sign_requests().is_some() => {
                    Some(job.clone())
                }
                _ => None,
            })
            .expect("each available block within the pipeline window must reserve a DA vote");
        let signed = sign
            .request()
            .sign_requests()
            .unwrap()
            .iter()
            .map(|request| {
                let SignRequest::DaVote(block) = request else {
                    panic!("expected a DA vote signing request at height {height}");
                };
                Arc::new(Artifact::DaVote(DaVote::new(
                    block.header().clone(),
                    role_attestation(5),
                )))
            })
            .collect();
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                sign.issued(),
                signed,
            )))
            .unwrap();
        machine.drain_persisting(completed);
    }
    assert!(machine.inspect().outbox().len() >= 400);

    // Even with all 400 uncertified DA-vote publications in the durable outbox, the validator can
    // still sign a vote for the current view's honest leader.
    let proposed = leader(&machine, 1);
    let owner = protocol.leader(View::new(1));
    let (_, effects) = admit(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(proposed, attestation(owner.get()))),
    );
    assert!(
        effects.iter().any(|effect| matches!(
            durable_effect(effect).and_then(EffectExt::sign_one),
            Some(SignRequest::Vote(vote)) if vote.round().view() == View::new(1)
        )),
        "current-view voting must still fit when a deep pipeline holds back DA certificates"
    );
}

#[test]
fn long_vqc_only_stretch_leaves_room_for_view_signing() {
    let profile = Profile::new::<FnDsa>(
        TestConfig::new(6).build(),
        Role::Validator(Participant::new(5)),
        Tuning {
            view_retention: ViewDelta::new(400),
            ..Tuning::default()
        },
    )
    .unwrap();
    let (mut machine, start) = start_profile(profile);
    machine.drain_persisting(start);
    let protocol = machine.profile().protocol().clone();

    // Advance 300 consecutive views via V-QCs that include one NoVote (so no L-QC forms and
    // retired_view stays behind by the full retention window), accumulating own-message duties.
    let mut parent = None;
    let mut own_leader_view = None;
    for view_num in 1..=300u64 {
        let view = View::new(view_num);
        let (proposed, sign) = if let Some((proposed, sign)) = own_leader_view.take() {
            (proposed, sign)
        } else {
            let proposed = parent.as_ref().map_or_else(
                || leader(&machine, view_num),
                |vqc| leader_extending_vqc(&machine, view_num, vqc).0,
            );
            let owner = protocol.leader(view);
            let (_, effects) = admit(
                &mut machine,
                Artifact::LeaderBlock(SignedLeaderBlock::new(
                    proposed.clone(),
                    attestation(owner.get()),
                )),
            );
            let sign = effects
                .find(|capability| match capability {
                    Capability::Released(job) if job.request().sign_one().is_some() => {
                        Some(job.clone())
                    }
                    _ => None,
                })
                .expect("validator 5 must still be able to stage a vote");
            (proposed, sign)
        };
        let SignRequest::Vote(body) = sign_request(&sign) else {
            panic!("validator 5 must still be able to stage a vote in view {view_num}");
        };
        let signed = Artifact::Vote(Vote::new(body.clone(), attestation(5)));
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                sign.issued(),
                vec![Arc::new(signed)],
            )))
            .unwrap();
        machine.drain_persisting(completed);

        // Exit view_num with a V-QC carrying four votes and one NoVote (no L-QC possible).
        let messages = view_messages(&machine, &proposed, &[0, 1, 2, 3], &[4]);
        let exit = vqc(&machine, proposed, &messages);
        let (_, exit_effects) = admit(&mut machine, Artifact::Vqc(exit.clone()));
        assert_eq!(machine.inspect().view(), view.next());
        // If validator 5 leads the next view, complete its staged proposal signing and keep the
        // resulting vote signing job for the next iteration.
        if let Some(sign) = exit_effects.find(|capability| match capability {
            Capability::Released(job) if job.request().sign_one().is_some() => Some(job.clone()),
            _ => None,
        }) && let SignRequest::LeaderBlock(proposal) = sign_request(&sign)
        {
            let proposed = proposal.block().clone();
            let signed =
                Artifact::LeaderBlock(SignedLeaderBlock::new(proposed.clone(), attestation(5)));
            let completed = machine
                .step(Input::SigningCompleted(SigningCompletion::new(
                    sign.issued(),
                    vec![Arc::new(signed)],
                )))
                .unwrap();
            let post_propose = machine.drain_persisting(completed);
            let vote_sign = post_propose
                .find(|capability| match capability {
                    Capability::Released(job) if job.request().sign_one().is_some() => {
                        Some(job.clone())
                    }
                    _ => None,
                })
                .expect("validator 5 must stage a vote for its own proposal");
            own_leader_view = Some((proposed, vote_sign));
        }
        parent = Some(exit);
    }
    assert!(machine.inspect().outbox().len() >= 300);
}
