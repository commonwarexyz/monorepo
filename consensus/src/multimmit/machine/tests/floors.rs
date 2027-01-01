//! L-QC floor and floor-pull tests.

use super::fixtures::{
    Harness, TEST_RESOURCES, TestMachine, admit, assert_lqc_floors_restore, attestation, digest,
    drive_unanimous_votes, durable_effect, leader, leader_extending_vqc, lqc, no_vote, observe,
    queued_effect_id, self_certifying_view_proofs, start_profile, symbolic_nullification,
    view_messages, view_one_vqc, view_vote, vqc, vqc_completion,
};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::LeaderSchedule,
        machine::{
            capability::{Capability, CryptoJob, ResolverCommand, TimerCommand},
            durability::{Change, DurableEffect, SignEffect, SignRequest},
            finality::LqcAggregateCompletion,
            input::{CryptoCompletion, Input, ObservationStatus, Rejection},
            nullified::NullifiedViews,
            reducer::machine::Machine,
            resolution::{Refusal, ResolutionCompletion},
            testing::{CapabilitiesExt as _, Drive as _, EffectExt, MachineExt as _, Until},
            verification::Observation,
            view::{RetireFloors, VqcAggregateCompletion},
        },
        mocks::FnDsa,
        types::{
            Activity, Artifact, ChainId, LeaderBlock, SignedLeaderBlock, TransactionBlockHeader,
            ViewMessage, ViewProof,
        },
    },
    types::{Height, Round, View, ViewDelta},
};
use commonware_cryptography::Sha256;
use commonware_utils::NZUsize;
use core::num::NonZeroUsize;
use std::sync::Arc;

#[test]
fn future_lqc_durably_advances_consensus_floors() {
    let profile = Harness::validator(3).participants(6).profile();
    let (mut machine, _) = start_profile(profile.clone());
    let before = machine.live_snapshot_for_test();

    // Reserve a transaction block signature and a view-one NoVote and Nullify signing batch.
    let genesis = machine.profile().protocol().genesis().tips()[3];
    let transaction = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(3),
        Height::new(1),
        genesis.digest(),
        digest(b"pending transaction"),
    )
    .unwrap();
    let transaction = machine
        .reserve_test_effect(DurableEffect::sign(SignRequest::TransactionBlock(
            transaction,
        )))
        .unwrap();
    let transaction_id = queued_effect_id(&transaction);
    machine.persist(&transaction.persist_job(), Until::CursorAdvance);

    let round = Round::new(machine.profile().protocol().epoch(), View::new(1));
    let pending = machine
        .reserve_test_effect(DurableEffect::Sign(SignEffect::new(
            vec![
                SignRequest::NoVote { round },
                SignRequest::Nullify { round },
            ]
            .into(),
        )))
        .unwrap();
    let pending_id = queued_effect_id(&pending);
    machine.persist(&pending.persist_job(), Until::CursorAdvance);

    // An L-QC for view five enters view six and drops the view-one signing batch. The transaction
    // reservation, certified tips, and DA safety heights stay as they were.
    let finalized = leader(&machine, 5);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, finalized, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate.clone()));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(advanced);

    assert_eq!(machine.inspect().view(), View::new(6));
    assert!(
        !machine
            .live_snapshot_for_test()
            .signing_reservations()
            .contains_key(&pending_id)
    );
    assert!(
        machine
            .live_snapshot_for_test()
            .signing_reservations()
            .contains_key(&transaction_id)
    );
    assert_eq!(
        machine.live_snapshot_for_test().certified_tips(),
        before.certified_tips()
    );
    assert_eq!(
        machine.live_snapshot_for_test().da_safety_heights(),
        before.da_safety_heights()
    );
    assert!(effects.iter().any(|effect| {
        matches!(effect, Capability::Timer(TimerCommand::View(timer)) if timer.round().view() == View::new(6))
    }));
    assert!(
        effects.iter().any(|effect| {
            matches!(
                durable_effect(effect).and_then(EffectExt::broadcast_one),
                Some(artifact)
                    if matches!(artifact.as_ref(), Artifact::Vqc(derived)
                        if certificate.equivalent_vqc(derived))
            )
        }),
        "an inbound L-QC must forward its derivable V-QC before leaving the view"
    );

    assert!(matches!(machine.signing_floor(),
        Some(Artifact::Lqc(actual)) if actual == &certificate));
    assert!(matches!(machine.anchor_vqc(),
        Some(Artifact::Vqc(anchor))
            if anchor.leader() == certificate.leader()
                && anchor.tally() == certificate.tally()
                && anchor.novoters().count() == 0
                && anchor.conflicting_votes().is_empty()));
    assert_eq!(machine.inspect().finality_floor(), certificate.view());

    // Recovery from the live snapshot keeps the view, both floors, the tips, and the DA safety
    // heights.
    let mut restored =
        Machine::<Sha256, FnDsa>::restore(profile, machine.live_snapshot_for_test()).unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    restored.persist(&recovery.persist_job(), Until::CursorAdvance);
    assert_eq!(restored.inspect().view(), View::new(6));
    assert_eq!(restored.inspect().finality_floor(), certificate.view());
    assert!(matches!(restored.signing_floor(),
        Some(Artifact::Lqc(actual)) if actual == &certificate));
    assert!(matches!(restored.anchor_vqc(),
        Some(Artifact::Vqc(anchor)) if certificate.equivalent_vqc(anchor)));
    assert_eq!(
        restored.live_snapshot_for_test().certified_tips(),
        before.certified_tips()
    );
    assert_eq!(
        restored.live_snapshot_for_test().da_safety_heights(),
        before.da_safety_heights()
    );
}

#[test]
fn future_lqc_advances_signing_and_proposal_floors_without_resolution_and_restores() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    assert_lqc_floors_restore(&mut machine);
}

#[test]
fn late_lqc_advances_signing_and_proposal_floors_without_resolution_and_restores() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    for view in 1..=5 {
        let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(view), view));
        let verification = observe(&mut machine, exit);
        let admitted = machine.verify(&verification, true, Until::CursorAdvance);
        machine.drain_persisting(admitted);
    }

    assert_lqc_floors_restore(&mut machine);
}

#[test]
fn a_node_votes_on_the_anchor_an_lqc_proves() {
    // The node never received the V-QC the next leader builds on. The L-QC of that leader proves
    // it, whether it arrives before the proposal or after, and whether or not the node already
    // left the view through another V-QC.
    for (lqc_first, late) in [(true, false), (false, false), (true, true), (false, true)] {
        let (mut machine, _) = Harness::validator(0).participants(6).start();
        let finalized = leader(&machine, 2);
        if late {
            for view in [1, 2] {
                let proposed = leader(&machine, view);
                let messages = view_messages(&machine, &proposed, &[1, 2, 3], &[4, 5]);
                let exit = vqc(&machine, proposed, &messages);
                admit(&mut machine, Artifact::Vqc(exit));
            }
            assert_eq!(machine.view(), View::new(3));
        }
        let votes = (1..6)
            .map(|signer| view_vote(&machine, &finalized, signer))
            .collect::<Vec<_>>();
        let certificate = lqc(&machine, finalized, &votes);
        let anchor = certificate.derive_vqc(machine.profile().codec()).unwrap();
        let (next, _) = leader_extending_vqc(&machine, 3, &anchor);
        let owner = machine.profile().protocol().leader(View::new(3));
        let mut artifacts = [
            Artifact::Lqc(certificate),
            Artifact::LeaderBlock(SignedLeaderBlock::new(next, attestation(owner.get()))),
        ];
        if !lqc_first {
            artifacts.reverse();
        }
        let effects = artifacts
            .into_iter()
            .flat_map(|artifact| admit(&mut machine, artifact).1)
            .collect::<Vec<_>>();
        assert_eq!(machine.view(), View::new(3));
        assert_eq!(machine.inspect().waiting_artifacts(), 0);
        assert!(
            effects.iter().any(|effect| matches!(
                durable_effect(effect).and_then(EffectExt::sign_one),
                Some(SignRequest::Vote(vote)) if vote.view() == View::new(3)
            )),
            "lqc_first={lqc_first} late={late}"
        );
    }
}

#[test]
fn verified_lqc_beyond_diagnostic_retention_advances_consensus_floors() {
    let profile = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(2))
        .profile();
    let (mut machine, _) = start_profile(profile);
    for view in 1..=8 {
        let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(view), view));
        let verification = observe(&mut machine, exit);
        let admitted = machine.verify(&verification, true, Until::CursorAdvance);
        machine.drain_persisting(admitted);
    }
    assert_eq!(machine.inspect().view(), View::new(9));
    assert!(machine.retention_floor() > View::new(3));

    // An L-QC for view three, below the retention floor, still raises both floors.
    let finalized = leader(&machine, 3);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, finalized, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate.clone()));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(admitted);

    assert_eq!(machine.inspect().view(), View::new(9));
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_))))
    );
    assert_eq!(machine.inspect().finality_floor(), certificate.view());
    assert!(matches!(machine.signing_floor(),
        Some(Artifact::Lqc(actual)) if actual == &certificate));
    assert!(matches!(machine.anchor_vqc(),
        Some(Artifact::Vqc(anchor)) if certificate.equivalent_vqc(anchor)));
}

#[test]
fn late_finality_admissions_retain_only_the_highest_proof_without_parents() {
    let profile = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(2))
        .profile();
    let (mut machine, _) = start_profile(profile);
    for view in 1..=8 {
        let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(view), view));
        let verification = observe(&mut machine, exit);
        let admitted = machine.verify(&verification, true, Until::CursorAdvance);
        machine.drain_persisting(admitted);
    }
    let retained_parents = machine.views.retained_parents();

    // Retired-view finality proofs, with repeats, retain only the highest proof and add no parents.
    for view in [3, 4, 5, 5, 4] {
        let finalized = leader(&machine, view);
        let votes = (0..5)
            .map(|signer| view_vote(&machine, &finalized, signer))
            .collect::<Vec<_>>();
        let proof = Arc::new(Artifact::Lqc(lqc(&machine, finalized, &votes)));
        machine
            .apply_finality(Observation::new(view, 0), proof, None)
            .unwrap();
    }

    assert_eq!(machine.finality.retained_finality_proofs(), 1);
    assert_eq!(machine.views.retained_parents(), retained_parents);
    assert!(matches!(
        machine.next_finality_floor_change(),
        Some(Change::FinalityFloorAdvanced { proof, .. })
            if proof.view() == Some(View::new(5))
    ));
}

#[test]
fn lqc_released_by_retirement_keeps_its_leader_parent() {
    // Retention two retires every view at or below `view - 3`.
    let profile = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(2))
        .profile();
    let (mut machine, _) = start_profile(profile);
    let owner = machine.profile().protocol().leader(View::new(2));
    assert_eq!(machine.profile().protocol().leader(View::new(8)), owner);
    let admit = |machine: &mut TestMachine, artifact| {
        let verification = observe(machine, artifact);
        let admitted = machine.verify(&verification, true, Until::CursorAdvance);
        machine.drain_persisting(admitted)
    };

    // The view-one V-QC is a proposal parent kept alive only by the view-two leader extending
    // it, and the view-three V-QC raises the anchor above it.
    let parent = view_one_vqc(&machine);
    let (extending, _) = leader_extending_vqc(&machine, 2, &parent);
    let extending =
        Artifact::LeaderBlock(SignedLeaderBlock::new(extending, attestation(owner.get())));
    let nullification = Artifact::Nullification(symbolic_nullification(&machine, View::new(2), 2));
    let [_, anchor, _] = self_certifying_view_proofs(&machine, View::new(3));
    for artifact in [
        Artifact::Vqc(parent.clone()),
        extending,
        nullification,
        anchor,
    ] {
        admit(&mut machine, artifact);
    }
    assert_eq!(machine.inspect().view(), View::new(4));

    // An unverified view-two equivocation holds the owner's finality queue, so a view-eight
    // L-QC for a leader extending the same parent waits behind it.
    let equivocation = Artifact::LeaderBlock(SignedLeaderBlock::new(
        leader(&machine, 2),
        attestation(owner.get()),
    ));
    let _pending = observe(&mut machine, equivocation);
    let (finalized, history) = leader_extending_vqc(&machine, 8, &parent);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let certificate = Artifact::Lqc(lqc(&machine, finalized.clone(), &votes));
    admit(&mut machine, certificate);
    assert!(machine.views.leader_history::<Sha256>(&finalized).is_ok());

    // Leaving view four retires view two. That drops the only live leader extending the parent
    // and releases the queued L-QC in the same pass. The released leader must keep the parent
    // until the finality floor the L-QC raises retires both, since its history acceptance and
    // proposal validation read it.
    let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(4), 4));
    let verification = observe(&mut machine, exit);
    machine.verify(&verification, true, Until::CursorAdvance);
    assert_eq!(machine.inspect().view(), View::new(5));
    assert_eq!(machine.inspect().finality_floor(), View::zero());
    assert_eq!(
        machine
            .views
            .leader_history::<Sha256>(&finalized)
            .unwrap()
            .commitment::<Sha256>(),
        history
    );
}

#[test]
fn parent_retirement_preserves_history_for_a_retained_leader() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let parent = view_one_vqc(&machine);
    let verification = observe(&mut machine, Artifact::Vqc(parent.clone()));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(admitted);

    let (leader, history) = leader_extending_vqc(&machine, 2, &parent);
    let signer = LeaderSchedule::round_robin(6).unwrap().leader(View::new(2));
    let verification = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(
            leader.clone(),
            attestation(signer.get()),
        )),
    );
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(admitted);

    // The node left view two through another V-QC. The retained view-two leader keeps its parent
    // through parent retirement.
    machine
        .views
        .observe_nullified(NullifiedViews::starting(View::new(3)), View::new(3));
    let retire = |machine: &mut TestMachine, floor, anchor| {
        let floors = RetireFloors {
            transitions: View::zero(),
            parents: View::new(floor),
            reports: View::zero(),
        };
        machine.views.retire(floors, |id| Some(*id) == anchor)
    };
    retire(&mut machine, 2, None);
    assert_eq!(
        machine
            .views
            .leader_history::<Sha256>(&leader)
            .unwrap()
            .commitment::<Sha256>(),
        history
    );

    // After view two's transitions retire and the proposal leaves the cache, the parent is released
    // exactly once and the leader's history goes with it.
    let parent_id = parent.id::<Sha256>();
    machine.views.retire_transitions_through(View::new(2));
    assert!(retire(&mut machine, 2, None).is_empty());
    machine.views.unname(parent_id);
    assert!(retire(&mut machine, 2, Some(parent_id)).is_empty());
    assert_eq!(retire(&mut machine, 2, None), [parent_id]);
    assert!(machine.views.leader_history::<Sha256>(&leader).is_err());
    assert_eq!(machine.views.retained_parents(), 1);
    assert!(retire(&mut machine, 0, None).is_empty());
}

#[test]
fn successive_lqc_floors_retain_only_the_latest_proposal_parent() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);

    for view in [5, 10, 15] {
        let finalized = leader(&machine, view);
        let votes = (0..5)
            .map(|signer| view_vote(&machine, &finalized, signer))
            .collect::<Vec<_>>();
        let certificate = lqc(&machine, finalized, &votes);
        let verification = observe(&mut machine, Artifact::Lqc(certificate));
        let advanced = machine.verify(&verification, true, Until::CursorAdvance);
        let effects = machine.drain_persisting(advanced);
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_))))
        );
        assert_eq!(machine.finality.retained_finality_proofs(), 0);
        assert_eq!(machine.views.retained_forwarded_vqcs(), 1);
    }

    // Another L-QC the floor already covers proves nothing new.
    for view in [10, 15] {
        let finalized = leader(&machine, view);
        let votes = (1..6)
            .map(|signer| view_vote(&machine, &finalized, signer))
            .collect::<Vec<_>>();
        let certificate = Artifact::Lqc(lqc(&machine, finalized, &votes));
        assert_eq!(
            admit(&mut machine, certificate).0,
            ObservationStatus::Rejected(Rejection::RetiredView)
        );
    }

    assert_eq!(machine.inspect().view(), View::new(16));
    assert_eq!(machine.inspect().finality_floor(), View::new(15));
    assert_eq!(machine.views.retained_parents(), 2);
}

#[test]
fn ordinary_view_progress_does_not_arm_recovery_pulls() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let first = leader(&machine, 1);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &first, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, first, &votes);
    let derived = certificate.derive_vqc(machine.profile().codec()).unwrap();
    let verification = observe(&mut machine, Artifact::Lqc(certificate));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    let mut effects = machine.drain_persisting(admitted);

    let template = leader(&machine, 2);
    let second = LeaderBlock::new(
        template.round(),
        derived.id::<Sha256>(),
        derived.leader().history(),
        template.proposals().to_vec(),
        machine.profile().codec(),
    )
    .unwrap();
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &second, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, second, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    effects.extend(machine.drain_persisting(admitted));

    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_)))),
        "ordinary view progress must not enter the recovery network path"
    );
}

#[test]
fn floor_pull_retries_once_per_view_until_lqc_advances_the_floor() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);

    // An L-QC for view one sets the signing floor and enters view two.
    let first = leader(&machine, 1);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &first, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, first, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(admitted);
    assert_eq!(machine.inspect().view(), View::new(2));
    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(certificate)) if certificate.view() == View::new(1)
    ));

    // Finality trails the view by a few views in healthy operation, so the pull waits until the
    // floor lags by more than the future-view horizon.
    let horizon = machine.profile.resources().max_future_view_distance();
    let exit = symbolic_nullification(&machine, View::new(2), 2);
    let mut last_view = 2;
    for view in 2..=horizon {
        let nullification = symbolic_nullification(&machine, View::new(view), view);
        let verification = observe(&mut machine, Artifact::Nullification(nullification));
        let advanced = machine.verify(&verification, true, Until::CursorAdvance);
        let effects = machine.drain_persisting(advanced);
        last_view = view + 1;
        assert_eq!(machine.inspect().view(), View::new(last_view));
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_)))),
            "a floor within the horizon must not pull"
        );
    }

    // One more exit leaves the floor beyond the horizon and pulls view two.
    let nullification = symbolic_nullification(&machine, View::new(last_view), last_view);
    let verification = observe(&mut machine, Artifact::Nullification(nullification));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(advanced);
    last_view += 1;
    assert_eq!(machine.inspect().view(), View::new(last_view));
    let pulls = effects
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(pulls.len(), 1);
    let floor_pull = pulls[0];
    assert_eq!(floor_pull.view(), View::new(2));
    assert_eq!(machine.inspect().resolution_jobs(), 1);

    // The resolved exit cancels the pull and reissues nothing in the same view.
    let completed = machine
        .step(Input::ResolutionCompleted(ResolutionCompletion::new(
            floor_pull,
            ViewProof::Nullification(Box::new(exit)),
        )))
        .unwrap();
    let effects = machine.drain_persisting(completed);
    assert!(
        effects.has(|effect| matches!(effect, Capability::Resolver(ResolverCommand::Cancel(job)) if *job == floor_pull))
    );
    assert!(
        effects.iter().all(
            |effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(job)) if job.view() == floor_pull.view())
        )
    );
    assert_eq!(machine.inspect().resolution_jobs(), 0);

    // The next view rearms one fresh pull for view two.
    let next_exit = symbolic_nullification(&machine, View::new(last_view), last_view);
    let verification = observe(&mut machine, Artifact::Nullification(next_exit));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(advanced);
    assert_eq!(machine.inspect().view(), View::new(last_view + 1));
    let rearmed = effects
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job))
                if job.view() == floor_pull.view() =>
            {
                Some(*job)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(rearmed.len(), 1);
    assert_ne!(rearmed[0].issued().id(), floor_pull.issued().id());
    assert_eq!(machine.inspect().resolution_jobs(), 1);

    // An L-QC for view two cancels the rearmed pull and raises the signing floor.
    let second = leader(&machine, 2);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &second, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, second, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(admitted);
    assert!(
        effects.has(|effect| matches!(effect, Capability::Resolver(ResolverCommand::Cancel(job)) if *job == rearmed[0]))
    );
    assert!(
        effects.iter().all(
            |effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(job)) if job.view() == floor_pull.view())
        )
    );
    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(certificate)) if certificate.view() == View::new(2)
    ));
    assert_eq!(machine.inspect().resolution_jobs(), 0);
}

#[test]
fn idle_vqc_progress_does_not_wait_for_persistence() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let proposed = leader(&machine, 1);
    let (aggregate, _) = drive_unanimous_votes(&mut machine, &proposed);
    assert!(!machine.scheduler.has_work());
    assert!(machine.pipeline.staged.is_empty());
    let acknowledged = machine.pipeline.acked;

    let messages = aggregate.messages().collect::<Vec<_>>();
    let certificate = vqc(&machine, aggregate.leader().clone(), &messages);
    let certificate_id = Artifact::Vqc(certificate.clone()).id::<Sha256>();
    let completed = machine
        .step(Input::Crypto(CryptoCompletion::Vqc(Box::new(
            vqc_completion(&aggregate, certificate, machine.profile().codec()),
        ))))
        .unwrap();
    assert!(completed.capabilities().is_empty());

    // An observer has no fresh signatures that force a sync. Polling acknowledges no journal
    // barrier and delivers no external input, so only the machine's own work can advance the view.
    let mut directives = Vec::new();
    for _ in 0..64 {
        let result = machine.poll(NonZeroUsize::MIN).unwrap();
        let work_remaining = machine.work_remaining();
        for capability in result.into_capabilities() {
            if let Capability::Journal(directive) = capability {
                directives.push(directive);
            }
        }
        if !work_remaining {
            break;
        }
    }
    assert!(!machine.scheduler.has_work());
    assert_eq!(machine.pipeline.acked, acknowledged);
    assert_eq!(
        machine.inspect().view(),
        View::new(2),
        "an admitted V-QC must wake the view without a durability acknowledgement"
    );
    assert!(directives.iter().all(|directive| !directive.job.urgent()));
    assert!(
        directives.into_iter().any(|directive| {
            directive.release_after_enqueue.iter().any(|job| {
                matches!(job.request().broadcast_one(), Some(artifact)
                if artifact.id::<Sha256>() == certificate_id)
            })
        }),
        "forwarding must reach journal enqueue without acknowledging the certificate record"
    );
}

#[test]
fn aggregated_lqc_is_retained_without_a_publication() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let proposed = leader(&machine, 1);
    let (_, aggregate) = drive_unanimous_votes(&mut machine, &proposed);

    let votes = aggregate.votes().cloned().collect::<Vec<_>>();
    let certificate = lqc(&machine, aggregate.leader().clone(), &votes);
    let completed = machine
        .step(Input::Crypto(CryptoCompletion::Lqc(Box::new(
            LqcAggregateCompletion::prepare::<Sha256>(
                &aggregate,
                certificate.clone(),
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let job = completed.persist_job();
    assert!(
        job.events().iter().any(|event| matches!(
            event.change(),
            Change::ViewCertificateCreated { artifact }
                if artifact.as_ref() == &Artifact::Lqc(certificate.clone())
        )),
        "the aggregate must be journaled as a retained certificate"
    );
    assert!(
        job.events()
            .iter()
            .all(|event| event.change().queued_effect().is_none()),
        "retaining an aggregate must not queue a publication"
    );

    assert!(
        completed.has(|capability| {
            matches!(capability, Capability::Retain(artifact)
            if artifact.as_ref() == &Artifact::Lqc(certificate.clone()))
        }),
        "a locally assembled proof must be servable before its reconstructible metadata is synced"
    );
    let persisted = machine.persist(&job, Until::CursorAdvance);
    for step in [&completed, &persisted] {
        assert!(
            step.capabilities().iter().all(|effect| !matches!(
                durable_effect(effect).and_then(EffectExt::broadcast_one),
                Some(artifact)
                    if matches!(artifact.as_ref(), Artifact::Lqc(_))
            )),
            "an aggregate must never leave the process as a publication"
        );
    }
    assert!(
        machine
            .durable
            .state
            .outbox
            .values()
            .all(|effect| !matches!(
                effect.broadcast_one(),
                Some(artifact) if matches!(artifact.as_ref(), Artifact::Lqc(_))
            )),
        "an aggregate must not occupy a publication slot"
    );
    assert!(
        machine.durable.state.local.values().any(
            |artifact| matches!(artifact.as_ref(), Artifact::Lqc(held) if held == &certificate)
        ),
        "the aggregate must stay durable so local finality and peer requests can read it"
    );
}

#[test]
fn local_finality_suppresses_the_floor_pull() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let proposed = leader(&machine, 1);
    let (view_aggregate, aggregate) = drive_unanimous_votes(&mut machine, &proposed);

    // Leave view 1 on its own V-QC while the L-QC aggregate is still assembling.
    let messages = view_aggregate.messages().collect::<Vec<_>>();
    let certificate = vqc(&machine, view_aggregate.leader().clone(), &messages);
    let exited = machine
        .step(Input::Crypto(CryptoCompletion::Vqc(Box::new(
            VqcAggregateCompletion::prepare::<Sha256>(
                &view_aggregate,
                certificate,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    let effects = machine.drain_persisting(exited);
    assert_eq!(machine.inspect().view(), View::new(2));
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_)))),
        "a pool that already reached finality must settle the view without a peer request"
    );
    assert_eq!(machine.inspect().resolution_jobs(), 0);

    // The L-QC completion then raises the signing floor, again without a pull.
    let votes = aggregate.votes().cloned().collect::<Vec<_>>();
    let finality = lqc(&machine, aggregate.leader().clone(), &votes);
    let completed = machine
        .step(Input::Crypto(CryptoCompletion::Lqc(Box::new(
            LqcAggregateCompletion::prepare::<Sha256>(
                &aggregate,
                finality,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let effects = machine.drain_persisting(completed);
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_)))),
        "the local aggregate must raise the floor without a peer request"
    );
    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(certificate)) if certificate.view() == View::new(1)
    ));
    assert_eq!(machine.inspect().resolution_jobs(), 0);
}

#[test]
fn an_exit_above_the_current_view_pulls_a_covering_lqc() {
    let profile = Harness::validator(0).participants(6).profile();
    let (mut machine, _) = start_profile(profile);

    // The committee left views whose exit proofs peers have already retired, so nothing this
    // node can receive advances it one view at a time.
    let ahead = symbolic_nullification(&machine, View::new(5), 5);
    let verification = observe(&mut machine, Artifact::Nullification(ahead));
    let admitted = machine.verify(&verification, true, Until::Quiesce);
    assert_eq!(machine.inspect().view(), View::new(1));

    // The request leaves with the verdict. It waits for no journal acknowledgement or timer.
    let pulls = admitted
        .effects()
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        pulls.len(),
        1,
        "a stranded view must ask for a covering L-QC"
    );
    assert_eq!(pulls[0].view(), View::new(1));

    // The resolved L-QC for view one raises the floor, enters view two, and cancels its pull.
    let finalized = leader(&machine, 1);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, finalized, &votes);
    let resolved = machine
        .step(Input::ResolutionCompleted(ResolutionCompletion::new(
            pulls[0],
            ViewProof::Lqc(Box::new(certificate.clone())),
        )))
        .unwrap();
    let [Capability::Verify(job)] = resolved.capabilities() else {
        panic!("a resolved certificate must be authenticated before admission");
    };
    let job = job.clone();
    let admitted = machine.verify(&job, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(admitted);
    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(floor)) if floor == &certificate
    ));
    assert_eq!(machine.inspect().view(), View::new(2));
    assert!(
        effects.has(|effect| matches!(effect, Capability::Resolver(ResolverCommand::Cancel(job)) if *job == pulls[0])
        ),
        "the covering certificate must retire the request it answered"
    );

    // The machine is still below the view-five exit it holds, so it requests the next gap, view
    // two, and opens no second request for view one.
    let rearmed = effects
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(rearmed.len(), 1);
    assert_eq!(rearmed[0].view(), View::new(2));
    assert_eq!(machine.inspect().resolution_jobs(), 1);
}

#[test]
fn floor_pull_accepts_a_resolved_lqc() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);

    // Leaving views on nullifications settles no leader, so the floor stays at zero. Once the view
    // is more than the future-view horizon past it, the machine asks for the L-QC.
    let horizon = machine.profile.resources().max_future_view_distance();
    for view in 1..horizon {
        let exit = symbolic_nullification(&machine, View::new(view), view);
        let verification = observe(&mut machine, Artifact::Nullification(exit));
        let advanced = machine.verify(&verification, true, Until::CursorAdvance);
        let effects = machine.drain_persisting(advanced);
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, Capability::Resolver(ResolverCommand::Resolve(_)))),
            "a floor within the horizon must not pull"
        );
    }
    let exit = symbolic_nullification(&machine, View::new(horizon), horizon);
    let verification = observe(&mut machine, Artifact::Nullification(exit));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(advanced);
    assert_eq!(machine.inspect().view(), View::new(horizon + 1));
    let pulls = effects
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        pulls.len(),
        1,
        "entering a view beyond the horizon must ask for the L-QC"
    );
    let pull = pulls[0];
    assert_eq!(pull.view(), View::new(1));
    assert_eq!(machine.inspect().resolution_jobs(), 1);

    // The resolved L-QC is reported, cancels its pull, and raises the signing floor.
    let finalized = leader(&machine, 1);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, finalized, &votes);
    let resolved = machine
        .step(Input::ResolutionCompleted(ResolutionCompletion::new(
            pull,
            ViewProof::Lqc(Box::new(certificate.clone())),
        )))
        .unwrap();
    let [Capability::Verify(job)] = resolved.capabilities() else {
        panic!("a resolved certificate must be authenticated before admission");
    };
    let job = job.clone();
    let admitted = machine.verify(&job, true, Until::CursorAdvance);
    let accepted = admitted.activities().iter().any(|activity| {
        matches!(activity, Activity::ProtocolAccepted { artifact, .. }
            if artifact.as_ref() == &Artifact::Lqc(certificate.clone()))
    });
    let effects = machine.drain_persisting(admitted);
    assert!(
        accepted,
        "a resolved certificate must be reported to Marshal like a received one"
    );
    assert!(
        effects.has(|effect| matches!(effect, Capability::Resolver(ResolverCommand::Cancel(job)) if *job == pull)
        ),
        "the resolved certificate must retire its own request"
    );
    assert_eq!(machine.inspect().resolution_jobs(), 0);
    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(floor)) if floor == &certificate
    ));
}

#[test]
fn late_lqc_advances_the_signing_floor_after_the_view_exits() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let proposed = leader(&machine, 1);
    let proposal_signer = LeaderSchedule::round_robin(6).unwrap().leader(View::new(1));
    let proposal = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(
            proposed.clone(),
            attestation(proposal_signer.get()),
        )),
    );
    machine.verify(&proposal, true, Until::CursorAdvance);
    let mut vqc_job = None;
    let mut lqc_job = None;
    for signer in 0..5 {
        let vote = view_vote(&machine, &proposed, signer);
        let observed = observe(&mut machine, Artifact::Vote(vote));
        let step = machine.verify(&observed, true, Until::CursorAdvance);
        if signer == 4 {
            let effects = machine.drain_persisting(step);
            for effect in effects.iter() {
                match effect {
                    Capability::Crypto(CryptoJob::AggregateVqc(job)) => vqc_job = Some(job.clone()),
                    Capability::Crypto(CryptoJob::AggregateLqc(job)) => lqc_job = Some(job.clone()),
                    _ => {}
                }
            }
        }
    }
    let vqc_job = vqc_job.expect("the full quorum must schedule V-QC assembly");
    let lqc_job = lqc_job.expect("the full quorum must schedule L-QC assembly");

    // The view exits through the assembled V-QC before the L-QC aggregation completes. This is the
    // ordinary order outside inline-crypto tests, because the quorum that finalizes the leader
    // also exits the view and the L-QC aggregation finishes later.
    let messages = vqc_job.messages().collect::<Vec<_>>();
    let certificate = vqc(&machine, vqc_job.leader().clone(), &messages);
    let exited = machine
        .step(Input::Crypto(CryptoCompletion::Vqc(Box::new(
            VqcAggregateCompletion::prepare::<Sha256>(
                &vqc_job,
                certificate,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    machine.drain_persisting(exited);
    assert_eq!(machine.inspect().view(), View::new(2));

    // The late L-QC must still advance the signing floor. The view stays where the ordinary exit
    // put it.
    let votes = lqc_job.votes().cloned().collect::<Vec<_>>();
    let assembled = lqc(&machine, lqc_job.leader().clone(), &votes);
    let step = machine
        .step(Input::Crypto(CryptoCompletion::Lqc(Box::new(
            LqcAggregateCompletion::prepare::<Sha256>(
                &lqc_job,
                assembled,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    machine.drain_persisting(step);
    assert!(
        matches!(
            machine.signing_floor(),
            Some(Artifact::Lqc(certificate)) if certificate.view() == View::new(1)
        ),
        "the late L-QC must set the signing floor"
    );
    assert_eq!(machine.inspect().view(), View::new(2));
}

#[test]
fn late_old_view_vote_assembles_lqc_after_view_advance() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let proposed = leader(&machine, 1);
    let proposal_signer = LeaderSchedule::round_robin(6).unwrap().leader(View::new(1));
    let proposal = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(
            proposed.clone(),
            attestation(proposal_signer.get()),
        )),
    );
    machine.verify(&proposal, true, Until::CursorAdvance);

    // Four votes and one NoVote assemble a V-QC but stay below the L-QC threshold.
    let mut messages = (0..4)
        .map(|signer| ViewMessage::Vote(view_vote(&machine, &proposed, signer)))
        .collect::<Vec<_>>();
    messages.push(ViewMessage::NoVote(no_vote(&machine, View::new(1), 5)));
    let mut effects = None;
    for (index, message) in messages.iter().enumerate() {
        let artifact = match message {
            ViewMessage::Vote(vote) => Artifact::Vote(vote.clone()),
            ViewMessage::NoVote(no_vote) => Artifact::NoVote(no_vote.clone()),
        };
        let verification = observe(&mut machine, artifact);
        let admitted = machine.verify(&verification, true, Until::CursorAdvance);
        if index + 1 == messages.len() {
            effects = Some(machine.drain_persisting(admitted));
        }
    }

    let effects = effects.expect("the last view message must drive certificate assembly");
    let vqc_job = effects
        .find(|effect| match effect {
            Capability::Crypto(CryptoJob::AggregateVqc(job)) => Some(job.clone()),
            _ => None,
        })
        .expect("four votes and one NoVote must assemble a V-QC");
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Capability::Crypto(CryptoJob::AggregateLqc(_)))),
        "four votes must remain below the L-QC threshold"
    );

    // The V-QC enters view two.
    let certificate = vqc(&machine, proposed.clone(), &messages);
    let advanced = machine
        .step(Input::Crypto(CryptoCompletion::Vqc(Box::new(
            VqcAggregateCompletion::prepare::<Sha256>(
                &vqc_job,
                certificate,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    machine.drain_persisting(advanced);
    assert_eq!(machine.inspect().view(), View::new(2));

    // A late fifth vote for view one completes the retained finality pool, and its L-QC sets the
    // signing floor without moving the view.
    let late_vote = Artifact::Vote(view_vote(&machine, &proposed, 4));
    let late = observe(&mut machine, late_vote);
    let admitted = machine.verify(&late, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(admitted);
    let lqc_job = effects
        .aggregate_lqc()
        .expect("the late fifth vote must complete the retained finality pool");

    let votes = lqc_job.votes().cloned().collect::<Vec<_>>();
    let assembled = lqc(&machine, lqc_job.leader().clone(), &votes);
    let completed = machine
        .step(Input::Crypto(CryptoCompletion::Lqc(Box::new(
            LqcAggregateCompletion::prepare::<Sha256>(
                &lqc_job,
                assembled,
                machine.profile().codec(),
            )
            .unwrap(),
        ))))
        .unwrap();
    machine.drain_persisting(completed);

    assert!(matches!(
        machine.signing_floor(),
        Some(Artifact::Lqc(certificate)) if certificate.view() == View::new(1)
    ));
    assert_eq!(machine.inspect().view(), View::new(2));
}

/// A forged nullification waits for its verdict while its view retires. Fetching the same bytes for
/// an open floor probe must not make the view count as nullified.
#[test]
fn a_fetched_copy_of_an_unverified_nullification_proves_nothing() {
    let (mut machine, _) = Harness::observer()
        .participants(6)
        .resources(TEST_RESOURCES.with_max_cached_artifacts(NZUsize!(64)))
        .retention(ViewDelta::new(4))
        .start();
    let mut probe = None;
    let mut leave = |machine: &mut TestMachine, exit| {
        let (_, effects) = admit(machine, exit);
        probe = probe.or(effects.find(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        }));
    };
    let exit = Artifact::Vqc(view_one_vqc(&machine));
    leave(&mut machine, exit);
    let forged = symbolic_nullification(&machine, View::new(1), 7);
    let pending = observe(&mut machine, Artifact::Nullification(forged.clone()));
    for view in 2..=5 {
        let exit = symbolic_nullification(&machine, View::new(view), 0);
        leave(&mut machine, Artifact::Nullification(exit));
    }
    let probe = probe.expect("a lagging floor must be probed");
    assert_eq!(probe.view(), View::new(1));
    assert_eq!(machine.durable.state.retired_view, View::new(1));

    let answer = ViewProof::Nullification(Box::new(forged));
    let answered = machine
        .step(Input::ResolutionCompleted(ResolutionCompletion::new(
            probe, answer,
        )))
        .unwrap();
    machine.drain_persisting(answered);
    let rejected = machine.verify(&pending, false, Until::CursorAdvance);
    machine.drain_persisting(rejected);
    assert!(!machine.views.has_nullification(View::new(1)));
}

/// An L-QC supplies its V-QC, and a peer's copy of that V-QC still awaits its verdict when nothing
/// reads it any more. The copy stays until the verdict, which releases what it claimed.
#[test]
fn an_unread_vqc_keeps_the_copy_that_awaits_its_verdict() {
    let (mut machine, _) = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(1))
        .start();
    let block = leader(&machine, 1);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &block, signer))
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, block, &votes);
    let derived = certificate.derive_vqc(machine.profile().codec()).unwrap();
    let id = derived.id::<Sha256>();
    admit(&mut machine, Artifact::Lqc(certificate));
    assert!(machine.views.holds_parent(&id));
    let copy = Artifact::Vqc(derived);
    let artifact = copy.id::<Sha256>();
    let pending = observe(&mut machine, copy);

    for view in 2..=4 {
        let proposed = leader(&machine, view);
        let votes = (0..5)
            .map(|signer| ViewMessage::Vote(view_vote(&machine, &proposed, signer)))
            .collect::<Vec<_>>();
        let exit = vqc(&machine, proposed, &votes);
        admit(&mut machine, Artifact::Vqc(exit));
    }
    assert!(!machine.views.holds_parent(&id));
    assert!(machine.store.artifacts.contains_key(&artifact));
    let verified = machine.verify(&pending, true, Until::CursorAdvance);
    machine.drain_persisting(verified);
    assert!(!machine.store.artifacts.contains_key(&artifact));
}

#[test]
fn a_floor_probe_ends_with_an_exit_that_cannot_raise_the_floor() {
    // Views leave by nullification until the finality floor lags, and the node asks a peer for its
    // floor with the first view above its own.
    let (mut machine, _) = Harness::observer()
        .participants(6)
        .resources(TEST_RESOURCES.with_max_cached_artifacts(NZUsize!(64)))
        .retention(ViewDelta::new(16))
        .start();
    let mut probe = None;
    for view in 1..=4 {
        let exit = symbolic_nullification(&machine, View::new(view), 0);
        let (_, effects) = admit(&mut machine, Artifact::Nullification(exit));
        probe = probe.or(effects.find(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        }));
    }
    let probe = probe.expect("a lagging floor must be probed");
    assert_eq!(probe.view(), View::new(1));

    // A peer without a higher floor answers with its own nullification of the view. It cannot raise
    // the floor, so the probe ends without another verification and without credit to the peer.
    let proof = symbolic_nullification(&machine, probe.view(), 7);
    let answered = machine
        .step(Input::ResolutionCompleted(ResolutionCompletion::new(
            probe,
            ViewProof::Nullification(Box::new(proof)),
        )))
        .unwrap();
    assert!(!answered.has(|effect| matches!(effect, Capability::Verify(_))));
    let commands = answered
        .capabilities()
        .iter()
        .filter_map(|effect| match effect {
            Capability::Resolver(command) => Some(command),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        matches!(
            commands[..],
            [ResolverCommand::Reject(refused, Refusal::Unusable), ResolverCommand::Cancel(ended)]
                if *refused == probe && *ended == probe
        ),
        "{commands:?}"
    );
}
