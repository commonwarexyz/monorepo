//! Artifact verification, dependency, and ingress-bound tests.

use super::fixtures::{
    Harness, TEST_RESOURCES, TestConfig, TestMachine, active_machine, admit, attestation,
    da_run_headers, digest, durable_effect, leader, leader_artifact, leader_extending_vqc, lqc,
    no_vote, nullify, observe, resigned, retention_for, role_attestation, start_profile,
    symbolic_da_certificate, symbolic_nullification, view_messages, view_one_vqc, view_vote,
    vote_artifact, vqc, vqc_variant,
};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::{
            EARLY_ARTIFACTS_PER_SIGNER, Error as ConfigError, HEIGHT_WINDOW_PIPELINES,
            LeaderSchedule, Profile, ResourceLimits, Role, Tuning,
        },
        machine::{
            artifact::Dependency,
            capability::{Capability, CryptoJob},
            durability::{Change, SignRequest, Snapshot},
            input::{Input, ObservationStatus, Rejection, StepError, StepStatus},
            job::{Generation, Issued},
            reducer::{InputPass, machine::Machine},
            testing::{
                CapabilitiesExt as _, Drive as _, EffectExt, Until, VerifyJobExt as _, cohort,
            },
            verification::{Verdict, VerificationCompletion, VerificationTicket},
        },
        mocks::{FnDsa, keys},
        types::{
            Artifact, ArtifactId, CertificateId, DaAttestation, DaVote, DigestedLeader, Extension,
            LeaderBlock, PathLimits, Position, SignedLeaderBlock, SignedTransactionBlock,
            TransactionBlockHeader, ViewMessage, Vote, VoteBody, Vqc,
        },
    },
    types::{Epoch, Participant, Round, View, ViewDelta},
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{Sha256, certificate::Attestation, sha256::Digest};
use commonware_utils::NZUsize;
use core::{num::NonZeroUsize, time::Duration};
use std::sync::Arc;

#[test]
fn profile_rejects_validator_outside_committee() {
    assert_eq!(
        Profile::new::<FnDsa>(
            TestConfig::new(1).build(),
            Role::Validator(Participant::new(1)),
            Tuning {
                view_timeout: Duration::ZERO,
                production_interval: Duration::ZERO,
                view_retention: retention_for(TEST_RESOURCES, 1),
                ..Tuning::default()
            },
        )
        .unwrap_err(),
        ConfigError::ValidatorOutOfRange(Participant::new(1))
    );
}

#[test]
fn decoded_artifact_requires_matching_verification() {
    let mut machine = active_machine(Role::Observer);
    let artifact = leader_artifact(&machine, 1);
    let id = artifact.id::<Sha256>();
    let job = observe(&mut machine, artifact.clone());

    assert!(machine.inspect().ready_artifacts().is_empty());
    assert_eq!(machine.inspect().pending_artifacts(), 1);

    // A repeated observation is a duplicate and issues no work.
    let duplicate = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
    assert!(matches!(
        duplicate.status(),
        StepStatus::Observed(results) if results[0].status() == ObservationStatus::Duplicate
    ));
    assert!(duplicate.capabilities().is_empty());

    // A completion from another generation is stale and readies nothing.
    let stale = machine
        .step(Input::Verified(VerificationCompletion::new(
            Issued::new(
                job.issued().id(),
                Generation::new(job.issued().generation().get() + 1),
            ),
            vec![Verdict::new(job.items()[0].ticket(), true)],
        )))
        .unwrap();
    assert_eq!(stale.status(), &StepStatus::StaleCompletion);
    assert!(machine.inspect().ready_artifacts().is_empty());

    // The matching completion readies the artifact, and a repeat of it is stale.
    machine.verify(&job, true, Until::CursorAdvance);
    assert_eq!(machine.inspect().ready_artifacts(), &[id]);

    let repeated = machine
        .step(Input::Verified(VerificationCompletion::new(
            job.issued(),
            vec![Verdict::new(job.items()[0].ticket(), false)],
        )))
        .unwrap();
    assert_eq!(repeated.status(), &StepStatus::StaleCompletion);
    assert_eq!(machine.inspect().ready_artifacts(), &[id]);
}

#[test]
fn invalid_artifacts_release_cache_capacity() {
    let limits = TEST_RESOURCES
        .with_max_cached_artifacts(NZUsize!(8))
        .with_max_inflight_verifications(NZUsize!(3))
        .with_max_outbox_effects(NZUsize!(8));
    let profile = Harness::observer().resources(limits).profile();
    let (mut machine, _) = start_profile(profile);

    // Rejecting every observed artifact empties the cache.
    let first = leader(&machine, 1);
    let artifacts = [
        leader_artifact(&machine, 1),
        leader_artifact(&machine, 2),
        vote_artifact(&machine, &first),
        Artifact::NoVote(no_vote(&machine, View::new(1), 0)),
    ];
    for artifact in artifacts {
        let verification = observe(&mut machine, artifact);
        machine.verify(&verification, false, Until::CursorAdvance);
    }
    assert_eq!(machine.inspect().cached_artifacts(), 0);

    // The released capacity admits a new artifact.
    let accepted = machine
        .step(cohort::<Sha256, _>(vec![Artifact::NoVote(no_vote(
            &machine,
            View::new(2),
            0,
        ))]))
        .unwrap();
    assert!(matches!(
        accepted.status(),
        StepStatus::Observed(results)
            if results[0].status() == ObservationStatus::Scheduled
    ));
}

#[test]
fn mismatched_completion_does_not_consume_job() {
    let mut machine = active_machine(Role::Observer);
    let artifact = leader_artifact(&machine, 1);
    let job = observe(&mut machine, artifact);

    // A verdict for another artifact is rejected and leaves the job outstanding.
    let wrong = VerificationTicket::new(
        job.issued().id(),
        ArtifactId::new(digest(b"substitute")),
        job.items()[0].ticket().observation(),
    );

    assert!(matches!(
        machine.step(Input::Verified(VerificationCompletion::new(
            job.issued(),
            vec![Verdict::new(wrong, true)],
        ))),
        Err(StepError::CompletionMismatch)
    ));
    assert_eq!(machine.inspect().verification_jobs(), &[job.issued().id()]);

    // The matching completion consumes the job.
    machine.verify(&job, true, Until::CursorAdvance);
    assert!(machine.inspect().verification_jobs().is_empty());
}

#[test]
fn authenticated_vote_waits_for_exact_leader() {
    let mut machine = active_machine(Role::Observer);

    // A verified vote waits for the leader block it names.
    let leader = leader(&machine, 1);
    let vote = vote_artifact(&machine, &leader);
    let vote_id = vote.id::<Sha256>();
    let vote_job = observe(&mut machine, vote);
    machine.verify(&vote_job, true, Until::CursorAdvance);

    assert_eq!(machine.inspect().waiting_artifacts(), 1);
    assert!(machine.inspect().ready_artifacts().is_empty());

    // Verifying that leader block readies both.
    let leader = Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(0)));
    let leader_id = leader.id::<Sha256>();
    let leader_job = observe(&mut machine, leader);
    machine.verify(&leader_job, true, Until::CursorAdvance);

    assert_eq!(machine.inspect().waiting_artifacts(), 0);
    assert_eq!(machine.inspect().ready_artifacts(), &[vote_id, leader_id]);
}

#[test]
fn a_child_of_a_rejected_parent_waits_in_its_signers_share() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let parent_leader = leader(&machine, 1);
    let parent_messages = vec![
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 0)),
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 1)),
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 2)),
        ViewMessage::NoVote(no_vote(&machine, View::new(1), 3)),
        ViewMessage::NoVote(no_vote(&machine, View::new(1), 4)),
    ];
    let parent = Artifact::Vqc(vqc(&machine, parent_leader, &parent_messages));
    let dependency = parent
        .provisions::<Sha256>()
        .into_iter()
        .find_map(|dependency| match dependency {
            Dependency::Vqc(certificate) => Some(certificate),
            Dependency::Leader { .. } => None,
        })
        .unwrap();
    let base = leader(&machine, 2);
    let child = LeaderBlock::new(
        base.round(),
        dependency,
        base.history(),
        base.proposals().to_vec(),
        machine.profile().codec(),
    )
    .unwrap();
    let child = Artifact::LeaderBlock(SignedLeaderBlock::new(child, attestation(0)));

    // The parent and child verify in one job. No copy of the rejected parent can be valid, but the
    // child costs only its signer's own share until its view retires.
    let observed = machine
        .step(cohort::<Sha256, _>(vec![parent, child]))
        .unwrap();
    let [Capability::Verify(job)] = observed.capabilities() else {
        panic!("the parent and child must share one verification job");
    };
    let completed = machine
        .step(Input::Verified(VerificationCompletion::new(
            job.issued(),
            vec![
                Verdict::new(job.items()[0].ticket(), false),
                Verdict::new(job.items()[1].ticket(), true),
            ],
        )))
        .unwrap();
    assert_eq!(
        completed.status(),
        &StepStatus::Verified {
            valid: 1,
            invalid: 1,
        }
    );
    assert_eq!(machine.inspect().cached_artifacts(), 1);
    assert_eq!(machine.inspect().waiting_artifacts(), 1);
}

#[test]
fn invalid_parents_settle_the_same_in_every_completion_order() {
    let run = |target: usize, completion_order: [usize; 3]| {
        let limits = ResourceLimits::new(
            NonZeroUsize::new(16 * 1024).unwrap(),
            NonZeroUsize::new(32).unwrap(),
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4).unwrap(),
            2,
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::MIN,
            NonZeroUsize::new(32).unwrap(),
        );
        let profile = Harness::observer()
            .participants(6)
            .resources(limits)
            .profile();
        let (mut machine, _) = start_profile(profile);
        let proposed = leader(&machine, 1);
        let message_sets = [[3, 4], [3, 5]]
            .map(|nonvoters| view_messages(&machine, &proposed, &[0, 1, 2], &nonvoters));
        let mut parents = message_sets
            .into_iter()
            .map(|messages| {
                let artifact = Artifact::Vqc(vqc(&machine, proposed.clone(), &messages));
                let dependency = artifact
                    .provisions::<Sha256>()
                    .into_iter()
                    .find(|dependency| matches!(dependency, Dependency::Vqc(_)))
                    .unwrap();
                (dependency, artifact)
            })
            .collect::<Vec<_>>();
        parents.sort_unstable_by_key(|(dependency, _)| *dependency);
        let Dependency::Vqc(parent) = parents[target].0 else {
            unreachable!("a V-QC artifact must provide a V-QC dependency");
        };
        let jobs = parents
            .into_iter()
            .map(|(_, artifact)| observe(&mut machine, artifact))
            .collect::<Vec<_>>();

        let base = leader(&machine, 2);
        let child = LeaderBlock::new(
            base.round(),
            parent,
            base.history(),
            base.proposals().to_vec(),
            machine.profile().codec(),
        )
        .unwrap();
        let child = observe(
            &mut machine,
            Artifact::LeaderBlock(SignedLeaderBlock::new(child, attestation(0))),
        );
        for index in completion_order {
            if index == 2 {
                machine.verify(&child, true, Until::CursorAdvance);
            } else {
                machine.verify(&jobs[index], false, Until::CursorAdvance);
            }
        }
        machine.inspect()
    };

    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for target in 0..2 {
        let expected = run(target, orders[0]);
        assert_eq!(expected.waiting_artifacts(), 1);
        assert_eq!(expected.cached_artifacts(), 1);
        for order in orders.iter().skip(1) {
            assert_eq!(run(target, *order), expected);
        }
    }
}

#[test]
fn forged_certificates_do_not_drop_early_votes() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let block = leader(&machine, 1);
    for coins in 0..100 {
        let forged = vqc_variant(&machine, &block, coins);
        let job = observe(&mut machine, forged);
        let rejected = machine.verify(&job, false, Until::CursorAdvance);
        machine.drain_persisting(rejected);
    }
    assert_eq!(machine.inspect().cached_artifacts(), 0);

    // An honest vote that overtakes its leader block waits and becomes ready with the block.
    let vote = Artifact::Vote(view_vote(&machine, &block, 2));
    let id = vote.id::<Sha256>();
    admit(&mut machine, vote);
    assert_eq!(machine.inspect().waiting_artifacts(), 1);
    let block = leader_artifact(&machine, 1);
    admit(&mut machine, block);
    assert!(machine.inspect().ready_artifacts().contains(&id));
}

#[test]
fn a_retired_vqc_lives_only_while_something_names_it() {
    let (mut machine, _) = Harness::validator(0)
        .participants(6)
        .retention(ViewDelta::new(2))
        .start();
    let retired = (1..=8)
        .map(|view| {
            let block = leader(&machine, view);
            vqc_variant(&machine, &block, 0)
        })
        .collect::<Vec<_>>();
    for view in 1..=12 {
        let block = leader(&machine, view);
        let exit = vqc_variant(&machine, &block, 1);
        admit(&mut machine, exit);
    }
    let current = machine.view();
    assert_eq!(current, View::new(13));
    let cached = machine.inspect().cached_artifacts();
    let parents = machine.views.retained_parents();

    for certificate in retired {
        // Nothing names it, so it is not worth verifying.
        assert_eq!(
            observation(&mut machine, certificate.clone()),
            ObservationStatus::Rejected(Rejection::RetiredView)
        );

        // A proposal that names it brings it along. The proposal is forged, so both leave.
        let base = leader(&machine, current.get());
        let child = LeaderBlock::new(
            base.round(),
            certificate.id::<Sha256>().certificate(),
            base.history(),
            base.proposals().to_vec(),
            machine.profile().codec(),
        )
        .unwrap();
        let child = Artifact::LeaderBlock(SignedLeaderBlock::new(child, attestation(1)));
        let child = observe(&mut machine, child);
        let certificate = observe(&mut machine, certificate);
        for (job, valid) in [(certificate, true), (child, false)] {
            let step = machine.verify(&job, valid, Until::CursorAdvance);
            machine.drain_persisting(step);
        }
        machine.assert_artifact_indices();
        assert_eq!(machine.inspect().cached_artifacts(), cached);
        assert_eq!(machine.views.retained_parents(), parents);
    }
}

#[test]
fn a_same_view_flood_of_certificates_keeps_one_vote_per_signer() {
    // The certificates carry conflicting votes for a leader block nobody has seen.
    let (mut machine, _) = Harness::observer().participants(6).start();
    let codec = machine.profile().codec();
    let seen = leader(&machine, 1);
    let unseen = LeaderBlock::new(
        seen.round(),
        CertificateId::new(digest(b"unseen")),
        seen.history(),
        seen.proposals().to_vec(),
        codec,
    )
    .unwrap();
    let mut flood = |label: u8, coins| {
        let mut extensions = vec![Extension::empty(); codec.chains()];
        extensions[0] = Extension::new(vec![digest(&[label])], 1).unwrap();
        let conflicting = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&unseen),
            vec![Position::new(0); codec.chains()],
            extensions,
            codec,
        )
        .unwrap();
        let mut messages = view_messages(&machine, &seen, &[0, 1, 2, 3], &[]);
        messages.push(ViewMessage::Vote(Vote::new(conflicting, attestation(4))));
        let base = vqc(&machine, seen.clone(), &messages);
        let variant = Vqc::new(
            base.leader().clone(),
            base.tally().clone(),
            base.novoters().clone(),
            base.conflicting_votes().to_vec(),
            keys::bundle(coins, messages.len()),
            codec,
        )
        .unwrap();
        admit(&mut machine, Artifact::Vqc(variant));
        machine.finality.retained_votes()
    };

    // An honest signer has one vote, however many certificates repeat it.
    let held = flood(0, 0);
    assert!((1..40).all(|coins| flood(0, coins) == held));

    // A faulty signer that signs without end keeps one more.
    assert!((1..40).all(|label| flood(label, 0) == held + 1));
}

#[test]
fn a_resigned_block_does_not_take_the_slot_of_a_conflicting_one() {
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let signed = |label: &str, coins| {
        let machine = Machine::<Sha256, FnDsa>::new(Harness::observer().participants(6).profile());
        let header = da_run_headers(&machine, 1, 1, label).remove(0);
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            header,
            Attestation {
                signer: Participant::new(1),
                signature: Lazy::from(keys::signature(coins)),
            },
        ))
    };

    // Copies that verify together and one that arrives later add nothing.
    let pending = [1, 2].map(|coins| observe(&mut machine, signed("block", coins)));
    for job in pending {
        machine.verify(&job, true, Until::CursorAdvance);
    }
    assert_eq!(machine.inspect().cached_artifacts(), 1);
    assert_eq!(
        observation(&mut machine, signed("block", 3)),
        ObservationStatus::Duplicate
    );

    // The producer's second header still proves it faulty.
    let (_, effects) = admit(&mut machine, signed("fork", 1));
    assert!(effects.has(
        |effect| matches!(effect, Capability::Quarantine(participants) if participants.contains(&Participant::new(1)))
    ));
}

#[test]
fn recovery_does_not_apply_a_signers_share_to_local_votes() {
    let role = Role::Validator(Participant::new(0));
    let profile = Harness::builder(role)
        .participants(6)
        .resources(TEST_RESOURCES.with_max_inflight_verifications(NZUsize!(3)))
        .profile();
    let machine = Machine::new(profile.clone());
    let count = EARLY_ARTIFACTS_PER_SIGNER + 1;
    let votes = (1..=count as u64)
        .map(|view| {
            Arc::new(Artifact::Vote(view_vote(
                &machine,
                &leader(&machine, view),
                0,
            )))
        })
        .collect::<Vec<_>>();
    let mut durable = machine.durable.state.clone();
    for vote in votes {
        durable.local.insert(vote.id::<Sha256>(), vote);
    }
    let snapshot = Snapshot::new(machine.profile().protocol().epoch(), role, durable);

    let mut restored = Machine::<Sha256, FnDsa>::restore(profile, snapshot).unwrap();
    restored.step(Input::RecoveryComplete).unwrap();

    assert_eq!(restored.inspect().waiting_artifacts(), count);
}

#[test]
fn a_signer_over_its_share_displaces_only_its_own_votes() {
    // One faulty voter names a leader block nobody has seen, once per view. No L-QC forms, so the
    // views leave by nullification and stay retained.
    let (mut machine, _) = Harness::observer()
        .participants(6)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(256))
                .with_max_future_artifacts(NZUsize!(32))
                .with_max_future_view_distance(8),
        )
        .retention(ViewDelta::new(24))
        .start();
    let faulty = 5;
    let unseen = |machine: &TestMachine, view: u64| {
        let base = leader(machine, view);
        let block = LeaderBlock::new(
            base.round(),
            CertificateId::new(digest(&view.to_be_bytes())),
            base.history(),
            base.proposals().to_vec(),
            machine.profile().codec(),
        )
        .unwrap();
        Artifact::Vote(view_vote(machine, &block, faulty))
    };
    let views = 3 * EARLY_ARTIFACTS_PER_SIGNER as u64;
    for view in 1..=views {
        let vote = unseen(&machine, view);
        let job = observe(&mut machine, vote);
        machine.verify(&job, true, Until::CursorAdvance);
        let exit = symbolic_nullification(&machine, View::new(view), view);
        let job = observe(&mut machine, Artifact::Nullification(exit));
        let step = machine.verify(&job, true, Until::CursorAdvance);
        machine.drain_persisting(step);
        assert!(machine.inspect().waiting_artifacts() <= EARLY_ARTIFACTS_PER_SIGNER);
    }

    // Every honest signer still has its whole share: a vote that arrives before its leader block
    // waits for it and becomes ready with it.
    let current = leader(&machine, views + 1);
    let mut votes = Vec::new();
    for signer in 0..5 {
        let vote = Artifact::Vote(view_vote(&machine, &current, signer));
        votes.push(vote.id::<Sha256>());
        let job = observe(&mut machine, vote);
        machine.verify(&job, true, Until::CursorAdvance);
    }
    let block = Artifact::LeaderBlock(SignedLeaderBlock::new(current, attestation(0)));
    let job = observe(&mut machine, block);
    machine.verify(&job, true, Until::CursorAdvance);
    let ready = machine.inspect();
    assert!(votes.iter().all(|id| ready.ready_artifacts().contains(id)));

    // A vote the share would drop again is not worth another verification. A vote still waiting is
    // a repeat.
    let displaced = unseen(&machine, 1);
    assert_eq!(
        observation(&mut machine, displaced),
        ObservationStatus::Rejected(Rejection::PositionFull)
    );
    for view in (views + 2..)
        .map(View::new)
        .take(EARLY_ARTIFACTS_PER_SIGNER / 2)
    {
        for artifact in [
            Artifact::NoVote(no_vote(&machine, view, 4)),
            Artifact::Nullify(nullify(&machine, view, 4)),
        ] {
            assert_eq!(
                admit(&mut machine, artifact).0,
                ObservationStatus::Scheduled
            );
        }
    }
    let farthest = Artifact::NoVote(no_vote(&machine, View::new(views + 9), 4));
    assert_eq!(
        observation(&mut machine, farthest),
        ObservationStatus::Rejected(Rejection::PositionFull)
    );
    let waiting = unseen(&machine, views);
    assert_eq!(
        observation(&mut machine, waiting),
        ObservationStatus::Duplicate
    );
}

#[test]
fn a_child_of_an_invalid_parent_does_not_delay_the_vote() {
    let profile = Harness::validator(5).participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let parent_leader = leader(&machine, 1);
    let parent_messages = vec![
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 0)),
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 1)),
        ViewMessage::Vote(view_vote(&machine, &parent_leader, 2)),
        ViewMessage::NoVote(no_vote(&machine, View::new(1), 3)),
        ViewMessage::NoVote(no_vote(&machine, View::new(1), 4)),
    ];
    let parent = Artifact::Vqc(vqc(&machine, parent_leader, &parent_messages));
    let dependency = parent
        .provisions::<Sha256>()
        .into_iter()
        .find_map(|dependency| match dependency {
            Dependency::Vqc(certificate) => Some(certificate),
            Dependency::Leader { .. } => None,
        })
        .unwrap();
    let base = leader(&machine, 1);
    let blocked = LeaderBlock::new(
        base.round(),
        dependency,
        base.history(),
        base.proposals().to_vec(),
        machine.profile().codec(),
    )
    .unwrap();
    let blocked = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(blocked, attestation(0))),
    );
    machine.verify(&blocked, true, Until::CursorAdvance);
    assert_eq!(machine.inspect().waiting_artifacts(), 1);

    // Rejecting the parent V-QC leaves the block waiting, and it claims no proposal slot.
    let invalid_parent = observe(&mut machine, parent);
    machine.verify(&invalid_parent, false, Until::CursorAdvance);
    assert_eq!(machine.inspect().waiting_artifacts(), 1);

    // The valid view 1 leader block then draws a vote.
    let valid_artifact = leader_artifact(&machine, 1);
    let valid = observe(&mut machine, valid_artifact);
    let ready = machine.step(Input::Verified(valid.all_valid())).unwrap();
    let ready = machine.settle(ready, Until::CursorAdvance);
    assert!(matches!(
        ready.persist_job().events()[0].change(),
        Change::OutboxQueued { effect, .. }
            if matches!(effect.as_ref().sign_one(), Some(SignRequest::Vote(_)))
    ));
}

#[test]
fn rejected_votes_release_their_finality_pools() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);

    // Invalid votes for unknown leaders keep no finality pool.
    for index in 0..64 {
        let body = VoteBody::new(
            Round::new(machine.profile().protocol().epoch(), View::new(1)),
            digest(format!("invalid leader {index}").as_bytes()),
            vec![Position::new(0); 6],
            vec![Extension::empty(); 6],
            machine.profile().codec(),
        )
        .unwrap();
        let verification = observe(
            &mut machine,
            Artifact::Vote(Vote::new(body, attestation(0))),
        );
        machine.verify(&verification, false, Until::CursorAdvance);
        assert_eq!(machine.finality.retained_pools(), 0);
    }

    // Neither does an invalid leader block.
    let owner = machine.profile().protocol().leader(View::new(1));
    let proposal = Artifact::LeaderBlock(SignedLeaderBlock::new(
        leader(&machine, 1),
        attestation(owner.get()),
    ));
    let proposal = observe(&mut machine, proposal);
    machine.verify(&proposal, false, Until::CursorAdvance);
    assert_eq!(machine.finality.retained_pools(), 0);
}

#[test]
fn ingress_bounds_apply_before_verification() {
    let mut machine = active_machine(Role::Observer);
    let far = leader_artifact(&machine, 4);
    let wrong_epoch = {
        let other = Machine::new(
            Profile::new::<FnDsa>(
                TestConfig::new(1).epoch(Epoch::new(8)).build(),
                Role::Observer,
                Tuning {
                    view_timeout: Duration::from_secs(1),
                    production_interval: Duration::from_millis(100),
                    view_retention: retention_for(TEST_RESOURCES, 1),
                    ..Tuning::default()
                },
            )
            .unwrap(),
        );
        leader_artifact(&other, 1)
    };

    // A far-future and a wrong-epoch artifact are rejected unidentified, whether split across
    // turns or observed in one step.
    let kinds = [far.kind(), wrong_epoch.kind()];
    let mut split = InputPass::new(cohort::<Sha256, _>(vec![far.clone(), wrong_epoch.clone()]));
    for (index, kind) in kinds.into_iter().enumerate() {
        let turn = machine.advance(&mut split, 1).unwrap();
        assert_eq!(turn.complete, index == 1);
        let StepStatus::Observed(items) = turn.output.status() else {
            panic!("each turn must classify one observation");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, kind);
        assert!(items[0].id().is_none());
    }
    let step = machine
        .step(cohort::<Sha256, _>(vec![far, wrong_epoch]))
        .unwrap();
    let StepStatus::Observed(results) = step.status() else {
        panic!("observation input must be classified");
    };
    assert_eq!(
        results[0].status(),
        ObservationStatus::Rejected(Rejection::FutureView)
    );
    assert_eq!(
        results[1].status(),
        ObservationStatus::Rejected(Rejection::Context)
    );
    assert!(step.capabilities().is_empty());
    assert_eq!(machine.inspect().cached_artifacts(), 0);

    // A cohort larger than the verification batch is rejected whole.
    let artifacts = (0..=TEST_RESOURCES.max_verification_batch())
        .map(|_| leader_artifact(&machine, 1))
        .collect();
    let oversized = machine.step(cohort::<Sha256, _>(artifacts)).unwrap();
    assert_eq!(
        oversized.status(),
        &StepStatus::CohortRejected {
            count: TEST_RESOURCES.max_verification_batch() + 1,
            rejection: Rejection::VerificationBatchTooLarge,
        }
    );
    assert!(oversized.capabilities().is_empty());

    // An artifact over the byte limit is rejected on its own.
    let limits = TEST_RESOURCES.with_max_artifact_bytes(NZUsize!(1));
    let mut limited = Machine::new(Harness::observer().resources(limits).profile());
    let start = limited.step(Input::Start).unwrap();
    limited.persist(&start.persist_job(), Until::CursorAdvance);
    let artifact = leader_artifact(&limited, 1);
    let rejected = limited.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
    let StepStatus::Observed(results) = rejected.status() else {
        panic!("individual oversized artifact must be classified");
    };
    assert_eq!(results[0].id(), None);
    assert_eq!(
        results[0].status(),
        ObservationStatus::Rejected(Rejection::ArtifactTooLarge)
    );
}

#[test]
fn inputs_are_lifecycle_gated() {
    let mut fresh = Machine::new(Harness::observer().profile());
    let artifact = leader_artifact(&fresh, 1);
    assert!(matches!(
        fresh.step(cohort::<Sha256, _>(vec![artifact])),
        Err(StepError::Lifecycle)
    ));
    assert!(matches!(
        fresh.step(Input::RecoveryComplete),
        Err(StepError::Lifecycle)
    ));

    let mut active = active_machine(Role::Observer);
    assert!(matches!(
        active.step(Input::Start),
        Err(StepError::Lifecycle)
    ));
    assert!(matches!(
        active.step(Input::RecoveryComplete),
        Err(StepError::Lifecycle)
    ));
}

/// Returns how the machine classifies `artifact` observed alone.
fn observation(machine: &mut TestMachine, artifact: Artifact<FnDsa, Digest>) -> ObservationStatus {
    let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
    let StepStatus::Observed(results) = step.status() else {
        panic!("one observed artifact must return an observation result");
    };
    results[0].status()
}

fn producer_block(header: &TransactionBlockHeader<Digest>) -> Artifact<FnDsa, Digest> {
    Artifact::TransactionBlock(SignedTransactionBlock::new(
        header.clone(),
        attestation(header.chain().get()),
    ))
}

fn da_vote(header: &TransactionBlockHeader<Digest>, signer: u32) -> Artifact<FnDsa, Digest> {
    Artifact::DaVote(DaVote::new(header.clone(), role_attestation(signer)))
}

#[test]
fn height_window_admits_its_edge_and_rejects_beyond_it() {
    // Validator 5 produces chain 5 and votes on chain 1.
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let depth = machine.profile().codec().pipeline_depth() as u64;
    let window = depth * HEIGHT_WINDOW_PIPELINES;

    // Chain 1 is certified at genesis, so the window ends at height `window`.
    let headers = da_run_headers(&machine, 1, window + 2, "window");
    let at = |height: u64| &headers[height as usize - 1];

    assert_eq!(
        observation(&mut machine, producer_block(at(window + 1))),
        ObservationStatus::Rejected(Rejection::FutureHeight)
    );
    let edge = observe(&mut machine, producer_block(at(window)));
    machine.verify(&edge, true, Until::CursorAdvance);

    // A DA certificate raises the frontier, and the window with it.
    let certificate = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(at(1).clone(), 0)),
    );
    machine.verify(&certificate, true, Until::CursorAdvance);
    observe(&mut machine, producer_block(at(window + 1)));
    assert_eq!(
        observation(&mut machine, producer_block(at(window + 2))),
        ObservationStatus::Rejected(Rejection::FutureHeight)
    );

    // Votes on the chain this node produces are bounded by the same window before their header
    // is checked.
    let own = da_run_headers(&machine, 5, window + 1, "own window");
    assert_eq!(
        observation(&mut machine, da_vote(&own[window as usize], 2)),
        ObservationStatus::Rejected(Rejection::FutureHeight)
    );
    assert_eq!(
        observation(&mut machine, da_vote(&own[window as usize - 1], 2)),
        ObservationStatus::Rejected(Rejection::Unsolicited)
    );
}

#[test]
fn height_window_is_each_chains_own() {
    // Chain 1 is certified-only with a pipeline window of 32, and every other chain has d = 2.
    let mut limits = vec![PathLimits::new(2, 1); 6];
    limits[1] = PathLimits::new(0, 0).with_pipeline_window(32).unwrap();

    // Validator 5 produces chain 5.
    let (mut machine, _) = Harness::validator(5)
        .participants(6)
        .chain_limits(limits)
        .start();

    // Every chain is certified at genesis, so chain 2's window ends at height 2 * 2, however
    // wide chain 1's window is.
    let pipelined = da_run_headers(&machine, 2, 5, "pipelined");
    assert_eq!(
        observation(&mut machine, producer_block(&pipelined[4])),
        ObservationStatus::Rejected(Rejection::FutureHeight)
    );
    let edge = observe(&mut machine, producer_block(&pipelined[3]));
    machine.verify(&edge, true, Until::CursorAdvance);

    // Chain 1's own window ends at height 32 * 2.
    let wide = da_run_headers(&machine, 1, 65, "wide");
    assert_eq!(
        observation(&mut machine, producer_block(&wide[64])),
        ObservationStatus::Rejected(Rejection::FutureHeight)
    );
    let edge = observe(&mut machine, producer_block(&wide[63]));
    machine.verify(&edge, true, Until::CursorAdvance);
}

#[test]
fn a_position_holds_one_da_vote_per_signer_for_a_verified_header() {
    // Validator 1 produces chain 1.
    let (mut machine, _) = Harness::validator(1).participants(6).start();
    let header = da_run_headers(&machine, 1, 1, "slot").remove(0);

    // Only the chain's producer uses its DA votes.
    let (mut other, _) = Harness::validator(5).participants(6).start();
    assert_eq!(
        observation(&mut other, da_vote(&header, 2)),
        ObservationStatus::Rejected(Rejection::Unsolicited)
    );

    // The producer takes a vote only for a header a verified producer block vouches for.
    assert_eq!(
        observation(&mut machine, da_vote(&header, 2)),
        ObservationStatus::Rejected(Rejection::Unsolicited)
    );
    let block = observe(&mut machine, producer_block(&header));
    machine.verify(&block, true, Until::CursorAdvance);

    let first = observe(&mut machine, da_vote(&header, 2));
    machine.verify(&first, true, Until::CursorAdvance);
    assert_eq!(
        observation(&mut machine, da_vote(&header, 2)),
        ObservationStatus::Duplicate
    );

    // Another share from the same signer for the same header takes no second slot.
    let other_share = Artifact::DaVote(DaVote::new(
        header.clone(),
        DaAttestation::<FnDsa> {
            signer: Participant::new(2),
            signature: Lazy::from(keys::signature(1)),
        },
    ));
    assert_eq!(
        observation(&mut machine, other_share),
        ObservationStatus::Rejected(Rejection::PositionFull)
    );
    let second_signer = observe(&mut machine, da_vote(&header, 3));
    machine.verify(&second_signer, true, Until::CursorAdvance);
    let cached = machine.inspect().cached_artifacts();
    assert_eq!(
        cached, 3,
        "the cache must hold the block and one vote from each of two signers"
    );

    // A certified height stops bounding its position's votes. A late vote retires as soon as it
    // is ready.
    let certificate = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(header.clone(), 0)),
    );
    let advanced = machine.verify(&certificate, true, Until::CursorAdvance);
    machine.drain_persisting(advanced);
    assert_eq!(
        machine.live_snapshot_for_test().certified_tips()[1].height(),
        header.height()
    );
    let late = observe(&mut machine, da_vote(&header, 4));
    machine.verify(&late, true, Until::CursorAdvance);
    assert!(
        !machine
            .inspect()
            .ready_artifacts()
            .contains(&da_vote(&header, 4).id::<Sha256>())
    );
}

/// Leaves every view below `target` by a nullification.
fn nullify_to(machine: &mut TestMachine, target: u64) {
    for view in machine.inspect().view().get()..target {
        let exit = symbolic_nullification(machine, View::new(view), 0);
        admit(machine, Artifact::Nullification(exit));
    }
    assert_eq!(machine.inspect().view(), View::new(target));
}

#[test]
fn retired_messages_are_verified_at_most_once() {
    let verifications = |machine: &mut TestMachine, view: u64| {
        let proposed = leader(machine, view);
        let round = View::new(view);
        [
            leader_artifact(machine, view),
            Artifact::Vote(view_vote(machine, &proposed, 2)),
            Artifact::NoVote(no_vote(machine, round, 1)),
            Artifact::Nullify(nullify(machine, round, 3)),
        ]
        .map(|artifact| {
            (0..4)
                .filter(|_| admit(machine, artifact.clone()).0 == ObservationStatus::Scheduled)
                .count()
        })
    };

    // Views left by nullification. Views one to three are below the retention floor, where nothing
    // reads any of these messages. View five is still retained.
    let retaining = |retention| {
        Harness::observer()
            .participants(6)
            .retention(ViewDelta::new(retention))
            .start()
            .0
    };
    let mut machine = retaining(2);
    nullify_to(&mut machine, 6);
    let recorded = machine.views.recorded_views();
    assert_eq!(machine.retired_view(), View::new(3));
    assert_eq!(verifications(&mut machine, 1), [0; 4]);
    assert_eq!(verifications(&mut machine, 3), [0; 4]);
    assert_eq!(machine.views.recorded_views(), recorded);
    assert_eq!(verifications(&mut machine, 5), [1; 4]);

    // An L-QC retires its view at once, but equivocation claims and finality pools read proposals,
    // votes and abstentions down to the retention floor. Only a nullify share has no reader left.
    let mut machine = retaining(16);
    let finalized = leader(&machine, 20);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &finalized, signer))
        .collect::<Vec<_>>();
    let proof = Artifact::Lqc(lqc(&machine, finalized, &votes));
    admit(&mut machine, proof);
    assert_eq!(machine.retired_view(), View::new(20));
    assert_eq!(machine.retention_floor(), View::new(4));
    assert_eq!(verifications(&mut machine, 4), [0; 4]);
    assert_eq!(verifications(&mut machine, 5), [1, 1, 1, 0]);
    assert_eq!(verifications(&mut machine, 19), [1, 1, 1, 0]);

    // A late contradiction still proves its signer faulty.
    let conflict = Artifact::NoVote(no_vote(&machine, View::new(19), 2));
    let (_, effects) = admit(&mut machine, conflict);
    assert!(
        effects.has(|effect| matches!(effect, Capability::Quarantine(faulty)
        if faulty == &[Participant::new(2)]))
    );
}

#[test]
fn a_forged_copy_neither_blocks_nor_replaces_an_honest_one() {
    let (mut machine, _) = Harness::observer().participants(6).start();
    let share = [1, 2, 3].map(|coins| resigned(&machine, View::new(1), 1, coins));
    let certificate = [1, 2, 3].map(|coins| {
        Artifact::Nullification(symbolic_nullification(&machine, View::new(3), coins))
    });
    for (held, copies) in [share, certificate].into_iter().enumerate() {
        // A forged copy arrives first, and two valid ones arrive while it is still unverified. None
        // of them can speak for the others yet.
        let [forged, first, second] = copies.clone().map(|copy| observe(&mut machine, copy));
        machine.verify(&forged, false, Until::CursorAdvance);
        machine.verify(&first, true, Until::CursorAdvance);
        machine.verify(&second, true, Until::CursorAdvance);

        // The machine holds one copy, and every other one is a repeat.
        assert_eq!(machine.inspect().cached_artifacts(), held + 1);
        for copy in copies {
            assert_eq!(
                observation(&mut machine, copy),
                ObservationStatus::Duplicate
            );
        }
    }
}

#[test]
fn a_vote_only_a_certificate_vouched_for_is_still_admitted() {
    // Aggregating an L-QC needs the signer's own vote, which a V-QC does not carry.
    let (mut machine, _) = Harness::observer().participants(6).start();
    let proposed = leader(&machine, 1);
    let messages = view_messages(&machine, &proposed, &[0, 1, 2, 3, 4], &[]);
    let certificate = Artifact::Vqc(vqc(&machine, proposed.clone(), &messages));
    admit(&mut machine, certificate);
    let mut assembles = false;
    for signer in 0..5 {
        let vote = Artifact::Vote(view_vote(&machine, &proposed, signer));
        let (status, effects) = admit(&mut machine, vote.clone());
        assert_eq!(status, ObservationStatus::Scheduled);
        assembles |=
            effects.has(|effect| matches!(effect, Capability::Crypto(CryptoJob::AggregateLqc(_))));
        assert_eq!(
            observation(&mut machine, vote),
            ObservationStatus::Duplicate
        );
    }
    assert!(assembles, "the raw votes must complete an L-QC");
}

#[test]
fn a_displaced_parent_returns_when_a_proposal_names_it() {
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let parent = view_one_vqc(&machine);
    admit(&mut machine, Artifact::Vqc(parent.clone()));
    assert_eq!(machine.inspect().view(), View::new(2));

    // The node exits view one with another V-QC first, so nothing pins the one the next leader
    // builds on, and a flood of variants displaces it.
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let proposed = leader(&machine, 1);
    let first = vqc_variant(&machine, &proposed, 1);
    admit(&mut machine, first);
    admit(&mut machine, Artifact::Vqc(parent.clone()));
    for coins in 2..20 {
        let variant = vqc_variant(&machine, &proposed, coins);
        admit(&mut machine, variant);
        machine.assert_artifact_indices();
    }
    let id = parent.id::<Sha256>();
    assert!(!machine.views.holds_parent(&id));

    // The proposal waits for it. The next copy is admitted, stays, and lets the node vote.
    let (block, _) = leader_extending_vqc(&machine, 2, &parent);
    let owner = machine.profile().protocol().leader(View::new(2));
    let block = Artifact::LeaderBlock(SignedLeaderBlock::new(block, attestation(owner.get())));
    admit(&mut machine, block);
    assert_eq!(machine.inspect().waiting_artifacts(), 1);
    let (status, effects) = admit(&mut machine, Artifact::Vqc(parent));
    assert_eq!(status, ObservationStatus::Scheduled);
    assert!(effects.iter().any(|effect| matches!(
        durable_effect(effect).and_then(EffectExt::sign_one),
        Some(SignRequest::Vote(vote)) if vote.round().view() == View::new(2)
    )));
    for coins in 20..40 {
        let variant = vqc_variant(&machine, &proposed, coins);
        admit(&mut machine, variant);
    }
    assert!(machine.views.holds_parent(&id));
}

#[test]
fn leader_proposal_attaches_exact_parent_and_unblocks_after_variant_flood() {
    // View-2 leader proposes on its forwarded view-1 V-QC and attaches that exact parent.
    let leader_signer = LeaderSchedule::round_robin(6).unwrap().leader(View::new(2));
    let (mut proposer, _) = Harness::validator(leader_signer.get())
        .participants(6)
        .start();
    let parent = view_one_vqc(&proposer);
    let (_, effects) = admit(&mut proposer, Artifact::Vqc(parent.clone()));
    let request = effects
        .iter()
        .find_map(
            |effect| match durable_effect(effect).and_then(EffectExt::sign_one) {
                Some(SignRequest::LeaderBlock(request)) => Some(request.clone()),
                _ => None,
            },
        )
        .expect("the view-2 leader must propose on view 1's V-QC");
    assert_eq!(request.parent().exact().map(Arc::as_ref), Some(&parent));
    assert!(
        request.attach_parent(),
        "proposals built on a V-QC must always attach their exact parent"
    );
    let proposal = Artifact::LeaderBlock(SignedLeaderBlock::new(
        request.block().clone(),
        attestation(leader_signer.get()),
    ));

    // A follower exits view 1 via a different V-QC, receives the leader's V-QC, and then sees a
    // flood of valid V-QC variants that evicts the leader's unnamed parent.
    let (mut follower, _) = Harness::validator(5).participants(6).start();
    let proposed = leader(&follower, 1);
    let first = vqc_variant(&follower, &proposed, 1);
    admit(&mut follower, first);
    admit(&mut follower, Artifact::Vqc(parent.clone()));
    for coins in 2..20 {
        let variant = vqc_variant(&follower, &proposed, coins);
        admit(&mut follower, variant);
    }
    assert!(!follower.views.holds_parent(&parent.id::<Sha256>()));

    // Delivering the leader's proposal frame with its attached parent immediately unblocks the
    // follower without waiting for any egress retry.
    let batch = cohort::<Sha256, _>(vec![Artifact::Vqc(parent.clone()), proposal]);
    let observed = follower.step(batch).unwrap();
    let verified = follower.verify(&observed.verify_job(), true, Until::CursorAdvance);
    let effects = follower.drain_persisting(verified);
    assert_eq!(follower.inspect().waiting_artifacts(), 0);
    assert!(follower.views.holds_parent(&parent.id::<Sha256>()));
    assert!(effects.iter().any(|effect| matches!(
        durable_effect(effect).and_then(EffectExt::sign_one),
        Some(SignRequest::Vote(vote)) if vote.round().view() == View::new(2)
    )));
}

#[test]
fn an_evicted_future_certificate_leaves_no_record() {
    let resources = TEST_RESOURCES.with_max_future_artifacts(NZUsize!(4));
    let (mut machine, _) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    let baseline = machine.views.retained_records();
    let ahead = [2, 3].map(|view| leader(&machine, view));
    for coins in 0..40 {
        for block in &ahead {
            let certificate = vqc_variant(&machine, block, coins);
            admit(&mut machine, certificate);
            machine.assert_artifact_indices();
        }
    }

    // Each certificate the index or durable state still holds has one record and one parent.
    let durable = machine.inspect().retained_artifact_references();
    assert_eq!(machine.inspect().future_artifacts(), 4);
    assert!(durable <= ahead.len());
    assert!(machine.views.retained_records() <= baseline + 2 * (4 + durable));

    // A full future index refuses a share before it costs a verification, but not an exit.
    let share = Artifact::NoVote(no_vote(&machine, View::new(3), 4));
    assert_eq!(
        observation(&mut machine, share),
        ObservationStatus::Rejected(Rejection::FutureArtifactsFull)
    );
    let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(3), 0));
    assert_eq!(
        observation(&mut machine, exit),
        ObservationStatus::Scheduled
    );
}

/// A verified vote for a leader block the node does not hold reserves that leader's finality
/// pool. When the vote makes room for later exits, the pool goes, and its slot with it.
#[test]
fn an_evicted_future_vote_releases_its_finality_pool() {
    let resources = TEST_RESOURCES.with_max_future_artifacts(NZUsize!(4));
    let (machine, _) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    let profile = machine.profile().clone();
    let certificate = view_one_vqc(&machine);
    let lone = leader_extending_vqc(&machine, 3, &certificate).0;
    let unrelated = leader(&machine, 4);
    let vote = Artifact::Vote(view_vote(&machine, &lone, 5));
    let [with, without] = [Some(vote), None].map(|vote| {
        let (mut machine, _) = start_profile(profile.clone());
        admit(&mut machine, Artifact::Vqc(certificate.clone()));
        if let Some(vote) = vote {
            let before = machine.finality.retained_pools();
            admit(&mut machine, vote);
            assert_eq!(machine.finality.retained_pools(), before + 1);
        }
        for coins in 0..4 {
            let exit = vqc_variant(&machine, &unrelated, coins);
            admit(&mut machine, exit);
        }
        assert_eq!(machine.inspect().future_artifacts(), 4);
        machine.assert_artifact_indices();
        machine.finality.retained_pools()
    });
    assert_eq!(with, without);
}

/// The view records keep nothing of a verified artifact that made room for later exits. A leader block
/// that one of those exits also designates stays recorded through that exit.
#[test]
fn an_evicted_future_artifact_leaves_only_what_other_artifacts_record() {
    let resources = TEST_RESOURCES.with_max_future_artifacts(NZUsize!(4));
    let (machine, _) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    let profile = machine.profile().clone();
    let certificate = view_one_vqc(&machine);
    let child = |view| leader_extending_vqc(&machine, view, &certificate).0;
    let block = |leader: &LeaderBlock<FnDsa, Digest>| {
        let owner = profile.protocol().leader(leader.view());
        Artifact::LeaderBlock(SignedLeaderBlock::new(
            leader.clone(),
            attestation(owner.get()),
        ))
    };
    let (view, lone, designated) = (View::new(3), child(3), child(4));
    let unrelated = leader(&machine, 4);
    let parent = Artifact::Vqc(certificate.clone());
    let id = parent.id::<Sha256>().certificate();
    let cases = [
        (block(&lone), &unrelated),
        (block(&designated), &designated),
        (Artifact::NoVote(no_vote(&machine, view, 5)), &unrelated),
        (Artifact::Nullify(nullify(&machine, view, 5)), &unrelated),
        (
            Artifact::Nullification(symbolic_nullification(&machine, view, 0)),
            &unrelated,
        ),
        (vqc_variant(&machine, &lone, 0), &unrelated),
    ];

    for (evicted, exits) in cases {
        let [with, without] = [Some(evicted), None].map(|evicted| {
            let (mut machine, _) = start_profile(profile.clone());
            admit(&mut machine, parent.clone());
            if let Some(evicted) = evicted {
                let before = machine.views.retained_records();
                admit(&mut machine, evicted);
                assert!(machine.views.retained_records() > before);
            }
            for (coins, leader) in [exits, exits, exits, &unrelated].into_iter().enumerate() {
                let exit = vqc_variant(&machine, leader, coins as u64);
                admit(&mut machine, exit);
            }
            machine.assert_artifact_indices();
            assert_eq!(machine.inspect().future_artifacts(), 4);
            (
                machine.views.recorded_views(),
                machine.views.retained_records(),
                machine.views.named(&id),
            )
        });
        assert_eq!(with, without);
    }
}

#[test]
fn a_message_nobody_of_that_role_can_sign_costs_no_verification() {
    let (mut machine, _) = Harness::validator(5).participants(6).start();
    let header = da_run_headers(&machine, 1, 1, "impossible").remove(0);
    let outsider = Artifact::NoVote(no_vote(&machine, View::new(1), 6));
    let other = SignedTransactionBlock::new(header.clone(), attestation(2));
    for artifact in [outsider, Artifact::TransactionBlock(other)] {
        let step = machine.step(cohort::<Sha256, _>(vec![artifact])).unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Rejected(Rejection::Participant)
        ));
        assert!(step.capabilities().is_empty());
    }
    assert_eq!(machine.inspect().cached_artifacts(), 0);

    // The producer's own block takes the position.
    observe(&mut machine, producer_block(&header));
}
