//! Data-availability vote, certificate, and frontier tests.

use super::fixtures::{
    Harness, TEST_RESOURCES, TestConfig, TestMachine, active_machine, attestation,
    authenticate_block, complete_custody, da_run_headers, digest, drain_da_choices, durable_effect,
    durable_job, frontier_chain, genesis_tip_history, leader, lqc, observe, offer_eligible,
    plane_eligible_run, poll_seed, produce_own_header, proposal_request, queued_effect_id,
    reserved_da_runs, role_attestation, route_blocks, sign_job, sign_request, stage_eligible,
    start_profile, symbolic_da_certificate, symbolic_nullification, validate_block,
};
use crate::{
    Epochable,
    multimmit::{
        config::{HEIGHT_WINDOW_PIPELINES, LeaderSchedule, Profile, Role, Tuning},
        machine::{
            capability::{Capability, ChainCommand, ObservedBlock, ValidatorCommand},
            chain::ChainState,
            durability::{
                Change, Cursor, DischargeKind, DomainEvent, DomainEventCodecConfig, DurableEffect,
                EffectId, OutboxEntry, PersistDirective, Publication, SendRequest, SignEffect,
                SignRequest, SigningCompletion, Snapshot, SnapshotCodecConfig,
            },
            eligibility::ChainEligibility,
            input::{
                CryptoCompletion, DaVotesOffer, Input, ObservationStatus, Rejection, StepError,
                StepStatus,
            },
            job::Generation,
            producer::BuildCompletion,
            reducer::machine::Machine,
            scheduler::DA_VOTE_RUN,
            testing::{
                CapabilitiesExt as _, CapabilityExt as _, Drive as _, EffectExt, MachineExt as _,
                Until, VerifyJobExt as _, cohort,
            },
            verification::{Verdict, VerificationCompletion},
        },
        mocks::FnDsa,
        types::{
            Activity, Anchor, Artifact, ChainId, ChainProposal, Context, DaVote, DigestedLeader,
            Extension, LeaderBlock, Position, SignedLeaderBlock, SignedTransactionBlock,
            TransactionBlockHeader, Vote, VoteBody,
        },
    },
    types::{Height, Participant, Round, View},
};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_utils::NZUsize;
use core::num::NonZeroUsize;
use std::sync::Arc;

#[test]
fn da_choices_below_a_newer_certificate_still_endorse_proposed_positions() {
    // The chain keeps two heights of DA choices below the certified floor.
    let profile = Harness::validator(0).participants(6).profile();
    let mut chain = ChainState::<FnDsa, Digest>::new(&profile);
    let protocol = profile.protocol();
    let genesis = protocol.genesis().tips()[0];
    let mut parent = genesis.digest();
    let mut headers = Vec::new();
    for height in 1..=3u64 {
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            ChainId::new(0),
            Height::new(height),
            parent,
            digest(format!("body {height}").as_bytes()),
        )
        .unwrap();
        parent = header.digest::<Sha256>();
        headers.push(header);
    }
    chain
        .da
        .reconcile_choices::<Sha256>(headers.clone())
        .unwrap();

    // A certificate for height 3 retires those heights as availability work. A leader that held
    // only the height-1 certificate when it proposed still names heights 2 and 3 as payloads,
    // and this voter DA-voted both, so its vote must endorse position 2.
    chain
        .compact_certified::<Sha256>(
            &symbolic_da_certificate(headers[2].clone(), 0),
            Height::new(3),
            Some(&Default::default()),
        )
        .unwrap();
    let depth = protocol.codec_config().pipeline_depth();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .map(|tip| {
            if tip.chain() == ChainId::new(0) {
                ChainProposal::new(
                    tip.chain(),
                    Anchor::Certificate(symbolic_da_certificate(headers[0].clone(), 1)),
                    vec![headers[1].body_digest(), headers[2].body_digest()],
                    depth,
                )
            } else {
                ChainProposal::new(tip.chain(), Anchor::Tip(*tip), Vec::new(), depth)
            }
            .unwrap()
        })
        .collect();
    let leader = LeaderBlock::new(
        Round::new(protocol.epoch(), View::new(1)),
        protocol.genesis().vqc(),
        genesis_tip_history(protocol),
        proposals,
        protocol.codec_config(),
    )
    .unwrap();
    let body = chain.vote_body::<Sha256>(&leader).unwrap();
    assert_eq!(body.positions()[0], Position::new(2));
}

#[test]
fn da_certificate_atomically_replaces_the_block_and_vote_publications() {
    let role = Role::Validator(Participant::new(0));
    let (mut machine, mut step) = Harness::builder(role).participants(6).start();
    while let Some(job) = step.find(|effect| match effect {
        Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
        _ => None,
    }) {
        step = machine.persist(&job, Until::CursorAdvance);
    }

    // Queue a block broadcast and a DA vote send for the same header.
    let genesis = machine.profile().protocol().genesis().tips()[0];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(0),
        Height::new(1),
        genesis.digest(),
        digest(b"superseded block"),
    )
    .unwrap();
    let block = Arc::new(Artifact::TransactionBlock(SignedTransactionBlock::new(
        header.clone(),
        attestation(0),
    )));
    let vote = Arc::new(Artifact::DaVote(DaVote::new(
        header.clone(),
        role_attestation(0),
    )));
    let block_step = machine
        .reserve_test_effect(DurableEffect::broadcast(block))
        .unwrap();
    let block_id = queued_effect_id(&block_step);
    machine.persist(&block_step.persist_job(), Until::CursorAdvance);
    let vote_step = machine
        .reserve_test_effect(DurableEffect::Publish(Publication::Send(Arc::from([
            SendRequest::new(Participant::new(0), vote),
        ]))))
        .unwrap();
    let vote_id = queued_effect_id(&vote_step);
    machine.persist(&vote_step.persist_job(), Until::CursorAdvance);

    // The certificate retires both publications in one transition, and its acknowledgement
    // journals nothing more.
    let certificate = Artifact::DaCertificate(symbolic_da_certificate(header, 0));
    let verification = observe(&mut machine, certificate.clone());
    let replacement = machine.verify(&verification, true, Until::CursorAdvance);
    let job = replacement.persist_job();
    let Change::DaCertificateAdvanced {
        publication,
        retired_publications: retired,
        artifact,
    } = job.events()[0].change()
    else {
        panic!("admitted DA certificate must replace its source publications");
    };
    assert_eq!(retired, &[block_id, vote_id]);
    assert!(publication.is_some());
    assert_eq!(artifact.as_ref(), &certificate);
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&block_id)
    );
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&vote_id)
    );
    let acknowledged = machine.persist(&job, Until::Step);
    let acknowledged = machine.settle(acknowledged, Until::CursorAdvance);
    assert!(
        acknowledged
            .capabilities()
            .iter()
            .all(|effect| !matches!(effect, Capability::Journal(_)))
    );
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&block_id)
    );
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&vote_id)
    );
}

#[test]
fn remote_da_certificate_retires_vote_without_rebroadcast_and_replays() {
    let profile = Harness::validator(3)
        .participants(6)
        .producers(vec![Participant::new(1), Participant::new(4)])
        .profile();
    let (mut machine, mut step) = start_profile(profile.clone());
    while let Some(job) = step.find(|effect| match effect {
        Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
        _ => None,
    }) {
        step = machine.persist(&job, Until::CursorAdvance);
    }

    // Queue this validator's DA vote for chain 1's producer, then checkpoint.
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"remote certified block"),
    )
    .unwrap();
    let vote = Arc::new(Artifact::DaVote(DaVote::new(
        header.clone(),
        role_attestation(3),
    )));
    let vote_step = machine
        .reserve_test_effect(DurableEffect::Publish(Publication::Send(Arc::from([
            SendRequest::new(Participant::new(4), vote),
        ]))))
        .unwrap();
    let vote_id = queued_effect_id(&vote_step);
    machine.persist(&vote_step.persist_job(), Until::CursorAdvance);
    let checkpoint = machine.live_snapshot_for_test();

    // The remote certificate retires the vote, queues no broadcast, and cannot be broadcast.
    let certificate = Arc::new(Artifact::DaCertificate(symbolic_da_certificate(header, 4)));
    let verification = observe(&mut machine, certificate.as_ref().clone());
    let replacement = machine.verify(&verification, true, Until::CursorAdvance);
    let replacement_job = replacement.persist_job();
    let Change::DaCertificateAdvanced {
        publication,
        retired_publications: retired,
        artifact,
    } = replacement_job.events()[0].change()
    else {
        panic!("the remote certificate must retire the directed DA vote");
    };
    assert_eq!(publication, &None);
    assert_eq!(retired, &[vote_id]);
    assert_eq!(artifact, &certificate);

    machine.persist(&replacement_job, Until::CursorAdvance);
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&vote_id)
    );
    assert!(
        machine
            .live_snapshot_for_test()
            .outbox()
            .values()
            .all(|effect| {
                !matches!(effect.broadcast_one(), Some(artifact) if artifact == &certificate)
            })
    );
    assert!(matches!(
        machine.reserve_test_effect(DurableEffect::broadcast(Arc::clone(&certificate))),
        Err(StepError::UnauthorizedEffect)
    ));

    // A checkpoint must restore the evidence, even before any peer can resend it. Closing votes
    // and proposal anchors both need the certificate.
    let snapshot = machine.live_snapshot_for_test();
    let recovered = Machine::<Sha256, FnDsa>::restore(profile.clone(), snapshot).unwrap();
    let (_, tip) = recovered.chain.da.chains[1]
        .certified
        .last_key_value()
        .unwrap();
    assert!(tip.certificate.is_some());

    // Replaying the transition from the earlier checkpoint reaches the same outbox.
    let mut restored = Machine::<Sha256, FnDsa>::restore(profile, checkpoint).unwrap();
    for event in replacement_job.events() {
        restored.replay(event.clone()).unwrap();
    }
    assert!(
        !restored
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&vote_id)
    );
    assert!(
        restored
            .live_snapshot_for_test()
            .outbox()
            .values()
            .all(|effect| {
                !matches!(effect.broadcast_one(), Some(artifact) if artifact == &certificate)
            })
    );
}

/// Returns every durable certificate record `activities` reports, as `(chain, height, released)`.
fn recorded(activities: &[Activity<FnDsa, Digest>]) -> Vec<(u32, u64, u64)> {
    activities
        .iter()
        .filter_map(|activity| match activity {
            Activity::CertificateRecorded {
                certified,
                released,
            } => Some((
                certified.chain().get(),
                certified.height().get(),
                released.get(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn durable_da_certificates_release_what_the_engine_no_longer_verifies() {
    let profile = Harness::validator(3)
        .participants(6)
        .producers(vec![Participant::new(1), Participant::new(4)])
        .profile();

    // Starting reports every chain's record. At genesis each record releases nothing.
    let starting = Machine::<Sha256, FnDsa>::new(profile.clone())
        .step(Input::Start)
        .unwrap();
    assert_eq!(recorded(starting.activities()), vec![(0, 0, 0), (1, 0, 0)]);

    let (mut machine, mut step) = start_profile(profile.clone());
    while let Some(job) = step.find(|effect| match effect {
        Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
        _ => None,
    }) {
        step = machine.persist(&job, Until::CursorAdvance);
    }

    // Once durable, the certificate releases every height through the second. This chain uses
    // the default pipeline window, equal to its proposal depth.
    let depth = machine.profile().codec().pipeline_depth() as u64;
    let height = depth + 2;
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(height),
        digest(b"certified parent"),
        digest(b"certified block"),
    )
    .unwrap();
    let certificate = Artifact::DaCertificate(symbolic_da_certificate(header, 4));
    let verification = observe(&mut machine, certificate);
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    assert!(recorded(advanced.activities()).is_empty());
    let persisted = machine.persist(&advanced.persist_job(), Until::CursorAdvance);
    assert_eq!(recorded(persisted.activities()), vec![(1, height, 2)]);

    // A restart reports each chain's newest durable record again.
    let mut restored =
        Machine::<Sha256, FnDsa>::restore(profile, machine.live_snapshot_for_test()).unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    assert_eq!(
        recorded(recovery.activities()),
        vec![(0, 0, 0), (1, height, 2)]
    );
}

#[test]
fn full_outbox_exit_replacement_uses_the_retired_slot() {
    let resources = TEST_RESOURCES
        .with_max_cached_artifacts(NZUsize!(16))
        .with_max_inflight_verifications(NZUsize!(3))
        .with_max_outbox_effects(NZUsize!(1))
        .with_max_forwarded_certificates(NonZeroUsize::new(16).unwrap());
    let profile = Harness::observer()
        .participants(6)
        .resources(resources)
        .profile();
    let (mut machine, _) = start_profile(profile);

    // Exit views 1 and 2 by nullification with room for one outbox effect.
    for view in 1..=2 {
        let artifact =
            Artifact::Nullification(symbolic_nullification(&machine, View::new(view), view));
        let verification = observe(&mut machine, artifact);
        let mut step = machine.verify(&verification, true, Until::CursorAdvance);
        for _ in 0..8 {
            let Some(job) = step.find(|effect| match effect {
                Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
                _ => None,
            }) else {
                break;
            };
            step = machine.persist(&job, Until::CursorAdvance);
        }
    }

    // The view 2 exit took the slot the view 1 exit retired.
    let exits = machine
        .durable
        .state
        .outbox
        .values()
        .flat_map(OutboxEntry::discharges)
        .filter_map(|discharge| match discharge.until() {
            DischargeKind::ExitReplacedAfter { view } => Some(view),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(exits, vec![View::new(2)]);
    assert_eq!(machine.live_snapshot_for_test().outbox().len(), 1);
}

#[test]
fn delayed_da_vote_signing_completion_retires_after_certification() {
    let mut machine = active_machine(Role::Validator(Participant::new(0)));
    let genesis = machine.profile().protocol().genesis().tips()[0];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        genesis.chain(),
        Height::new(1),
        genesis.digest(),
        digest(b"certified before signing completion"),
    )
    .unwrap();
    let reserved = validate_block(&mut machine, header.clone(), genesis.chain().get());
    let sign = sign_job(&reserved);
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);

    // The block is certified before the DA vote's signing completes.
    let certificate = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(header.clone(), 1)),
    );
    let certified = machine.verify(&certificate, true, Until::CursorAdvance);
    machine.persist(&certified.persist_job(), Until::CursorAdvance);
    assert_eq!(
        machine.live_snapshot_for_test().certified_tips()[genesis.chain().get() as usize].height(),
        Height::new(1)
    );

    // The late completion still closes its reservation and keeps the vote locally, with no
    // publication left in the outbox.
    let vote = Artifact::DaVote(DaVote::new(header, role_attestation(0)));
    let vote_id = vote.id::<Sha256>();
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(vote)],
        )))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let completion_job = completed.persist_job();
    let [event] = completion_job.events() else {
        panic!("signed completion must remain one durable transition");
    };
    let Change::SignedArtifacts { publication, .. } = event.change() else {
        panic!("the delayed signing result must complete its reservation");
    };
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&sign.issued().id())
    );
    assert!(
        !machine
            .live_snapshot_for_test()
            .outbox()
            .contains_key(publication)
    );
    assert!(
        machine
            .live_snapshot_for_test()
            .local_artifacts()
            .contains_key(&vote_id)
    );
}

fn leader_with_anchor(
    machine: &TestMachine,
    header: &TransactionBlockHeader<Digest>,
    view: View,
) -> LeaderBlock<FnDsa, Digest> {
    let protocol = machine.profile().protocol();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .map(|genesis| {
            let anchor = if genesis.chain() == header.chain() {
                Anchor::Certificate(symbolic_da_certificate(header.clone(), 1))
            } else {
                Anchor::Tip(*genesis)
            };
            ChainProposal::new(
                genesis.chain(),
                anchor,
                Vec::new(),
                protocol.codec_config().pipeline_depth(),
            )
            .unwrap()
        })
        .collect();
    LeaderBlock::new(
        Round::new(protocol.epoch(), view),
        protocol.genesis().vqc(),
        genesis_tip_history(protocol),
        proposals,
        protocol.codec_config(),
    )
    .unwrap()
}

/// Accountability retains the exact parent at the settled height minus one.
#[rstest::rstest]
fn late_producer_header_extends_settled_history(#[values(false, true)] rival: bool) {
    // B2 settles before the validator sees B1.
    let profile = Harness::validator(5).participants(6).profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 2, "late-header");
    let tip = headers[1].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[1].clone(), 2);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    assert!(!machine.parent_history(tip).is_anchored());

    // A competing header at the same height supplies no link for B2.
    let header = if rival {
        da_run_headers(&machine, 1, 1, "rival").pop().unwrap()
    } else {
        headers[0].clone()
    };
    let verified = authenticate_block(&mut machine, header, 1);
    let effects = machine.drain_persisting(verified);
    assert_eq!(machine.parent_history(tip).is_anchored(), !rival);
    assert_eq!(
        effects.has(|effect| matches!(effect,
            Capability::Validator(chain, ValidatorCommand::AnchorAdvanced(anchor))
                if *chain == tip.chain() && anchor.block == tip && anchor.prefixes[&tip].is_anchored()
        )),
        !rival,
        "the plane needs the same exact prefix"
    );
    assert!(machine.chosen_choices(tip.chain()).is_empty());
}

/// A finality pool can retain a signed leader after its view stops accepting proposals.
#[rstest::rstest]
fn finality_held_header_extends_settled_history(#[values(false, true)] late: bool) {
    // Certify B3 and advance past the view of the delayed leader.
    let profile = Harness::observer()
        .participants(6)
        .retention(crate::types::ViewDelta::new(4))
        .profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 3, "pool");
    let tip = headers[2].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[2].clone(), 2);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let later = leader(&machine, 3);
    let votes = (0..5)
        .map(|signer| super::fixtures::view_vote(&machine, &later, signer))
        .collect::<Vec<_>>();
    let exit = lqc(&machine, later, &votes);
    super::history::admit(&mut machine, Artifact::Lqc(exit));
    assert!(machine.inspect().view() > View::new(3));

    // The delayed proposal carries B1. Only finality still needs it.
    if late {
        let view = View::new(2);
        let signer = machine.profile().protocol().leader(view);
        let proposal = leader_with_anchor(&machine, &headers[0], view);
        let signed =
            Artifact::LeaderBlock(SignedLeaderBlock::new(proposal, attestation(signer.get())));
        let id = signed.id::<Sha256>();
        super::history::admit(&mut machine, signed);
        assert!(!machine.inspect().ready_artifacts().contains(&id));
    }

    // B2 connects the tip to the retained link, if present.
    let view = machine.inspect().view();
    let signer = machine.profile().protocol().leader(view);
    let proposal = leader_with_anchor(&machine, &headers[1], view);
    let signed = Artifact::LeaderBlock(SignedLeaderBlock::new(proposal, attestation(signer.get())));
    super::history::admit(&mut machine, signed);
    let history = machine.parent_history(tip);
    let anchor = machine.validator_anchor(tip.chain());
    assert_eq!(anchor.prefixes[&tip].commitments(), history.commitments());
    assert_eq!(anchor.prefixes[&tip].is_anchored(), late);
    assert_eq!(
        history.is_anchored(),
        late,
        "signed leader still held for finality"
    );
    assert_eq!(history.commitments().len(), if late { 4 } else { 3 });

    // Retiring the pool releases its last link without advancing the chain.
    for _ in 0..4 {
        let view = machine.inspect().view();
        let exit = symbolic_nullification(&machine, view, view.get());
        super::history::admit(&mut machine, Artifact::Nullification(exit));
    }
    assert!(machine.retention_floor() >= View::new(2));
    assert!(
        machine.chain.da.chains[tip.chain().index()]
            .parent_of(headers[0].block_ref::<Sha256>())
            .is_none()
    );
}

/// A signed proposal can lose its dependency slot while finality still owns the leader.
#[rstest::rstest]
#[case::waiting(false, false, true)]
#[case::immediate(true, false, true)]
#[case::queued(true, true, true)]
#[case::invalid_signature(true, true, false)]
fn rejected_leader_extends_a_retained_finality_pool(
    #[case] saturate_first: bool,
    #[case] queued: bool,
    #[case] valid_signature: bool,
) {
    // B2 is settled, but the proposal's parent V-QC has not arrived.
    let profile = Harness::observer()
        .participants(6)
        .resources(
            TEST_RESOURCES
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_dependency_waiters(NZUsize!(1)),
        )
        .profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 2, "rejected");
    let tip = headers[1].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[1].clone(), 2);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let view = View::new(2);
    let signer = machine.profile().protocol().leader(view);
    let proposal = leader_with_anchor(&machine, &headers[0], view);
    let parent = super::fixtures::view_one_vqc(&machine);
    let proposal = LeaderBlock::new(
        proposal.round(),
        parent.id::<Sha256>(),
        parent.leader().history(),
        proposal.proposals().to_vec(),
        machine.profile().codec(),
    )
    .unwrap();

    // The quorum alone does not authenticate the embedded DA certificate.
    let votes = super::fixtures::view_messages(&machine, &proposal, &[0, 1, 2], &[3, 4]);
    let certificate = super::fixtures::vqc(&machine, proposal.clone(), &votes);
    let quorum = observe(&mut machine, Artifact::Vqc(certificate));
    if !queued {
        let accepted = machine.verify(&quorum, true, Until::CursorAdvance);
        machine.drain_persisting(accepted);
    }
    assert!(!machine.parent_history(tip).is_anchored());

    // Exhaust the rejection budget on unrelated proofs before or after the signature.
    let saturate = |machine: &mut TestMachine| {
        let other = leader(machine, 3);
        for nonvoters in [[3, 4], [3, 5]] {
            let votes = super::fixtures::view_messages(machine, &other, &[0, 1, 2], &nonvoters);
            let proof = super::fixtures::vqc(machine, other.clone(), &votes);
            let verification = observe(machine, Artifact::Vqc(proof));
            machine.verify(&verification, false, Until::CursorAdvance);
        }
        assert!(machine.dependencies.rejections_saturated);
    };
    if saturate_first {
        saturate(&mut machine);
    }
    let digest = proposal.digest::<Sha256>();
    let signed = Artifact::LeaderBlock(SignedLeaderBlock::new(proposal, attestation(signer.get())));
    let id = signed.id::<Sha256>();
    let job = observe(&mut machine, signed);
    let verified = machine.verify(&job, valid_signature, Until::CursorAdvance);
    machine.drain_persisting(verified);
    if !saturate_first {
        assert_eq!(machine.inspect().waiting_artifacts(), 1);
        saturate(&mut machine);
    }

    // The earlier quorum can finish verification after the proposal was rejected.
    if queued {
        let accepted = machine.verify(&quorum, true, Until::CursorAdvance);
        machine.drain_persisting(accepted);
    }

    // Only a verified signature makes the pool's header usable for history.
    assert!(!machine.store.artifacts.contains_key(&id));
    assert!(
        machine
            .inspect()
            .pools()
            .iter()
            .any(|pool| pool.leader() == digest)
    );
    assert_eq!(machine.parent_history(tip).is_anchored(), valid_signature);
}

fn apply_validator(
    plane: &mut ChainEligibility<FnDsa, Digest>,
    chain: ChainId,
    effect: Capability<FnDsa, Digest>,
) {
    let Capability::Validator(c, command) = effect else {
        return;
    };
    if c != chain {
        return;
    }
    match command {
        ValidatorCommand::Observe(item) => {
            plane.observe::<Sha256>(item.id, item.observation, item.block, item.custodied)
        }
        ValidatorCommand::AnchorAdvanced(anchor) => {
            plane.advance_anchor(anchor);
        }
        ValidatorCommand::Chosen(choices) => plane.note_chosen(choices),
    }
}

/// Retaining a future proposal in view state keeps its authenticated links available.
#[rstest::rstest]
fn future_proposal_keeps_its_history_after_gossip_eviction(#[values(false, true)] evict: bool) {
    // B3 is certified. B1 cannot extend its history until B2 arrives.
    let profile = Harness::validator(5)
        .participants(6)
        .resources(TEST_RESOURCES.with_max_future_artifacts(NZUsize!(1)))
        .retention(crate::types::ViewDelta::new(2))
        .profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 3, "future-link");
    let tip = headers[2].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[2].clone(), 3);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let proposal = |machine: &TestMachine, index: usize, view: View| {
        let signer = machine.profile().protocol().leader(view);
        let leader = leader_with_anchor(machine, &headers[index], view);
        Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(signer.get())))
    };
    let future = View::new(2);
    let first = proposal(&machine, 0, future);
    let id = first.id::<Sha256>();
    super::history::admit(&mut machine, first);
    assert!(machine.inspect().ready_artifacts().contains(&id));

    // A future proof can displace gossip before verification, while the
    // proposal still tells the view which nullification it needs.
    if evict {
        let exit = symbolic_nullification(&machine, View::new(3), 3);
        let job = observe(&mut machine, Artifact::Nullification(exit));
        let rejected = machine.verify(&job, false, Until::CursorAdvance);
        machine.drain_persisting(rejected);
    }
    assert_eq!(machine.inspect().ready_artifacts().contains(&id), !evict);
    assert_eq!(
        machine.views.missing_nullification(future, false),
        Some(View::new(1))
    );
    assert!(!machine.parent_history(tip).is_anchored());

    // Only the retained proposal can link B1 back to genesis.
    let second = proposal(&machine, 1, View::new(1));
    let job = observe(&mut machine, second);
    let verified = machine.verify(&job, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(verified);
    let path = machine.parent_history(tip);
    let mut expected = vec![headers[0].parent()];
    expected.extend(headers.iter().map(|header| header.digest::<Sha256>()));
    assert_eq!(path.commitments().as_ref(), &expected);
    assert!(path.is_anchored());
    assert!(effects.has(|effect| matches!(effect,
        Capability::Validator(_, ValidatorCommand::AnchorAdvanced(anchor))
            if anchor.block == tip && anchor.prefixes[&tip].is_anchored()
                && anchor.prefixes[&tip].commitments() == path.commitments()
    )));

    // Redelivery can restore a gossip entry but cannot retain the view twice.
    if evict {
        let again = proposal(&machine, 0, future);
        super::history::admit(&mut machine, again);
    }
    for _ in 0..4 {
        let view = machine.inspect().view();
        let exit = symbolic_nullification(&machine, view, view.get());
        super::history::admit(&mut machine, Artifact::Nullification(exit));
    }
    assert!(machine.retention_floor() >= future);
    assert!(
        machine.chain.da.chains[tip.chain().index()]
            .parent_of(headers[0].block_ref::<Sha256>())
            .is_none()
    );
}

/// B2 can outlive its signed leader in the validator's history for B3.
#[rstest::rstest]
#[case::held(false, false)]
#[case::retired(true, false)]
#[case::recovered(true, true)]
fn successive_links_at_one_tip(#[case] retire: bool, #[case] restart: bool) {
    // B3 is the only certified tip. Its immediate predecessor is unknown.
    let profile = Harness::validator(5)
        .participants(6)
        .retention(crate::types::ViewDelta::new(2))
        .profile();
    let (mut machine, started) = start_profile(profile.clone());
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 4, "two-gaps");
    let tip = headers[2].block_ref::<Sha256>();
    let chain = tip.chain();
    let proof = symbolic_da_certificate(headers[2].clone(), 3);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    if restart {
        machine = TestMachine::restore(profile, machine.live_snapshot_for_test()).unwrap();
        let recovery = machine.step(Input::RecoveryComplete).unwrap();
        machine.drain_persisting(recovery);
    }
    let mut plane = ChainEligibility::new(
        chain,
        machine.chain.pipeline_window(chain),
        2,
        1 << 20,
        machine.validator_anchor(chain),
        machine.generation(),
    );
    assert_eq!(plane.parent_history(tip).commitments().len(), 2);

    // Learn B2 and B1 from separate leaders, with the producer idle.
    for index in [1, 0] {
        let view = machine.inspect().view();
        let signer = machine.profile().protocol().leader(view);
        let leader = leader_with_anchor(&machine, &headers[index], view);
        let signed =
            Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(signer.get())));
        let job = observe(&mut machine, signed);
        let verified = machine.verify(&job, true, Until::CursorAdvance);
        for effect in machine.drain_persisting(verified) {
            apply_validator(&mut plane, chain, effect);
        }
        if index == 1 {
            assert_eq!(plane.parent_history(tip).commitments().len(), 3);
            for _ in 0..if retire { 4 } else { 1 } {
                let view = machine.inspect().view();
                let exit = symbolic_nullification(&machine, view, view.get());
                let job = observe(&mut machine, Artifact::Nullification(exit));
                let verified = machine.verify(&job, true, Until::CursorAdvance);
                for effect in machine.drain_persisting(verified) {
                    apply_validator(&mut plane, chain, effect);
                }
            }
            let second = headers[1].block_ref::<Sha256>();
            assert_eq!(
                machine.chain.da.chains[chain.index()]
                    .parent_of(second)
                    .is_none(),
                retire
            );
        }
    }

    // The validator has the complete path and needs no further joins.
    assert!(machine.chain.da.chains[chain.index()].suffixes.is_empty());

    // A new B4 request must use all the links still held for this tip.
    assert_eq!(machine.certified_anchor(chain), tip);
    assert!(
        machine.chain.da.chains[chain.index()]
            .parent_of(headers[0].block_ref::<Sha256>())
            .is_some()
    );
    for (id, order, body, local) in route_blocks(&mut machine, 1, &headers[3..]) {
        plane.observe::<Sha256>(id, order, body, local);
    }
    let job = plane.ready_validation().unwrap();
    let path = plane.parent_history(job.block_arc().header().parent_ref());
    let mut expected = vec![headers[0].parent()];
    expected.extend(headers[..3].iter().map(|header| header.digest::<Sha256>()));
    assert_eq!(path.commitments().as_ref(), &expected);
    assert!(path.is_anchored());
}

/// A child routed before compaction can be published after another link arrives.
#[rstest::rstest]
#[case::early_link(false, false)]
#[case::remote(true, false)]
#[case::recovered(true, true)]
fn queued_child_uses_links_known_at_publication(#[case] late: bool, #[case] recovered: bool) {
    // Settle B2 on chain 1. Its producer can recover a certificate for B3.
    let profile = Harness::validator(if recovered { 1 } else { 5 })
        .participants(6)
        .depth(4)
        .profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 4, "queued");
    let chain = headers[0].chain();
    let third = headers[2].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[1].clone(), 2);
    let cert = observe(&mut machine, Artifact::DaCertificate(proof));
    let advanced = machine.verify(&cert, true, Until::CursorAdvance);
    let effects = machine.drain_persisting(advanced);
    if recovered {
        let prepared = super::fixtures::prepare_block(
            &mut machine,
            &effects.build_job(),
            headers[2].body_digest(),
        );
        let custody = prepared.custody_job();
        assert_eq!(custody.header(), &headers[2]);
        let reserved = complete_custody(&mut machine, &custody);
        machine.drain_persisting(reserved);
    }

    // B4 can dispatch on a pending or locally custodied B3.
    let _ = authenticate_block(&mut machine, headers[1].clone(), 1);
    let mut plane = ChainEligibility::new(
        chain,
        machine.chain.pipeline_window(chain),
        2,
        1 << 20,
        machine.validator_anchor(chain),
        machine.generation(),
    );
    for (id, order, body, local) in route_blocks(&mut machine, 1, &headers[2..3]) {
        plane.observe::<Sha256>(id, order, body, local);
    }
    let pending = plane.ready_validation();
    if recovered {
        assert!(pending.is_none());
    } else {
        assert_eq!(pending.unwrap().block_arc().header(), &headers[2]);
    }
    assert!(!plane.parent_history(third).is_anchored());

    // Admit the child and the leader that can fill the gap below B2.
    let child = observe(
        &mut machine,
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            headers[3].clone(),
            attestation(1),
        )),
    );
    let proof = symbolic_da_certificate(headers[2].clone(), 3);
    let cert = (!recovered).then(|| observe(&mut machine, Artifact::DaCertificate(proof.clone())));
    let view = machine.inspect().view();
    let signer = machine.profile().protocol().leader(view);
    let leader = leader_with_anchor(&machine, &headers[0], view);
    let first = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(signer.get()))),
    );

    // Leave DA at the front after the finality and view turns.
    //
    //     input           next machine turn
    //     B3 certificate  DA
    //     verified B4     recover B3
    //     leader with B1  finality
    if recovered {
        machine.step(Input::ProducerWake).unwrap();
        machine.poll(NonZeroUsize::MIN).unwrap();
        machine.poll(NonZeroUsize::MIN).unwrap();
        machine
            .step(Input::Crypto(CryptoCompletion::DaCertificate {
                block: third,
                certificate: proof,
            }))
            .unwrap();
        machine.poll(NonZeroUsize::MIN).unwrap();
    }

    // Apply the link on either side of the transition that publishes B4.
    let queued = machine.step(Input::Verified(child.all_valid())).unwrap();
    assert!(!queued.has(|effect| matches!(effect, Capability::Validator(..))));
    if !late {
        let learned = machine.step(Input::Verified(first.all_valid())).unwrap();
        assert!(!learned.has(|effect| matches!(effect, Capability::Validator(..))));
    }
    let advanced = match cert {
        Some(cert) => machine.verify(&cert, true, Until::CursorAdvance),
        None => machine.settle(queued, Until::CursorAdvance),
    };
    let published = advanced.has(|effect| {
        matches!(effect,
            Capability::Validator(c, ValidatorCommand::Observe(item))
                if *c == chain && item.block.header() == &headers[3]
        )
    });
    if late {
        // The first cursor change here is B3's settlement. In the other
        // order, the leader can stage a separate durable change first.
        assert_eq!(
            machine.chain.da.chains[chain.index()].data_retired_through,
            third.height()
        );
        let learned = machine.step(Input::Verified(first.all_valid())).unwrap();
        assert!(!learned.has(|effect| matches!(effect, Capability::Validator(..))));
    }
    assert!(machine.parent_history(third).is_anchored());

    // Check the first dispatch, then the view held for subsequent requests.
    let mut dispatched = None;
    for effect in machine.drain_persisting(advanced) {
        apply_validator(&mut plane, chain, effect);
        if let Some(job) = plane.ready_validation() {
            assert_eq!(job.block_arc().header(), &headers[3]);
            dispatched = Some(plane.parent_history(third));
        }
    }
    let history = dispatched.expect("the plane must validate B4");
    assert_eq!(
        history.is_anchored(),
        !late || !published,
        "the first dispatch must include every link known at publication"
    );
    assert!(
        !late || published,
        "the observation must leave with the advance"
    );
    let mut expected = Vec::new();
    if !late {
        expected.push(headers[0].parent());
    }
    expected.extend(headers[..3].iter().map(|header| header.digest::<Sha256>()));
    assert_eq!(history.commitments().as_ref(), &expected);
    assert!(plane.parent_history(third).is_anchored());
}

/// A custodied parent can reach the plane before its own producer-signed parent.
#[rstest::rstest]
#[case::ordered(true, false, false)]
#[case::missing_first(false, false, false)]
#[case::settled_rival(false, true, false)]
#[case::recovered_rival(false, false, true)]
#[case::redelivered_rival(true, false, true)]
fn validation_uses_the_local_producer_prefix(
    #[case] receive_first: bool,
    #[case] settle_rival: bool,
    #[case] early_rival: bool,
    #[values(false, true)] checkpoint: bool,
) {
    // A producer can pipeline two signing reservations before either signature arrives.
    let profile = Harness::validator(0).depth(3).profile();
    let (mut machine, start) = start_profile(profile.clone());
    machine.drain_persisting(start);
    let wake = machine.step(Input::ProducerWake).unwrap();
    let first = machine.settle(wake, Until::CursorAdvance).build_job();
    let ready = super::fixtures::prepare_block(&mut machine, &first, digest(b"first"));
    let next = ready.build_job();
    let one = ready.custody_job();
    let signed = complete_custody(&mut machine, &one);
    let first_sign = sign_job(&signed);
    machine.drain_persisting(signed);
    let ready = super::fixtures::prepare_block(&mut machine, &next, digest(b"second"));
    let two = ready.custody_job();
    let signed = complete_custody(&mut machine, &two);
    machine.drain_persisting(signed);
    let chain = one.header().chain();
    let parent = two.header().block_ref::<Sha256>();
    let expected = [
        first.parent().digest(),
        next.parent().digest(),
        parent.digest(),
    ];

    // A completed signature lets settlement retire the last local copy of B1.
    let redeliver = early_rival && receive_first;
    if redeliver {
        let block = SignedTransactionBlock::new(one.header().clone(), attestation(0));
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                first_sign.issued(),
                vec![Arc::new(Artifact::TransactionBlock(block))],
            )))
            .unwrap();
        let completed = machine.settle(completed, Until::CursorAdvance);
        machine.drain_persisting(completed);
    }

    // A competing certificate can precede recovery or arrive during validation.
    let rival = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        chain,
        Height::new(1),
        first.parent().digest(),
        digest(b"rival"),
    )
    .unwrap();
    let certificate = Artifact::DaCertificate(symbolic_da_certificate(rival.clone(), 0));
    if early_rival {
        let before = machine.live_snapshot_for_test();
        let job = observe(&mut machine, certificate.clone());
        let advanced = machine.verify(&job, true, Until::CursorAdvance);
        let journal = advanced.persist_job();
        machine.drain_persisting(advanced);
        if !checkpoint {
            machine = TestMachine::restore(profile.clone(), before).unwrap();
            for event in journal.events() {
                machine.replay(event.clone()).unwrap();
            }
        }
    }
    if checkpoint {
        machine = TestMachine::restore(profile, machine.live_snapshot_for_test()).unwrap();
    }
    if early_rival {
        assert_eq!(
            machine.recovered_payloads(),
            vec![(Context::from(two.header()), two.header().body_digest())]
        );
    }
    if early_rival || checkpoint {
        let recovered = machine.step(Input::RecoveryComplete).unwrap();
        machine.drain_persisting(recovered);
    }
    assert!(machine.chain.da.choices_above_floor(chain).is_empty());
    assert_eq!(
        machine.parent_history(parent).commitments().as_ref(),
        if redeliver {
            &expected[1..]
        } else {
            &expected[..]
        }
    );
    let mut plane = ChainEligibility::new(
        chain,
        machine.chain.pipeline_window(chain),
        1,
        1 << 20,
        machine.validator_anchor(chain),
        machine.generation(),
    );
    let third = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        chain,
        Height::new(3),
        parent.digest(),
        digest(b"external third"),
    )
    .unwrap();

    // B2 is custodied locally. The plane can dispatch B3 without receiving signed B1.
    for header in [one.header(), two.header()]
        .into_iter()
        .skip(usize::from(!receive_first))
    {
        let verified = authenticate_block(&mut machine, header.clone(), 0);
        for effect in machine.drain_persisting(verified) {
            if let Capability::Validator(_, ValidatorCommand::Observe(item)) = &effect {
                let count = usize::from(!early_rival && !receive_first && header == two.header());
                let settled = early_rival && header == one.header();
                assert_eq!(
                    item.custodied.as_ref().map(Vec::len),
                    (!settled).then_some(count)
                );
            }
            apply_validator(&mut plane, chain, effect);
        }
    }

    // A certificate for a different B1 can retire that height before B3 arrives.
    if settle_rival {
        let job = observe(&mut machine, certificate);
        let advanced = machine.verify(&job, true, Until::CursorAdvance);
        for effect in machine.drain_persisting(advanced) {
            apply_validator(&mut plane, chain, effect);
        }
    }
    if early_rival || settle_rival {
        assert_eq!(machine.certified_anchor(chain), rival.block_ref::<Sha256>());
    }

    // The exact producer path survives without giving B1 permission to vote.
    assert_eq!(
        machine.parent_history(parent).commitments().as_ref(),
        &expected
    );
    let verified = authenticate_block(&mut machine, third.clone(), 0);
    for effect in machine.drain_persisting(verified) {
        apply_validator(&mut plane, chain, effect);
    }
    let job = plane.ready_validation().unwrap();
    assert_eq!(job.block_arc().header(), &third);
    let path = plane.parent_history(parent);
    assert_eq!(
        path.commitments().as_ref(),
        &expected,
        "missing reserved predecessor"
    );
    assert!(path.is_anchored());
    if !receive_first || early_rival {
        assert!(plane.eligible_run(3).run.is_empty());
    }
}

/// A verified batch can route a child and supply its missing prefix in either order.
#[rstest::rstest]
fn same_batch_history_reaches_the_first_validation(#[values(false, true)] leader_first: bool) {
    // Settle B2 without receiving B1.
    let profile = Harness::validator(5).participants(6).profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 3, "batch");
    let chain = headers[0].chain();
    let proof = symbolic_da_certificate(headers[1].clone(), 2);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let tip = headers[1].block_ref::<Sha256>();
    let anchor = machine.validator_anchor(chain);
    assert!(!anchor.prefixes[&tip].is_anchored());
    let mut plane = ChainEligibility::new(
        chain,
        machine.chain.pipeline_window(chain),
        2,
        1 << 20,
        anchor,
        machine.generation(),
    );

    // The signed leader provides B1 in the same verification as B3.
    let view = machine.inspect().view();
    let signer = machine.profile().protocol().leader(view);
    let leader = leader_with_anchor(&machine, &headers[0], view);
    let mut batch = vec![
        Artifact::TransactionBlock(SignedTransactionBlock::new(
            headers[2].clone(),
            attestation(1),
        )),
        Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(signer.get()))),
    ];
    if leader_first {
        batch.reverse();
    }
    let job = machine
        .step(cohort::<Sha256, _>(batch))
        .unwrap()
        .verify_job();
    assert_eq!(job.items().len(), 2);
    let verified = machine.step(Input::Verified(job.all_valid())).unwrap();
    assert!(machine.parent_history(tip).is_anchored());
    let verified = machine.settle(verified, Until::CursorAdvance);

    // The plane can dispatch after every command, including the first.
    for effect in machine.drain_persisting(verified) {
        apply_validator(&mut plane, chain, effect);
        if let Some(job) = plane.ready_validation() {
            assert_eq!(job.block_arc().header(), &headers[2]);
            assert!(
                plane.parent_history(tip).is_anchored(),
                "dispatch missed the authenticated link"
            );
            return;
        }
    }
    panic!("missing validation");
}

/// An older leader anchor can extend the history of an already certified tip.
#[rstest::rstest]
fn retained_leader_header_extends_the_validator_prefix(#[values(false, true)] waiting: bool) {
    // B2 is known only by its certificate. The local DA floor covers B1.
    let profile = Harness::validator(5).participants(6).profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 2, "leader");
    let tip = headers[1].block_ref::<Sha256>();
    let verification = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(headers[1].clone(), 2)),
    );
    let certified = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(certified);
    let old = machine.validator_anchor(tip.chain());
    assert_eq!(old.block, tip);
    assert!(!old.prefixes[&tip].is_anchored());

    // A leader that had seen only B1 supplies the missing link to genesis.
    let protocol = machine.profile().protocol();
    let view = View::new(if waiting { 2 } else { 1 });
    let mut leader = leader_with_anchor(&machine, &headers[0], view);
    if waiting {
        let parent = super::fixtures::view_one_vqc(&machine);
        leader = LeaderBlock::new(
            leader.round(),
            parent.id::<Sha256>(),
            parent.leader().history(),
            leader.proposals().to_vec(),
            machine.profile().codec(),
        )
        .unwrap();
    }
    let proposal = SignedLeaderBlock::new(leader, attestation(protocol.leader(view).get()));
    let verification = observe(&mut machine, Artifact::LeaderBlock(proposal));
    let observed = machine.verify(&verification, true, Until::CursorAdvance);
    let observed = machine.drain_persisting(observed);
    assert_eq!(machine.inspect().waiting_artifacts(), usize::from(waiting));
    assert!(
        machine.parent_history(tip).is_anchored(),
        "retained leader missing from machine"
    );

    // The plane learns the link without advancing the floor.
    let update = observed
        .find(|effect| match effect {
            Capability::Validator(chain, ValidatorCommand::AnchorAdvanced(anchor))
                if *chain == tip.chain() =>
            {
                Some(anchor.clone())
            }
            _ => None,
        })
        .expect("the plane needs the new prefix");
    assert_eq!(update.block, tip);
    let history = &update.prefixes[&tip];
    assert_eq!(
        history.commitments().as_ref(),
        &[
            headers[0].parent(),
            headers[0].digest::<Sha256>(),
            tip.digest(),
        ]
    );
    assert!(history.is_anchored());
    assert!(machine.chosen_choices(tip.chain()).is_empty());
}

/// A late certificate can extend a branch that survived only in the validator.
#[test]
fn delayed_leader_extends_a_pending_rival() {
    // The certificate for B2 also remains in a leader proposal.
    //
    // G -> B1 -> B2 +-> L3 (certified)
    //               +-> R3 -> R4 (pending) -> R5
    let profile = Harness::validator(5).participants(6).depth(4).profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let right = da_run_headers(&machine, 1, 5, "right");
    let chain = right[0].chain();
    let leader = |machine: &TestMachine, header: &TransactionBlockHeader<Digest>, index| {
        let view = View::new(index);
        let signer = machine.profile().protocol().leader(view);
        Artifact::LeaderBlock(SignedLeaderBlock::new(
            leader_with_anchor(machine, header, view),
            attestation(signer.get()),
        ))
    };
    let proof = symbolic_da_certificate(right[1].clone(), 1);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let held = leader(&machine, &right[1], 1);
    super::history::admit(&mut machine, held);
    let mut plane = ChainEligibility::new(
        chain,
        machine.chain.pipeline_window(chain),
        2,
        1 << 20,
        machine.validator_anchor(chain),
        machine.generation(),
    );
    for (id, order, body, local) in route_blocks(&mut machine, 1, &right[2..4]) {
        plane.observe::<Sha256>(id, order, body, local);
    }
    assert_eq!(
        plane.ready_validation().unwrap().block_arc().header(),
        &right[2]
    );
    let fourth = plane.ready_validation().unwrap();
    assert_eq!(fourth.block_arc().header(), &right[3]);

    // L3 settles R3. Its pending child R4 still selects the rival branch.
    let left = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        chain,
        right[2].height(),
        right[1].digest::<Sha256>(),
        digest(b"left"),
    )
    .unwrap();
    let certificate = Artifact::DaCertificate(symbolic_da_certificate(left.clone(), 2));
    let delayed = leader(&machine, &right[0], 2);
    for (artifact, anchored) in [(certificate, false), (delayed, true)] {
        let job = observe(&mut machine, artifact);
        let verified = machine.verify(&job, true, Until::CursorAdvance);
        let output = machine.drain_persisting(verified);
        let update = output
            .find(|cap| match cap {
                Capability::Validator(c, ValidatorCommand::AnchorAdvanced(anchor))
                    if *c == chain =>
                {
                    Some(anchor.clone())
                }
                _ => None,
            })
            .expect("missing validator update");
        assert_eq!(update.block, left.block_ref::<Sha256>());
        assert_eq!(update.prefixes[&update.block].is_anchored(), anchored);
        plane.advance_anchor(update);
        assert_eq!(
            plane
                .parent_history(right[3].block_ref::<Sha256>())
                .is_anchored(),
            anchored
        );
    }

    // Dispatch R5 without any new vote authority for the rival.
    for (id, order, body, local) in route_blocks(&mut machine, 1, &right[4..]) {
        plane.observe::<Sha256>(id, order, body, local);
    }
    let fifth = plane.ready_validation().unwrap();
    assert_eq!(fifth.block_arc().header(), &right[4]);
    assert!(plane.eligible_run(4).run.is_empty());
    let history = plane.parent_history(fifth.block_arc().header().parent_ref());
    assert!(
        history.is_anchored(),
        "late shared predecessor missing from the rival branch"
    );
    let mut expected = vec![right[0].parent()];
    expected.extend(right[..4].iter().map(|header| header.digest::<Sha256>()));
    assert_eq!(history.commitments().as_ref(), &expected);
}

/// A journal replay must not publish pre-retirement history after the plane is seeded.
#[test]
fn replay_cannot_extend_the_restored_validator_anchor() {
    let profile = Harness::validator(5).participants(6).profile();
    let (mut machine, started) = start_profile(profile.clone());
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 2, "replay");
    let tip = headers[1].block_ref::<Sha256>();

    // The checkpoint keeps B1. Only B2 is held at the end of the journal.
    let proof = symbolic_da_certificate(headers[0].clone(), 1);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    let checkpoint = machine.live_snapshot_for_test();
    let proof = symbolic_da_certificate(headers[1].clone(), 2);
    let verification = observe(&mut machine, Artifact::DaCertificate(proof));
    let certified = machine.verify(&verification, true, Until::CursorAdvance);
    let mut restored = TestMachine::restore(profile, checkpoint).unwrap();
    for event in certified.persist_job().events() {
        restored.replay(event.clone()).unwrap();
    }

    // The generation starts with the surviving header and no stale prefix update.
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    let seed = restored.validator_anchor(tip.chain());
    assert!(!seed.prefixes[&tip].is_anchored());
    let emitted = restored.drain_persisting(recovery);
    assert!(!emitted.has(|effect| matches!(
        effect, Capability::Validator(chain, ValidatorCommand::AnchorAdvanced(anchor))
            if *chain == tip.chain() && anchor.block == tip && anchor.prefixes[&tip].is_anchored()
    )), "the replayed command restored a retired link");
}

/// A recovered signing request contributes no link until its signature arrives.
#[test]
fn recovered_leader_signature_refreshes_the_validator_anchor() {
    let profile = Harness::validator(0).participants(6).depth(4).profile();
    let (mut machine, started) = start_profile(profile.clone());
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 2, "reissued");
    let tip = headers[1].block_ref::<Sha256>();
    let proposal = leader_with_anchor(&machine, &headers[0], View::new(6));
    let reserved = machine
        .reserve_test_effect(DurableEffect::sign(SignRequest::LeaderBlock(
            proposal_request(proposal.clone()),
        )))
        .unwrap();
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);
    let proof = symbolic_da_certificate(headers[1].clone(), 7);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));

    // Only B2 is certified when the plane starts.
    let mut restored = TestMachine::restore(profile, machine.live_snapshot_for_test()).unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    let recovered = restored.persist(&recovery.persist_job(), Until::CursorAdvance);
    let sign = sign_job(&recovered);
    assert!(matches!(sign_request(&sign), SignRequest::LeaderBlock(_)));
    restored.drain_persisting(recovered);
    assert!(!restored.validator_anchor(tip.chain()).prefixes[&tip].is_anchored());

    // Completing the signature must extend the plane's existing prefix.
    let signed = SignedLeaderBlock::new(proposal, attestation(0));
    let completed = restored
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(Artifact::LeaderBlock(signed))],
        )))
        .unwrap();
    let effects = restored.drain_persisting(completed);
    assert!(restored.parent_history(tip).is_anchored());
    assert!(effects.has(|effect| matches!(
        effect, Capability::Validator(chain, ValidatorCommand::AnchorAdvanced(anchor))
            if *chain == tip.chain() && anchor.block == tip && anchor.prefixes[&tip].is_anchored()
    )), "the plane did not receive the signed link");
}

/// A stalled chain cannot keep one additional header for every retired leader.
#[test]
fn old_leader_links_retire_with_their_proposals() {
    // Only proposals carry the lower certificates. Their views can retire
    // without another advance on this producer chain.
    let profile = Harness::observer()
        .participants(6)
        .retention(crate::types::ViewDelta::new(2))
        .profile();
    let (mut machine, started) = start_profile(profile);
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 9, "retirement");
    let tip = headers[8].block_ref::<Sha256>();
    let proof = symbolic_da_certificate(headers[8].clone(), 7);
    super::history::admit(&mut machine, Artifact::DaCertificate(proof));
    assert_eq!(machine.certified_anchor(tip.chain()), tip);

    // Each successive leader supplies a different old certificate.
    let mut leaders = Vec::new();
    for (index, header) in headers[..8].iter().rev().enumerate() {
        let view = View::new(index as u64 + 1);
        let signer = machine.profile().protocol().leader(view);
        let leader = leader_with_anchor(&machine, header, view);
        let artifact =
            Artifact::LeaderBlock(SignedLeaderBlock::new(leader, attestation(signer.get())));
        let id = artifact.id::<Sha256>();
        leaders.push(id);
        super::history::admit(&mut machine, artifact);
        assert!(machine.inspect().ready_artifacts().contains(&id));
        let exit = symbolic_nullification(&machine, view, view.get());
        super::history::admit(&mut machine, Artifact::Nullification(exit));
    }

    // Retired proposals release their parent links. The saved suffix has its own bound.
    let retained = machine.inspect();
    assert!(
        leaders
            .iter()
            .any(|id| !retained.ready_artifacts().contains(id))
    );
    assert_eq!(machine.certified_anchor(tip.chain()), tip);
    let chain = &machine.chain.da.chains[tip.chain().index()];
    let window = machine.chain.pipeline_window(tip.chain()) as usize;
    assert_eq!(chain.suffixes.len(), 1);
    assert!(chain.suffixes[0].1.len() <= window + 2);
    for (id, header) in leaders.iter().zip(headers[..8].iter().rev()) {
        let block = header.block_ref::<Sha256>();
        assert_eq!(
            chain.parent_of(block),
            retained
                .ready_artifacts()
                .contains(id)
                .then(|| header.parent_ref()),
        );
    }
}

/// Recovery checks custody before it can resume the live leader protocol.
#[test]
fn recovery_uses_the_header_in_a_retained_leader() {
    // Keep a signed proposal anchored at B1, without casting a DA vote for B1.
    let profile = Harness::validator(0).participants(6).depth(4).profile();
    let (mut machine, started) = start_profile(profile.clone());
    machine.drain_persisting(started);
    let headers = da_run_headers(&machine, 1, 3, "leader-recovery");
    let view = View::new(6);
    assert_eq!(
        machine.profile().protocol().leader(view),
        Participant::new(0)
    );
    let proposal = leader_with_anchor(&machine, &headers[0], view);
    let reserved = machine
        .reserve_test_effect(DurableEffect::sign(SignRequest::LeaderBlock(
            proposal_request(proposal.clone()),
        )))
        .unwrap();
    let sign = sign_job(&reserved);
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);
    let signed = SignedLeaderBlock::new(proposal, attestation(0));
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(Artifact::LeaderBlock(signed))],
        )))
        .unwrap();
    machine.drain_persisting(completed);

    // Only B3 remains to be checked after B2 has been certified.
    let proof = symbolic_da_certificate(headers[1].clone(), 7);
    let verification = observe(&mut machine, Artifact::DaCertificate(proof));
    let certified = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(certified);
    let reserved = validate_block(&mut machine, headers[2].clone(), 1);
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);
    let restored = TestMachine::restore(profile, machine.live_snapshot_for_test()).unwrap();
    assert_eq!(
        restored.recovered_payloads(),
        vec![(Context::from(&headers[2]), headers[2].body_digest())]
    );
    assert!(
        restored
            .parent_history(headers[1].block_ref::<Sha256>())
            .is_anchored(),
        "the retained proposal proves B1 extends genesis"
    );
}

/// A certificate can cover part of a batch whose remaining vote still needs custody.
#[rstest::rstest]
#[case::signing(false)]
#[case::publication(true)]
fn recovery_uses_covered_headers_without_reopening_custody(
    #[case] signed: bool,
    #[values(false, true)] replay: bool,
) {
    // Reserve one consecutive run for a peer producer.
    let profile = Harness::validator(0).participants(6).depth(4).profile();
    let (mut machine, _) = start_profile(profile.clone());
    let headers = da_run_headers(&machine, 1, 3, "recovery");
    let routed = route_blocks(&mut machine, 1, &headers);
    let reserved = offer_eligible(&mut machine, 1, &routed);
    let job = reserved.persist_job();
    assert_eq!(reserved_da_runs(&job), vec![headers.clone()]);
    let signing = reserved
        .find(|effect| match effect {
            Capability::Released(job) if job.request().sign_many().is_some() => Some(job.clone()),
            _ => None,
        })
        .unwrap();
    machine.persist(&job, Until::CursorAdvance);

    // Take the cut with the batch still signing or with its publication outstanding.
    if signed {
        let votes = headers
            .iter()
            .cloned()
            .map(|header| Arc::new(Artifact::DaVote(DaVote::new(header, role_attestation(0)))))
            .collect();
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                signing.issued(),
                votes,
            )))
            .unwrap();
        let completed = machine.settle(completed, Until::CursorAdvance);
        machine.persist(&completed.persist_job(), Until::CursorAdvance);
    }
    let proof = symbolic_da_certificate(headers[0].clone(), 6);
    let verification = observe(&mut machine, Artifact::DaCertificate(proof));
    let certified = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&certified.persist_job(), Until::CursorAdvance);
    let checkpoint = machine.live_snapshot_for_test();

    // The same cut can come from a checkpoint alone or a checkpoint and a journal entry.
    let proof = symbolic_da_certificate(headers[1].clone(), 7);
    let verification = observe(&mut machine, Artifact::DaCertificate(proof));
    let certified = machine.verify(&verification, true, Until::CursorAdvance);
    let job = certified.persist_job();
    machine.persist(&job, Until::CursorAdvance);
    let restored = if replay {
        let mut restored = TestMachine::restore(profile, checkpoint).unwrap();
        for event in job.events() {
            restored.replay(event.clone()).unwrap();
        }
        restored
    } else {
        TestMachine::restore(profile, machine.live_snapshot_for_test()).unwrap()
    };

    // Replay retains the choice for B2 in its endorsement window. Neither cut
    // needs custody of B1, whose header still proves the link to genesis.
    let first = if replay { 1 } else { 2 };
    let expected: Vec<_> = headers[first..]
        .iter()
        .map(|header| (Context::from(header), header.body_digest()))
        .collect();
    assert_eq!(restored.recovered_payloads(), expected);
    let tip = headers[1].block_ref::<Sha256>();
    let seed = restored.validator_anchor(tip.chain());
    for history in [restored.parent_history(tip), seed.prefixes[&tip].clone()] {
        assert_eq!(
            history.commitments().as_ref(),
            &[
                headers[0].parent(),
                headers[0].digest::<Sha256>(),
                tip.digest(),
            ]
        );
        assert!(history.is_anchored());
    }
}

/// Items a DA certificate already covers do not count against the live DA obligation bound, so
/// batches held open by one uncertified item stay recoverable.
#[test]
fn certified_items_in_mixed_da_batches_do_not_exhaust_live_obligations() {
    let profile = Harness::validator(0)
        .participants(6)
        .depth(4)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(512))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(128)),
        )
        .profile();
    let (mut machine, mut started) = start_profile(profile.clone());
    while let Some(job) = started.find(|effect| match effect {
        Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
        _ => None,
    }) {
        started = machine.persist(&job, Until::CursorAdvance);
    }
    let headers = (0..6)
        .map(|chain| da_run_headers(&machine, chain, 16, "mixed certification"))
        .collect::<Vec<_>>();

    for round in 0..4 {
        // Chain zero leaves one vote outstanding per batch, within its pipeline. Every other
        // chain certifies its entire four-block run before the next batch is reserved.
        let batch = (0..6)
            .flat_map(|chain| {
                let range = if chain == 0 {
                    round..round + 1
                } else {
                    round * 4..(round + 1) * 4
                };
                headers[chain][range].iter().cloned()
            })
            .collect::<Vec<_>>();
        let requests = batch
            .iter()
            .map(|header| {
                SignRequest::DaVote(Arc::new(SignedTransactionBlock::new(
                    header.clone(),
                    attestation(header.chain().get()),
                )))
            })
            .collect::<Vec<_>>();
        let reserved = machine
            .reserve_test_effect(DurableEffect::Sign(SignEffect::new(requests.into())))
            .unwrap();
        let signing = reserved
            .find(|effect| match effect {
                Capability::Released(job) if job.request().sign_many().is_some() => {
                    Some(job.clone())
                }
                _ => None,
            })
            .expect("the batch signing reservation must be issued");
        machine.persist(&reserved.persist_job(), Until::CursorAdvance);
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                signing.issued(),
                batch
                    .into_iter()
                    .map(|header| {
                        Arc::new(Artifact::DaVote(DaVote::new(header, role_attestation(0))))
                    })
                    .collect(),
            )))
            .unwrap();
        let completed = machine.settle(completed, Until::CursorAdvance);
        machine.persist(&completed.persist_job(), Until::CursorAdvance);

        for (chain, headers) in headers.iter().enumerate().skip(1) {
            let certificate = Artifact::DaCertificate(symbolic_da_certificate(
                headers[(round + 1) * 4 - 1].clone(),
                (round * 6 + chain) as u64,
            ));
            let verification = observe(&mut machine, certificate);
            let certified = machine.verify(&verification, true, Until::CursorAdvance);
            machine.persist(&certified.persist_job(), Until::CursorAdvance);
        }
        Machine::<Sha256, FnDsa>::restore(profile.clone(), machine.live_snapshot_for_test())
            .expect("partially certified batches must remain recoverable");
    }

    let snapshot = machine.live_snapshot_for_test();
    assert_eq!(snapshot.outbox().len(), 4);
    assert!(
        snapshot
            .outbox()
            .values()
            .flat_map(OutboxEntry::discharges)
            .count()
            > machine.obligation_family_bounds().da.iter().sum::<usize>()
    );
    assert_eq!(snapshot.certified_tips()[0].height(), Height::zero());
    assert!(
        snapshot.certified_tips()[1..]
            .iter()
            .all(|tip| tip.height() == Height::new(16))
    );
}

#[test]
fn typed_obligation_family_bounds_match_their_retained_state() {
    let machine = active_machine(Role::Observer);
    let bounds = machine.obligation_family_bounds();
    let participants = machine.profile().codec().participants();
    let depth = machine.profile().codec().pipeline_depth();

    // The floor's own view keeps its duties too.
    let retained_views = usize::try_from(machine.profile().view_retention().get() + 2).unwrap();

    assert_eq!(bounds.own_messages, retained_views * 4);

    // Each chain bounds its own data-availability duties.
    assert_eq!(bounds.da, vec![depth * 3; participants]);
}

#[test]
fn da_frontier_cannot_monopolize_durable_progress() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let genesis = machine.profile().protocol().genesis().tips();
    let certificates = [0, 1].map(|chain| {
        let tip = genesis[chain];
        let header = TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            tip.chain(),
            Height::new(1),
            tip.digest(),
            digest(format!("certified chain {chain}").as_bytes()),
        )
        .unwrap();
        Artifact::DaCertificate(symbolic_da_certificate(header, chain as u64))
    });
    let exit = Artifact::Nullification(symbolic_nullification(&machine, View::new(1), 2));

    // The certificates and the exit verify together, and the exit is forwarded within the first
    // two durable transitions.
    let observed = machine
        .step(cohort::<Sha256, _>(
            certificates.into_iter().chain([exit]).collect(),
        ))
        .unwrap();
    let [Capability::Verify(verification)] = observed.capabilities() else {
        panic!("the artifact batch must be verified together");
    };
    let first = machine
        .step(Input::Verified(verification.all_valid()))
        .unwrap();
    let first = machine.settle(first, Until::CursorAdvance);
    let first_job = first.persist_job();
    let next = machine.persist(&first_job, Until::CursorAdvance);
    let next_job = next.persist_job();
    let mut changes = first_job
        .events()
        .iter()
        .chain(next_job.events())
        .map(|event| event.change());
    assert!(
        changes
            .clone()
            .any(|change| matches!(change, Change::DaCertificateAdvanced { .. }))
    );
    assert!(changes.any(|change| matches!(change, Change::ArtifactForwarded { .. })));
}

#[test]
fn higher_da_certificate_replacement_replays_atomically() {
    let profile = Harness::validator(0).participants(6).profile();
    let (mut machine, _) = start_profile(profile.clone());
    let genesis = machine.profile().protocol().genesis().tips()[0];
    let first = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        genesis.chain(),
        Height::new(1),
        genesis.digest(),
        digest(b"first certified block"),
    )
    .unwrap();
    let second = TransactionBlockHeader::new(
        first.epoch(),
        first.chain(),
        Height::new(2),
        first.block_ref::<Sha256>().digest(),
        digest(b"retained intermediate block"),
    )
    .unwrap();
    let third = TransactionBlockHeader::new(
        second.epoch(),
        second.chain(),
        Height::new(3),
        second.block_ref::<Sha256>().digest(),
        digest(b"higher certified block"),
    )
    .unwrap();

    // Certify height 1, publish its certificate, record a DA choice at height 2, and checkpoint.
    let first_certificate = symbolic_da_certificate(first, 1);
    let first_verification = observe(
        &mut machine,
        Artifact::DaCertificate(first_certificate.clone()),
    );
    let advanced = machine.verify(&first_verification, true, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);
    let first_publication = machine
        .reserve_test_effect(DurableEffect::broadcast(Arc::new(Artifact::DaCertificate(
            first_certificate,
        ))))
        .unwrap();
    let first_publication_id = queued_effect_id(&first_publication);
    machine.persist(&first_publication.persist_job(), Until::CursorAdvance);

    let da_choice = validate_block(&mut machine, second, 0);
    let da_choice_job = da_choice.persist_job();
    machine.persist(&da_choice_job, Until::CursorAdvance);
    let checkpoint = machine.live_snapshot_for_test();

    // The height 3 certificate retires the height 1 publication and queues its own.
    let third_certificate = symbolic_da_certificate(third, 3);
    let third_verification = observe(
        &mut machine,
        Artifact::DaCertificate(third_certificate.clone()),
    );
    let replacement = machine.verify(&third_verification, true, Until::CursorAdvance);
    let replacement_job = replacement.persist_job();
    let Change::DaCertificateAdvanced {
        publication,
        retired_publications: retired,
        artifact,
    } = replacement_job.events()[0].change()
    else {
        panic!("the higher certificate must replace its certified ancestor");
    };
    assert_eq!(retired, &[first_publication_id]);
    let publication = publication.expect("the replacement must queue one active retry");
    assert!(matches!(artifact.as_ref(), Artifact::DaCertificate(actual)
        if actual == &third_certificate));

    // Replay from the checkpoint reaches the same outbox, and recovery releases the new
    // publication.
    let mut restored = Machine::<Sha256, FnDsa>::restore(profile, checkpoint).unwrap();
    for event in replacement_job.events() {
        restored.replay(event.clone()).unwrap();
    }
    let snapshot = restored.live_snapshot_for_test();
    assert!(!snapshot.outbox().contains_key(&first_publication_id));
    assert!(
        matches!(snapshot.outbox().get(&publication).and_then(EffectExt::broadcast_one),
        Some(artifact)
            if matches!(artifact.as_ref(), Artifact::DaCertificate(actual)
                if actual == &third_certificate))
    );
    let recovered = restored.step(Input::RecoveryComplete).unwrap();
    let released = restored.persist(&recovered.persist_job(), Until::CursorAdvance);
    assert!(
        !restored
            .live_snapshot_for_test()
            .outbox()
            .contains_key(&first_publication_id)
    );
    assert!(released.has(|effect| {
        matches!(durable_job(effect), Some(job)
        if job.issued().id() == publication
            && matches!(job.request().broadcast_one(), Some(artifact)
                if matches!(artifact.as_ref(), Artifact::DaCertificate(actual)
                if actual == &third_certificate))
            )
    }));
}

#[test]
fn da_vote_choice_is_durable_and_sent_only_to_the_producer() {
    let mut machine = Machine::new(
        Harness::validator(3)
            .participants(6)
            .producers(vec![Participant::new(1), Participant::new(4)])
            .profile(),
    );
    assert_eq!(
        machine
            .profile()
            .protocol()
            .producer_chain(Participant::new(3)),
        None
    );
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"remote body"),
    )
    .unwrap();

    let reserved = validate_block(&mut machine, header.clone(), 4);
    let choice = reserved.persist_job();
    assert!(matches!(
        choice.events()[0].change(),
        Change::OutboxQueued { effect, .. }
            if matches!(effect.as_ref().sign_one(), Some(SignRequest::DaVote(actual)) if actual.header() == &header)
    ));

    // Signing carries no signature out of the process, so the request releases at staging. Only
    // the signed vote's publication waits for its record's durability.
    let sign = reserved
        .find(|effect| match effect {
            Capability::Released(job) if job.request().sign_one().is_some() => Some(job.clone()),
            _ => None,
        })
        .expect("the staged DA choice must release signing immediately");
    assert!(matches!(sign_request(&sign), SignRequest::DaVote(actual)
        if actual.header() == &header));
    let released = machine.persist(&choice, Until::CursorAdvance);
    assert!(
        !released.has(|effect| durable_effect(effect)
            .and_then(EffectExt::sign_one)
            .is_some()),
        "the acknowledgement must not release the signing request a second time"
    );

    let vote = Artifact::DaVote(DaVote::new(header.clone(), role_attestation(3)));
    let vote_id = vote.id::<Sha256>();
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(vote)],
        )))
        .unwrap();

    // The completion parks. Settling drains it into its staging barrier, and the self-admission
    // shows up in the artifact cache.
    assert!(matches!(completed.status(), StepStatus::Accepted));
    let completed = machine.settle(completed, Until::CursorAdvance);
    assert!(machine.store.artifacts.contains_key(&vote_id));
    let published = machine.persist(&completed.persist_job(), Until::CursorAdvance);
    assert!(
        !published.has(|effect| matches!(effect, Capability::Acknowledged { .. })),
        "a DA share must have no resolver custody"
    );
    let send = published
        .find(|capability| match capability {
            Capability::Released(job) => Some(job),
            _ => None,
        })
        .expect("a DA vote must use directed publication");
    let Some(request) = send.request().send_one() else {
        panic!("a DA vote must use directed publication");
    };
    assert_eq!(request.recipient(), Participant::new(4));
    assert!(matches!(
        request.artifact().as_ref(),
        Artifact::DaVote(vote) if vote.header() == &header
    ));
    assert_eq!(machine.inspect().local_artifacts(), 1);
}

#[test]
fn producer_subset_snapshots_restore_for_every_validator_role() {
    let producers = vec![Participant::new(4), Participant::new(1)];
    for participant in [Participant::new(3), Participant::new(4)] {
        let profile = Harness::builder(Role::Validator(participant))
            .participants(6)
            .producers(producers.clone())
            .profile();
        let machine = Machine::<Sha256, FnDsa>::new(profile.clone());
        Machine::<Sha256, FnDsa>::restore(profile, machine.live_snapshot_for_test())
            .expect("a snapshot with fewer producers than validators must restore");
    }
}

#[test]
fn durable_da_vote_enables_the_next_height_in_the_same_drain() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let first = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"first"),
    )
    .unwrap();
    let second = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(2),
        first.block_ref::<Sha256>().digest(),
        digest(b"second"),
    )
    .unwrap();

    let routed = route_blocks(&mut machine, 1, &[first.clone(), second.clone()]);

    // The validated parent and child form one contiguous eligible run. The machine reserves both
    // heights in one drain, counting the first's in-batch vote as sent for the second's
    // eligibility.
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, vec![first, second]);
}

#[test]
fn a_delayed_offer_must_extend_the_current_certified_parent() {
    for rival in [false, true] {
        let (mut machine, _) = Harness::validator(0).participants(6).start();
        let chain = ChainId::new(1);
        let path = da_run_headers(&machine, 1, 2, "offered");
        let other = da_run_headers(&machine, 1, 2, "rival");
        let parent = if rival { &other[0] } else { &path[0] };
        let routed = route_blocks(&mut machine, 1, &path);
        let (candidates, ready_through) = plane_eligible_run(&machine, 1, &routed);
        assert_eq!(candidates.len(), 2);
        let child = Arc::clone(&candidates[1]);
        let offer = DaVotesOffer {
            generation: machine.generation(),
            chain,
            candidates,
            ready_through,
        };

        // Certify the offered parent or a rival before the delayed offer arrives.
        let verification = observe(
            &mut machine,
            Artifact::DaCertificate(symbolic_da_certificate(parent.clone(), 0)),
        );
        let advanced = machine.verify(&verification, true, Until::CursorAdvance);
        machine.drain_persisting(advanced);
        let snapshot = machine.live_snapshot_for_test();
        assert_eq!(snapshot.certified_tips()[1], parent.block_ref::<Sha256>());
        assert!(machine.chosen_choices(chain).is_empty());

        // The delayed offer reserves the child only when it extends the certified parent. On the
        // rival path, only a fresh run above the rival reserves.
        machine.offer_da_votes(offer);
        let opened = machine.settle(poll_seed(), Until::CursorAdvance);
        let mut choices = Vec::new();
        drain_da_choices(&mut machine, opened, &mut choices);
        if rival {
            assert!(choices.is_empty());
            let routed = route_blocks(&mut machine, 1, &other[1..]);
            let fresh = offer_eligible(&mut machine, 1, &routed);
            drain_da_choices(&mut machine, fresh, &mut choices);
            assert_eq!(choices, other[1..]);
        } else {
            assert_eq!(choices, path[1..]);
        }

        // Replay accepts a DA vote on the delayed child only when it extends the certified parent.
        let cursor = snapshot.cursor().next().unwrap();
        let event = DomainEvent::new(
            snapshot.epoch(),
            cursor,
            Change::OutboxQueued {
                id: EffectId::from_cursor(cursor),
                effect: Box::new(DurableEffect::sign(SignRequest::DaVote(child))),
            },
        );
        let mut replay = TestMachine::restore(machine.profile().clone(), snapshot).unwrap();
        assert_eq!(replay.replay(event).is_ok(), !rival);
    }
}

#[test]
fn da_vote_offer_from_another_generation_is_stale() {
    let (mut machine, _) = Harness::validator(0).participants(6).start();
    let headers = da_run_headers(&machine, 1, 1, "stale offer");
    let routed = route_blocks(&mut machine, 1, &headers);
    let (candidates, ready_through) = plane_eligible_run(&machine, 1, &routed);

    let stale = machine.offer_da_votes(DaVotesOffer {
        generation: Generation::new(machine.generation().get() + 1),
        chain: ChainId::new(1),
        candidates,
        ready_through,
    });
    assert_eq!(stale, StepStatus::StaleCompletion);
    machine.settle(poll_seed(), Until::CursorAdvance);
    assert!(
        machine
            .live_snapshot_for_test()
            .signing_reservations()
            .is_empty(),
        "a stale offer must not reserve a DA vote"
    );

    // The same run offered under the current generation reserves.
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, headers);
}

#[test]
fn da_votes_eligible_behind_one_barrier_reserve_as_one_batch() {
    // Four producer chains of two heights each. The first chain's first height reserves alone and
    // leaves its barrier in flight. Every block that becomes eligible behind it must arrive as one
    // signing action carrying one consecutive run per chain.
    let profile = Harness::validator(0)
        .participants(6)
        .depth(4)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(64))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(64)),
        )
        .profile();
    let (mut machine, _) = start_profile(profile);
    let runs = (1..=4)
        .map(|chain| da_run_headers(&machine, chain, 2, "coalesced"))
        .collect::<Vec<_>>();

    // Route every chain's run so the machine records ancestry. The planes then offer the eligible
    // runs.
    let routed = (1..=4u32)
        .map(|chain| route_blocks(&mut machine, chain, &runs[(chain - 1) as usize]))
        .collect::<Vec<_>>();

    // The first chain offers only its first height. It reserves alone and leaves its barrier in
    // flight.
    let opened = offer_eligible(&mut machine, 1, &routed[0][..1]);
    let barrier = opened.persist_job();
    assert_eq!(reserved_da_runs(&barrier), vec![vec![runs[0][0].clone()]]);

    // Everything else becomes eligible while that barrier is unacknowledged: the first chain's held
    // child and every other chain's full run.
    for chain in 1..=4u32 {
        stage_eligible(&mut machine, chain, &routed[(chain - 1) as usize]);
    }
    machine.settle(poll_seed(), Until::CursorAdvance);
    assert_eq!(
        machine
            .live_snapshot_for_test()
            .signing_reservations()
            .len(),
        1,
        "an unacknowledged reservation must absorb later eligible blocks"
    );

    // The acknowledgement releases them all as one batch, in round-robin chain order starting
    // after the chain the previous reservation served.
    let acknowledged = machine.persist(&barrier, Until::CursorAdvance);
    let coalesced = reserved_da_runs(&acknowledged.persist_job());
    let expected = runs[1..]
        .iter()
        .flatten()
        .chain(core::iter::once(&runs[0][1]))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(coalesced, vec![expected]);
}

#[test]
fn a_chain_with_a_full_duty_family_does_not_hold_back_another_chains_da_votes() {
    let profile = Harness::validator(0)
        .participants(6)
        .depth(4)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(64))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(64)),
        )
        .profile();
    let (mut machine, _) = start_profile(profile);
    let runs = (1..=2)
        .map(|chain| da_run_headers(&machine, chain, 2, "saturated"))
        .collect::<Vec<_>>();
    let routed = (1..=2u32)
        .map(|chain| route_blocks(&mut machine, chain, &runs[(chain - 1) as usize]))
        .collect::<Vec<_>>();

    // Chain one's certificates never arrived, so blocks signed for it fill its duty family.
    let bound = machine.obligation_family_bounds().da[1] as u64;
    let epoch = machine.profile().protocol().epoch();
    let tip = machine.profile().protocol().genesis().tips()[1];
    let stuck = (100..100 + bound)
        .map(|height| {
            SignRequest::TransactionBlock(
                TransactionBlockHeader::new(
                    epoch,
                    ChainId::new(1),
                    Height::new(height),
                    tip.digest(),
                    digest(&height.to_be_bytes()),
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    machine.durable.state.signing_reservations.insert(
        EffectId::from_cursor(Cursor::new(1_000)),
        SignEffect::new(stuck.into()),
    );
    assert_eq!(machine.da_credit()[1], 0);

    // Both chains offer eligible votes. Only chain two's are reserved, and chain one waits.
    stage_eligible(&mut machine, 1, &routed[0]);
    stage_eligible(&mut machine, 2, &routed[1]);
    let step = machine.settle(poll_seed(), Until::CursorAdvance);
    assert_eq!(reserved_da_runs(&step.persist_job()), vec![runs[1].clone()]);
}

#[test]
fn da_vote_batch_stops_at_the_per_chain_run_limit() {
    // One chain is far enough ahead of its certified floor to offer more consecutive heights than
    // a single batch may carry. The run limit caps the batch, and the remainder follows the next
    // barrier.
    let profile = Harness::validator(0)
        .participants(6)
        .depth(64)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(128))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(128)),
        )
        .profile();
    let (mut machine, _) = start_profile(profile.clone());
    let headers = da_run_headers(&machine, 1, DA_VOTE_RUN as u64 + 4, "run limit");

    let routed = route_blocks(&mut machine, 1, &headers);

    // The first height is eligible first and reserves alone as the barrier.
    let opened = offer_eligible(&mut machine, 1, &routed[..1]);
    let barrier = opened.persist_job();
    assert_eq!(reserved_da_runs(&barrier), vec![vec![headers[0].clone()]]);

    // The remaining heights become eligible while that barrier is unacknowledged.
    stage_eligible(&mut machine, 1, &routed);
    machine.settle(poll_seed(), Until::CursorAdvance);

    // The acknowledgement reserves the next `DA_VOTE_RUN` heights.
    let acknowledged = machine.persist(&barrier, Until::CursorAdvance);
    let capped = acknowledged.persist_job();
    let runs = reserved_da_runs(&capped);
    assert_eq!(runs, vec![headers[1..=DA_VOTE_RUN].to_vec()]);

    // The batch is one action whose event stays inside the journal's decoding bounds.
    let config = DomainEventCodecConfig::from_profile(&profile);
    for event in capped.events() {
        let encoded = event.encode();
        assert!(encoded.len() <= config.max_encoded_size());
        let decoded = DomainEvent::<FnDsa, Digest>::decode_cfg(encoded.clone(), &config).unwrap();
        assert_eq!(decoded.encode(), encoded);
    }

    // The remainder follows the capped batch's barrier.
    let remainder = machine.persist(&capped, Until::CursorAdvance);
    assert_eq!(
        reserved_da_runs(&remainder.persist_job()),
        vec![headers[DA_VOTE_RUN + 1..].to_vec()]
    );
}

#[test]
fn wide_da_vote_publication_survives_the_snapshot_codec() {
    // A signed run publishes as one directed batch that carries more votes than there are chains,
    // so the recovery codecs must admit the run length the signing batch was allowed to reserve.
    let profile = Harness::validator(0)
        .participants(6)
        .depth(64)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(128))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(128)),
        )
        .profile();
    let (mut machine, _) = start_profile(profile.clone());
    let headers = da_run_headers(&machine, 1, DA_VOTE_RUN as u64, "wide publication");
    assert!(DA_VOTE_RUN > profile.codec().chains());

    // The first height reserves alone, and the rest of the run coalesces behind its barrier.
    let routed = route_blocks(&mut machine, 1, &headers);
    let opened = offer_eligible(&mut machine, 1, &routed[..1]);
    let barrier = opened.persist_job();
    stage_eligible(&mut machine, 1, &routed);
    machine.settle(poll_seed(), Until::CursorAdvance);
    let acknowledged = machine.persist(&barrier, Until::CursorAdvance);
    let staged = acknowledged.persist_job();
    assert_eq!(reserved_da_runs(&staged), vec![headers[1..].to_vec()]);

    // Signing the run publishes one directed batch. The snapshot codec decodes it, and recovery
    // restores it.
    let batch = acknowledged
        .find(|effect| match effect {
            Capability::Released(job) if job.request().sign_many().is_some() => Some(job.clone()),
            _ => None,
        })
        .expect("a coalesced run must release one batch signing job");
    machine.persist(&staged, Until::CursorAdvance);
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            batch.issued(),
            headers[1..]
                .iter()
                .map(|header| {
                    Arc::new(Artifact::DaVote(DaVote::new(
                        header.clone(),
                        role_attestation(0),
                    )))
                })
                .collect(),
        )))
        .unwrap();
    let completed = machine.settle(completed, Until::CursorAdvance);
    let published = machine.persist(&completed.persist_job(), Until::CursorAdvance);
    let send = published
        .find(|effect| durable_effect(effect).and_then(EffectExt::send_many))
        .expect("a signed run must publish as one directed batch");
    assert_eq!(send.len(), DA_VOTE_RUN - 1);

    let snapshot = machine.live_snapshot_for_test();
    let config = SnapshotCodecConfig::from_profile(&profile);
    let decoded = Snapshot::<FnDsa, Digest>::decode_cfg(snapshot.encode(), &config)
        .expect("a wide directed publication must stay decodable");
    Machine::<Sha256, FnDsa>::restore(profile, decoded)
        .expect("recovery must restore the wide publication");
}

#[test]
fn durable_da_certificate_precedes_child_vote_reservation() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips();
    let competing_genesis = genesis[0];
    let parent_genesis = genesis[1];
    let parent = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        parent_genesis.digest(),
        digest(b"certified parent"),
    )
    .unwrap();
    let child = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(2),
        parent.block_ref::<Sha256>().digest(),
        digest(b"validated child"),
    )
    .unwrap();

    // The child is votable only once a durable DA path to its parent exists. Here that path is the
    // parent's certificate, and the parent itself is never DA-voted. The child is routed only after
    // the certificate advances the anchor to the parent, since a routed block on a chain defers
    // that chain's certificate advance.
    let competing = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(0),
        Height::new(1),
        competing_genesis.digest(),
        digest(b"competing certificate"),
    )
    .unwrap();

    // Advance both certificates durably. The parent's certificate is the one that lifts the
    // child's DA safety floor. A competing certificate on the local chain does not stand in for
    // it.
    let competing_cert = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(competing, 0)),
    );
    let competing_advanced = machine.verify(&competing_cert, true, Until::CursorAdvance);
    machine.persist(&competing_advanced.persist_job(), Until::CursorAdvance);
    let parent_cert = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(parent.clone(), 1)),
    );
    let parent_advanced = machine.verify(&parent_cert, true, Until::CursorAdvance);
    let advanced_job = parent_advanced.persist_job();
    assert!(
        advanced_job.events().iter().any(|event| {
            matches!(event.change(),
                Change::DaCertificateAdvanced { artifact, .. }
                    if matches!(artifact.as_ref(), Artifact::DaCertificate(certificate)
                        if certificate.header() == &parent))
        }),
        "the DA owner must durably advance the parent certificate before the child votes"
    );
    machine.persist(&advanced_job, Until::CursorAdvance);

    // With the certificate lifting the child's durable DA safety floor, the chain plane offers the
    // child and its vote reserves.
    let routed = route_blocks(&mut machine, 1, std::slice::from_ref(&child));
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, vec![child]);
}

#[test]
fn certification_lag_does_not_silence_later_da_votes() {
    let (mut machine, _) = Harness::validator(0).participants(6).start();
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let epoch = machine.profile().protocol().epoch();
    let first = TransactionBlockHeader::new(
        epoch,
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"lagged floor first"),
    )
    .unwrap();
    let second = TransactionBlockHeader::new(
        epoch,
        ChainId::new(1),
        Height::new(2),
        first.block_ref::<Sha256>().digest(),
        digest(b"lagged floor second"),
    )
    .unwrap();
    let third = TransactionBlockHeader::new(
        epoch,
        ChainId::new(1),
        Height::new(3),
        second.block_ref::<Sha256>().digest(),
        digest(b"lagged floor third"),
    )
    .unwrap();

    // Every block validates while the local certified floor still sits at genesis. The third block
    // completes beyond the pipeline window, so no vote can exist for it yet and only the first two
    // are eligible.
    let routed = route_blocks(
        &mut machine,
        1,
        &[first.clone(), second.clone(), third.clone()],
    );
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, vec![first.clone(), second]);

    // The cluster certifies the first height. Persisting the certificate advances the anchor and
    // moves the pipeline window over the third block. The vote must resume even though the block
    // was validated before the floor advanced.
    let certificate = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(first, 1)),
    );
    let certified = machine.verify(&certificate, true, Until::CursorAdvance);
    machine.drain_persisting(certified);
    let resumed_step = offer_eligible(&mut machine, 1, &routed);
    let mut resumed = Vec::new();
    drain_da_choices(&mut machine, resumed_step, &mut resumed);
    assert_eq!(resumed, vec![third]);
}

#[test]
fn finalized_parent_requires_a_real_da_path_before_voting_for_its_child() {
    let role = Role::Validator(Participant::new(0));
    let (mut machine, _) = Harness::builder(role).participants(6).start();
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let first = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        genesis.chain(),
        Height::new(1),
        genesis.digest(),
        digest(b"finalized unseen parent"),
    )
    .unwrap();
    let second = TransactionBlockHeader::new(
        first.epoch(),
        first.chain(),
        Height::new(2),
        first.block_ref::<Sha256>().digest(),
        digest(b"held finalized child"),
    )
    .unwrap();

    // An L-QC finalizes chain 1 height 1 while this node holds neither the block nor its
    // certificate.
    let base = leader(&machine, 5);
    let mut proposals = base.proposals().to_vec();
    proposals[1] = ChainProposal::new(
        genesis.chain(),
        Anchor::Tip(genesis),
        vec![first.body_digest()],
        machine.profile().codec().pipeline_depth(),
    )
    .unwrap();
    let finalized = LeaderBlock::new(
        base.round(),
        base.parent(),
        base.history(),
        proposals,
        machine.profile().codec(),
    )
    .unwrap();
    let votes = (0..5)
        .map(|signer| {
            let mut positions = vec![Position::new(0); 6];
            positions[1] = Position::new(1);
            let body = VoteBody::for_leader(
                DigestedLeader::new::<Sha256>(&finalized),
                positions,
                vec![Extension::empty(); 6],
                machine.profile().codec(),
            )
            .unwrap();
            Vote::new(body, attestation(signer))
        })
        .collect::<Vec<_>>();
    let certificate = lqc(&machine, finalized, &votes);
    let verification = observe(&mut machine, Artifact::Lqc(certificate));
    let admitted = machine.verify(&verification, true, Until::CursorAdvance);
    machine.drain_persisting(admitted);

    assert_eq!(
        machine.inspect().chain_progress()[1].finalized(),
        Height::new(1)
    );
    assert_eq!(
        machine.live_snapshot_for_test().certified_tips()[1],
        genesis
    );
    assert_eq!(
        machine.live_snapshot_for_test().da_safety_heights()[1],
        genesis.height()
    );

    // The leader block's finality leaves the chain's DA safety floor in place, so the child is
    // votable only behind a real DA vote for its parent. The chain plane enforces this, and its
    // unit tests cover it. Once both validate, the parent's choice releases the held child into
    // the same reservation. Consecutive DA votes batch as one run, and each counts as sent for the
    // next one's eligibility.
    let routed = route_blocks(&mut machine, 1, &[first.clone(), second.clone()]);
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut queued = Vec::new();
    drain_da_choices(&mut machine, opened, &mut queued);
    assert_eq!(
        queued,
        vec![first, second],
        "the durable parent choice must release the held child in run order"
    );
}

#[test]
fn application_digest_collision_retains_distinct_header_ancestry() {
    let mut machine = Machine::new(Harness::observer().participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let make_parent = |body| {
        TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(1),
            genesis.digest(),
            body,
        )
        .unwrap()
    };
    let first_parent = make_parent(digest(b"first application parent"));
    let second_parent = make_parent(digest(b"second application parent"));
    validate_block(&mut machine, first_parent.clone(), 1);
    validate_block(&mut machine, second_parent.clone(), 1);

    let commitment = digest(b"shared untrusted application digest");
    let make = |parent| {
        TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(2),
            parent,
            commitment,
        )
        .unwrap()
    };
    let first = make(first_parent.block_ref::<Sha256>().digest());
    let second = make(second_parent.block_ref::<Sha256>().digest());

    // The two children share an application digest but descend from distinct parents. The machine
    // records each header's producer ancestry independently as it routes them to their chain
    // plane, so a shared body digest never collapses their distinct lineages.
    route_blocks(&mut machine, 1, &[first, second]);
    assert_eq!(machine.chain.da.retained_ancestry(), 4);
}

#[test]
fn da_fork_selection_does_not_depend_on_verification_completion_order() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let make = |commitment| {
        TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(1),
            genesis.digest(),
            commitment,
        )
        .unwrap()
    };
    let earlier = make(digest(b"earlier unverified fork"));
    let later = make(digest(b"later verified fork"));
    let earlier_job = observe(
        &mut machine,
        Artifact::TransactionBlock(SignedTransactionBlock::new(earlier, attestation(1))),
    );
    let later_job = observe(
        &mut machine,
        Artifact::TransactionBlock(SignedTransactionBlock::new(later.clone(), attestation(1))),
    );

    // Verify the later fork and reject the earlier one. Only the verified fork reaches its chain
    // plane, so the DA choice lands on it regardless of the order verifications complete.
    let verified_later = machine
        .step(Input::Verified(later_job.all_valid()))
        .unwrap();
    let verified_later = machine.settle(verified_later, Until::CursorAdvance);
    let routed = verified_later
        .find(|effect| match effect {
            Capability::Validator(
                _,
                ValidatorCommand::Observe(ObservedBlock {
                    id,
                    observation,
                    block,
                    custodied,
                }),
            ) => Some((*id, *observation, block.clone(), custodied.clone())),
            _ => None,
        })
        .expect("the verified fork must route to its chain plane");

    let rejected_earlier = machine
        .step(Input::Verified(VerificationCompletion::new(
            earlier_job.issued(),
            vec![Verdict::new(earlier_job.items()[0].ticket(), false)],
        )))
        .unwrap();
    machine.settle(rejected_earlier, Until::CursorAdvance);

    let opened = offer_eligible(&mut machine, 1, &[routed]);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, vec![later]);
}

#[test]
fn producer_recovers_the_canonical_da_quorum_and_retains_the_certificate() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let header = produce_own_header(&mut machine);
    let block = header.block_ref::<Sha256>();
    let certificate = symbolic_da_certificate(header, 0);
    let recovered = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block,
            certificate: certificate.clone(),
        }))
        .unwrap();

    // Recovery completions always park. Settling drains the completion into its staging barrier.
    assert_eq!(recovered.status(), &StepStatus::Accepted);
    let recovered = machine.settle(recovered, Until::CursorAdvance);
    assert!(matches!(
        recovered.persist_job().events()[0].change(),
        Change::DaCertificateAdvanced {
            publication: Some(_),
            artifact,
            ..
        }
            if matches!(artifact.as_ref(), Artifact::DaCertificate(actual) if actual == &certificate)
    ));
    let broadcasts = |effect: &Capability<FnDsa, Digest>| {
        matches!(durable_effect(effect).and_then(EffectExt::broadcast_one), Some(artifact)
            if matches!(artifact.as_ref(), Artifact::DaCertificate(actual) if actual == &certificate))
    };
    assert!(
        !recovered.has(broadcasts),
        "staging must not release the certificate before its record is durable"
    );
    let reports = |activity: &&Activity<FnDsa, Digest>| {
        matches!(activity, Activity::ProtocolAccepted { artifact, .. }
            if matches!(artifact.as_ref(), Artifact::DaCertificate(actual) if actual == &certificate))
    };
    assert_eq!(recovered.activities().iter().filter(reports).count(), 0);

    // The durable record reports the acceptance and the receipt once each and releases the
    // broadcast.
    let receipt = symbolic_da_certificate(certificate.header().clone(), 1);
    assert!(machine.pipeline.receipt(receipt.clone()).is_none());
    let published = machine.persist(&recovered.persist_job(), Until::CursorAdvance);
    assert_eq!(published.activities().iter().filter(reports).count(), 1);
    assert_eq!(
        published
            .activities()
            .iter()
            .filter(|a| matches!(a, Activity::Receipt { receipt: actual } if *actual == receipt))
            .count(),
        1
    );
    assert!(
        published.has(broadcasts),
        "the durable record must release the recovered certificate"
    );
    assert_eq!(machine.inspect().local_artifacts(), 1);
}

#[test]
fn local_da_certificate_promotes_an_identical_pending_artifact() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let header = produce_own_header(&mut machine);
    let block = header.block_ref::<Sha256>();
    let certificate = symbolic_da_certificate(header, 0);
    let certificate_id = Artifact::DaCertificate(certificate.clone()).id::<Sha256>();
    let inbound = observe(&mut machine, Artifact::DaCertificate(certificate.clone()));

    let local = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block,
            certificate,
        }))
        .unwrap();

    // Recovery completions always park. Settling drains the completion into its staging barrier.
    assert_eq!(local.status(), &StepStatus::Accepted);
    let local = machine.settle(local, Until::CursorAdvance);
    machine.persist(&local.persist_job(), Until::CursorAdvance);
    assert!(
        machine
            .inspect()
            .ready_artifacts()
            .contains(&certificate_id)
    );

    // The pending inbound copy's late rejection is stale and leaves the certificate ready.
    let stale_worker = machine
        .step(Input::Verified(VerificationCompletion::new(
            inbound.issued(),
            vec![Verdict::new(inbound.items()[0].ticket(), false)],
        )))
        .unwrap();
    assert!(matches!(
        stale_worker.status(),
        StepStatus::Verified {
            valid: 0,
            invalid: 0
        }
    ));
    assert!(
        machine
            .inspect()
            .ready_artifacts()
            .contains(&certificate_id)
    );
}

#[test]
fn recovery_reissues_the_exact_durable_da_vote() {
    let role = Role::Validator(Participant::new(0));
    let mut machine = Machine::new(Harness::builder(role).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"recoverable DA vote"),
    )
    .unwrap();
    let reserved = validate_block(&mut machine, header.clone(), 1);
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);

    // After a restart, recovery reissues the same DA vote signing request.
    let mut restored = Machine::<Sha256, FnDsa>::restore(
        Harness::builder(role).participants(6).profile(),
        machine.live_snapshot_for_test(),
    )
    .unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    let recovered = restored.persist(&recovery.persist_job(), Until::CursorAdvance);
    let exact = recovered.has(|effect| {
        matches!(durable_effect(effect).and_then(EffectExt::sign_one), Some(
            SignRequest::DaVote(actual)
        ) if actual.header() == &header)
    });
    assert!(exact, "recovery must reissue the durable DA choice");
}

#[test]
fn invalid_da_certificate_does_not_block_the_valid_certificate() {
    let mut machine = Machine::new(Harness::observer().participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"retry certificate"),
    )
    .unwrap();

    // The valid certificate waits while a forged copy for the same header is pending.
    let forged = symbolic_da_certificate(header.clone(), 0);
    let forged = observe(&mut machine, Artifact::DaCertificate(forged));
    let recovered = symbolic_da_certificate(header, 1);
    let recovered = observe(&mut machine, Artifact::DaCertificate(recovered));
    machine.verify(&recovered, true, Until::CursorAdvance);
    let waiting = machine.chain.propose_chain(genesis).unwrap();
    assert!(matches!(waiting.anchor(), Anchor::Tip(_)));

    // Rejecting the forged copy promotes the valid one.
    let advanced = machine.verify(&forged, false, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);
    let promoted = machine.chain.propose_chain(genesis).unwrap();
    assert!(matches!(promoted.anchor(), Anchor::Certificate(_)));
    assert_eq!(machine.inspect().ready_artifacts().len(), 1);
}

#[test]
fn position_finality_covers_proposed_blocks_without_local_bodies() {
    let profile = Harness::validator(0).participants(6).depth(3).profile();
    let (mut machine, _) = start_profile(profile);
    let headers = frontier_chain(&machine, 2);

    // A leader proposes chain 1 two blocks past its tip. This node never ingests either body,
    // yet position finality must still cover the blocks the committee endorses.
    let protocol = machine.profile().protocol().clone();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .map(|tip| {
            let payloads = if tip.chain() == ChainId::new(1) {
                vec![headers[0].body_digest(), headers[1].body_digest()]
            } else {
                Vec::new()
            };
            ChainProposal::new(
                tip.chain(),
                Anchor::Tip(*tip),
                payloads,
                protocol.codec_config().pipeline_depth(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let block = LeaderBlock::new(
        Round::new(protocol.epoch(), View::new(2)),
        protocol.genesis().vqc(),
        genesis_tip_history(&protocol),
        proposals,
        protocol.codec_config(),
    )
    .unwrap();
    assert_eq!(
        block.proposals()[1].payloads(),
        &[headers[0].body_digest(), headers[1].body_digest()],
    );
    let observed = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(block.clone(), attestation(0))),
    );
    machine.verify(&observed, true, Until::CursorAdvance);

    // Five full-position votes reach the n - f pool. Rank 3f + 1 = 4 finalizes both entries.
    let positions = block
        .proposals()
        .iter()
        .map(|proposal| Position::new(proposal.payloads().len() as u32))
        .collect::<Vec<_>>();
    let finalized = headers[1].block_ref::<Sha256>();
    for signer in 0..5u32 {
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&block),
            positions.clone(),
            vec![Extension::empty(); 6],
            machine.profile().codec(),
        )
        .unwrap();
        let vote = observe(
            &mut machine,
            Artifact::Vote(Vote::new(body, attestation(signer))),
        );
        let step = machine.verify(&vote, true, Until::CursorAdvance);
        if signer < 4 {
            continue;
        }
        let fact = step
            .activities()
            .iter()
            .find_map(|activity| match activity {
                Activity::LeaderFinalized { fact } => Some(fact.clone()),
                _ => None,
            })
            .expect("the n-f vote must finalize the leader from the pool");
        assert!(
            fact.blocks().contains(&finalized),
            "position finality must cover the frontier block this node never ingested",
        );
    }
}

#[test]
fn attested_headers_restart_an_in_flight_proposal_pass() {
    let participants = 130;
    let view = View::new(1);
    let signer = LeaderSchedule::round_robin(participants)
        .unwrap()
        .leader(view);
    let profile: Profile<Digest> = Profile::new::<FnDsa>(
        TestConfig::new(participants).depth(2).build(),
        Role::Validator(signer),
        Tuning::default(),
    )
    .unwrap();
    let drive_to_completion = |machine: &mut TestMachine, restart_range: Option<(usize, usize)>| {
        let mut entries = 0;
        let mut turns = 0;
        loop {
            let drive = machine
                .views
                .drive_regular_sign_request::<Sha256>(&profile, view, &machine.chain, 1)
                .unwrap();
            entries += drive.processed;
            turns += 1;
            assert!(turns < 1024, "proposal construction must resume");
            if restart_range.is_some_and(|(from, to)| (from..to).contains(&turns)) {
                machine.views.observe_attested_header(view);
            }
            if let Some(request) = drive.output {
                assert!(matches!(request, SignRequest::LeaderBlock(_)));
                return entries;
            }
        }
    };

    let mut control = Machine::new(profile.clone());
    control.step(Input::Start).unwrap();
    let full = drive_to_completion(&mut control, None);

    // A verified header admitted mid-walk discards the in-flight pass, so the next walk starts
    // over and processes the full entry count again.
    let mut restarted = Machine::new(profile.clone());
    restarted.step(Input::Start).unwrap();
    let replayed = drive_to_completion(&mut restarted, Some((10, 11)));
    assert_eq!(
        replayed,
        full + 10,
        "the pass must restart from scratch after a header admission",
    );
    assert_eq!(restarted.views.header_restarts(), 1);
    assert_eq!(
        restarted.views.headers_after_seal(),
        0,
        "a header admitted before the seal must count as a restart, never a miss",
    );

    // Restarts are bounded per view. A sustained header stream consumes the cap, and the pass
    // then seals after bounded work. Restarts fire at turns 10..16, the cap admits four, and
    // each capped restart discards exactly one processed entry.
    let mut flooded = Machine::new(profile.clone());
    flooded.step(Input::Start).unwrap();
    let replayed = drive_to_completion(&mut flooded, Some((10, 16)));
    assert_eq!(
        replayed,
        full + 10 + 3,
        "restarts past the per-view cap must not discard the pass",
    );
    assert_eq!(flooded.views.header_restarts(), 4);
}

#[test]
fn headers_admitted_after_the_seal_are_counted() {
    let view = View::new(1);
    let leader = LeaderSchedule::round_robin(6).unwrap().leader(view);
    let mut machine = Machine::new(
        Harness::builder(Role::Validator(leader))
            .participants(6)
            .depth(3)
            .profile(),
    );
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);

    // Starting a six-chain leader seals its view 1 proposal within the first cycles, so the
    // machine refuses to begin another pass.
    let probe = machine
        .views
        .drive_regular_sign_request::<Sha256>(&machine.profile().clone(), view, &machine.chain, 16)
        .unwrap();
    assert_eq!(
        probe.processed, 0,
        "the local proposal must already be sealed"
    );
    assert_eq!(machine.views.headers_after_seal(), 0);

    // A header admitted after the seal counts as a quantization miss.
    let chain = ChainId::new(u32::from(leader.get() == 0));
    let genesis = machine.profile().protocol().genesis().tips()[chain.get() as usize];
    let header = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        chain,
        Height::new(1),
        genesis.digest(),
        digest(b"post-seal header"),
    )
    .unwrap();
    let _ = authenticate_block(&mut machine, header, chain.get());
    assert_eq!(
        machine.views.headers_after_seal(),
        1,
        "a header admitted after the local seal must count as a quantization miss",
    );
}

#[test]
fn conflicting_da_certificates_are_rejected() {
    let mut machine = Machine::new(Harness::observer().participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let make = |commitment| {
        TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(1),
            genesis.digest(),
            commitment,
        )
        .unwrap()
    };
    let first = symbolic_da_certificate(make(digest(b"certified first")), 0);
    let second = symbolic_da_certificate(make(digest(b"certified second")), 0);
    let first = observe(&mut machine, Artifact::DaCertificate(first));
    machine.verify(&first, true, Until::CursorAdvance);

    let second = observe(&mut machine, Artifact::DaCertificate(second));
    assert!(matches!(
        machine.step(Input::Verified(second.all_valid())),
        Err(StepError::ChainInvariant)
    ));
}

#[test]
fn rejecting_one_equivocating_certificate_keeps_the_other_candidate() {
    let mut machine = Machine::new(Harness::observer().participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let make = |commitment| {
        TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(1),
            genesis.digest(),
            commitment,
        )
        .unwrap()
    };
    let rejected = symbolic_da_certificate(make(digest(b"rejected fork")), 0);
    let survivor = symbolic_da_certificate(make(digest(b"surviving fork")), 1);
    let rejected = observe(&mut machine, Artifact::DaCertificate(rejected));
    let survivor = observe(&mut machine, Artifact::DaCertificate(survivor));
    assert_eq!(machine.chain.da.candidate_blocks(), 2);

    // Both forks sit at one height, so rejecting one removes only its own block's candidates.
    machine.verify(&rejected, false, Until::CursorAdvance);
    assert_eq!(machine.chain.da.candidate_blocks(), 1);
    let waiting = machine.chain.propose_chain(genesis).unwrap();
    assert!(matches!(waiting.anchor(), Anchor::Tip(_)));

    machine.verify(&survivor, true, Until::CursorAdvance);
    assert_eq!(machine.chain.da.candidate_blocks(), 0);
    let certified = machine.chain.propose_chain(genesis).unwrap();
    assert!(matches!(certified.anchor(), Anchor::Certificate(_)));
}

#[test]
fn da_voting_stops_at_the_uncertified_pipeline_boundary() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);

    let mut parent = machine.profile().protocol().genesis().tips()[1];
    let mut headers = Vec::new();
    for height in 1..=3 {
        let header = TransactionBlockHeader::new(
            machine.profile().protocol().epoch(),
            ChainId::new(1),
            Height::new(height),
            parent.digest(),
            digest(format!("bounded body {height}").as_bytes()),
        )
        .unwrap();
        parent = header.block_ref::<Sha256>();
        headers.push(header);
    }

    // The third block validates too, but the certified floor sits at genesis, so it completes
    // beyond the pipeline window and no vote can exist for it. Only the first two are eligible.
    let routed = route_blocks(&mut machine, 1, &headers);
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, headers[..2]);
}

#[test]
fn a_future_certificate_retires_lower_da_work() {
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let lower = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"lower body"),
    )
    .unwrap();
    let future = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(3),
        digest(b"future parent"),
        digest(b"future body"),
    )
    .unwrap();

    // A height 3 certificate retires the DA work below it, so validating height 1 reserves
    // nothing.
    let certificate = symbolic_da_certificate(future, 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);

    let choice = validate_block(&mut machine, lower, 1);
    assert!(choice.capabilities().is_empty());
}

#[test]
fn a_certified_base_allows_voting_for_its_child_after_a_gap() {
    let role = Role::Validator(Participant::new(0));
    let profile = Harness::builder(role).participants(6).profile();
    let (mut machine, _) = start_profile(profile.clone());
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let certified = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(3),
        digest(b"unheld certified parent"),
        digest(b"certified body"),
    )
    .unwrap();

    // Certify height 3 without holding its parent.
    let certificate = symbolic_da_certificate(certified.clone(), 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);

    // The certified block's child reserves a DA vote across the gap.
    let child = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(4),
        certified.block_ref::<Sha256>().digest(),
        digest(b"certified child body"),
    )
    .unwrap();
    let reserved = validate_block(&mut machine, child.clone(), 1);
    assert!(matches!(
        reserved.persist_job().events()[0].change(),
        Change::OutboxQueued { effect, .. }
            if matches!(effect.as_ref().sign_one(), Some(SignRequest::DaVote(actual)) if actual.header() == &child)
    ));
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);

    // Recovery restores the DA safety height at the child.
    let mut restored =
        Machine::<Sha256, FnDsa>::restore(profile, machine.live_snapshot_for_test()).unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    restored.persist(&recovery.persist_job(), Until::CursorAdvance);
    assert_eq!(
        restored.live_snapshot_for_test().da_safety_heights()[genesis.chain().get() as usize],
        child.height()
    );
}

#[test]
fn recovery_requires_the_held_path_before_extending_a_da_vote() {
    let role = Role::Validator(Participant::new(0));
    let mut machine = Machine::new(Harness::builder(role).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let genesis = machine.profile().protocol().genesis().tips()[1];
    let first = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(1),
        genesis.digest(),
        digest(b"restored first"),
    )
    .unwrap();
    let second = TransactionBlockHeader::new(
        machine.profile().protocol().epoch(),
        ChainId::new(1),
        Height::new(2),
        first.block_ref::<Sha256>().digest(),
        digest(b"restored second"),
    )
    .unwrap();
    let reserved = validate_block(&mut machine, first.clone(), 1);
    machine.persist(&reserved.persist_job(), Until::CursorAdvance);

    let mut restored = Machine::restore(
        Harness::builder(role).participants(6).profile(),
        machine.live_snapshot_for_test(),
    )
    .unwrap();
    let recovery = restored.step(Input::RecoveryComplete).unwrap();
    restored.persist(&recovery.persist_job(), Until::CursorAdvance);

    // The recovered authority re-seeds its chain plane from the durable first choice. The child
    // extends only once the held path to its parent is re-obtained from gossip. The chain plane
    // enforces this, and its unit tests cover it. With both re-observed, the child's vote reserves.
    let routed = route_blocks(&mut restored, 1, &[first, second.clone()]);
    let restored_path = offer_eligible(&mut restored, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut restored, restored_path, &mut choices);
    assert_eq!(choices, vec![second]);
}

#[test]
fn a_lagging_node_votes_redelivered_blocks_once_it_catches_up() {
    // The producer of chain 1 certified through `certified` and publishes the next pipeline of
    // blocks. This node still sits at genesis on chain 1, so every one of them is beyond its
    // height window.
    let (mut machine, _) = Harness::validator(0).participants(6).start();
    let depth = machine.profile().codec().pipeline_depth() as u64;
    let certified = depth * HEIGHT_WINDOW_PIPELINES + 1;
    let headers = da_run_headers(&machine, 1, certified + depth, "lagging");
    let live = &headers[certified as usize..];
    for header in live {
        let block =
            Artifact::TransactionBlock(SignedTransactionBlock::new(header.clone(), attestation(1)));
        let step = machine.step(cohort::<Sha256, _>(vec![block])).unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Rejected(Rejection::FutureHeight)
        ));
        assert!(
            !step.has(|capability| capability.is_quarantine()),
            "a window rejection must blame no one"
        );
    }

    // The producer republishes its newest certificate until a higher one supersedes it, so the
    // node catches up.
    let certificate = symbolic_da_certificate(headers[certified as usize - 1].clone(), 0);
    let verification = observe(&mut machine, Artifact::DaCertificate(certificate));
    let advanced = machine.verify(&verification, true, Until::CursorAdvance);
    machine.persist(&advanced.persist_job(), Until::CursorAdvance);

    // The producer republishes each block until it is certified, so the next delivery lands in
    // the window and the node DA-votes the whole pipeline.
    let routed = route_blocks(&mut machine, 1, live);
    let opened = offer_eligible(&mut machine, 1, &routed);
    let mut choices = Vec::new();
    drain_da_choices(&mut machine, opened, &mut choices);
    assert_eq!(choices, live);
}

#[test]
fn forged_fake_header_votes_cannot_squat_honest_da_votes() {
    // Validator 0 produces chain 0. Signing its block at height 1 self-admits the block before its
    // publication can leave.
    let mut machine = Machine::new(Harness::validator(0).participants(6).profile());
    let start = machine.step(Input::Start).unwrap();
    machine.persist(&start.persist_job(), Until::CursorAdvance);
    let ready = machine.step(Input::ProducerWake).unwrap();
    let build = machine.settle(ready, Until::CursorAdvance).build_job();
    let built = machine
        .step(Input::BlockBuilt(BuildCompletion::new(
            build.issued(),
            build.parent(),
            Some(digest(b"own block")),
        )))
        .unwrap();
    let built = machine.settle(built, Until::CursorAdvance);
    let chosen = complete_custody(&mut machine, &built.custody_job());
    let sign = sign_job(&chosen);
    let Some(SignRequest::TransactionBlock(header)) = sign.request().sign_one().cloned() else {
        panic!("the producer choice must sign its block");
    };
    machine.persist(&chosen.persist_job(), Until::CursorAdvance);
    let signed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(Artifact::TransactionBlock(
                SignedTransactionBlock::new(header.clone(), attestation(0)),
            ))],
        )))
        .unwrap();
    machine.drain_persisting(signed);
    let fake = TransactionBlockHeader::new(
        header.epoch(),
        header.chain(),
        header.height(),
        header.parent(),
        digest(b"fake body"),
    )
    .unwrap();

    // Before any real vote arrives, a forger attributes a vote for a header the producer never
    // signed to every other signer. None of them takes a signer's slot.
    for signer in 1..6 {
        let forged = Artifact::DaVote(DaVote::new(fake.clone(), role_attestation(signer)));
        let step = machine.step(cohort::<Sha256, _>(vec![forged])).unwrap();
        assert!(matches!(
            step.status(),
            StepStatus::Observed(results)
                if results[0].status() == ObservationStatus::Rejected(Rejection::Unsolicited)
        ));
    }

    // Every real vote still enters and reaches the DA recovery task.
    let quorum = machine.profile().codec().da_quorum() as u32;
    for signer in 1..=quorum {
        let vote = DaVote::new(header.clone(), role_attestation(signer));
        let verification = observe(&mut machine, Artifact::DaVote(vote.clone()));
        let verified = machine.verify(&verification, true, Until::CursorAdvance);
        assert!(
            verified.has(|capability| matches!(
                capability,
                Capability::ChainDa(_, ChainCommand::Observe(share)) if share.as_ref() == &vote
            )),
            "signer {signer}'s vote must reach recovery"
        );
    }

    // The certificate the task assembles from those shares certifies the block.
    let recovered = machine
        .step(Input::Crypto(CryptoCompletion::DaCertificate {
            block: header.block_ref::<Sha256>(),
            certificate: symbolic_da_certificate(header.clone(), 0),
        }))
        .unwrap();
    let recovered = machine.settle(recovered, Until::CursorAdvance);
    machine.persist(&recovered.persist_job(), Until::CursorAdvance);
    assert_eq!(
        machine.live_snapshot_for_test().certified_tips()[0].height(),
        header.height()
    );
}

#[test]
fn a_reservation_emits_one_choice_snapshot_per_chain() {
    let profile = Harness::validator(0)
        .participants(6)
        .depth(64)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(128))
                .with_max_inflight_verifications(NZUsize!(3))
                .with_max_outbox_effects(NZUsize!(128)),
        )
        .profile();
    let (mut machine, _) = start_profile(profile);
    let headers = da_run_headers(&machine, 1, DA_VOTE_RUN as u64, "choice snapshot");
    let routed = route_blocks(&mut machine, 1, &headers);
    let opened = offer_eligible(&mut machine, 1, &routed);
    assert_eq!(reserved_da_runs(&opened.persist_job()), vec![headers]);
    let lengths = machine
        .chain
        .take_capabilities()
        .into_iter()
        .filter_map(|cap| match cap {
            Capability::Validator(_, ValidatorCommand::Chosen(choices)) => Some(choices.len()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(lengths, vec![DA_VOTE_RUN]);
}
