//! Finite-epoch durable carry ledger, safe-floor trimming, horizon backpressure, and opening
//! snapshot rebase tests.

use super::fixtures::{
    CountingHasher, Harness, TestMachine, attestation, complete_custody, digest, durable_effect,
    observe, poll_seed, prepare_block, sign_job, snapshot_reason, start_profile,
    symbolic_da_certificate, threshold_share, transition_reason,
};
use crate::{
    Epochable as _,
    multimmit::{
        algebra::{FinalTips, validate_lqc},
        config::{Profile, Protocol, Role, Tuning},
        epoch::{
            PriorParticipation, Selected,
            tests::{close, configure},
        },
        machine::{
            capability::{AppJob, Capability, ResolverCommand},
            durability::{
                Change, DomainEvent, DurableEffect, EffectId, OrdinaryCarry, ProducedCarry,
                SignRequest, SigningCompletion, Snapshot, SnapshotReason, TransitionReason,
            },
            input::{DaVotesOffer, Input, StepStatus},
            reducer::machine::Machine,
            resolution::{ResolutionCompletion, ViewRequirement},
            testing::{
                CapabilitiesExt as _, Drive as _, EffectExt, MachineExt as _, Until,
                fixtures::{symbolic_lqc, symbolic_vqc, vote},
            },
            verification::Observation,
        },
        mocks::{Bls, Committee},
        scheme::{CertificateVotes, bls12381::Aggregate},
        types::{
            Anchor, Artifact, BlockRef, ChainId, ChainProposal, DaVote, DigestedLeader, Extension,
            LeaderBlock, Lqc, PathLimits, Position, SignedTransactionBlock, TransactionBlockHeader,
            ViewMessage, ViewProof, Vote, VoteBody, Vqc, genesis_tip_commitment,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use commonware_cryptography::{
    Sha256,
    bls12381::primitives::variant::{MinPk, MinSig},
    sha256::Digest,
};
use commonware_parallel::Sequential;
use commonware_utils::{NZUsize, test_rng};
use core::num::{NonZeroU64, NonZeroUsize};
use std::{collections::BTreeMap, sync::Arc};

/// Builds a finite-epoch protocol with ordinary chains 0 and 1, plus optional payment chain 2.
fn finite_protocol(participants: usize, closing_view: u64, with_payment: bool) -> Protocol<Digest> {
    let mut builder = Harness::validator(0)
        .participants(participants)
        .producers(if with_payment {
            vec![
                Participant::new(0),
                Participant::new(1),
                Participant::new(2),
            ]
        } else {
            vec![Participant::new(0), Participant::new(1)]
        })
        .depth(4);
    if with_payment {
        builder = builder.payments(true).chain_limits(vec![
            PathLimits::new(4, 0),
            PathLimits::new(4, 0),
            PathLimits::new(0, 0).with_pipeline_window(4).unwrap(),
        ]);
    }
    let base = builder.profile().protocol().clone();
    let genesis = base.genesis().clone();
    let params = base
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Bls<MinPk>, Digest>(NonZeroU64::new(closing_view).unwrap())
        .unwrap();
    Protocol::from_parameters(Arc::new(params), genesis).unwrap()
}

fn finite_profile(
    role: Role,
    closing_view: u64,
    with_payment: bool,
    carry_horizon: Option<usize>,
) -> Profile<Digest> {
    let protocol = finite_protocol(6, closing_view, with_payment);
    let tuning = Tuning {
        carry_horizon: carry_horizon.map(|h| NonZeroUsize::new(h).unwrap()),
        ..Tuning::default()
    };
    Profile::new::<Bls<MinPk>>(protocol, role, tuning).unwrap()
}

fn child_header(
    epoch: Epoch,
    parent: BlockRef<Digest>,
    label: &[u8],
) -> TransactionBlockHeader<Digest> {
    TransactionBlockHeader::new(
        epoch,
        parent.chain(),
        parent.height().next(),
        parent.digest(),
        digest(label),
    )
    .unwrap()
}

/// Builds a leader block at `view` anchoring each chain on its certified tip (or genesis if
/// `None`), plus an L-QC and V-QC where every voter accepts position 0 (the anchor).
fn lqc_for_tips(
    profile: &Profile<Digest>,
    view: View,
    tips: &[Option<TransactionBlockHeader<Digest>>],
) -> (Lqc<Bls<MinPk>, Digest>, Vqc<Bls<MinPk>, Digest>) {
    let codec = profile.codec();
    let protocol = profile.protocol();
    let genesis = protocol.genesis();
    let proposals = genesis
        .tips()
        .iter()
        .enumerate()
        .map(|(index, tip)| {
            let anchor = tips.get(index).and_then(Option::as_ref).map_or_else(
                || Anchor::Tip(*tip),
                |header| {
                    Anchor::Certificate(symbolic_da_certificate(
                        header.clone(),
                        view.get() * 100 + index as u64,
                    ))
                },
            );
            ChainProposal::new(tip.chain(), anchor, Vec::new(), codec.pipeline_depth()).unwrap()
        })
        .collect();
    let block = LeaderBlock::new(
        Round::new(protocol.epoch(), view),
        genesis.vqc(),
        genesis_tip_commitment::<Sha256>(genesis),
        proposals,
        codec,
    )
    .unwrap();
    let positions = vec![0u32; codec.chains()];
    let votes = (0..codec.view_quorum())
        .map(|signer| vote(&block, signer as u32, &positions, codec))
        .collect::<Vec<_>>();
    let messages: Vec<ViewMessage<Bls<MinPk>, Digest>> =
        votes.iter().cloned().map(ViewMessage::Vote).collect();
    let vqc = symbolic_vqc(block.clone(), &messages, codec);
    let lqc = symbolic_lqc(block, &votes, codec);
    (lqc, vqc)
}

/// Follow the pipelined build jobs, including the next job issued during custody.
fn produce_run<const N: usize>(
    machine: &mut TestMachine,
    labels: [&[u8]; N],
    certify_last: bool,
) -> [SignedTransactionBlock<Bls<MinPk>, Digest>; N] {
    let woken = machine.step(Input::ProducerWake).unwrap();
    let mut ready = machine.drain_persisting(woken);
    std::array::from_fn(|i| {
        let prepared = prepare_block(machine, &ready.build_job(), digest(labels[i]));
        let custody = prepared.custody_job();
        ready = machine.drain_persisting(prepared);
        let reserved = complete_custody(machine, &custody);
        let sign = sign_job(&reserved);
        ready.extend(machine.drain_persisting(reserved));
        let SignRequest::TransactionBlock(header) = sign.request().sign_one().unwrap() else {
            panic!("expected transaction-block signing request");
        };
        let signed = SignedTransactionBlock::new(header.clone(), attestation(0));
        let completed = machine
            .step(Input::SigningCompleted(SigningCompletion::new(
                sign.issued(),
                vec![Arc::new(Artifact::TransactionBlock(signed.clone()))],
            )))
            .unwrap();
        ready.extend(machine.drain_persisting(completed));
        if i + 1 < N || certify_last {
            let cert = symbolic_da_certificate(header.clone(), header.height().get());
            let verify = observe(machine, Artifact::DaCertificate(cert));
            let step = machine.verify(&verify, true, Until::Step);
            ready.extend(machine.drain_persisting(step));
        }
        if machine.profile().carry_horizon() == Some(i + 1) {
            assert!(!ready.has(|cap| matches!(cap, Capability::Application(AppJob::Build(_)))));
        }
        signed
    })
}

/// Offers a peer chain's block, reserves and signs our DA vote, and optionally certifies it.
fn da_vote_and_optionally_certify(
    machine: &mut TestMachine,
    block: &SignedTransactionBlock<Bls<MinPk>, Digest>,
    certify: bool,
) {
    let header = block.header();
    let status = machine.offer_da_votes(DaVotesOffer {
        generation: machine.generation(),
        chain: header.chain(),
        candidates: vec![Arc::new(block.clone())],
        ready_through: header.height(),
    });
    assert!(matches!(status, StepStatus::Accepted));
    let settled = machine.drain_persisting(poll_seed());
    let sign = settled
        .find(|capability| match capability {
            Capability::Released(job)
                if job.request().sign_requests().is_some_and(|reqs| {
                    reqs.iter()
                        .any(|req| matches!(req, SignRequest::DaVote(b) if b.header() == header))
                }) =>
            {
                Some(job.clone())
            }
            _ => None,
        })
        .expect("offered block must reserve a DA vote signing request");
    let vote_artifact = Arc::new(Artifact::DaVote(DaVote::new(
        header.clone(),
        threshold_share(0),
    )));
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![vote_artifact],
        )))
        .unwrap();
    machine.drain_persisting(completed);
    if certify {
        let cert = symbolic_da_certificate(
            header.clone(),
            header.chain().get() as u64 * 1000 + header.height().get(),
        );
        let verify = observe(machine, Artifact::DaCertificate(cert));
        let step = machine.verify(&verify, true, Until::Step);
        machine.drain_persisting(step);
    }
}

fn assemble_opening_lqc(
    committee: &Committee<Bls<MinSig, Aggregate>>,
    view: u64,
) -> Lqc<Bls<MinSig, Aggregate>, Digest> {
    let codec = committee.codec();
    let genesis = committee.config.genesis();
    let proposals = genesis
        .tips()
        .iter()
        .map(|tip| ChainProposal::new(tip.chain(), Anchor::Tip(*tip), Vec::new(), 0).unwrap())
        .collect();
    let leader = LeaderBlock::with_predecessor(
        Round::new(committee.config.epoch(), View::new(view)),
        genesis.vqc(),
        codec.successor.then_some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        proposals,
        codec,
    )
    .unwrap();
    let subject = DigestedLeader::new::<Sha256>(&leader);
    let votes: Vec<Vote<Bls<MinSig, Aggregate>, Digest>> = (0..codec.view_quorum())
        .map(|i| {
            let body = VoteBody::for_leader(
                subject,
                vec![Position::new(0); codec.chains()],
                vec![Extension::empty(); codec.chains()],
                codec,
            )
            .unwrap();
            committee.signers[i].sign_vote(body).unwrap()
        })
        .collect();
    committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap()
}

#[test]
fn ordinary_carry_record_conflict_preserves_existing_entry() {
    let mut carry = OrdinaryCarry::<Bls<MinPk>, Digest>::default();
    let chain = ChainId::new(1);
    let height = Height::new(1);
    let first = digest(b"first-choice");
    let conflict = digest(b"conflicting-choice");
    assert!(carry.record_choice(chain, height, first));
    assert!(carry.record_choice(chain, height, first));
    assert!(!carry.record_choice(chain, height, conflict));
    assert_eq!(
        carry.choice(chain, height),
        Some(first),
        "conflicting record_choice must not overwrite the existing digest"
    );

    let h1 = TransactionBlockHeader::new(
        Epoch::new(7),
        ChainId::new(0),
        Height::new(1),
        digest(b"p"),
        first,
    )
    .unwrap();
    let h1_conflict = TransactionBlockHeader::new(
        Epoch::new(7),
        ChainId::new(0),
        Height::new(1),
        digest(b"p"),
        conflict,
    )
    .unwrap();
    assert!(carry.record_produced(h1.clone()));
    assert!(!carry.record_produced(h1_conflict));
    assert_eq!(
        carry.produced_at(Height::new(1)),
        Some(&ProducedCarry::Reserved(h1))
    );
}

#[test]
fn finite_epoch_carry_retains_unsigned_reservations_and_retired_choices_across_checkpoint() {
    let profile = finite_profile(Role::Validator(Participant::new(0)), 10, true, Some(4));
    let epoch = profile.protocol().epoch();
    let (mut machine, _) = start_profile(profile.clone());

    // Produce height 1 on own ordinary chain 0: reserve first, verify unsigned reservation
    //    survives checkpoint + restore before SignedArtifacts arrives (lost ack scenario).
    let woken = machine.step(Input::ProducerWake).unwrap();
    let woken = machine.settle(woken, Until::CursorAdvance);
    let build1 = woken.build_job();
    let prepared1 = prepare_block(&mut machine, &build1, digest(b"own-1"));
    let custody1 = prepared1.custody_job();
    let reserved1 = complete_custody(&mut machine, &custody1);
    let sign1 = sign_job(&reserved1);
    machine.drain_persisting(reserved1);
    let SignRequest::TransactionBlock(header1) = sign1.request().sign_one().unwrap().clone() else {
        panic!("expected producer signing request");
    };
    let unsigned_cut = machine
        .checkpoint_cut()
        .expect("quiescent after reservation");
    assert_eq!(
        unsigned_cut.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Reserved(header1.clone()))
    );
    let restored_unsigned = Machine::<Sha256, Bls<MinPk>>::restore(profile.clone(), unsigned_cut)
        .expect("unsigned reservation must validate and restore");
    assert_eq!(
        restored_unsigned
            .ordinary_carry()
            .produced_at(Height::new(1)),
        Some(&ProducedCarry::Reserved(header1.clone()))
    );

    // Complete SignedArtifacts for height 1 and retire it with a DA certificate.
    let signed1 = SignedTransactionBlock::new(header1.clone(), attestation(0));
    let completed1 = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign1.issued(),
            vec![Arc::new(Artifact::TransactionBlock(signed1.clone()))],
        )))
        .unwrap();
    machine.drain_persisting(completed1);
    let cert0_1 = symbolic_da_certificate(header1.clone(), 1);
    let verify = observe(&mut machine, Artifact::DaCertificate(cert0_1));
    let step = machine.verify(&verify, true, Until::Step);
    machine.drain_persisting(step);

    // local no longer holds TransactionBlock(1), yet carry retains the exact signed envelope.
    let after_cert_cut = machine
        .checkpoint_cut()
        .expect("quiescent after certification");
    assert!(
        !after_cert_cut
            .local_artifacts()
            .values()
            .any(|a| matches!(a.as_ref(), Artifact::TransactionBlock(_))),
        "DA certificate must retire TransactionBlock from local artifacts"
    );
    assert_eq!(
        after_cert_cut.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Signed(signed1.clone()))
    );

    // DA-vote on ordinary peer chain 1 height 1 and retire the vote with a DA certificate.
    let chain1_h1 = child_header(epoch, profile.protocol().genesis().tips()[1], b"peer1-1");
    let chain1_b1 = SignedTransactionBlock::new(chain1_h1.clone(), attestation(1));
    da_vote_and_optionally_certify(&mut machine, &chain1_b1, true);

    // DA-vote on payment chain 2 height 1: payment chains must be excluded from carry.
    let genesis = profile.protocol().genesis();
    let pay_h1 = crate::multimmit::types::Context::new(
        epoch,
        ChainId::new(2),
        Height::new(1),
        genesis.tips()[2].digest(),
    )
    .unwrap()
    .payment(genesis.lqc())
    .header(digest(b"pay-1"));
    let pay_b1 = SignedTransactionBlock::new(pay_h1, attestation(2));
    da_vote_and_optionally_certify(&mut machine, &pay_b1, true);

    let cut = machine.checkpoint_cut().expect("quiescent");
    assert_eq!(
        cut.ordinary_carry().choice(ChainId::new(1), Height::new(1)),
        Some(chain1_h1.digest::<Sha256>())
    );
    assert_eq!(
        cut.ordinary_carry().choice(ChainId::new(2), Height::new(1)),
        None,
        "payment chains must never enter the ordinary carry ledger"
    );
    assert!(
        cut.local_artifacts()
            .values()
            .any(|a| matches!(a.as_ref(), Artifact::DaVote(_))),
        "a DA vote one pipeline window below its certificate stays in local artifacts"
    );

    // Restoring from checkpoint preserves both retired entries.
    let mut machine = Machine::<Sha256, Bls<MinPk>>::restore(profile.clone(), cut)
        .expect("retired ordinary carry must survive restore");
    let resumed = machine.step(Input::RecoveryComplete).unwrap();
    machine.drain_persisting(resumed);
    assert_eq!(
        machine.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Signed(signed1.clone()))
    );
    assert_eq!(
        machine
            .ordinary_carry()
            .choice(ChainId::new(1), Height::new(1)),
        Some(chain1_h1.digest::<Sha256>())
    );

    // Advancing proposal_anchor via V-QC at view 1 must not trim carry.
    let (lqc1, vqc1) = lqc_for_tips(&profile, View::new(1), &[Some(header1.clone()), None, None]);
    let verify_vqc = observe(&mut machine, Artifact::Vqc(vqc1));
    let step = machine.verify(&verify_vqc, true, Until::Step);
    machine.drain_persisting(step);
    assert_eq!(machine.view(), View::new(2));
    assert_eq!(
        machine.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Signed(signed1)),
        "a V-QC proposal_anchor must never trim the carry ledger"
    );

    // Advancing durable signing_floor via L-QC ordering chain 0 height 1 (and chain 1 height 0)
    //    trims chain 0 height 1 while preserving chain 1 height 1.
    let verify_lqc1 = observe(&mut machine, Artifact::Lqc(lqc1));
    let step = machine.verify(&verify_lqc1, true, Until::Step);
    machine.drain_persisting(step);
    assert_eq!(machine.signing_floor_view(), View::new(1));
    assert_eq!(machine.safe_ordered_height(ChainId::new(0)), Height::new(1));
    assert_eq!(machine.safe_ordered_height(ChainId::new(1)), Height::zero());
    assert_eq!(
        machine.ordinary_carry().produced_at(Height::new(1)),
        None,
        "durable FinalTips floor must trim ordered produced block"
    );
    assert_eq!(
        machine
            .ordinary_carry()
            .choice(ChainId::new(1), Height::new(1)),
        Some(chain1_h1.digest::<Sha256>()),
        "unordered chain 1 choice must stay retained"
    );

    // Advancing durable signing_floor to view 2 ordering chain 1 height 1 trims the rest.
    let (lqc2, _) = lqc_for_tips(
        &profile,
        View::new(2),
        &[Some(header1), Some(chain1_h1), None],
    );
    let verify_lqc2 = observe(&mut machine, Artifact::Lqc(lqc2));
    let step = machine.verify(&verify_lqc2, true, Until::Step);
    machine.drain_persisting(step);
    assert_eq!(machine.signing_floor_view(), View::new(2));
    assert_eq!(machine.safe_ordered_height(ChainId::new(1)), Height::new(1));
    assert!(
        machine.ordinary_carry().is_empty(),
        "carry ledger must empty once every tracked height is durably ordered"
    );
}

#[test]
fn repeated_carry_keeps_reserved_header_without_overwriting_original_envelope() {
    let profile = finite_profile(Role::Validator(Participant::new(0)), 10, false, Some(4));
    let epoch = profile.protocol().epoch();
    let (mut machine, _) = start_profile(profile.clone());

    let carried_header = TransactionBlockHeader::new(
        Epoch::new(epoch.get() - 1),
        ChainId::new(1),
        Height::new(1),
        profile.protocol().genesis().tips()[0].digest(),
        digest(b"prior-epoch-original"),
    )
    .unwrap()
    .carry(epoch, ChainId::new(0))
    .unwrap();
    assert_eq!(
        carried_header.context().origin(),
        Some((Epoch::new(epoch.get() - 1), ChainId::new(1)))
    );

    let reserved = machine
        .reserve_test_effect(DurableEffect::sign(SignRequest::TransactionBlock(
            carried_header.clone(),
        )))
        .unwrap();
    let sign = sign_job(&reserved);
    machine.drain_persisting(reserved);

    let signed_carried = SignedTransactionBlock::new(carried_header.clone(), attestation(0));
    let completed = machine
        .step(Input::SigningCompleted(SigningCompletion::new(
            sign.issued(),
            vec![Arc::new(Artifact::TransactionBlock(signed_carried))],
        )))
        .unwrap();
    machine.drain_persisting(completed);

    // Even after SignedArtifacts and DA certification, repeated carry stays ProducedCarry::Reserved
    // so the original native envelope from Protocol::import is never overwritten.
    let cert = symbolic_da_certificate(carried_header.clone(), 41);
    let verify = observe(&mut machine, Artifact::DaCertificate(cert));
    let step = machine.verify(&verify, true, Until::Step);
    machine.drain_persisting(step);

    let cut = machine.checkpoint_cut().expect("quiescent");
    assert_eq!(
        cut.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Reserved(carried_header.clone())),
        "carried header with origin().is_some() must remain Reserved, not Signed"
    );
    let restored = Machine::<Sha256, Bls<MinPk>>::restore(profile, cut)
        .expect("carried Reserved entry must validate cleanly on restore");
    assert_eq!(
        restored.ordinary_carry().produced_at(Height::new(1)),
        Some(&ProducedCarry::Reserved(carried_header))
    );
}

#[test]
fn live_floor_reuses_final_tips_and_replay_derives_the_same_heights() {
    let profile = finite_profile(Role::Validator(Participant::new(5)), 10, false, None);
    let codec = profile.codec();
    let epoch = profile.protocol().epoch();
    let header = child_header(epoch, profile.protocol().genesis().tips()[0], b"placed");
    let (lqc, exit) = lqc_for_tips(&profile, View::new(1), &[Some(header), None]);
    let (mut machine, _) = start_profile(profile.clone());
    let job = observe(&mut machine, Artifact::Vqc(exit));
    let verified = machine.verify(&job, true, Until::Step);
    machine.drain_persisting(verified);
    assert_eq!(machine.view(), View::new(2));
    let checkpoint = machine.checkpoint_cut().unwrap();

    let leader = lqc.leader().digest::<Sha256>();
    let validated = validate_lqc::<Sha256, _, _>(
        &lqc,
        codec,
        CertificateVotes {
            leader,
            designated: lqc.expand_votes(leader, codec).unwrap(),
            conflicting: Vec::new(),
        },
    )
    .unwrap();
    CountingHasher::reset();
    FinalTips::from_lqc::<CountingHasher, _>(&lqc, codec).unwrap();
    let extraction = CountingHasher::take();
    assert!(extraction > 0);

    // Both cases have the same V-QC projection. Only the live path has final tips.
    let proof = Arc::new(Artifact::Lqc(lqc));
    let advance = |validation| {
        let mut core =
            Machine::<CountingHasher, _>::restore(profile.clone(), checkpoint.clone()).unwrap();
        core.apply_finality(Observation::new(2, 0), Arc::clone(&proof), validation)
            .unwrap();
        let change = core.next_finality_floor_change().unwrap();
        let event = DomainEvent::new(epoch, checkpoint.cursor().next().unwrap(), change);
        CountingHasher::reset();
        core.apply_event(&event).unwrap();
        let hashes = CountingHasher::take();
        assert_eq!(core.safe_ordered_height(ChainId::new(0)), Height::new(1));
        assert_eq!(core.safe_ordered_height(ChainId::new(1)), Height::zero());
        hashes
    };
    assert_eq!(advance(None), advance(Some(validated)) + extraction);
}

#[test]
fn only_ordinary_reservations_trigger_carry_pressure_before_certification() {
    let profile = finite_profile(Role::Validator(Participant::new(0)), 10, true, Some(1));
    let genesis = profile.protocol().genesis();
    let payment = crate::multimmit::types::Context::new(
        profile.protocol().epoch(),
        ChainId::new(2),
        Height::new(1),
        genesis.tips()[2].digest(),
    )
    .unwrap()
    .payment(genesis.lqc())
    .header(digest(b"payment"));
    let (mut voter, _) = start_profile(profile.clone());
    da_vote_and_optionally_certify(
        &mut voter,
        &SignedTransactionBlock::new(payment, attestation(2)),
        true,
    );
    assert_eq!(voter.inspect().resolution_jobs(), 0);

    let ordinary = child_header(profile.protocol().epoch(), genesis.tips()[1], b"ordinary");
    da_vote_and_optionally_certify(
        &mut voter,
        &SignedTransactionBlock::new(ordinary, attestation(1)),
        false,
    );
    assert_eq!(voter.inspect().resolution_jobs(), 1);

    let (mut producer, _) = start_profile(profile.clone());
    produce_run(&mut producer, [b"local"], false);
    assert_eq!(producer.inspect().resolution_jobs(), 1);
    for machine in [voter, producer] {
        let restored =
            TestMachine::restore(profile.clone(), machine.checkpoint_cut().unwrap()).unwrap();
        assert!(restored.durable.carry_full);
    }
}

#[test]
fn exhausted_carry_probes_a_recent_vqc_exit_and_resumes_on_its_lqc() {
    let profile = finite_profile(Role::Validator(Participant::new(5)), 10, false, Some(1));
    let protocol = profile.protocol();
    let header = child_header(protocol.epoch(), protocol.genesis().tips()[0], b"placed");
    let (lqc, exit) = lqc_for_tips(&profile, View::new(1), &[Some(header.clone()), None]);
    let (mut machine, _) = start_profile(profile);
    let job = observe(&mut machine, Artifact::Vqc(exit));
    let verified = machine.verify(&job, true, Until::Step);
    machine.drain_persisting(verified);
    assert_eq!(machine.view(), View::new(2));
    assert_eq!(machine.inspect().resolution_jobs(), 0);

    // The certificate exhausts voting room long before the usual view-lag probe.
    let certificate = symbolic_da_certificate(header, 100);
    let job = observe(&mut machine, Artifact::DaCertificate(certificate));
    let verified = machine.verify(&job, true, Until::Step);
    let effects = machine.drain_persisting(verified);
    assert_eq!(machine.da_credit()[0], 0);
    let mut probes = effects.iter().filter_map(|effect| match effect {
        Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
        _ => None,
    });
    let probe = probes.next().expect("a full chain needs a newer L-QC");
    assert!(probes.next().is_none());
    assert_eq!(probe.view(), View::new(1));
    assert_eq!(probe.requirement, ViewRequirement::FloorProbe);
    assert_eq!(machine.inspect().resolution_jobs(), 1);

    // Unrelated progress must neither reissue the probe nor cancel it because
    // the resolver already holds an exact exit for the requested view.
    let other = child_header(
        machine.profile().protocol().epoch(),
        machine.profile().protocol().genesis().tips()[1],
        b"other",
    );
    let job = observe(
        &mut machine,
        Artifact::DaCertificate(symbolic_da_certificate(other, 101)),
    );
    let verified = machine.verify(&job, true, Until::Step);
    let effects = machine.drain_persisting(verified);
    assert!(!effects.has(|cap| matches!(
        cap,
        Capability::Resolver(ResolverCommand::Resolve(_) | ResolverCommand::Cancel(_))
    )));
    assert_eq!(machine.inspect().resolution_jobs(), 1);

    let response =
        ResolutionCompletion::new(probe.issued(), probe.view(), ViewProof::Lqc(Box::new(lqc)));
    let resolving = machine.step(Input::ResolutionCompleted(response)).unwrap();
    let [Capability::Verify(job)] = resolving.capabilities() else {
        panic!("the peer L-QC must be authenticated");
    };
    let verified = machine.verify(job, true, Until::Step);
    let effects = machine.drain_persisting(verified);
    assert!(effects.has(
        |cap| matches!(cap, Capability::Resolver(ResolverCommand::Cancel(job)) if *job == probe)
    ));
    assert_eq!(machine.inspect().resolution_jobs(), 0);
    assert_eq!(machine.inspect().finality_floor(), View::new(1));
    assert_eq!(machine.view(), View::new(2));
    assert_eq!(machine.da_credit()[0], 1);
}

#[test]
fn full_carry_horizon_pauses_only_ordinary_data_until_finality() {
    let profile = finite_profile(Role::Validator(Participant::new(0)), 10, true, Some(2));
    let epoch = profile.protocol().epoch();
    let (mut machine, _) = start_profile(profile.clone());

    // Fill own ordinary chain 0 to horizon L = 2 (heights 1 and 2 certified, safe_ordered = 0).
    let [b0_1, b0_2] = produce_run(&mut machine, [b"c0-1", b"c0-2"], true);
    assert_eq!(machine.ordinary_carry().produced().count(), 2);

    // Producer must stop before issuing AppJob::Build for height 3 when horizon is full.
    let blocked_wake = machine.step(Input::ProducerWake).unwrap();
    let blocked_wake = machine.settle(blocked_wake, Until::CursorAdvance);
    assert!(
        blocked_wake
            .capabilities()
            .iter()
            .all(|cap| !matches!(cap, Capability::Application(AppJob::Build(_)))),
        "producer must not issue AppJob::Build above safe_ordered + carry_horizon"
    );

    // Fill ordinary peer chain 1 to horizon L = 2 (heights 1 and 2 certified).
    let h1_1 = child_header(epoch, profile.protocol().genesis().tips()[1], b"c1-1");
    let b1_1 = SignedTransactionBlock::new(h1_1.clone(), attestation(1));
    da_vote_and_optionally_certify(&mut machine, &b1_1, true);
    let h1_2 = child_header(epoch, h1_1.block_ref::<Sha256>(), b"c1-2");
    let b1_2 = SignedTransactionBlock::new(h1_2.clone(), attestation(1));
    da_vote_and_optionally_certify(&mut machine, &b1_2, true);
    let h1_3 = child_header(epoch, h1_2.block_ref::<Sha256>(), b"c1-3");
    let b1_3 = SignedTransactionBlock::new(h1_3.clone(), attestation(1));

    // Chain 1 has zero DA credit now; offering height 3 must not reserve a DA vote.
    assert_eq!(machine.da_credit()[1], 0);
    assert!(
        machine.da_credit()[2] > 0,
        "payment chain must remain unblocked when ordinary horizon is full"
    );
    machine.offer_da_votes(DaVotesOffer {
        generation: machine.generation(),
        chain: ChainId::new(1),
        candidates: vec![Arc::new(b1_3.clone())],
        ready_through: Height::new(3),
    });
    let stalled = machine.settle(poll_seed(), Until::CursorAdvance);
    assert!(
        stalled.capabilities().iter().all(|cap| durable_effect(cap)
            .and_then(|effect| effect.sign_requests())
            .is_none()),
        "full ordinary chain must not reserve DA vote above horizon"
    );

    // Meanwhile, payment chain 2 votes freely past height 2 (heights 1, 2, 3).
    let mut pay_parent = profile.protocol().genesis().tips()[2];
    for step in 1..=3u64 {
        let pay_h = crate::multimmit::types::Context::new(
            epoch,
            pay_parent.chain(),
            Height::new(step),
            pay_parent.digest(),
        )
        .unwrap()
        .payment(profile.protocol().genesis().lqc())
        .header(digest(format!("pay-{step}").as_bytes()));
        pay_parent = pay_h.block_ref::<Sha256>();
        let pay_b = SignedTransactionBlock::new(pay_h, attestation(2));
        da_vote_and_optionally_certify(&mut machine, &pay_b, true);
    }
    assert!(machine.da_credit()[2] > 0);
    assert_eq!(
        machine
            .ordinary_carry()
            .choice(ChainId::new(2), Height::new(1)),
        None
    );

    // Also verify direct replay rejection above horizon with TransitionReason::CarryHorizon.
    let overflow_h0_3 = child_header(epoch, b0_2.header().block_ref::<Sha256>(), b"c0-3-forged");
    let next_cursor = machine.inspect().cursor().next().unwrap();
    let overflow_event = DomainEvent::new(
        epoch,
        next_cursor,
        Change::OutboxQueued {
            id: EffectId::from_cursor(next_cursor),
            effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                overflow_h0_3,
            ))),
        },
    );
    let mut clone = Machine::<Sha256, Bls<MinPk>>::restore(
        profile.clone(),
        machine.checkpoint_cut().expect("quiescent"),
    )
    .unwrap();
    assert_eq!(
        transition_reason(clone.apply_event(&overflow_event)),
        TransitionReason::CarryHorizon
    );
    let overflow_da = DomainEvent::new(
        epoch,
        next_cursor,
        Change::OutboxQueued {
            id: EffectId::from_cursor(next_cursor),
            effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(b1_3)))),
        },
    );
    assert_eq!(
        transition_reason(clone.apply_event(&overflow_da)),
        TransitionReason::CarryHorizon
    );

    // Now advance consensus finality floor: L-QC at view 1 orders chain 0 height 1 and chain 1
    // height 1. Advancing the floor trims carry, wakes producer and DA, and resumes both.
    let (lqc1, _) = lqc_for_tips(
        &profile,
        View::new(1),
        &[Some(b0_1.header().clone()), Some(h1_1), None],
    );
    let verify = observe(&mut machine, Artifact::Lqc(lqc1));
    let verified = machine.verify(&verify, true, Until::Step);
    let caps = machine.drain_persisting(verified);
    assert_eq!(machine.view(), View::new(2));
    assert_eq!(machine.safe_ordered_height(ChainId::new(0)), Height::new(1));
    assert_eq!(machine.safe_ordered_height(ChainId::new(1)), Height::new(1));
    assert_eq!(machine.ordinary_carry().produced_at(Height::new(1)), None);
    assert_eq!(
        machine
            .ordinary_carry()
            .choice(ChainId::new(1), Height::new(1)),
        None
    );

    let resumed_build = caps.iter().any(|cap| {
        matches!(cap, Capability::Application(AppJob::Build(job)) if job.parent().height() == Height::new(2))
    });
    let resumed_da_vote = machine
        .ordinary_carry()
        .choice(ChainId::new(1), Height::new(3))
        == Some(h1_3.digest::<Sha256>());
    assert!(
        resumed_build,
        "advancing safe_ordered floor must wake producer to issue height 3 build"
    );
    assert!(
        resumed_da_vote,
        "advancing safe_ordered floor must drain queued DA vote for height 3"
    );
}

#[test]
fn open_ended_single_epoch_preserves_fast_path_without_carry_or_horizon_block() {
    let base = Harness::validator(0)
        .participants(6)
        .producers(vec![Participant::new(0), Participant::new(1)])
        .depth(4)
        .profile()
        .protocol()
        .clone();
    let profile = Profile::new::<Bls<MinPk>>(
        base,
        Role::Validator(Participant::new(0)),
        Tuning {
            carry_horizon: Some(NZUsize!(1)),
            ..Tuning::default()
        },
    )
    .unwrap();
    assert_eq!(profile.carry_horizon(), None);
    let epoch = profile.protocol().epoch();
    let (mut machine, _) = start_profile(profile.clone());

    produce_run(&mut machine, [b"open-1", b"open-2", b"open-3"], true);
    let mut peer_parent = profile.protocol().genesis().tips()[1];
    for step in 1..=3u64 {
        let header = child_header(epoch, peer_parent, format!("open-peer-{step}").as_bytes());
        peer_parent = header.block_ref::<Sha256>();
        let block = SignedTransactionBlock::new(header, attestation(1));
        da_vote_and_optionally_certify(&mut machine, &block, true);
    }
    assert!(machine.ordinary_carry().is_empty());
}

#[test]
fn snapshot_carry_validation_rejects_malformed_and_tightened_limits() {
    let profile = finite_profile(Role::Validator(Participant::new(0)), 10, true, Some(2));
    let epoch = profile.protocol().epoch();
    let (mut machine, _) = start_profile(profile.clone());

    let [b0_1, b0_2] = produce_run(&mut machine, [b"val-c0-1", b"val-c0-2"], false);
    let h1_1 = child_header(epoch, profile.protocol().genesis().tips()[1], b"val-c1-1");
    let b1_1 = SignedTransactionBlock::new(h1_1, attestation(1));
    da_vote_and_optionally_certify(&mut machine, &b1_1, false);
    let valid = machine.checkpoint_cut().expect("quiescent");

    // Tightened carry_horizon (L = 1 < 2) must fail closed on restore.
    let tightened = finite_profile(Role::Validator(Participant::new(0)), 10, true, Some(1));
    assert_eq!(
        snapshot_reason(valid.validate::<Sha256>(&tightened)),
        SnapshotReason::CarryLedger
    );

    // Payment chain entry in carry.choices fails closed.
    let mut pay_carry = valid.clone().into_state();
    pay_carry.carry.choices.insert(
        ChainId::new(2),
        BTreeMap::from([(Height::new(1), digest(b"pay"))]),
    );
    let snap = Snapshot::new(epoch, profile.role(), pay_carry);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Choice height > da_safety_heights fails closed.
    let mut above_safe = valid.clone().into_state();
    above_safe
        .carry
        .choices
        .entry(ChainId::new(1))
        .or_default()
        .insert(Height::new(2), digest(b"unvoted"));
    let snap = Snapshot::new(epoch, profile.role(), above_safe);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Wrong signer on ProducedCarry::Signed fails closed.
    let mut wrong_signer = valid.clone().into_state();
    wrong_signer.carry.produced.insert(
        Height::new(1),
        ProducedCarry::Signed(SignedTransactionBlock::new(
            b0_1.header().clone(),
            attestation(1),
        )),
    );
    let snap = Snapshot::new(epoch, profile.role(), wrong_signer);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Carried header (origin().is_some()) marked ProducedCarry::Signed fails closed.
    let carried = TransactionBlockHeader::new(
        Epoch::new(epoch.get() - 1),
        ChainId::new(0),
        Height::new(1),
        profile.protocol().genesis().tips()[0].digest(),
        digest(b"carried-forged"),
    )
    .unwrap()
    .carry(epoch, ChainId::new(0))
    .unwrap();
    let mut carried_signed = valid.clone().into_state();
    carried_signed.carry.produced.insert(
        Height::new(1),
        ProducedCarry::Signed(SignedTransactionBlock::new(carried, attestation(0))),
    );
    let snap = Snapshot::new(epoch, profile.role(), carried_signed);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Missing live local artifact from carry fails closed (height 2 is still in local/outbox).
    let mut missing_live = valid.clone().into_state();
    missing_live.carry.produced.remove(&b0_2.header().height());
    let snap = Snapshot::new(epoch, profile.role(), missing_live);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Conflicting live DA vote choice in carry fails closed.
    let mut conflicting_choice = valid.into_state();
    conflicting_choice
        .carry
        .choices
        .get_mut(&ChainId::new(1))
        .unwrap()
        .insert(Height::new(1), digest(b"conflict"));
    let snap = Snapshot::new(epoch, profile.role(), conflicting_choice);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&profile)),
        SnapshotReason::CarryLedger
    );

    // Non-empty carry on an observer fails closed.
    let observer_profile = finite_profile(Role::Observer, 10, true, Some(2));
    let mut observer_state = Machine::<Sha256, Bls<MinPk>>::new(observer_profile.clone())
        .checkpoint_cut()
        .unwrap()
        .into_state();
    observer_state.carry = OrdinaryCarry {
        choices: BTreeMap::from([(
            ChainId::new(0),
            BTreeMap::from([(Height::new(1), digest(b"obs"))]),
        )]),
        produced: BTreeMap::new(),
    };
    let snap = Snapshot::new(epoch, Role::Observer, observer_state);
    assert_eq!(
        snapshot_reason(snap.validate::<Sha256>(&observer_profile)),
        SnapshotReason::CarryLedger
    );
}

#[test]
fn opening_only_snapshot_rebases_cleanly_and_fails_closed_on_tampering() {
    let mut old = Committee::<Bls<MinSig, Aggregate>>::builder(801, 6)
        .producers(vec![Participant::new(0)])
        .payments(true)
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    let old_genesis = old.config.genesis().clone();
    let old_params = old
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Bls<MinSig, Aggregate>, Digest>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut old,
        Protocol::from_parameters(Arc::new(old_params), old_genesis).unwrap(),
    );
    let shorter = close(&old, 1);
    let longer = close(&old, 3);
    assert!(shorter.tips()[0].height() < longer.tips()[0].height());

    let mut next = Committee::<Bls<MinSig, Aggregate>>::builder(802, 6)
        .producers(vec![Participant::new(0)])
        .payments(true)
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    next.identities.clone_from(&old.identities);
    next.network_keys.clone_from(&old.network_keys);
    let next_genesis = next.config.genesis().clone();
    let next_params = next
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Bls<MinSig, Aggregate>, Digest>(NonZeroU64::new(12).unwrap())
        .unwrap();
    let base_next = Protocol::from_parameters(Arc::new(next_params), next_genesis).unwrap();

    let opening_loser = base_next
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&longer),
            |_| true,
        )
        .unwrap();
    let opening_winner = base_next
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            &[shorter, longer],
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening_loser.clone());
    let opening_profile = Profile::new::<Bls<MinSig, Aggregate>>(
        opening_loser,
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();

    // Advance an opening machine by one nullified consensus view, then cut a checkpoint.
    let mut opener = Machine::<Sha256, Bls<MinSig, Aggregate>>::new(opening_profile.clone());
    let started = opener.step(Input::Start).unwrap();
    opener.drain_persisting(started);
    let null1 = next.nullification(View::new(1));
    let id = Artifact::Nullification(null1).identify::<Sha256>(&mut Vec::new());
    let obs = opener.step(Input::Observe(vec![id])).unwrap();
    let obs = opener.settle(obs, Until::Step);
    let verify_job = obs
        .find(|cap| match cap {
            Capability::Verify(job) => Some(job.clone()),
            _ => None,
        })
        .expect("nullification must schedule verification");
    let step = opener.verify(&verify_job, true, Until::Step);
    opener.drain_persisting(step);
    assert_eq!(opener.view(), View::new(2));

    let opening_cut = opener.checkpoint_cut().expect("quiescent");
    assert!(opening_cut.is_opening_only());
    assert_eq!(opening_cut.certified_tips()[0].height(), Height::new(2));

    // Adopt the shorter winning candidate.
    configure(&mut next, opening_winner.clone());
    let win_lqc = assemble_opening_lqc(&next, 2);
    let selected = Selected::verify::<Sha256, _>(
        &opening_winner,
        &next.verifier,
        &win_lqc,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    let adopted = opening_winner.adopt(&selected).unwrap();
    let adopted_profile = Profile::new::<Bls<MinSig, Aggregate>>(
        adopted,
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();

    // Unrebased opening snapshot must fail validation under adopted profile.
    assert_eq!(
        snapshot_reason(opening_cut.validate::<Sha256>(&adopted_profile)),
        SnapshotReason::OpeningState
    );

    // Rebasing onto shorter winner succeeds, clears opening_only, updates heights, and restores.
    let rebased = opening_cut
        .clone()
        .rebase_opening::<Sha256>(&adopted_profile)
        .expect("opening-only snapshot must rebase onto shorter adopted tips");
    assert!(!rebased.is_opening_only());
    assert_eq!(
        rebased.certified_tips(),
        adopted_profile.protocol().genesis().tips()
    );
    assert_eq!(rebased.da_safety_heights(), &[Height::new(1)]);
    let restored = Machine::<Sha256, Bls<MinSig, Aggregate>>::restore(
        adopted_profile.clone(),
        rebased.clone(),
    )
    .expect("rebased opening snapshot must restore cleanly");
    assert_eq!(restored.view(), View::new(2));

    // Even an opener with identical tips cannot roll back an adopted checkpoint.
    let same_tips = Profile::new::<Bls<MinSig, Aggregate>>(
        next.config.clone(),
        opening_profile.role(),
        Tuning::default(),
    )
    .unwrap();
    assert_eq!(
        same_tips.protocol().genesis().tips(),
        rebased.certified_tips()
    );
    let rollback = rebased
        .rebase_opening::<Sha256>(&same_tips)
        .expect("non-opening rebase returns unchanged");
    assert!(!rollback.is_opening_only());
    assert_eq!(
        snapshot_reason(rollback.validate::<Sha256>(&same_tips)),
        SnapshotReason::OpeningState
    );

    // Tampered opening_only snapshot with data activity or shifted heights fails closed.
    let mut dirty = opening_cut.clone().into_state();
    dirty.produced_blocks = 1;
    let dirty_snap = Snapshot::new(
        opening_profile.protocol().epoch(),
        opening_profile.role(),
        dirty,
    );
    assert_eq!(
        snapshot_reason(dirty_snap.rebase_opening::<Sha256>(&adopted_profile)),
        SnapshotReason::OpeningState
    );

    let mut shifted_da = opening_cut.clone().into_state();
    shifted_da.da_safety_heights[0] = Height::new(4);
    let shifted_snap = Snapshot::new(
        opening_profile.protocol().epoch(),
        opening_profile.role(),
        shifted_da,
    );
    assert_eq!(
        snapshot_reason(shifted_snap.rebase_opening::<Sha256>(&adopted_profile)),
        SnapshotReason::OpeningState
    );

    let mut shifted_prod = opening_cut.into_state();
    shifted_prod.produced_height = Height::new(4);
    let shifted_prod_snap = Snapshot::new(
        opening_profile.protocol().epoch(),
        opening_profile.role(),
        shifted_prod,
    );
    assert_eq!(
        snapshot_reason(shifted_prod_snap.rebase_opening::<Sha256>(&adopted_profile)),
        SnapshotReason::OpeningState
    );

    // Non-successor profile rejects opening_only = true.
    let non_successor = finite_profile(Role::Validator(Participant::new(0)), 10, false, Some(2));
    let mut non_succ_state = Machine::<Sha256, Bls<MinPk>>::new(non_successor.clone())
        .checkpoint_cut()
        .unwrap()
        .into_state();
    non_succ_state.opening_only = true;
    let non_succ_snap = Snapshot::new(
        non_successor.protocol().epoch(),
        non_successor.role(),
        non_succ_state,
    );
    assert_eq!(
        snapshot_reason(non_succ_snap.rebase_opening::<Sha256>(&non_successor)),
        SnapshotReason::OpeningState
    );
}
