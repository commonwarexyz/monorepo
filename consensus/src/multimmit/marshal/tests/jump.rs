//! An inherited tip can lack the DA votes that would exclude a rival certificate.

use super::harness::*;
use crate::{
    Epochable as _, Reporter as _,
    multimmit::{
        algebra::VqcExtraction,
        mocks::Committee,
        twins::randomized::Agreement,
        types::{
            Activity, Anchor, BlockRef, CertificateId, ChainId, ChainProposal, DigestedLeader,
            Extension, FinalityFact, LeaderBlock, Position, TipRecord, TransactionBlock,
            TransactionBlockHeader, ViewMessage, VoteBody, genesis_history,
        },
    },
    types::{Participant, Round, View},
};
use commonware_cryptography::{Digestible as _, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::Runner as _;
use commonware_utils::test_rng;
use std::sync::Arc;

/// Returns a block extending `parent` on its chain, after checking producer 0's signature on it.
fn child(committee: &Committee<S>, parent: BlockRef<D>, body: TestBody) -> Arc<TestBlock> {
    let header = TransactionBlockHeader::new(
        committee.config.epoch(),
        parent.chain(),
        parent.height().next(),
        parent.digest(),
        body.digest(),
    )
    .unwrap();
    let signed = committee.signers[0]
        .sign_transaction_block(header.clone())
        .unwrap();
    assert!(
        committee
            .verifier
            .verify_transaction_block(&mut test_rng(), &signed, &Sequential)
    );
    Arc::new(TransactionBlock::new(header, body).unwrap())
}

/// Returns view `view`'s leader block, carrying `anchor` and `payloads` on chain 0 and keeping
/// chain 1 at its tip, after checking the leader's signature on it.
fn leader(
    committee: &Committee<S>,
    view: u64,
    parent: CertificateId<D>,
    history: &TipRecord<D>,
    anchor: Anchor<S, D>,
    payloads: Vec<D>,
) -> LeaderBlock<S, D> {
    let codec = committee.codec();
    let proposals = vec![
        ChainProposal::new(ChainId::new(0), anchor, payloads, codec.pipeline_depth()).unwrap(),
        ChainProposal::new(
            ChainId::new(1),
            Anchor::Tip(history.tips()[1]),
            Vec::new(),
            codec.pipeline_depth(),
        )
        .unwrap(),
    ];
    let block = LeaderBlock::new(
        Round::new(committee.config.epoch(), View::new(view)),
        parent,
        history.commitment::<Sha256>(),
        proposals,
        codec,
    )
    .unwrap();
    let signer = committee.config.leader(View::new(view));
    let signed = committee.signers[signer.get() as usize]
        .sign_leader_block(block.clone())
        .unwrap();
    assert!(
        committee
            .verifier
            .verify_leader_block(&mut test_rng(), &signed, &Sequential)
    );
    block
}

/// Certifies `leader` with a quorum voting position zero on every chain.
fn certify_empty(
    committee: &Committee<S>,
    leader: LeaderBlock<S, D>,
    record: TipRecord<D>,
) -> Certified {
    let codec = committee.codec();
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        vec![Position::new(0); CHAINS],
        vec![Extension::empty(); CHAINS],
        codec,
    )
    .unwrap();
    let votes = committee
        .signers
        .iter()
        .take(codec.view_quorum())
        .map(|s| s.sign_vote(body.clone()).unwrap())
        .collect::<Vec<_>>();
    let lqc = committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    assert!(
        committee
            .verifier
            .verify_lqc::<_, Sha256, _>(&mut test_rng(), &lqc, &Sequential)
            .is_some()
    );
    Certified {
        lqc: Arc::new(lqc),
        history: Arc::new(record),
        blocks: vec![vec![]; CHAINS],
        payment: vec![false; CHAINS].into(),
    }
}

/// Only the faulty producer and voter 1 support A1. That suffices to carry A1 in the parent
/// V-QC, and falls short of the final rank. The next leader inherits it. Returns the initial
/// record and the inheriting view's certificate.
fn inherit(committee: &Committee<S>, a1: &TestBlock) -> (Arc<TipRecord<D>>, Certified) {
    let genesis = committee.config.genesis();
    let codec = committee.codec();
    let initial =
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec()).unwrap();
    let proposal = leader(
        committee,
        1,
        genesis.vqc(),
        &initial,
        Anchor::Tip(genesis.tips()[0]),
        vec![a1.header().body_digest()],
    );
    let mut messages = Vec::new();
    for signer in 0..4 {
        let position = u32::from(signer < 2);
        if position == 1 {
            let share = committee.da_vote(Participant::new(signer), a1.header().clone());
            assert!(
                committee
                    .verifier
                    .verify_da_vote(&mut test_rng(), &share, &Sequential)
            );
        }
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&proposal),
            vec![Position::new(position), Position::new(0)],
            vec![Extension::empty(); CHAINS],
            codec,
        )
        .unwrap();
        messages.push(ViewMessage::Vote(
            committee.signers[signer as usize].sign_vote(body).unwrap(),
        ));
    }
    messages.push(ViewMessage::NoVote(
        committee.novote(Participant::new(4), View::new(1)),
    ));
    let vqc = committee
        .verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), proposal, &messages, &Sequential)
        .unwrap();
    let id = committee
        .verifier
        .verify_vqc::<_, Sha256, _>(&mut test_rng(), &vqc, &Sequential)
        .unwrap();
    let (tips, _) = VqcExtraction::new::<Sha256, S>(&vqc, codec)
        .unwrap()
        .into_parts();
    assert_eq!(tips.blocks()[0], a1.reference());
    let inherited = TipRecord::new(
        initial.commitment::<Sha256>(),
        tips.blocks().to_vec(),
        vqc.leader().proposed_heights(),
    )
    .unwrap();
    let block = leader(
        committee,
        2,
        id,
        &inherited,
        Anchor::Tip(a1.reference()),
        vec![],
    );
    (
        Arc::new(initial),
        certify_empty(committee, block, inherited),
    )
}

/// Certifies view 3. Its proposal anchors chain 0 at a DA certificate of B2 on the rival branch.
fn jump(committee: &Committee<S>, prior: &Certified, b1: &TestBlock, b2: &TestBlock) -> Certified {
    // The four other voters can certify the rival branch without any honest double vote.
    let certificate = |block: &TestBlock| {
        let votes = (2..6)
            .map(|i| committee.da_vote(Participant::new(i), block.header().clone()))
            .collect::<Vec<_>>();
        let cert = committee
            .verifier
            .assemble_da_certificate_optimistic(&mut test_rng(), &votes, &Sequential)
            .unwrap();
        assert!(
            committee
                .verifier
                .verify_da_certificate(&mut test_rng(), &cert, &Sequential)
        );
        cert
    };
    let _first = certificate(b1);
    let anchor = certificate(b2);
    let parent = prior.lqc.derive_vqc(committee.codec()).unwrap();
    let record = TipRecord::at_tips(
        prior.history.commitment::<Sha256>(),
        prior.history.tips().to_vec(),
    )
    .unwrap();
    let block = leader(
        committee,
        3,
        parent.id::<Sha256>(),
        &record,
        Anchor::Certificate(anchor),
        vec![],
    );
    certify_empty(committee, block, record)
}

/// A1 inherited in view 2 and the jump to B2 in view 3, with an agreement checker that has seen
/// both views and every header.
struct Jump {
    initial: Arc<TipRecord<D>>,
    a1: Arc<TestBlock>,
    b2: Arc<TestBlock>,
    first: Certified,
    next: Certified,
    agreement: Agreement<S>,
}

/// Builds the [`Jump`] scenario for `committee`.
fn signed_jump(committee: &Committee<S>) -> Jump {
    let base = committee.config.genesis().tips()[0];
    let a1 = child(committee, base, TestBody(1));
    let b1 = child(committee, base, TestBody(2));
    let b2 = child(committee, b1.reference(), TestBody(3));
    let (initial, first) = inherit(committee, &a1);
    let next = jump(committee, &first, &b1, &b2);
    let codec = committee.codec();
    let mut agreement = Agreement::<S>::default();
    for view in [&first, &next] {
        agreement.record_vqc(0, &view.lqc.derive_vqc(codec).unwrap(), codec);
    }
    for block in [&a1, &b1, &b2] {
        agreement.record_header(0, block.header());
    }
    Jump {
        initial,
        a1,
        b2,
        first,
        next,
        agreement,
    }
}

#[test]
fn certified_jump_preserves_inherited_positions_across_replicas_and_restart() {
    runner(906).start(|context| async move {
        let mut harness = Harness::new(context, 906, 2).await;
        let codec = harness.script.codec();
        let Jump {
            initial,
            a1,
            b2,
            first,
            next,
            mut agreement,
        } = signed_jump(&harness.script.committee);

        // Both replicas deliver the inherited A1.
        for node in 0..2 {
            harness.start(node).await;
            let mut mailbox = harness.mailbox(node);
            mailbox.put_block(a1.clone()).await.unwrap();
            let _ = mailbox.report(accepted(View::zero(), &initial));
            let _ = mailbox.report(first.accepted());
            let proof = first.proven(codec);
            let Activity::Proven { fact, .. } = &proof else {
                unreachable!()
            };
            agreement.record_fact(node, fact);
            let _ = mailbox.report(proof);
            harness
                .wait_progress(node, |p| p.acknowledged.get() == 1)
                .await;
            assert_eq!(
                stream(&harness.applications[node].delivered()),
                vec![(1, a1.reference())]
            );
        }

        // After node 1 restarts, both replicas deliver the jump to B2 at index 2.
        harness.crash(1).await;
        harness.start(1).await;
        for node in 0..2 {
            let mut mailbox = harness.mailbox(node);
            mailbox.put_block(b2.clone()).await.unwrap();
            let _ = mailbox.report(next.accepted());
            let proof = next.proven(codec);
            let Activity::Proven { fact, .. } = &proof else {
                unreachable!()
            };
            agreement.record_fact(node, fact);
            let _ = mailbox.report(proof);
            harness
                .wait_progress(node, |p| p.acknowledged.get() == 2)
                .await;
            assert_eq!(
                stream(&harness.applications[node].delivered()),
                vec![(1, a1.reference()), (2, b2.reference())]
            );
        }
        assert!(agreement.producer_histories_complete());
    });
}

#[test]
#[should_panic(expected = "honest nodes must finalize compatible producer histories")]
fn a_certified_jump_cannot_replace_an_endorsed_position() {
    let script = Script::new(906);
    let Jump {
        first,
        next,
        mut agreement,
        ..
    } = signed_jump(&script.committee);
    let codec = script.codec();
    let Activity::Proven { fact, .. } = first.proven(codec) else {
        unreachable!()
    };

    // Change only the reported endorsement, so the same rival certificate fails.
    let mut positions = fact.positions().to_vec();
    positions[0] = Position::new(1);
    agreement.record_fact(
        0,
        &FinalityFact::new(
            fact.id(),
            fact.round(),
            fact.leader(),
            fact.parent(),
            fact.votes(),
            fact.blocks().to_vec(),
            fact.proposed().to_vec(),
            positions,
            fact.settled().to_vec(),
        ),
    );
    let Activity::Proven { fact, .. } = next.proven(codec) else {
        unreachable!()
    };
    agreement.record_fact(1, &fact);
}
