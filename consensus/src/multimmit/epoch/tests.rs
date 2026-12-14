//! Real signed quorums across a committee and signature-suite change.

mod closing;
mod handoff;
mod ordinary;

use super::*;
use crate::{
    Epochable, Viewable,
    multimmit::{
        config::{Profile, Protocol, Role, Tuning},
        machine::{ChainState, VoteBodyProgress},
        marshal::{
            OutputIndex,
            epochs::Epochs,
            handoff::{Delivery, Handoff},
        },
        mocks::{
            Bls, Committee, Fixture, FnDsa, RecordingReporter,
            cluster::{Cluster, ClusterOptions, LaunchSpec, Plane},
            keys::digest,
        },
        scheme::bls12381::Aggregate,
        types::{
            Activity, Anchor, BlockRef, ChainId, ChainProposal, DaCertificate, DigestedLeader,
            Extension, LeaderBlock, Lqc, PathLimits, Position, TipRecord, TransactionBlockHeader,
            VoteBody, genesis_history, genesis_tip_commitment,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode, Write};
use commonware_cryptography::{Sha256, bls12381::primitives::variant::MinPk, sha256::Digest as D};
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
};
use commonware_utils::{NZUsize, TestRng, test_rng};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc, time::Duration};

type Old = Bls<MinPk, Aggregate>;
type Next = FnDsa<FnDsa512>;
type Header = TransactionBlockHeader<D>;

fn committee<S: Fixture>(epoch: u64) -> Committee<S> {
    let mut committee = Committee::<S>::builder(epoch, 6)
        .payments(true)
        .producers(vec![Participant::new(0)])
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    let genesis = committee.config.genesis().clone();
    let parameters = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<S, D>(NonZeroU64::new(5).unwrap(), &genesis)
        .unwrap();
    let protocol = Protocol::from_parameters(Arc::new(parameters), genesis).unwrap();
    configure(&mut committee, protocol);
    committee
}

pub(crate) fn configure<S: Fixture>(committee: &mut Committee<S>, protocol: Protocol<D>) {
    (committee.signers, committee.verifier) = S::committee(
        &mut TestRng::new(protocol.epoch().get()),
        protocol.parameters(),
        &committee.network_keys,
    );
    committee.config = protocol;
}

fn leader<S: Fixture>(c: &Committee<S>, view: u64) -> LeaderBlock<S, D> {
    let genesis = c.config.genesis();
    let chain = ChainId::new(0);
    if c.codec().closing(View::new(view)) {
        return LeaderBlock::closing::<Sha256>(
            Round::new(c.config.epoch(), View::new(view)),
            genesis.vqc(),
            c.codec().successor.then_some(genesis.vqc()),
            TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                .unwrap(),
            c.codec(),
        )
        .unwrap();
    }
    let base = Anchor::Tip(genesis.tips()[0]);
    LeaderBlock::with_predecessor(
        Round::new(c.config.epoch(), View::new(view)),
        genesis.vqc(),
        c.codec().successor.then_some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        vec![ChainProposal::new(chain, base, vec![], 0).unwrap()],
        c.codec(),
    )
    .unwrap()
}

fn report(base: Option<&DaCertificate<Old, D>>, suffix: &[Header]) -> Bytes {
    let mut buf = crate::multimmit::types::report_buffer::<D>(None);
    base.cloned().write(&mut buf);
    suffix.write(&mut buf);
    buf.freeze()
}

fn vote_body<S: Fixture>(
    c: &Committee<S>,
    leader: DigestedLeader<'_, S, D>,
    report: Option<&Bytes>,
) -> VoteBody<D> {
    let mut body = VoteBody::for_leader(
        leader,
        vec![Position::new(0)],
        vec![Extension::empty()],
        c.codec(),
    )
    .unwrap();
    if let Some(bytes) = report {
        let mut signed = crate::multimmit::types::report_buffer(leader.block().predecessor());
        signed.extend_from_slice(&bytes[1..]);
        body = body.with_reports(signed.freeze());
    }
    body
}

fn quorum<S: Fixture>(c: &Committee<S>, leader: LeaderBlock<S, D>, reports: &[Bytes]) -> Lqc<S, D> {
    let subject = DigestedLeader::new::<Sha256>(&leader);
    let votes = c
        .signers
        .iter()
        .take(c.codec().view_quorum())
        .enumerate()
        .map(|(i, signer)| {
            signer
                .sign_vote(vote_body(c, subject, reports.get(i)))
                .unwrap()
        })
        .collect::<Vec<_>>();
    let proof = c
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    let decoded = Lqc::decode_cfg(proof.encode(), &c.codec()).unwrap();
    assert_eq!(proof, decoded);
    for (i, vote) in votes.iter().enumerate() {
        let expanded = decoded
            .tally()
            .vote(
                DigestedLeader::new::<Sha256>(decoded.leader()),
                Participant::from_usize(i),
                c.codec(),
            )
            .unwrap();
        assert_eq!(&expanded, vote.body());
    }
    decoded
}

fn child(c: &Committee<impl Fixture>, parent: BlockRef<D>, seed: u64) -> Header {
    crate::multimmit::types::Context::new(
        c.config.epoch(),
        parent.chain(),
        Height::new(parent.height().get() + 1),
        parent.digest(),
    )
    .unwrap()
    .payment(c.config.genesis().lqc())
    .header(digest(b"payment", seed))
}

fn close(c: &Committee<impl Fixture>, supporters: usize) -> Arc<Candidate<D>> {
    let one = child(c, c.config.genesis().tips()[0], 1);
    let two = child(c, one.block_ref::<Sha256>(), 2);
    let reports = (0..5)
        .map(|i| {
            let path = [one.clone(), two.clone()];
            report(None, &path[..if i < supporters { 2 } else { 1 }])
        })
        .collect::<Vec<_>>();
    let q = quorum(c, leader(c, 5), &reports);
    Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &q,
        &BTreeMap::new(),
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
}

/// A signed two-payment ending whose producer leaves before the BLS epoch.
pub(crate) fn departed_payments() -> Arc<Candidate<D>> {
    close(&committee::<Next>(8), 3)
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_conformance::Conformance;

    struct EpochBoundary;

    impl Conformance for EpochBoundary {
        async fn commit(seed: u64) -> Vec<u8> {
            let c = committee::<Old>(8);
            let first = child(&c, c.config.genesis().tips()[0], seed);
            let cert = c.da_certificate(first.clone());
            let reports = vec![report(Some(&cert), &[]); 5];
            let closing = quorum(&c, leader(&c, 5), &reports);
            let ending = Candidate::verify::<Sha256, _>(
                &c.config,
                &c.verifier,
                &closing,
                &BTreeMap::new(),
                &mut test_rng(),
                &Sequential,
            )
            .unwrap();
            let mut next = committee::<Old>(9);
            next.network_keys.clone_from(&c.network_keys);
            let opening = next
                .config
                .clone()
                .open_successor(&[Some(ChainId::new(0))], &[ending], |_| true)
                .unwrap();
            configure(&mut next, opening);
            let witness = quorum(&next, leader(&next, 5), &vec![report(None, &[]); 5]);
            let carried = c
                .transaction_header(ChainId::new(0), digest(b"ordinary", seed))
                .carry(next.config.epoch(), ChainId::new(1))
                .unwrap();
            let mut bytes = Vec::new();
            for header in [first, carried] {
                assert_eq!(Header::decode_cfg(header.encode(), &()).unwrap(), header);
                header.write(&mut bytes);
            }
            closing.write(&mut bytes);
            next.config.genesis().write(&mut bytes);
            witness.write(&mut bytes);
            bytes
        }
    }

    commonware_conformance::conformance_tests! {
        EpochBoundary => 4,
    }
}
