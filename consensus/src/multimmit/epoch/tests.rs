//! Real signed quorums across a committee and signature-suite change.

mod authority;
mod checkpoint;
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
            Activity, Anchor, BlockRef, ChainId, ChainProposal, ClosingReport, ClosingReportConfig,
            DaCertificate, DigestedLeader, Extension, LeaderBlock, Lqc, PathLimits, PaymentReport,
            Position, ReportBase, TipRecord, TransactionBlockHeader, VoteBody, genesis_history,
            genesis_tip_commitment,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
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

fn bind_limits<S: Fixture>(
    protocol: &Protocol<D>,
    scheme: &crate::multimmit::scheme::Generic<S>,
) -> SealLimits {
    let role = scheme.me().map_or(Role::Observer, Role::Validator);
    let profile = Profile::new::<S>(protocol.clone(), role, Tuning::default()).unwrap();
    SealLimits::from_profile(&profile, scheme).unwrap()
}

fn close_empty_ordinary<S: Fixture>(c: &Committee<S>) -> Arc<Candidate<D>> {
    let proof = quorum(
        c,
        leader(c, 5),
        &vec![empty_report(c); c.codec().view_quorum()],
    );
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

fn committee<S: Fixture>(epoch: u64) -> Committee<S> {
    payment_committee(epoch, 1)
}

pub(crate) fn payment_committee<S: Fixture>(epoch: u64, chains: usize) -> Committee<S> {
    let mut committee = Committee::<S>::builder(epoch, 6)
        .payments(true)
        .producers((0..chains).map(Participant::from_usize).collect())
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    let genesis = committee.config.genesis().clone();
    let parameters = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<S, D>(NonZeroU64::new(5).unwrap())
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
    let proposals = genesis
        .tips()
        .iter()
        .map(|&tip| ChainProposal::new(tip.chain(), Anchor::Tip(tip), vec![], 0).unwrap())
        .collect();
    LeaderBlock::with_predecessor(
        Round::new(c.config.epoch(), View::new(view)),
        genesis.vqc(),
        c.codec().successor.then_some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        proposals,
        c.codec(),
    )
    .unwrap()
}

fn report<S: Fixture>(base: ReportBase<S, D>, suffix: &[Header]) -> Bytes {
    ClosingReport::new(vec![
        PaymentReport::new(base, suffix.to_vec(), suffix.len()).unwrap(),
    ])
    .encode()
}

fn inherited_report<S: Fixture>(tip: BlockRef<D>, suffix: &[Header]) -> Bytes {
    report::<S>(ReportBase::Inherited(tip), suffix)
}

fn certified_report<S: Fixture>(cert: &DaCertificate<S, D>, suffix: &[Header]) -> Bytes {
    report::<S>(ReportBase::Certified(cert.clone()), suffix)
}

pub(crate) fn empty_report<S: Fixture>(c: &Committee<S>) -> Bytes {
    let chains = c
        .codec()
        .chain_ids()
        .filter(|chain| c.config.payment_chain(*chain))
        .map(|chain| {
            PaymentReport::new(
                ReportBase::Inherited(c.config.genesis().tips()[chain.index()]),
                Vec::new(),
                0,
            )
            .unwrap()
        })
        .collect();
    ClosingReport::<S, D>::new(chains).encode()
}

fn vote_body<S: Fixture>(
    c: &Committee<S>,
    leader: DigestedLeader<'_, S, D>,
    report: Option<&Bytes>,
) -> VoteBody<D> {
    let mut body = VoteBody::for_leader(
        leader,
        vec![Position::new(0); c.codec().chains()],
        vec![Extension::empty(); c.codec().chains()],
        c.codec(),
    )
    .unwrap();
    if let Some(bytes) = report {
        body = body.with_reports(bytes.clone());
    }
    body
}

pub(crate) fn quorum<S: Fixture>(
    c: &Committee<S>,
    leader: LeaderBlock<S, D>,
    reports: &[Bytes],
) -> Lqc<S, D> {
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

pub(crate) fn close<S: Fixture>(c: &Committee<S>, supporters: usize) -> Arc<Candidate<D>> {
    let initial = c.config.genesis().tips()[0];
    let one = child(c, initial, 1);
    let two = child(c, one.block_ref::<Sha256>(), 2);
    let reports = (0..5)
        .map(|i| {
            let path = [one.clone(), two.clone()];
            inherited_report::<S>(initial, &path[..if i < supporters { 2 } else { 1 }])
        })
        .collect::<Vec<_>>();
    let q = quorum(c, leader(c, 5), &reports);
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

/// A signed two-payment ending whose producer leaves before the BLS epoch.
pub(crate) fn departed_payments() -> Arc<Candidate<D>> {
    close(&committee::<Next>(8), 3)
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_codec::Write;
    use commonware_conformance::Conformance;

    struct EpochBoundary;

    impl Conformance for EpochBoundary {
        async fn commit(seed: u64) -> Vec<u8> {
            let c = committee::<Old>(8);
            let first = child(&c, c.config.genesis().tips()[0], seed);
            let cert = c.da_certificate(first.clone());
            let reports = vec![certified_report(&cert, &[]); 5];
            let closing = quorum(&c, leader(&c, 5), &reports);
            let ending = Candidate::verify::<Sha256, _>(
                &c.config,
                &c.verifier,
                &closing,
                &mut test_rng(),
                &Sequential,
            )
            .unwrap()
            .finish()
            .unwrap();
            let mut next = committee::<Old>(9);
            next.network_keys.clone_from(&c.network_keys);
            let opening = next
                .config
                .clone()
                .open_successor(
                    &[Some(ChainId::new(0))],
                    PriorParticipation::ImmediatePredecessor,
                    &[ending],
                    |_| true,
                )
                .unwrap();
            configure(&mut next, opening);
            let witness = quorum(&next, leader(&next, 5), &vec![empty_report(&next); 5]);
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
