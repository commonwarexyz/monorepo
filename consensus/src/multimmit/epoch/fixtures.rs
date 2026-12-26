//! Signed opening and closing transcripts shared by epoch tests and fuzzers.

use crate::{
    Epochable as _,
    multimmit::{
        config::Protocol,
        mocks::{Committee, Fixture},
        scheme::{Generic, Scheme},
        types::{
            Anchor, ChainProposal, CodecConfig, DigestedLeader, Extension, LeaderBlock, Lqc,
            PathLimits, Position, TipRecord, VoteBody, genesis_history, genesis_tip_commitment,
        },
    },
    types::{Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Sha256, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_utils::{TestRng, test_rng};
use std::{num::NonZeroU64, sync::Arc};

/// Builds a six-member payment committee with `chains` producers whose epoch closes at view 5.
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

/// Binds `committee` to `protocol` with signers and a verifier derived from the epoch number.
pub(crate) fn configure<S: Fixture>(committee: &mut Committee<S>, protocol: Protocol<D>) {
    (committee.signers, committee.verifier) = S::committee(
        &mut TestRng::new(protocol.epoch().get()),
        protocol.parameters(),
        &committee.network_keys,
    );
    committee.config = protocol;
}

/// Builds the leader block for `view`. A closing view yields a closing leader at the genesis
/// tips, and any other view extends every genesis tip with an empty proposal.
pub(crate) fn leader<S: Fixture>(c: &Committee<S>, view: u64) -> LeaderBlock<S, D> {
    leader_for(&c.config, view)
}

/// Builds the same proposal for suites whose signers require a running service.
pub(crate) fn leader_for<S: Scheme>(protocol: &Protocol<D>, view: u64) -> LeaderBlock<S, D> {
    let codec = protocol.codec_config();
    let genesis = protocol.genesis();
    if codec.closing(View::new(view)) {
        return LeaderBlock::closing::<Sha256>(
            Round::new(protocol.epoch(), View::new(view)),
            genesis.vqc(),
            codec.successor.then_some(genesis.vqc()),
            TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                .unwrap(),
            codec,
        )
        .unwrap();
    }
    let proposals = genesis
        .tips()
        .iter()
        .map(|&tip| ChainProposal::new(tip.chain(), Anchor::Tip(tip), vec![], 0).unwrap())
        .collect();
    LeaderBlock::with_predecessor(
        Round::new(protocol.epoch(), View::new(view)),
        genesis.vqc(),
        codec.successor.then_some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        proposals,
        codec,
    )
    .unwrap()
}

/// Builds a vote for `leader` at position zero with an empty extension on every chain,
/// carrying `report` when given.
pub(crate) fn vote_body<S: Fixture>(
    c: &Committee<S>,
    leader: DigestedLeader<'_, S, D>,
    report: Option<&Bytes>,
) -> VoteBody<D> {
    vote_body_for(c.codec(), leader, report)
}

pub(crate) fn vote_body_for<S: Scheme>(
    codec: CodecConfig,
    leader: DigestedLeader<'_, S, D>,
    report: Option<&Bytes>,
) -> VoteBody<D> {
    let mut body = VoteBody::for_leader(
        leader,
        vec![Position::new(0); codec.chains()],
        vec![Extension::empty(); codec.chains()],
        codec,
    )
    .unwrap();
    if let Some(bytes) = report {
        body = body.with_reports(bytes.clone());
    }
    body
}

/// Signs a view quorum of votes on `leader`, the `i`th carrying `reports[i]`, and returns
/// the assembled L-QC after checking that it and each vote survive a codec round trip.
pub(crate) fn quorum<S: Fixture>(
    c: &Committee<S>,
    leader: LeaderBlock<S, D>,
    reports: &[Bytes],
) -> Lqc<S, D> {
    quorum_for(&c.signers, &c.verifier, leader, reports)
}

/// Signs with the provided handles, including reserved one-time keys.
pub(crate) fn quorum_for<S: Scheme>(
    signers: &[Generic<S>],
    verifier: &Generic<S>,
    leader: LeaderBlock<S, D>,
    reports: &[Bytes],
) -> Lqc<S, D> {
    let codec = verifier.codec_config();
    let subject = DigestedLeader::new::<Sha256>(&leader);
    let votes = signers
        .iter()
        .take(codec.view_quorum())
        .enumerate()
        .map(|(i, signer)| {
            signer
                .sign_vote(vote_body_for(codec, subject, reports.get(i)))
                .unwrap()
        })
        .collect::<Vec<_>>();
    let proof = verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    let decoded = Lqc::decode_cfg(proof.encode(), &codec).unwrap();
    assert_eq!(proof, decoded);
    for (i, vote) in votes.iter().enumerate() {
        let expanded = decoded
            .tally()
            .vote(
                DigestedLeader::new::<Sha256>(decoded.leader()),
                Participant::from_usize(i),
                codec,
            )
            .unwrap();
        assert_eq!(&expanded, vote.body());
    }
    decoded
}
