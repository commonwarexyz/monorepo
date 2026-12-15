use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    Epochable,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Error, PriorParticipation, Selected},
        marshal::epochs::Epochs,
        mocks::{Committee, Ed25519, Fixture as _},
        types::{
            Anchor, BlockRef, CertificateId, ChainProposal, ClosingReport, DigestedLeader,
            Extension, LeaderBlock, Lqc, PathLimits, Position, TipRecord, TransactionBlockHeader,
            ViewMessage, Vote, VoteBody, genesis_history,
        },
    },
    types::{Height, Round, View},
};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_utils::test_rng;
use std::{num::NonZeroU64, sync::Arc};

pub(crate) struct Fixture {
    pub(crate) old: Committee<Ed25519>,
    pub(crate) next: Committee<Ed25519>,
    pub(crate) candidate: Arc<Candidate<D>>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::with_prefix(0)
    }

    pub(crate) fn with_prefix(count: u64) -> Self {
        let count = u32::try_from(count).unwrap();
        let old = committee(7, count.max(2), if count == 0 { 1 } else { 2 });
        let next = committee(8, 2, if count == 0 { 1 } else { 3 });
        assert!(
            old.identities
                .iter()
                .all(|key| !next.identities.contains(key))
        );
        let candidate = if count == 0 {
            candidate(&old, old.config.genesis().tips().to_vec())
        } else {
            close_prefix(&old, count)
        };
        assert_eq!(candidate.through(), u64::from(count));
        assert_eq!(candidate.tail_len(), 0);
        Self {
            old,
            next,
            candidate,
        }
    }

    pub(crate) fn registry(&self) -> Epochs<Sha256> {
        let mut epochs = Epochs::default();
        epochs
            .register(self.old.config.clone(), self.old.verifier.clone())
            .unwrap();
        epochs
    }

    pub(crate) fn open(
        &self,
        holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<(Committee<Ed25519>, Selected<D>), Error> {
        let mut next = self.next.clone();
        next.config = next.config.open_successor(
            &vec![None; self.next.codec().chains()],
            PriorParticipation::fresh(next.identities.len()),
            std::slice::from_ref(&self.candidate),
            holds,
        )?;
        configure(&mut next);
        let selected = if self.candidate.through() == 0 {
            let proof = closing(
                &next,
                Some(self.candidate.id()),
                next.config.genesis().tips().to_vec(),
            );
            Selected::verify::<Sha256, _>(
                &next.config,
                &next.verifier,
                &proof,
                &mut test_rng(),
                &Sequential,
            )?
        } else {
            open_live(&next, &self.next.config, self.candidate.id())?
        };
        Ok((next, selected))
    }
}

fn open_live(
    committee: &Committee<Ed25519>,
    template: &Protocol<D>,
    predecessor: CertificateId<D>,
) -> Result<Selected<D>, Error> {
    let genesis = committee.config.genesis();
    assert_eq!(genesis.vqc(), predecessor);
    let tips = genesis.tips().to_vec();
    let initial = TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips.clone()).unwrap();
    let (leader, votes) = ordinary(
        committee,
        View::new(1),
        genesis.vqc(),
        predecessor,
        &initial,
        &[],
    );
    let proof = committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader.clone(), &votes, &Sequential)
        .unwrap();
    let selected = Selected::verify::<Sha256, _>(
        &committee.config,
        &committee.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )?;

    // Opening validators inherit the tips. Only the adopted successors vote for new payloads.
    let mut active = committee.clone();
    active.config = Protocol::resume(template.parameters().clone(), selected.checkpoint().clone())?;
    assert_eq!(active.config.genesis(), genesis);
    assert_eq!(active.config.predecessor(), Some(predecessor));
    configure(&mut active);
    let messages = votes.into_iter().map(ViewMessage::Vote).collect::<Vec<_>>();
    let parent = committee
        .verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), leader, &messages, &Sequential)
        .unwrap();
    let history = TipRecord::at_tips(parent.leader().history(), tips).unwrap();
    let first = active.config.start_index() + 1;
    let payloads = [first, first + 1].map(|amount| Sha256::hash(&[&amount.to_be_bytes()]));
    let (leader, votes) = ordinary(
        &active,
        View::new(2),
        parent.id::<Sha256>(),
        predecessor,
        &history,
        &payloads,
    );
    let proof = active
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    assert!(
        active
            .verifier
            .verify_lqc::<_, Sha256, _>(&mut test_rng(), &proof, &Sequential)
            .is_some()
    );
    Ok(selected)
}

fn ordinary(
    committee: &Committee<Ed25519>,
    view: View,
    parent: CertificateId<D>,
    predecessor: CertificateId<D>,
    history: &TipRecord<D>,
    payloads: &[D],
) -> (LeaderBlock<Ed25519, D>, Vec<Vote<Ed25519, D>>) {
    let codec = committee.codec();
    let proposals = history
        .tips()
        .iter()
        .enumerate()
        .map(|(index, &tip)| {
            let path = if index == 0 {
                payloads.to_vec()
            } else {
                Vec::new()
            };
            ChainProposal::new(tip.chain(), Anchor::Tip(tip), path, codec.pipeline_depth()).unwrap()
        })
        .collect();
    let leader = LeaderBlock::with_predecessor(
        Round::new(committee.config.epoch(), view),
        parent,
        Some(predecessor),
        history.commitment::<Sha256>(),
        proposals,
        codec,
    )
    .unwrap();
    let mut positions = vec![Position::new(0); codec.chains()];
    positions[0] = Position::new(payloads.len().try_into().unwrap());
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        positions,
        vec![Extension::empty(); codec.chains()],
        codec,
    )
    .unwrap();
    let votes = committee
        .signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| signer.sign_vote(body.clone()).unwrap())
        .collect();
    (leader, votes)
}

pub(crate) fn candidate(
    committee: &Committee<Ed25519>,
    tips: Vec<BlockRef<D>>,
) -> Arc<Candidate<D>> {
    verify_candidate(committee, &closing(committee, None, tips))
}

fn verify_candidate(committee: &Committee<Ed25519>, proof: &Lqc<Ed25519, D>) -> Arc<Candidate<D>> {
    Candidate::verify::<Sha256, _>(
        &committee.config,
        &committee.verifier,
        proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap()
}

fn close_prefix(committee: &Committee<Ed25519>, count: u32) -> Arc<Candidate<D>> {
    let genesis = committee.config.genesis();
    let codec = committee.codec();
    let mut tips = genesis.tips().to_vec();
    let initial = TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips.clone()).unwrap();
    let mut proposals = Vec::with_capacity(codec.chains());
    for tip in &mut tips {
        let anchor = *tip;
        let mut payloads = Vec::new();
        if anchor.chain().index() == 0 {
            for height in 1..=u64::from(count) {
                let payload = Sha256::hash(&[&height.to_be_bytes()]);
                *tip = TransactionBlockHeader::new(
                    genesis.epoch(),
                    anchor.chain(),
                    Height::new(height),
                    tip.digest(),
                    payload,
                )
                .unwrap()
                .block_ref::<Sha256>();
                payloads.push(payload);
            }
        }
        proposals.push(
            ChainProposal::new(
                anchor.chain(),
                Anchor::Tip(anchor),
                payloads,
                codec.pipeline_depth(),
            )
            .unwrap(),
        );
    }
    let history = initial.commitment::<Sha256>();
    let leader = LeaderBlock::new(
        Round::new(genesis.epoch(), View::new(1)),
        genesis.vqc(),
        history,
        proposals,
        codec,
    )
    .unwrap();
    let mut positions = vec![Position::new(0); codec.chains()];
    positions[0] = Position::new(count);
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(&leader),
        positions,
        vec![Extension::empty(); codec.chains()],
        codec,
    )
    .unwrap();
    let messages = committee
        .signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| ViewMessage::Vote(signer.sign_vote(body.clone()).unwrap()))
        .collect::<Vec<_>>();
    let parent = committee
        .verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), leader, &messages, &Sequential)
        .unwrap();
    let frozen = TipRecord::at_tips(history, tips).unwrap();
    let proof = closing_at(committee, View::new(2), parent.id::<Sha256>(), None, frozen);
    verify_candidate(committee, &proof)
}

fn committee(epoch: u64, depth: u32, closing_view: u64) -> Committee<Ed25519> {
    let mut committee = Committee::builder(epoch, 6)
        .limits(PathLimits::new(depth, 1))
        .build();
    let parameters = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Ed25519, D>(NonZeroU64::new(closing_view).unwrap())
        .unwrap();
    committee.config =
        Protocol::from_parameters(Arc::new(parameters), committee.config.genesis().clone())
            .unwrap();
    configure(&mut committee);
    committee
}

fn configure(committee: &mut Committee<Ed25519>) {
    (committee.signers, committee.verifier) = Ed25519::committee(
        &mut test_rng(),
        committee.config.parameters(),
        &committee.network_keys,
    );
}

fn closing(
    committee: &Committee<Ed25519>,
    predecessor: Option<CertificateId<D>>,
    tips: Vec<BlockRef<D>>,
) -> Lqc<Ed25519, D> {
    let genesis = committee.config.genesis();
    closing_at(
        committee,
        View::new(1),
        genesis.vqc(),
        predecessor,
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips).unwrap(),
    )
}

fn closing_at(
    committee: &Committee<Ed25519>,
    view: View,
    parent: CertificateId<D>,
    predecessor: Option<CertificateId<D>>,
    frozen: TipRecord<D>,
) -> Lqc<Ed25519, D> {
    let codec = committee.codec();
    let leader = LeaderBlock::closing::<Sha256>(
        Round::new(committee.config.epoch(), view),
        parent,
        predecessor,
        frozen,
        codec,
    )
    .unwrap();
    // The public vote constructor omits closing reports. Decode a vote with an empty report.
    let encoded = (
        leader.round(),
        leader.digest::<Sha256>(),
        vec![Position::new(0); codec.chains()],
        vec![Extension::<D>::empty(); codec.chains()],
        ClosingReport::<Ed25519, D>::new(vec![]).encode(),
    )
        .encode();
    let body = VoteBody::<D>::decode_cfg(encoded, &codec).unwrap();
    let votes = committee
        .signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| signer.sign_vote(body.clone()).unwrap())
        .collect::<Vec<_>>();
    committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap()
}
