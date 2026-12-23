use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    Epochable,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Error, PriorParticipation, Selected},
        marshal::epochs::Epochs,
        mocks::{Committee, Fixture as _, MlDsa},
        types::{
            Anchor, BlockRef, CertificateId, ChainId, ChainProposal, ClosingReport, Context,
            DigestedLeader, Extension, LeaderBlock, Lqc, PathLimits, PaymentReport, Position,
            ReportBase, TipRecord, TransactionBlockHeader, ViewMessage, Vote, VoteBody,
            genesis_history,
        },
    },
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_utils::test_rng;
use std::{num::NonZeroU64, sync::Arc};

const PAYMENT_CHAIN: ChainId = ChainId::new(1);
const PAYMENT_INPUT: u32 = 4;

pub(crate) struct Fixture {
    pub(crate) old: Committee<MlDsa>,
    pub(crate) next: Committee<MlDsa>,
    pub(crate) candidate: Arc<Candidate<D>>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::with_candidate(0, false)
    }

    pub(crate) fn with_payment() -> Self {
        Self::with_candidate(PAYMENT_INPUT - 1, true)
    }

    pub(super) fn with_candidate(count: u32, payment: bool) -> Self {
        let old = committee(7, count.max(2), if count == 0 { 1 } else { 2 }, payment);
        let next = committee(8, 2, if count == 0 { 1 } else { 3 }, false);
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
        assert_eq!(candidate.through(), u64::from(count) + u64::from(payment));
        assert_eq!(candidate.tail_len(), u64::from(payment));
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
    ) -> Result<(Committee<MlDsa>, Selected<D>), Error> {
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
            open_live(&next, self.candidate.id())?
        };
        Ok((next, selected))
    }
}

/// Returns the selected payment block if its header commits to the expected body.
pub(crate) fn payment(
    candidate: &Candidate<D>,
    reference: CertificateId<D>,
    expected: D,
) -> Option<BlockRef<D>> {
    if candidate.through() != u64::from(PAYMENT_INPUT) || candidate.tail_len() != 1 {
        return None;
    }
    let range = candidate.tail_ranges().next()?;
    let header = payment_header(candidate.epoch(), range.floor(), reference, expected);
    (range.tip() == header.block_ref::<Sha256>()).then_some(range.tip())
}

fn payment_header(
    epoch: Epoch,
    base: BlockRef<D>,
    reference: CertificateId<D>,
    payload: D,
) -> TransactionBlockHeader<D> {
    Context::new(epoch, PAYMENT_CHAIN, Height::new(1), base.digest())
        .unwrap()
        .payment(reference)
        .header(payload)
}

fn open_live(
    committee: &Committee<MlDsa>,
    predecessor: CertificateId<D>,
) -> Result<Selected<D>, Error> {
    // The opening view selects the predecessor before the successor orders new inputs.
    let (leader, votes, _) = first_view(committee, Some(predecessor), 0);
    let proof = committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    Selected::verify::<Sha256, _>(
        &committee.config,
        &committee.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
}

pub(crate) fn candidate(committee: &Committee<MlDsa>, tips: Vec<BlockRef<D>>) -> Arc<Candidate<D>> {
    verify_candidate(committee, &closing(committee, None, tips))
}

fn verify_candidate(committee: &Committee<MlDsa>, proof: &Lqc<MlDsa, D>) -> Arc<Candidate<D>> {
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

type FirstView = (LeaderBlock<MlDsa, D>, Vec<Vote<MlDsa, D>>, TipRecord<D>);

fn first_view(
    committee: &Committee<MlDsa>,
    predecessor: Option<CertificateId<D>>,
    count: u32,
) -> FirstView {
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
                let payload = input_digest(height);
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
    let leader = LeaderBlock::with_predecessor(
        Round::new(genesis.epoch(), View::new(1)),
        genesis.vqc(),
        predecessor,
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
    let votes = committee
        .signers
        .iter()
        .take(codec.view_quorum())
        .map(|signer| signer.sign_vote(body.clone()).unwrap())
        .collect();
    (leader, votes, TipRecord::at_tips(history, tips).unwrap())
}

fn input_digest(amount: u64) -> D {
    Sha256::hash(&[&amount.to_be_bytes()])
}

fn close_prefix(committee: &Committee<MlDsa>, count: u32) -> Arc<Candidate<D>> {
    let (leader, votes, frozen) = first_view(committee, None, count);
    let messages = votes.into_iter().map(ViewMessage::Vote).collect::<Vec<_>>();
    let parent = committee
        .verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), leader, &messages, &Sequential)
        .unwrap();
    let reports = if committee.config.payment_chain(PAYMENT_CHAIN) {
        let genesis = committee.config.genesis();
        let base = frozen.tips()[PAYMENT_CHAIN.index()];
        let header = payment_header(
            genesis.epoch(),
            base,
            genesis.lqc(),
            input_digest(u64::from(PAYMENT_INPUT)),
        );
        vec![PaymentReport::new(ReportBase::Inherited(base), vec![header], 1).unwrap()]
    } else {
        Vec::new()
    };
    let proof = closing_at(
        committee,
        View::new(2),
        parent.id::<Sha256>(),
        None,
        frozen,
        ClosingReport::new(reports),
    );
    verify_candidate(committee, &proof)
}

fn committee(epoch: u64, depth: u32, closing_view: u64, payment: bool) -> Committee<MlDsa> {
    const PARTICIPANTS: u32 = 6;
    let limits = PathLimits::new(depth, 1);
    let mut builder = Committee::builder(epoch, PARTICIPANTS).limits(limits);
    if payment {
        let mut chain_limits = vec![limits; PARTICIPANTS as usize];
        chain_limits[PAYMENT_CHAIN.index()] = PathLimits::new(0, 0);
        builder = builder.payments(true).chain_limits(chain_limits);
    }
    let mut committee = builder.build();
    let parameters = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<MlDsa, D>(NonZeroU64::new(closing_view).unwrap())
        .unwrap();
    committee.config =
        Protocol::from_parameters(Arc::new(parameters), committee.config.genesis().clone())
            .unwrap();
    configure(&mut committee);
    committee
}

fn configure(committee: &mut Committee<MlDsa>) {
    (committee.signers, committee.verifier) = MlDsa::committee(
        &mut commonware_utils::TestRng::new(committee.config.epoch().get()),
        committee.config.parameters(),
        &committee.network_keys,
    );
}

fn closing(
    committee: &Committee<MlDsa>,
    predecessor: Option<CertificateId<D>>,
    tips: Vec<BlockRef<D>>,
) -> Lqc<MlDsa, D> {
    let genesis = committee.config.genesis();
    closing_at(
        committee,
        View::new(1),
        genesis.vqc(),
        predecessor,
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips).unwrap(),
        ClosingReport::new(Vec::new()),
    )
}

fn closing_at(
    committee: &Committee<MlDsa>,
    view: View,
    parent: CertificateId<D>,
    predecessor: Option<CertificateId<D>>,
    frozen: TipRecord<D>,
    report: ClosingReport<MlDsa, D>,
) -> Lqc<MlDsa, D> {
    let codec = committee.codec();
    let leader = LeaderBlock::closing::<Sha256>(
        Round::new(committee.config.epoch(), view),
        parent,
        predecessor,
        frozen,
        codec,
    )
    .unwrap();
    // The public vote constructor omits closing reports.
    let encoded = (
        leader.round(),
        leader.digest::<Sha256>(),
        vec![Position::new(0); codec.chains()],
        vec![Extension::<D>::empty(); codec.chains()],
        report.encode(),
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
