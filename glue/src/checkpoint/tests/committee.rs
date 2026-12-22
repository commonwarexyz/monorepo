use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Error, PriorParticipation, Selected},
        marshal::epochs::Epochs,
        mocks::{Committee, Fixture as _, MlDsa},
        types::{
            BlockRef, CertificateId, ClosingReport, Extension, LeaderBlock, Lqc, Position,
            TipRecord, VoteBody, genesis_history,
        },
    },
    types::{Round, View},
};
use commonware_cryptography::{Sha256, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_utils::{TestRng, test_rng};
use std::{num::NonZeroU64, sync::Arc};

pub(super) struct Fixture {
    pub(super) old: Committee<MlDsa>,
    pub(super) next: Committee<MlDsa>,
    pub(super) candidate: Arc<Candidate<D>>,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let old = committee(7);
        let next = committee(8);
        assert!(
            old.identities
                .iter()
                .all(|key| !next.identities.contains(key))
        );
        let candidate = candidate(&old, old.config.genesis().tips().to_vec());
        Self {
            old,
            next,
            candidate,
        }
    }

    pub(super) fn registry(&self) -> Epochs<Sha256> {
        let mut epochs = Epochs::default();
        epochs
            .register(self.old.config.clone(), self.old.verifier.clone())
            .unwrap();
        epochs
    }

    pub(super) fn open(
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
        let selected = Selected::verify::<Sha256, _>(
            &next.config,
            &next.verifier,
            &closing(
                &next,
                Some(self.candidate.id()),
                next.config.genesis().tips().to_vec(),
            ),
            &mut test_rng(),
            &Sequential,
        )?;
        Ok((next, selected))
    }
}

pub(super) fn candidate(committee: &Committee<MlDsa>, tips: Vec<BlockRef<D>>) -> Arc<Candidate<D>> {
    Candidate::verify::<Sha256, _>(
        &committee.config,
        &committee.verifier,
        &closing(committee, None, tips),
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap()
}

fn committee(epoch: u64) -> Committee<MlDsa> {
    let mut committee = Committee::builder(epoch, 6).build();
    let parameters = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<MlDsa, D>(NonZeroU64::MIN)
        .unwrap();
    committee.config =
        Protocol::from_parameters(Arc::new(parameters), committee.config.genesis().clone())
            .unwrap();
    configure(&mut committee);
    committee
}

fn configure(committee: &mut Committee<MlDsa>) {
    (committee.signers, committee.verifier) = MlDsa::committee(
        &mut TestRng::new(committee.config.genesis().epoch().get()),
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
    let codec = committee.codec();
    let leader = LeaderBlock::closing::<Sha256>(
        Round::new(genesis.epoch(), View::new(1)),
        genesis.vqc(),
        predecessor,
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), tips).unwrap(),
        codec,
    )
    .unwrap();
    // The public vote constructor omits closing reports. Decode a vote with an empty report.
    let encoded = (
        leader.round(),
        leader.digest::<Sha256>(),
        vec![Position::new(0); codec.chains()],
        vec![Extension::<D>::empty(); codec.chains()],
        ClosingReport::<MlDsa, D>::new(vec![]).encode(),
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
