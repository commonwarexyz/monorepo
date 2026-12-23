//! A complete epoch committee with deterministic key material.

use super::{
    NAMESPACE,
    keys::{Fixture, test_config},
};
use crate::{
    Epochable as _,
    multimmit::{
        algebra::VqcExtraction,
        config::{LeaderSchedule, Protocol},
        scheme::Generic,
        types::{
            Anchor, CertificateId, ChainId, ChainProposal, CodecConfig, DaCertificate, DaVote,
            DigestedLeader, Extension, LeaderBlock, Lqc, NoVote, Nullification, Nullify,
            PathLimits, Position, SignedLeaderBlock, SignedTransactionBlock, TipRecord,
            TransactionBlockHeader, ViewMessage, Vote, VoteBody, Vqc, genesis_tip_commitment,
        },
    },
    types::{Height, Round, View},
};
use commonware_cryptography::{Sha256, Signer as _, ed25519, sha256::Digest as Sha256Digest};
use commonware_parallel::Sequential;
use commonware_utils::{Participant, TestRng, test_rng};
use std::{marker::PhantomData, sync::Arc};

/// One complete epoch committee dealt for a [`Fixture`] suite.
#[derive(Clone)]
pub struct Committee<S: Fixture> {
    /// The validated immutable epoch configuration.
    pub config: Protocol<Sha256Digest>,
    /// Authenticated network identities in participant order.
    pub identities: Vec<ed25519::PublicKey>,
    /// Network private keys in participant order.
    pub network_keys: Vec<ed25519::PrivateKey>,
    /// One signing scheme per participant, in participant order.
    pub signers: Vec<Generic<S>>,
    /// A keyless verification scheme for observers.
    pub verifier: Generic<S>,
}

/// Builds a [`Committee`] with deterministic keys derived from a seed.
///
/// Unless set otherwise, the committee signs under the mock namespace and each participant produces
/// the chain at its own index. Every chain has pipeline depth two and extension bound one, payment
/// chains are off, and leaders rotate round-robin.
pub struct CommitteeBuilder<S: Fixture> {
    seed: u64,
    participants: u32,
    namespace: Vec<u8>,
    producers: Option<Vec<Participant>>,
    limits: PathLimits,
    chain_limits: Option<Vec<PathLimits>>,
    payments: bool,
    leaders: Option<LeaderSchedule>,
    _variant: PhantomData<S>,
}

impl<S: Fixture> CommitteeBuilder<S> {
    /// Signs under `namespace`.
    pub fn namespace(mut self, namespace: &[u8]) -> Self {
        self.namespace = namespace.to_vec();
        self
    }

    /// Assigns one producer chain to each entry of `producers`, in chain order.
    pub fn producers(mut self, producers: Vec<Participant>) -> Self {
        self.producers = Some(producers);
        self
    }

    /// Bounds every chain's proposal pipelines and vote extensions by `limits`.
    pub const fn limits(mut self, limits: PathLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Bounds each chain by its own entry of `limits`, in chain order.
    pub fn chain_limits(mut self, limits: Vec<PathLimits>) -> Self {
        self.chain_limits = Some(limits);
        self
    }

    /// Enables or disables payment chains.
    ///
    /// With payments on, every chain with `d = 0` and `e = 0` is a
    /// [payment chain](crate::multimmit::config::Parameters::payment_chain).
    pub const fn payments(mut self, payments: bool) -> Self {
        self.payments = payments;
        self
    }

    /// Elects leaders by `leaders`.
    pub fn leaders(mut self, leaders: LeaderSchedule) -> Self {
        self.leaders = Some(leaders);
        self
    }

    /// Deals the committee's keys and builds it.
    ///
    /// # Panics
    ///
    /// Panics if the settings do not describe a valid epoch configuration.
    pub fn build(self) -> Committee<S> {
        let producers = self
            .producers
            .unwrap_or_else(|| (0..self.participants).map(Participant::new).collect());
        let config = test_config(
            self.seed,
            &self.namespace,
            self.participants,
            producers,
            self.limits,
        );
        let mut parameters = Arc::unwrap_or_clone(Arc::clone(config.parameters()))
            .with_payments(self.payments)
            .expect("the epoch has no closing view yet");
        if let Some(limits) = self.chain_limits {
            parameters = parameters
                .with_chain_limits(limits)
                .expect("chain limits must name one path limit per chain");
        }
        let config = Protocol::from_parameters(Arc::new(parameters), config.genesis().clone())
            .expect("parameters must keep their genesis");
        let mut network_keys = (0..self.participants)
            .map(|index| ed25519::PrivateKey::from_seed(self.seed ^ (u64::from(index) + 1)))
            .collect::<Vec<_>>();
        network_keys.sort_by_key(|key| key.public_key());
        let identities = network_keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>();
        let (signers, verifier) = S::committee(
            &mut TestRng::new(self.seed),
            config.parameters(),
            &network_keys,
        );

        let committee = Committee {
            config,
            identities,
            network_keys,
            signers,
            verifier,
        };
        match self.leaders {
            Some(leaders) => committee.with_leaders(leaders),
            None => committee,
        }
    }
}

impl<S: Fixture> Committee<S> {
    /// Starts building a committee of `participants` with deterministic keys derived from `seed`.
    pub fn builder(seed: u64, participants: u32) -> CommitteeBuilder<S> {
        CommitteeBuilder {
            seed,
            participants,
            namespace: NAMESPACE.to_vec(),
            producers: None,
            limits: PathLimits::new(2, 1),
            chain_limits: None,
            payments: false,
            leaders: None,
            _variant: PhantomData,
        }
    }

    /// Returns this committee with an explicit leader schedule.
    ///
    /// Schemes are rebuilt so the leader each scheme signs and verifies matches the machine's.
    fn with_leaders(self, leaders: LeaderSchedule) -> Self {
        let config = self
            .config
            .with_leaders(leaders)
            .expect("schedule must match the committee");
        let parameters = config.parameters();
        let signers = self
            .signers
            .into_iter()
            .map(|scheme| scheme.with_parameters(Arc::clone(parameters)))
            .collect();
        let verifier = self.verifier.with_parameters(Arc::clone(parameters));
        Self {
            config,
            signers,
            verifier,
            ..self
        }
    }

    /// Returns the bounded codec configuration for the epoch.
    pub const fn codec(&self) -> CodecConfig {
        self.config.codec_config()
    }

    /// Returns a height-one transaction-block header for `chain`.
    pub fn transaction_header(
        &self,
        chain: ChainId,
        commitment: Sha256Digest,
    ) -> TransactionBlockHeader<Sha256Digest> {
        let parent = self.config.genesis().tips()[chain.get() as usize];
        TransactionBlockHeader::new(
            self.config.epoch(),
            chain,
            Height::new(1),
            parent.digest(),
            commitment,
        )
        .expect("height one must be a live header")
    }

    /// Returns a producer-signed height-one transaction block for `chain`.
    pub fn signed_block(
        &self,
        chain: ChainId,
        commitment: Sha256Digest,
    ) -> SignedTransactionBlock<S, Sha256Digest> {
        let producer = self
            .config
            .producer(chain)
            .expect("producer chain must be configured");
        self.signers[producer.get() as usize]
            .sign_transaction_block(self.transaction_header(chain, commitment))
            .expect("producer must own its chain")
    }

    /// Returns `signer`'s data-availability share for `header`.
    pub fn da_vote(
        &self,
        signer: Participant,
        header: TransactionBlockHeader<Sha256Digest>,
    ) -> DaVote<S, Sha256Digest> {
        self.signers[signer.get() as usize]
            .sign_da_vote(header)
            .expect("signer must hold a DA share")
    }

    /// Returns a DA certificate for `header` recovered from the first DA quorum's shares.
    pub fn da_certificate(
        &self,
        header: TransactionBlockHeader<Sha256Digest>,
    ) -> DaCertificate<S, Sha256Digest> {
        let quorum = self.codec().da_quorum();
        let votes = self
            .signers
            .iter()
            .take(quorum)
            .map(|signer| {
                signer
                    .sign_da_vote(header.clone())
                    .expect("signer must hold a DA share")
            })
            .collect::<Vec<_>>();
        self.verifier
            .assemble_da_certificate_optimistic(&mut test_rng(), &votes, &Sequential)
            .expect("a DA quorum must recover its certificate")
    }

    /// Returns `signer`'s abstention for `view`.
    pub fn novote(&self, signer: Participant, view: View) -> NoVote<S> {
        self.signers[signer.get() as usize]
            .sign_novote(Round::new(self.config.epoch(), view))
            .expect("signer must hold an ordinary key")
    }

    /// Returns `signer`'s nullification share for `view`.
    pub fn nullify(&self, signer: Participant, view: View) -> Nullify<S> {
        self.signers[signer.get() as usize]
            .sign_nullify(Round::new(self.config.epoch(), view))
            .expect("signer must hold a nullification share")
    }

    /// Recovers a complete nullification for `view` from the first `2f + 1` signers.
    pub fn nullification(&self, view: View) -> Nullification<S> {
        let shares = (0..self.codec().nullification_quorum())
            .map(|signer| self.nullify(Participant::from_usize(signer), view))
            .collect::<Vec<_>>();
        self.verifier
            .assemble_nullification(&mut test_rng(), &shares, &Sequential)
            .expect("a quorum of valid shares must recover")
    }

    /// Returns the scheduled leader's signed empty proposal for `view` above `parent`.
    pub fn leader_block_with_parent(
        &self,
        view: View,
        parent: &Vqc<S, Sha256Digest>,
    ) -> SignedLeaderBlock<S, Sha256Digest> {
        let (tips, _) = VqcExtraction::new::<Sha256, S>(parent, self.codec())
            .expect("fixture parent V-QC must extract")
            .into_parts();
        let history = TipRecord::new(
            parent.leader().history(),
            tips.blocks().to_vec(),
            parent.leader().proposed_heights(),
        )
        .expect("fixture tips must be canonical")
        .commitment::<Sha256>();
        self.empty_leader_block(view, parent.id::<Sha256>(), history)
    }

    /// Returns the scheduled leader's signed empty proposal for `view`, anchored at genesis.
    pub fn leader_block(&self, view: View) -> SignedLeaderBlock<S, Sha256Digest> {
        let genesis = self.config.genesis();
        let history = genesis_tip_commitment::<Sha256>(genesis);
        self.empty_leader_block(view, genesis.vqc(), history)
    }

    /// Returns the scheduled leader's signed empty proposal for `view` above `parent`, committing
    /// to `history`.
    pub(crate) fn empty_leader_block(
        &self,
        view: View,
        parent: CertificateId<Sha256Digest>,
        history: Sha256Digest,
    ) -> SignedLeaderBlock<S, Sha256Digest> {
        let codec = self.codec();
        let proposals = self
            .config
            .genesis()
            .tips()
            .iter()
            .enumerate()
            .map(|(chain, tip)| {
                ChainProposal::new(
                    ChainId::new(chain as u32),
                    Anchor::Tip(*tip),
                    Vec::new(),
                    codec.pipeline_depth(),
                )
                .expect("empty proposal must be valid")
            })
            .collect();
        let block = LeaderBlock::new(
            Round::new(self.config.epoch(), view),
            parent,
            history,
            proposals,
            codec,
        )
        .expect("anchored proposal must be valid");
        let leader = self.config.leader(view);
        self.signers[leader.get() as usize]
            .sign_leader_block(block)
            .expect("scheduled leader must sign its proposal")
    }

    /// Returns `signer`'s complete zero-position vote for `block`.
    pub fn vote(
        &self,
        signer: Participant,
        block: &SignedLeaderBlock<S, Sha256Digest>,
    ) -> Vote<S, Sha256Digest> {
        let codec = self.codec();
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(block.block()),
            vec![Position::new(0); codec.chains()],
            vec![Extension::empty(); codec.chains()],
            codec,
        )
        .expect("zero positions must be valid for an empty proposal");
        self.signers[signer.get() as usize]
            .sign_vote(body)
            .expect("signer must hold an ordinary key")
    }

    /// Assembles a V-QC for `view` from the first `n - f` signers' votes.
    pub fn vqc(&self, view: View) -> Vqc<S, Sha256Digest> {
        let block = self.leader_block(view);
        let messages = (0..self.codec().view_quorum())
            .map(|signer| ViewMessage::Vote(self.vote(Participant::from_usize(signer), &block)))
            .collect::<Vec<_>>();
        self.verifier
            .assemble_vqc::<_, Sha256, _>(
                &mut test_rng(),
                block.block().clone(),
                &messages,
                &Sequential,
            )
            .expect("a quorum of valid votes must aggregate")
    }

    /// Assembles an L-QC for `view` from the first `n - f` signers' votes.
    pub fn lqc(&self, view: View) -> Lqc<S, Sha256Digest> {
        let block = self.leader_block(view);
        let votes = (0..self.codec().view_quorum())
            .map(|signer| self.vote(Participant::from_usize(signer), &block))
            .collect::<Vec<_>>();
        self.verifier
            .assemble_lqc::<_, Sha256, _>(
                &mut test_rng(),
                block.block().clone(),
                &votes,
                &Sequential,
            )
            .expect("a quorum of valid votes must aggregate")
    }
}

#[cfg(test)]
mod tests {
    use super::Committee;
    use crate::{
        Epochable as _,
        multimmit::{config::LeaderSchedule, mocks::FnDsa},
        types::{Attributable as _, Participant, View},
    };

    #[test]
    fn every_seed_deals_a_committee() {
        for seed in [0, u64::MAX] {
            let committee = Committee::<FnDsa>::builder(seed, 6).build();
            assert_eq!(committee.config.epoch().get(), seed);
        }
    }

    #[test]
    fn leader_block_follows_the_configured_schedule() {
        let participants = 6u32;
        let reversed = LeaderSchedule::from_order(
            (0..participants).rev().map(Participant::new).collect(),
            participants as usize,
        )
        .unwrap();
        let committee = Committee::<FnDsa>::builder(78, participants)
            .leaders(reversed)
            .build();
        for view in (1..=u64::from(participants)).map(View::new) {
            let block = committee.leader_block(view);
            assert_eq!(block.signer(), committee.config.leader(view));
        }
    }
}
