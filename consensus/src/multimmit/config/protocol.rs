//! The consensus-critical parameters and genesis of one epoch.

use super::Error;
use crate::{
    Epochable,
    multimmit::types::{
        ChainId, ChainLimits, CodecConfig, CodecConfigError, EpochGenesis, PathLimits,
    },
    types::{Epoch, Participant, Round, View},
};
use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::Digest;
use commonware_utils::{Faults as _, N5f1};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

/// A deterministic view-to-leader schedule for one epoch.
///
/// Multimmit fixes one leader per view from an immutable rotation, so the schedule is a plain
/// cycle of participants that every node evaluates identically. [`LeaderSchedule::round_robin`] is
/// the protocol default; [`LeaderSchedule::from_fn`] materializes any deterministic leader
/// function whose schedule repeats with the committee period.
///
/// Randomized election is not supported; the
/// [proposal transition](crate::multimmit::docs::state_machine#proposal) explains why.
///
/// The schedule is consensus-critical: changing it requires a new deployment namespace (see
/// [`Parameters::new`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderSchedule(Arc<[Participant]>);

impl LeaderSchedule {
    /// Returns the protocol default: participant `view % n` leads `view`.
    ///
    /// # Errors
    ///
    /// Returns an error if `participants` is zero or exceeds `u32::MAX`.
    pub fn round_robin(participants: usize) -> Result<Self, Error> {
        participant_count(participants)?;
        Self::from_order(
            (0..participants).map(Participant::from_usize).collect(),
            participants,
        )
    }

    /// Materializes the schedule `elect` returns for `epoch`.
    ///
    /// `elect` maps a round to its leader, for example a simplex
    /// [`RoundRobinElector`](crate::simplex::elector::RoundRobinElector) called without a
    /// certificate. It is evaluated once per view over one committee period and must repeat with
    /// that period, which every rotation-style schedule does. A function that does not repeat
    /// cannot be expressed as an immutable epoch schedule and is rejected.
    pub fn from_fn(
        elect: impl Fn(Round) -> Participant,
        epoch: Epoch,
        participants: usize,
    ) -> Result<Self, Error> {
        participant_count(participants)?;
        let period = participants as u64;
        let mut order = Vec::with_capacity(participants);
        for view in 0..period {
            let leader = elect(Round::new(epoch, View::new(view)));
            if leader.get() as usize >= participants {
                return Err(Error::LeaderSchedule);
            }
            order.push(leader);
        }
        // Reject a schedule that does not repeat with the committee period: it could not be stored
        // as one immutable cycle without silently changing the leader of later views.
        for view in period..(period * 2) {
            let expected = order[(view % period) as usize];
            if elect(Round::new(epoch, View::new(view))) != expected {
                return Err(Error::LeaderSchedule);
            }
        }
        Self::from_order(order, participants)
    }

    /// Returns an explicit rotation over a committee of `participants` members.
    ///
    /// # Errors
    ///
    /// Returns an error if `participants` is zero or exceeds `u32::MAX`, or if `order` has a
    /// different length, names a non-member, or contains fewer than `f + 1` distinct committee
    /// members.
    pub fn from_order(order: Vec<Participant>, participants: usize) -> Result<Self, Error> {
        let schedule = Self(order.into());
        schedule.validate(participants)?;
        Ok(schedule)
    }

    fn validate(&self, participants: usize) -> Result<(), Error> {
        let participants_u32 = participant_count(participants)?;
        if self.0.len() != participants {
            return Err(Error::LeaderSchedule);
        }

        let required = (N5f1::max_faults(participants_u32) + 1) as usize;
        let mut distinct = HashSet::with_capacity(required);
        for &participant in self.0.iter() {
            if participant.get() >= participants_u32 {
                return Err(Error::LeaderSchedule);
            }
            if distinct.len() < required {
                distinct.insert(participant);
            }
        }
        if distinct.len() < required {
            return Err(Error::LeaderSchedule);
        }

        Ok(())
    }

    /// Returns the leader of `view`.
    pub fn leader(&self, view: View) -> Participant {
        self.0[(view.get() % self.0.len() as u64) as usize]
    }
}

/// Returns `participants` as a protocol identifier count, rejecting the counts
/// [`CodecConfig::new`] rejects with the same errors.
fn participant_count(participants: usize) -> Result<u32, Error> {
    if participants == 0 {
        return Err(CodecConfigError::ZeroParticipants.into());
    }
    u32::try_from(participants)
        .map_err(|_| CodecConfigError::TooManyParticipants(participants).into())
}

/// The consensus-critical parameters of one epoch, apart from its genesis.
///
/// A signing [`Scheme`](crate::multimmit::scheme::Generic) holds these, and an
/// engine builds its [`Protocol`] from the scheme's copy, so the two cannot disagree.
///
/// # Payment chains
///
/// By default every chain shares one [`PathLimits`]. A deployment that runs payment chains gives
/// them `d = 0` and `e = 0` with [`Self::with_chain_limits`] and turns payments on with
/// [`Self::with_payments`] (see [`Self::payment_chain`]). The signing suite's DA certificates must
/// then reveal their signers, so the producer can count `n - f` of them into a receipt.
///
/// Every chain sends its DA votes to its producer, which assembles the `n - 2f` certificate that
/// placement, the DA window, and DA-vote eligibility use, and broadcasts it. A payment chain's
/// producer keeps collecting votes after its certificate and forms an `n - f` receipt for a
/// client. Nothing uncertified is placed on a payment chain, and the ordering sweep visits its
/// positions before the ordinary chains'.
///
/// A payment chain's `d` only stops proposals from placing uncertified blocks. Its pipeline
/// window (`d_DA`, [`PathLimits::with_pipeline_window`]) can stay wide, so its producer keeps
/// sending blocks without waiting for each certificate.
///
/// ```
/// # use commonware_consensus::{
/// #     multimmit::{config::Parameters, types::{ChainId, PathLimits}},
/// #     types::{Epoch, Participant},
/// # };
/// let producers = (0..3).map(Participant::new).collect();
/// let pipelined = PathLimits::new(8, 4);
/// let payments = PathLimits::new(0, 0).with_pipeline_window(8)?;
/// let parameters = Parameters::new(Epoch::new(1), b"_EXAMPLE", 6, producers, pipelined)?
///     .with_chain_limits(vec![payments, pipelined, pipelined])?
///     .with_payments(true);
/// assert_eq!(parameters.limits(), pipelined);
/// assert!(parameters.payment_chain(ChainId::new(0)));
/// assert!(!parameters.payment_chain(ChainId::new(1)));
/// # Ok::<_, commonware_consensus::multimmit::config::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameters {
    epoch: Epoch,
    namespace: Bytes,
    codec_config: CodecConfig,
    chain_limits: ChainLimits,
    producers: Arc<[Participant]>,
    leaders: LeaderSchedule,
    payments: bool,
    initial: Option<Arc<[Bytes]>>,
    // A closing vote can arrive before its leader. Resolve its signed
    // predecessor independently of this validator's proposal preference.
    bases: Arc<BTreeMap<Bytes, Vec<Bytes>>>,
    origins: Arc<[Vec<(Epoch, ChainId)>]>,
}

impl Parameters {
    /// Validates and creates the parameters of an epoch with a round-robin leader schedule.
    ///
    /// `namespace` identifies the deployment. It must be globally unique and change whenever any
    /// consensus-critical configuration changes. Deployments should derive it from a digest of
    /// their configuration manifest. Participant `i` produces chain `j` when `producers[j] == i`.
    /// Every chain uses `limits` until [`Self::with_chain_limits`] replaces them.
    pub fn new(
        epoch: Epoch,
        namespace: &[u8],
        participants: usize,
        producers: Vec<Participant>,
        limits: PathLimits,
    ) -> Result<Self, Error> {
        let codec_config = CodecConfig::new(participants, producers.len(), limits)?;
        let mut unique = HashSet::with_capacity(producers.len());
        for &producer in &producers {
            if producer.get() as usize >= participants {
                return Err(Error::ProducerOutOfRange(producer));
            }
            if !unique.insert(producer) {
                return Err(Error::DuplicateProducer(producer));
            }
        }

        Ok(Self {
            epoch,
            namespace: Bytes::copy_from_slice(namespace),
            codec_config,
            chain_limits: ChainLimits::uniform(limits, producers.len()),
            producers: producers.into(),
            leaders: LeaderSchedule::round_robin(participants)?,
            payments: false,
            initial: None,
            bases: Arc::default(),
            origins: Arc::default(),
        })
    }

    /// Replaces the shared path limits with one [`PathLimits`] per producer chain, in chain order.
    ///
    /// # Errors
    ///
    /// Returns an error unless `limits` names exactly one entry per producer chain.
    pub fn with_chain_limits(mut self, limits: Vec<PathLimits>) -> Result<Self, Error> {
        if self.initial.is_some() {
            return Err(Error::EpochConfiguration);
        }
        if limits.len() != self.producers.len() {
            return Err(Error::ChainLimits {
                expected: self.producers.len(),
                actual: limits.len(),
            });
        }
        self.chain_limits = ChainLimits::new(limits)?;
        self.codec_config = self.codec_config.with_limits(self.chain_limits.max());
        Ok(self)
    }

    /// Enables the paper's closing views, starting at `first`. Set all chain limits first.
    /// Use the same native suite and initial tips as the engine and verifier.
    pub fn with_closing_view<S: crate::multimmit::scheme::Scheme, D: Digest>(
        mut self,
        first: std::num::NonZeroU64,
        genesis: &EpochGenesis<D>,
    ) -> Result<Self, Error> {
        if genesis.epoch() != self.epoch || genesis.tips().len() != self.producers.len() {
            return Err(Error::EpochConfiguration);
        }
        self.codec_config = self
            .codec_config
            .with_closing::<S, D>(first, self.payment_windows())
            .ok_or(Error::EncodedSizeOverflow)?;
        self.initial = Some(genesis.tips().iter().map(Encode::encode).collect());
        Ok(self)
    }

    fn payment_windows(&self) -> impl Iterator<Item = usize> + '_ {
        self.codec_config
            .chain_ids()
            .filter(|c| self.payment_chain(*c))
            .map(|c| {
                self.chain_limits
                    .get(c)
                    .expect("configured chain")
                    .pipeline_window() as usize
            })
    }

    pub(crate) fn fits_suite<S: crate::multimmit::scheme::Scheme, D: Digest>(&self) -> bool {
        let Some(view) = self.codec_config.closing_view() else {
            return true;
        };
        let first = std::num::NonZeroU64::new(view.get()).expect("positive closing view");
        self.codec_config
            .with_closing::<S, D>(first, self.payment_windows())
            == Some(self.codec_config)
    }

    pub(crate) fn origins(&self, chain: ChainId) -> &[(Epoch, ChainId)] {
        self.origins.get(chain.index()).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn initial<D: Digest>(
        &self,
        chain: ChainId,
        predecessor: Option<&[u8]>,
    ) -> Option<crate::multimmit::types::BlockRef<D>> {
        let tips = match predecessor {
            Some(id) => self.bases.get(id)?.as_slice(),
            None => self.initial.as_deref()?,
        };
        crate::multimmit::types::BlockRef::decode(tips.get(chain.index())?.clone()).ok()
    }

    /// Enables or disables payment chains for the epoch (off by default).
    ///
    /// With payments on, every chain with `d = 0` and `e = 0` is a payment chain (see
    /// [`Self::payment_chain`]). With payments off, such a chain is an ordinary certified-only
    /// chain, and the epoch behaves exactly as one without the toggle.
    pub const fn with_payments(mut self, payments: bool) -> Self {
        self.payments = payments;
        self
    }

    /// Replaces the round-robin default with an explicit deterministic schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if the schedule has the wrong committee size, names a non-member, or
    /// contains fewer than `f + 1` distinct committee members.
    pub fn with_leaders(mut self, leaders: LeaderSchedule) -> Result<Self, Error> {
        leaders.validate(self.codec_config.participants())?;
        self.leaders = leaders;
        Ok(self)
    }

    /// Returns the epoch's immutable leader schedule.
    pub const fn leaders(&self) -> &LeaderSchedule {
        &self.leaders
    }

    /// Returns the scheduled leader of `view`.
    pub fn leader(&self, view: View) -> Participant {
        self.leaders.leader(view)
    }

    /// Returns the producer assigned to `chain`.
    pub fn producer(&self, chain: ChainId) -> Option<Participant> {
        self.producers.get(chain.get() as usize).copied()
    }

    /// Returns the producer chain assigned to `participant`.
    pub fn producer_chain(&self, participant: Participant) -> Option<ChainId> {
        self.producers
            .iter()
            .position(|producer| *producer == participant)
            .map(|index| {
                ChainId::new(u32::try_from(index).expect("validated chain index fits u32"))
            })
    }

    /// Returns producers in chain-index order.
    pub fn producers(&self) -> &[Participant] {
        &self.producers
    }

    /// Returns the deployment namespace used for signature domain separation.
    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// Returns the largest path limits of any chain, which bound decoding.
    pub const fn limits(&self) -> PathLimits {
        self.codec_config.limits()
    }

    /// Returns the path limits of every producer chain.
    pub const fn chain_limits(&self) -> &ChainLimits {
        &self.chain_limits
    }

    /// Returns whether the epoch runs payment chains (see [`Self::with_payments`]).
    pub const fn payments(&self) -> bool {
        self.payments
    }

    /// Returns whether `chain` is a payment chain: payments are on and the chain has `d = 0` and
    /// `e = 0`.
    ///
    /// A payment chain places only certified blocks, its producer assembles `n - f` receipts from
    /// the DA votes it collects, and the ordering sweep visits payment-chain positions before the
    /// ordinary passes.
    pub fn payment_chain(&self, chain: ChainId) -> bool {
        self.payments
            && self
                .chain_limits
                .get(chain)
                .is_some_and(|limits| limits.certified_only() && limits.extension_bound() == 0)
    }

    /// Returns bounded decode configuration for this epoch.
    pub const fn codec_config(&self) -> CodecConfig {
        self.codec_config
    }
}

impl Epochable for Parameters {
    fn epoch(&self) -> Epoch {
        self.epoch
    }
}

/// Validated immutable configuration for one Multimmit epoch: its [`Parameters`] and genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protocol<D: Digest> {
    parameters: Arc<Parameters>,
    // Copied out of the parameters so the machine's const size derivations can read it.
    codec_config: CodecConfig,
    genesis: EpochGenesis<D>,
    pub(crate) opening: Option<Arc<crate::multimmit::epoch::Opening<D>>>,
}

impl<D: Digest> Protocol<D> {
    /// Validates and creates an immutable epoch configuration for `genesis`'s epoch with a
    /// round-robin leader schedule.
    ///
    /// See [`Parameters::new`] for `namespace` and `producers`.
    pub fn new(
        namespace: &[u8],
        participants: usize,
        producers: Vec<Participant>,
        limits: PathLimits,
        genesis: EpochGenesis<D>,
    ) -> Result<Self, Error> {
        let parameters =
            Parameters::new(genesis.epoch(), namespace, participants, producers, limits)?;
        Self::from_parameters(Arc::new(parameters), genesis)
    }

    /// Pairs `parameters` with the epoch's `genesis`.
    ///
    /// # Errors
    ///
    /// Returns an error unless `genesis` belongs to the parameters' epoch and names one tip per
    /// producer chain.
    pub fn from_parameters(
        parameters: Arc<Parameters>,
        genesis: EpochGenesis<D>,
    ) -> Result<Self, Error> {
        if parameters.codec_config().successor {
            return Err(Error::EpochConfiguration);
        }
        if genesis.epoch() != parameters.epoch() {
            return Err(Error::GenesisEpoch {
                expected: parameters.epoch(),
                actual: genesis.epoch(),
            });
        }
        let chains = parameters.producers().len();
        if genesis.tips().len() != chains {
            return Err(Error::GenesisTips {
                expected: chains,
                actual: genesis.tips().len(),
            });
        }
        if parameters.initial.is_some()
            && genesis
                .tips()
                .iter()
                .any(|tip| parameters.initial(tip.chain(), None) != Some(*tip))
        {
            return Err(Error::EpochConfiguration);
        }
        Ok(Self {
            codec_config: parameters.codec_config(),
            parameters,
            genesis,
            opening: None,
        })
    }

    /// Replaces the round-robin default with an explicit deterministic schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if the schedule has the wrong committee size, names a non-member, or
    /// contains fewer than `f + 1` distinct committee members.
    pub fn with_leaders(self, leaders: LeaderSchedule) -> Result<Self, Error> {
        let parameters = Arc::unwrap_or_clone(self.parameters).with_leaders(leaders)?;
        Ok(Self {
            parameters: Arc::new(parameters),
            codec_config: self.codec_config,
            genesis: self.genesis,
            opening: self.opening,
        })
    }

    pub(crate) fn parameters_for(&self, genesis: &EpochGenesis<D>) -> Arc<Parameters> {
        if genesis == self.genesis() {
            return self.parameters.clone();
        }
        let mut params = self.parameters.as_ref().clone();
        params.initial = Some(genesis.tips().iter().map(Encode::encode).collect());
        Arc::new(params)
    }

    pub(crate) fn begin(mut self, opening: crate::multimmit::epoch::Opening<D>) -> Self {
        self.genesis = opening.preferred().clone();
        let bases = opening
            .bases()
            .map(|base| {
                (
                    base.vqc().encode(),
                    base.tips().iter().map(Encode::encode).collect(),
                )
            })
            .collect();
        self.opening = Some(Arc::new(opening));
        self.codec_config.successor = true;
        let origins = self
            .codec_config
            .chain_ids()
            .map(|chain| self.lineage(chain).to_vec())
            .collect();
        let parameters = Arc::make_mut(&mut self.parameters);
        parameters.origins = origins;
        parameters.bases = Arc::new(bases);
        parameters.codec_config = self.codec_config;
        parameters.initial = Some(self.genesis.tips().iter().map(Encode::encode).collect());
        self
    }

    /// Returns the adopted predecessor, if this epoch has one.
    pub fn predecessor(&self) -> Option<crate::multimmit::types::CertificateId<D>> {
        self.opening.as_ref()?.selected()
    }

    /// Cumulative number of blocks before this epoch.
    pub fn start_index(&self) -> u64 {
        self.predecessor()
            .and_then(|id| self.candidate(id))
            .map_or(0, |c| c.through())
    }

    pub(crate) fn candidate(
        &self,
        id: crate::multimmit::types::CertificateId<D>,
    ) -> Option<&Arc<crate::multimmit::epoch::Candidate<D>>> {
        self.opening.as_ref()?.candidate(id)
    }

    /// True while selecting a predecessor, before production and DA may resume.
    pub fn opening(&self) -> bool {
        self.opening.is_some() && self.predecessor().is_none()
    }

    /// Returns the epoch's parameters, shared with its signing scheme.
    pub const fn parameters(&self) -> &Arc<Parameters> {
        &self.parameters
    }

    /// Returns the epoch's immutable leader schedule.
    pub fn leaders(&self) -> &LeaderSchedule {
        self.parameters.leaders()
    }

    /// Returns the scheduled leader of `view`.
    pub fn leader(&self, view: View) -> Participant {
        self.parameters.leader(view)
    }

    /// Returns the producer assigned to `chain`.
    pub fn producer(&self, chain: ChainId) -> Option<Participant> {
        self.parameters.producer(chain)
    }

    /// Returns the producer chain assigned to `participant`.
    pub fn producer_chain(&self, participant: Participant) -> Option<ChainId> {
        self.parameters.producer_chain(participant)
    }

    /// Returns producers in chain-index order.
    pub fn producers(&self) -> &[Participant] {
        self.parameters.producers()
    }

    /// Returns the deployment namespace used for signature domain separation.
    pub fn namespace(&self) -> &[u8] {
        self.parameters.namespace()
    }

    /// Returns the largest path limits of any chain, which bound decoding.
    pub fn limits(&self) -> PathLimits {
        self.parameters.limits()
    }

    /// Returns the path limits of every producer chain.
    pub fn chain_limits(&self) -> &ChainLimits {
        self.parameters.chain_limits()
    }

    /// Returns whether `chain` is a payment chain (see [`Parameters::payment_chain`]).
    pub fn payment_chain(&self, chain: ChainId) -> bool {
        self.parameters.payment_chain(chain)
    }

    /// Returns the epoch's synthetic genesis facts.
    pub const fn genesis(&self) -> &EpochGenesis<D> {
        &self.genesis
    }

    /// Returns bounded decode configuration for this epoch.
    pub const fn codec_config(&self) -> CodecConfig {
        self.codec_config
    }
}

impl<D: Digest> Epochable for Protocol<D> {
    fn epoch(&self) -> Epoch {
        self.parameters.epoch()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::types::{BlockRef, CertificateId, ChainId},
        types::Height,
    };
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest as Sha256Digest};

    fn genesis(epoch: Epoch, participants: u32) -> EpochGenesis<Sha256Digest> {
        let tips = (0..participants)
            .map(|chain| {
                BlockRef::new(
                    ChainId::new(chain),
                    Height::zero(),
                    Sha256::hash(&[&chain.to_be_bytes()]),
                )
            })
            .collect();

        EpochGenesis::new(
            epoch,
            Sha256::hash(&[b"leader genesis"]),
            CertificateId::new(Sha256::hash(&[b"vqc genesis"])),
            CertificateId::new(Sha256::hash(&[b"lqc genesis"])),
            tips,
        )
        .unwrap()
    }

    fn producers(count: u32) -> Vec<Participant> {
        (0..count).map(Participant::new).collect()
    }

    /// Returns a leader function that cycles through `order` by view.
    fn fixed_cycle(order: Vec<Participant>) -> impl Fn(Round) -> Participant {
        move |round| order[round.view().get() as usize % order.len()]
    }

    #[test]
    fn scheduled_leaders_follow_round_robin_order() {
        for participants in [1usize, 6, 7] {
            for view in 1..=(participants as u64 * 2) {
                assert_eq!(
                    LeaderSchedule::round_robin(participants)
                        .unwrap()
                        .leader(View::new(view)),
                    Participant::from_usize(view as usize % participants),
                );
            }
        }
    }

    #[test]
    fn explicit_leader_cycles_require_f_plus_one_distinct_members() {
        for (participants, insufficient, sufficient) in [
            (6, vec![0, 0, 0, 0, 0, 0], vec![0, 1, 0, 1, 0, 1]),
            (
                11,
                vec![0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0],
                vec![0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1],
            ),
        ] {
            let order = |order: Vec<u32>| order.into_iter().map(Participant::new).collect();

            assert_eq!(
                LeaderSchedule::from_order(order(insufficient), participants),
                Err(Error::LeaderSchedule)
            );
            assert!(LeaderSchedule::from_order(order(sufficient), participants).is_ok());
        }
    }

    #[test]
    fn leader_schedules_reject_an_empty_committee() {
        let zero = || Error::Codec(CodecConfigError::ZeroParticipants);
        assert_eq!(LeaderSchedule::round_robin(0).unwrap_err(), zero());
        assert_eq!(
            LeaderSchedule::from_order(Vec::new(), 0).unwrap_err(),
            zero()
        );
        assert_eq!(
            LeaderSchedule::from_fn(|_| Participant::new(0), Epoch::new(7), 0).unwrap_err(),
            zero()
        );
    }

    #[test]
    fn leader_schedules_reject_participant_overflow_like_codec_config() {
        let participants = u32::MAX as usize + 1;
        let too_many = || Error::Codec(CodecConfigError::TooManyParticipants(participants));
        assert_eq!(
            Error::from(CodecConfig::new(participants, 1, PathLimits::new(1, 0)).unwrap_err()),
            too_many()
        );
        assert_eq!(
            LeaderSchedule::round_robin(participants).unwrap_err(),
            too_many()
        );
        assert_eq!(
            LeaderSchedule::from_order(vec![Participant::new(0)], participants).unwrap_err(),
            too_many()
        );
        assert_eq!(
            LeaderSchedule::from_fn(|_| Participant::new(0), Epoch::new(7), participants)
                .unwrap_err(),
            too_many()
        );
    }

    #[test]
    fn elector_cycles_require_f_plus_one_distinct_members() {
        let epoch = Epoch::new(7);
        let insufficient = fixed_cycle(vec![Participant::new(0); 6]);
        assert_eq!(
            LeaderSchedule::from_fn(insufficient, epoch, 6),
            Err(Error::LeaderSchedule)
        );

        let sufficient = fixed_cycle(
            [0, 1, 0, 1, 0, 1]
                .into_iter()
                .map(Participant::new)
                .collect(),
        );
        assert!(LeaderSchedule::from_fn(sufficient, epoch, 6).is_ok());
    }

    #[test]
    fn config_revalidates_attached_leader_cycles() {
        let epoch = Epoch::new(7);
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_LEADER_CYCLE_TEST";
        let limits = PathLimits::new(2, 0);
        let config = Protocol::new(namespace, 6, producers(6), limits, genesis(epoch, 6)).unwrap();
        let insufficient = LeaderSchedule(vec![Participant::new(0); 6].into());

        assert_eq!(
            config.with_leaders(insufficient),
            Err(Error::LeaderSchedule)
        );
    }

    #[test]
    fn config_validates_genesis_epoch_and_tip_count() {
        let epoch = Epoch::new(7);
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CONFIG_TEST";
        let limits = PathLimits::new(2, 0);

        let protocol =
            Protocol::new(namespace, 2, producers(2), limits, genesis(epoch, 2)).unwrap();
        assert_eq!(protocol.epoch(), epoch, "the epoch is the genesis epoch");
        // Parameters dealt for one epoch cannot pair with another epoch's genesis.
        assert_eq!(
            Protocol::from_parameters(Arc::clone(protocol.parameters()), genesis(Epoch::new(8), 2))
                .unwrap_err(),
            Error::GenesisEpoch {
                expected: epoch,
                actual: Epoch::new(8),
            }
        );
        assert_eq!(
            Protocol::new(namespace, 2, producers(2), limits, genesis(epoch, 1)).unwrap_err(),
            Error::GenesisTips {
                expected: 2,
                actual: 1,
            }
        );
    }

    #[test]
    fn config_assigns_non_contiguous_validator_producers() {
        let epoch = Epoch::new(7);
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_PRODUCERS_TEST";
        let limits = PathLimits::new(2, 0);
        let assigned = vec![Participant::new(5), Participant::new(2)];
        let config =
            Protocol::new(namespace, 6, assigned.clone(), limits, genesis(epoch, 2)).unwrap();

        assert_eq!(config.codec_config().participants(), 6);
        assert_eq!(config.codec_config().chains(), 2);
        assert_eq!(config.producers(), assigned);
        assert_eq!(config.producer(ChainId::new(0)), Some(Participant::new(5)));
        assert_eq!(config.producer(ChainId::new(1)), Some(Participant::new(2)));
        assert_eq!(config.producer(ChainId::new(2)), None);
        assert_eq!(
            config.producer_chain(Participant::new(5)),
            Some(ChainId::new(0))
        );
        assert_eq!(config.producer_chain(Participant::new(0)), None);
    }

    #[test]
    fn chain_limits_replace_the_shared_limits_and_bound_decoding() {
        let epoch = Epoch::new(7);
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CHAIN_LIMITS_TEST";
        let shared = PathLimits::new(2, 1);
        let parameters = Parameters::new(epoch, namespace, 6, producers(3), shared).unwrap();
        assert_eq!(parameters.chain_limits(), &ChainLimits::uniform(shared, 3));

        assert_eq!(
            parameters
                .clone()
                .with_chain_limits(vec![shared; 2])
                .unwrap_err(),
            Error::ChainLimits {
                expected: 3,
                actual: 2,
            }
        );
        let receipts = PathLimits::new(0, 0);
        let parameters = parameters
            .with_chain_limits(vec![receipts, PathLimits::new(4, 0), shared])
            .unwrap();
        assert_eq!(parameters.limits(), PathLimits::new(4, 1));
        assert_eq!(parameters.codec_config().limits(), PathLimits::new(4, 1));
        assert_eq!(
            parameters.chain_limits().get(ChainId::new(0)),
            Some(receipts)
        );
    }

    #[test]
    fn payment_chains_need_the_toggle_and_zero_depth_and_extension() {
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_PAYMENT_CHAIN_TEST";
        let certified = PathLimits::new(0, 0).with_pipeline_window(4).unwrap();
        let parameters = Parameters::new(Epoch::new(1), namespace, 6, producers(3), certified)
            .unwrap()
            .with_chain_limits(vec![
                certified,
                PathLimits::new(0, 1),
                PathLimits::new(2, 0),
            ])
            .unwrap();
        let chains = || (0..3).map(ChainId::new);

        // Off by default: a certified-only chain is an ordinary chain.
        assert!(!parameters.payments());
        assert!(chains().all(|chain| !parameters.payment_chain(chain)));

        // On: only the chain with d = 0 and e = 0 is a payment chain.
        let parameters = parameters.with_payments(true);
        assert!(parameters.payments());
        assert_eq!(
            chains()
                .map(|chain| parameters.payment_chain(chain))
                .collect::<Vec<_>>(),
            [true, false, false]
        );
        assert!(!parameters.payment_chain(ChainId::new(3)));
    }

    #[test]
    fn config_rejects_invalid_producer_assignments() {
        let epoch = Epoch::new(7);
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_PRODUCERS_REJECT_TEST";
        let limits = PathLimits::new(2, 0);

        assert_eq!(
            Protocol::new(
                namespace,
                6,
                vec![Participant::new(6)],
                limits,
                genesis(epoch, 1),
            )
            .unwrap_err(),
            Error::ProducerOutOfRange(Participant::new(6))
        );
        assert_eq!(
            Protocol::new(
                namespace,
                6,
                vec![Participant::new(2), Participant::new(2)],
                limits,
                genesis(epoch, 2),
            )
            .unwrap_err(),
            Error::DuplicateProducer(Participant::new(2))
        );
    }
}
