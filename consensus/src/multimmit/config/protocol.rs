//! The consensus-critical parameters and genesis of one epoch.

use super::Error;
use crate::{
    Epochable,
    multimmit::{
        epoch::{Adopted, Checkpoint, Error as EpochError, Opening},
        faults::MultimmitFaults as _,
        scheme::RoleDigest,
        types::{
            CertificateId, ChainId, ChainLimits, CodecConfig, CodecConfigError, EpochGenesis,
            PathLimits,
        },
    },
    types::{Epoch, Participant, Round, View},
};
use bytes::Bytes;
use commonware_cryptography::{Digest, Hasher as _, Sha256};
use commonware_utils::N5f1;
use std::{
    collections::HashSet,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
};

/// A deterministic view-to-leader schedule for one epoch.
///
/// Multimmit fixes one leader per view from an immutable rotation, so the schedule is a plain
/// cycle of participants that every node evaluates identically. [`LeaderSchedule::round_robin`] is
/// the protocol default. [`LeaderSchedule::from_fn`] materializes any deterministic leader
/// function whose schedule repeats with the committee period.
///
/// Randomized election is not supported. The
/// [proposal transition](crate::multimmit::docs::state_machine#proposal) explains why.
///
/// The schedule is consensus-critical, so changing it requires a new deployment namespace, as
/// [`Parameters::new`] describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderSchedule(Arc<[Participant]>);

impl LeaderSchedule {
    /// Returns the protocol default, where participant `view % n` leads `view`.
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
    /// certificate. It is evaluated for each view of two committee periods and must repeat with
    /// that period, as every rotation-style schedule does. A function that does not repeat is
    /// rejected because an immutable epoch schedule cannot express it.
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

        // Reject a schedule that does not repeat with the committee period. Storing it as one
        // immutable cycle would silently change the leader of later views.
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
    /// Every correct validator should lead at some point. After more than
    /// [`view_retention`](crate::multimmit::config::Tuning::view_retention) nullified views, the
    /// committee can depend on a proposal by a validator that holds the latest V-QC and can prove
    /// that every later view was nullified, because peers no longer serve what the others lack. If
    /// no such validator ever leads, the epoch cannot finalize again.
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
        let count = participant_count(participants)?;
        if self.0.len() != participants {
            return Err(Error::LeaderSchedule);
        }

        let required = N5f1::safe_rank(count) as usize;
        let mut distinct = HashSet::with_capacity(required);
        for &participant in self.0.iter() {
            if participant.get() >= count.get() {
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
fn participant_count(participants: usize) -> Result<NonZeroU32, Error> {
    let n = NonZeroUsize::new(participants).ok_or(CodecConfigError::ZeroParticipants)?;
    NonZeroU32::try_from(n).map_err(|_| CodecConfigError::TooManyParticipants(participants).into())
}

/// The consensus-critical parameters of one epoch, apart from its genesis.
///
/// The [signing scheme](crate::multimmit::scheme::Generic) and [`Protocol`] must agree on these
/// parameters.
///
/// # Payment chains
///
/// By default every chain shares one [`PathLimits`]. To configure a [payment
/// chain](Self::payment_chain), set its proposal depth and extension bound to zero with
/// [`Self::with_chain_limits`] and enable [`Self::with_payments`]. The signing suite's DA
/// certificates must identify their signers.
///
/// Validators send DA votes to the chain's producer. The producer broadcasts a certificate
/// after collecting `n - 2f` votes. On a payment chain it keeps collecting votes and can issue
/// a receipt at `n - f`. A block can enter the order without a receipt.
///
/// Each sweep visits payment chains before ordinary chains. Only certified blocks can enter the
/// order on a payment chain. A [wider window](PathLimits::with_pipeline_window) lets a producer
/// send more blocks while waiting for certificates.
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
///     .with_payments(true)?;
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
    // Earliest uninterrupted production epoch per chain. A root epoch leaves this empty, and every
    // chain then defaults to `epoch`.
    since: Arc<[Epoch]>,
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
            since: Arc::default(),
        })
    }

    /// Replaces the shared path limits with one [`PathLimits`] per producer chain, in chain order.
    ///
    /// # Errors
    ///
    /// Returns an error unless `limits` names exactly one entry per producer chain, and once a
    /// closing view is set.
    pub fn with_chain_limits(mut self, limits: Vec<PathLimits>) -> Result<Self, Error> {
        self.ensure_open()?;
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

    /// Returns an error once the epoch's closing reports are sized. Their bound covers the payment
    /// chains and their windows, so neither may change afterwards.
    const fn ensure_open(&self) -> Result<(), Error> {
        if self.codec_config.closing_view().is_some() || self.codec_config.successor {
            return Err(Error::EpochConfiguration);
        }
        Ok(())
    }

    /// Enables the paper's closing views, starting at `first`. Set all chain limits and payments
    /// first. Use the same native suite and digest type as the engine and verifier.
    pub fn with_closing_view<S: crate::multimmit::scheme::Scheme, D: Digest>(
        mut self,
        first: std::num::NonZeroU64,
    ) -> Result<Self, Error> {
        self.codec_config = self
            .codec_config
            .with_closing::<S, D>(first, self.payment_windows().map(|(_, window)| window))
            .ok_or(Error::EncodedSizeOverflow)?;
        Ok(self)
    }

    /// Closing reports encode one suffix per payment chain, in chain order.
    pub(crate) fn payment_windows(&self) -> impl Iterator<Item = (ChainId, usize)> + '_ {
        self.codec_config
            .chain_ids()
            .filter(|&chain| self.payment_chain(chain))
            .map(|chain| {
                let limits = self
                    .chain_limits
                    .get(chain)
                    .expect("every chain must have path limits");
                (chain, limits.pipeline_window() as usize)
            })
    }

    pub(crate) fn fits_suite<S: crate::multimmit::scheme::Scheme, D: Digest>(&self) -> bool {
        let Some(view) = self.codec_config.closing_view() else {
            return true;
        };
        let first = std::num::NonZeroU64::new(view.get()).expect("closing view must be positive");
        self.codec_config
            .with_closing::<S, D>(first, self.payment_windows().map(|(_, window)| window))
            == Some(self.codec_config)
    }

    /// Returns the earliest epoch of uninterrupted production by `chain`'s current producer.
    pub fn producer_since(&self, chain: ChainId) -> Option<Epoch> {
        if chain.index() >= self.producers.len() {
            return None;
        }
        Some(self.chain_since(chain))
    }

    /// Returns the continuity epoch of a validated `chain`, defaulting to `self.epoch` on root.
    pub(crate) fn chain_since(&self, chain: ChainId) -> Epoch {
        self.since.get(chain.index()).copied().unwrap_or(self.epoch)
    }

    /// Returns a canonical commitment to all consensus-critical parameters of this epoch,
    /// including namespace, committee size, producers, per-chain path limits, leader schedule,
    /// payment mode, closing view, successor flag, and per-chain continuity epochs.
    pub fn profile_commitment(&self) -> RoleDigest {
        // Separate epoch parameters from other commitments and version their encoding.
        const DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_EPOCH_PROFILE";
        const VERSION: u8 = 1;
        let codec = self.codec_config;
        let mut hasher = Sha256::default();
        hasher
            .update(DOMAIN)
            .update(&[VERSION])
            .update(&self.epoch.get().to_be_bytes())
            .update(&(self.namespace.len() as u64).to_be_bytes())
            .update(&self.namespace)
            .update(&(codec.participants() as u64).to_be_bytes())
            .update(&(codec.chains() as u64).to_be_bytes())
            .update(&[u8::from(codec.successor), u8::from(self.payments)])
            .update(&[u8::from(codec.closing_view().is_some())]);
        if let Some(view) = codec.closing_view() {
            hasher.update(&view.get().to_be_bytes());
        }
        for &leader in self.leaders.0.iter() {
            hasher.update(&leader.get().to_be_bytes());
        }
        for chain in codec.chain_ids() {
            let limits = self
                .chain_limits
                .get(chain)
                .expect("every validated chain must have path limits");
            let producer = self
                .producer(chain)
                .expect("every validated chain must have a producer");
            hasher
                .update(&producer.get().to_be_bytes())
                .update(&limits.pipeline_depth().to_be_bytes())
                .update(&limits.pipeline_window().to_be_bytes())
                .update(&limits.extension_bound().to_be_bytes())
                .update(&self.chain_since(chain).get().to_be_bytes());
        }
        hasher.finalize().1
    }

    pub(crate) fn set_checkpoint_state(&mut self, successor: bool, since: &[Epoch]) {
        self.codec_config.successor = successor;
        self.since = if successor {
            since.into()
        } else {
            Arc::default()
        };
    }

    /// Enables or disables payment chains for the epoch (off by default).
    ///
    /// With payments on, every chain with `d = 0` and `e = 0` is a payment chain (see
    /// [`Self::payment_chain`]). With payments off, such a chain is an ordinary certified-only
    /// chain, and the epoch behaves exactly as one without the toggle.
    ///
    /// # Errors
    ///
    /// Returns an error once a closing view is set.
    pub fn with_payments(mut self, payments: bool) -> Result<Self, Error> {
        self.ensure_open()?;
        self.payments = payments;
        Ok(self)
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
                ChainId::new(u32::try_from(index).expect("validated chain index must fit u32"))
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

    /// Returns the largest path limits of any chain. They bound decoding.
    pub const fn limits(&self) -> PathLimits {
        self.codec_config.limits()
    }

    /// Returns the path limits of every producer chain.
    pub const fn chain_limits(&self) -> &ChainLimits {
        &self.chain_limits
    }

    /// Returns whether [payment mode](Self::with_payments) is enabled for the epoch.
    pub const fn payments(&self) -> bool {
        self.payments
    }

    /// Returns whether payments are enabled and `chain` has zero proposal depth and extension
    /// bound. An unknown chain returns `false`.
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

/// Lifecycle state of one epoch configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EpochState<D: Digest> {
    /// Single-epoch or root epoch with no predecessor transition state.
    Root,
    /// Successor epoch selecting a predecessor from a mutable held candidate set.
    Opening(Arc<Opening<D>>),
    /// Active epoch bound to an immutable bounded checkpoint (after adoption or resume).
    Adopted(Arc<Adopted<D>>),
}

/// Validated immutable configuration for one Multimmit epoch: its [`Parameters`] and genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protocol<D: Digest> {
    parameters: Arc<Parameters>,
    // Copied out of the parameters so the machine's const size derivations can read it.
    codec_config: CodecConfig,
    genesis: EpochGenesis<D>,
    pub(crate) state: EpochState<D>,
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
        Ok(Self {
            codec_config: parameters.codec_config(),
            parameters,
            genesis,
            state: EpochState::Root,
        })
    }

    /// Replaces the round-robin default with an explicit deterministic schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if the schedule has the wrong committee size, names a non-member, or
    /// contains fewer than `f + 1` distinct committee members, or if the protocol has already
    /// entered an opening or adopted epoch state.
    pub fn with_leaders(self, leaders: LeaderSchedule) -> Result<Self, Error> {
        if !matches!(self.state, EpochState::Root) {
            return Err(Error::EpochConfiguration);
        }
        let parameters = Arc::unwrap_or_clone(self.parameters).with_leaders(leaders)?;
        Ok(Self {
            parameters: Arc::new(parameters),
            codec_config: self.codec_config,
            genesis: self.genesis,
            state: EpochState::Root,
        })
    }

    pub(crate) fn begin_opening(mut self, opening: Opening<D>) -> Self {
        self.genesis = opening.preferred().clone();
        if !self.codec_config.successor {
            self.codec_config.successor = true;
            let parameters = Arc::make_mut(&mut self.parameters);
            parameters.since = Arc::clone(&opening.since);
            parameters.codec_config = self.codec_config;
        }
        self.state = EpochState::Opening(Arc::new(opening));
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn begin_adopted(
        mut self,
        checkpoint: Checkpoint<D>,
        imported: Option<Arc<crate::multimmit::epoch::seal::Transfer<D>>>,
    ) -> Self {
        self.genesis = checkpoint.genesis().clone();
        self.state = EpochState::Adopted(Arc::new(Adopted {
            checkpoint: Arc::new(checkpoint),
            #[cfg(not(target_arch = "wasm32"))]
            imported,
        }));
        self
    }

    pub(crate) fn from_checkpoint(parameters: Arc<Parameters>, checkpoint: Checkpoint<D>) -> Self {
        let codec_config = parameters.codec_config();
        let genesis = checkpoint.genesis().clone();
        Self {
            parameters,
            codec_config,
            genesis,
            state: EpochState::Adopted(Arc::new(Adopted {
                checkpoint: Arc::new(checkpoint),
                #[cfg(not(target_arch = "wasm32"))]
                imported: None,
            })),
        }
    }

    /// Returns the immutable checkpoint bound to this active epoch, if adopted or resumed.
    pub fn checkpoint(&self) -> Option<&Checkpoint<D>> {
        match &self.state {
            EpochState::Adopted(adopted) => Some(&adopted.checkpoint),
            EpochState::Root | EpochState::Opening(_) => None,
        }
    }

    /// Returns the adopted predecessor, if this epoch has one.
    pub fn predecessor(&self) -> Option<CertificateId<D>> {
        match &self.state {
            EpochState::Adopted(adopted) => adopted.checkpoint.predecessor(),
            EpochState::Root | EpochState::Opening(_) => None,
        }
    }

    /// Returns the cumulative number of blocks before this epoch, including departed chains.
    pub fn start_index(&self) -> u64 {
        match &self.state {
            EpochState::Adopted(adopted) => adopted.checkpoint.start_index(),
            EpochState::Root | EpochState::Opening(_) => 0,
        }
    }

    /// Returns the earliest epoch of uninterrupted production by `chain`'s current producer.
    pub fn producer_since(&self, chain: ChainId) -> Option<Epoch> {
        self.parameters.producer_since(chain)
    }

    /// Returns the authenticated previous participation epoch of `participant` in this epoch.
    ///
    /// Returns an error if `participant` is outside the committee.
    pub fn prior_participation(
        &self,
        participant: Participant,
    ) -> Result<Option<Epoch>, EpochError> {
        let index = usize::from(participant);
        if index >= self.codec_config.participants() {
            return Err(EpochError::Configuration);
        }
        match &self.state {
            EpochState::Root => Ok(None),
            EpochState::Opening(opening) => opening
                .last_participation
                .get(index)
                .copied()
                .ok_or(EpochError::Configuration),
            EpochState::Adopted(adopted) => adopted
                .checkpoint
                .prior_participation(participant)
                .ok_or(EpochError::Configuration),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn candidate(
        &self,
        id: CertificateId<D>,
    ) -> Option<&Arc<crate::multimmit::epoch::Candidate<D>>> {
        match &self.state {
            EpochState::Opening(opening) => opening.candidate(id),
            EpochState::Root | EpochState::Adopted(_) => None,
        }
    }

    /// Returns all held candidate geneses while opening, or an empty iterator once active.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn opening_bases(&self) -> impl Iterator<Item = &EpochGenesis<D>> {
        let opening = match &self.state {
            EpochState::Opening(opening) => Some(opening.as_ref()),
            EpochState::Root | EpochState::Adopted(_) => None,
        };
        opening.into_iter().flat_map(Opening::bases)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn imported(&self) -> Option<Arc<crate::multimmit::epoch::seal::Transfer<D>>> {
        match &self.state {
            EpochState::Root => None,
            EpochState::Opening(opening) => opening.imported.clone(),
            EpochState::Adopted(adopted) => adopted.imported.clone(),
        }
    }

    /// Returns whether the epoch is still selecting a predecessor, before production and DA may
    /// resume.
    pub const fn opening(&self) -> bool {
        matches!(self.state, EpochState::Opening(_))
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

    /// Returns the largest path limits of any chain. They bound decoding.
    pub fn limits(&self) -> PathLimits {
        self.parameters.limits()
    }

    /// Returns the path limits of every producer chain.
    pub fn chain_limits(&self) -> &ChainLimits {
        self.parameters.chain_limits()
    }

    /// Returns whether `chain` is a [payment chain](Parameters::payment_chain).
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
        multimmit::{
            mocks::FnDsa,
            types::{BlockRef, CertificateId, ChainId},
        },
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

            // A cycle also names one member per view and nobody outside the committee.
            let mut outsider = sufficient.clone();
            outsider[0] = participants as u32;
            for rejected in [insufficient, sufficient[1..].to_vec(), outsider] {
                assert_eq!(
                    LeaderSchedule::from_order(order(rejected), participants),
                    Err(Error::LeaderSchedule)
                );
            }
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

        // A function that names an outsider, or that does not repeat with the committee, has no
        // cycle.
        for period in [7, 12] {
            let elect = |round: Round| Participant::new((round.view().get() % period) as u32 % 7);
            assert_eq!(
                LeaderSchedule::from_fn(elect, epoch, 6),
                Err(Error::LeaderSchedule)
            );
        }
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
        assert_eq!(
            protocol.epoch(),
            epoch,
            "the epoch must be the genesis epoch"
        );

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
        let parameters = parameters.with_payments(true).unwrap();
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
    fn a_closing_view_fixes_the_chain_layout() {
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_CLOSING_LAYOUT_TEST";
        let limits = PathLimits::new(0, 0);
        let parameters = Parameters::new(Epoch::new(1), namespace, 6, producers(3), limits)
            .unwrap()
            .with_closing_view::<FnDsa, Sha256Digest>(commonware_utils::NZU64!(5))
            .unwrap();

        // Either change would leave the bound of the closing reports behind.
        assert_eq!(
            parameters.clone().with_payments(true),
            Err(Error::EpochConfiguration)
        );
        assert_eq!(
            parameters.with_chain_limits(vec![limits; 3]),
            Err(Error::EpochConfiguration)
        );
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
