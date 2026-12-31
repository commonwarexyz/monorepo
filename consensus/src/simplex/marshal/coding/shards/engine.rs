//! Shard engine for erasure-coded block distribution and reconstruction.
//!
//! This module implements the core logic for distributing blocks as erasure-coded
//! shards and reconstructing blocks from received shards.
//!
//! # Overview
//!
//! The shard engine serves two primary functions:
//! 1. Dispersal: When a node proposes a block, the engine disperses
//!    erasure-coded shards to all participants and to non-participants in
//!    aggregate membership (peers in [`commonware_p2p::PeerSetUpdate::all`]
//!    but not in the epoch participant list).
//!    The leader sends each participant their indexed shard.
//! 2. Block Reconstruction: When a node receives shards from peers, the engine
//!    validates them and reconstructs the original block once enough valid
//!    shards are available. Both participants and non-participants can
//!    reconstruct blocks: participants receive their own indexed shard from
//!    the leader, while non-participants reconstruct from shards gossiped
//!    by participants. Each participant relays its validated shard to all connected
//!    peers except the peer that supplied it.
//!
//! The engine treats a node as a participant in an epoch when its roster for
//! that epoch reports the node's membership through [`Roster::me`].
//! Signer and member instances report it, and instances without an identity do not. A
//! participant's assigned shard is the one at its index. A non-participant has
//! no assigned shard.
//!
//! # Message Flow
//!
//! ```text
//!                           PROPOSER
//!                              |
//!                              | Disperse(block)
//!                              v
//!                    +------------------+
//!                    |   Shard Engine   |
//!                    +------------------+
//!                              |
//!            disperse_shards (each participant's indexed shard)
//!                              |
//!         +--------------------+--------------------+
//!         |                    |                    |
//!         v                    v                    v
//!    Participant 0        Participant 1        Participant N
//!         |                    |                    |
//!         | (receive shard     | (receive shard     |
//!         |  for own index)    |  for own index)    |
//!         v                    v                    v
//!    +----------+         +----------+         +----------+
//!    | Validate |         | Validate |         | Validate |
//!    | (check)  |         | (check)  |         | (check)  |
//!    +----------+         +----------+         +----------+
//!         |                    |                    |
//!         +--------------------+--------------------+
//!                              |
//!                    (gossip validated shards)
//!                              |
//!         +--------------------+--------------------+
//!         |                    |                    |
//!         v                    v                    v
//!      Hold gossip shards until minimum_shards are available
//!         |                    |                    |
//!         v                    v                    v
//!          Batch verify the held shards decoding needs
//!         |                    |                    |
//!         v                    v                    v
//!    +-------------+      +-------------+      +-------------+
//!    | Reconstruct |      | Reconstruct |      | Reconstruct |
//!    |    Block    |      |    Block    |      |    Block    |
//!    +-------------+      +-------------+      +-------------+
//! ```
//!
//! # Reconstruction State Machine
//!
//! For each [`Commitment`] that consensus has observed and the record window
//! admits, nodes (both participants and non-participants) maintain a
//! [`ReconstructionState`]. Until consensus observes a commitment, through a
//! proposal or a notarization, its shards are buffered in bounded per-peer
//! queues:
//!
//! ```text
//!    +----------------------+
//!    | AwaitingQuorum       | <----------------+
//!    | - observed by        |                  |
//!    |   consensus          |                  |
//!    | - assigned shard     |                  |
//!    |   verified eagerly   |                  |
//!    | - gossip shards      |                  |
//!    |   held               |                  |
//!    +----------------------+                  |
//!      |            |                          |
//!      | own        | checked + pending shards | too few
//!      | proposal   | >= minimum_shards        | valid shards
//!      | cached     v                          |
//!      |      +----------------------+         |
//!      |      | Reconstruction Job   | --------+
//!      |      | - batch validation   |
//!      |      | - decoding           |
//!      |      +----------------------+
//!      |            |           |
//!      |    decoded |           | decode failed
//!      |            v           +-------------> record removed
//!      |      +----------------------+
//!      +----> | Ready                |
//!             | - block cached       |
//!             | - no new gossip      |
//!             |   shards accepted    |
//!             | - assigned shard may |
//!             |   still arrive late  |
//!             +----------------------+
//! ```
//!
//! _Per-peer buffers are only kept for primary peers of a tracked peer set
//! ([`commonware_p2p::PeerSetUpdate::all`]), matching [`commonware_broadcast::buffered`].
//! A peer that is no longer a primary of any tracked set loses its buffered shards.
//! One that only leaves the latest set keeps them through the overlap window, so a
//! departing participant's shards for its final epoch are still ingested._
//!
//! # Peer Validation and Blocking Rules
//!
//! The engine enforces strict validation to prevent Byzantine attacks:
//!
//! - All shards MUST be sent by participants in the current epoch.
//! - Any participant may deliver a participant's assigned shard.
//! - Any participant may gossip its own shard.
//! - A shard at any other index results in blocking.
//! - All shards MUST pass cryptographic verification against the commitment.
//! - Shard data MUST NOT be wider than the coding scheme produces, under the
//!   shard's coding config, for a block at the [`BoundedBlock::max_encode_size`]
//!   bound of [`Config::block_codec_config`].
//! - Each shard index may only contribute ONE shard per commitment.
//! - Sending a second shard for the same index with different data
//!   (equivocation) while the commitment awaits quorum results in blocking.
//!   Exact duplicates are silently ignored.
//!
//! Each shard is classified by its index. The local participant is this node
//! when it is a participant, and its assigned shard is the one at its own index.
//! A gossip shard is at its sender's index. For example, participant 2 awaits a
//! block that participant 0 proposed:
//!
//! ```text
//!                                                              record
//!                                                           +-----------+
//!   0 --- shard 2, the assigned shard --------------------->| checked   |--> gossiped
//!   1 --- shard 1, a gossip shard ------------------------->| held      |
//!   1 --- shard 3, any other index -----> 1 is blocked      |           |
//!                                                           +-----------+
//! ```
//!
//! A non-participant has no index of its own, so every shard it accepts is a
//! gossip shard.
//!
//! Peers found violating these rules are blocked via the [`Blocker`] trait.
//! The width rule is enforced on receipt of every shard. The other rules are
//! applied while a commitment is actively tracked in reconstruction state.
//! Held shards are verified only as reconstruction needs them.
//!
//! Once a block is cached, its record retains no shards. On a participant whose
//! assigned shard is unverified, it still verifies that shard and blocks the
//! sender of a shard at any other index. Otherwise it ignores every arrival.
//!
//! _Until consensus asks the engine to gather a commitment via
//! [`Mailbox::gather`], its shards wait in fixed-size per-peer queues. The call
//! supplies the round, and with it the epoch whose participant set classifies
//! them._
//!
//! # Record Window
//!
//! The engine retains at most [`Config::records`] commitment records. Only
//! local signals ([`Mailbox::disperse`] and [`Mailbox::gather`]) create
//! records. Once the window is full, records with the lowest rounds are evicted
//! first, and a signal at or below the lowest retained round creates no record
//! and leaves the commitment's shards in the per-peer queues. Eviction closes
//! no subscription.

use super::{
    mailbox::{Mailbox, Message},
    metrics::ShardMetrics,
};
use crate::{
    Block, BoundedBlock, CertifiableBlock, Heightable,
    simplex::marshal::coding::{
        types::{CodedBlock, Shard},
        validation::{ReconstructionError as InvariantError, validate_reconstruction},
    },
    types::{Epoch, Round, coding::Commitment},
};
use commonware_actor::mailbox;
use commonware_codec::{Codec, Decode, EncodeSize, Error as CodecError};
use commonware_coding::{Config as CodingConfig, Scheme as CodingScheme};
use commonware_cryptography::{
    Committable, Digested, Digestible, Hasher,
    certificate::{Provider, Roster},
};
use commonware_macros::select_loop;
use commonware_p2p::{
    Blocker, Provider as PeerProvider, Receiver, Recipients, Sender,
    utils::codec::{WrappedBackgroundReceiver, WrappedSender},
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell, telemetry::metrics::HistogramExt,
};
use commonware_utils::{
    Array, Widen,
    channel::{fallible::OneshotExt, oneshot},
    futures::{AbortablePool, Aborter},
    iter::zip_eq,
    ordered::{Quorum, Set},
};
use rand_core::Rng;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    iter, mem,
    num::NonZeroUsize,
    sync::Arc,
    time::SystemTime,
};
use thiserror::Error;
use tracing::{debug, warn};

/// An error that can occur during reconstruction of a [`CodedBlock`] from [`Shard`]s
#[derive(Debug, Error)]
pub enum Error<C: CodingScheme> {
    /// An error occurred while recovering the encoded blob from the [`Shard`]s
    #[error(transparent)]
    Coding(C::Error),

    /// An error occurred while decoding the reconstructed blob into a [`CodedBlock`]
    #[error(transparent)]
    Codec(#[from] CodecError),

    /// The reconstructed block's digest does not match the commitment's block digest
    #[error("block digest mismatch: reconstructed block does not match commitment digest")]
    DigestMismatch,

    /// The reconstructed block's config does not match the commitment's coding config
    #[error("block config mismatch: reconstructed config does not match commitment config")]
    ConfigMismatch,

    /// The reconstructed block's embedded context does not match the commitment context digest
    #[error("block context mismatch: reconstructed context does not match commitment context")]
    ContextMismatch,
}

/// The outcome of a reconstruction job.
enum Outcome<B, C: CodingScheme> {
    /// Fewer than the minimum shards passed verification. Holds every checked shard.
    Insufficient(Vec<SizedShard<C>>),
    /// Enough shards passed verification to decode the block.
    Decoded(Result<B, Error<C>>),
}

/// A finished reconstruction job.
struct Reconstructed<N, B, C: CodingScheme, H> {
    /// The commitment whose block the job reconstructs.
    commitment: Commitment<B, C, H>,
    /// When the job was submitted.
    start: SystemTime,
    /// Senders whose shards failed verification.
    invalid: Vec<N>,
    /// The result of verification and decoding.
    outcome: Outcome<B, C>,
}

/// Verifies `pending` shards and decodes the block once at least the minimum are checked.
fn reconstruct<N, B, C, H>(
    commitment: Commitment<B, C, H>,
    start: SystemTime,
    mut checked: Vec<SizedShard<C>>,
    pending: Vec<(N, IndexedShard<C>)>,
    cfg: &B::Cfg,
    strategy: &impl Strategy,
) -> Reconstructed<N, B, C, H>
where
    N: Array,
    B: CertifiableBlock + Codec,
    C: CodingScheme,
    H: Hasher,
{
    let config = commitment.config();
    let mut invalid = Vec::new();
    if !pending.is_empty() {
        // The batch result order keeps verification failures bound to their senders.
        let shards = pending
            .iter()
            .map(|(_, shard)| (shard.index, &shard.data))
            .collect::<Vec<_>>();
        let results = C::check_many(&config, &commitment.root(), &shards, strategy);
        for ((peer, indexed), result) in zip_eq(pending, results) {
            match result {
                Ok(shard) => checked.push(SizedShard {
                    shard,
                    size: indexed.data.encode_size(),
                }),
                Err(_) => invalid.push(peer),
            }
        }
    }
    let outcome = if checked.len() < usize::from(config.minimum_shards.get()) {
        Outcome::Insufficient(checked)
    } else {
        Outcome::Decoded(decode(commitment, &checked, cfg, strategy))
    };
    Reconstructed {
        commitment,
        start,
        invalid,
        outcome,
    }
}

/// Decodes the block encoded by `checked` shards and validates it against `commitment`.
fn decode<B, C, H>(
    commitment: Commitment<B, C, H>,
    checked: &[SizedShard<C>],
    cfg: &B::Cfg,
    strategy: &impl Strategy,
) -> Result<B, Error<C>>
where
    B: CertifiableBlock + Codec,
    C: CodingScheme,
    H: Hasher,
{
    let blob = C::decode(
        &commitment.config(),
        &commitment.root(),
        checked.iter().map(|sized| &sized.shard),
        strategy,
    )
    .map_err(Error::Coding)?;

    // The blob is the block followed by its coding config.
    let (inner, config): (B, CodingConfig) = Decode::decode_cfg(blob, &(cfg.clone(), ()))?;
    match validate_reconstruction(&inner, config, commitment, strategy) {
        Ok(()) => Ok(inner),
        Err(InvariantError::BlockDigest) => Err(Error::DigestMismatch),
        Err(InvariantError::CodingConfig) => {
            debug!(
                %commitment,
                expected_config = ?commitment.config(),
                actual_config = ?config,
                "reconstructed block config does not match commitment config, but digest matches"
            );
            Err(Error::ConfigMismatch)
        }
        Err(InvariantError::ContextDigest(expected, actual)) => {
            debug!(
                %commitment,
                expected_context_digest = ?expected,
                actual_context_digest = ?actual,
                "reconstructed block context digest does not match commitment context digest"
            );
            Err(Error::ContextMismatch)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum BlockSubscriptionKey<K, D> {
    Commitment(K),
    Digest(D),
}

/// Configuration for the [`Engine`].
pub struct Config<N, S, X, D, B, T>
where
    N: Array,
    S: Provider<Scope = Epoch>,
    X: Blocker<Name = N>,
    D: PeerProvider<Name = N>,
    B: CertifiableBlock + Codec,
    T: Strategy,
{
    /// The provider of each epoch's roster.
    ///
    /// A value registered for an epoch in which this node is a committee member must report
    /// the node's membership ([`Roster::me`]) even when it cannot sign. The leader
    /// sends each committee member the shard at its index, and the engine needs that index to
    /// accept the shard, gossip it once verified, and disperse the node's own proposals.
    pub verifier_provider: S,

    /// The peer blocker.
    pub blocker: X,

    /// [`commonware_codec::Read`] configuration for decoding blocks. Every node must use the same
    /// value.
    ///
    /// Peers are blocked for sending a shard whose data is wider than the coding scheme produces,
    /// under the config the shard's commitment claims, from a block at the
    /// [`BoundedBlock::max_encode_size`] bound of this configuration followed by its coding config.
    /// The claimed config is untrusted until consensus confirms the commitment, so shard data may
    /// reach the scheme's widest for such a block. Under a one-shard config, that data is at least
    /// the whole block.
    pub block_codec_config: B::Cfg,

    /// The strategy that checks and decodes received shards, encodes shards for dispersal, and
    /// runs reconstruction jobs.
    pub strategy: T,

    /// The size of the mailbox buffer.
    pub mailbox_size: NonZeroUsize,

    /// Number of shards to buffer per peer.
    ///
    /// Shards for commitments without a reconstruction state are buffered per
    /// peer in a fixed-size ring to bound memory under Byzantine spam. These
    /// shards are only ingested when consensus asks the engine to gather their
    /// commitment via [`Mailbox::gather`].
    ///
    /// Shards wait here in memory until consensus signals their commitment: at most
    /// `peer_buffer_size` per tracked primary peer, each carrying data up to the scheme's widest
    /// for the block bound of `block_codec_config`. An honest peer sends each recipient about one
    /// shard per block, so size the ring for the number of blocks a node can trail its peers by. A
    /// ring too small for a distant or slow node evicts shards before they are needed, and the node
    /// then fetches those blocks from the resolver instead of reconstructing them.
    pub peer_buffer_size: NonZeroUsize,

    /// The maximum number of commitment records retained.
    ///
    /// Records with the lowest rounds are evicted first. Once the window is full, a consensus
    /// signal at or below the lowest retained round creates no record. Must be at least
    /// `2 * (max(1, optimistic_views) + 2)`, where `optimistic_views` is
    /// [`crate::simplex::elector::Terms::optimistic_views`].
    pub records: NonZeroUsize,

    /// Provider for peer set information. Shards that precede their
    /// commitment's record are buffered per peer only while that peer is a
    /// primary of some tracked peer set
    /// ([`commonware_p2p::PeerSetUpdate::all`]), matching
    /// [`commonware_broadcast::buffered::Engine`]. The proposer uses the
    /// whole union to find non-participants. Relays use the sender's connected peers.
    pub peer_provider: D,
}

/// The data currently owned for a consensus commitment.
enum CommitmentPhase<B, C, H, N>
where
    B: Block,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    /// Shards are still being accumulated or validated.
    Reconstructing(ReconstructionState<N, B, C, H>),
    /// The block is cached. Retained reconstruction state holds no shards and only
    /// tracks verification of a late assigned shard.
    Cached {
        block: Arc<CodedBlock<B, C, H>>,
        reconstruction: Option<ReconstructionState<N, B, C, H>>,
    },
}

/// The single lifecycle owner for a consensus commitment.
///
/// The observation round determines both the eviction order and the epoch whose
/// roster classifies shards. Keeping it outside the phase prevents
/// cached and reconstructing views of the same commitment from diverging.
struct CommitmentRecord<B, C, H, N>
where
    B: Block,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    round: Round,
    phase: CommitmentPhase<B, C, H, N>,
    proposed: bool,
}

/// Lifecycle records keyed by the complete commitment, including its coding
/// root and configuration.
type CommitmentRecords<B, C, H, N> = BTreeMap<Commitment<B, C, H>, CommitmentRecord<B, C, H, N>>;

impl<B, C, H, N> CommitmentRecord<B, C, H, N>
where
    B: Block,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    /// Creates a record that is reconstructing a commitment observed at `round`.
    const fn reconstructing(round: Round, reconstruction: ReconstructionState<N, B, C, H>) -> Self {
        Self {
            round,
            phase: CommitmentPhase::Reconstructing(reconstruction),
            proposed: false,
        }
    }

    /// Creates a record for a block already available at `round`.
    const fn cached(round: Round, block: Arc<CodedBlock<B, C, H>>) -> Self {
        Self {
            round,
            phase: CommitmentPhase::Cached {
                block,
                reconstruction: None,
            },
            proposed: false,
        }
    }

    /// Returns the latest valid observation round.
    const fn round(&self) -> Round {
        self.round
    }

    /// Ensures that `round` uses the epoch that owns this commitment record.
    fn validate_epoch(&self, round: Round) -> Result<(), Epoch> {
        let existing_epoch = self.round.epoch();
        if existing_epoch != round.epoch() {
            return Err(existing_epoch);
        }
        Ok(())
    }

    /// Records a same-epoch observation without moving the eviction round backward.
    fn observe(&mut self, round: Round) -> Result<(), Epoch> {
        self.validate_epoch(round)?;
        self.round = self.round.max(round);
        Ok(())
    }

    /// Returns the cached block, if available.
    const fn block(&self) -> Option<&Arc<CodedBlock<B, C, H>>> {
        match &self.phase {
            CommitmentPhase::Reconstructing(_) => None,
            CommitmentPhase::Cached { block, .. } => Some(block),
        }
    }

    /// Returns shard reconstruction state retained for the commitment, if any.
    const fn reconstruction(&self) -> Option<&ReconstructionState<N, B, C, H>> {
        match &self.phase {
            CommitmentPhase::Reconstructing(reconstruction) => Some(reconstruction),
            CommitmentPhase::Cached { reconstruction, .. } => reconstruction.as_ref(),
        }
    }

    /// Returns mutable shard reconstruction state retained for the commitment, if any.
    const fn reconstruction_mut(&mut self) -> Option<&mut ReconstructionState<N, B, C, H>> {
        match &mut self.phase {
            CommitmentPhase::Reconstructing(reconstruction) => Some(reconstruction),
            CommitmentPhase::Cached { reconstruction, .. } => reconstruction.as_mut(),
        }
    }

    /// Returns whether the local validator can satisfy its assigned-shard obligation.
    fn is_assigned_shard_ready(&self) -> bool {
        self.proposed
            || self
                .reconstruction()
                .is_some_and(ReconstructionState::is_assigned_shard_verified)
    }

    /// Records that the local validator built and cached this commitment.
    const fn mark_proposed(&mut self) {
        self.proposed = true;
    }

    /// Caches `block` while preserving reconstruction state needed for shard readiness.
    ///
    /// If a block is already cached, retains and returns the existing instance.
    fn install_block(&mut self, block: Arc<CodedBlock<B, C, H>>) -> Arc<CodedBlock<B, C, H>> {
        let previous = std::mem::replace(
            &mut self.phase,
            CommitmentPhase::Cached {
                block: Arc::clone(&block),
                reconstruction: None,
            },
        );
        self.phase = match previous {
            CommitmentPhase::Reconstructing(reconstruction) => CommitmentPhase::Cached {
                block: Arc::clone(&block),
                reconstruction: Some(reconstruction.into_ready()),
            },
            cached @ CommitmentPhase::Cached { .. } => cached,
        };
        self.block()
            .cloned()
            .expect("installing a block must leave a cached phase")
    }
}

/// A network layer for broadcasting and receiving [`CodedBlock`]s as [`Shard`]s.
///
/// When enough [`Shard`]s are present in the mailbox, the [`Engine`] may facilitate
/// reconstruction of the original [`CodedBlock`] and notify any subscribers waiting for it.
///
/// # Message Sizes
///
/// ```text
/// Shard:
///
/// +------------------+-----------+-------------------------------------------------------------+
/// | commitment (100) | index (2) | chunk (up to C::max_shard_size for the coded block bound)   |
/// +------------------+-----------+-------------------------------------------------------------+
/// ```
///
/// Each payload the engine sends is the encoding of one [`Shard`]. The engine sends the shards of
/// each block the node proposes and relays the node's own shard once verified. A relayed shard
/// arrived on the engine's receiver, so the receiver must yield no payload larger than the
/// sender's network admits. The channels of one p2p network and the paired subchannels of a
/// [`Muxer`](commonware_p2p::utils::mux::Muxer) meet this.
pub struct Engine<E, S, X, D, C, H, B, N, T>
where
    E: Rng + Spawner + Metrics + Clock,
    S: Provider<Scope = Epoch>,
    S::Verifier: Roster<Name = N>,
    X: Blocker,
    D: PeerProvider<Name = N>,
    C: CodingScheme,
    H: Hasher,
    B: CertifiableBlock + Codec,
    N: Array,
    T: Strategy,
{
    /// Context held by the actor.
    context: ContextCell<E>,

    /// Receiver for incoming messages to the actor.
    mailbox: mailbox::Receiver<Message<B, C, H>>,

    /// The provider of each epoch's roster.
    verifier_provider: S,

    /// The peer blocker.
    blocker: X,

    /// [`commonware_codec::Read`] configuration for decoding [`CodedBlock`]s.
    block_codec_config: B::Cfg,

    /// The strategy that checks and decodes received shards, encodes shards for dispersal, and
    /// runs reconstruction jobs.
    strategy: T,

    /// The cache and reconstruction lifecycle for each observed [`Commitment`].
    records: CommitmentRecords<B, C, H, N>,

    /// Per-peer ring buffers for shards received before consensus reports their commitment.
    ///
    /// Empty buffers are retained for active peers and only evicted when the
    /// peer is no longer a primary of any tracked peer set.
    peer_buffers: BTreeMap<N, VecDeque<Shard<B, C, H>>>,

    /// Maximum buffered shards per peer.
    peer_buffer_size: NonZeroUsize,

    /// Maximum number of commitment records retained.
    window: NonZeroUsize,

    /// Provider for peer set information.
    peer_provider: D,

    /// Latest union of peer membership from the peer set subscription
    /// ([`commonware_p2p::PeerSetUpdate::all`]).
    aggregate_peers: Set<N>,

    /// Primary peers of every tracked peer set, allowed to retain shard buffers.
    primary_peers: Set<N>,

    /// Open subscriptions for assigned shard verification for the keyed
    /// [`Commitment`].
    ///
    /// For participants, readiness is satisfied once the shard for the local
    /// participant index has been verified. Reconstruction from peer gossip is
    /// tracked separately and does not satisfy this readiness condition.
    ///
    /// Proposers are a special case: they satisfy readiness once their local
    /// proposal is cached because they already hold all shards.
    assigned_shard_verified_subscriptions: BTreeMap<Commitment<B, C, H>, Vec<oneshot::Sender<()>>>,

    /// Open subscriptions for the reconstruction of a [`CodedBlock`] with
    /// the keyed [`Commitment`].
    #[allow(clippy::type_complexity)]
    block_subscriptions: BTreeMap<
        BlockSubscriptionKey<Commitment<B, C, H>, B::Digest>,
        Vec<oneshot::Sender<Arc<CodedBlock<B, C, H>>>>,
    >,

    /// Reconstruction jobs. Each job's [`Aborter`] is held by the reconstruction state of its
    /// commitment.
    jobs: AbortablePool<'static, Reconstructed<N, B, C, H>>,

    /// Metrics for the shard engine.
    metrics: ShardMetrics<N>,
}

impl<E, S, X, D, C, H, B, N, T> Engine<E, S, X, D, C, H, B, N, T>
where
    E: Rng + Spawner + Metrics + Clock,
    S: Provider<Scope = Epoch>,
    S::Verifier: Roster<Name = N>,
    X: Blocker<Name = N>,
    D: PeerProvider<Name = N>,
    C: CodingScheme,
    H: Hasher,
    B: CertifiableBlock + BoundedBlock + Codec,
    N: Array,
    T: Strategy,
{
    /// Create a new [`Engine`] with the given configuration.
    pub fn new(context: E, config: Config<N, S, X, D, B, T>) -> (Self, Mailbox<B, C, H>) {
        let metrics = ShardMetrics::new(&context);
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                verifier_provider: config.verifier_provider,
                blocker: config.blocker,
                block_codec_config: config.block_codec_config,
                strategy: config.strategy,
                records: BTreeMap::new(),
                peer_buffers: BTreeMap::new(),
                peer_buffer_size: config.peer_buffer_size,
                window: config.records,
                peer_provider: config.peer_provider,
                aggregate_peers: Set::default(),
                primary_peers: Set::default(),
                assigned_shard_verified_subscriptions: BTreeMap::new(),
                block_subscriptions: BTreeMap::new(),
                jobs: AbortablePool::default(),
                metrics,
            },
            Mailbox::new(sender),
        )
    }

    /// Start the engine.
    ///
    /// Decoded shards wait for the engine in a mailbox sized to the network receiver's
    /// [`commonware_p2p::Receiver::capacity`]. Each carries data up to the scheme's widest for the
    /// block bound of [`Config::block_codec_config`].
    pub fn start(
        mut self,
        network: (impl Sender<Name = N>, impl Receiver<Name = N>),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    /// Run the shard engine's event loop.
    async fn run(mut self, (sender, receiver): (impl Sender<Name = N>, impl Receiver<Name = N>)) {
        let mut sender = WrappedSender::<_, Shard<B, C, H>>::new(sender);
        let (receiver_service, mut receiver) =
            WrappedBackgroundReceiver::<_, N, X, _, Shard<B, C, H>, T>::new(
                self.context.child("shard_ingress"),
                receiver,
                B::max_encode_size(&self.block_codec_config),
                self.blocker.clone(),
                self.strategy.clone(),
            );
        receiver_service.start();
        let mut peer_set_subscription = self.peer_provider.subscribe().await;

        select_loop! {
            self.context,
            on_start => {
                // Clean up closed subscriptions.
                self.block_subscriptions.retain(|_, subscribers| {
                    subscribers.retain(|tx| !tx.is_closed());
                    !subscribers.is_empty()
                });
                self.assigned_shard_verified_subscriptions
                    .retain(|_, subscribers| {
                        subscribers.retain(|tx| !tx.is_closed());
                        !subscribers.is_empty()
                    });
            },
            on_stopped => {
                debug!("received shutdown signal, stopping shard engine");
            },
            // Removing or caching a record discards its job's result.
            Ok(reconstructed) = self.jobs.next_completed() else continue => {
                self.complete(reconstructed);
            },
            Some(update) = peer_set_subscription.recv() else {
                debug!("peer set subscription closed");
                return;
            } => {
                self.update_primary_peers(update.all.primary.clone());
                self.aggregate_peers = update.all.union();
            },
            Some(message) = self.mailbox.recv() else {
                debug!("shard mailbox closed, stopping shard engine");
                return;
            } => {
                if message.response_closed() {
                    continue;
                }

                match message {
                    Message::Disperse { block, round } => {
                        self.disperse_shards(&mut sender, round, block);
                    }
                    Message::Gather {
                        commitment,
                        round,
                        recovery,
                    } => {
                        self.handle_gather(&mut sender, commitment, round);
                        if let Some((target, recovery)) = recovery {
                            self.defer_recovery(target, round, recovery);
                        }
                    }
                    Message::GetByCommitment {
                        commitment,
                        response,
                    } => {
                        let block = self
                            .records
                            .get(&commitment)
                            .and_then(CommitmentRecord::block)
                            .cloned();
                        response.send_lossy(block);
                    }
                    Message::GetByDigest { digest, response } => {
                        let block = self.records.values().find_map(|record| {
                            let block = record.block()?;
                            (block.digest() == digest).then(|| Arc::clone(block))
                        });
                        response.send_lossy(block);
                    }
                    Message::SubscribeAssignedShardVerified {
                        commitment,
                        response,
                    } => {
                        self.handle_assigned_shard_verified_subscription(commitment, response);
                    }
                    Message::SubscribeByCommitment {
                        commitment,
                        response,
                    } => {
                        self.handle_block_subscription(
                            BlockSubscriptionKey::Commitment(commitment),
                            response,
                        );
                    }
                    Message::SubscribeByDigest { digest, response } => {
                        self.handle_block_subscription(
                            BlockSubscriptionKey::Digest(digest),
                            response,
                        );
                    }
                }

                // A consensus signal may have admitted a record beyond the window.
                self.trim();
            },
            Some((peer, shard)) = receiver.recv() else {
                debug!("receiver closed, stopping shard engine");
                return;
            } => {
                self.handle_network_shard(&mut sender, peer, shard);
            },
        }
    }

    /// Handles a decoded shard received from the network.
    fn handle_network_shard<Sr: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<Sr, Shard<B, C, H>>,
        peer: N,
        shard: Shard<B, C, H>,
    ) {
        self.metrics.shards_received.get_or_create_by(&peer).inc();

        let commitment = shard.commitment();
        if !self.should_handle_network_shard(commitment) {
            return;
        }

        if let Some(record) = self.records.get(&commitment)
            && record.reconstruction().is_some()
        {
            let round = record.round();
            let Some(verifier) = self.verifier_provider.verifier(round.epoch()) else {
                debug!(%commitment, "no verifier for epoch, ignoring shard");
                return;
            };
            let state = self
                .records
                .get_mut(&commitment)
                .and_then(CommitmentRecord::reconstruction_mut)
                .expect("reconstruction checked as present");
            let progressed = state.on_network_shard(
                peer,
                shard,
                verifier.as_ref(),
                &mut self.blocker,
                &self.strategy,
            );
            if progressed {
                self.try_advance(sender, commitment);
            }
        } else {
            self.buffer_peer_shard(peer, shard);
        }
    }

    /// Returns whether an incoming network shard should still be processed.
    ///
    /// A cached record handles arrivals only on a participant whose assigned
    /// shard is unverified, so that a late assigned shard is verified and
    /// relayed. Any other cached record ignores every arrival.
    fn should_handle_network_shard(&self, commitment: Commitment<B, C, H>) -> bool {
        if let Some(record) = self.records.get(&commitment)
            && record.block().is_some()
        {
            return record
                .reconstruction()
                .is_some_and(|s| !s.is_assigned_shard_verified())
                && self
                    .verifier_provider
                    .verifier(record.round().epoch())
                    .is_some_and(|scheme| scheme.me().is_some());
        }
        true
    }

    /// Starts a job that verifies pending shards and decodes the block once the checked and
    /// pending shards reach the minimum.
    fn try_reconstruct(&mut self, commitment: Commitment<B, C, H>) {
        // Only records without a cached block await quorum, and each holds at most one job.
        let Some(ReconstructionState::AwaitingQuorum(state)) = self
            .records
            .get_mut(&commitment)
            .and_then(CommitmentRecord::reconstruction_mut)
        else {
            return;
        };
        let minimum = usize::from(commitment.config().minimum_shards.get());
        let checked = state.checked_shards.len();
        if state.job.is_some() || checked + state.pending_shards.len() < minimum {
            return;
        }

        // Verify only the pending shards decoding needs. The rest replace any that fail.
        let pending = iter::from_fn(|| state.pending_shards.pop_first())
            .take(minimum.saturating_sub(checked))
            .collect::<Vec<_>>();
        let checked = mem::take(&mut state.checked_shards);

        // The spawn hint is the encoded size of the shards the job takes.
        let len = checked
            .iter()
            .map(|sized| sized.size)
            .chain(pending.iter().map(|(_, shard)| shard.data.encode_size()))
            .sum();
        let cfg = self.block_codec_config.clone();
        let start = self.context.current();

        // Both outcomes carry the same value, so a smaller error would not shrink the result.
        #[allow(clippy::result_large_err)]
        let job = self.strategy.try_spawn(len, move |strategy| {
            // Peers can cut a job short with invalid shards. Only a decoded block shows its cost.
            let done = reconstruct(commitment, start, checked, pending, &cfg, &strategy);
            if matches!(done.outcome, Outcome::Decoded(Ok(_))) {
                Ok(done)
            } else {
                Err(done)
            }
        });
        state.job = Some(ReconstructionJob {
            _aborter: self.jobs.push(async move {
                let (Ok(done) | Err(done)) = job.await;
                done
            }),
            recovery_waiters: Vec::new(),
        });
    }

    /// Hold the recovery check only for the job that owns these shards.
    /// An insufficient batch releases the check before the next job starts.
    fn defer_recovery(
        &mut self,
        commitment: Commitment<B, C, H>,
        round: Round,
        recovery: oneshot::Sender<()>,
    ) {
        if let Some(record) = self.records.get_mut(&commitment)
            && record.validate_epoch(round).is_ok()
            && let Some(ReconstructionState::AwaitingQuorum(state)) = record.reconstruction_mut()
            && let Some(job) = &mut state.job
        {
            job.recovery_waiters.push(recovery);
        }
    }

    /// Applies a finished reconstruction job to the record that started it.
    ///
    /// A successful reconstruction caches the block and drops the record's shards. A failed
    /// reconstruction removes the record and closes its commitment-specific subscriptions. With
    /// too few valid shards, the checked shards return to the record and another job starts once
    /// enough shards are available.
    fn complete(&mut self, reconstructed: Reconstructed<N, B, C, H>) {
        let Reconstructed {
            commitment,
            start,
            invalid,
            outcome,
        } = reconstructed;
        for peer in invalid {
            commonware_p2p::block!(self.blocker, peer, "invalid shard received");
        }

        // Removing or caching a record drops its job's aborter, so only a job whose record awaits
        // quorum yields its result.
        let record = self
            .records
            .get_mut(&commitment)
            .expect("a completed job's record must exist");
        let round = record.round();
        let Some(ReconstructionState::AwaitingQuorum(state)) = record.reconstruction_mut() else {
            unreachable!("a completed job's record must await quorum");
        };
        state.job = None;
        match outcome {
            Outcome::Insufficient(checked) => {
                state.checked_shards.extend(checked);
                self.try_reconstruct(commitment);
            }
            Outcome::Decoded(Ok(inner)) => {
                self.metrics
                    .reconstruction_duration
                    .observe_between(start, self.context.current());

                // Decoding verified the blob against the commitment, so shards can be lazily
                // re-constructed if need be.
                let block = self
                    .cache_block(
                        round,
                        Arc::new(CodedBlock::precomputed(
                            Digested::precomputed(inner, commitment.block()),
                            commitment,
                        )),
                    )
                    .expect("reconstruction uses its commitment record's epoch");
                self.metrics.blocks_reconstructed_total.inc();

                // Do not prune other records here. A Byzantine leader can
                // equivocate by proposing multiple commitments in the same
                // round, so more than one block may be reconstructed for a
                // given round. Cached blocks leave only through window eviction.
                debug!(
                    %commitment,
                    parent = %block.parent(),
                    height = %block.height(),
                    "successfully reconstructed block from shards"
                );
            }
            Outcome::Decoded(Err(err)) => {
                debug!(%commitment, ?err, "failed to reconstruct block from checked shards");
                self.evict(commitment);
                self.assigned_shard_verified_subscriptions
                    .remove(&commitment);

                // Before marshal accepts a block, a candidate can claim a digest it cannot
                // reconstruct. Removing it therefore does not prove the digest unavailable.
                self.block_subscriptions
                    .remove(&BlockSubscriptionKey::Commitment(commitment));
                self.metrics.reconstruction_failures_total.inc();
            }
        }
    }

    /// Starts reconstructing a commitment that consensus observed and ingests the shards
    /// buffered for it.
    ///
    /// A commitment that already has a record only records the observation. A reconstructing
    /// record ingested its buffered shards when it was created and handles later ones on
    /// arrival, and a cached block needs no buffered shard.
    fn handle_gather<Sr: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<Sr, Shard<B, C, H>>,
        commitment: Commitment<B, C, H>,
        round: Round,
    ) {
        if let Some(record) = self.records.get_mut(&commitment) {
            if let Err(existing_epoch) = record.observe(round) {
                warn!(
                    %commitment,
                    %existing_epoch,
                    observed_epoch = %round.epoch(),
                    "commitment observation has conflicting epoch, ignoring"
                );
            }
            return;
        }
        let Some(verifier) = self.verifier_provider.verifier(round.epoch()) else {
            warn!(%commitment, "no verifier for epoch, ignoring gather call");
            return;
        };

        // Shards for a commitment the window declines stay in the peer buffers.
        if !self.admits(round) {
            debug!(
                %commitment,
                %round,
                "gather call at or below the lowest retained round"
            );
            return;
        }
        self.insert_reconstruction_record(commitment, round, ReconstructionState::new());
        let buffered_progress = self.ingest_buffered_shards(commitment, verifier.as_ref());
        if buffered_progress {
            self.try_advance(sender, commitment);
        }
    }

    /// Buffer a shard from a peer until consensus reports its commitment.
    fn buffer_peer_shard(&mut self, peer: N, shard: Shard<B, C, H>) {
        if self.primary_peers.position(&peer).is_none() {
            debug!(
                ?peer,
                "shard from peer outside tracked primary sets not buffered"
            );
            return;
        }
        let queue = self.peer_buffers.entry(peer).or_default();
        if queue.len() >= self.peer_buffer_size.get() {
            let _ = queue.pop_front();
        }
        queue.push_back(shard);
    }

    fn update_primary_peers(&mut self, peers: Set<N>) {
        self.peer_buffers
            .retain(|peer, _| peers.position(peer).is_some());
        self.primary_peers = peers;
    }

    /// Ingest every shard buffered for a commitment into its new reconstruction state.
    ///
    /// `roster` belongs to the record's epoch and classifies the shards.
    fn ingest_buffered_shards(
        &mut self,
        commitment: Commitment<B, C, H>,
        roster: &S::Verifier,
    ) -> bool {
        let mut buffered = Vec::new();
        for (peer, queue) in self.peer_buffers.iter_mut() {
            let mut i = 0;
            while i < queue.len() {
                if queue[i].commitment() != commitment {
                    i += 1;
                    continue;
                }
                let shard = queue.swap_remove_back(i).expect("index is valid");
                buffered.push((peer.clone(), shard));
            }
        }

        let state = self
            .records
            .get_mut(&commitment)
            .and_then(CommitmentRecord::reconstruction_mut)
            .expect("a record must hold reconstruction state to ingest buffered shards");

        // Ingest buffered shards into the active reconstruction state.
        let mut progressed = false;
        for (peer, shard) in buffered {
            progressed |=
                state.on_network_shard(peer, shard, roster, &mut self.blocker, &self.strategy);
        }
        progressed
    }

    /// Creates the first lifecycle record for a reconstructing commitment.
    fn insert_reconstruction_record(
        &mut self,
        commitment: Commitment<B, C, H>,
        round: Round,
        reconstruction: ReconstructionState<N, B, C, H>,
    ) {
        let Entry::Vacant(entry) = self.records.entry(commitment) else {
            unreachable!("the commitment must have no record");
        };
        entry.insert(CommitmentRecord::reconstructing(round, reconstruction));
        self.metrics.reconstruction_states_count.inc();
    }

    /// Returns whether the window admits a new record observed at `round`.
    fn admits(&self, round: Round) -> bool {
        self.records.len() < self.window.get()
            || self.records.values().any(|record| record.round() < round)
    }

    /// Evicts the lowest-round records while the window is over capacity.
    ///
    /// Ties are evicted in commitment order.
    fn trim(&mut self) {
        while self.records.len() > self.window.get() {
            let (&commitment, _) = self
                .records
                .iter()
                .min_by_key(|(_, record)| record.round())
                .expect("an over-capacity window must hold a record");
            self.evict(commitment);
        }
    }

    /// Removes the record for `commitment` without closing any subscription.
    ///
    /// Dropping the record discards its reconstruction job's result.
    fn evict(&mut self, commitment: Commitment<B, C, H>) {
        let Some(record) = self.records.remove(&commitment) else {
            return;
        };
        if record.reconstruction().is_some() {
            self.metrics.reconstruction_states_count.dec();
        }
        if record.block().is_some() {
            self.metrics.reconstructed_blocks_cache_count.dec();
        }
    }

    /// Caches a block and notifies all subscribers waiting on it.
    ///
    /// A block without a record is retained only if the window admits `round`.
    fn cache_block(
        &mut self,
        round: Round,
        block: Arc<CodedBlock<B, C, H>>,
    ) -> Result<Arc<CodedBlock<B, C, H>>, Epoch> {
        let commitment = block.commitment();
        let cached = if let Some(record) = self.records.get_mut(&commitment) {
            record.observe(round)?;
            let newly_cached = record.block().is_none();
            let cached = record.install_block(block);
            if newly_cached {
                self.metrics.reconstructed_blocks_cache_count.inc();
            }
            cached
        } else {
            if self.admits(round) {
                self.records.insert(
                    commitment,
                    CommitmentRecord::cached(round, Arc::clone(&block)),
                );
                self.metrics.reconstructed_blocks_cache_count.inc();
            }
            block
        };
        self.notify_block_subscribers(&cached);
        Ok(cached)
    }

    /// Disperses the shards of a [`CodedBlock`] and caches the block.
    ///
    /// - Participants receive the shard matching their participant index.
    /// - Non-participants in aggregate membership receive the leader's shard.
    fn disperse_shards<Sr: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<Sr, Shard<B, C, H>>,
        round: Round,
        block: Arc<CodedBlock<B, C, H>>,
    ) {
        let commitment = block.commitment();

        if let Some(record) = self.records.get(&commitment)
            && let Err(existing_epoch) = record.validate_epoch(round)
        {
            warn!(
                %commitment,
                %existing_epoch,
                observed_epoch = %round.epoch(),
                "local proposal has conflicting epoch, ignoring"
            );
            return;
        }

        let Some(verifier) = self.verifier_provider.verifier(round.epoch()) else {
            warn!(%commitment, "no verifier available, cannot disperse shards");
            return;
        };
        let participants = verifier.participants();
        let Some(my_index) = verifier.me().map(|m| Widen::widen(m.index().get())) else {
            warn!(
                %commitment,
                "cannot disperse shards: local proposer is not a participant"
            );
            return;
        };

        // Shards map to participants by index, so the block must be coded into exactly one shard
        // per member of the committee.
        let shard_count = block.shards(&self.strategy).len();
        if shard_count != participants.len() {
            warn!(
                %commitment,
                shard_count,
                participants = participants.len(),
                "cannot disperse shards: participant/shard count mismatch"
            );
            return;
        }

        let leader_shard = block
            .shard(my_index as u16)
            .expect("proposer's shard must exist");

        // Send each participant their corresponding shard.
        for (index, peer) in participants.iter().enumerate() {
            if index == my_index {
                continue;
            }

            let Some(shard) = block.shard(index as u16) else {
                warn!(
                    %commitment,
                    index,
                    "cannot disperse shards: missing shard for participant index"
                );
                return;
            };
            let _ = sender.send(Recipients::One(peer.clone()), shard, true);
        }

        // Send the leader's shard to peers in aggregate membership who are not participants.
        let non_participants: Vec<N> = self
            .aggregate_peers
            .iter()
            .filter(|peer| participants.index(peer).is_none())
            .cloned()
            .collect();
        if !non_participants.is_empty() {
            let _ = sender.send(Recipients::Some(non_participants), leader_shard, true);
        }

        // Cache the block so we don't have to reconstruct it again. The window may decline a
        // block from an old round.
        self.cache_block(round, block)
            .expect("local proposal epoch must be validated before dispersal");
        if let Some(record) = self.records.get_mut(&commitment) {
            record.mark_proposed();
        }

        // Local proposals bypass reconstruction, so shard subscribers waiting
        // for "our valid shard arrived" still need a notification.
        self.notify_assigned_shard_verified_subscribers(commitment);

        debug!(?commitment, "dispersed shards");
    }

    /// Broadcasts any pending validated shard and starts reconstruction when enough shards
    /// are available.
    fn try_advance<Sr: Sender<Name = N>>(
        &mut self,
        sender: &mut WrappedSender<Sr, Shard<B, C, H>>,
        commitment: Commitment<B, C, H>,
    ) {
        if let Some((source, shard)) = self
            .records
            .get_mut(&commitment)
            .and_then(CommitmentRecord::reconstruction_mut)
            .and_then(ReconstructionState::take_pending_relay)
        {
            // Any participant may have supplied this shard, even when the leader
            // proposed a different commitment in the same round.
            if let Ok(checked) = sender.check(Recipients::AllBut(source))
                && checked.send(shard, true).accepted()
            {
                debug!(?commitment, "relayed assigned shard");
            }
            self.notify_assigned_shard_verified_subscribers(commitment);
        }
        self.try_reconstruct(commitment);
    }

    /// Handles the registry of an assigned shard verification subscription.
    ///
    /// For participants this is tied to verification of the shard for the local
    /// index, not to generic block reconstruction.
    fn handle_assigned_shard_verified_subscription(
        &mut self,
        commitment: Commitment<B, C, H>,
        response: oneshot::Sender<()>,
    ) {
        // Answer immediately if our own shard has been verified or we built the block.
        if self
            .records
            .get(&commitment)
            .is_some_and(CommitmentRecord::is_assigned_shard_ready)
        {
            response.send_lossy(());
            return;
        }

        self.assigned_shard_verified_subscriptions
            .entry(commitment)
            .or_default()
            .push(response);
    }

    /// Handles the registry of a block subscription.
    fn handle_block_subscription(
        &mut self,
        key: BlockSubscriptionKey<Commitment<B, C, H>, B::Digest>,
        response: oneshot::Sender<Arc<CodedBlock<B, C, H>>>,
    ) {
        let block = match key {
            BlockSubscriptionKey::Commitment(commitment) => self
                .records
                .get(&commitment)
                .and_then(CommitmentRecord::block),
            BlockSubscriptionKey::Digest(digest) => self
                .records
                .values()
                .filter_map(CommitmentRecord::block)
                .find(|block| block.digest() == digest),
        };

        // Answer immediately if we have the block cached.
        if let Some(block) = block {
            response.send_lossy(Arc::clone(block));
            return;
        }

        self.block_subscriptions
            .entry(key)
            .or_default()
            .push(response);
    }

    /// Notifies and cleans up any subscriptions waiting for assigned shard
    /// verification.
    fn notify_assigned_shard_verified_subscribers(&mut self, commitment: Commitment<B, C, H>) {
        if let Some(mut subscribers) = self
            .assigned_shard_verified_subscriptions
            .remove(&commitment)
        {
            for subscriber in subscribers.drain(..) {
                subscriber.send_lossy(());
            }
        }
    }

    /// Notifies and cleans up any subscriptions for a reconstructed block.
    fn notify_block_subscribers(&mut self, block: &Arc<CodedBlock<B, C, H>>) {
        let commitment = block.commitment();
        let digest = block.digest();

        // Notify by-commitment subscribers.
        if let Some(mut subscribers) = self
            .block_subscriptions
            .remove(&BlockSubscriptionKey::Commitment(commitment))
        {
            for subscriber in subscribers.drain(..) {
                subscriber.send_lossy(Arc::clone(block));
            }
        }

        // Notify by-digest subscribers.
        if let Some(mut subscribers) = self
            .block_subscriptions
            .remove(&BlockSubscriptionKey::Digest(digest))
        {
            for subscriber in subscribers.drain(..) {
                subscriber.send_lossy(Arc::clone(block));
            }
        }
    }
}

/// Erasure coded block reconstruction state machine.
enum ReconstructionState<N, B, C, H>
where
    N: Array,
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    /// Stage 1: accumulate shards. The shard for our assigned index is verified
    /// immediately. Other shards are buffered, and reconstruction jobs verify those
    /// that decoding needs.
    AwaitingQuorum(AwaitingQuorumState<N, B, C, H>),
    /// Stage 2: the block is cached. Only the assigned shard is still accepted.
    Ready(ReadyState<N, B, C, H>),
}

/// A coding shard paired with its participant index.
struct IndexedShard<C: CodingScheme> {
    index: u16,
    data: C::Shard,
}

/// A checked coding shard paired with the encoded size of the shard it was checked from.
struct SizedShard<C: CodingScheme> {
    shard: C::CheckedShard,
    size: usize,
}

/// State shared across all reconstruction phases.
struct CommonState<N, B, C, H>
where
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    /// The validated shard and its authenticated source, held until relay.
    pending_relay: Option<(N, Shard<B, C, H>)>,
    /// Whether the shard for our assigned index has been verified.
    assigned_shard_verified: bool,
}

/// Phase data for `ReconstructionState::AwaitingQuorum`.
///
/// Sender-indexed shards are buffered until enough are available to attempt
/// batch validation. A participant's assigned shard is verified eagerly via
/// `C::check`, regardless of which participant delivered it.
struct AwaitingQuorumState<N, B, C, H>
where
    N: Array,
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    common: CommonState<N, B, C, H>,
    /// Raw shard data received per index, retained for equivocation detection.
    received_shards: BTreeMap<u16, C::Shard>,
    /// Shards that have been verified and are ready to contribute to reconstruction.
    checked_shards: Vec<SizedShard<C>>,
    /// Shards pending batch validation, keyed by sender.
    pending_shards: BTreeMap<N, IndexedShard<C>>,
    /// The in-flight reconstruction job. Dropping it discards the job's result. A worker skips the
    /// job if its future is dropped before it starts.
    job: Option<ReconstructionJob>,
}

struct ReconstructionJob {
    /// Evicting the record or caching a proposal discards the job's result.
    _aborter: Aborter,
    /// Certification and children can all wait on the same decode. Dropping the
    /// job releases every caller to recheck local availability independently.
    recovery_waiters: Vec<oneshot::Sender<()>>,
}

/// Phase data for `ReconstructionState::Ready`.
///
/// The block is cached and no shards are retained. Only the assigned shard is still accepted.
struct ReadyState<N, B, C, H>
where
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    common: CommonState<N, B, C, H>,
}

impl<N, B, C, H> CommonState<N, B, C, H>
where
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    /// Create a new empty common state.
    const fn new() -> Self {
        Self {
            pending_relay: None,
            assigned_shard_verified: false,
        }
    }
}

impl<N, B, C, H> ReconstructionState<N, B, C, H>
where
    N: Array,
    B: Digestible,
    C: CodingScheme,
    H: Hasher,
{
    /// Create an initial reconstruction state for a commitment.
    const fn new() -> Self {
        Self::AwaitingQuorum(AwaitingQuorumState {
            common: CommonState::new(),
            received_shards: BTreeMap::new(),
            checked_shards: Vec::new(),
            pending_shards: BTreeMap::new(),
            job: None,
        })
    }

    /// Ends shard accumulation once the block is cached, dropping received, checked, and
    /// pending shards and discarding the result of any in-flight job.
    fn into_ready(self) -> Self {
        match self {
            Self::AwaitingQuorum(state) => Self::Ready(ReadyState {
                common: state.common,
            }),
            ready @ Self::Ready(_) => ready,
        }
    }

    /// Access common state shared across all phases.
    const fn common(&self) -> &CommonState<N, B, C, H> {
        match self {
            Self::AwaitingQuorum(state) => &state.common,
            Self::Ready(state) => &state.common,
        }
    }

    /// Mutably access common state shared across all phases.
    const fn common_mut(&mut self) -> &mut CommonState<N, B, C, H> {
        match self {
            Self::AwaitingQuorum(state) => &mut state.common,
            Self::Ready(state) => &mut state.common,
        }
    }

    /// Returns whether the shard for our assigned index has been verified.
    const fn is_assigned_shard_verified(&self) -> bool {
        self.common().assigned_shard_verified
    }

    /// Takes the verified assigned shard to relay it.
    ///
    /// Returns [`None`] if the assigned shard hasn't been verified yet or was
    /// already taken.
    const fn take_pending_relay(&mut self) -> Option<(N, Shard<B, C, H>)> {
        self.common_mut().pending_relay.take()
    }

    /// Verify the assigned shard and store it for relaying to peers. While
    /// awaiting quorum, the shard also contributes to reconstruction.
    ///
    /// Returns `false` if verification fails (sender is blocked), `true` on
    /// success.
    fn verify_assigned_shard(
        &mut self,
        sender: N,
        commitment: Commitment<B, C, H>,
        shard: IndexedShard<C>,
        blocker: &mut impl Blocker<Name = N>,
        strategy: &impl Strategy,
    ) -> bool {
        let Ok(checked) = C::check(
            &commitment.config(),
            &commitment.root(),
            shard.index,
            &shard.data,
            strategy,
        ) else {
            commonware_p2p::block!(blocker, sender, "invalid assigned shard received");
            return false;
        };

        let common = self.common_mut();
        common.assigned_shard_verified = true;
        common.pending_relay = Some((
            sender,
            Shard::new(commitment, shard.index, shard.data.clone()),
        ));
        if let Self::AwaitingQuorum(state) = self {
            state.checked_shards.push(SizedShard {
                shard: checked,
                size: shard.data.encode_size(),
            });
            state.received_shards.insert(shard.index, shard.data);
        }
        true
    }

    /// Handle an incoming network shard.
    ///
    /// Returns `true` only when the shard caused state progress (buffered or
    /// validated), and `false` when rejected/blocked.
    ///
    /// ## Peer Blocking Rules
    ///
    /// The `sender` may be blocked via the provided [`Blocker`] if any of
    /// the following rules are violated:
    ///
    /// - MUST be sent by a participant in the current epoch. Non-participant
    ///   senders are blocked.
    /// - Any participant may deliver the shard at the local node's index when
    ///   the local roster reports its membership.
    /// - Other shards MUST match the sender's participant index. Any other
    ///   shard index results in blocking.
    /// - Each shard index may only contribute ONE shard per commitment.
    ///   Sending a second shard for the same index with different data
    ///   (equivocation) while awaiting quorum results in blocking the sender.
    /// - The assigned shard is verified eagerly via [`CodingScheme::check`].
    ///   If verification fails, the sender is blocked.
    /// - Own-index shards are buffered in `pending_shards`. Once enough shards
    ///   are available, a reconstruction job batch-validates the pending shards
    ///   that decoding needs and blocks the sender of each invalid one. Pending
    ///   shards left over when the block is cached are dropped unchecked.
    ///
    /// ## Silent Discard Rules
    ///
    /// The following conditions cause a shard to be silently ignored
    /// without blocking the sender:
    ///
    /// - Exact duplicate of a previously received shard for the same index
    ///   while awaiting quorum.
    /// - Sender-indexed shards that arrive after the state has transitioned to
    ///   [`ReconstructionState::Ready`] (i.e., the block is cached), including
    ///   ones that conflict with earlier shards. An assigned shard for our
    ///   index is still verified in `Ready` state.
    /// - Before a reconstruction state exists, shards are buffered at the
    ///   engine level in bounded per-peer queues until [`Mailbox::gather`]
    ///   creates state for this commitment.
    fn on_network_shard<R, X>(
        &mut self,
        sender: N,
        shard: Shard<B, C, H>,
        roster: &R,
        blocker: &mut X,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: Roster<Name = N>,
        X: Blocker<Name = N>,
    {
        let Some(sender_index) = roster.participants().index(&sender) else {
            commonware_p2p::block!(blocker, sender, "shard sent by non-participant");
            return false;
        };
        let commitment = shard.commitment();
        let indexed = IndexedShard {
            index: shard.index(),
            data: shard.into_inner(),
        };

        // A participant's assigned shard is source-independent because it is
        // verified eagerly. Every other shard must be sender-owned so each sender
        // contributes at most one shard before batch verification.
        let sender_index: u16 = sender_index
            .get()
            .try_into()
            .expect("participant index impossibly out of bounds");
        let assigned_index: Option<u16> = roster.me().map(|m| {
            m.index()
                .get()
                .try_into()
                .expect("participant index impossibly out of bounds")
        });
        let is_assigned_shard = assigned_index == Some(indexed.index);
        let is_gossip_shard = indexed.index == sender_index;
        if !is_assigned_shard && !is_gossip_shard {
            commonware_p2p::block!(
                blocker,
                sender,
                shard_index = indexed.index,
                "shard index is neither assigned nor sender-owned"
            );
            return false;
        }

        // Equivocation/duplicate check while awaiting quorum.
        if let Self::AwaitingQuorum(state) = self
            && let Some(existing) = state.received_shards.get(&indexed.index)
        {
            if existing != &indexed.data {
                commonware_p2p::block!(blocker, sender, "shard equivocation");
            }
            return false;
        }

        // The assigned shard is always verified eagerly, even after transitioning
        // to Ready. This ensures we broadcast it to help slower peers reach quorum.
        if is_assigned_shard && !self.common().assigned_shard_verified {
            return self.verify_assigned_shard(sender, commitment, indexed, blocker, strategy);
        }

        // Gossip shards are only accepted while awaiting quorum.
        let Self::AwaitingQuorum(state) = self else {
            return false;
        };

        // Buffer for batch validation.
        state
            .received_shards
            .insert(indexed.index, indexed.data.clone());
        state.pending_shards.insert(sender, indexed);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::marshal::{
            coding::{Coding, types::coding_config_for_participants},
            core::Variant,
            mocks::{
                block::{EmptyBlock, encode_block},
                harness::CodingB,
            },
        },
        types::{Epoch, Height, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Encode, FixedSize, Read};
    use commonware_coding::{Config as CodingConfig, ReedSolomon};
    use commonware_cryptography::{
        Committable, Digest, Sha256, Signer,
        certificate::{Membership, Scoped, Subject, Verifier},
        ed25519::{PrivateKey, PublicKey},
        impl_certificate_ed25519,
        sha256::Digest as Sha256Digest,
    };
    use commonware_macros::{select, test_traced};
    use commonware_p2p::{
        Manager as _, TrackedPeers,
        simulated::{self, Control, Link, Oracle},
    };
    use commonware_parallel::{Rayon, Sequential, mocks::Explorer, rayon::ThreadPoolBuilder};
    use commonware_runtime::{Quota, Runner, Supervisor as _, deterministic, utils::reschedule};
    use commonware_utils::{
        N3f1, NZU16, NZU32, NZUsize, Participant,
        channel::oneshot::error::TryRecvError,
        ordered::{BiMap, Set},
        probability,
        sync::Mutex,
    };
    use futures::FutureExt as _;
    use std::{
        future::Future,
        marker::PhantomData,
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicIsize, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    #[derive(Clone, Debug)]
    pub struct TestSubject {
        pub message: Bytes,
    }

    impl Subject for TestSubject {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived
        }

        fn message(&self) -> Bytes {
            self.message.clone()
        }
    }

    impl_certificate_ed25519!(TestSubject, Vec<u8>, N3f1);

    const SCHEME_NAMESPACE: &[u8] = b"_COMMONWARE_SHARD_ENGINE_TEST";

    /// Returns a simulated network configuration for committees of at most `participants` members,
    /// sized by the coding buffer's bound for the largest [`B`] its codec decodes. The other test
    /// coding schemes delegate their shard widths to `C`, so the bound covers them too.
    fn network_config(participants: usize) -> simulated::Config {
        // `CodingB` supplies the context type the coding variant requires. The bound uses the
        // encoded size of the largest `B`.
        simulated::Config {
            max_size: commonware_p2p::max_message_size([
                <Coding<CodingB, C, H, P> as Variant>::max_buffer_payload_size(
                    u32::try_from(participants).unwrap(),
                    B::max_encode_size(&()),
                ),
            ]),
            max_peers_per_set: NZUsize!(participants),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        }
    }

    /// The default link configuration for tests.
    const DEFAULT_LINK: Link = Link {
        latency: Duration::from_millis(50),
        jitter: Duration::ZERO,
        success_rate: probability!(1.0),
    };

    /// Per-peer rate. Its burst sizes the derived channel capacities, so every test must stay
    /// below it for one peer within one second of simulated time.
    const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

    /// The parallelization strategy used for tests.
    const STRATEGY: Sequential = Sequential;

    /// A scheme provider that maps each epoch to a potentially different scheme.
    ///
    /// For most tests only epoch 0 is registered, matching the previous
    /// `ConstantProvider` behaviour. Cross-epoch tests register additional
    /// epochs with different participant sets.
    #[derive(Clone)]
    struct MultiEpochProvider {
        schemes: BTreeMap<Epoch, Arc<Scheme<P>>>,
    }

    impl MultiEpochProvider {
        fn single(scheme: Scheme<P>) -> Self {
            let mut schemes = BTreeMap::new();
            schemes.insert(Epoch::zero(), Arc::new(scheme));
            Self { schemes }
        }

        fn with_epoch(mut self, epoch: Epoch, scheme: Scheme<P>) -> Self {
            self.schemes.insert(epoch, Arc::new(scheme));
            self
        }
    }

    impl Provider for MultiEpochProvider {
        type Scope = Epoch;
        type Verifier = Scheme<P>;

        fn scoped(&self, scope: Epoch) -> Option<Scoped<Scheme<P>>> {
            self.schemes.get(&scope).cloned().map(Scoped::full)
        }

        fn certificate_codec_config_unbounded(
            &self,
        ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
            Scheme::<P>::certificate_codec_config_unbounded()
        }
    }

    /// A one-epoch scheme provider that churns to `None` after a fixed number
    /// of successful scope lookups.
    #[derive(Clone)]
    struct ChurningProvider {
        scheme: Arc<Scheme<P>>,
        remaining_successes: Arc<AtomicIsize>,
    }

    impl ChurningProvider {
        fn new(scheme: Scheme<P>, successes: isize) -> Self {
            Self {
                scheme: Arc::new(scheme),
                remaining_successes: Arc::new(AtomicIsize::new(successes)),
            }
        }
    }

    impl Provider for ChurningProvider {
        type Scope = Epoch;
        type Verifier = Scheme<P>;

        fn scoped(&self, scope: Epoch) -> Option<Scoped<Scheme<P>>> {
            if scope != Epoch::zero() {
                return None;
            }
            if self.remaining_successes.fetch_sub(1, Ordering::AcqRel) <= 0 {
                return None;
            }
            Some(Scoped::full(Arc::clone(&self.scheme)))
        }

        fn certificate_codec_config_unbounded(
            &self,
        ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
            Scheme::<P>::certificate_codec_config_unbounded()
        }
    }

    // Type aliases for test convenience.
    type B = EmptyBlock<H>;
    type H = Sha256;
    type P = PublicKey;
    type C = ReedSolomon<H>;
    type X = Control<P, deterministic::Context>;
    type O = Oracle<P, deterministic::Context>;
    type Prov = MultiEpochProvider;
    type NetworkSender = simulated::Sender<P, deterministic::Context>;
    type D = simulated::Manager<P, deterministic::Context>;
    type ShardEngine<S, T = Sequential> = Engine<deterministic::Context, Prov, X, D, S, H, B, P, T>;
    type ChurningShardEngine<S> =
        Engine<deterministic::Context, ChurningProvider, X, D, S, H, B, P, Sequential>;

    /// Requires individual checking for the assigned shard and one batch for queued shards.
    #[derive(Clone, Debug)]
    struct BatchChecking;

    impl CodingScheme for BatchChecking {
        type Commitment = <C as CodingScheme>::Commitment;
        type Shard = <C as CodingScheme>::Shard;
        type CheckedShard = <C as CodingScheme>::CheckedShard;
        type Error = <C as CodingScheme>::Error;

        fn supports(config: &CodingConfig) -> bool {
            C::supports(config)
        }

        fn max_shard_size(config: &CodingConfig, data: usize) -> usize {
            C::max_shard_size(config, data)
        }

        fn encode(
            config: &CodingConfig,
            data: impl bytes::Buf,
            strategy: &impl Strategy,
        ) -> Result<(Self::Commitment, Vec<Self::Shard>), Self::Error> {
            C::encode(config, data, strategy)
        }

        fn check(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            index: u16,
            shard: &Self::Shard,
            strategy: &impl Strategy,
        ) -> Result<Self::CheckedShard, Self::Error> {
            assert_eq!(index, 3, "only the assigned shard is checked eagerly");
            C::check(config, commitment, index, shard, strategy)
        }

        fn check_many(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            shards: &[(u16, &Self::Shard)],
            strategy: &impl Strategy,
        ) -> Vec<Result<Self::CheckedShard, Self::Error>> {
            assert_eq!(shards.len(), 7);
            C::check_many(config, commitment, shards, strategy)
        }

        fn decode<'a>(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            shards: impl Iterator<Item = &'a Self::CheckedShard>,
            strategy: &impl Strategy,
        ) -> Result<Vec<u8>, Self::Error> {
            C::decode(config, commitment, shards, strategy)
        }
    }

    /// An armed [`GATE`].
    struct Gate {
        /// Signals that decode started.
        started: mpsc::Sender<()>,
        /// Releases the held decode.
        release: mpsc::Receiver<()>,
        /// The engine thread, which decode must not run on.
        engine: thread::ThreadId,
    }

    /// Holds [`Gated::decode`] until released.
    static GATE: Mutex<Option<Gate>> = Mutex::new(None);

    /// Reed-Solomon coding whose decode holds while [`GATE`] is armed.
    #[derive(Clone, Debug)]
    struct Gated;

    impl CodingScheme for Gated {
        type Commitment = <C as CodingScheme>::Commitment;
        type Shard = <C as CodingScheme>::Shard;
        type CheckedShard = <C as CodingScheme>::CheckedShard;
        type Error = <C as CodingScheme>::Error;

        fn supports(config: &CodingConfig) -> bool {
            C::supports(config)
        }

        fn max_shard_size(config: &CodingConfig, data: usize) -> usize {
            C::max_shard_size(config, data)
        }

        fn encode(
            config: &CodingConfig,
            data: impl bytes::Buf,
            strategy: &impl Strategy,
        ) -> Result<(Self::Commitment, Vec<Self::Shard>), Self::Error> {
            C::encode(config, data, strategy)
        }

        fn check(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            index: u16,
            shard: &Self::Shard,
            strategy: &impl Strategy,
        ) -> Result<Self::CheckedShard, Self::Error> {
            C::check(config, commitment, index, shard, strategy)
        }

        fn check_many(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            shards: &[(u16, &Self::Shard)],
            strategy: &impl Strategy,
        ) -> Vec<Result<Self::CheckedShard, Self::Error>> {
            C::check_many(config, commitment, shards, strategy)
        }

        fn decode<'a>(
            config: &CodingConfig,
            commitment: &Self::Commitment,
            shards: impl Iterator<Item = &'a Self::CheckedShard>,
            strategy: &impl Strategy,
        ) -> Result<Vec<u8>, Self::Error> {
            let gate = GATE.lock().take();
            if let Some(Gate {
                started,
                release,
                engine,
            }) = gate
            {
                assert_ne!(
                    thread::current().id(),
                    engine,
                    "reconstruction ran on the engine task"
                );
                started.send(()).unwrap();
                release.recv().unwrap();
            }
            C::decode(config, commitment, shards, strategy)
        }
    }

    /// Sequential execution that records the `len` of each spawned job.
    #[derive(Clone, Debug, Default)]
    struct Recording {
        lens: Arc<Mutex<Vec<usize>>>,
    }

    impl Strategy for Recording {
        fn spawn<F, T>(
            &self,
            len: usize,
            f: F,
        ) -> impl Future<Output = T> + Send + 'static + use<F, T>
        where
            F: FnOnce(Self) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.lens.lock().push(len);
            let strategy = self.clone();
            Sequential.spawn(len, move |_| f(strategy))
        }

        fn try_spawn<F, R, E>(
            &self,
            len: usize,
            f: F,
        ) -> impl Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
        where
            F: FnOnce(Self) -> Result<R, E> + Send + 'static,
            R: Send + 'static,
            E: Send + 'static,
        {
            self.spawn(len, f)
        }

        fn fork(&self) -> Self {
            self.clone()
        }

        fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
        where
            R: Send,
            SEQ: FnOnce() -> R + Send,
            PAR: FnOnce() -> R + Send,
        {
            Sequential.run(len, serial, parallel)
        }

        fn try_run<R, E, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> Result<R, E>
        where
            R: Send,
            E: Send,
            SEQ: FnOnce() -> Result<R, E> + Send,
            PAR: FnOnce() -> Result<R, E> + Send,
        {
            Sequential.try_run(len, serial, parallel)
        }

        fn fold_init<I, INIT, T, R, ID, F, RD>(
            &self,
            iter: I,
            init: INIT,
            identity: ID,
            fold_op: F,
            reduce_op: RD,
        ) -> R
        where
            I: IntoIterator<Item: Send>,
            INIT: Fn() -> T + Send + Sync,
            T: Send,
            R: Send,
            ID: Fn() -> R + Send + Sync,
            F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
            RD: Fn(R, R) -> R + Send + Sync,
        {
            Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
        }

        fn try_fold<I, R, E, ID, F, RD>(
            &self,
            iter: I,
            identity: ID,
            fold_op: F,
            reduce_op: RD,
        ) -> Result<R, E>
        where
            I: IntoIterator<Item: Send>,
            R: Send,
            E: Send,
            ID: Fn() -> R + Send + Sync,
            F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
            RD: Fn(R, R) -> R + Send + Sync,
        {
            Sequential.try_fold(iter, identity, fold_op, reduce_op)
        }

        fn join<A, Z, RA, RZ>(&self, a: A, z: Z) -> (RA, RZ)
        where
            A: FnOnce() -> RA + Send,
            Z: FnOnce() -> RZ + Send,
            RA: Send,
            RZ: Send,
        {
            Sequential.join(a, z)
        }

        fn sort_by<T, F>(&self, items: &mut [T], compare: F)
        where
            T: Send,
            F: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
        {
            Sequential.sort_by(items, compare)
        }
    }

    async fn assert_blocked(oracle: &O, blocker: &P, blocked: &P) {
        let blocked_peers = oracle.blocked().await.unwrap();
        let is_blocked = blocked_peers
            .iter()
            .any(|(a, b)| a == blocker && b == blocked);
        assert!(is_blocked, "expected {blocker} to have blocked {blocked}");
    }

    /// A participant in the test network with its engine mailbox and blocker.
    struct Peer<S: CodingScheme = C> {
        /// The peer's public key.
        public_key: PublicKey,
        /// The peer's index in the participant set.
        index: Participant,
        /// The mailbox for sending messages to the peer's shard engine.
        mailbox: Mailbox<B, S, H>,
        /// Raw network sender for injecting messages (e.g., byzantine behavior).
        sender: NetworkSender,
    }

    /// A non-participant in the test network with its engine mailbox.
    #[allow(dead_code)]
    struct NonParticipant<S: CodingScheme = C> {
        /// The peer's public key.
        public_key: PublicKey,
        /// The mailbox for sending messages to the peer's shard engine.
        mailbox: Mailbox<B, S, H>,
        /// Raw network sender for injecting messages.
        sender: NetworkSender,
    }

    /// Test fixture for setting up multiple participants with shard engines.
    struct Fixture<S: CodingScheme = C> {
        /// Number of primary peers created during setup.
        num_primary_peers: usize,
        /// Index of a primary peer that holds no signing share in the initial epoch. Its
        /// engine runs a member scheme that reports the peer's membership but cannot sign.
        shareless_member: Option<usize>,
        /// Number of secondary peers created during setup.
        num_secondary_peers: usize,
        /// Number of peers introduced after setup.
        num_future_peers: usize,
        /// Additional epochs that use the fixture's participant set.
        additional_scheme_epochs: Vec<Epoch>,
        /// Network link configuration.
        link: Link,
        /// Per-peer capacity for shards received before the gather call for their commitment.
        peer_buffer_size: NonZeroUsize,
        /// Maximum number of commitment records each engine retains.
        records: NonZeroUsize,
        /// Marker for the coding scheme type parameter.
        _marker: PhantomData<S>,
    }

    impl<S: CodingScheme> Default for Fixture<S> {
        fn default() -> Self {
            Self {
                num_primary_peers: 4,
                shareless_member: None,
                num_secondary_peers: 0,
                num_future_peers: 0,
                additional_scheme_epochs: Vec::new(),
                link: DEFAULT_LINK,
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                _marker: PhantomData,
            }
        }
    }

    impl<S: CodingScheme> Fixture<S> {
        pub fn start<F: Future<Output = ()>>(
            self,
            f: impl FnOnce(
                Self,
                deterministic::Context,
                O,
                Vec<Peer<S>>,
                Vec<NonParticipant<S>>,
                CodingConfig,
            ) -> F,
        ) {
            let executor = deterministic::Runner::default();
            executor.start(|context| async move {
                let mut private_keys = (0..self.num_primary_peers)
                    .map(|i| PrivateKey::from_seed(i as u64))
                    .collect::<Vec<_>>();
                private_keys.sort_by_key(|s| s.public_key());
                let peer_keys: Vec<P> = private_keys.iter().map(|c| c.public_key()).collect();

                let participants = BiMap::from(Set::from_iter_dedup(peer_keys.clone()));

                let mut np_private_keys = (0..self.num_secondary_peers)
                    .map(|i| PrivateKey::from_seed((self.num_primary_peers + i) as u64))
                    .collect::<Vec<_>>();
                np_private_keys.sort_by_key(|s| s.public_key());
                let np_keys: Vec<P> = np_private_keys.iter().map(|k| k.public_key()).collect();

                let max_peers_per_set =
                    self.num_primary_peers + self.num_secondary_peers.max(self.num_future_peers);
                let (network, oracle) =
                    simulated::Network::<deterministic::Context, P>::new_with_split_peers(
                        context.child("network"),
                        simulated::Config {
                            max_peers_per_set: NZUsize!(max_peers_per_set),
                            ..network_config(self.num_primary_peers)
                        },
                        peer_keys.clone(),
                        np_keys.clone(),
                    )
                    .await;
                network.start();

                let all_keys: Vec<P> = peer_keys.iter().chain(np_keys.iter()).cloned().collect();

                let mut registrations = BTreeMap::new();
                for key in all_keys.iter() {
                    let control = oracle.control(key.clone());
                    let (sender, receiver) = control
                        .register(0, TEST_QUOTA)
                        .await
                        .expect("registration should succeed");
                    registrations.insert(key.clone(), (control, sender, receiver));
                }
                for p1 in all_keys.iter() {
                    for p2 in all_keys.iter() {
                        if p2 == p1 {
                            continue;
                        }
                        oracle
                            .add_link(p1.clone(), p2.clone(), self.link.clone())
                            .await
                            .expect("link should be added");
                    }
                }

                let coding_config =
                    coding_config_for_participants(u16::try_from(self.num_primary_peers).unwrap());

                let mut peers = Vec::with_capacity(self.num_primary_peers);
                for (idx, peer_key) in peer_keys.iter().enumerate() {
                    let (control, sender, receiver) = registrations
                        .remove(peer_key)
                        .expect("peer should be registered");

                    let participant = Participant::new(idx as u32);
                    let engine_context = context.child("peer").with_attribute("index", idx);

                    let scheme = if self.shareless_member == Some(idx) {
                        Scheme::member(SCHEME_NAMESPACE, participants.clone(), peer_key)
                            .expect("shareless member must be a participant")
                    } else {
                        Scheme::signer(
                            SCHEME_NAMESPACE,
                            participants.clone(),
                            private_keys[idx].clone(),
                        )
                        .expect("signer scheme must be created")
                    };
                    let mut verifier_provider = MultiEpochProvider::single(scheme);
                    for epoch in self.additional_scheme_epochs.iter().copied() {
                        let scheme = Scheme::signer(
                            SCHEME_NAMESPACE,
                            participants.clone(),
                            private_keys[idx].clone(),
                        )
                        .expect("signer scheme must be created");
                        verifier_provider = verifier_provider.with_epoch(epoch, scheme);
                    }

                    let config = Config {
                        verifier_provider,
                        blocker: control,
                        block_codec_config: (),
                        strategy: STRATEGY,
                        mailbox_size: NZUsize!(1024),
                        peer_buffer_size: self.peer_buffer_size,
                        records: self.records,
                        peer_provider: oracle.manager(),
                    };

                    let (engine, mailbox) = ShardEngine::new(engine_context, config);
                    let sender_clone = sender.clone();
                    engine.start((sender, receiver));

                    peers.push(Peer {
                        public_key: peer_key.clone(),
                        index: participant,
                        mailbox,
                        sender: sender_clone,
                    });
                }

                let mut non_participants = Vec::with_capacity(self.num_secondary_peers);
                for (idx, np_key) in np_keys.iter().enumerate() {
                    let (control, sender, receiver) = registrations
                        .remove(np_key)
                        .expect("non-participant should be registered");

                    let engine_context = context
                        .child("non_participant")
                        .with_attribute("index", idx);

                    let scheme = Scheme::verifier(SCHEME_NAMESPACE, participants.clone());
                    let mut verifier_provider = MultiEpochProvider::single(scheme);
                    for epoch in self.additional_scheme_epochs.iter().copied() {
                        verifier_provider = verifier_provider.with_epoch(
                            epoch,
                            Scheme::verifier(SCHEME_NAMESPACE, participants.clone()),
                        );
                    }

                    let config = Config {
                        verifier_provider,
                        blocker: control,
                        block_codec_config: (),
                        strategy: STRATEGY,
                        mailbox_size: NZUsize!(1024),
                        peer_buffer_size: self.peer_buffer_size,
                        records: self.records,
                        peer_provider: oracle.manager(),
                    };

                    let (engine, mailbox) = ShardEngine::new(engine_context, config);
                    let sender_clone = sender.clone();
                    engine.start((sender, receiver));

                    non_participants.push(NonParticipant {
                        public_key: np_key.clone(),
                        mailbox,
                        sender: sender_clone,
                    });
                }

                f(
                    self,
                    context,
                    oracle,
                    peers,
                    non_participants,
                    coding_config,
                )
                .await;
            });
        }
    }

    /// Builds an unstarted engine on `strategy` for the participant at `index` and the sender its
    /// handlers take. Every participant is a tracked primary.
    async fn unstarted<T: Strategy>(
        context: &deterministic::Context,
        oracle: &O,
        private_keys: &[PrivateKey],
        index: usize,
        records: NonZeroUsize,
        strategy: T,
    ) -> (
        ShardEngine<C, T>,
        WrappedSender<NetworkSender, Shard<B, C, H>>,
    ) {
        let participants: Set<P> =
            Set::from_iter_dedup(private_keys.iter().map(|key| key.public_key()));
        let scheme = Scheme::signer(
            SCHEME_NAMESPACE,
            BiMap::from(participants),
            private_keys[index].clone(),
        )
        .expect("signer scheme must be created");
        unstarted_with(
            context,
            oracle,
            private_keys[index].public_key(),
            scheme,
            records,
            strategy,
        )
        .await
    }

    /// Builds an unstarted engine on `strategy` for `key` running `scheme` in epoch zero, and the
    /// sender its handlers take. Every participant of `scheme` is a tracked primary.
    async fn unstarted_with<T: Strategy>(
        context: &deterministic::Context,
        oracle: &O,
        key: P,
        scheme: Scheme<P>,
        records: NonZeroUsize,
        strategy: T,
    ) -> (
        ShardEngine<C, T>,
        WrappedSender<NetworkSender, Shard<B, C, H>>,
    ) {
        let participants = scheme.participants().clone();
        let control = oracle.control(key);
        let (sender, _) = control
            .register(0, TEST_QUOTA)
            .await
            .expect("registration should succeed");
        let config: Config<_, _, _, _, _, _> = Config {
            verifier_provider: MultiEpochProvider::single(scheme),
            blocker: control,
            block_codec_config: (),
            strategy,
            mailbox_size: NZUsize!(16),
            peer_buffer_size: NZUsize!(4),
            records,
            peer_provider: oracle.manager(),
        };
        let (mut engine, _) = ShardEngine::new(context.child("engine"), config);
        engine.update_primary_peers(participants);
        let sender = WrappedSender::new(sender);
        (engine, sender)
    }

    /// Returns the number of shards for `commitment` buffered from `peer`.
    fn buffered(engine: &ShardEngine<C>, peer: &P, commitment: Commitment<B, C, H>) -> usize {
        engine.peer_buffers.get(peer).map_or(0, |queue| {
            queue
                .iter()
                .filter(|shard| shard.commitment() == commitment)
                .count()
        })
    }

    /// Waits for the next job of `engine` to finish and returns its result.
    async fn finished<T: Strategy>(engine: &mut ShardEngine<C, T>) -> Reconstructed<P, B, C, H> {
        assert!(!engine.jobs.is_empty(), "engine must hold a job");
        loop {
            if let Some(result) = engine.jobs.next_completed().now_or_never() {
                return result.expect("job result must not be discarded");
            }
            reschedule().await;
        }
    }

    /// Returns each engine's value of the gauge `name` from encoded metrics.
    fn gauges(metrics: &str, name: &str) -> Vec<i64> {
        metrics
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains(name))
            .map(|line| {
                line.rsplit(' ')
                    .next()
                    .and_then(|value| value.parse().ok())
                    .expect("gauge value should parse")
            })
            .collect()
    }

    #[test_traced]
    fn test_e2e_dispersal_and_reconstruction() {
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, _, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let round = Round::new(Epoch::zero(), View::new(1));
                peers[0].mailbox.disperse(round, coded_block.clone());

                // Inform every other peer of the commitment so it processes the shards.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                context.sleep(config.link.latency).await;

                for peer in peers.iter_mut() {
                    peer.mailbox
                        .subscribe_assigned_shard_verified(commitment)
                        .await
                        .expect("shard subscription should complete");
                }
                context.sleep(config.link.latency).await;

                for peer in peers.iter_mut() {
                    let reconstructed = peer
                        .mailbox
                        .get(commitment)
                        .await
                        .expect("block should be reconstructed");
                    assert_eq!(reconstructed.commitment(), commitment);
                    assert_eq!(reconstructed.height(), coded_block.height());
                }
            },
        );
    }

    #[test_traced]
    fn test_block_subscriptions() {
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, _, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let digest = coded_block.digest();

                let round = Round::new(Epoch::zero(), View::new(1));

                // Subscribe before dispersing.
                let commitment_sub = peers[1].mailbox.subscribe(commitment);
                let digest_sub = peers[2].mailbox.subscribe_by_digest(digest);

                peers[0].mailbox.disperse(round, coded_block.clone());

                // Inform every other peer of the commitment so it processes the shards.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                context.sleep(config.link.latency * 2).await;

                for peer in peers.iter_mut() {
                    peer.mailbox
                        .subscribe_assigned_shard_verified(commitment)
                        .await
                        .expect("shard subscription should complete");
                }
                context.sleep(config.link.latency).await;

                let block_by_commitment =
                    commitment_sub.await.expect("subscription should resolve");
                assert_eq!(block_by_commitment.commitment(), commitment);
                assert_eq!(block_by_commitment.height(), coded_block.height());

                let block_by_digest = digest_sub.await.expect("subscription should resolve");
                assert_eq!(block_by_digest.commitment(), commitment);
                assert_eq!(block_by_digest.height(), coded_block.height());
            },
        );
    }

    #[test_traced]
    fn test_proposer_preproposal_subscriptions_resolve_after_local_cache() {
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(|config, context, _, peers, _, coding_config| async move {
            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
            let commitment = coded_block.commitment();
            let digest = coded_block.digest();
            let round = Round::new(Epoch::zero(), View::new(1));

            // Subscribe on the proposer before it caches the locally proposed block.
            let shard_sub = peers[0].mailbox.subscribe_assigned_shard_verified(commitment);
            let commitment_sub = peers[0].mailbox.subscribe(commitment);
            let digest_sub = peers[0].mailbox.subscribe_by_digest(digest);

            peers[0].mailbox.disperse(round, coded_block.clone());
            context.sleep(config.link.latency).await;

            select! {
                result = shard_sub => {
                    result.expect("shard subscription should resolve");
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("shard subscription did not resolve after local proposal cache");
                }
            }

            let block_by_commitment = select! {
                result = commitment_sub => {
                    result.expect("block subscription by commitment should resolve")
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("block subscription by commitment did not resolve after local proposal cache");
                }
            };
            assert_eq!(block_by_commitment.commitment(), commitment);
            assert_eq!(block_by_commitment.height(), coded_block.height());

            let block_by_digest = select! {
                result = digest_sub => {
                    result.expect("block subscription by digest should resolve")
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("block subscription by digest did not resolve after local proposal cache");
                }
            };
            assert_eq!(block_by_digest.commitment(), commitment);
            assert_eq!(block_by_digest.height(), coded_block.height());
        });
    }

    #[test_traced]
    fn test_shard_subscription_rejects_invalid_shard() {
        let fixture = Fixture::<C>::default();
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // peers[0] = byzantine
                // peers[1] = honest proposer
                // peers[2] = receiver

                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let receiver_index = peers[2].index.get() as u16;

                let valid_shard = coded_block.shard(receiver_index).expect("missing shard");

                // Corrupt the shard's index to one that doesn't match
                // peers[0]'s participant index, triggering a block.
                let mut invalid_shard = valid_shard.clone();
                invalid_shard.index = peers[3].index.get() as u16;

                // Receiver gathers the commitment and subscribes to its assigned shard.
                let receiver_pk = peers[2].public_key.clone();
                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));
                let mut shard_sub = peers[2]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);

                // Byzantine peer sends the invalid shard.
                let invalid_bytes = invalid_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), invalid_bytes, true);

                context.sleep(config.link.latency * 2).await;

                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "subscription should not resolve from invalid shard"
                );
                assert_blocked(&oracle, &peers[2].public_key, &peers[0].public_key).await;

                // Honest proposer sends the valid shard.
                let valid_bytes = valid_shard.encode();
                peers[1]
                    .sender
                    .send(Recipients::One(receiver_pk), valid_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Subscription should now resolve.
                select! {
                    _ = shard_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("subscription did not complete after valid shard arrival");
                    },
                };
            },
        );
    }

    /// Local re-proposals raise the rounds of cached blocks, and the window evicts the blocks
    /// last observed in the lowest rounds.
    #[test_traced]
    fn test_window_evicts_lowest_cached_rounds() {
        let fixture = Fixture::<C> {
            records: NZUsize!(4),
            ..Default::default()
        };
        fixture.start(|_, _, _, peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let reproposed = make_block(1);
            let low = make_block(2);
            let middle = make_block(3);
            let refreshed = make_block(4);
            let later = [make_block(5), make_block(6)];
            let reproposed_commitment = reproposed.commitment();
            let low_commitment = low.commitment();
            let middle_commitment = middle.commitment();
            let refreshed_commitment = refreshed.commitment();

            // Cache four blocks via `disperse`. Re-proposals raise the first and fourth
            // blocks above the other two, independently of their original context rounds.
            let peer = &peers[0];
            peer.mailbox.disperse(round(1), reproposed.clone());
            peer.mailbox.disperse(round(2), low);
            peer.mailbox.disperse(round(3), middle);
            peer.mailbox.disperse(round(1), refreshed.clone());
            peer.mailbox.disperse(round(5), reproposed);
            peer.mailbox.disperse(round(4), refreshed);
            for commitment in [
                reproposed_commitment,
                low_commitment,
                middle_commitment,
                refreshed_commitment,
            ] {
                assert!(
                    peer.mailbox.get(commitment).await.is_some(),
                    "a full window retains every block"
                );
            }

            // Two blocks proposed in later rounds evict the two lowest-round blocks.
            for (block, view) in later.iter().zip([6, 7]) {
                peer.mailbox.disperse(round(view), block.clone());
            }
            assert!(
                peer.mailbox.get(low_commitment).await.is_none(),
                "the lowest-round block should be evicted"
            );
            assert!(
                peer.mailbox.get(middle_commitment).await.is_none(),
                "the next lowest-round block should be evicted"
            );
            assert!(
                peer.mailbox.get(reproposed_commitment).await.is_some(),
                "a re-proposed block should remain cached"
            );
            assert!(
                peer.mailbox.get(refreshed_commitment).await.is_some(),
                "a re-proposed block should remain cached"
            );
            for block in &later {
                assert!(peer.mailbox.get(block.commitment()).await.is_some());
            }
        });
    }

    /// Evicting a record closes none of its subscriptions, and a record recreated after
    /// eviction resolves them.
    #[test_traced]
    fn test_eviction_keeps_subscriptions_open() {
        let fixture = Fixture::<C> {
            records: NZUsize!(2),
            ..Default::default()
        };
        fixture.start(|_, _, oracle, mut peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let receiver_pk = peers[2].public_key.clone();
            let block = make_block(1);
            let commitment = block.commitment();
            let cached = make_block(2);
            let cached_commitment = cached.commitment();

            // The receiver tracks the commitment at view 1 and caches its own proposal at
            // view 2.
            peers[2].mailbox.gather(commitment, round(1));
            let mut assigned = peers[2]
                .mailbox
                .subscribe_assigned_shard_verified(commitment);
            let mut subscription = peers[2].mailbox.subscribe(commitment);
            peers[2].mailbox.disperse(round(2), cached);
            assert!(peers[2].mailbox.get(cached_commitment).await.is_some());

            // Records at views 3 and 4 evict both, lowest round first. The commitment's
            // subscriptions stay open.
            for view in [3, 4] {
                peers[2]
                    .mailbox
                    .gather(make_block(view).commitment(), round(view));
            }
            assert!(peers[2].mailbox.get(cached_commitment).await.is_none());
            assert!(matches!(assigned.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Empty)));

            // A later gather call at view 5 recreates the record. The assigned shard and one gossip
            // shard reconstruct the block and resolve both subscriptions.
            peers[2].mailbox.gather(commitment, round(5));
            for (sender, index) in [(0, peers[2].index), (1, peers[1].index)] {
                let shard = block.shard(index.get() as u16).expect("missing shard");
                peers[sender].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    shard.encode(),
                    true,
                );
            }
            assigned.await.expect("assigned shard should be verified");
            let reconstructed = subscription.await.expect("block should be reconstructed");
            assert_eq!(reconstructed.commitment(), commitment);
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Subquorum reconstruction state survives records for `records - 1` later views and is
    /// evicted by the next. Its block subscription stays open, and its last shard then enters
    /// the sender's buffer without rebuilding the block.
    #[test_traced]
    fn test_subquorum_reconstruction_evicted_by_window() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(10),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..10).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let records = NZUsize!(4);
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 3, records, STRATEGY).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));

            // The candidate at view 10 receives three of the four shards needed.
            let block = make_block(1);
            let commitment = block.commitment();
            engine.handle_gather(&mut sender, commitment, round(10));
            let (response, mut subscription) = oneshot::channel();
            engine
                .handle_block_subscription(BlockSubscriptionKey::Commitment(commitment), response);
            for index in [1, 2, 4] {
                let shard = block.shard(index).expect("missing shard");
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard,
                );
            }

            // Records for three later views fill the window, and the candidate survives.
            for view in 11..=13 {
                engine.handle_gather(&mut sender, make_block(view).commitment(), round(view));
                engine.trim();
                assert!(engine.records.contains_key(&commitment), "view {view}");
            }

            // The record for the next view evicts the candidate. Its block subscription stays
            // open.
            engine.handle_gather(&mut sender, make_block(14).commitment(), round(14));
            engine.trim();
            assert!(!engine.records.contains_key(&commitment));
            assert_eq!(engine.records.len(), records.get());
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Empty)));

            // The last shard enters its sender's buffer and rebuilds nothing.
            let sender_key = peer_keys[5].clone();
            let shard = block.shard(5).expect("missing shard");
            engine.handle_network_shard(&mut sender, sender_key.clone(), shard);
            assert_eq!(buffered(&engine, &sender_key, commitment), 1);
            assert!(!engine.records.contains_key(&commitment));
            assert!(engine.jobs.is_empty());
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Empty)));
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Once the window is full, a gather call at or below its lowest round creates no record and
    /// leaves the commitment's shards in their sender's buffer, and a block from such a round
    /// still resolves its subscribers. A gather call above the lowest round creates the record and
    /// drains the buffer.
    #[test_traced]
    fn test_full_window_declines_rounds_at_or_below_lowest() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let records = NZUsize!(2);
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, records, STRATEGY).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));

            // Gather calls at views 5 and 6 fill the window.
            for view in [5, 6] {
                engine.handle_gather(&mut sender, make_block(view).commitment(), round(view));
                engine.trim();
            }
            assert_eq!(engine.records.len(), records.get());

            // A sender-indexed shard for a commitment without a record enters its sender's
            // buffer.
            let block = make_block(1);
            let commitment = block.commitment();
            let gossiper = peer_keys[1].clone();
            let shard = block.shard(1).expect("missing shard");
            engine.handle_network_shard(&mut sender, gossiper.clone(), shard);
            assert_eq!(buffered(&engine, &gossiper, commitment), 1);

            // Gather calls at and below the lowest retained view create no record, and the shard
            // stays buffered.
            for view in [5, 4] {
                engine.handle_gather(&mut sender, commitment, round(view));
                engine.trim();
                assert!(!engine.records.contains_key(&commitment), "view {view}");
                assert_eq!(buffered(&engine, &gossiper, commitment), 1, "view {view}");
            }

            // A block from the lowest retained view resolves its subscriber without a record. Its
            // commitment sorts above the commitment retained at that view, which the window
            // would evict first if the block were retained.
            let lowest = make_block(5).commitment();
            let declined = (100..)
                .map(make_block)
                .find(|block| block.commitment() > lowest)
                .expect("a commitment should sort above the lowest retained record");
            let declined_commitment = declined.commitment();
            let (response, mut subscription) = oneshot::channel();
            engine.handle_block_subscription(
                BlockSubscriptionKey::Commitment(declined_commitment),
                response,
            );
            engine
                .cache_block(round(5), Arc::new(declined))
                .expect("a block without a record has no epoch conflict");
            engine.trim();
            let delivered = subscription
                .try_recv()
                .expect("declined block should resolve its subscriber");
            assert_eq!(delivered.commitment(), declined_commitment);
            assert!(!engine.records.contains_key(&declined_commitment));
            assert!(engine.records.contains_key(&lowest));
            assert_eq!(engine.records.len(), records.get());

            // A gather call above the lowest retained view creates the record and drains the
            // buffered shard. The window then evicts view 5.
            engine.handle_gather(&mut sender, commitment, round(7));
            engine.trim();
            assert!(engine.records.contains_key(&commitment));
            assert_eq!(buffered(&engine, &gossiper, commitment), 0);
            assert_eq!(engine.records.len(), records.get());
            assert!(
                engine
                    .records
                    .values()
                    .all(|record| record.round() > round(5))
            );
        });
    }

    /// A local proposal from a round the full window declines still delivers each participant
    /// its shard and resolves the proposer's subscriptions without retaining the block.
    /// A round of an epoch the provider names no verifier for is ignored: the proposer caches
    /// and sends nothing, and a gather call creates no record. The same block in a round of a
    /// known epoch then reaches every peer.
    #[test_traced]
    fn test_round_of_unknown_epoch_is_ignored() {
        let fixture = Fixture::<C>::default();
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let commitment = coded_block.commitment();

                // The provider of the fixture names epoch 0 only.
                let unknown = Round::new(Epoch::new(1), View::new(1));
                peers[0].mailbox.disperse(unknown, coded_block.clone());
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, unknown);
                }
                context.sleep(config.link.latency * 2).await;
                for peer in peers.iter_mut() {
                    assert!(peer.mailbox.get(commitment).await.is_none());
                }

                // A round of epoch 0 disperses and reconstructs the block.
                let known = Round::new(Epoch::zero(), View::new(1));
                peers[0].mailbox.disperse(known, coded_block);
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, known);
                }
                for peer in peers.iter_mut() {
                    peer.mailbox
                        .subscribe_assigned_shard_verified(commitment)
                        .await
                        .expect("shard subscription should complete");
                }
                context.sleep(config.link.latency).await;
                for peer in peers.iter_mut() {
                    assert!(peer.mailbox.get(commitment).await.is_some());
                }
                assert!(oracle.blocked().await.unwrap().is_empty());
            },
        );
    }

    #[test_traced]
    fn test_declined_proposal_still_dispersed() {
        let fixture = Fixture::<C> {
            records: NZUsize!(2),
            ..Default::default()
        };
        fixture.start(|_, _, oracle, peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let proposer = &peers[0];
            let receiver = &peers[1];

            // The proposer fills its window with proposals at views 5 and 6.
            for view in [5, 6] {
                proposer.mailbox.disperse(round(view), make_block(view));
            }

            // The receiver gathers a commitment at view 4, and both peers subscribe to it.
            let block = make_block(4);
            let commitment = block.commitment();
            receiver.mailbox.gather(commitment, round(4));
            let verified = receiver
                .mailbox
                .subscribe_assigned_shard_verified(commitment);
            let ready = proposer
                .mailbox
                .subscribe_assigned_shard_verified(commitment);
            let subscription = proposer.mailbox.subscribe(commitment);

            // The proposer disperses the declined proposal and resolves its subscriptions, but
            // retains only the blocks at views 5 and 6.
            proposer.mailbox.disperse(round(4), block);
            verified.await.expect("receiver should verify its shard");
            ready.await.expect("proposer should be ready");
            let delivered = subscription
                .await
                .expect("proposer should receive its block");
            assert_eq!(delivered.commitment(), commitment);
            assert!(proposer.mailbox.get(commitment).await.is_none());
            for view in [5, 6] {
                let retained = make_block(view).commitment();
                assert!(proposer.mailbox.get(retained).await.is_some());
            }
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Each engine holds at most `records` cached blocks and reconstruction states while blocks
    /// are proposed and reconstructed for more than three windows of views.
    #[test_traced]
    fn test_records_bounded_over_many_views() {
        let fixture = Fixture::<C> {
            records: NZUsize!(4),
            ..Default::default()
        };
        fixture.start(
            |config, context, oracle, peers, _, coding_config| async move {
                let records = config.records.get();
                let mut commitments = Vec::new();
                for view in 1..=3 * records as u64 + 1 {
                    // Peer 0 proposes, and every other participant reconstructs the block.
                    let block = {
                        let inner = B::new(Sha256Digest::EMPTY, Height::new(view), view);
                        encode_block::<B, C, H>(inner, coding_config)
                    };
                    let commitment = block.commitment();
                    let round = Round::new(Epoch::zero(), View::new(view));
                    peers[0].mailbox.disperse(round, block);
                    let mut subscriptions = Vec::new();
                    for peer in &peers[1..] {
                        peer.mailbox.gather(commitment, round);
                        subscriptions.push(peer.mailbox.subscribe(commitment));
                    }
                    for subscription in subscriptions {
                        subscription.await.expect("block should be reconstructed");
                    }
                    commitments.push(commitment);

                    // No engine caches more blocks or holds more reconstruction states than the
                    // window holds.
                    let metrics = context.encode();
                    for name in [
                        "reconstructed_blocks_cache_count",
                        "reconstruction_states_count",
                    ] {
                        let counts = gauges(&metrics, name);
                        assert_eq!(counts.len(), peers.len());
                        assert!(
                            counts.iter().all(|count| *count <= records as i64),
                            "view {view}: {name} {counts:?}"
                        );
                    }
                }

                // Each engine retains exactly the blocks of the last `records` views.
                let (evicted, retained) = commitments.split_at(commitments.len() - records);
                for peer in &peers {
                    for commitment in evicted {
                        assert!(peer.mailbox.get(*commitment).await.is_none());
                    }
                    for commitment in retained {
                        assert!(peer.mailbox.get(*commitment).await.is_some());
                    }
                }
                assert!(oracle.blocked().await.unwrap().is_empty());
            },
        );
    }

    /// Records from a later epoch evict records from an earlier epoch, whatever their views.
    #[test_traced]
    fn test_later_epoch_evicts_earlier_epoch_records() {
        let fixture = Fixture::<C> {
            additional_scheme_epochs: vec![Epoch::new(1)],
            records: NZUsize!(2),
            ..Default::default()
        };
        fixture.start(|_, _, _, peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let receiver = &peers[2];

            // The receiver caches its own proposals at high views of epoch 0.
            let earlier = [make_block(1), make_block(2)];
            for (block, view) in earlier.iter().zip([100, 101]) {
                receiver
                    .mailbox
                    .disperse(Round::new(Epoch::zero(), View::new(view)), block.clone());
            }
            for block in &earlier {
                assert!(receiver.mailbox.get(block.commitment()).await.is_some());
            }

            // Proposals at the first views of epoch 1 evict both.
            let later = [make_block(3), make_block(4)];
            for (block, view) in later.iter().zip([1, 2]) {
                receiver
                    .mailbox
                    .disperse(Round::new(Epoch::new(1), View::new(view)), block.clone());
            }
            for block in &earlier {
                assert!(receiver.mailbox.get(block.commitment()).await.is_none());
            }
            for block in &later {
                assert!(receiver.mailbox.get(block.commitment()).await.is_some());
            }
        });
    }

    /// Two commitments observed in one view evict only records from lower views. Later
    /// commitments at or below that view create no record, and records tied at the lowest view
    /// are evicted in commitment order.
    #[test_traced]
    fn test_same_view_records_never_evict_later_views() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 2, NZUsize!(4), STRATEGY).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));

            // The engine caches its own proposals at views 1, 2, 10, and 11.
            let [first, second, tenth, eleventh] = [1, 2, 10, 11].map(|view| {
                let block = make_block(view);
                let commitment = block.commitment();
                engine.disperse_shards(&mut sender, round(view), Arc::new(block));
                engine.trim();
                commitment
            });
            assert_eq!(engine.records.len(), 4);

            // The leader equivocates at view 5. Consensus verifies one commitment and certifies the
            // notarization of another, so the engine is asked to gather both. Both evict the
            // records at views 1 and 2.
            let tied = [make_block(20).commitment(), make_block(21).commitment()];
            engine.handle_gather(&mut sender, tied[0], round(5));
            engine.trim();
            engine.handle_gather(&mut sender, tied[1], round(5));
            engine.trim();
            assert!(!engine.records.contains_key(&first));
            assert!(!engine.records.contains_key(&second));
            for commitment in [tenth, eleventh, tied[0], tied[1]] {
                assert!(engine.records.contains_key(&commitment));
            }

            // Further commitments at and below view 5 create no record.
            for (id, view) in [(22, 5), (23, 4)] {
                let declined = make_block(id).commitment();
                engine.handle_gather(&mut sender, declined, round(view));
                assert!(
                    !engine.records.contains_key(&declined),
                    "a commitment at view {view} must create no record"
                );
            }
            assert_eq!(engine.records.len(), 4);

            // A record above view 5 evicts the lower commitment of the tied pair.
            let (lower, higher) = (tied[0].min(tied[1]), tied[0].max(tied[1]));
            engine.handle_gather(&mut sender, make_block(24).commitment(), round(12));
            engine.trim();
            assert!(!engine.records.contains_key(&lower));
            for commitment in [higher, tenth, eleventh] {
                assert!(engine.records.contains_key(&commitment));
            }
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Caching a reconstructed block drops its record's shards. A conflicting shard is then
    /// ignored without blocking its sender, and a late assigned shard is still verified and
    /// gossiped.
    #[test_traced]
    fn test_cached_record_retains_no_shards() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;

            // Peer 2 observes the engine's gossip.
            let (_, mut observer) = oracle
                .control(peer_keys[2].clone())
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");
            oracle
                .add_link(peer_keys[0].clone(), peer_keys[2].clone(), DEFAULT_LINK)
                .await
                .expect("link should be added");
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let coding_config = coding_config_for_participants(participants.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let proposer = peer_keys[1].clone();

            // Gossip shards from peers 2 and 3 reconstruct the block before the assigned shard
            // arrives.
            engine.handle_gather(
                &mut sender,
                commitment,
                Round::new(Epoch::zero(), View::new(1)),
            );
            for index in [2, 3] {
                let shard = block.shard(index).expect("missing shard");
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard,
                );
            }
            let reconstructed = engine
                .jobs
                .next_completed()
                .await
                .expect("reconstruction job should complete");
            engine.complete(reconstructed);
            let record = engine.records.get(&commitment).expect("record must exist");
            assert!(record.block().is_some());
            assert!(matches!(
                record.reconstruction(),
                Some(ReconstructionState::Ready(_))
            ));

            // A shard that conflicts with peer 2's contribution is ignored without blocking.
            let other = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let mut conflicting = other.shard(2).expect("missing shard");
            conflicting.commitment = commitment;
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), conflicting);
            assert!(oracle.blocked().await.unwrap().is_empty());

            // The proposer's late assigned shard is verified, resolves readiness, and is gossiped.
            let (response, mut verified) = oneshot::channel();
            engine.handle_assigned_shard_verified_subscription(commitment, response);
            assert!(matches!(verified.try_recv(), Err(TryRecvError::Empty)));
            let assigned = block.shard(0).expect("missing shard");
            engine.handle_network_shard(&mut sender, proposer, assigned.clone());
            assert!(matches!(verified.try_recv(), Ok(())));
            let (from, gossip) = observer.recv().await.expect("gossip should arrive");
            assert_eq!(from, peer_keys[0]);
            assert_eq!(gossip.as_ref(), assigned.encode().as_ref());
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// The proposer's delivery of the assigned shard can precede the gather call and wait in the
    /// proposer's buffer. The gather call that creates the record drains that shard, which is then
    /// verified, gossiped, and counted toward reconstruction.
    #[test_traced]
    fn test_gather_verifies_buffered_assigned_shard() {
        record_verifies_assigned_shard(false, true);
    }

    /// A record that reconstructed its block from gossip still verifies and gossips an assigned
    /// shard that arrives late.
    #[test_traced]
    fn test_cached_record_verifies_late_assigned_shard() {
        record_verifies_assigned_shard(false, false);
    }

    /// A committee member without a signing key still has an assigned shard, so the buffered
    /// shard is verified and gossiped exactly as it is for a signer.
    #[test_traced]
    fn test_member_gather_verifies_buffered_assigned_shard() {
        record_verifies_assigned_shard(true, true);
    }

    /// A committee member without a signing key still verifies and gossips an assigned shard
    /// that arrives after its record cached the block.
    #[test_traced]
    fn test_member_cached_record_verifies_late_assigned_shard() {
        record_verifies_assigned_shard(true, false);
    }

    /// The relay excludes the sender of each verified shard, even across conflicting proposals.
    fn record_verifies_assigned_shard(member: bool, early: bool) {
        let executor = deterministic::Runner::timed(Duration::from_secs(30));
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;

            // Install the member's scheme before the engine handles any message, so every
            // handler observes the same role.
            if member {
                engine.verifier_provider = MultiEpochProvider::single(
                    Scheme::member(
                        SCHEME_NAMESPACE,
                        BiMap::from(participants.clone()),
                        &peer_keys[0],
                    )
                    .expect("local key must be a participant"),
                );
            }
            let index = participants
                .index(&peer_keys[0])
                .expect("local key must be a participant");
            let role = if member {
                Membership::Member(index)
            } else {
                Membership::Signer(index)
            };
            let scheme = engine
                .verifier_provider
                .verifier(Epoch::zero())
                .expect("epoch zero scheme must exist");
            assert_eq!(scheme.me(), Some(role));

            // Both senders can receive gossip, so a missing echo tests the relay filter.
            let (_, mut source) = oracle
                .control(peer_keys[1].clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut observer) = oracle
                .control(peer_keys[2].clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            for peer in &peer_keys[1..=2] {
                oracle
                    .add_link(peer_keys[0].clone(), peer.clone(), DEFAULT_LINK)
                    .await
                    .unwrap();
            }
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let coding_config = coding_config_for_participants(participants.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let round = Round::new(Epoch::zero(), View::new(1));
            let proposer = peer_keys[1].clone();
            let assigned = block.shard(0).expect("shard must exist");
            let (response, mut verified) = oneshot::channel();
            engine.handle_assigned_shard_verified_subscription(commitment, response);

            // Without a record, the proposer's delivery of the assigned shard enters the proposer's
            // buffer. The gather call creates the record and drains it. Readiness resolves before
            // the block is reconstructed.
            if early {
                engine.handle_network_shard(&mut sender, proposer.clone(), assigned.clone());
                assert_eq!(buffered(&engine, &proposer, commitment), 1);
                assert!(matches!(verified.try_recv(), Err(TryRecvError::Empty)));
            }
            engine.handle_gather(&mut sender, commitment, round);
            if early {
                assert_eq!(buffered(&engine, &proposer, commitment), 0);
                assert!(matches!(verified.try_recv(), Ok(())));
            }

            // Two shards decode the block. They are the assigned shard and one gossip shard, or
            // two gossip shards when the assigned shard has yet to arrive.
            let gossip: &[u16] = if early { &[2] } else { &[2, 3] };
            for &index in gossip {
                let shard = block.shard(index).expect("missing shard");
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard,
                );
            }
            let reconstructed = engine
                .jobs
                .next_completed()
                .await
                .expect("reconstruction job should complete");
            engine.complete(reconstructed);
            let record = engine.records.get(&commitment).expect("record must exist");
            assert!(record.block().is_some());

            // The proposer's late delivery of the assigned shard reaches the cached record.
            if !early {
                assert!(matches!(verified.try_recv(), Err(TryRecvError::Empty)));
                engine.handle_network_shard(&mut sender, proposer.clone(), assigned.clone());
                assert_eq!(buffered(&engine, &proposer, commitment), 0);
                assert!(matches!(verified.try_recv(), Ok(())));
            }

            // Only the observer gets the shard. Allow two link delays for any duplicate or echo.
            let (from, gossip) = observer.recv().await.expect("gossip must arrive");
            assert_eq!(from, peer_keys[0]);
            assert_eq!(gossip.as_ref(), assigned.encode().as_ref());
            engine.handle_gather(&mut sender, commitment, round);
            engine.handle_network_shard(&mut sender, proposer, assigned);
            select! {
                _ = source.recv() => panic!("the shard was sent back to its source"),
                _ = observer.recv() => panic!("the assigned shard must be gossiped once"),
                _ = context.sleep(DEFAULT_LINK.latency * 2) => {},
            }

            // A different peer supplies the assigned shard for another commitment
            // in this round. The first peer must receive this one.
            let other = encode_block::<B, C, H>(
                B::new(Sha256Digest::EMPTY, Height::new(1), 101),
                coding_config,
            );
            let second = other.shard(0).unwrap();
            engine.handle_gather(&mut sender, other.commitment(), round);
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), second.clone());
            let (from, gossip) = source
                .recv()
                .await
                .expect("the other commitment must arrive");
            assert_eq!(from, peer_keys[0]);
            assert_eq!(gossip.as_ref(), second.encode().as_ref());
            select! {
                _ = observer.recv() => panic!("the second shard was echoed to its source"),
                _ = context.sleep(DEFAULT_LINK.latency * 2) => {},
            }
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// A cached record whose assigned shard is unverified still classifies arrivals. A gossip
    /// shard is ignored without blocking its sender, and a shard at any other index blocks its
    /// sender at once. Once the assigned shard is verified, the record ignores every arrival.
    #[test_traced]
    fn test_cached_record_classifies_shards_until_assigned_shard_verified() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let coding_config = coding_config_for_participants(participants.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let round = Round::new(Epoch::zero(), View::new(1));

            // Gossip shards from peers 2 and 3 reconstruct the block before the assigned shard
            // arrives.
            engine.handle_gather(&mut sender, commitment, round);
            for index in [2, 3] {
                let shard = block.shard(index).expect("shard must exist");
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard,
                );
            }
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);
            let record = engine.records.get(&commitment).expect("record must exist");
            assert!(record.block().is_some());

            // Peer 1's gossip shard is ignored without blocking it.
            let gossip = block.shard(1).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), gossip);
            assert!(oracle.blocked().await.unwrap().is_empty());

            // Peer 2 delivers peer 3's shard and is blocked at once.
            let stray = block.shard(3).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), stray.clone());
            assert_eq!(buffered(&engine, &peer_keys[2], commitment), 0);
            assert_blocked(&oracle, &peer_keys[0], &peer_keys[2]).await;

            // Peer 1 delivers the assigned shard, which is verified. Peer 1's delivery of peer 3's
            // shard is then ignored without blocking it.
            let assigned = block.shard(0).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), assigned);
            assert!(
                engine
                    .records
                    .get(&commitment)
                    .and_then(CommitmentRecord::reconstruction)
                    .is_some_and(ReconstructionState::is_assigned_shard_verified)
            );
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), stray);
            assert_eq!(buffered(&engine, &peer_keys[1], commitment), 0);
            assert_eq!(oracle.blocked().await.unwrap().len(), 1);
        });
    }

    /// A repeated gather call for a commitment that already has a record, whether reconstructing or
    /// cached, only raises the record's round. It relays nothing more and blocks no one.
    #[test_traced]
    fn test_repeated_gather_only_refreshes_round() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;

            // Peer 2 observes the engine's gossip.
            let (_, mut observer) = oracle
                .control(peer_keys[2].clone())
                .register(0, TEST_QUOTA)
                .await
                .expect("the observer channel must register");
            oracle
                .add_link(peer_keys[0].clone(), peer_keys[2].clone(), DEFAULT_LINK)
                .await
                .expect("the observer link must be added");
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let coding_config = coding_config_for_participants(participants.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let round = |view| Round::new(Epoch::zero(), View::new(view));

            // The first gather call creates the record, and peer 1's delivery of the assigned shard
            // is verified and gossiped.
            engine.handle_gather(&mut sender, commitment, round(1));
            let assigned = block.shard(0).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), assigned.clone());
            let (from, gossip) = observer.recv().await.expect("gossip must arrive");
            assert_eq!(from, peer_keys[0]);
            assert_eq!(gossip.as_ref(), assigned.encode().as_ref());

            // A repeated gather call for the reconstructing record raises its round.
            engine.handle_gather(&mut sender, commitment, round(3));
            let record = engine.records.get(&commitment).expect("record must exist");
            assert!(record.block().is_none());
            assert_eq!(record.round(), round(3));

            // Peer 2's gossip shard and the assigned shard decode the block.
            let shard = block.shard(2).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), shard);
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);

            // A repeated gather call for the cached record raises its round.
            engine.handle_gather(&mut sender, commitment, round(5));
            let record = engine.records.get(&commitment).expect("record must exist");
            assert!(record.block().is_some());
            assert_eq!(record.round(), round(5));

            // Neither repeated gather call gossiped the assigned shard again or blocked anyone.
            select! {
                _ = observer.recv() => panic!("the assigned shard must be gossiped once"),
                _ = context.sleep(Duration::from_millis(100)) => {},
            }
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// A failed reconstruction removes the record and closes the commitment's assigned-shard and
    /// block subscriptions.
    #[test_traced]
    fn test_failed_reconstruction_closes_subscriptions() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);

            // The commitment claims the digest of one block and the coding root of another.
            let claimed = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let actual = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = Commitment::from((
                claimed.digest(),
                actual.commitment().root(),
                actual.commitment().context(),
                coding_config,
            ));

            // The engine tracks the commitment and subscribes before any shard arrives.
            engine.handle_gather(
                &mut sender,
                commitment,
                Round::new(Epoch::zero(), View::new(1)),
            );
            let (response, mut assigned) = oneshot::channel();
            engine.handle_assigned_shard_verified_subscription(commitment, response);
            let (response, mut subscription) = oneshot::channel();
            engine
                .handle_block_subscription(BlockSubscriptionKey::Commitment(commitment), response);

            // Gossip shards from peers 2 and 3 decode to a block that does not match the
            // commitment's digest.
            for index in [2, 3] {
                let mut shard = actual.shard(index).expect("missing shard");
                shard.commitment = commitment;
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard,
                );
            }
            assert!(matches!(assigned.try_recv(), Err(TryRecvError::Empty)));
            let reconstructed = engine
                .jobs
                .next_completed()
                .await
                .expect("reconstruction job should complete");
            engine.complete(reconstructed);

            // The failure removes the record and closes both subscriptions without blocking
            // anyone.
            assert!(!engine.records.contains_key(&commitment));
            assert!(matches!(assigned.try_recv(), Err(TryRecvError::Closed)));
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Closed)));
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// A local proposal of a tracked commitment resolves its assigned-shard subscriptions, and
    /// its record keeps the highest observed round when the window evicts.
    #[test_traced]
    fn test_local_reproposal_refreshes_existing_reconstruction_state() {
        let fixture = Fixture::<C> {
            records: NZUsize!(3),
            ..Default::default()
        };
        fixture.start(|_, _, _, mut peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id * 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let live = make_block(1);
            let state_first = make_block(3);
            let lower = make_block(4);
            let later = make_block(5);
            let live_commitment = live.commitment();
            let state_first_commitment = state_first.commitment();
            let lower_commitment = lower.commitment();
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let reproposal_round = round(8);
            let peer = &mut peers[0];

            // The peer gathers a commitment at view 1 and re-proposes it at view 8. It also
            // gathers another commitment at view 8 and then proposes it at view 5.
            peer.mailbox.gather(live_commitment, round(1));
            peer.mailbox.disperse(reproposal_round, live);
            peer.mailbox
                .gather(state_first_commitment, reproposal_round);
            peer.mailbox.disperse(round(5), state_first);
            assert!(peer.mailbox.get(live_commitment).await.is_some());

            // A later assigned-shard subscription resolves from the local re-proposal.
            let mut shard_sub = peer
                .mailbox
                .subscribe_assigned_shard_verified(live_commitment);
            assert!(peer.mailbox.get(live_commitment).await.is_some());
            assert!(
                matches!(shard_sub.try_recv(), Ok(())),
                "late subscription should resolve after a local reproposal"
            );

            // Caching blocks at views 6 and 9 exceeds the window by one record. Both earlier
            // records were last observed at view 8, so the window evicts the block at view 6.
            peer.mailbox.disperse(round(6), lower);
            peer.mailbox.disperse(round(9), later);
            assert!(peer.mailbox.get(lower_commitment).await.is_none());
            assert!(peer.mailbox.get(live_commitment).await.is_some());
            assert!(peer.mailbox.get(state_first_commitment).await.is_some());
            let mut retained_shard_sub = peer
                .mailbox
                .subscribe_assigned_shard_verified(live_commitment);
            assert!(peer.mailbox.get(live_commitment).await.is_some());
            assert!(
                matches!(retained_shard_sub.try_recv(), Ok(())),
                "retained local proposal should resolve a late subscription"
            );
        });
    }

    #[test_traced]
    fn test_duplicate_leader_shard_ignored() {
        let fixture = Fixture::<C>::default();
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                // Get peer 2's own-index shard (the one the leader sends them).
                let peer2_index = peers[2].index.get() as u16;
                let peer2_shard = coded_block.shard(peer2_index).expect("missing shard");
                let shard_bytes = peer2_shard.encode();

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 gathers the commitment.
                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                // Send peer 2 their shard from peer 0 (leader, first time, should succeed).
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_bytes.clone(), true);
                context.sleep(config.link.latency * 2).await;

                // Send the same shard again from peer 0 (leader duplicate, ignored).
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // The leader should NOT be blocked for sending an identical duplicate.
                let blocked_peers = oracle.blocked().await.unwrap();
                let is_blocked = blocked_peers
                    .iter()
                    .any(|(a, b)| a == &peers[2].public_key && b == &peers[0].public_key);
                assert!(
                    !is_blocked,
                    "leader should not be blocked for duplicate shard"
                );
            },
        );
    }

    #[test_traced]
    fn test_equivocating_leader_shard_blocks_peer() {
        let fixture = Fixture::<C>::default();
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment = coded_block1.commitment();

                // Create a second block with different payload to get different shard data.
                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 2's shard from both blocks.
                let peer2_index = peers[2].index.get() as u16;
                let shard_bytes1 = coded_block1
                    .shard(peer2_index)
                    .expect("missing shard")
                    .encode();
                let mut equivocating_shard =
                    coded_block2.shard(peer2_index).expect("missing shard");
                // Override the commitment so it targets the same reconstruction state.
                equivocating_shard.commitment = commitment;
                let shard_bytes2 = equivocating_shard.encode();

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 gathers the commitment.
                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                // Send peer 2 their shard from the leader (first time, succeeds).
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_bytes1, true);
                context.sleep(config.link.latency * 2).await;

                // Send a different shard from the leader (equivocation, should block).
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk), shard_bytes2, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 2 should have blocked the leader for equivocation.
                assert_blocked(&oracle, &peers[2].public_key, &peers[0].public_key).await;
            },
        );
    }

    /// Peer 1 sends peer 3's shard, which is neither the receiver's nor peer 1's own, to a
    /// participant or to a non-participant. When `buffered`, the shard arrives before the
    /// receiver gathers the commitment.
    fn wrong_index_shard_blocks_sender(non_participant: bool, buffered: bool) {
        let fixture = Fixture::<C> {
            num_secondary_peers: 1,
            ..Default::default()
        };
        fixture.start(
            move |config, context, oracle, mut peers, non_participants, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));
                let (receiver, mailbox) = if non_participant {
                    let receiver = &non_participants[0];
                    (receiver.public_key.clone(), receiver.mailbox.clone())
                } else {
                    (peers[2].public_key.clone(), peers[2].mailbox.clone())
                };
                let shard = coded_block
                    .shard(peers[3].index.get() as u16)
                    .expect("shard must exist")
                    .encode();

                if !buffered {
                    mailbox.gather(commitment, round);
                }
                peers[1]
                    .sender
                    .send(Recipients::One(receiver.clone()), shard, true);
                context.sleep(config.link.latency * 2).await;
                if buffered {
                    // The shard waits in peer 1's buffer until the gather call drains it.
                    assert!(oracle.blocked().await.unwrap().is_empty());
                    mailbox.gather(commitment, round);
                    context.sleep(Duration::from_millis(10)).await;
                }

                assert_blocked(&oracle, &receiver, &peers[1].public_key).await;
            },
        );
    }

    /// A participant that is gathering the commitment blocks the sender of a shard at an index that
    /// is neither its own nor the sender's as soon as the shard arrives.
    #[test_traced]
    fn test_wrong_index_shard_blocks_sender() {
        wrong_index_shard_blocks_sender(false, false);
    }

    /// A shard at an index that is neither the receiver's nor its sender's waits in its sender's
    /// buffer when it arrives before the gather call. The gather call that creates the record
    /// drains the shard and blocks its sender.
    #[test_traced]
    fn test_buffered_wrong_index_shard_blocks_sender_on_gather() {
        wrong_index_shard_blocks_sender(false, true);
    }

    /// A non-participant has no index of its own. Once it is gathering the commitment, it blocks
    /// the sender of a shard at any index but the sender's as soon as the shard arrives.
    #[test_traced]
    fn test_non_participant_wrong_index_shard_blocks_sender() {
        wrong_index_shard_blocks_sender(true, false);
    }

    /// A non-participant blocks the sender of a buffered shard at any index but the sender's
    /// when the gather call creates the record and drains the shard.
    #[test_traced]
    fn test_non_participant_buffered_wrong_index_shard_blocks_sender_on_gather() {
        wrong_index_shard_blocks_sender(true, true);
    }

    #[test_traced]
    fn test_assigned_shard_from_non_leader_accepted() {
        let fixture = Fixture::<C>::default();
        fixture.start(
            |_config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                // Get peer 2's assigned shard.
                let peer2_index = peers[2].index.get() as u16;
                let peer2_shard = coded_block.shard(peer2_index).expect("missing shard");
                let shard_bytes = peer2_shard.encode();

                let peer2_pk = peers[2].public_key.clone();

                // Subscribe before shards arrive so we can verify acceptance.
                let shard_sub = peers[2]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);

                // Peer 2 gathers the commitment.
                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                // The assigned shard is commitment-bound, so another participant
                // may deliver it without being treated as a conflicting proposer.
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk), shard_bytes, true);

                select! {
                    _ = shard_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("subscription did not complete after assigned shard");
                    },
                };

                assert!(oracle.blocked().await.unwrap().is_empty());
            },
        );
    }

    /// Observations from another epoch do not raise a record's eviction round.
    #[test_traced]
    fn test_cross_epoch_observations_do_not_refresh_eviction_round() {
        let fixture = Fixture::<C> {
            additional_scheme_epochs: vec![Epoch::new(1)],
            records: NZUsize!(2),
            ..Default::default()
        };
        fixture.start(|_, _, _, peers, _, coding_config| async move {
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id * 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let cached = make_block(1);
            let incomplete = make_block(2);
            let incomplete_commitment = incomplete.commitment();
            let cached_commitment = cached.commitment();
            let receiver = &peers[2];

            // The receiver caches its own proposal and tracks another commitment at view 1.
            receiver.mailbox.disperse(round(1), cached);
            receiver.mailbox.gather(incomplete_commitment, round(1));

            // A proposal and gather calls from epoch 1 conflict with both records and are ignored.
            let conflicting_round = Round::new(Epoch::new(1), View::new(10));
            receiver.mailbox.disperse(conflicting_round, incomplete);
            receiver
                .mailbox
                .gather(cached_commitment, conflicting_round);
            receiver
                .mailbox
                .gather(incomplete_commitment, conflicting_round);

            // Blocks cached at views 2 and 3 exceed the window by two records. The ignored
            // observations left both records at view 1, so the window evicts them.
            let later = [make_block(3), make_block(4)];
            for (block, view) in later.iter().zip([2, 3]) {
                receiver.mailbox.disperse(round(view), block.clone());
            }
            assert!(receiver.mailbox.get(cached_commitment).await.is_none());
            for block in &later {
                assert!(receiver.mailbox.get(block.commitment()).await.is_some());
            }
        });
    }

    #[test_traced]
    fn test_shard_from_non_participant_blocks_peer() {
        let fixture = Fixture {
            num_future_peers: 1,
            ..Fixture::<C>::default()
        };
        fixture.start(
            |config, context, oracle, peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let receiver_pk = peers[2].public_key.clone();

                let non_participant_key = PrivateKey::from_seed(10_000);
                let non_participant_pk = non_participant_key.public_key();

                let non_participant_control = oracle.control(non_participant_pk.clone());
                let (mut non_participant_sender, _non_participant_receiver) =
                    non_participant_control
                        .register(0, TEST_QUOTA)
                        .await
                        .expect("registration should succeed");
                oracle
                    .add_link(
                        non_participant_pk.clone(),
                        receiver_pk.clone(),
                        DEFAULT_LINK,
                    )
                    .await
                    .expect("link should be added");
                oracle.manager().track(
                    2,
                    TrackedPeers::new(
                        Set::from_iter_dedup(peers.iter().map(|peer| peer.public_key.clone())),
                        Set::from_iter_dedup([non_participant_pk.clone()]),
                    ),
                );
                context.sleep(Duration::from_millis(10)).await;

                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                let peer2_index = peers[2].index.get() as u16;
                let shard = coded_block.shard(peer2_index).expect("missing shard");
                let shard_bytes = shard.encode();

                non_participant_sender.send(Recipients::One(receiver_pk), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                assert_blocked(&oracle, &peers[2].public_key, &non_participant_pk).await;
            },
        );
    }

    /// A shard from a peer that is not a primary of any tracked peer set is not buffered before
    /// the gather call for its commitment. That call finds nothing to drain and blocks no one.
    #[test_traced]
    fn test_shard_from_secondary_peer_before_gather_is_not_buffered() {
        let fixture = Fixture {
            num_future_peers: 1,
            ..Fixture::<C>::default()
        };
        fixture.start(
            |config, context, oracle, peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let receiver_pk = peers[2].public_key.clone();

                let non_participant_key = PrivateKey::from_seed(10_000);
                let non_participant_pk = non_participant_key.public_key();

                let non_participant_control = oracle.control(non_participant_pk.clone());
                let (mut non_participant_sender, _non_participant_receiver) =
                    non_participant_control
                        .register(0, TEST_QUOTA)
                        .await
                        .expect("registration should succeed");
                oracle
                    .add_link(
                        non_participant_pk.clone(),
                        receiver_pk.clone(),
                        DEFAULT_LINK,
                    )
                    .await
                    .expect("link should be added");
                oracle.manager().track(
                    2,
                    TrackedPeers::new(
                        Set::from_iter_dedup(peers.iter().map(|peer| peer.public_key.clone())),
                        Set::from_iter_dedup([non_participant_pk.clone()]),
                    ),
                );
                context.sleep(Duration::from_millis(10)).await;

                let peer2_index = peers[2].index.get() as u16;
                let shard = coded_block.shard(peer2_index).expect("missing shard");
                let shard_bytes = shard.encode();
                let mut shard_sub = peers[2]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);

                non_participant_sender.send(Recipients::One(receiver_pk), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                peers[2]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));
                context.sleep(config.link.latency * 2).await;

                let blocked = oracle.blocked().await.unwrap();
                let non_participant_blocked = blocked
                    .iter()
                    .any(|(a, b)| a == &peers[2].public_key && b == &non_participant_pk);
                assert!(
                    !non_participant_blocked,
                    "the sender of a dropped shard must not be blocked"
                );
                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "a secondary peer's shard before the gather call must not be buffered"
                );
            },
        );
    }

    #[test_traced]
    fn test_duplicate_shard_ignored() {
        // Use 10 peers so minimum_shards=4, giving us time to send duplicate before reconstruction.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);

                // Get peer 2's shard (from the proposer).
                let peer2_index = peers[2].index.get() as u16;
                let peer2_shard = coded_block.shard(peer2_index).expect("missing shard");

                // Get peer 1's shard.
                let peer1_index = peers[1].index.get() as u16;
                let peer1_shard = coded_block.shard(peer1_index).expect("missing shard");

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 gathers the commitment.
                peers[2].mailbox.gather(
                    coded_block.commitment(),
                    Round::new(Epoch::zero(), View::new(1)),
                );

                // Send peer 2 their shard from the proposer (1 checked shard).
                let leader_shard_bytes = peer2_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), leader_shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Send peer 1's shard to peer 2 (first time, should succeed with 2 checked shards).
                let peer1_shard_bytes = peer1_shard.encode();
                peers[1].sender.send(
                    Recipients::One(peer2_pk.clone()),
                    peer1_shard_bytes.clone(),
                    true,
                );
                context.sleep(config.link.latency * 2).await;

                // Send the same shard again (exact duplicate, should be ignored, not blocked).
                // With 10 peers, minimum_shards=4, so we haven't reconstructed yet.
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk), peer1_shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 should NOT be blocked for sending an identical duplicate.
                let blocked_peers = oracle.blocked().await.unwrap();
                let is_blocked = blocked_peers
                    .iter()
                    .any(|(a, b)| a == &peers[2].public_key && b == &peers[1].public_key);
                assert!(
                    !is_blocked,
                    "peer should not be blocked for exact duplicate shard"
                );
            },
        );
    }

    #[test_traced]
    fn test_equivocating_shard_blocks_peer() {
        // Use 10 peers so minimum_shards=4, giving us time to send equivocating shard.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);

                // Create a second block with different payload to get different shard data.
                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 1's shard from block 1.
                let peer1_index = peers[1].index.get() as u16;
                let peer1_shard = coded_block1.shard(peer1_index).expect("missing shard");

                // Get peer 1's shard from block 2 (different data, same index).
                let mut peer1_equivocating_shard =
                    coded_block2.shard(peer1_index).expect("missing shard");
                // Override the commitment to match block 1 so the shard targets
                // the same reconstruction state.
                peer1_equivocating_shard.commitment = coded_block1.commitment();

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 gathers the commitment.
                peers[2].mailbox.gather(
                    coded_block1.commitment(),
                    Round::new(Epoch::zero(), View::new(1)),
                );

                // Send peer 2 their shard from the proposer (verified immediately).
                let peer2_index = peers[2].index.get() as u16;
                let leader_shard = coded_block1.shard(peer2_index).expect("missing shard");
                let leader_shard_bytes = leader_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), leader_shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Send peer 1's valid shard to peer 2 (first time, succeeds).
                let shard_bytes = peer1_shard.encode();
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Send a different shard from peer 1 (equivocation, should block).
                let equivocating_bytes = peer1_equivocating_shard.encode();
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk), equivocating_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 2 should have blocked peer 1 for equivocation.
                assert_blocked(&oracle, &peers[2].public_key, &peers[1].public_key).await;
            },
        );
    }

    /// Reconstructing a higher-view commitment leaves a lower-view record in place. An exact
    /// duplicate for the lower-view record is ignored, and a conflicting shard blocks its sender.
    #[test_traced]
    fn test_reconstruction_keeps_lower_view_records() {
        // Use 10 peers so minimum_shards=4.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Commitment A at lower view (1).
                let block_a = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment_a = block_a.commitment();

                // Commitment B at higher view (2), which we will reconstruct.
                let block_b = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment_b = block_b.commitment();

                let peer2_pk = peers[2].public_key.clone();

                // Create state for A and ingest one shard from peer1.
                peers[2]
                    .mailbox
                    .gather(commitment_a, Round::new(Epoch::zero(), View::new(1)));
                let shard_a = block_a
                    .shard(peers[1].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_a.clone(), true);
                context.sleep(config.link.latency * 2).await;

                // Create/reconstruct B at higher view.
                peers[2]
                    .mailbox
                    .gather(commitment_b, Round::new(Epoch::zero(), View::new(2)));

                // The proposer's shard for peer2.
                let leader_shard_b = block_b
                    .shard(peers[2].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), leader_shard_b, true);

                // Three shards for minimum threshold (4 total with the proposer's).
                for i in [1usize, 3usize, 4usize] {
                    let shard = block_b
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(peer2_pk.clone()), shard, true);
                }
                context.sleep(config.link.latency * 4).await;

                // B should reconstruct.
                let reconstructed = peers[2]
                    .mailbox
                    .get(commitment_b)
                    .await
                    .expect("block B should reconstruct");
                assert_eq!(reconstructed.commitment(), commitment_b);

                // Reconstructing B leaves A's record in place. Resending A's shard is an exact
                // duplicate and does not block peer 1.
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_a, true);
                context.sleep(config.link.latency * 2).await;

                let blocked = oracle.blocked().await.unwrap();
                let blocked_peer1 = blocked
                    .iter()
                    .any(|(a, b)| a == &peers[2].public_key && b == &peers[1].public_key);
                assert!(
                    !blocked_peer1,
                    "peer1 should not be blocked for an exact duplicate"
                );

                // A shard that conflicts with peer 1's contribution to A blocks peer 1.
                let mut conflicting = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 300);
                    encode_block::<B, C, H>(inner, coding_config)
                }
                .shard(peers[1].index.get() as u16)
                .expect("missing shard");
                conflicting.commitment = commitment_a;
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk), conflicting.encode(), true);
                context.sleep(config.link.latency * 2).await;
                assert_blocked(&oracle, &peers[2].public_key, &peers[1].public_key).await;
            },
        );
    }

    /// A later gather call raises a reconstructing record's eviction round. The window then evicts
    /// a lower-round block, and the record still reconstructs its block.
    #[test_traced]
    fn test_later_gather_refreshes_reconstruction_state_round() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            records: NZUsize!(2),
            ..Default::default()
        };

        fixture.start(
            |config, context, _, mut peers, _, coding_config| async move {
                let make_block = |id| {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id * 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let round = |view| Round::new(Epoch::zero(), View::new(view));
                let live = make_block(2);
                let live_commitment = live.commitment();
                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                // The receiver tracks the commitment at view 1 and subscribes to its block.
                peers[receiver_idx]
                    .mailbox
                    .gather(live_commitment, round(1));
                let mut live_sub = peers[receiver_idx].mailbox.subscribe(live_commitment);

                // The same commitment becomes live in a later round.
                peers[receiver_idx]
                    .mailbox
                    .gather(live_commitment, round(4));

                // Blocks cached at views 2 and 5 exceed the window by one record. The later
                // gather call raised the commitment to view 4, so the window evicts the block at
                // view 2.
                let lower = make_block(3);
                let lower_commitment = lower.commitment();
                peers[receiver_idx].mailbox.disperse(round(2), lower);
                peers[receiver_idx]
                    .mailbox
                    .disperse(round(5), make_block(4));
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(lower_commitment)
                        .await
                        .is_none()
                );
                assert!(
                    matches!(live_sub.try_recv(), Err(TryRecvError::Empty)),
                    "later-round reconstruction subscription should remain open"
                );

                // The assigned shard and three gossip shards reconstruct the block.
                let leader_shard = live
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("missing leader shard");
                peers[0].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    leader_shard.encode(),
                    true,
                );
                for i in [1usize, 2usize, 4usize] {
                    let shard = live
                        .shard(peers[i].index.get() as u16)
                        .expect("missing gossip shard");
                    peers[i].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard.encode(),
                        true,
                    );
                }

                select! {
                    result = live_sub => {
                        let reconstructed =
                            result.expect("later-round reconstruction should remain live");
                        assert_eq!(reconstructed.commitment(), live_commitment);
                    },
                    _ = context.sleep(config.link.latency * 10) => {
                        panic!("later-round reconstruction did not complete");
                    },
                }
            },
        );
    }

    /// A later gather call for a cached block raises its record's eviction round and keeps its
    /// assigned-shard verification pending.
    #[test_traced]
    fn test_cached_observations_refresh_reconstruction_state_round() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            records: NZUsize!(2),
            ..Default::default()
        };

        fixture.start(
            |config, context, _, mut peers, _, coding_config| async move {
                let make_block = |id| {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id * 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let round = |view| Round::new(Epoch::zero(), View::new(view));
                let live = make_block(2);
                let live_commitment = live.commitment();
                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                // The receiver tracks the commitment at view 1.
                peers[receiver_idx]
                    .mailbox
                    .gather(live_commitment, round(1));

                // Reconstruct from gossip while leaving assigned-shard verification pending.
                for sender_idx in [1usize, 2usize, 4usize, 5usize] {
                    let shard = live
                        .shard(peers[sender_idx].index.get() as u16)
                        .expect("missing gossip shard")
                        .encode();
                    peers[sender_idx].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard,
                        true,
                    );
                }
                context.sleep(config.link.latency * 4).await;
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(live_commitment)
                        .await
                        .is_some(),
                    "the block must be cached before its round is refreshed"
                );

                // The receiver gathers the cached commitment again at view 4.
                let mut assigned_sub = peers[receiver_idx]
                    .mailbox
                    .subscribe_assigned_shard_verified(live_commitment);
                peers[receiver_idx]
                    .mailbox
                    .gather(live_commitment, round(4));

                // Blocks cached at views 2 and 5 exceed the window by one record. The later
                // gather call raised the commitment to view 4, so the window evicts the block at
                // view 2.
                let lower = make_block(3);
                peers[receiver_idx]
                    .mailbox
                    .disperse(round(2), lower.clone());
                peers[receiver_idx]
                    .mailbox
                    .disperse(round(5), make_block(4));
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(lower.commitment())
                        .await
                        .is_none()
                );
                assert!(
                    matches!(assigned_sub.try_recv(), Err(TryRecvError::Empty)),
                    "a gather call for a cached block must keep its reconstruction state live"
                );
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(live_commitment)
                        .await
                        .is_some(),
                    "a gather call for a cached block must keep the block cached"
                );

                // The proposer's delivery of the assigned shard resolves the subscription.
                let assigned = live
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("assigned shard must exist");
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk), assigned.encode(), true);
                select! {
                    result = assigned_sub => {
                        result.expect("cached record must accept the assigned shard");
                    },
                    _ = context.sleep(config.link.latency * 10) => {
                        panic!("cached record must accept the assigned shard");
                    },
                }
            },
        );
    }

    /// A local proposal in a one-record window evicts an older reconstruction state. A shard that
    /// conflicts with the evicted state's shard then enters its sender's buffer without blocking.
    #[test_traced]
    fn test_local_proposal_evicts_older_reconstruction_state() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 2, NZUsize!(1), STRATEGY).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let make_block = |height, payload| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(height), payload);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let block_a = make_block(1, 100);
            let commitment_a = block_a.commitment();
            let block_b = make_block(2, 200);
            let commitment_b = block_b.commitment();
            let peer1 = peer_keys[1].clone();

            // The engine tracks A at view 1, and peer 1 contributes its shard.
            engine.handle_gather(
                &mut sender,
                commitment_a,
                Round::new(Epoch::zero(), View::new(1)),
            );
            engine.trim();
            let shard_a = block_a.shard(1).expect("missing shard");
            engine.handle_network_shard(&mut sender, peer1.clone(), shard_a);

            // The one-record window evicts A for the local proposal of B at view 2.
            engine.disperse_shards(
                &mut sender,
                Round::new(Epoch::zero(), View::new(2)),
                Arc::new(block_b),
            );
            engine.trim();
            let record = engine
                .records
                .get(&commitment_b)
                .expect("record must exist");
            assert!(record.block().is_some());
            assert!(!engine.records.contains_key(&commitment_a));

            // A shard that conflicts with peer 1's contribution to A enters peer 1's buffer
            // without blocking.
            let mut equivocating = make_block(1, 300).shard(1).expect("missing shard");
            equivocating.commitment = commitment_a;
            engine.handle_network_shard(&mut sender, peer1.clone(), equivocating);
            assert_eq!(buffered(&engine, &peer1, commitment_a), 1);
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    #[test_traced]
    fn test_pending_shards_batch_validated_at_quorum() {
        let fixture: Fixture<BatchChecking> = Fixture {
            num_primary_peers: 22,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, BatchChecking, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let peer3_pk = peers[3].public_key.clone();

                // Peer 3 gathers the commitment.
                peers[3]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                // Queue peer-indexed shards until the assigned shard completes quorum.
                for &sender_idx in &[1, 2, 4, 5, 6, 7, 8] {
                    let shard = coded_block
                        .shard(peers[sender_idx].index.get() as u16)
                        .expect("missing shard");
                    let shard_bytes = shard.encode();
                    peers[sender_idx].sender.send(
                        Recipients::One(peer3_pk.clone()),
                        shard_bytes,
                        true,
                    );
                }

                context.sleep(config.link.latency * 2).await;

                // Block should not be reconstructed yet (assigned shard not verified).
                let block = peers[3].mailbox.get(commitment).await;
                assert!(block.is_none(), "block should not be reconstructed yet");

                // The proposer supplies the eagerly verified assigned shard.
                let peer3_index = peers[3].index.get() as u16;
                let leader_shard = coded_block.shard(peer3_index).expect("missing shard");
                let leader_shard_bytes = leader_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer3_pk), leader_shard_bytes, true);

                context.sleep(config.link.latency * 2).await;

                // No peers should be blocked (all shards were valid).
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "no peers should be blocked for valid pending shards"
                );

                // Eight checked shards are sufficient to reconstruct the block.
                let block = peers[3].mailbox.get(commitment).await;
                assert!(
                    block.is_some(),
                    "block should be reconstructed after batch validation"
                );

                // Verify the reconstructed block has the correct commitment.
                let reconstructed = block.unwrap();
                assert_eq!(
                    reconstructed.commitment(),
                    commitment,
                    "reconstructed block should have correct commitment"
                );
            },
        );
    }

    /// Shards received before the gather call for their commitment do not progress reconstruction
    /// until that call is delivered.
    #[test_traced]
    fn test_peer_shards_buffered_until_gather() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                // Subscribe before any shards arrive.
                let mut shard_sub = peers[receiver_idx]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);

                // Send the proposer's shard (for receiver's index) and three shards,
                // all before the gather call.
                let leader_shard = coded_block
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), leader_shard, true);

                for i in [1usize, 2usize, 4usize] {
                    let shard = coded_block
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard, true);
                }

                context.sleep(config.link.latency * 2).await;

                // Before the gather call, the shard subscription is pending and the block
                // unavailable.
                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "shard subscription must not resolve before the gather call"
                );
                assert!(
                    peers[receiver_idx].mailbox.get(commitment).await.is_none(),
                    "block must not reconstruct before the gather call"
                );

                // The gather call drains buffered shards and should progress immediately.
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                select! {
                    _ = shard_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("shard subscription must resolve after the gather call");
                    },
                }

                context.sleep(config.link.latency * 2).await;
                assert!(
                    peers[receiver_idx].mailbox.get(commitment).await.is_some(),
                    "block should reconstruct after buffered shards are ingested"
                );

                // All shards were valid and from participants.
                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "no peers should be blocked for valid buffered shards"
                );
            },
        );
    }

    /// With an inline strategy, a block reconstructed while handling a consensus signal is cached
    /// before the engine handles the next queued message.
    #[test_traced]
    fn test_inline_reconstruction_completes_before_next_message() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                // Buffer the receiver's shard from the proposer and enough gossip shards to reach
                // quorum before any consensus signal.
                let leader_shard = coded_block
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), leader_shard, true);
                for i in [1usize, 2usize, 4usize] {
                    let shard = coded_block
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard, true);
                }
                context.sleep(config.link.latency * 2).await;

                // The gather call ingests the buffered shards and reconstructs inline. The request
                // queued right behind it observes the cached block.
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));
                assert!(
                    peers[receiver_idx].mailbox.get(commitment).await.is_some(),
                    "inline reconstruction must complete before the next message"
                );
                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "no peers should be blocked for valid buffered shards"
                );
            },
        );
    }

    /// The gather call reconstructs the block from buffered gossip shards alone. Reconstruction
    /// leaves the assigned shard unverified, and its later delivery resolves readiness.
    #[test_traced]
    fn test_gather_reconstructs_from_buffered_gossip_shards() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                let receiver_idx = 3usize;
                let receiver = peers[receiver_idx].public_key.clone();

                let block_sub = peers[receiver_idx].mailbox.subscribe(commitment);

                // Four sender-indexed shards are enough to reconstruct.
                for sender_idx in [1usize, 2, 4, 5] {
                    let shard = coded_block
                        .shard(peers[sender_idx].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[sender_idx]
                        .sender
                        .send(Recipients::One(receiver.clone()), shard, true);
                }
                context.sleep(config.link.latency * 2).await;

                assert!(
                    peers[receiver_idx].mailbox.get(commitment).await.is_none(),
                    "block must not reconstruct before the gather call"
                );

                peers[receiver_idx].mailbox.gather(commitment, round);

                select! {
                    _ = block_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("block subscription must resolve after the gather call");
                    },
                }

                let reconstructed = peers[receiver_idx]
                    .mailbox
                    .get(commitment)
                    .await
                    .expect("block should reconstruct from buffered peer shards");
                assert_eq!(reconstructed.commitment(), commitment);

                let mut assigned = peers[receiver_idx]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                assert!(
                    matches!(assigned.try_recv(), Err(TryRecvError::Empty)),
                    "reconstruction from gossip must not satisfy assigned shard readiness"
                );

                let assigned_shard = coded_block
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("assigned shard must exist")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver), assigned_shard, true);

                select! {
                    _ = assigned => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("assigned shard subscription must resolve after its delivery");
                    },
                }

                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "valid sender-indexed shards should not block peers"
                );
            },
        );
    }

    /// A block reconstructed on the gather call stays cached through a later gather call, whatever
    /// the peer buffers hold. With one buffered shard per peer, a peer's second shard evicts its
    /// first, so only the commitment whose shard was retained reconstructs.
    #[test_traced]
    fn test_late_subscription_uses_cache_after_peer_buffer_pressure() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            peer_buffer_size: NZUsize!(1),
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let target = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 1);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let target_commitment = target.commitment();
                let receiver_idx = 3usize;
                let receiver = peers[receiver_idx].public_key.clone();
                let initial_round = Round::new(Epoch::zero(), View::new(1));
                let later_round = Round::new(Epoch::zero(), View::new(4));

                for sender_idx in [1usize, 2, 4, 5] {
                    let shard = target
                        .shard(peers[sender_idx].index.get() as u16)
                        .expect("missing target shard")
                        .encode();
                    peers[sender_idx].sender.send(
                        Recipients::One(receiver.clone()),
                        shard,
                        true,
                    );
                }
                context.sleep(config.link.latency * 2).await;

                peers[receiver_idx]
                    .mailbox
                    .gather(target_commitment, initial_round);
                let target_sub = peers[receiver_idx].mailbox.subscribe(target_commitment);
                select! {
                    result = target_sub => {
                        let block = result.expect("target must reconstruct after the gather call");
                        assert_eq!(block.commitment(), target_commitment);
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("target must reconstruct after the gather call");
                    },
                }

                // A later gather call leaves the target cached. The record owns the block
                // independently of the bounded peer shard buffers.
                peers[receiver_idx]
                    .mailbox
                    .gather(target_commitment, later_round);
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(target_commitment)
                        .await
                        .is_some(),
                    "target must remain cached after a later gather call"
                );

                // The fixture buffers one shard per peer. One authenticated peer sends two distinct
                // codec-valid shards to exercise the same eviction boundary.
                let pressure_blocks = [2u64, 3].map(|id| {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                    encode_block::<B, C, H>(inner, coding_config)
                });
                for block in &pressure_blocks {
                    let shard = block
                        .shard(peers[1].index.get() as u16)
                        .expect("missing pressure shard")
                        .encode();
                    peers[1].sender.send(
                        Recipients::One(receiver.clone()),
                        shard,
                        true,
                    );
                }
                context.sleep(config.link.latency * 2).await;

                let [evicted_block, retained_block] = &pressure_blocks;
                for (block, should_reconstruct) in
                    [(evicted_block, false), (retained_block, true)]
                {
                    for sender_idx in [2usize, 4, 5] {
                        let shard = block
                            .shard(peers[sender_idx].index.get() as u16)
                            .expect("missing complementary pressure shard")
                            .encode();
                        peers[sender_idx].sender.send(
                            Recipients::One(receiver.clone()),
                            shard,
                            true,
                        );
                    }
                    context.sleep(config.link.latency * 2).await;

                    let commitment = block.commitment();
                    peers[receiver_idx]
                        .mailbox
                        .gather(commitment, initial_round);
                    if should_reconstruct {
                        let block_sub = peers[receiver_idx].mailbox.subscribe(commitment);
                        select! {
                            result = block_sub => {
                                let block = result.expect("retained pressure block should reconstruct");
                                assert_eq!(block.commitment(), commitment);
                            },
                            _ = context.sleep(Duration::from_secs(5)) => {
                                panic!("retained same-peer shard did not reconstruct");
                            },
                        }
                    } else {
                        assert!(
                            peers[receiver_idx]
                                .mailbox
                                .get(commitment)
                                .await
                                .is_none(),
                            "evicted same-peer shard should not reconstruct"
                        );
                    }
                }

                // This is the subscription used by Coding's Marshal buffer. It is installed
                // only after peer pressure, with no resolver in this fixture.
                let late_sub = peers[receiver_idx].mailbox.subscribe(target_commitment);
                select! {
                    result = late_sub => {
                        let block = result.expect("target should remain cached");
                        assert_eq!(block.commitment(), target_commitment);
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("late target subscription lost cached ownership");
                    },
                }

                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "valid pressure shards should not block peers"
                );
            },
        );
    }

    /// A leader that relays a candidate before voting may abandon it and relay a replacement
    /// for the same round. The replacement's shards reach every participant. A participant that
    /// gathers only the replacement verifies its assigned shard and reconstructs that block,
    /// but never the abandoned candidate.
    #[test_traced]
    fn test_replacement_proposal_in_same_round_reaches_peers() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let abandoned = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let replacement = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                assert_ne!(abandoned.commitment(), replacement.commitment());
                let round = Round::new(Epoch::zero(), View::new(1));

                // Both candidates are relayed before any participant learns the proposal.
                peers[0].mailbox.disperse(round, abandoned.clone());
                peers[0].mailbox.disperse(round, replacement.clone());
                context.sleep(config.link.latency * 2).await;

                // Only the replacement is ever proposed.
                let commitment = replacement.commitment();
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                for peer in peers.iter_mut() {
                    peer.mailbox
                        .subscribe_assigned_shard_verified(commitment)
                        .await
                        .expect("assigned shard of the replacement should verify");
                }
                context.sleep(config.link.latency * 2).await;

                for peer in peers.iter_mut() {
                    let reconstructed = peer
                        .mailbox
                        .get(commitment)
                        .await
                        .expect("replacement should be reconstructed");
                    assert_eq!(reconstructed.digest(), replacement.digest());
                }
                for peer in peers[1..].iter_mut() {
                    assert!(
                        peer.mailbox.get(abandoned.commitment()).await.is_none(),
                        "an abandoned candidate is never reconstructed"
                    );
                }
                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "a replacement candidate should not block the leader"
                );
            },
        );
    }

    /// Shards that arrive after the gather call are processed without waiting for another signal.
    #[test_traced]
    fn test_shards_after_gather_processed_immediately() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                let shard_sub = peers[receiver_idx]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

                // Send the proposer's shard (for receiver's index) after the gather call.
                let leader_shard = coded_block
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), leader_shard, true);

                // Subscription should resolve from the proposer's shard.
                select! {
                    _ = shard_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("shard subscription must resolve after the assigned shard");
                    },
                }

                // Send enough shards after the gather call to reconstruct.
                for i in [1usize, 2usize, 4usize] {
                    let shard = coded_block
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard, true);
                }

                context.sleep(config.link.latency * 2).await;
                let reconstructed = peers[receiver_idx]
                    .mailbox
                    .get(commitment)
                    .await
                    .expect("block must reconstruct from shards after the gather call");
                assert_eq!(reconstructed.commitment(), commitment);

                assert!(
                    oracle.blocked().await.unwrap().is_empty(),
                    "valid shards after the gather call must block no peer"
                );
            },
        );
    }

    #[test_traced]
    fn test_invalid_shard_codec_blocks_peer() {
        // Test that receiving an invalid shard (codec failure) blocks the sender.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 4,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, _coding_config| async move {
                let peer0_pk = peers[0].public_key.clone();
                let peer1_pk = peers[1].public_key.clone();

                // Send garbage bytes that will fail codec decoding.
                let garbage = Bytes::from(vec![0xFF, 0xFE, 0xFD, 0xFC, 0xFB]);
                peers[1]
                    .sender
                    .send(Recipients::One(peer0_pk.clone()), garbage, true);

                context.sleep(config.link.latency * 2).await;

                // Peer 1 should be blocked by peer 0 for sending invalid shard.
                assert_blocked(&oracle, &peer0_pk, &peer1_pk).await;
            },
        );
    }

    /// A peer that sends a shard whose data is wider than the shard's claimed coding config allows
    /// for the largest block is blocked.
    #[test_traced]
    fn test_oversized_shard_blocks_peer() {
        let fixture: Fixture<C> = Fixture::default();
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Peer 1 sends peer 2 its shard of the largest block, coded under the committee's
                // config but claiming one with more minimum shards. The claimed config codes the
                // largest block into narrower shards, so this shard is too wide for it.
                let claimed = CodingConfig {
                    minimum_shards: NZU16!(3),
                    extra_shards: NZU16!(1),
                };
                let inner = B::new(Sha256Digest::EMPTY, Height::new(u64::MAX), u64::MAX);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let mut shard = coded_block
                    .shard(peers[1].index.get() as u16)
                    .expect("missing shard");
                let honest = shard.commitment;
                shard.commitment =
                    Commitment::from((honest.block(), honest.root(), honest.context(), claimed));
                let peer2 = peers[2].public_key.clone();
                peers[1]
                    .sender
                    .send(Recipients::One(peer2.clone()), shard.encode(), true);
                context.sleep(config.link.latency * 2).await;

                // Peer 2 rejects the shard when decoding it and blocks peer 1.
                assert_blocked(&oracle, &peer2, &peers[1].public_key).await;
            },
        );
    }

    /// Duplicate shards that arrive before the gather call for their commitment are buffered and do
    /// not block their sender.
    #[test_traced]
    fn test_duplicate_buffered_shard_does_not_block_before_gather() {
        let fixture: Fixture<C> = Fixture {
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);

                // Get peer 2's shard.
                let peer2_index = peers[2].index.get() as u16;
                let peer2_shard = coded_block.shard(peer2_index).expect("missing shard");
                let shard_bytes = peer2_shard.encode();

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 does NOT gather the commitment. Shards should be buffered.

                // Peer 1 sends the shard to peer 2 (buffered, no record).
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), shard_bytes.clone(), true);
                context.sleep(config.link.latency * 2).await;

                // No one should be blocked yet.
                let blocked = oracle.blocked().await.unwrap();
                assert!(blocked.is_empty(), "no peers should be blocked yet");

                // Peer 1 sends the same shard AGAIN (duplicate before the gather call).
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Still no blocking before the gather call.
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "shards before the gather call must block no peer"
                );
            },
        );
    }

    #[test_traced]
    fn test_invalid_leader_shard_crypto_blocks_leader() {
        // Test that a leader shard failing cryptographic verification
        // results in the leader being blocked.
        let fixture: Fixture<C> = Fixture {
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Create two different blocks. A shard from block2 won't verify
                // against commitment from block1.
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment1 = coded_block1.commitment();

                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 2's shard from block2, but re-wrap it with
                // block1's commitment so it fails verification.
                let peer2_index = peers[2].index.get() as u16;
                let mut wrong_shard = coded_block2.shard(peer2_index).expect("missing shard");
                wrong_shard.commitment = commitment1;
                let wrong_bytes = wrong_shard.encode();

                let peer2_pk = peers[2].public_key.clone();

                // Peer 2 gathers the commitment.
                peers[2]
                    .mailbox
                    .gather(commitment1, Round::new(Epoch::zero(), View::new(1)));

                // Leader (peer 0) sends the invalid shard.
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk), wrong_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 0 (leader) should be blocked for invalid crypto.
                assert_blocked(&oracle, &peers[2].public_key, &peers[0].public_key).await;
            },
        );
    }

    /// A Byzantine participant can race the proposer with garbage at the victim's assigned index,
    /// since the assigned index is accepted from any participant. The sender is blocked without
    /// poisoning the slot, and the proposer's genuine shard still verifies afterward.
    #[test_traced]
    fn test_invalid_assigned_shard_blocks_only_sender() {
        let fixture: Fixture<C> = Fixture {
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Create two different blocks. A shard from block2 won't verify
                // against commitment from block1.
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment1 = coded_block1.commitment();

                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 2's shard from block2, but re-wrap it with
                // block1's commitment so it fails verification.
                let peer2_index = peers[2].index.get() as u16;
                let mut wrong_shard = coded_block2.shard(peer2_index).expect("missing shard");
                wrong_shard.commitment = commitment1;
                let wrong_bytes = wrong_shard.encode();

                let peer2_pk = peers[2].public_key.clone();
                let round = Round::new(Epoch::zero(), View::new(1));

                let mut shard_sub = peers[2]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment1);

                // Peer 2 gathers the commitment.
                peers[2].mailbox.gather(commitment1, round);

                // Peer 1, not the proposer, sends the invalid shard at peer 2's
                // assigned index.
                peers[1]
                    .sender
                    .send(Recipients::One(peer2_pk.clone()), wrong_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 should be blocked for invalid crypto, and the assigned
                // slot must not be treated as satisfied.
                assert_blocked(&oracle, &peers[2].public_key, &peers[1].public_key).await;
                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "subscription should not resolve from invalid shard"
                );

                // The proposer's genuine shard for the same index must still verify.
                let real_bytes = coded_block1
                    .shard(peer2_index)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer2_pk), real_bytes, true);
                select! {
                    result = shard_sub => {
                        result.expect("genuine assigned shard must verify");
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("genuine assigned shard did not verify after invalid one");
                    },
                };
            },
        );
    }

    #[test_traced]
    fn test_shard_index_mismatch_blocks_peer() {
        // Test that a shard whose shard index doesn't match the sender's
        // participant index results in blocking the sender.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                // Get peer 3's assigned shard so peer 3 can validate shards.
                let peer3_index = peers[3].index.get() as u16;
                let leader_shard = coded_block.shard(peer3_index).expect("missing shard");

                // Get peer 1's valid shard, then change the index to peer 4's index.
                let peer1_index = peers[1].index.get() as u16;
                let mut wrong_index_shard = coded_block.shard(peer1_index).expect("missing shard");
                // Mutate the index so it doesn't match sender (peer 1).
                wrong_index_shard.index = peers[4].index.get() as u16;
                let wrong_bytes = wrong_index_shard.encode();

                let peer3_pk = peers[3].public_key.clone();

                // Peer 3 gathers the commitment, and the proposer sends its assigned shard.
                peers[3]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));
                let shard_bytes = leader_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer3_pk.clone()), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 sends a shard with a mismatched index to peer 3.
                peers[1]
                    .sender
                    .send(Recipients::One(peer3_pk), wrong_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 should be blocked for shard index mismatch.
                assert_blocked(&oracle, &peers[3].public_key, &peers[1].public_key).await;
            },
        );
    }

    #[test_traced]
    fn test_invalid_shard_crypto_blocks_peer() {
        // Test that a shard failing cryptographic verification
        // results in blocking the sender once batch validation fires at quorum.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Create two different blocks.
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment1 = coded_block1.commitment();

                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 3's assigned shard from block1 (valid).
                let peer3_index = peers[3].index.get() as u16;
                let leader_shard = coded_block1.shard(peer3_index).expect("missing shard");

                // Get peer 1's shard from block2, but re-wrap with block1's
                // commitment so verification fails.
                let peer1_index = peers[1].index.get() as u16;
                let mut wrong_shard = coded_block2.shard(peer1_index).expect("missing shard");
                wrong_shard.commitment = commitment1;
                let wrong_bytes = wrong_shard.encode();

                let peer3_pk = peers[3].public_key.clone();

                // Peer 3 gathers the commitment, and the proposer sends its valid assigned shard.
                peers[3]
                    .mailbox
                    .gather(commitment1, Round::new(Epoch::zero(), View::new(1)));
                let shard_bytes = leader_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer3_pk.clone()), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 sends the invalid shard.
                peers[1]
                    .sender
                    .send(Recipients::One(peer3_pk.clone()), wrong_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // No block yet: batch validation deferred until quorum.
                // Send valid shards from peers 2 and 4 to reach quorum
                // (minimum_shards = 4: 1 assigned + 3 pending).
                for &idx in &[2, 4] {
                    let peer_index = peers[idx].index.get() as u16;
                    let shard = coded_block1.shard(peer_index).expect("missing shard");
                    let bytes = shard.encode();
                    peers[idx]
                        .sender
                        .send(Recipients::One(peer3_pk.clone()), bytes, true);
                }
                context.sleep(config.link.latency * 2).await;

                // Peer 1 should be blocked for invalid shard crypto.
                assert_blocked(&oracle, &peers[3].public_key, &peers[1].public_key).await;
            },
        );
    }

    #[test_traced]
    fn test_reconstruction_recovers_after_quorum_with_one_invalid_shard() {
        // With 10 peers, minimum_shards=4.
        // Contribute exactly 4 shards first (1 assigned + 3 pending), with one invalid:
        // quorum is reached, but checked_shards stays at 3 after batch validation.
        // Then send one more valid shard to meet reconstruction threshold.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment1 = coded_block1.commitment();

                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();

                // Prepare one invalid shard: shard data from block2, commitment from block1.
                let peer1_index = peers[1].index.get() as u16;
                let mut invalid_shard = coded_block2.shard(peer1_index).expect("missing shard");
                invalid_shard.commitment = commitment1;

                // Gather the commitment and deliver the receiver's assigned shard.
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment1, Round::new(Epoch::zero(), View::new(1)));
                let leader_shard = coded_block1
                    .shard(peers[receiver_idx].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), leader_shard, true);

                // Contribute exactly minimum_shards total:
                // - invalid shard from peer1
                // - valid shard from peer2
                // - valid shard from peer4
                peers[1].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    invalid_shard.encode(),
                    true,
                );
                for idx in [2usize, 4usize] {
                    let shard = coded_block1
                        .shard(peers[idx].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[idx]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard, true);
                }

                context.sleep(config.link.latency * 2).await;

                // Invalid shard should be blocked, and reconstruction should not happen yet.
                assert_blocked(
                    &oracle,
                    &peers[receiver_idx].public_key,
                    &peers[1].public_key,
                )
                .await;
                assert!(
                    peers[receiver_idx].mailbox.get(commitment1).await.is_none(),
                    "block should not reconstruct with only 3 checked shards"
                );

                // Send one additional valid shard; this should now satisfy checked threshold.
                let extra_shard = coded_block1
                    .shard(peers[5].index.get() as u16)
                    .expect("missing shard")
                    .encode();
                peers[5]
                    .sender
                    .send(Recipients::One(receiver_pk), extra_shard, true);

                context.sleep(config.link.latency * 2).await;

                let reconstructed = peers[receiver_idx]
                    .mailbox
                    .get(commitment1)
                    .await
                    .expect("block should reconstruct after additional valid shard");
                assert_eq!(reconstructed.commitment(), commitment1);
            },
        );
    }

    /// A pending shard left over from a reconstruction job replaces a shard that fails
    /// verification, without waiting for another shard to arrive.
    #[test_traced]
    fn test_surplus_pending_shard_replaces_invalid_shard() {
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };
        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let block = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let other = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment = block.commitment();
                let receiver = peers[3].public_key.clone();

                // Before the gather call, peer 1 sends a shard of another block under this
                // commitment and peers 2, 4, 5, and 6 send the four valid shards the minimum needs.
                let mut invalid = other
                    .shard(peers[1].index.get() as u16)
                    .expect("missing shard");
                invalid.commitment = commitment;
                peers[1]
                    .sender
                    .send(Recipients::One(receiver.clone()), invalid.encode(), true);
                for sender in [2, 4, 5, 6] {
                    let shard = block
                        .shard(peers[sender].index.get() as u16)
                        .expect("missing shard");
                    peers[sender].sender.send(
                        Recipients::One(receiver.clone()),
                        shard.encode(),
                        true,
                    );
                }
                context.sleep(config.link.latency * 2).await;

                // The gather call ingests all five shards. The first job verifies four of them,
                // finds peer 1's shard invalid, and the leftover shard completes a second job.
                let mut subscription = peers[3].mailbox.subscribe(commitment);
                peers[3]
                    .mailbox
                    .gather(commitment, Round::new(Epoch::zero(), View::new(1)));
                context.sleep(config.link.latency).await;
                let reconstructed = subscription.try_recv().expect("block reconstructed");
                assert_eq!(reconstructed.commitment(), commitment);
                assert_blocked(&oracle, &receiver, &peers[1].public_key).await;
            },
        );
    }

    #[test_traced]
    fn test_invalid_pending_shard_blocked_on_drain() {
        // Test that a shard buffered in pending shards (before checking data) is
        // blocked when batch validation runs at quorum and verification fails.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Create two different blocks.
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);
                let commitment1 = coded_block1.commitment();

                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);

                // Get peer 1's shard from block2, but wrap with block1's commitment.
                let peer1_index = peers[1].index.get() as u16;
                let mut wrong_shard = coded_block2.shard(peer1_index).expect("missing shard");
                wrong_shard.commitment = commitment1;
                let wrong_bytes = wrong_shard.encode();

                let peer3_pk = peers[3].public_key.clone();

                // Send the invalid shard BEFORE the assigned shard (no checking data yet,
                // so it gets buffered in pending shards).
                peers[1]
                    .sender
                    .send(Recipients::One(peer3_pk.clone()), wrong_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // No one should be blocked yet (shard is buffered).
                let blocked = oracle.blocked().await.unwrap();
                assert!(blocked.is_empty(), "no peers should be blocked yet");

                // Send valid shards from peers 2 and 4 so the pending count
                // reaches quorum once the assigned shard arrives
                // (minimum_shards = 4: 1 assigned + 3 pending).
                for &idx in &[2, 4] {
                    let peer_index = peers[idx].index.get() as u16;
                    let shard = coded_block1.shard(peer_index).expect("missing shard");
                    let bytes = shard.encode();
                    peers[idx]
                        .sender
                        .send(Recipients::One(peer3_pk.clone()), bytes, true);
                }
                context.sleep(config.link.latency * 2).await;

                // No one should be blocked yet (all shards are buffered until the gather call).
                let blocked = oracle.blocked().await.unwrap();
                assert!(blocked.is_empty(), "no peers should be blocked yet");

                // Peer 3 then gathers the commitment, and the proposer sends its valid assigned
                // shard.
                peers[3]
                    .mailbox
                    .gather(commitment1, Round::new(Epoch::zero(), View::new(1)));
                let peer3_index = peers[3].index.get() as u16;
                let leader_shard = coded_block1.shard(peer3_index).expect("missing shard");
                let shard_bytes = leader_shard.encode();
                peers[0]
                    .sender
                    .send(Recipients::One(peer3_pk), shard_bytes, true);
                context.sleep(config.link.latency * 2).await;

                // Peer 1 should be blocked after batch validation validates and
                // rejects their invalid shard.
                assert_blocked(&oracle, &peers[3].public_key, &peers[1].public_key).await;
            },
        );
    }

    /// A tracked primary that is a participant of epoch 1 only buffers a shard at the receiver
    /// before the gather call. A gather call in an epoch 1 round classifies the shard against epoch
    /// 1's participant set, and nobody is blocked.
    #[test_traced]
    fn test_cross_epoch_buffered_shard_not_blocked() {
        buffered_shard_from_tracked_primary(Epoch::new(1));
    }

    /// A shard from a tracked primary outside epoch 0's participant set waits in its sender's
    /// buffer. A gather call in an epoch 0 round creates the record, drains the shard, and blocks
    /// its sender.
    #[test_traced]
    fn test_buffered_shard_from_outside_committee_blocks_sender_on_gather() {
        buffered_shard_from_tracked_primary(Epoch::zero());
    }

    /// The future peer, a participant of epoch 1 only, buffers a shard for a commitment that the
    /// receiver then gathers in a round of `epoch`.
    fn buffered_shard_from_tracked_primary(epoch: Epoch) {
        let executor = deterministic::Runner::default();
        executor.start(move |context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    max_peers_per_set: NZUsize!(2),
                    ..network_config(4)
                },
            );
            network.start();

            // Epoch 0 participants: peers 0..4 (seeds 0..4).
            // Epoch 1 participants: peers 0..3 + peer 4 (seed 4 replaces seed 3).
            let mut epoch0_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            epoch0_keys.sort_by_key(|s| s.public_key());
            let epoch0_pks: Vec<P> = epoch0_keys.iter().map(|c| c.public_key()).collect();
            let epoch0_set: Set<P> = Set::from_iter_dedup(epoch0_pks.clone());

            let future_peer_key = PrivateKey::from_seed(4);
            let future_peer_pk = future_peer_key.public_key();
            let mut epoch1_pks: Vec<P> = epoch0_pks[..3]
                .iter()
                .cloned()
                .chain(std::iter::once(future_peer_pk.clone()))
                .collect();
            epoch1_pks.sort();
            let epoch1_set: Set<P> = Set::from_iter_dedup(epoch1_pks);

            let receiver_idx_in_epoch0 = epoch0_set
                .index(&epoch0_pks[0])
                .expect("receiver must be in epoch 0")
                .get() as usize;
            let receiver_key = epoch0_keys[receiver_idx_in_epoch0].clone();
            let receiver_pk = receiver_key.public_key();

            let receiver_control = oracle.control(receiver_pk.clone());
            let (sender_handle, receiver_handle) = receiver_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let future_peer_control = oracle.control(future_peer_pk.clone());
            let (mut future_peer_sender, _future_peer_receiver) = future_peer_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");
            oracle
                .add_link(future_peer_pk.clone(), receiver_pk.clone(), DEFAULT_LINK)
                .await
                .expect("link should be added");
            oracle.manager().track(
                0,
                Set::from_iter_dedup([receiver_pk.clone(), future_peer_pk.clone()]),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Set up the receiver's engine with a multi-epoch provider.
            let scheme_epoch0 = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(epoch0_set.clone()),
                receiver_key.clone(),
            )
            .expect("signer scheme must be created");
            let scheme_epoch1 = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(epoch1_set.clone()),
                receiver_key.clone(),
            )
            .expect("signer scheme must be created");
            let verifier_provider =
                MultiEpochProvider::single(scheme_epoch0).with_epoch(Epoch::new(1), scheme_epoch1);

            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider,
                blocker: receiver_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };

            let (engine, mailbox) = ShardEngine::new(context.child("receiver"), config);
            engine.start((sender_handle, receiver_handle));

            // Both epochs have four participants, so one coding config serves either.
            let coding_config = coding_config_for_participants(epoch1_set.len() as u16);
            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
            let commitment = coded_block.commitment();

            // The future peer creates a shard at their epoch 1 index.
            let future_peer_index = epoch1_set
                .index(&future_peer_pk)
                .expect("future peer must be in epoch 1");
            let future_shard = coded_block
                .shard(future_peer_index.get() as u16)
                .expect("missing shard");
            let shard_bytes = future_shard.encode();

            // Send the shard BEFORE the gather call (goes to the peer buffer).
            future_peer_sender.send(Recipients::One(receiver_pk.clone()), shard_bytes, true);
            context.sleep(DEFAULT_LINK.latency * 2).await;

            // No one should be blocked yet (shard is buffered).
            let blocked = oracle.blocked().await.unwrap();
            assert!(
                blocked.is_empty(),
                "no peers should be blocked while shard is buffered"
            );

            // The gather call creates the record and ingests the buffered shard.
            mailbox.gather(commitment, Round::new(epoch, View::new(1)));
            context.sleep(DEFAULT_LINK.latency * 2).await;

            // The future peer is a participant of epoch 1 and not of epoch 0.
            if epoch == Epoch::new(1) {
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "a future-epoch participant must not be blocked: {blocked:?}"
                );
            } else {
                assert_blocked(&oracle, &receiver_pk, &future_peer_pk).await;
            }
        });
    }

    #[test_traced]
    fn test_shard_broadcast_survives_provider_churn() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|k| k.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());

            let leader_idx = 0usize;
            let broadcaster_idx = 1usize;
            let receiver_idx = 2usize;

            let leader_pk = peer_keys[leader_idx].clone();
            let broadcaster_pk = peer_keys[broadcaster_idx].clone();
            let receiver_pk = peer_keys[receiver_idx].clone();

            let mut registrations = BTreeMap::new();
            for key in &peer_keys {
                let control = oracle.control(key.clone());
                let (sender, receiver) = control
                    .register(0, TEST_QUOTA)
                    .await
                    .expect("registration should succeed");
                registrations.insert(key.clone(), (control, sender, receiver));
            }

            for src in &peer_keys {
                for dst in &peer_keys {
                    if src == dst {
                        continue;
                    }
                    oracle
                        .add_link(src.clone(), dst.clone(), DEFAULT_LINK)
                        .await
                        .expect("link should be added");
                }
            }
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let (_leader_control, mut leader_sender, _leader_receiver) = registrations
                .remove(&leader_pk)
                .expect("leader should be registered");
            let (broadcaster_control, broadcaster_sender, broadcaster_receiver) = registrations
                .remove(&broadcaster_pk)
                .expect("broadcaster should be registered");
            let (receiver_control, receiver_sender, receiver_receiver) = registrations
                .remove(&receiver_pk)
                .expect("receiver should be registered");

            let broadcaster_scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[broadcaster_idx].clone(),
            )
            .expect("signer scheme must be created");

            // `gather` performs one scoped lookup, and assigned-shard validation is the
            // second. Any additional lookup for epoch 0 churns to `None`.
            let broadcaster_provider = ChurningProvider::new(broadcaster_scheme, 2);
            let broadcaster_config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: broadcaster_provider,
                blocker: broadcaster_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };
            let (broadcaster_engine, broadcaster_mailbox) =
                ChurningShardEngine::new(context.child("broadcaster"), broadcaster_config);
            broadcaster_engine.start((broadcaster_sender, broadcaster_receiver));

            let receiver_scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[receiver_idx].clone(),
            )
            .expect("signer scheme must be created");
            let receiver_config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(receiver_scheme),
                blocker: receiver_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };
            let (receiver_engine, receiver_mailbox) =
                ShardEngine::new(context.child("receiver"), receiver_config);
            receiver_engine.start((receiver_sender, receiver_receiver));

            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
            let commitment = coded_block.commitment();
            let round = Round::new(Epoch::zero(), View::new(1));

            broadcaster_mailbox.gather(commitment, round);
            receiver_mailbox.gather(commitment, round);
            context.sleep(DEFAULT_LINK.latency).await;

            let broadcaster_index = participants
                .index(&broadcaster_pk)
                .expect("broadcaster must be a participant")
                .get() as u16;
            let broadcaster_shard = coded_block
                .shard(broadcaster_index)
                .expect("missing shard")
                .encode();
            leader_sender.send(Recipients::One(broadcaster_pk), broadcaster_shard, true);

            let receiver_index = participants
                .index(&receiver_pk)
                .expect("receiver must be a participant")
                .get() as u16;
            let receiver_shard = coded_block
                .shard(receiver_index)
                .expect("missing shard")
                .encode();
            leader_sender.send(Recipients::One(receiver_pk.clone()), receiver_shard, true);

            context.sleep(DEFAULT_LINK.latency * 3).await;

            let reconstructed = receiver_mailbox.get(commitment).await;
            assert!(
                reconstructed.is_some(),
                "receiver should reconstruct after broadcaster validates and broadcasts shard"
            );
        });
    }

    /// A reconstruction job runs on the strategy, so the engine keeps verifying assigned shards
    /// for other commitments while a decode is in flight.
    #[test_traced]
    fn test_reconstruction_job_does_not_stall_engine() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|k| k.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let mut senders = Vec::new();
            let mut registrations = BTreeMap::new();
            for key in &peer_keys {
                let control = oracle.control(key.clone());
                let (sender, receiver) = control
                    .register(0, TEST_QUOTA)
                    .await
                    .expect("registration should succeed");
                senders.push(sender.clone());
                registrations.insert(key.clone(), (control, sender, receiver));
            }
            for src in &peer_keys {
                for dst in &peer_keys {
                    if src != dst {
                        oracle
                            .add_link(src.clone(), dst.clone(), DEFAULT_LINK)
                            .await
                            .expect("link should be added");
                    }
                }
            }
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            // Peer 2 runs its engine on a two-worker strategy that hands off every job.
            let receiver_pk = peer_keys[2].clone();
            let (control, sender, receiver) = registrations
                .remove(&receiver_pk)
                .expect("receiver should be registered");
            let scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[2].clone(),
            )
            .expect("signer scheme must be created");
            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme),
                blocker: control,
                block_codec_config: (),
                strategy: Explorer::parallel(
                    &Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap(),
                ),
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };
            let (engine, mailbox) =
                Engine::<_, _, _, _, Gated, H, B, P, _>::new(context.child("receiver"), config);
            engine.start((sender, receiver));

            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let make_block = |id| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(id), id);
                encode_block::<B, Gated, H>(inner, coding_config)
            };
            let send = |senders: &mut Vec<NetworkSender>,
                        block: &CodedBlock<B, Gated, H>,
                        from: usize,
                        index: u16| {
                let shard = block.shard(index).expect("missing shard").encode();
                senders[from].send(Recipients::One(receiver_pk.clone()), shard, true);
            };

            // The leader delivers the receiver's shard of A and peer 1 gossips its own, which
            // starts a job whose decode holds.
            let (started_tx, started) = mpsc::channel();
            let (release, release_rx) = mpsc::channel();
            *GATE.lock() = Some(Gate {
                started: started_tx,
                release: release_rx,
                engine: thread::current().id(),
            });
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let a = make_block(1);
            mailbox.gather(a.commitment(), round(1));
            send(&mut senders, &a, 0, 2);
            send(&mut senders, &a, 1, 1);
            while started.try_recv().is_err() {
                reschedule().await;
            }

            // Only A has a decode in progress. B needs recovery without waiting for shards.
            let mut decoding =
                mailbox.gather_for_recovery(a.commitment(), round(1), a.commitment());
            let b = make_block(2);
            let mut parent = mailbox.gather_for_recovery(b.commitment(), round(2), a.commitment());
            let missing = mailbox.gather_for_recovery(b.commitment(), round(2), b.commitment());
            assert!(missing.await.is_err());

            // A competing parent with the same digest has no job of its own.
            let other = Commitment::from((
                a.digest(),
                b.commitment().root(),
                a.commitment().context(),
                coding_config,
            ));
            assert_ne!(other, a.commitment());
            let conflict = mailbox.gather_for_recovery(b.commitment(), round(2), other);
            assert!(conflict.await.is_err());
            assert!(matches!(decoding.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(parent.try_recv(), Err(TryRecvError::Empty)));

            // The engine verifies the receiver's shard of B while A's decode holds.
            let mut verified = mailbox.subscribe_assigned_shard_verified(b.commitment());
            send(&mut senders, &b, 0, 2);
            while verified.try_recv().is_err() {
                reschedule().await;
            }
            assert!(mailbox.get(a.commitment()).await.is_none());

            // Keep the deterministic runner moving while the Rayon worker finishes.
            // The first lookup after the recovery check wakes must find A.
            release.send(()).unwrap();
            while matches!(decoding.try_recv(), Err(TryRecvError::Empty)) {
                reschedule().await;
            }
            assert!(mailbox.get(a.commitment()).await.is_some());
            assert!(matches!(parent.try_recv(), Err(TryRecvError::Closed)));
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Evicting or caching a record discards its reconstruction job's result, so a stale result
    /// never recreates, caches, or removes the record.
    #[test_traced]
    fn test_reconstruction_result_discarded_with_its_record() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|k| k.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[0].clone(),
            )
            .expect("signer scheme must be created");
            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme.clone()),
                blocker: oracle.control(peer_keys[0].clone()),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(16),
                peer_buffer_size: NZUsize!(4),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };
            let (mut engine, _mailbox) = ShardEngine::new(context.child("engine"), config);
            let coding_config = coding_config_for_participants(participants.len() as u16);
            let round = Round::new(Epoch::zero(), View::new(1));

            for (id, action) in ["evicted", "proposed"].into_iter().enumerate() {
                // Two own-index shards reach the minimum and start a job for the commitment.
                let block = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), id as u64);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment = block.commitment();
                engine.insert_reconstruction_record(commitment, round, ReconstructionState::new());
                for index in [1, 2] {
                    let state = engine
                        .records
                        .get_mut(&commitment)
                        .and_then(CommitmentRecord::reconstruction_mut)
                        .expect("record must be reconstructing");
                    let shard = block.shard(index).expect("missing shard");
                    assert!(state.on_network_shard(
                        peer_keys[usize::from(index)].clone(),
                        shard,
                        &scheme,
                        &mut engine.blocker,
                        &STRATEGY,
                    ));
                }
                engine.try_reconstruct(commitment);
                assert_eq!(engine.jobs.len(), 1, "{action}");

                // Certification waits only while the record owns this job.
                let (recovery, mut check) = oneshot::channel();
                engine.defer_recovery(commitment, round, recovery);
                assert!(matches!(check.try_recv(), Err(TryRecvError::Empty)));

                // The record is evicted or cached before the job's result is applied.
                match action {
                    "evicted" => engine.evict(commitment),
                    "proposed" => {
                        engine
                            .cache_block(round, Arc::new(block))
                            .expect("proposal uses the record's epoch");
                    }
                    _ => unreachable!(),
                }

                // The discarded job releases recovery without changing the record.
                assert!(matches!(check.try_recv(), Err(TryRecvError::Closed)));
                assert!(
                    matches!(engine.jobs.next_completed().now_or_never(), Some(Err(_))),
                    "{action}"
                );
                assert!(engine.jobs.is_empty(), "{action}");
                let record = engine.records.get(&commitment);
                if action == "proposed" {
                    assert!(record.and_then(CommitmentRecord::block).is_some());
                } else {
                    assert!(record.is_none(), "{action}");
                }
            }
        });
    }

    /// While a job is in flight, the record still classifies shards. The assigned shard is
    /// verified and joins the shards an insufficient job returns, an exact duplicate of a shard
    /// the job took is ignored, and a conflicting copy blocks its sender.
    #[test_traced]
    fn test_mid_job_shards_merge_with_insufficient_result() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(4),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();

            // Every job hands off to the pool.
            let strategy =
                Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap());
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), strategy).await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let other = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let forged = |index| {
                let mut shard = other.shard(index).expect("missing shard");
                shard.commitment = commitment;
                shard
            };

            // The gather call creates the record. Peer 2's invalid shard and peer 3's valid shard
            // reach the minimum and start a job.
            engine.handle_gather(
                &mut sender,
                commitment,
                Round::new(Epoch::zero(), View::new(1)),
            );
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), forged(2));
            let valid = block.shard(3).expect("missing shard");
            engine.handle_network_shard(&mut sender, peer_keys[3].clone(), valid.clone());
            assert_eq!(engine.jobs.len(), 1);

            // Before the job's result is applied, peer 1 delivers the assigned shard, which is
            // verified. Peer 3 resends its shard, which is ignored, and then sends a conflicting
            // shard, which blocks it.
            let assigned = block.shard(0).expect("missing shard");
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), assigned);
            engine.handle_network_shard(&mut sender, peer_keys[3].clone(), valid);
            assert!(oracle.blocked().await.unwrap().is_empty());
            engine.handle_network_shard(&mut sender, peer_keys[3].clone(), forged(3));
            assert_blocked(&oracle, &peer_keys[0], &peer_keys[3]).await;
            let Some(ReconstructionState::AwaitingQuorum(state)) = engine
                .records
                .get(&commitment)
                .and_then(CommitmentRecord::reconstruction)
            else {
                panic!("record must await quorum");
            };
            assert!(state.common.assigned_shard_verified);
            assert_eq!(state.checked_shards.len(), 1);
            assert!(state.pending_shards.is_empty());
            assert!(state.job.is_some());

            // A second attempt must not inherit the first attempt's wait.
            let (recovery, mut check) = oneshot::channel();
            let round = Round::new(Epoch::zero(), View::new(1));
            engine.defer_recovery(commitment, round, recovery);
            assert!(matches!(check.try_recv(), Err(TryRecvError::Empty)));

            // The job finds peer 2's shard invalid and returns peer 3's checked shard, which joins
            // the assigned shard. The two reach the minimum and start a job that rebuilds the
            // block.
            let reconstructed = finished(&mut engine).await;
            assert!(matches!(reconstructed.outcome, Outcome::Insufficient(_)));
            engine.complete(reconstructed);
            assert!(matches!(check.try_recv(), Err(TryRecvError::Closed)));
            assert_blocked(&oracle, &peer_keys[0], &peer_keys[2]).await;
            assert_eq!(engine.jobs.len(), 1);
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);
            let record = engine.records.get(&commitment).expect("record must exist");
            assert_eq!(
                record.block().expect("block must be cached").commitment(),
                commitment
            );
            assert_eq!(oracle.blocked().await.unwrap().len(), 2);
        });
    }

    /// A job's spawn `len` is the encoded size of the checked shards and the pending shards it
    /// takes. It excludes surplus pending shards and shards an earlier job found invalid.
    #[test_traced]
    fn test_job_len_counts_taken_shards() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(10),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..10).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let strategy = Recording::default();
            let (mut engine, mut sender) = unstarted(
                &context,
                &oracle,
                &private_keys,
                0,
                NZUsize!(16),
                strategy.clone(),
            )
            .await;
            let coding_config = coding_config_for_participants(peer_keys.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let other = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 200);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let shard = |index| block.shard(index).expect("missing shard");
            let mut invalid = other.shard(2).expect("missing shard");
            invalid.commitment = commitment;
            let size = |shard: &Shard<B, C, H>| shard.inner.encode_size();
            let expected = [
                size(&shard(0)) + size(&invalid) + size(&shard(3)) + size(&shard(4)),
                size(&shard(0)) + size(&shard(3)) + size(&shard(4)) + size(&shard(5)),
            ];

            // Before the gather call, peer 1 delivers the assigned shard, peer 2 sends an invalid
            // shard, and peers 3 through 6 send their own shards.
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), shard(0));
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), invalid);
            for index in 3..=6 {
                engine.handle_network_shard(
                    &mut sender,
                    peer_keys[usize::from(index)].clone(),
                    shard(index),
                );
            }

            // The gather call verifies the assigned shard and starts a job that takes it and the
            // shards of peers 2 through 4. The shards of peers 5 and 6 stay pending.
            engine.handle_gather(
                &mut sender,
                commitment,
                Round::new(Epoch::zero(), View::new(1)),
            );
            let Some(ReconstructionState::AwaitingQuorum(state)) = engine
                .records
                .get(&commitment)
                .and_then(CommitmentRecord::reconstruction)
            else {
                panic!("record must await quorum");
            };
            assert_eq!(state.pending_shards.len(), 2);

            // Peer 2's shard fails verification. The next job takes the three checked shards and
            // peer 5's shard and rebuilds the block.
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);
            assert!(
                engine
                    .records
                    .get(&commitment)
                    .and_then(CommitmentRecord::block)
                    .is_some()
            );
            assert_eq!(*strategy.lens.lock(), expected);
        });
    }

    #[test_traced]
    fn test_failed_reconstruction_digest_mismatch_then_recovery() {
        // Byzantine scenario: all shards pass coding verification (correct root) but the
        // decoded blob has a different digest than what the commitment claims. This triggers
        // Error::DigestMismatch in the reconstruction job. Verify that:
        //   1. The failed commitment's state is cleaned up
        //   2. The exact commitment subscription closes
        //   3. The digest subscription survives the invalid candidate
        //   4. The valid commitment later reconstructs the claimed digest
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, _oracle, mut peers, _, coding_config| async move {
                // Block 1: the "claimed" block (its digest goes in the fake commitment).
                let inner1 = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block1 = encode_block::<B, C, H>(inner1.clone(), coding_config);

                // Block 2: the actual data behind the shards.
                let inner2 = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                let coded_block2 = encode_block::<B, C, H>(inner2.clone(), coding_config);
                let real_commitment2 = coded_block2.commitment();

                // This is an invalid claim, not a second accepted commitment for block1.
                // Build it from block1's digest and block2's coding root/context/config.
                // Shards from block2 will verify against block2's root (present in the fake
                // commitment), but the reconstruction job will decode block2 and find its
                // digest != D1.
                let fake_commitment = Commitment::from((
                    coded_block1.digest(),
                    real_commitment2.root(),
                    real_commitment2.context(),
                    coding_config,
                ));

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();
                let round = Round::new(Epoch::zero(), View::new(1));

                // Gather the fake commitment.
                peers[receiver_idx].mailbox.gather(fake_commitment, round);

                // Open a block subscription before sending shards.
                let mut block_sub = peers[receiver_idx].mailbox.subscribe(fake_commitment);
                let mut digest_sub = peers[receiver_idx]
                    .mailbox
                    .subscribe_by_digest(coded_block1.digest());

                // Send the receiver's shard (from block2, with fake commitment).
                let receiver_shard_idx = peers[receiver_idx].index.get() as u16;
                let mut leader_shard = coded_block2
                    .shard(receiver_shard_idx)
                    .expect("missing shard");
                leader_shard.commitment = fake_commitment;
                peers[0].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    leader_shard.encode(),
                    true,
                );

                // Send enough shards to reach minimum_shards (4 for 10 peers).
                // Need 3 more shards after the leader's shard.
                for &idx in &[1usize, 2, 4] {
                    let peer_shard_idx = peers[idx].index.get() as u16;
                    let mut shard = coded_block2.shard(peer_shard_idx).expect("missing shard");
                    shard.commitment = fake_commitment;
                    peers[idx].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard.encode(),
                        true,
                    );
                }

                context.sleep(config.link.latency * 2).await;

                // Reconstruction should have failed with DigestMismatch.
                // State for fake_commitment should be removed (engine.rs:792).
                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(fake_commitment)
                        .await
                        .is_none(),
                    "block should not be available after DigestMismatch"
                );

                // Commitment validity governs the exact-commitment subscription.
                // The digest subscription accepts another valid commitment.
                assert!(
                    matches!(block_sub.try_recv(), Err(TryRecvError::Closed)),
                    "subscription should close for failed reconstruction"
                );
                assert!(
                    matches!(digest_sub.try_recv(), Err(TryRecvError::Empty)),
                    "digest subscription should survive failed reconstruction"
                );
                // Now verify the engine is not stuck: send valid shards for block1's real
                // commitment and confirm reconstruction succeeds.
                let real_commitment1 = coded_block1.commitment();
                let round2 = Round::new(Epoch::zero(), View::new(2));
                peers[receiver_idx].mailbox.gather(real_commitment1, round2);

                let leader_shard1 = coded_block1
                    .shard(receiver_shard_idx)
                    .expect("missing shard");
                peers[0].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    leader_shard1.encode(),
                    true,
                );

                for &idx in &[1usize, 2, 4] {
                    let peer_shard_idx = peers[idx].index.get() as u16;
                    let shard = coded_block1.shard(peer_shard_idx).expect("missing shard");
                    peers[idx].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard.encode(),
                        true,
                    );
                }

                context.sleep(config.link.latency * 2).await;

                let reconstructed = peers[receiver_idx]
                    .mailbox
                    .get(real_commitment1)
                    .await
                    .expect("valid block should reconstruct after prior failure");
                assert_eq!(reconstructed.commitment(), real_commitment1);
                let by_digest = digest_sub
                    .await
                    .expect("valid commitment should satisfy digest subscription");
                assert_eq!(by_digest.commitment(), real_commitment1);
            },
        );
    }

    #[test_traced]
    fn test_failed_reconstruction_context_mismatch_then_recovery() {
        // Byzantine scenario: shards decode to a block whose digest and coding root/config
        // match the commitment, but the commitment carries a mismatched context digest.
        // The engine must reject reconstruction and keep the commitment unresolved.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, _oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let real_commitment = coded_block.commitment();

                let wrong_context_digest = Sha256::hash(&[b"wrong_context"]);
                assert_ne!(
                    real_commitment.context(),
                    wrong_context_digest,
                    "test requires a distinct context digest"
                );
                let fake_commitment = Commitment::from((
                    coded_block.digest(),
                    real_commitment.root(),
                    wrong_context_digest,
                    coding_config,
                ));

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();
                let round = Round::new(Epoch::zero(), View::new(1));

                peers[receiver_idx].mailbox.gather(fake_commitment, round);
                let mut block_sub = peers[receiver_idx].mailbox.subscribe(fake_commitment);

                let receiver_shard_idx = peers[receiver_idx].index.get() as u16;
                let mut leader_shard = coded_block
                    .shard(receiver_shard_idx)
                    .expect("missing shard");
                leader_shard.commitment = fake_commitment;
                peers[0].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    leader_shard.encode(),
                    true,
                );

                for &idx in &[1usize, 2, 4] {
                    let peer_shard_idx = peers[idx].index.get() as u16;
                    let mut shard = coded_block.shard(peer_shard_idx).expect("missing shard");
                    shard.commitment = fake_commitment;
                    peers[idx].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard.encode(),
                        true,
                    );
                }

                context.sleep(config.link.latency * 2).await;

                assert!(
                    peers[receiver_idx]
                        .mailbox
                        .get(fake_commitment)
                        .await
                        .is_none(),
                    "block should not be available after ContextMismatch"
                );
                assert!(
                    matches!(block_sub.try_recv(), Err(TryRecvError::Closed)),
                    "subscription should close for context-mismatched commitment"
                );

                // Verify the receiver still reconstructs valid commitments afterward.
                let round2 = Round::new(Epoch::zero(), View::new(2));
                peers[receiver_idx].mailbox.gather(real_commitment, round2);

                let real_leader_shard = coded_block
                    .shard(receiver_shard_idx)
                    .expect("missing shard");
                peers[0].sender.send(
                    Recipients::One(receiver_pk.clone()),
                    real_leader_shard.encode(),
                    true,
                );

                for &idx in &[1usize, 2, 4] {
                    let peer_shard_idx = peers[idx].index.get() as u16;
                    let shard = coded_block.shard(peer_shard_idx).expect("missing shard");
                    peers[idx].sender.send(
                        Recipients::One(receiver_pk.clone()),
                        shard.encode(),
                        true,
                    );
                }

                context.sleep(config.link.latency * 2).await;

                let reconstructed = peers[receiver_idx]
                    .mailbox
                    .get(real_commitment)
                    .await
                    .expect("valid block should reconstruct after prior context mismatch");
                assert_eq!(reconstructed.commitment(), real_commitment);
            },
        );
    }

    #[test_traced]
    fn test_same_round_equivocation_preserves_certifiable_recovery() {
        // Regression coverage for same-round leader equivocation:
        // - leader equivocates across two commitments in the same round
        // - we receive a shard for commitment B (the certifiable one)
        // - commitment A reconstructs first
        // - commitment B must still remain recoverable
        // - the leader must not be blocked (a leader that crashes after its
        //   broadcast but before its local persist legitimately re-proposes
        //   a different block for the same round after restart)
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();
                let receiver_shard_idx = peers[receiver_idx].index.get() as u16;

                let leader = peers[0].public_key.clone();
                let round = Round::new(Epoch::zero(), View::new(7));

                // Two different commitments in the same round (equivocation scenario).
                let block_a = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 111);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment_a = block_a.commitment();
                let block_b = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 222);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let commitment_b = block_b.commitment();

                // Receiver learns both commitments in the same round.
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment_a, round);
                peers[receiver_idx]
                    .mailbox
                    .gather(commitment_b, round);

                // Subscribe to the certifiable commitment before any reconstruction.
                let certifiable_sub = peers[receiver_idx].mailbox.subscribe(commitment_b);

                // We receive our shard for commitment B from the equivocating leader.
                let shard_b = block_b
                    .shard(receiver_shard_idx)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), shard_b, true);

                // Reconstruct conflicting commitment A first.
                let shard_a = block_a
                    .shard(receiver_shard_idx)
                    .expect("missing shard")
                    .encode();
                peers[0]
                    .sender
                    .send(Recipients::One(receiver_pk.clone()), shard_a, true);
                for i in [1usize, 2usize, 4usize] {
                    let shard_a = block_a
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard_a, true);
                }
                context.sleep(config.link.latency * 4).await;
                let reconstructed_a = peers[receiver_idx]
                    .mailbox
                    .get(commitment_a)
                    .await
                    .expect("conflicting commitment should reconstruct first");
                assert_eq!(reconstructed_a.commitment(), commitment_a);

                // Commitment B should still be recoverable after A reconstructed.
                for i in [1usize, 2usize, 4usize] {
                    let shard_b = block_b
                        .shard(peers[i].index.get() as u16)
                        .expect("missing shard")
                        .encode();
                    peers[i]
                        .sender
                        .send(Recipients::One(receiver_pk.clone()), shard_b, true);
                }

                select! {
                    result = certifiable_sub => {
                        let reconstructed_b =
                            result.expect("certifiable commitment should remain recoverable");
                        assert_eq!(reconstructed_b.commitment(), commitment_b);
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("certifiable commitment was not recoverable after same-round equivocation");
                    },
                }

                // Cross-commitment equivocation within a round is tolerated,
                // so the leader must not be blocked.
                let blocked_peers = oracle.blocked().await.unwrap();
                let is_blocked = blocked_peers
                    .iter()
                    .any(|(a, b)| a == &receiver_pk && b == &leader);
                assert!(
                    !is_blocked,
                    "leader must not be blocked for same-round cross-commitment shards"
                );
            },
        );
    }

    #[test_traced]
    fn test_leader_unrelated_shard_blocks_peer() {
        // Regression test: if the leader sends an unrelated/invalid shard
        // (i.e. a shard for a different participant index), the receiver must
        // block the leader.
        let fixture: Fixture<C> = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                // Commitment being tracked by the receiver.
                let tracked_block = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                    encode_block::<B, C, H>(inner, coding_config)
                };
                let tracked_commitment = tracked_block.commitment();

                // Separate block used to source "unrelated" shard data.
                let unrelated_block = {
                    let inner = B::new(Sha256Digest::EMPTY, Height::new(2), 200);
                    encode_block::<B, C, H>(inner, coding_config)
                };

                let receiver_idx = 3usize;
                let receiver_pk = peers[receiver_idx].public_key.clone();
                let leader_idx = 0usize;
                let leader_pk = peers[leader_idx].public_key.clone();

                // Receiver tracks the commitment that peer 0 proposed.
                peers[receiver_idx]
                    .mailbox
                    .gather(tracked_commitment, Round::new(Epoch::zero(), View::new(1)));

                // Construct an unrelated shard from peer1's slot and retarget
                // its commitment to the tracked commitment so it hits active state.
                let mut unrelated_shard = unrelated_block
                    .shard(peers[1].index.get() as u16)
                    .expect("missing shard");
                unrelated_shard.commitment = tracked_commitment;

                // The leader sends this unrelated shard to the receiver. Its index is neither the
                // leader's nor the receiver's, so the leader must be blocked.
                peers[leader_idx].sender.send(
                    Recipients::One(receiver_pk),
                    unrelated_shard.encode(),
                    true,
                );
                context.sleep(config.link.latency * 2).await;

                assert_blocked(&oracle, &peers[receiver_idx].public_key, &leader_pk).await;
            },
        );
    }

    #[test_traced]
    fn test_withholding_leader_victim_reconstructs_via_gossip() {
        // A Byzantine leader withholds the shard destined for one participant.
        // That participant should still reconstruct the block from shards
        // gossiped by other participants without fetching it from a peer.
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                let leader = peers[0].public_key.clone();
                let victim = peers[1].public_key.clone();

                // Sever the link from leader to victim so the leader's
                // direct shard never arrives.
                oracle
                    .remove_link(leader.clone(), victim.clone())
                    .await
                    .expect("remove_link should succeed");

                // Leader proposes. The victim will not receive a direct shard
                // because the link is severed.
                peers[0].mailbox.disperse(round, coded_block.clone());

                // Inform all non-leader peers of the commitment so they validate
                // and relay their shards to the other followers.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                context.sleep(config.link.latency * 2).await;

                // The victim should reconstruct via gossiped shards from other
                // participants even though the leader withheld.
                let block_sub = peers[1].mailbox.subscribe(commitment);
                select! {
                    result = block_sub => {
                        let reconstructed = result.expect("block subscription should resolve");
                        assert_eq!(reconstructed.commitment(), commitment);
                        assert_eq!(reconstructed.height(), coded_block.height());
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("victim did not reconstruct block despite withholding leader");
                    },
                }

                // All other participants should also have reconstructed.
                for peer in peers[2..].iter_mut() {
                    let reconstructed = peer
                        .mailbox
                        .get(commitment)
                        .await
                        .expect("block should be reconstructed");
                    assert_eq!(reconstructed.commitment(), commitment);
                }

                // No peer should be blocked, since withholding is not detectable.
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "no peer should be blocked in withholding leader test"
                );
            },
        );
    }

    /// When the leader withholds its shard from a participant, the block
    /// can still be reconstructed from gossipped shards. However, the shard
    /// subscription must NOT resolve because the participant's own shard was
    /// never verified. Voting requires own-shard verification to ensure the
    /// participant re-broadcasts its shard and helps slower peers reach quorum.
    #[test_traced]
    fn test_shard_subscription_pending_after_reconstruction_without_assigned_shard() {
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                let leader = peers[0].public_key.clone();
                let victim = peers[1].public_key.clone();

                // Remove the link from leader to victim so the leader's shard
                // never reaches the victim directly.
                oracle
                    .remove_link(leader.clone(), victim.clone())
                    .await
                    .expect("remove_link should succeed");

                // Subscribe to the shard and block BEFORE any dispersal.
                let mut shard_sub = peers[1]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                let block_sub = peers[1].mailbox.subscribe(commitment);

                // Leader disperses.
                peers[0].mailbox.disperse(round, coded_block.clone());

                // All non-leader peers gather the commitment.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }

                // Wait for gossip to propagate.
                context.sleep(config.link.latency * 4).await;

                // Block subscription should resolve (victim reconstructs from
                // gossipped shards).
                let reconstructed = block_sub.await.expect("block subscription should resolve");
                assert_eq!(reconstructed.commitment(), commitment);

                let mut late_shard_sub = peers[1]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                context.sleep(Duration::from_millis(10)).await;

                // Neither an existing nor a late shard subscription may resolve because
                // the leader never sent the victim its own shard.
                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "shard subscription must not resolve without own shard verification"
                );
                assert!(
                    matches!(late_shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "late shard subscription must not resolve from reconstruction alone"
                );
            },
        );
    }

    #[test_traced]
    fn test_disperse_routes_participant_and_non_participant_shards() {
        let fixture = Fixture {
            num_secondary_peers: 1,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, non_participants, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();

                let round = Round::new(Epoch::zero(), View::new(1));
                peers[0].mailbox.disperse(round, coded_block.clone());

                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                for np in non_participants.iter() {
                    np.mailbox.gather(commitment, round);
                }
                context.sleep(config.link.latency * 2).await;

                // Participants should receive and validate their own shards.
                for peer in peers.iter_mut() {
                    peer.mailbox
                        .subscribe_assigned_shard_verified(commitment)
                        .await
                        .expect("participant shard subscription should complete");
                }

                context.sleep(config.link.latency).await;

                // The non-participant reconstructs the block from the leader's shard and the
                // participants' gossip. It has no assigned shard, so its readiness stays pending.
                for np in non_participants.iter() {
                    let reconstructed = np
                        .mailbox
                        .get(commitment)
                        .await
                        .expect("non-participant should reconstruct block");
                    assert_eq!(reconstructed.commitment(), commitment);
                    let mut ready = np.mailbox.subscribe_assigned_shard_verified(commitment);
                    assert!(np.mailbox.get(commitment).await.is_some());
                    assert!(
                        matches!(ready.try_recv(), Err(TryRecvError::Empty)),
                        "a non-participant's assigned shard subscription must stay pending"
                    );
                }

                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "no peer should be blocked in participant/non-participant shard routing test"
                );
            },
        );
    }

    #[test_traced]
    fn test_non_participant_reconstructs_after_gather() {
        let fixture = Fixture {
            num_secondary_peers: 1,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, non_participants, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                peers[0].mailbox.disperse(round, coded_block.clone());

                // Inform participants of the commitment so they validate and re-broadcast
                // shards.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }
                context.sleep(config.link.latency).await;

                // Non-participant gathers the commitment after shards are already
                // propagating through the network.
                let np = &non_participants[0];
                let block_sub = np.mailbox.subscribe(commitment);
                np.mailbox.gather(commitment, round);

                // Wait for enough shards (leader's shard + shards from
                // participants) to arrive and reconstruct.
                select! {
                    result = block_sub => {
                        let reconstructed = result.expect("block subscription should resolve");
                        assert_eq!(reconstructed.commitment(), commitment);
                        assert_eq!(reconstructed.height(), coded_block.height());
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("non-participant block subscription did not resolve");
                    },
                }

                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "no peer should be blocked in non-participant reconstruction test"
                );
            },
        );
    }

    /// A non-participant has no assigned shard, so the proposer's own shard is a gossip shard
    /// there. It is held until the shards reach the minimum, counts toward reconstruction, and is
    /// never relayed. Assigned-shard readiness stays pending after the block is reconstructed,
    /// and the cached record ignores every later shard.
    #[test_traced]
    fn test_non_participant_holds_proposer_shard_as_gossip() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                network_config(5),
            );
            network.start();

            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|key| key.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());
            let local = PrivateKey::from_seed(4).public_key();
            let scheme = Scheme::verifier(SCHEME_NAMESPACE, BiMap::from(participants.clone()));
            assert!(scheme.me().is_none());
            let (mut engine, mut sender) = unstarted_with(
                &context,
                &oracle,
                local.clone(),
                scheme,
                NZUsize!(16),
                STRATEGY,
            )
            .await;

            // Peer 1 observes the engine's gossip.
            let (_, mut observer) = oracle
                .control(peer_keys[1].clone())
                .register(0, TEST_QUOTA)
                .await
                .expect("the observer channel must register");
            oracle
                .add_link(local.clone(), peer_keys[1].clone(), DEFAULT_LINK)
                .await
                .expect("the observer link must be added");
            oracle.manager().track(
                0,
                TrackedPeers::new(participants.clone(), Set::from_iter_dedup([local.clone()])),
            );
            context.sleep(Duration::from_millis(10)).await;

            let coding_config = coding_config_for_participants(participants.len() as u16);
            let block = {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                encode_block::<B, C, H>(inner, coding_config)
            };
            let commitment = block.commitment();
            let (response, mut verified) = oneshot::channel();
            engine.handle_assigned_shard_verified_subscription(commitment, response);

            // The proposer, peer 0, sends its own shard after the gather call. The shard is held,
            // since one shard is below the minimum of two.
            engine.handle_gather(
                &mut sender,
                commitment,
                Round::new(Epoch::zero(), View::new(1)),
            );
            let proposer_shard = block.shard(0).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[0].clone(), proposer_shard);
            let Some(ReconstructionState::AwaitingQuorum(state)) = engine
                .records
                .get(&commitment)
                .and_then(CommitmentRecord::reconstruction)
            else {
                panic!("record must await quorum");
            };
            assert!(!state.common.assigned_shard_verified);
            assert!(state.checked_shards.is_empty());
            assert_eq!(state.pending_shards.len(), 1);
            assert!(engine.jobs.is_empty());

            // Peer 2's gossip shard and the proposer's shard decode the block.
            let shard = block.shard(2).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[2].clone(), shard);
            let reconstructed = finished(&mut engine).await;
            engine.complete(reconstructed);
            let record = engine.records.get(&commitment).expect("record must exist");
            assert_eq!(
                record.block().expect("block must be cached").commitment(),
                commitment
            );

            // Readiness stays pending, for an earlier and a later subscription alike.
            let (response, mut late) = oneshot::channel();
            engine.handle_assigned_shard_verified_subscription(commitment, response);
            assert!(matches!(verified.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(late.try_recv(), Err(TryRecvError::Empty)));

            // The cached record waits for no assigned shard, so peer 1's delivery of peer 3's
            // shard is ignored without blocking peer 1.
            let stray = block.shard(3).expect("shard must exist");
            engine.handle_network_shard(&mut sender, peer_keys[1].clone(), stray);
            assert_eq!(buffered(&engine, &peer_keys[1], commitment), 0);

            // The engine relayed nothing, although its sender reaches peer 1.
            select! {
                _ = observer.recv() => panic!("a non-participant must relay no shard"),
                _ = context.sleep(Duration::from_millis(100)) => {},
            }
            let probe = block.shard(3).expect("shard must exist");
            sender.send(Recipients::All, probe.clone(), true);
            let (from, received) = observer.recv().await.expect("probe must arrive");
            assert_eq!(from, local);
            assert_eq!(received.as_ref(), probe.encode().as_ref());
            assert!(oracle.blocked().await.unwrap().is_empty());
        });
    }

    /// Delivers a proposal from peer 0 to peer 1 and checks that peer 1 verifies its assigned shard
    /// and gossips it. Peer 1 runs a member scheme that reports its membership but cannot sign.
    ///
    /// When `buffered` is set, the shard arrives before peer 1 gathers the commitment. Peer 3
    /// cannot reach peer 2, so with four participants (minimum two shards) peer 2 reconstructs only
    /// if the member gossips its verified shard.
    fn committee_member_without_share_accepts_assigned_shard(buffered: bool) {
        let fixture = Fixture::<C> {
            shareless_member: Some(1),
            ..Default::default()
        };
        fixture.start(
            move |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                // Peer 2 hears no gossip from peer 3.
                oracle
                    .remove_link(peers[3].public_key.clone(), peers[2].public_key.clone())
                    .await
                    .expect("link from peer 3 to peer 2 must exist");

                // The member receives the leader's shard either after or before the gather call.
                if !buffered {
                    peers[1].mailbox.gather(commitment, round);
                    context.sleep(config.link.latency * 2).await;
                }

                peers[0].mailbox.disperse(round, coded_block);
                context.sleep(config.link.latency * 2).await;

                if buffered {
                    assert!(oracle.blocked().await.unwrap().is_empty());
                    peers[1].mailbox.gather(commitment, round);
                    context.sleep(config.link.latency * 2).await;
                }

                // The leader's shard at the member's index does not get the leader blocked.
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "honest leader must not be blocked: {blocked:?}"
                );

                // The member verifies the shard at its index as its assigned shard.
                let shard_sub = peers[1]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                select! {
                    result = shard_sub => {
                        result.expect("assigned shard subscription must resolve");
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("committee member must verify its assigned shard");
                    },
                }

                // Peers 2 and 3 gather the commitment so they ingest their buffered shards.
                for peer in peers[2..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }

                // The member reconstructs from gossip, and peer 2 reaches the minimum only with
                // the member's gossiped shard.
                for (peer, who) in [(&peers[1], "committee member"), (&peers[2], "peer 2")] {
                    let block_sub = peer.mailbox.subscribe(commitment);
                    select! {
                        result = block_sub => {
                            let block = result.expect("block subscription must resolve");
                            assert_eq!(block.commitment(), commitment);
                        },
                        _ = context.sleep(Duration::from_secs(5)) => {
                            panic!("{who} must reconstruct the block");
                        },
                    }
                }

                // The member's gossip gets no peer blocked.
                assert!(oracle.blocked().await.unwrap().is_empty());
            },
        );
    }

    /// A committee member without a signing share accepts the leader's shard at its index as its
    /// assigned shard when the shard arrives after the gather call, and no peer is blocked.
    #[test_traced]
    fn test_committee_member_without_share_accepts_assigned_shard_after_gather() {
        committee_member_without_share_accepts_assigned_shard(false);
    }

    /// A committee member without a signing share accepts the leader's shard at its index as its
    /// assigned shard when the shard is buffered before the gather call, and no peer is blocked.
    #[test_traced]
    fn test_committee_member_without_share_accepts_assigned_shard_after_buffered_delivery() {
        committee_member_without_share_accepts_assigned_shard(true);
    }

    /// A leader whose member scheme cannot sign still disperses its proposal's shards, and a
    /// peer verifies its assigned shard without blocking the leader.
    #[test_traced]
    fn test_committee_member_without_share_disperses_proposal() {
        let fixture = Fixture::<C> {
            shareless_member: Some(0),
            ..Default::default()
        };
        fixture.start(
            |config, context, oracle, peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                // Peer 1 gathers the commitment before the member leader proposes.
                peers[1].mailbox.gather(commitment, round);
                context.sleep(config.link.latency * 2).await;
                peers[0].mailbox.disperse(round, coded_block);

                // Peer 1 verifies the shard the member leader sent to its index.
                let shard_sub = peers[1]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                select! {
                    result = shard_sub => {
                        result.expect("assigned shard subscription must resolve");
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("peer must verify the shard dispersed by the member leader");
                    },
                }

                // The member leader's shards get no peer blocked.
                assert!(oracle.blocked().await.unwrap().is_empty());
            },
        );
    }

    #[test_traced]
    fn test_peer_set_update_keeps_buffers_of_tracked_primaries() {
        // Shards from a sender that left the latest set are still buffered before the gather call
        // while an older tracked set lists it as primary, and are evicted once it leaves every
        // tracked set.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let num_peers = 10usize;
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    tracked_peer_sets: NZUsize!(2),
                    ..network_config(num_peers)
                },
            );
            network.start();

            let mut private_keys = (0..num_peers)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|c| c.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());

            // Test from the perspective of a single receiver (peer 3).
            let receiver_idx = 3usize;
            let receiver_pk = peer_keys[receiver_idx].clone();
            let leader_pk = peer_keys[0].clone();

            let receiver_control = oracle.control(receiver_pk.clone());
            let (sender_handle, receiver_handle) = receiver_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            // Register the leader so it can send shards.
            let leader_control = oracle.control(leader_pk.clone());
            let (mut leader_sender, _leader_receiver) = leader_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");
            oracle
                .add_link(leader_pk.clone(), receiver_pk.clone(), DEFAULT_LINK)
                .await
                .expect("link should be added");

            // Track the full participant set so the engine sees all peers.
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[receiver_idx].clone(),
            )
            .expect("signer scheme must be created");

            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme),
                blocker: receiver_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };

            let (engine, mailbox) = ShardEngine::new(context.child("receiver"), config);
            engine.start((sender_handle, receiver_handle));

            // Build a coded block at `height` and extract the shard destined for the receiver.
            let coding_config = coding_config_for_participants(num_peers as u16);
            let receiver_participant = participants
                .index(&receiver_pk)
                .expect("receiver must be a participant");
            let receiver_shard = |height: u64| {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(height), 100);
                let coded_block = encode_block::<B, C, H>(inner, coding_config);
                let shard = coded_block
                    .shard(receiver_participant.get() as u16)
                    .expect("missing shard");
                (coded_block.commitment(), shard.encode())
            };

            // Track a set that excludes the leader. Set 0 stays tracked, so the leader remains a
            // tracked primary.
            let remaining: Set<P> =
                Set::from_iter_dedup(peer_keys.iter().filter(|pk| **pk != leader_pk).cloned());
            oracle.manager().track(1, remaining.clone());
            context.sleep(Duration::from_millis(10)).await;

            // Shards arriving from the leader while it is outside the latest set but still a
            // tracked primary are buffered and ingested by the gather call for the commitment.
            let (commitment, shard_bytes) = receiver_shard(1);
            leader_sender.send(Recipients::One(receiver_pk.clone()), shard_bytes, true);
            context.sleep(DEFAULT_LINK.latency * 2).await;
            let mut shard_sub = mailbox.subscribe_assigned_shard_verified(commitment);
            mailbox.gather(commitment, Round::new(Epoch::zero(), View::new(1)));
            context.sleep(DEFAULT_LINK.latency * 2).await;
            assert!(
                matches!(shard_sub.try_recv(), Ok(())),
                "shard arriving from a leader outside the latest set but still tracked should be buffered"
            );

            // Tracking another set without the leader ages set 0 out of the window, so the
            // leader leaves every tracked set and its buffer is evicted.
            let (commitment, shard_bytes) = receiver_shard(2);
            leader_sender.send(Recipients::One(receiver_pk.clone()), shard_bytes, true);
            context.sleep(DEFAULT_LINK.latency * 2).await;
            oracle.manager().track(2, remaining);
            context.sleep(Duration::from_millis(10)).await;
            let mut shard_sub = mailbox.subscribe_assigned_shard_verified(commitment);
            mailbox.gather(commitment, Round::new(Epoch::zero(), View::new(2)));
            context.sleep(DEFAULT_LINK.latency * 2).await;
            assert!(
                matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                "shard subscription should not resolve after the leader left every tracked set"
            );
            assert!(
                mailbox.get(commitment).await.is_none(),
                "block should not reconstruct from evicted buffers"
            );
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5223.
    ///
    /// A peer that claims one minimum shard sends more than `peer_buffer_size` of the widest
    /// shards the receiver admits, for commitments consensus never signals. The peer's buffer
    /// retains exactly `peer_buffer_size` of them.
    #[test_traced]
    fn issue_5223_regression_peer_buffer_bound() {
        const ONE: CodingConfig = CodingConfig {
            minimum_shards: NZU16!(1),
            extra_shards: NZU16!(1),
        };
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Under the one-shard config, each shard carries the whole coded payload and is wider
            // than any shard an honest committee codes. The network admits the engine's shard
            // bound for the largest block under that config.
            let max_block_size = B::max_encode_size(&());
            let widest = Shard::<B, C, H>::max_encode_size(C::max_shard_size(
                &ONE,
                max_block_size + CodingConfig::SIZE,
            ));
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    max_size: u32::try_from(widest).expect("shard size must fit in u32"),
                    ..network_config(4)
                },
            );
            network.start();
            let mut private_keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
            private_keys.sort_by_key(|key| key.public_key());
            let peer = private_keys[1].public_key();
            let (mut engine, mut sender) =
                unstarted(&context, &oracle, &private_keys, 0, NZUsize!(16), STRATEGY).await;
            let slots = engine.peer_buffer_size.get();

            // Each shard carries a distinct commitment to the largest coded payload, decoded as the
            // background receiver decodes it.
            let shard = |salt: u64| {
                let payload = vec![0u8; max_block_size + CodingConfig::SIZE];
                let (root, shards) = C::encode(&ONE, payload.as_slice(), &STRATEGY).unwrap();
                let block = Sha256::hash(&[salt.to_be_bytes().as_slice()]);
                let commitment =
                    Commitment::<B, C, H>::from((block, root, Sha256Digest::EMPTY, ONE));
                let encoded = Shard::<B, C, H>::new(commitment, 1, shards[1].clone()).encode();
                Shard::<B, C, H>::decode_cfg(encoded, &max_block_size)
                    .expect("widest shard must decode")
            };
            for salt in 0..2 * slots as u64 {
                engine.handle_network_shard(&mut sender, peer.clone(), shard(salt));
            }

            let queue = engine.peer_buffers.get(&peer).expect("peer buffers shards");
            assert_eq!(queue.len(), slots);
        });
    }

    #[test_traced]
    fn test_peer_buffer_lifetime_tracks_primary_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    max_peers_per_set: NZUsize!(1),
                    ..network_config(4)
                },
            );
            network.start();

            let mut private_keys = (0..4)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|c| c.public_key()).collect();
            let receiver_pk = peer_keys[0].clone();
            let sender_pk = peer_keys[1].clone();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys);

            let receiver_control = oracle.control(receiver_pk);
            let scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[0].clone(),
            )
            .expect("signer scheme must be created");

            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme),
                blocker: receiver_control,
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(16),
                peer_buffer_size: NZUsize!(4),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };

            let (mut engine, _mailbox) = ShardEngine::new(context.child("engine"), config);

            // Only `sender_pk` is a tracked primary, so only that peer may retain a buffer row
            // (`buffer_peer_shard` / `peer_buffers`).
            engine.update_primary_peers(Set::from_iter_dedup([sender_pk.clone()]));

            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(
                inner,
                coding_config_for_participants(participants.len() as u16),
            );
            let shard = coded_block.shard(0).expect("missing shard");

            // Buffer one shard before the gather call for its commitment.
            engine.buffer_peer_shard(sender_pk.clone(), shard);
            assert_eq!(
                engine.peer_buffers.get(&sender_pk).map(VecDeque::len),
                Some(1),
                "peer buffer should contain the buffered shard"
            );

            // Empty primary: no peer may retain buffers; `update_primary_peers` drops the
            // staged shard and the deque entry for `sender_pk`.
            engine.update_primary_peers(Set::default());
            assert!(
                !engine.peer_buffers.contains_key(&sender_pk),
                "peer buffer should be evicted once sender leaves every tracked set"
            );
        });
    }

    /// A shard buffered before an epoch cutover survives it while its sender remains a primary of a
    /// tracked set. The gather call for the old commitment ingests it as the receiver's assigned
    /// shard at the receiver's index in the old epoch, which differs from its index after the
    /// cutover.
    #[test_traced]
    fn test_old_epoch_buffered_shards_survive_cutover() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let num_peers = 6usize;
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    tracked_peer_sets: NZUsize!(2),
                    ..network_config(num_peers - 1)
                },
            );
            network.start();

            let mut private_keys = (0..num_peers)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|c| c.public_key()).collect();

            // Epoch 0: first five peers. Epoch 1: swap out `peer_keys[0]` for `peer_keys[5]` so the
            // cutover changes the latest set while `tracked_peer_sets` keeps epoch 0 tracked.
            let epoch0_set: Set<P> = Set::from_iter_dedup(peer_keys[..5].iter().cloned());
            let epoch1_set: Set<P> = Set::from_iter_dedup([
                peer_keys[1].clone(),
                peer_keys[2].clone(),
                peer_keys[3].clone(),
                peer_keys[4].clone(),
                peer_keys[5].clone(),
            ]);

            let receiver_idx = 3usize;
            let receiver_pk = peer_keys[receiver_idx].clone();
            let receiver_key = private_keys[receiver_idx].clone();
            let leader_pk = peer_keys[0].clone();

            let receiver_control = oracle.control(receiver_pk.clone());
            let (sender_handle, receiver_handle) = receiver_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let leader_control = oracle.control(leader_pk.clone());
            let (mut leader_sender, _leader_receiver) = leader_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");
            oracle
                .add_link(leader_pk.clone(), receiver_pk.clone(), DEFAULT_LINK)
                .await
                .expect("link should be added");

            // Peer-set id 0: epoch 0 primaries before any cutover.
            oracle.manager().track(0, epoch0_set.clone());
            context.sleep(Duration::from_millis(10)).await;

            let scheme_epoch0 = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(epoch0_set.clone()),
                receiver_key.clone(),
            )
            .expect("epoch 0 signer scheme must be created");
            let scheme_epoch1 = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(epoch1_set.clone()),
                receiver_key.clone(),
            )
            .expect("epoch 1 signer scheme must be created");

            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme_epoch0)
                    .with_epoch(Epoch::new(1), scheme_epoch1),
                blocker: receiver_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };

            // Receiver engine: schemes for both epochs so post-cutover validation can run if needed.
            let (engine, mailbox) = ShardEngine::new(context.child("receiver"), config);
            engine.start((sender_handle, receiver_handle));

            let coding_config = coding_config_for_participants(epoch0_set.len() as u16);
            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
            let commitment = coded_block.commitment();

            let receiver_participant = epoch0_set
                .index(&receiver_pk)
                .expect("receiver must be an epoch 0 participant");
            let leader_shard = coded_block
                .shard(receiver_participant.get() as u16)
                .expect("missing shard");

            // Inbound: the epoch-0 leader's shard arrives before `Gather` and is buffered.
            leader_sender.send(
                Recipients::One(receiver_pk.clone()),
                leader_shard.encode(),
                true,
            );
            context.sleep(DEFAULT_LINK.latency * 2).await;

            // Cutover to epoch 1 primaries before `Gather`: `leader_pk` (epoch-0-only) left the
            // latest set but is still a primary of tracked set 0, so its buffered shard survives.
            oracle.manager().track(1, epoch1_set);
            context.sleep(Duration::from_millis(10)).await;

            // The gather call for the old commitment ingests the pre-cutover shard.
            let mut shard_sub = mailbox.subscribe_assigned_shard_verified(commitment);
            mailbox.gather(commitment, Round::new(Epoch::zero(), View::new(1)));
            context.sleep(DEFAULT_LINK.latency * 2).await;

            assert!(
                matches!(shard_sub.try_recv(), Ok(())),
                "old-epoch shard from a still-tracked primary should be ingested after cutover"
            );
        });
    }

    /// If the evicted node leaves the [`commonware_p2p::PeerSetUpdate::latest`]
    /// primary set, it must still reconstruct once the gather call for the
    /// commitment arrives, as long as enough buffered shards came from peers
    /// that remain in `latest.primary`.
    ///
    /// This does not rely on a self-buffered shard or a leader-delivered shard:
    /// reconstruction should succeed from the remaining buffered peer shards
    /// alone.
    #[test_traced]
    fn test_evicted_node_still_reconstructs_from_buffered_peer_shards() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let num_peers = 10usize;
            let (network, oracle) = simulated::Network::<deterministic::Context, P>::new(
                context.child("network"),
                simulated::Config {
                    tracked_peer_sets: NZUsize!(2),
                    ..network_config(num_peers)
                },
            );
            network.start();

            let mut private_keys = (0..num_peers)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            private_keys.sort_by_key(|s| s.public_key());
            let peer_keys: Vec<P> = private_keys.iter().map(|c| c.public_key()).collect();
            let participants: Set<P> = Set::from_iter_dedup(peer_keys.clone());

            // Receiver (`peer_keys[1]`) is evicted from `latest.primary` after shards are buffered.
            // The leader (`peer_keys[0]`) has no link to the receiver, so reconstruction cannot use a
            // leader-delivered shard or a self-buffered shard; it must use gossip from peers 2/4/5/6 only.
            let receiver_idx = 1usize;
            let receiver_pk = peer_keys[receiver_idx].clone();
            let peer2_pk = peer_keys[2].clone();
            let peer4_pk = peer_keys[4].clone();
            let peer5_pk = peer_keys[5].clone();
            let peer6_pk = peer_keys[6].clone();

            let receiver_control = oracle.control(receiver_pk.clone());
            let (evicted_sender, evicted_receiver) = receiver_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let peer2_control = oracle.control(peer2_pk.clone());
            let (mut peer2_sender, _peer2_receiver) = peer2_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let peer4_control = oracle.control(peer4_pk.clone());
            let (mut peer4_sender, _peer4_receiver) = peer4_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let peer5_control = oracle.control(peer5_pk.clone());
            let (mut peer5_sender, _peer5_receiver) = peer5_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            let peer6_control = oracle.control(peer6_pk.clone());
            let (mut peer6_sender, _peer6_receiver) = peer6_control
                .register(0, TEST_QUOTA)
                .await
                .expect("registration should succeed");

            // Only secondary peers that will forward shards are connected to the receiver (not the leader).
            for sender in [&peer2_pk, &peer4_pk, &peer5_pk, &peer6_pk] {
                oracle
                    .add_link(sender.clone(), receiver_pk.clone(), DEFAULT_LINK)
                    .await
                    .expect("link should be added");
            }

            // Start with the full committee so the receiver's signer scheme matches the coded block.
            oracle.manager().track(0, participants.clone());
            context.sleep(Duration::from_millis(10)).await;

            let scheme = Scheme::signer(
                SCHEME_NAMESPACE,
                BiMap::from(participants.clone()),
                private_keys[receiver_idx].clone(),
            )
            .expect("signer scheme must be created");

            let config: Config<_, _, _, _, _, _> = Config {
                verifier_provider: MultiEpochProvider::single(scheme),
                blocker: receiver_control.clone(),
                block_codec_config: (),
                strategy: STRATEGY,
                mailbox_size: NZUsize!(1024),
                peer_buffer_size: NZUsize!(64),
                records: NZUsize!(16),
                peer_provider: oracle.manager(),
            };

            let (engine, mailbox) = ShardEngine::new(context.child("evicted"), config);
            engine.start((evicted_sender, evicted_receiver));

            let coding_config = coding_config_for_participants(num_peers as u16);
            let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
            let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
            let commitment = coded_block.commitment();

            let peer2_shard = coded_block.shard(2).expect("missing shard 2").encode();
            let peer4_shard = coded_block.shard(4).expect("missing shard 4").encode();
            let peer5_shard = coded_block.shard(5).expect("missing shard 5").encode();
            let peer6_shard = coded_block.shard(6).expect("missing shard 6").encode();

            let block_sub = mailbox.subscribe(commitment);

            // Pre-`Gather` path: four shards from peers that will still be in `latest.primary`
            // after the receiver is evicted (indices 2, 4, 5, 6). Together they are enough to
            // reconstruct.
            peer2_sender
                .send(
                    Recipients::One(receiver_pk.clone()),
                    peer2_shard,
                    true,
                );
            peer4_sender
                .send(
                    Recipients::One(receiver_pk.clone()),
                    peer4_shard,
                    true,
                );
            peer5_sender
                .send(
                    Recipients::One(receiver_pk.clone()),
                    peer5_shard,
                    true,
                );
            peer6_sender
                .send(
                    Recipients::One(receiver_pk.clone()),
                    peer6_shard,
                    true,
                );
            context.sleep(DEFAULT_LINK.latency * 2).await;

            // Evict the receiver from `latest.primary`: buffered shards from remaining primaries must
            // still count toward reconstruction once the gather call for the commitment arrives.
            let latest_primary: Set<P> = Set::from_iter_dedup(
                peer_keys
                    .iter()
                    .filter(|pk| **pk != receiver_pk)
                    .cloned(),
            );
            oracle.manager().track(1, latest_primary);
            context.sleep(Duration::from_millis(10)).await;

            // The gather call drains overlap-buffered peer shards. The evicted receiver should
            // still reach quorum without ever receiving the leader's direct shard.
            mailbox
                .gather(commitment, Round::new(Epoch::zero(), View::new(1)));

            select! {
                _ = block_sub => {},
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("block subscription must resolve after the gather call");
                },
            }

            context.sleep(DEFAULT_LINK.latency * 2).await;
            let block = mailbox.get(commitment).await;
            assert!(
                block.is_some(),
                "evicted node should reconstruct from buffered shards sent by remaining latest.primary peers"
            );
            assert_eq!(block.unwrap().commitment(), commitment);

            assert!(
                oracle.blocked().await.unwrap().is_empty(),
                "no peer should be blocked when overlapping shards are valid"
            );
        });
    }

    /// When peer gossip shards arrive before the leader's direct shard,
    /// the state may transition to Ready before the leader shard is
    /// processed. The late leader shard must still be accepted, verified,
    /// and broadcast so that slower peers can reach quorum.
    #[test_traced]
    fn test_late_leader_shard_accepted_after_quorum_transition() {
        let fixture = Fixture {
            num_primary_peers: 10,
            ..Default::default()
        };

        fixture.start(
            |config, context, oracle, mut peers, _, coding_config| async move {
                let inner = B::new(Sha256Digest::EMPTY, Height::new(1), 100);
                let coded_block = encode_block::<B, C, H>(inner.clone(), coding_config);
                let commitment = coded_block.commitment();
                let round = Round::new(Epoch::zero(), View::new(1));

                let leader_idx = 0usize;
                let victim_idx = 1usize;
                let leader = peers[leader_idx].public_key.clone();
                let victim = peers[victim_idx].public_key.clone();

                // Sever the link from leader to victim so the leader's
                // direct shard does not arrive initially.
                oracle
                    .remove_link(leader.clone(), victim.clone())
                    .await
                    .expect("remove_link should succeed");

                // Leader proposes. All peers except the victim get their
                // shard from the leader, verify it, and gossip it.
                peers[leader_idx]
                    .mailbox
                    .disperse(round, coded_block.clone());

                // Inform all non-leader peers of the commitment.
                for peer in peers[1..].iter_mut() {
                    peer.mailbox.gather(commitment, round);
                }

                // Wait for gossip to propagate. The victim should
                // reconstruct the block from gossiped peer shards,
                // transitioning to Ready without its own shard.
                context.sleep(config.link.latency * 4).await;

                let block_sub = peers[victim_idx].mailbox.subscribe(commitment);
                select! {
                    result = block_sub => {
                        let reconstructed = result.expect("block subscription should resolve");
                        assert_eq!(reconstructed.commitment(), commitment);
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("victim did not reconstruct block from gossip");
                    },
                }

                // The shard subscription should NOT have resolved yet
                // because the victim has not verified its own shard.
                let mut shard_sub = peers[victim_idx]
                    .mailbox
                    .subscribe_assigned_shard_verified(commitment);
                assert!(
                    matches!(shard_sub.try_recv(), Err(TryRecvError::Empty)),
                    "shard subscription must not resolve before own shard is verified"
                );

                // Now restore the link so the leader's shard arrives late.
                oracle
                    .add_link(leader.clone(), victim.clone(), DEFAULT_LINK)
                    .await
                    .expect("add_link should succeed");

                // Re-send the leader's shard manually via the leader's
                // network sender (the engine already dispersed it earlier,
                // but the link was down).
                let leader_shard = coded_block
                    .shard(peers[victim_idx].index.get() as u16)
                    .expect("missing victim shard");
                peers[leader_idx].sender.send(
                    Recipients::One(victim.clone()),
                    leader_shard.encode(),
                    true,
                );
                context.sleep(config.link.latency * 2).await;

                // The shard subscription should now resolve because the
                // late leader shard was accepted and verified.
                select! {
                    _ = shard_sub => {},
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("shard subscription did not resolve after late leader shard");
                    },
                }

                // No peer should be blocked.
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "no peer should be blocked in late leader shard test"
                );

                // After both reconstruction and assigned shard readiness,
                // additional gossip shards should be silently ignored.
                let extra_sender_idx = 2usize;
                let extra_shard = coded_block
                    .shard(peers[extra_sender_idx].index.get() as u16)
                    .expect("missing shard");
                peers[extra_sender_idx].sender.send(
                    Recipients::One(victim.clone()),
                    extra_shard.encode(),
                    true,
                );
                context.sleep(config.link.latency * 2).await;

                // The gossip shard should be silently dropped (not blocked).
                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked.is_empty(),
                    "gossip shard after full reconstruction should be silently ignored"
                );
            },
        );
    }
}
