//! Full runtime-agnostic multi-epoch validator orchestrator wiring Simplex, Marshal,
//! `glue::stateful`, 3-QMDB state-sync resolvers (muxed over one P2P channel), on-chain staking
//! epoch transitions, and the bounded non-blocking outbox.
//!
//! Works identically over `commonware_runtime::tokio` (production) and
//! `commonware_runtime::deterministic` (reproducible multi-validator simulations).

use crate::{
    Fork, Forks,
    consensus::{
        Committee, EvmApplication, PeerUpdates, SchemeBuilder,
        application::ValidatorUpdate,
        epoch::EpochChannel,
        incoming,
        provider::Applied,
        routing::{Live, Observer, Routes},
    },
    node::{Bootstrap, BuiltEvmNode, EvmConfig, NodeHandle, StateReader},
    state::{EvmDatabases, QmdbStateSnapshot},
    types::{
        AccountKey, AccountRecord, BlockLimits, EvmBlock, EvmError, StorageSlotValue,
        block::{BlockFormat, Coded, CodingCommitment, Whole},
        shard::ShardHash,
    },
};
use commonware_broadcast::buffered;
use commonware_codec::{FixedSize as _, MaxEncodeSize as _};
use commonware_coding::Scheme as _;
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    BoundedBlock as _, CertifiableAutomaton, Relay, Reporter, Viewable as _,
    simplex::{
        self, Plan,
        config::{Floor, ForwardPolicy, SkipPolicy},
        elector::{self, Elector, RoundRobin, RoundRobinElector},
        marshal::{
            self,
            ancestry::BlockProvider,
            coding::{
                Coding, Marshaled, MarshaledConfig, shards,
                types::{CodedBlock, Shard, coding_config_for_participants},
            },
            core::{Actor as MarshalActor, Buffer, CheckPayload, Mailbox as MarshalMailbox},
            resolver::p2p as marshal_resolver,
            standard::{Deferred, Standard},
        },
        scheme::Scheme as SimplexScheme,
        types::{Activity, Context as ConsensusContext, Vote},
    },
    types::{Epoch, Epocher as _, Height, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible as _,
    certificate::{Provider as _, Roster, ScopeCfg, UnboundedCodec, Verifier},
    keccak256,
};
use commonware_cryptography_keccak::Keccak256;
use commonware_evm_rules::{PolicyError, StakingPolicy};
use commonware_glue::stateful::{
    Application as _, Config as StatefulConfig, Mailbox as StatefulMailbox, PruneConfig,
    Stateful as StatefulActor, SyncPlan,
    db::{Publisher, SnapshotsOf, SyncEngineConfig, p2p as qmdb_resolver},
    probe::{self, Config as ProbeConfig, Probe},
};
use commonware_macros::select;
use commonware_p2p::{
    Blocker, Channel, Provider, Receiver, Sender,
    utils::{
        StaticProvider,
        mux::{Muxer, prefixed},
    },
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Supervisor, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext, archive::prunable, mmr, qmdb::current, translator::TwoCap,
};
use commonware_utils::{
    Array, NZDuration, NZU32, NZU64, NZUsize,
    channel::mpsc,
    ordered::{Map, Set},
    sync::Mutex,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

/// Standard P2P channel IDs used by a `commonware-evm` validator.
pub mod channels {
    /// Simplex vote messages (muxed per epoch internally).
    pub const VOTES: u64 = 0;
    /// Simplex certificate messages (muxed per epoch internally).
    pub const CERTIFICATES: u64 = 1;
    /// Simplex resolver messages (muxed per epoch internally).
    pub const RESOLVER: u64 = 2;
    /// Marshal backfill messages.
    pub const BACKFILL: u64 = 3;
    /// Reed-Solomon shards or whole blocks, as selected at genesis.
    pub const BROADCAST: u64 = 4;
    /// Muxed 3-QMDB state-sync resolver messages (`Accounts`=0, `Storage`=1, `Code`=2).
    pub const QMDB_SYNC: u64 = 5;
    /// Finalization probe messages for peer state-sync discovery.
    pub const PROBE: u64 = 6;
}

/// Default batch size for QMDB state-sync operation serving & fetching.
pub const DEFAULT_SYNC_BATCH_SIZE: NonZeroU64 = NZU64!(128);

/// P2P network channels, peer provider, and blocker supplied by the caller's P2P layer
/// (`commonware_p2p::authenticated` in production or `commonware_p2p::simulated` in tests).
pub struct ValidatorNetwork<NetS, NetR, P2pProvider: Provider, P2pBlocker, Peer = ()> {
    /// Simplex votes channel (`channels::VOTES`).
    pub votes: (NetS, NetR),
    /// Simplex certificates channel (`channels::CERTIFICATES`).
    pub certificates: (NetS, NetR),
    /// Simplex resolver channel (`channels::RESOLVER`).
    pub resolver: (NetS, NetR),
    /// Marshal backfill channel (`channels::BACKFILL`).
    pub backfill: (NetS, NetR),
    /// Block dissemination channel for shards or whole blocks.
    pub broadcast: (NetS, NetR),
    /// Muxed 3-QMDB state-sync channel (`channels::QMDB_SYNC`).
    pub qmdb_sync: (NetS, NetR),
    /// State-sync finalization probe channel (`channels::PROBE`).
    pub probe: (NetS, NetR),
    /// Peer provider (e.g. `authenticated::discovery::Oracle` or `simulated::Oracle::manager()`).
    pub peer_provider: P2pProvider,
    /// Peer blocker for misbehaving peers.
    pub blocker: P2pBlocker,
    /// Called before probing, on epoch entry and after finalized address edits.
    /// Use [`crate::lookup_peers`] or leave unset for externally managed peers.
    pub on_peers: Option<PeerUpdates<P2pProvider::Name, Peer>>,
}

impl<S, R, P: Provider, B, Peer> ValidatorNetwork<S, R, P, B, Peer> {
    /// Register each validator protocol on its assigned channel. The host
    /// chooses the transport, the per-channel quotas and how to track peers.
    pub fn register(
        mut register: impl FnMut(Channel) -> (S, R),
        peer_provider: P,
        blocker: B,
        on_peers: Option<PeerUpdates<P::Name, Peer>>,
    ) -> Self {
        Self {
            votes: register(channels::VOTES),
            certificates: register(channels::CERTIFICATES),
            resolver: register(channels::RESOLVER),
            backfill: register(channels::BACKFILL),
            broadcast: register(channels::BROADCAST),
            qmdb_sync: register(channels::QMDB_SYNC),
            probe: register(channels::PROBE),
            peer_provider,
            blocker,
            on_peers,
        }
    }
}

// Only leader selection may repeat. Votes and certificates always use the real epoch.
#[derive(Clone)]
pub(super) struct Schedule<T> {
    rounds: T,
    rotate_epoch: bool,
    pub(super) proposers: Vec<Participant>,
}

// Round robin chooses among proposers. Votes, shards and routes all use
// positions in the full committee, even when a proposer has no relay.
//
//   voting seats       0   1   2   3
//   proposer seats         0       1
//   proposers[1] ----------------> 3
pub(super) fn proposers<N: Array, P: StakingPolicy<N>>(
    peers: &Map<N, P::Peer>,
) -> Vec<Participant> {
    peers
        .values()
        .iter()
        .enumerate()
        .filter(|(_, peer)| P::is_proposer(peer))
        .map(|(i, _)| Participant::from_usize(i))
        .collect()
}

impl OrchestratorConfig {
    // View skips and stable-leader stalls must both wait past certification.
    fn recovery_timeout(&self) -> Duration {
        Duration::from_secs(5).max(
            self.certification_timeout
                .saturating_add(self.timeout_retry),
        )
    }

    pub(super) fn schedule<S: Roster, P: StakingPolicy<S::Name>>(
        &self,
        fork: &Fork,
        peers: &Map<S::Name, P::Peer>,
        scheme: &S,
    ) -> Result<Schedule<RoundRobin<Keccak256>>, EvmError> {
        if scheme.participants() != peers.keys() {
            return Err(EvmError::Config("voting roster mismatch".into()));
        }
        let proposers = proposers::<_, P>(peers);
        if proposers.is_empty() {
            return Err(EvmError::Config("no eligible proposers".into()));
        }

        // Keep term length and epoch rotation independent of the roster.
        let mut rounds = RoundRobin::<Keccak256>::default();
        if fork.term_length > 1 {
            rounds = rounds.with_term(
                TermLength::new(NZU32!(fork.term_length)),
                NZDuration!(self.recovery_timeout()),
                ViewDelta::new(self.optimistic_views),
            );
        }
        Ok(Schedule {
            rounds,
            rotate_epoch: fork.rotate_epoch_leader,
            proposers,
        })
    }
}

impl<S: Roster> elector::Config<S> for Schedule<RoundRobin<Keccak256>> {
    type Elector = Schedule<RoundRobinElector<S>>;

    fn build(self, participants: &Set<S::Name>) -> Self::Elector {
        let eligible = Set::from_iter_dedup(
            self.proposers
                .iter()
                .map(|&i| participants[usize::from(i)].clone()),
        );
        Schedule {
            rounds: self.rounds.build(&eligible),
            rotate_epoch: self.rotate_epoch,
            proposers: self.proposers,
        }
    }
}

impl<S: Roster> Elector<S> for Schedule<RoundRobinElector<S>> {
    type Mode = elector::Scheduled;

    fn terms(&self) -> elector::Terms {
        self.rounds.terms()
    }

    fn elect(&self, round: Round, _: ()) -> Participant {
        let round = if self.rotate_epoch {
            round
        } else {
            Round::new(Epoch::zero(), round.view())
        };
        self.proposers[usize::from(self.rounds.elect(round, ()))]
    }
}

/// Operational tuning knobs for [`start_validator`].
#[derive(Clone, Debug)]
pub struct OrchestratorConfig {
    /// Leader proposal timeout.
    pub leader_timeout: Duration,
    /// View certification timeout.
    pub certification_timeout: Duration,
    /// Timeout retry interval.
    pub timeout_retry: Duration,
    /// Backfill / resolver fetch timeout.
    pub fetch_timeout: Duration,
    /// Delay between backfill retries.
    pub fetch_retry_delay: Duration,
    /// Maximum number of views the leader may propose ahead within a stable term.
    pub optimistic_views: u64,
    /// View retention window in Simplex & Marshal.
    pub view_retention: u64,
    /// Mailbox capacity for internal actors.
    pub mailbox_size: NonZeroUsize,
    /// I/O buffer size in bytes for journals and archives.
    pub io_buffer_size: NonZeroUsize,
    /// Optional pruning configuration.
    pub prune_config: Option<PruneConfig>,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            timeout_retry: Duration::from_millis(500),
            fetch_timeout: Duration::from_secs(2),
            fetch_retry_delay: Duration::from_millis(100),
            optimistic_views: 2,
            view_retention: 32,
            mailbox_size: NZUsize!(256),
            io_buffer_size: NZUsize!(64 * 1024),
            prune_config: Some(PruneConfig {
                maintenance_interval: NZUsize!(16),
                // The latest finalization anchors an interior restart. Retain
                // a bounded suffix even on chains with long signing epochs.
                retained_marshal_blocks: 288,
                retained_qmdb_blocks: 64,
            }),
        }
    }
}

pub(super) const PENDING_ACKS: usize = 4;

// At 2 MiB per block a full block archive section holds 1 GiB.
// Use the same span for proofs and votes to limit file churn.
const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(512);

type CodedVariant<P> = Coding<EvmBlock<P, Coded>, ReedSolomon<ShardHash>, Keccak256, P>;
type WholeVariant<P> = Standard<EvmBlock<P, Whole>>;

/// Maximum payloads for the validator protocols, including their multiplexing
/// and resolver framing. Size them for the largest supported committee.
#[derive(Clone, Copy, Debug)]
pub struct NetworkLimits {
    vote: u32,
    consensus: u32,
    backfill: u32,
    broadcast: u32,
    sync: u32,
    probe: u32,
}

impl NetworkLimits {
    /// Validate the committee and block size before configuring any channels.
    pub fn new<SB: SchemeBuilder>(
        participants: u32,
        limits: BlockLimits,
    ) -> Result<Self, EvmError> {
        let count = participants as usize;
        let coded = count >= <Coded as BlockFormat<SB::Name>>::MIN_VALIDATORS;
        if count == 0 || (coded && !<Coded as BlockFormat<SB::Name>>::supports(count)) {
            return Err(EvmError::Config("unsupported committee size".into()));
        }

        // A vote carries one signature. Sizing its queue for a whole certificate
        // can leave too few slots for the leader's vote in a committee burst.
        let mut vote = Vote::<SB::Scheme, keccak256::Digest>::MAX_ENCODE_SIZE;
        let mut consensus = prefixed(simplex::max_payload_size::<SB::Scheme, keccak256::Digest>(
            participants,
        ));
        let mut blocks =
            marshal::max_payload_size::<WholeVariant<SB::Name>, SB::Scheme>(participants, &limits);
        let mut probe = probe::max_payload_size::<WholeVariant<SB::Name>, SB::Scheme>(participants);

        // The whole-block and coded variants carry different commitments.
        if coded {
            vote = vote.max(Vote::<SB::Scheme, CodingCommitment<SB::Name>>::MAX_ENCODE_SIZE);
            consensus = consensus.max(prefixed(simplex::max_payload_size::<
                SB::Scheme,
                CodingCommitment<SB::Name>,
            >(participants)));
            blocks = blocks.max(marshal::max_payload_size::<
                CodedVariant<SB::Name>,
                SB::Scheme,
            >(participants, &limits));
            probe = probe
                .max(probe::max_payload_size::<CodedVariant<SB::Name>, SB::Scheme>(participants));
        }

        // One mux carries all three databases, including full bytecode operations.
        let acc_op =
            current::unordered::fixed::Operation::<mmr::Family, AccountKey, AccountRecord>::SIZE;
        let stor_op = current::unordered::fixed::Operation::<
            mmr::Family,
            keccak256::Digest,
            StorageSlotValue,
        >::SIZE;
        let max_op = acc_op
            .max(stor_op)
            .max(crate::state::max_code_op_bytes().get());
        let sync = prefixed(qmdb_resolver::max_payload_size::<
            mmr::Family,
            keccak256::Digest,
        >(DEFAULT_SYNC_BATCH_SIZE, max_op));
        let fit = |value| {
            u32::try_from(value)
                .map_err(|_| EvmError::Config("validator payload exceeds network frame".into()))
        };
        let blocks = fit(blocks)?;
        Ok(Self {
            vote: fit(prefixed(vote))?,
            consensus: fit(consensus)?,
            backfill: blocks,
            broadcast: blocks,
            sync: fit(sync)?,
            probe: fit(probe)?,
        })
    }

    /// Size broadcasts for a committee whose size stays constant across all
    /// served epochs. Smaller committees can require wider shards.
    pub fn for_fixed_committee<SB: SchemeBuilder>(
        participants: u32,
        limits: BlockLimits,
    ) -> Result<Self, EvmError> {
        let mut sizes = Self::new::<SB>(participants, limits)?;
        if (participants as usize) < <Coded as BlockFormat<SB::Name>>::MIN_VALIDATORS {
            return Ok(sizes);
        }

        // Backfill carries the entire block. A broadcast carries one shard
        // of the coded block, its proof and the consensus commitment.
        type Block<N> = EvmBlock<N, Coded>;
        type Code = ReedSolomon<ShardHash>;
        let config =
            coding_config_for_participants(participants.try_into().expect("validated committee"));
        let application = Block::<SB::Name>::max_encode_size(&limits);
        let coded = CodedBlock::<Block<SB::Name>, Code, Keccak256>::max_encode_size(application);
        let shard = Code::max_shard_size(&config, coded);
        let broadcast = Shard::<Block<SB::Name>, Code, Keccak256>::max_encode_size(shard);
        sizes.broadcast = u32::try_from(broadcast).expect("validated broadcast bound");
        Ok(sizes)
    }

    /// Limit for the shared authenticated stream.
    pub fn max_message_size(self) -> u32 {
        self.consensus
            .max(self.backfill)
            .max(self.broadcast)
            .max(self.sync)
            .max(self.probe)
    }

    /// Limit for a single channel supplied by [ValidatorNetwork::register].
    pub const fn channel(self, id: Channel) -> u32 {
        match id {
            channels::VOTES => self.vote,
            channels::CERTIFICATES | channels::RESOLVER => self.consensus,
            channels::BACKFILL => self.backfill,
            channels::BROADCAST => self.broadcast,
            channels::QMDB_SYNC => self.sync,
            channels::PROBE => self.probe,
            _ => panic!("unknown validator channel"),
        }
    }
}

/// Largest message on a transport shared by all validator protocols.
pub fn max_p2p_message_size<SB: SchemeBuilder>(
    participants: u32,
    limits: BlockLimits,
) -> Result<u32, EvmError> {
    Ok(NetworkLimits::new::<SB>(participants, limits)?.max_message_size())
}

/// Starts a validator with whole-block broadcast.
#[allow(clippy::too_many_arguments)]
pub async fn start_validator<E, SB, Staking, S, NetS, NetR, P2pProvider, P2pBlocker>(
    context: E,
    config: &EvmConfig,
    scheme_builder: &SB,
    mut built: BuiltEvmNode<E, SB, Staking, S>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker, Staking::Peer>,
    orchestrator: OrchestratorConfig,
    strategy: S,
) -> Result<(NodeHandle<E, S>, Handle<()>), EvmError>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics + CryptoRng,
    SB: SchemeBuilder,
    SB::Scheme: UnboundedCodec,
    <SB::Scheme as Verifier>::Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<SB::Name>,
    S: Strategy,
    NetS: Sender<Name = SB::Name>,
    NetR: Receiver<Name = SB::Name>,
    P2pProvider: Provider<Name = SB::Name> + Clone,
    P2pBlocker: Blocker<Name = SB::Name> + Clone,
{
    let genesis = Digested::compute(built.application.genesis().await, &strategy).await;
    let (engine, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: scheme_builder.name(),
            mailbox_size: orchestrator.mailbox_size,
            deque_size: 32,
            priority: false,
            codec_config: built.limits,
            peer_provider: network.peer_provider.clone(),
            blocker: network.blocker.clone(),
            strategy: strategy.clone(),
        },
    );

    let adapter = context.child("deferred");
    run::<WholeVariant<SB::Name>, _, _, _, _, _, _, _, _, _, _, _>(
        context,
        config,
        scheme_builder,
        built,
        page_cache,
        network,
        orchestrator,
        strategy,
        genesis,
        move |channel, application, marshal, epocher| {
            engine.start(channel);
            (
                buffer,
                Deferred::new(adapter, application, marshal, epocher),
            )
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_coded<E, SB, Staking, S, NetS, NetR, P2pProvider, P2pBlocker>(
    context: E,
    config: &EvmConfig,
    scheme_builder: &SB,
    mut built: BuiltEvmNode<E, SB, Staking, S, Coded>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker, Staking::Peer>,
    orchestrator: OrchestratorConfig,
    strategy: S,
) -> Result<(NodeHandle<E, S>, Handle<()>), EvmError>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics + CryptoRng,
    SB: SchemeBuilder,
    SB::Scheme: UnboundedCodec,
    <SB::Scheme as Verifier>::Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<SB::Name>,
    S: Strategy,
    NetS: Sender<Name = SB::Name>,
    NetR: Receiver<Name = SB::Name>,
    P2pProvider: Provider<Name = SB::Name> + Clone,
    P2pBlocker: Blocker<Name = SB::Name> + Clone,
{
    // Genesis and each epoch floor use exactly the commitment that Simplex signs.
    let block = Digested::compute(built.application.genesis().await, &strategy).await;
    let count = u16::try_from(built.application.genesis.peers.validators.len())
        .expect("validated committee");
    let genesis =
        Arc::new(CodedBlock::encode(block, coding_config_for_participants(count), &strategy).await);

    // The host supplies the same channels and peer provider for both delivery formats.
    let verifier_provider = built.provider.clone();
    let (engine, shards) = shards::Engine::new(
        context.child("shards"),
        shards::Config {
            verifier_provider: verifier_provider.clone(),
            peer_provider: network.peer_provider.clone(),
            blocker: network.blocker.clone(),
            mailbox_size: orchestrator.mailbox_size,
            block_codec_config: built.limits,
            strategy: strategy.clone(),
            peer_buffer_size: NZUsize!(32),
            records: NZUsize!(32),
        },
    );

    let adapter = context.child("coded");
    run::<CodedVariant<SB::Name>, _, _, _, _, _, _, _, _, _, _, _>(
        context,
        config,
        scheme_builder,
        built,
        page_cache,
        network,
        orchestrator,
        strategy.clone(),
        genesis,
        move |channel, application, marshal, epocher| {
            engine.start(channel);
            let wrapped = Marshaled::new(
                adapter,
                MarshaledConfig {
                    application,
                    marshal,
                    shards: shards.clone(),
                    verifier_provider,
                    strategy,
                    epocher,
                },
            );
            (shards, wrapped)
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run<V, F, E, SB, Staking, S, NetS, NetR, P2pProvider, P2pBlocker, B, A>(
    context: E,
    config: &EvmConfig,
    scheme_builder: &SB,
    built: BuiltEvmNode<E, SB, Staking, S, F>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker, Staking::Peer>,
    orchestrator: OrchestratorConfig,
    strategy: S,
    genesis: V::Block,
    wrap: impl FnOnce(
        (NetS, NetR),
        incoming::Mailbox<
            StatefulMailbox<E, EvmApplication<E, SB::Scheme, Staking, S, F>>,
            EvmBlock<SB::Name, F>,
        >,
        MarshalMailbox<SB::Scheme, V>,
        Forks,
    ) -> (B, A),
) -> Result<(NodeHandle<E, S>, Handle<()>), EvmError>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics + CryptoRng,
    SB: SchemeBuilder,
    F: BlockFormat<SB::Name>,
    V: CheckPayload<
            SB::Scheme,
            ApplicationBlock = EvmBlock<SB::Name, F>,
            Commitment = F::Commitment,
        >,
    MarshalMailbox<SB::Scheme, V>: BlockProvider<Block = EvmBlock<SB::Name, F>>,
    B: Buffer<V, Name = SB::Name>,
    A: CertifiableAutomaton<
            Context = ConsensusContext<V::Commitment, SB::Name>,
            Digest = V::Commitment,
        > + Relay<Digest = V::Commitment, Name = SB::Name, Plan = Plan<SB::Name>>
        + Reporter<Activity = Activity<SB::Scheme, V::Commitment>>,
    SB::Scheme: UnboundedCodec + SimplexScheme<V::Commitment>,
    <SB::Scheme as Verifier>::Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<SB::Name>,
    S: Strategy,
    NetS: Sender<Name = SB::Name>,
    NetR: Receiver<Name = SB::Name>,
    P2pProvider: Provider<Name = SB::Name> + Clone,
    P2pBlocker: Blocker<Name = SB::Name> + Clone,
{
    let public_key = scheme_builder.name();
    let prefix = config.partition_prefix.clone();
    let io_buf = orchestrator.io_buffer_size;
    let mailbox_size = orchestrator.mailbox_size;

    let BuiltEvmNode {
        bootstrap,
        certificates,
        limits,
        mut application,
        db_config,
        provider,
        mempool,
        outbox_sender: _,
        outbox_handle: _,
        finalized_height,
        metrics: _,
    } = built;

    // Peer refreshes and epoch transitions share one ordered stream.
    let genesis_state = application.genesis.clone();
    let (updates, mut next_update) = mpsc::channel::<ValidatorUpdate<SB::Name, Staking::Peer>>(1);
    application.set_validator_updates(updates);
    application.leader_timeout = orchestrator.leader_timeout;
    let mut on_peers = network.on_peers;

    let genesis_commitment = V::commitment(&genesis);
    let genesis_hash = V::into_shared(genesis.clone()).inner().eth_hash();

    // Mux the single QMDB sync P2P channel into 3 subchannels (Accounts=0, Storage=1, Code=2).
    let (mux, mut mux_handle) = Muxer::new(
        context.child("qmdb_mux"),
        network.qmdb_sync.0,
        network.qmdb_sync.1,
    );
    mux.start();
    let qmdb_acc_net = mux_handle.register(0).await.expect("mux subchannel 0");
    let qmdb_stor_net = mux_handle.register(1).await.expect("mux subchannel 1");
    let qmdb_code_net = mux_handle.register(2).await.expect("mux subchannel 2");

    // Marshal backfill resolver.
    let resolver_cfg = marshal_resolver::Config {
        name: public_key.clone(),
        peer_provider: network.peer_provider.clone(),
        blocker: network.blocker.clone(),
        mailbox_size,
        fetch_timeout: NZDuration!(orchestrator.fetch_timeout),
        fetch_retry_delay: orchestrator.fetch_retry_delay,
        priority_requests: false,
        priority_responses: false,
    };
    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        resolver_cfg,
        network.backfill,
    );

    // Prunable Marshal archives.
    let finalizations_by_height = prunable::Archive::init(
        context.child("finalizations_by_height"),
        prunable::Config {
            translator: TwoCap,
            metadata_partition: format!("{prefix}-finalizations-metadata"),
            key_partition: format!("{prefix}-finalizations-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{prefix}-finalizations-value"),
            compression: None,
            codec_config: SB::Scheme::certificate_codec_config_unbounded(),
            items_per_section: ITEMS_PER_SECTION,
            key_write_buffer: io_buf,
            value_write_buffer: io_buf,
            replay_buffer: io_buf,
        },
    )
    .await
    .expect("initialize finalizations archive");

    let finalized_blocks = prunable::Archive::init(
        context.child("finalized_blocks"),
        prunable::Config {
            translator: TwoCap,
            metadata_partition: format!("{prefix}-blocks-metadata"),
            key_partition: format!("{prefix}-blocks-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{prefix}-blocks-value"),
            compression: None,
            codec_config: limits,
            items_per_section: ITEMS_PER_SECTION,
            key_write_buffer: io_buf,
            value_write_buffer: io_buf,
            replay_buffer: io_buf,
        },
    )
    .await
    .expect("initialize finalized blocks archive");

    // State-sync SyncPlan + Probe.
    let mut plan = SyncPlan::init(
        context.child("sync_plan"),
        format!("{prefix}-sync-plan"),
        SB::Scheme::certificate_codec_config_unbounded(),
    )
    .await;
    let should_state_sync = plan.should_sync(bootstrap.is_some());
    let anchor = bootstrap.filter(|_| should_state_sync);
    let mut minimum_epoch = Epoch::zero();
    if should_state_sync {
        let trusted = anchor
            .as_ref()
            .ok_or_else(|| EvmError::Config("resuming state sync requires trusted peers".into()))?;
        if let Some(floor) = plan.floor()
            && (floor.proposal.round.epoch() < trusted.epoch
                || provider.verifier(floor.proposal.round.epoch()).is_none())
        {
            return Err(EvmError::Config(
                "bootstrap does not cover the persisted sync floor".into(),
            ));
        }
        trusted.install(&mut on_peers)?;
        minimum_epoch = trusted.epoch;
    }

    let (probe, probe_mailbox) = Probe::new(ProbeConfig {
        context: context.child("probe"),
        provider: provider.clone(),
        strategy: strategy.clone(),
        mailbox_size,
        blocker: network.blocker.clone(),
        minimum_epoch,
        retry_timeout: NZDuration!(Duration::from_millis(100)),
    });
    probe.start(network.probe);

    // A closed subscription must not silently start a new chain.
    if should_state_sync && plan.floor().is_none() {
        let finalization = probe_mailbox
            .subscribe()
            .await
            .map_err(|_| EvmError::Closed)?;
        plan = plan.set_floor(finalization).await;
    }
    let sync_proof = plan.floor().cloned();
    let completed = plan.completed().unwrap_or_else(Height::zero);

    let epocher = config.forks.clone();

    // Marshal actor.
    let marshal_cfg = marshal::Config {
        provider: provider.clone(),
        epocher: epocher.clone(),
        start: plan.marshal_start(genesis),
        partition_prefix: format!("{prefix}-marshal"),
        mailbox_size,
        view_retention: ViewDelta::new(orchestrator.view_retention),
        prunable_items_per_section: ITEMS_PER_SECTION,
        page_cache: page_cache.clone(),
        replay_buffer: io_buf,
        key_write_buffer: io_buf,
        value_write_buffer: io_buf,
        block_codec_config: limits,
        max_repair: NZUsize!(16),
        max_pending_acks: NZUsize!(PENDING_ACKS),
        strategy: strategy.clone(),
    };
    let (marshal_actor, marshal_mailbox, floor) = MarshalActor::<_, V, _, _, _, _, _>::init(
        context.child("marshal"),
        finalizations_by_height,
        finalized_blocks,
        marshal_cfg,
    )
    .await;

    // Only startup fetches QMDB operations. Use the probe's voting roster
    // until handoff. Secondary peers can request state without serving it.
    let sources = StaticProvider::new(
        minimum_epoch.get(),
        anchor
            .as_ref()
            .map(|checkpoint| checkpoint.current.validators.keys().clone())
            .unwrap_or_default(),
    );
    let (snapshot_publisher, snapshot_subscriber) =
        Publisher::<SnapshotsOf<EvmDatabases<E, S>, E>>::new(&context.child("qmdb_pub"));
    let (acc_sub, stor_sub, code_sub) = snapshot_subscriber.members();

    let (acc_resolver_actor, acc_sync_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_resolver_accounts"),
        qmdb_resolver::Config {
            peer_provider: sources.clone(),
            blocker: network.blocker.clone(),
            operation_codec_config: (),
            mailbox_size,
            me: Some(public_key.clone()),
            fetch_timeout: NZDuration!(orchestrator.fetch_timeout),
            fetch_retry_delay: orchestrator.fetch_retry_delay,
            max_serve_ops: DEFAULT_SYNC_BATCH_SIZE,
            priority_requests: false,
            priority_responses: false,
        },
        acc_sub,
    );
    acc_resolver_actor.start(qmdb_acc_net);

    let (stor_resolver_actor, stor_sync_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_resolver_storage"),
        qmdb_resolver::Config {
            peer_provider: sources.clone(),
            blocker: network.blocker.clone(),
            operation_codec_config: (),
            mailbox_size,
            me: Some(public_key.clone()),
            fetch_timeout: NZDuration!(orchestrator.fetch_timeout),
            fetch_retry_delay: orchestrator.fetch_retry_delay,
            max_serve_ops: DEFAULT_SYNC_BATCH_SIZE,
            priority_requests: false,
            priority_responses: false,
        },
        stor_sub,
    );
    stor_resolver_actor.start(qmdb_stor_net);

    let (code_resolver_actor, code_sync_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_resolver_code"),
        qmdb_resolver::Config {
            peer_provider: sources,
            blocker: network.blocker.clone(),
            operation_codec_config: ((), ()),
            mailbox_size,
            me: Some(public_key),
            fetch_timeout: NZDuration!(orchestrator.fetch_timeout),
            fetch_retry_delay: orchestrator.fetch_retry_delay,
            max_serve_ops: DEFAULT_SYNC_BATCH_SIZE,
            priority_requests: false,
            priority_responses: false,
        },
        code_sub,
    );
    code_resolver_actor.start(qmdb_code_net);

    let incoming = Arc::clone(&application.incoming);
    let staking_for_driver = application.staking().clone();
    // Stateful actor bridging Marshal & 3-QMDB.
    let (stateful_actor, stateful_mailbox) = StatefulActor::new(
        context.child("stateful"),
        StatefulConfig {
            application,
            db_config,
            provider: (),
            marshal: (marshal_mailbox.clone(), floor),
            mailbox_size,
            plan,
            resolvers: (acc_sync_resolver, stor_sync_resolver, code_sync_resolver),
            snapshot_publisher,
            sync_config: SyncEngineConfig {
                fetch_batch_size: DEFAULT_SYNC_BATCH_SIZE,
                apply_batch_size: NZU64!(1024),
                max_outstanding_requests: NZUsize!(8),
            },
            prune_config: orchestrator.prune_config,
        },
    );

    let mailbox = incoming::Mailbox {
        inner: stateful_mailbox.clone(),
        incoming,
    };
    let (buffer, application) = wrap(
        network.broadcast,
        mailbox.clone(),
        marshal_mailbox.clone(),
        epocher.clone(),
    );

    marshal_actor.start(mailbox, buffer, resolver);
    probe_mailbox.attach(marshal_mailbox.clone());
    stateful_actor.start();

    let readers_slot = Arc::new(Mutex::new(None));
    let readers_slot_driver = Arc::clone(&readers_slot);

    let recovery_timeout = orchestrator.recovery_timeout();
    let scheme_builder = scheme_builder.clone();
    let blocker = network.blocker;
    let applied = finalized_height.clone();
    let admission_pool = mempool.inner.clone();
    let chain_id = config.chain_id;
    let routes = Live::default();
    let observer = Arc::downgrade(&routes);

    // A sync handoff can apply a finalized suffix before it releases
    // database subscribers. Acknowledge those edits while waiting.
    let consensus_handle = context
        .child("epoch_driver")
        .spawn(move |driver_ctx| async move {
            let mut databases = Box::pin(stateful_mailbox.subscribe_databases());
            let readers = loop {
                select! {
                    readers = &mut databases => break readers,
                    update = next_update.recv() => {
                        let Some(update) = update else { return };
                        let epoch = update.peers.epoch;
                        if provider.verifier(epoch).is_none() {
                            let keys = Committee::from_peers::<Staking>(
                                chain_id, epoch, &update.peers.current.validators,
                            );
                            let scheme = scheme_builder.verifier(&keys)
                                .expect("invalid voting keys during sync handoff");
                            provider.register(epoch, scheme);
                        }
                        let _ = update.ack.send(());
                    },
                }
            };

            // Recovery takes the later of sync completion and Marshal's anchor.
            // Finalized suffix blocks can already have advanced the database.
            let Some(progress) = marshal_mailbox.wait_for_floor().await else { return };
            let mut guard = applied.view.write().await;
            let height = progress.processed().map_or(completed, |p| p.anchor().max(completed))
                .max(Height::new(applied.get()));
            let mut current_epoch = epocher.containing(height.next()).expect("configured epoch").epoch();
            let (recovered, revision) = if height == Height::zero() {
                (Bootstrap {
                    epoch: current_epoch,
                    current: genesis_state.peers.clone(),
                    previous: Vec::new(),
                }, epocher.genesis().id())
            } else {
                let snapshot = QmdbStateSnapshot::new(readers.1.clone());
                let peers = match Bootstrap::from_snapshot(current_epoch, &staking_for_driver, &snapshot).await {
                    Ok(peers) => peers,
                    Err(PolicyError::Closed) => return,
                    Err(err) => panic!("failed to resolve validators at height {height}: {err}"),
                };
                let revision = match epocher.active(current_epoch.get(), &staking_for_driver, &snapshot).await {
                    Ok(id) => id,
                    Err(PolicyError::Closed) => return,
                    Err(err) => panic!("failed to read the active revision at height {height}: {err}"),
                };
                (peers, revision)
            };
            let mut fork = match epocher.resolve(current_epoch.get(), revision) {
                Ok(fork) => fork,
                Err(error) => {
                    *guard = None;
                    tracing::error!(%error, %height, "install the active revision before starting consensus");
                    return;
                }
            };

            // A recovered database can precede the first live finalization.
            // Without its header, keep admission closed until the next apply.
            if height.get() > applied.get() {
                *guard = None;
                if let Some(block) = marshal_mailbox.get_block(height).await {
                    let block = V::into_shared(block);
                    if block.inner().next_fork != revision {
                        tracing::error!(%height, %revision, "configured revisions disagree with the recovered parent");
                        return;
                    }
                    let header = &block.inner().header;
                    let base_fee = fork.base_fee.next(header);
                    admission_pool.set_base_fee(base_fee);
                    *guard = Some(Applied {
                        height: height.get(),
                        next_fork: revision,
                        base_fee,
                        digest: Some(block.digest()),
                        timestamp: header.timestamp,
                        genesis: None,
                    });
                }
                applied.advance(height.get());
            }
            drop(guard);

            // Lookup already tracks the checkpoint. Every overlapping ID
            // must still bind the same names and handshake keys.
            if let Some(trusted) = anchor.as_ref() {
                assert!(current_epoch >= trusted.epoch, "recovered below the trusted epoch");
                for (epoch, peers) in recovered.sets() {
                    if let Some((_, known)) = trusted.sets().find(|(e, _)| *e == epoch) {
                        staking_for_driver.validate_bootstrap(known, Some(peers))
                            .expect("trusted committee disagrees with the synced registry");
                    }
                }
            }

            // Restore old handshake credentials before the active voting scheme.
            if let Err(error) = recovered.install(&mut on_peers) {
                tracing::error!(%current_epoch, %error, "failed to install validator peers");
                return;
            }
            assert!(F::supports(recovered.current.validators.len()), "invalid recovered committee size");
            let mut routing = Routes {
                chain_id,
                genesis: genesis_hash,
                height: height.get(),
                epoch: current_epoch.get(),
                view: 1,
                leader: 0,
                validators: Vec::new(),
            };
            routing.install::<_, Staking>(height, &recovered.current.validators);
            for (epoch, peers) in recovered.sets().filter(|(epoch, _)| *epoch < current_epoch) {
                let keys = Committee::from_peers::<Staking>(chain_id, epoch, &peers.validators);
                let scheme = scheme_builder.verifier(&keys).expect("invalid recovered voting keys");
                provider.register(epoch, scheme);
            }
            let current_keys = Committee::from_peers::<Staking>(
                chain_id, current_epoch, &recovered.current.validators,
            );
            let mut current_scheme = scheme_builder.build(&current_keys)
                .expect("invalid voting keys for the recovered committee");
            let mut current_peers = recovered.current.validators;
            provider.activate(current_epoch, current_scheme.clone());
            *readers_slot_driver.lock() = Some(readers);

            // Only the first height of an epoch needs the previous boundary.
            // Interior syncs carry their own certified Simplex floor.
            let mut current_floor = if let Some(proof) = sync_proof.filter(|f| f.proposal.round.epoch() == current_epoch) {
                Floor::Finalized(proof)
            } else if current_epoch == Epoch::zero() {
                Floor::Genesis(genesis_commitment)
            } else {
                let previous = current_epoch.previous().expect("nonzero epoch");
                let boundary = epocher.last(previous).expect("configured epoch");
                if height > boundary && let Some(proof) = marshal_mailbox.get_finalization(height).await {
                    Floor::Finalized(proof)
                } else if let Some(block) = marshal_mailbox.get_block(boundary).await {
                    Floor::Genesis(V::commitment(&block))
                } else {
                    tracing::error!(%height, %boundary, "missing restart finalization and epoch boundary");
                    return;
                }
            };

            let mut votes = EpochChannel::start(driver_ctx.child("votes_mux"), network.votes);
            let mut certs = EpochChannel::start(driver_ctx.child("certs_mux"), network.certificates);
            let (res_mux, mut res_handle) = Muxer::new(
                driver_ctx.child("resolver_mux"),
                network.resolver.0,
                network.resolver.1,
            );
            res_mux.start();

            let mut active_engine: Option<Handle<()>> = None;

            loop {
                let epoch_id = current_epoch.get();
                let hint = |sender| {
                    if let Some(last) = epocher.last(current_epoch) {
                        marshal_mailbox.hint_finalized(last, NonEmptyVec::new(sender));
                    }
                };
                let votes_sub = votes.enter(current_epoch, hint).await.expect("register epoch votes");
                let certs_sub = certs.enter(current_epoch, hint).await.expect("register epoch certs");
                let res_sub = res_handle
                    .register(epoch_id)
                    .await
                    .expect("register epoch resolver");

                // Publish a roster and its first leader together. Use the same
                // schedule and ordered names as the engine, including on restart.
                let schedule = match orchestrator.schedule::<_, Staking>(&fork, &current_peers, &current_scheme) {
                    Ok(schedule) => schedule,
                    Err(error) => {
                        tracing::error!(%current_epoch, %error, "invalid proposer schedule");
                        return;
                    }
                };
                let elector = elector::Config::<SB::Scheme>::build(schedule.clone(), current_scheme.participants());
                let initial = match &current_floor {
                    Floor::Genesis(_) => View::new(1),
                    Floor::Finalized(proof) => proof.view().next(),
                };
                routing.epoch = epoch_id;
                routing.view = 1;
                routing.advance(current_epoch, initial, &elector);
                *routes.lock() = Some(routing);

                let simplex_cfg = simplex::Config {
                    scheme: current_scheme,
                    elector: schedule,
                    blocker: blocker.clone(),
                    automaton: application.clone(),
                    relay: application.clone(),
                    reporter: Observer {
                        elector,
                        application: application.clone(),
                        certificates: certificates.clone(),
                        routes: Arc::downgrade(&routes),
                    },
                    strategy: strategy.clone(),
                    partition: format!("{prefix}-simplex-e{epoch_id}"),
                    mailbox_size,
                    epoch: current_epoch,
                    floor: current_floor,
                    views_per_section: ITEMS_PER_SECTION,
                    replay_buffer: io_buf,
                    write_buffer: io_buf,
                    page_cache: page_cache.clone(),
                    leader_timeout: NZDuration!(orchestrator.leader_timeout),
                    certification_timeout: orchestrator.certification_timeout,
                    timeout_retry: NZDuration!(orchestrator.timeout_retry),
                    view_retention: ViewDelta::new(orchestrator.view_retention),
                    skip: SkipPolicy::Enabled {
                        timeout: recovery_timeout,
                        budget: simplex::SkipBudget::Participants,
                    },
                    fetch_timeout: NZDuration!(orchestrator.fetch_timeout),
                    fetch_retry_delay: orchestrator.fetch_retry_delay,
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                };

                let engine = simplex::Engine::new(
                    driver_ctx
                        .child("simplex")
                        .with_attribute("epoch", current_epoch),
                    simplex_cfg,
                );
                let handle = engine.start(votes_sub, certs_sub, res_sub);
                if let Some(old) = active_engine.replace(handle) {
                    old.abort();
                }

                let transition = loop {
                    let engine_ref = active_engine.as_mut().expect("active engine");
                    select! {
                        _ = engine_ref => return,
                        msg = next_update.recv() => {
                            let Some(update) = msg else { return; };
                            let epoch = update.peers.epoch;
                            if epoch >= current_epoch {
                                if let Err(error) = update.peers.install(&mut on_peers) {
                                    tracing::error!(%epoch, %error, "failed to update validator peers");
                                    return;
                                }
                                if epoch > current_epoch {
                                    assert_eq!(epoch, current_epoch.next(), "skipped validator epoch");
                                    break update;
                                }
                                routes.lock().as_mut().expect("active routes").install::<_, Staking>(
                                    update.height, &update.peers.current.validators,
                                );
                            }
                            let _ = update.ack.send(());
                        },
                        vote = votes.listen(current_epoch, hint) => {
                            if vote.is_none() { return; }
                        },
                        cert = certs.listen(current_epoch, hint) => {
                            if cert.is_none() { return; }
                        },
                    }
                };

                // An application digest alone omits the coding root and shard counts.
                let Some(boundary) = marshal_mailbox.get_block(transition.height).await else {
                    tracing::error!(height = %transition.height, "missing finalized epoch boundary");
                    return;
                };
                let next_epoch = current_epoch.next();
                fork = match epocher.resolve(next_epoch.get(), transition.next_fork) {
                    Ok(fork) => fork,
                    Err(error) => {
                        *routes.lock() = None;
                        tracing::error!(%error, %next_epoch, "install the active revision before entering the epoch");
                        return;
                    }
                };
                if !F::supports(transition.peers.current.validators.len()) {
                    tracing::error!(%next_epoch, "unsupported committee size for block delivery");
                    return;
                }
                routing = routes.lock().take().expect("active routes");
                routing.install::<_, Staking>(transition.height, &transition.peers.current.validators);
                let keys = Committee::from_peers::<Staking>(
                    chain_id, next_epoch, &transition.peers.current.validators,
                );
                let next_scheme = match scheme_builder.build(&keys) {
                    Ok(scheme) => scheme,
                    Err(error) => {
                        tracing::error!(%next_epoch, %error, "no voting scheme for next committee");
                        return;
                    }
                };
                provider.activate(next_epoch, next_scheme.clone());
                let _ = transition.ack.send(());

                current_epoch = next_epoch;
                current_scheme = next_scheme;
                current_peers = transition.peers.current.validators;
                current_floor = Floor::Genesis(V::commitment(&boundary));
            }
        });

    let mut node_handle = NodeHandle::new(
        mempool,
        finalized_height,
        StateReader::new(readers_slot, genesis_hash),
    );
    node_handle.routes = observer;
    Ok((node_handle, consensus_handle))
}
