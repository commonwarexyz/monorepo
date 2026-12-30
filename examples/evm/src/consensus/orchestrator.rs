//! Full runtime-agnostic multi-epoch validator orchestrator wiring Simplex, Marshal,
//! `glue::stateful`, 3-QMDB state-sync resolvers (muxed over one P2P channel), on-chain staking
//! epoch transitions, and the bounded non-blocking outbox.
//!
//! Works identically over `commonware_runtime::tokio` (production) and
//! `commonware_runtime::deterministic` (reproducible multi-validator simulations).

use crate::{
    consensus::{EvmApplication, SchemeBuilder, application::EpochTransition},
    node::{BuiltEvmNode, EvmConfig, NodeHandle, StateReader},
    state::{EvmDatabases, QmdbStateSnapshot},
    types::{
        AccountKey, AccountRecord, EvmBlock, StorageSlotValue,
        block::{BlockFormat, Coded, CodingCommitment, Whole},
    },
};
use commonware_broadcast::buffered;
use commonware_codec::FixedSize as _;
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        self, Plan,
        config::{Floor, ForwardPolicy, SkipPolicy},
        elector::{self, Elector, RoundRobin, RoundRobinElector},
        marshal::{
            self,
            ancestry::BlockProvider,
            coding::{
                Coding, Marshaled, MarshaledConfig, shards,
                types::{CodedBlock, coding_config_for_participants},
            },
            core::{Actor as MarshalActor, Buffer, CheckPayload, Mailbox as MarshalMailbox},
            resolver::p2p as marshal_resolver,
            standard::{Deferred, Standard},
        },
        scheme::Scheme as SimplexScheme,
        types::{Activity, Context as ConsensusContext},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, Participant, Round, TermLength, ViewDelta},
};
use commonware_cryptography::{
    Digested, blake3,
    certificate::{Provider as _, Roster, ScopeCfg, UnboundedCodec, Verifier},
};
use commonware_cryptography_blake3::Blake3;
use commonware_evm_rules::StakingPolicy;
use commonware_glue::stateful::{
    Application as _, Config as StatefulConfig, Mailbox as StatefulMailbox, PruneConfig,
    Stateful as StatefulActor, SyncPlan,
    db::{Publisher, SnapshotsOf, SyncEngineConfig, p2p as qmdb_resolver},
    probe::{self, Config as ProbeConfig, Probe},
};
use commonware_macros::select;
use commonware_p2p::{
    Blocker, Provider, Receiver, Sender, max_message_size,
    utils::mux::{Builder as _, Muxer, prefixed},
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Supervisor, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext, archive::prunable, mmr, qmdb::current, translator::TwoCap,
};
use commonware_utils::{
    NZDuration, NZU32, NZU64, NZUsize, channel::mpsc, sync::Mutex, vec::NonEmptyVec,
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
pub const DEFAULT_SYNC_BATCH_SIZE: NonZeroU64 = NZU64!(256);

/// The host maps stable names to the addresses and credentials for this epoch.
pub type EpochPeers<N> = Box<dyn FnMut(Epoch, &commonware_utils::ordered::Set<N>) + Send>;

/// P2P network channels, peer provider, and blocker supplied by the caller's P2P layer
/// (`commonware_p2p::authenticated` in production or `commonware_p2p::simulated` in tests).
pub struct ValidatorNetwork<NetS, NetR, P2pProvider: Provider, P2pBlocker> {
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
    /// Installs the host's peer sets before the first vote of each epoch.
    /// Bootstrap connections needed for state sync must already be available.
    pub on_epoch: Option<EpochPeers<P2pProvider::Name>>,
}

// Only leader selection may repeat. Votes and certificates always use the real epoch.
#[derive(Clone)]
struct Schedule<T> {
    rounds: T,
    rotate_epoch: bool,
}

impl<S: Roster> elector::Config<S> for Schedule<RoundRobin<Blake3>> {
    type Elector = Schedule<RoundRobinElector<S>>;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        Schedule {
            rounds: self.rounds.build(participants),
            rotate_epoch: self.rotate_epoch,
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
        self.rounds.elect(round, ())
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
    /// Include the epoch number in the leader rotation. A fixed-committee
    /// deployment can repeat the same term schedule across epoch boundaries.
    pub rotate_epoch_leader: bool,
    /// View retention window in Simplex & Marshal.
    pub view_retention: u64,
    /// Mailbox capacity for internal actors.
    pub mailbox_size: NonZeroUsize,
    /// I/O buffer size in bytes for journals and archives.
    pub io_buffer_size: NonZeroUsize,
    /// Whether this node should attempt peer state sync if starting empty.
    pub enable_state_sync: bool,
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
            rotate_epoch_leader: true,
            view_retention: 32,
            mailbox_size: NZUsize!(256),
            io_buffer_size: NZUsize!(64 * 1024),
            enable_state_sync: false,
            prune_config: Some(PruneConfig {
                maintenance_interval: NZUsize!(16),
                retained_marshal_blocks: crate::consensus::wots::EPOCH_LENGTH as usize + 32,
                retained_qmdb_blocks: 64,
            }),
        }
    }
}

type CodedVariant<P> = Coding<EvmBlock<P, Coded>, ReedSolomon<Blake3>, Blake3, P>;
type WholeVariant<P> = Standard<EvmBlock<P, Whole>>;

/// Computes the required P2P `max_message_size` in bytes for a `commonware-evm` cluster of
/// `participants` validators using consensus preset `SB`.
pub fn max_p2p_message_size<SB>(participants: u32) -> u32
where
    SB: SchemeBuilder,
{
    let acc_op =
        current::unordered::fixed::Operation::<mmr::Family, AccountKey, AccountRecord>::SIZE;
    let stor_op =
        current::unordered::fixed::Operation::<mmr::Family, blake3::Digest, StorageSlotValue>::SIZE;
    let code_op = crate::types::MAX_CODE_SIZE + 128;
    let max_op = acc_op.max(stor_op).max(code_op);
    let qmdb = qmdb_resolver::max_payload_size::<mmr::Family, blake3::Digest>(
        DEFAULT_SYNC_BATCH_SIZE,
        max_op,
    );
    let whole = max_message_size([
        prefixed(simplex::max_payload_size::<SB::Scheme, blake3::Digest>(
            participants,
        )),
        marshal::max_payload_size::<WholeVariant<SB::Name>, SB::Scheme>(participants, &()),
        probe::max_payload_size::<WholeVariant<SB::Name>, SB::Scheme>(participants),
        prefixed(qmdb),
    ]);
    if participants < 4 {
        return whole;
    }
    max_message_size([
        whole as usize,
        prefixed(simplex::max_payload_size::<
            SB::Scheme,
            CodingCommitment<SB::Name>,
        >(participants)),
        marshal::max_payload_size::<CodedVariant<SB::Name>, SB::Scheme>(participants, &()),
        probe::max_payload_size::<CodedVariant<SB::Name>, SB::Scheme>(participants),
    ])
}

/// Starts a validator with whole-block broadcast.
#[allow(clippy::too_many_arguments)]
pub async fn start_validator<E, SB, Staking, S, NetS, NetR, P2pProvider, P2pBlocker>(
    context: E,
    config: &EvmConfig<SB::Name>,
    scheme_builder: &SB,
    mut built: BuiltEvmNode<E, SB, Staking, S>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker>,
    orchestrator: OrchestratorConfig,
    strategy: S,
) -> (NodeHandle<E, S>, Handle<()>)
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
            codec_config: (),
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
    config: &EvmConfig<SB::Name>,
    scheme_builder: &SB,
    mut built: BuiltEvmNode<E, SB, Staking, S, Coded>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker>,
    orchestrator: OrchestratorConfig,
    strategy: S,
) -> (NodeHandle<E, S>, Handle<()>)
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
    let count = u16::try_from(config.initial_validators.len()).expect("validated committee");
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
            block_codec_config: (),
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
    config: &EvmConfig<SB::Name>,
    scheme_builder: &SB,
    built: BuiltEvmNode<E, SB, Staking, S, F>,
    page_cache: CacheRef,
    network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker>,
    orchestrator: OrchestratorConfig,
    strategy: S,
    genesis: V::Block,
    wrap: impl FnOnce(
        (NetS, NetR),
        StatefulMailbox<E, EvmApplication<E, SB::Scheme, Staking, S, F>>,
        MarshalMailbox<SB::Scheme, V>,
        FixedEpocher,
    ) -> (B, A),
) -> (NodeHandle<E, S>, Handle<()>)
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
    let initial_scheme = built
        .provider
        .verifier(Epoch::zero())
        .expect("genesis committee")
        .as_ref()
        .clone();
    let prefix = config.partition_prefix.clone();
    let io_buf = orchestrator.io_buffer_size;
    let mailbox_size = orchestrator.mailbox_size;

    let BuiltEvmNode {
        mut application,
        db_config,
        provider,
        mempool,
        outbox_sender: _,
        outbox_handle: _,
        finalized_height,
        metrics: _,
    } = built;

    // Wire epoch boundary notification channel from `Application::finalized()` to our epoch driver.
    let (boundary_tx, mut boundary_rx) = mpsc::channel::<EpochTransition<SB::Name>>(8);
    application.set_epoch_boundary_sender(boundary_tx);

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
            items_per_section: NZU64!(64),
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
            codec_config: (),
            items_per_section: NZU64!(64),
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
    let should_state_sync = plan.should_sync(orchestrator.enable_state_sync);

    let (probe, probe_mailbox) = Probe::new(ProbeConfig {
        context: context.child("probe"),
        provider: provider.clone(),
        strategy: strategy.clone(),
        mailbox_size,
        blocker: network.blocker.clone(),
        minimum_epoch: Epoch::zero(),
        retry_timeout: NZDuration!(Duration::from_millis(100)),
    });
    probe.start(network.probe);

    if should_state_sync
        && plan.floor().is_none()
        && let Ok(finalization) = probe_mailbox.subscribe().await
    {
        plan = plan.set_floor(finalization).await;
    }

    let epoch_len = NonZeroU64::new(config.blocks_per_epoch).unwrap_or(NZU64!(u64::MAX));
    let epocher = FixedEpocher::new(epoch_len);

    // Marshal actor.
    let marshal_cfg = marshal::Config {
        provider: provider.clone(),
        epocher: epocher.clone(),
        start: plan.marshal_start(genesis),
        partition_prefix: format!("{prefix}-marshal"),
        mailbox_size,
        view_retention: ViewDelta::new(orchestrator.view_retention),
        prunable_items_per_section: NZU64!(64),
        page_cache: page_cache.clone(),
        replay_buffer: io_buf,
        key_write_buffer: io_buf,
        value_write_buffer: io_buf,
        block_codec_config: (),
        max_repair: NZUsize!(16),
        max_pending_acks: NZUsize!(4),
        strategy: strategy.clone(),
    };
    let (marshal_actor, marshal_mailbox, floor) = MarshalActor::<_, V, _, _, _, _, _>::init(
        context.child("marshal"),
        finalizations_by_height,
        finalized_blocks,
        marshal_cfg,
    )
    .await;

    // 3-QMDB snapshot publisher + 3 state-sync resolver actors.
    let (snapshot_publisher, snapshot_subscriber) =
        Publisher::<SnapshotsOf<EvmDatabases<E, S>, E>>::new(&context.child("qmdb_pub"));
    let (acc_sub, stor_sub, code_sub) = snapshot_subscriber.members();

    let (acc_resolver_actor, acc_sync_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_resolver_accounts"),
        qmdb_resolver::Config {
            peer_provider: network.peer_provider.clone(),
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
            peer_provider: network.peer_provider.clone(),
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
            peer_provider: network.peer_provider,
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
            strategy: strategy.clone(),
        },
    );

    let (buffer, application) = wrap(
        network.broadcast,
        stateful_mailbox.clone(),
        marshal_mailbox.clone(),
        epocher.clone(),
    );

    marshal_actor.start(stateful_mailbox.clone(), buffer, resolver);
    probe_mailbox.attach(marshal_mailbox.clone());
    stateful_actor.start();

    let readers_slot = Arc::new(Mutex::new(None));
    let readers_slot_driver = Arc::clone(&readers_slot);

    // View skips and stable-leader stalls must both wait past certification.
    let recovery_timeout = Duration::from_secs(5).max(
        orchestrator
            .certification_timeout
            .saturating_add(orchestrator.timeout_retry),
    );
    let term = u32::try_from(config.term_length.max(1)).unwrap_or(1);
    let scheme_builder = scheme_builder.clone();
    let blocker = network.blocker;
    let mut on_epoch = network.on_epoch;

    // A restart needs the previous boundary in Marshal and the active
    // committee in the matching QMDB snapshot.
    let consensus_handle = context
        .child("epoch_driver")
        .spawn(move |driver_ctx| async move {
            // Wait for Stateful to finish durable recovery / state sync before reading durable
            // Marshal progress and QMDB committee state.
            let readers = stateful_mailbox.subscribe_databases().await;
            *readers_slot_driver.lock() = Some(readers.clone());

            let (mut current_epoch, mut current_scheme, mut current_floor) = {
                let processed = marshal_mailbox.get_processed().await;
                let next_height = processed.map_or(Height::zero(), |p| p.height().next());
                let startup_epoch = epocher
                    .containing(next_height)
                    .map_or(Epoch::zero(), |info| info.epoch());
                if startup_epoch > Epoch::zero() {
                    let prev_epoch = startup_epoch.previous().expect("startup_epoch > 0");
                    let boundary_height = epocher
                        .last(prev_epoch)
                        .expect("epocher covers previous epoch");
                    let Some(boundary_block) = marshal_mailbox.get_block(boundary_height).await
                    else {
                        tracing::error!(
                            epoch = startup_epoch.get(),
                            %boundary_height,
                            "durable epoch boundary block missing from marshal on restart"
                        );
                        return;
                    };
                    let snapshot = QmdbStateSnapshot::new(readers.1.clone());
                    let committee = match staking_for_driver
                        .resolve_committee(startup_epoch.get(), &snapshot)
                        .await
                    {
                        Ok(set) => set,
                        Err(err) => {
                            tracing::error!(
                                epoch = startup_epoch.get(),
                                ?err,
                                "failed to resolve startup committee from durable QMDB"
                            );
                            return;
                        }
                    };
                    let scheme = scheme_builder.build(startup_epoch, committee)
                        .expect("missing voting keys for the recovered committee");
                    provider.register(startup_epoch, scheme.clone());
                    (
                        startup_epoch,
                        scheme,
                        Floor::Genesis(V::commitment(&boundary_block)),
                    )
                } else {
                    (
                        Epoch::zero(),
                        initial_scheme,
                        Floor::Genesis(genesis_commitment),
                    )
                }
            };

            let (votes_mux, mut votes_handle, mut vote_backup) = Muxer::builder(
                driver_ctx.child("votes_mux"),
                network.votes.0,
                network.votes.1,
            )
            .with_backup()
            .build();
            votes_mux.start();

            let (certs_mux, mut certs_handle, mut cert_backup) = Muxer::builder(
                driver_ctx.child("certs_mux"),
                network.certificates.0,
                network.certificates.1,
            )
            .with_backup()
            .build();
            certs_mux.start();

            let (res_mux, mut res_handle) = Muxer::new(
                driver_ctx.child("resolver_mux"),
                network.resolver.0,
                network.resolver.1,
            );
            res_mux.start();

            let make_elector = || {
                if term > 1 {
                    RoundRobin::<Blake3>::default().with_term(
                        TermLength::new(std::num::NonZeroU32::new(term).unwrap_or(NZU32!(1))),
                        NZDuration!(recovery_timeout),
                        ViewDelta::new(orchestrator.optimistic_views),
                    )
                } else {
                    RoundRobin::<Blake3>::default()
                }
            };

            let mut active_engine: Option<Handle<()>> = None;

            loop {
                // Register the host's credentials before Simplex starts sending.
                if let Some(track) = &mut on_epoch {
                    track(current_epoch, current_scheme.participants());
                }

                let epoch_id = current_epoch.get();
                let votes_sub = votes_handle
                    .register(epoch_id)
                    .await
                    .expect("register epoch votes");
                let certs_sub = certs_handle
                    .register(epoch_id)
                    .await
                    .expect("register epoch certs");
                let res_sub = res_handle
                    .register(epoch_id)
                    .await
                    .expect("register epoch resolver");

                let simplex_cfg = simplex::Config {
                    scheme: current_scheme,
                    elector: Schedule { rounds: make_elector(), rotate_epoch: orchestrator.rotate_epoch_leader },
                    blocker: blocker.clone(),
                    automaton: application.clone(),
                    relay: application.clone(),
                    reporter: application.clone(),
                    strategy: strategy.clone(),
                    partition: format!("{prefix}-simplex-e{epoch_id}"),
                    mailbox_size,
                    epoch: current_epoch,
                    floor: current_floor,
                    views_per_section: NZU64!(64),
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

                let last_height = epocher.last(current_epoch);
                let transition = loop {
                    let engine_ref = active_engine.as_mut().expect("active engine");
                    select! {
                        _ = engine_ref => return,
                        msg = boundary_rx.recv() => {
                            let Some(t) = msg else { return; };
                            if t.closed_epoch == current_epoch {
                                break t;
                            }
                            let _ = t.ack.send(());
                        },
                        vote = vote_backup.recv() => {
                            if let Some((other_epoch, (sender, _))) = vote
                                && other_epoch > epoch_id
                                && let Some(last) = last_height
                            {
                                marshal_mailbox.hint_finalized(last, NonEmptyVec::new(sender));
                            }
                        },
                        cert = cert_backup.recv() => {
                            if let Some((other_epoch, (sender, _))) = cert
                                && other_epoch > epoch_id
                                && let Some(last) = last_height
                            {
                                marshal_mailbox.hint_finalized(last, NonEmptyVec::new(sender));
                            }
                        },
                    }
                };

                // An application digest alone omits the coding root and shard counts.
                let Some(boundary) = marshal_mailbox.get_block(transition.height).await else {
                    tracing::error!(height = %transition.height, "missing finalized epoch boundary");
                    return;
                };
                let next_epoch = current_epoch.next();
                if !F::supports(transition.next_committee.len()) {
                    tracing::error!(%next_epoch, "unsupported committee size for block delivery");
                    return;
                }
                let next_scheme = match scheme_builder.build(next_epoch, transition.next_committee) {
                    Ok(scheme) => scheme,
                    Err(error) => {
                        tracing::error!(%next_epoch, %error, "no voting scheme for next committee");
                        return;
                    }
                };
                provider.register(next_epoch, next_scheme.clone());
                let _ = transition.ack.send(());

                current_epoch = next_epoch;
                current_scheme = next_scheme;
                current_floor = Floor::Genesis(V::commitment(&boundary));
            }
        });

    let node_handle = NodeHandle::new(
        mempool,
        finalized_height,
        StateReader::new(readers_slot, genesis_hash),
    );
    (node_handle, consensus_handle)
}
