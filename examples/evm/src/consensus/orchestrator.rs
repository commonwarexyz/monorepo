//! Full runtime-agnostic multi-epoch validator orchestrator wiring Simplex, Marshal,
//! `glue::stateful`, 3-QMDB state-sync resolvers (muxed over one P2P channel), on-chain staking
//! epoch transitions, and the bounded non-blocking outbox.
//!
//! Works identically over `commonware_runtime::tokio` (production) and
//! `commonware_runtime::deterministic` (reproducible multi-validator simulations).

use crate::{
    consensus::{SchemeBuilder, application::EpochTransition},
    node::{BuiltEvmNode, EvmConfig, NodeHandle, StateReader},
    state::{EvmDatabases, QmdbStateSnapshot},
    types::{AccountKey, AccountRecord, EvmBlock, StorageSlotValue},
};
use commonware_broadcast::buffered;
use commonware_codec::FixedSize as _;
use commonware_consensus::{
    simplex::{
        self,
        config::{Floor, ForwardPolicy, SkipPolicy},
        elector::RoundRobin,
        marshal::{
            self,
            core::Actor as MarshalActor,
            resolver::p2p as marshal_resolver,
            standard::{Deferred, Standard},
        },
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, TermLength, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible as _, blake3,
    certificate::{ScopeCfg, UnboundedCodec, Verifier},
};
use commonware_evm_rules::StakingPolicy;
use commonware_glue::stateful::{
    Application as _, Config as StatefulConfig, PruneConfig, Stateful as StatefulActor, SyncPlan,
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
    /// Buffered block broadcast messages.
    pub const BROADCAST: u64 = 4;
    /// Muxed 3-QMDB state-sync resolver messages (`Accounts`=0, `Storage`=1, `Code`=2).
    pub const QMDB_SYNC: u64 = 5;
    /// Finalization probe messages for peer state-sync discovery.
    pub const PROBE: u64 = 6;
}

/// Default batch size for QMDB state-sync operation serving & fetching.
pub const DEFAULT_SYNC_BATCH_SIZE: NonZeroU64 = NZU64!(256);

/// P2P network channels, peer provider, and blocker supplied by the caller's P2P layer
/// (`commonware_p2p::authenticated` in production or `commonware_p2p::simulated` in tests).
pub struct ValidatorNetwork<P, NetS, NetR, P2pProvider, P2pBlocker> {
    /// Simplex votes channel (`channels::VOTES`).
    pub votes: (NetS, NetR),
    /// Simplex certificates channel (`channels::CERTIFICATES`).
    pub certificates: (NetS, NetR),
    /// Simplex resolver channel (`channels::RESOLVER`).
    pub resolver: (NetS, NetR),
    /// Marshal backfill channel (`channels::BACKFILL`).
    pub backfill: (NetS, NetR),
    /// Buffered block broadcast channel (`channels::BROADCAST`).
    pub broadcast: (NetS, NetR),
    /// Muxed 3-QMDB state-sync channel (`channels::QMDB_SYNC`).
    pub qmdb_sync: (NetS, NetR),
    /// State-sync finalization probe channel (`channels::PROBE`).
    pub probe: (NetS, NetR),
    /// Peer provider (e.g. `authenticated::discovery::Oracle` or `simulated::Oracle::manager()`).
    pub peer_provider: P2pProvider,
    /// Peer blocker for misbehaving peers.
    pub blocker: P2pBlocker,
    /// Phantom marker tying the validator public key type.
    pub _marker: std::marker::PhantomData<P>,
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
            view_retention: 32,
            mailbox_size: NZUsize!(256),
            io_buffer_size: NZUsize!(64 * 1024),
            enable_state_sync: false,
            prune_config: Some(PruneConfig {
                maintenance_interval: NZUsize!(16),
                retained_marshal_blocks: 128,
                retained_qmdb_blocks: 64,
            }),
        }
    }
}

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
    max_message_size([
        prefixed(simplex::max_payload_size::<SB::Scheme, blake3::Digest>(
            participants,
        )),
        marshal::max_payload_size::<Standard<EvmBlock<SB::PublicKey, blake3::Digest>>, SB::Scheme>(
            participants,
            &(),
        ),
        probe::max_payload_size::<Standard<EvmBlock<SB::PublicKey, blake3::Digest>>, SB::Scheme>(
            participants,
        ),
        prefixed(qmdb),
    ])
}

/// Starts the complete multi-epoch validator stack (3-QMDB `Stateful`, `Marshal`,
/// `BufferedBroadcast`, `Muxer` + 3× `qmdb_resolver::Actor`, `Probe`, and the epoch-transitioning
/// `Simplex` driver) and returns the external [`NodeHandle`] alongside the top-level consensus
/// driver task [`Handle`].
#[allow(clippy::too_many_arguments)]
pub async fn start_validator<E, SB, Staking, S, NetS, NetR, P2pProvider, P2pBlocker>(
    context: E,
    config: &EvmConfig<SB::PublicKey>,
    scheme_builder: &SB,
    built: BuiltEvmNode<E, SB, Staking, S>,
    page_cache: CacheRef,
    network: ValidatorNetwork<SB::PublicKey, NetS, NetR, P2pProvider, P2pBlocker>,
    orchestrator: OrchestratorConfig,
    strategy: S,
) -> (NodeHandle<E, S>, Handle<()>)
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics + CryptoRng,
    SB: SchemeBuilder,
    SB::Scheme: UnboundedCodec,
    <SB::Scheme as Verifier>::Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>,
    Staking: StakingPolicy<SB::PublicKey>,
    S: Strategy,
    NetS: Sender<Name = SB::PublicKey>,
    NetR: Receiver<Name = SB::PublicKey>,
    P2pProvider: Provider<Name = SB::PublicKey> + Clone,
    P2pBlocker: Blocker<Name = SB::PublicKey> + Clone,
{
    let public_key = scheme_builder.public_key();
    let initial_scheme = scheme_builder.build(config.initial_validators.clone());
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
    let (boundary_tx, mut boundary_rx) = mpsc::channel::<EpochTransition<SB::PublicKey>>(8);
    application.set_epoch_boundary_sender(boundary_tx);

    // Construct canonical genesis block once for Marshal & Simplex floor.
    let genesis_block = application.genesis().await;
    let genesis_hash = genesis_block.eth_hash();
    let genesis_digest = genesis_block.digest();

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

    // Buffered broadcast engine.
    let broadcast_cfg = buffered::Config {
        name: public_key.clone(),
        mailbox_size,
        deque_size: 32,
        priority: false,
        codec_config: (),
        peer_provider: network.peer_provider.clone(),
        blocker: network.blocker.clone(),
        strategy: strategy.clone(),
    };
    let (broadcast_engine, buffer) =
        buffered::Engine::new(context.child("broadcast"), broadcast_cfg);
    broadcast_engine.start(network.broadcast);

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
    let digested_genesis = Digested::precomputed(genesis_block, genesis_digest);
    let marshal_cfg = marshal::Config {
        provider: provider.clone(),
        epocher: epocher.clone(),
        start: plan.marshal_start(digested_genesis),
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
    let (marshal_actor, marshal_mailbox, floor) =
        MarshalActor::<_, Standard<EvmBlock<SB::PublicKey, blake3::Digest>>, _, _, _, _, _>::init(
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

    let deferred = Deferred::new(
        context.child("deferred"),
        stateful_mailbox.clone(),
        marshal_mailbox.clone(),
        epocher.clone(),
    );

    marshal_actor.start(stateful_mailbox.clone(), buffer, resolver);
    probe_mailbox.attach(marshal_mailbox.clone());
    stateful_actor.start();

    let readers_slot = Arc::new(Mutex::new(None));
    let readers_slot_driver = Arc::clone(&readers_slot);

    let term = u32::try_from(config.term_length.max(1)).unwrap_or(1);
    let scheme_builder = scheme_builder.clone();
    let blocker = network.blocker;

    // Multi-epoch Simplex driver: restores the durable startup epoch, committee, and boundary
    // floor from Marshal + 3-QMDB before opening Simplex (so coordinated restarts after any
    // epoch boundary resume cleanly), muxes votes/certificates/resolver by epoch ID, handles
    // live epoch-boundary transitions, and forwards higher-epoch hints to Marshal.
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
                    let scheme = scheme_builder.build(committee);
                    provider.register(startup_epoch, scheme.clone());
                    (
                        startup_epoch,
                        scheme,
                        Floor::Genesis(boundary_block.digest()),
                    )
                } else {
                    (
                        Epoch::zero(),
                        initial_scheme,
                        Floor::Genesis(genesis_digest),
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
                    RoundRobin::<blake3::Blake3>::default().with_term(
                        TermLength::new(std::num::NonZeroU32::new(term).unwrap_or(NZU32!(1))),
                        NZDuration!(Duration::from_secs(5)),
                        ViewDelta::new(2),
                    )
                } else {
                    RoundRobin::<blake3::Blake3>::default()
                }
            };

            let mut active_engine: Option<Handle<()>> = None;

            loop {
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
                    elector: make_elector(),
                    blocker: blocker.clone(),
                    automaton: deferred.clone(),
                    relay: deferred.clone(),
                    reporter: deferred.clone(),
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
                        timeout: Duration::from_secs(5),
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

                let next_epoch = current_epoch.next();
                let next_scheme = scheme_builder.build(transition.next_committee);
                provider.register(next_epoch, next_scheme.clone());
                let _ = transition.ack.send(());

                current_epoch = next_epoch;
                current_scheme = next_scheme;
                current_floor = Floor::Genesis(transition.boundary_digest);
            }
        });

    let node_handle = NodeHandle::new(
        mempool,
        finalized_height,
        StateReader::new(readers_slot, genesis_hash),
    );
    (node_handle, consensus_handle)
}
