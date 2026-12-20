//! Construction of one engine: channels, dissemination, archives, marshal, the
//! stateful actor, QMDB, and the Simplex engine.
//!
//! An engine is spawned as a single supervised task. Every actor it starts is a
//! descendant of that task, so aborting the task crashes the whole node at
//! once, and rebuilding it on the same storage partitions is a restart.
//!
//! The marshal variant selects dissemination, the marshal actor's block type,
//! and the wrapper Simplex drives; the stateful actor's mailbox is erased
//! before it reaches that wrapper, so everything above the stateful actor is
//! monomorphized once per variant rather than once per backend.
//!
//! An engine may request peer state sync at startup. The startup plan decides
//! whether that request is honoured: a fresh node discovers a finalized floor
//! through its probe and syncs from it, an interrupted sync resumes from its
//! persisted floor, and a node whose sync completed ignores the request and
//! recovers through marshal instead. Every engine serves floors to probing
//! peers once its marshal is attached.

use super::{
    Ctx, Digest, EPOCH_LENGTH, IO_BUFFER_SIZE, MAILBOX_SIZE, PAGE_CACHE_SIZE, PAGE_SIZE, PublicKey,
    Scheme,
    app::Block,
    backend::{Backend, Databases, Runtime},
    invariants::{EngineObservations, ObservingReporter, Startup},
    marshal::{ErasedApplication, ErasedReporter, Marshal},
    yielding_sync::{self, YieldingSyncContext},
};
use commonware_codec::FixedSize as _;
use commonware_consensus::{
    Handoff,
    simplex::{
        self,
        config::{ForwardPolicy, SkipPolicy},
        elector,
        elector::RoundRobin,
        marshal::{
            self,
            ancestry::BlockProvider,
            core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
            resolver::p2p as marshal_resolver,
        },
    },
    types::{Epoch, FixedEpocher, TermLength, ViewDelta},
};
use commonware_cryptography::{Sha256, certificate::ConstantProvider};
use commonware_glue::stateful::{
    Application, Config as StatefulConfig, PruneConfig, Stateful as StatefulActor, SyncPlan,
    db::{Publisher, SyncEngineConfig, p2p as qmdb_resolver},
    probe::{Config as ProbeConfig, Probe},
};
use commonware_p2p::{
    Receiver as ReceiverTrait, Sender as SenderTrait,
    simulated::{Oracle, Sender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Handle, Quota, Spawner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{archive::prunable, mmr, translator::TwoCap};
use commonware_utils::{FuzzRng, NZDuration, NZU32, NZU64, NZUsize, NonZeroDuration};
use rand::RngExt as _;
use std::{fmt, num::NonZeroU64, time::Duration};

/// Per-peer rate whose burst also sizes every simulated channel's receiver capacity.
pub(crate) const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

/// Channel ids. Each identity registers all seven; the compromised identity's
/// are split before they reach an engine.
pub(super) const CHANNEL_VOTE: u64 = 0;
pub(super) const CHANNEL_CERTIFICATE: u64 = 1;
pub(super) const CHANNEL_SIMPLEX_RESOLVER: u64 = 2;
pub(super) const CHANNEL_BACKFILL: u64 = 3;
pub(super) const CHANNEL_BROADCAST: u64 = 4;
pub(super) const CHANNEL_DATABASE: u64 = 5;
pub(super) const CHANNEL_PROBE: u64 = 6;

pub(super) const LEADER_TIMEOUT: Duration = Duration::from_millis(250);
pub(super) const CERTIFICATION_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const TIMEOUT_RETRY: Duration = Duration::from_millis(250);
pub(super) const FETCH_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const SKIP_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const RESOLVER_TIMEOUT: Duration = Duration::from_millis(500);
const RESOLVER_RETRY: Duration = Duration::from_millis(100);
pub(super) const PROBE_RETRY: Duration = Duration::from_millis(500);
const VIEW_RETENTION: ViewDelta = ViewDelta::new(10);
const VIEWS_PER_SECTION: NonZeroU64 = NZU64!(16);

/// Finalized blocks marshal may hold unacknowledged. Pruning retains this
/// many blocks plus one behind the newest finalized height before any
/// configured retention.
pub(super) const MAX_PENDING_ACKS: std::num::NonZeroUsize = NZUsize!(2);

/// How long a stable leader may stall before its term is abandoned.
pub(super) const TERM_STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// Items per archive section.
const SECTION_ITEMS: NonZeroU64 = NZU64!(10);

/// Operations the database resolver serves per request.
const MAX_SERVE_OPS: NonZeroU64 = NZU64!(16);

/// Mixed into every byte of the stream the pipeline configuration is drawn
/// from, so the pipeline stream, the runtime's seed, and other tagged streams
/// do not read the same bytes alike.
pub(super) const PIPELINE_TAG: u8 = 0x5c;

/// The handoff decisions a cluster run may sample for `Application::prepare`.
pub(super) const HANDOFF_DECISIONS: [Handoff<()>; 3] =
    [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

/// Extra optimistic lookahead sampled beyond `term_length` to exercise
/// consensus capping while staying inside the coding shard engine's record
/// window (`2 * (max(1, optimistic_views) + 2)`).
pub(super) const LOOKAHEAD_OVERHANG: u64 = 2;

/// Draws of [`BRANCH_KEY_DRAWS`] that arm the branch key: three in four.
const BRANCH_KEY_ARMED: u8 = 3;

/// Outcomes of the branch-key draw.
const BRANCH_KEY_DRAWS: u8 = 4;

/// Per-run settings shared by every correct node, drawn from one tagged
/// stream: the early handoff decision returned by `Application::prepare` and
/// the optimistic intra-term lookahead configured on the elector (P1), and
/// whether the workload writes the branch key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Early handoff decision returned by `Application::prepare`.
    pub handoff: Handoff<()>,
    /// Optimistic intra-term lookahead. Always zero for single-view terms.
    pub optimistic_views: ViewDelta,
    /// Whether every block's execution also records a tag of the block's
    /// parent and view, so two siblings at one height leave different
    /// database states. Without it, siblings on the same parent leave the
    /// same state, the case `Stateful`'s ancestry check alone guards.
    pub branch_key: bool,
}

impl PipelineConfig {
    /// Draws a deterministic per-run pipeline configuration from the run's
    /// decoded structured `knobs` followed by its `tape`, each byte XORed with
    /// the pipeline tag, for a cluster running `term_length`.
    pub fn draw(knobs: &[u8], tape: &[u8], term_length: TermLength) -> Self {
        let seed: Vec<u8> = knobs
            .iter()
            .chain(tape.iter())
            .map(|byte| byte ^ PIPELINE_TAG)
            .collect();
        let mut stream = FuzzRng::new(seed);
        let handoff = HANDOFF_DECISIONS[stream.random_range(0..HANDOFF_DECISIONS.len())];
        let optimistic_views = if term_length.get() == 1 {
            ViewDelta::zero()
        } else {
            let max = term_length.get() + LOOKAHEAD_OVERHANG;
            ViewDelta::new(stream.random_range(0..=max))
        };
        // Drawn after the pipelining settings, so it leaves them unchanged.
        let branch_key = stream.random_range(0..BRANCH_KEY_DRAWS) < BRANCH_KEY_ARMED;
        Self {
            handoff,
            optimistic_views,
            branch_key,
        }
    }

    /// Short label for `handoff`, suitable for reports.
    pub const fn handoff_label(self) -> &'static str {
        match self.handoff {
            Handoff::Wait => "wait",
            Handoff::Stage(()) => "stage",
            Handoff::Vote(()) => "vote",
        }
    }
}

impl fmt::Display for PipelineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "handoff={} lookahead={} branch_key={}",
            self.handoff_label(),
            self.optimistic_views.get(),
            if self.branch_key { "on" } else { "off" },
        )
    }
}

/// What an engine needs of a leader-election configuration.
pub(super) trait ElectorConfig: elector::Config<Scheme> + Sync {}

impl<T> ElectorConfig for T where T: elector::Config<Scheme> + Sync {}

/// The fallback elector, built for the run's term length and optimistic
/// lookahead so that the elector and the channel split agree on where each
/// term begins.
pub(super) fn round_robin(
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> RoundRobin<Sha256> {
    if term_length.get() == 1 {
        RoundRobin::default()
    } else {
        RoundRobin::default().with_term(
            term_length,
            NonZeroDuration::new_panic(TERM_STALL_TIMEOUT),
            optimistic_views,
        )
    }
}

/// Default state-sync tuning: used as-is by drivers whose nodes never attach a
/// finalized floor, and as the concurrency baseline (`max_outstanding_requests`)
/// by the state-sync driver, which overrides the batch sizes from its input.
pub(super) const SYNC_CONFIG: SyncEngineConfig = SyncEngineConfig {
    fetch_batch_size: NZU64!(16),
    apply_batch_size: NZU64!(64),
    max_outstanding_requests: NZUsize!(8),
};

/// Prunable archive configuration for marshal's finalization and block stores.
pub(crate) fn archive_config<C>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-metadata"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-value"),
        compression: None,
        codec_config,
        items_per_section: SECTION_ITEMS,
        key_write_buffer: IO_BUFFER_SIZE,
        value_write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// The receiving end of a simulated channel: behind the clogs of the run when
/// the clogged database-adapter target is built, a plain forwarder whenever
/// no clog is armed.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub(super) type ChannelReceiver = commonware_consensus_fuzz_core::clog::Receiver<PublicKey>;
/// The receiving end of a simulated channel.
#[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
pub(super) type ChannelReceiver = commonware_p2p::simulated::Receiver<PublicKey>;

/// An unsplit simulated channel endpoint.
type Endpoint = (Sender<PublicKey, deterministic::Context>, ChannelReceiver);

/// The channels a correct identity's single engine owns, none of them split.
pub(super) type WholeChannels = EngineChannels<
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
>;

/// The channel endpoints one engine owns. An engine without a probe channel
/// neither discovers nor serves finalized floors.
pub(super) struct EngineChannels<VS, CS, RS, BS, FS> {
    pub(super) vote: (VS, ChannelReceiver),
    pub(super) certificate: (CS, ChannelReceiver),
    pub(super) simplex_resolver: (RS, ChannelReceiver),
    pub(super) broadcast: (BS, ChannelReceiver),
    pub(super) backfill: (FS, ChannelReceiver),
    pub(super) database: Endpoint,
    pub(super) probe: Option<Endpoint>,
}

/// Everything one engine needs, so a restart can rebuild it unchanged.
pub(super) struct EngineConfig<M: Marshal, A, EC> {
    pub(super) identity: PublicKey,
    pub(super) scheme: Scheme,
    pub(super) elector: EC,
    pub(super) genesis: Block<M>,
    pub(super) partition_prefix: String,
    pub(super) application: A,
    pub(super) observations: EngineObservations,
    /// Periodic marshal and database pruning, or none.
    pub(super) prune: Option<PruneConfig>,
    /// Sync engine tuning.
    pub(super) sync: SyncEngineConfig,
    /// Request peer state sync at startup. Requires a probe channel.
    pub(super) state_sync: bool,
}

/// Spawn one engine as a supervised task.
///
/// The task never returns, so the whole node stays alive until the handle is
/// aborted; aborting it takes every descendant actor down with it.
pub(super) fn spawn_engine<B, M, A, EC, VS, CS, RS, BS, FS>(
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    config: EngineConfig<M, A, EC>,
    channels: EngineChannels<VS, CS, RS, BS, FS>,
) -> Handle<()>
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    A: Application<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Databases = Databases<B>,
            Provider = (),
            Input = (),
        >,
    VS: SenderTrait<Name = PublicKey>,
    CS: SenderTrait<Name = PublicKey>,
    RS: SenderTrait<Name = PublicKey>,
    BS: SenderTrait<Name = PublicKey>,
    FS: SenderTrait<Name = PublicKey>,
    EC: ElectorConfig,
{
    context.spawn(move |context| async move {
        run_engine::<B, M, _, _, _, _, _, _, _>(context, oracle, config, channels).await;
    })
}

async fn run_engine<B, M, A, EC, VS, CS, RS, BS, FS>(
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    config: EngineConfig<M, A, EC>,
    channels: EngineChannels<VS, CS, RS, BS, FS>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    A: Application<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Databases = Databases<B>,
            Provider = (),
            Input = (),
        >,
    VS: SenderTrait<Name = PublicKey>,
    CS: SenderTrait<Name = PublicKey>,
    RS: SenderTrait<Name = PublicKey>,
    BS: SenderTrait<Name = PublicKey>,
    FS: SenderTrait<Name = PublicKey>,
    EC: ElectorConfig,
{
    let EngineConfig {
        identity,
        scheme,
        elector,
        genesis,
        partition_prefix,
        application,
        observations,
        prune,
        sync,
        state_sync,
    } = config;
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let db_config = B::config(&partition_prefix, page_cache.clone());
    let provider = ConstantProvider::new(scheme.clone());

    // Marshal's backfill resolver.
    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        marshal_resolver::Config {
            name: identity.clone(),
            peer_provider: oracle.manager(),
            blocker: oracle.control(identity.clone()),
            mailbox_size: MAILBOX_SIZE,
            fetch_timeout: NZDuration!(RESOLVER_TIMEOUT),
            fetch_retry_delay: RESOLVER_RETRY,
            priority_requests: false,
            priority_responses: false,
        },
        channels.backfill,
    );

    // Block dissemination: buffered broadcast or shards, per the variant.
    let buffer = M::start_dissemination(
        context.child("broadcast"),
        &oracle,
        identity.clone(),
        provider.clone(),
        channels.broadcast,
    );

    // Every part that owns storage syncs through the driver's suspension.
    let storage = |label| YieldingSyncContext::new(context.child(label), yielding_sync::turns());

    // Marshal archives.
    let finalizations_by_height = prunable::Archive::init(
        storage("finalizations_by_height"),
        archive_config(&partition_prefix, "finalizations", page_cache.clone(), ()),
    )
    .await
    .expect("failed to initialize finalizations archive");
    let finalized_blocks = prunable::Archive::init(
        storage("finalized_blocks"),
        archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
    )
    .await
    .expect("failed to initialize blocks archive");

    // The startup plan decides between marshal reconciliation and peer state
    // sync. A node that syncs discovers its floor through its probe first.
    let mut plan = SyncPlan::init(storage("stateful_startup"), partition_prefix.clone(), ()).await;
    let resumed = plan.floor().is_some();
    let should_state_sync = plan.should_sync(state_sync);
    assert!(
        !should_state_sync || channels.probe.is_some(),
        "an engine requesting state sync must own a probe channel"
    );
    let probe = channels.probe.map(|channel| {
        let (probe, mailbox) = Probe::<_, _, _, M::Variant, _, _, _>::new(ProbeConfig {
            context: context.child("probe"),
            provider: provider.clone(),
            strategy: Sequential,
            mailbox_size: MAILBOX_SIZE,
            blocker: oracle.control(identity.clone()),
            minimum_epoch: Epoch::zero(),
            retry_timeout: NZDuration!(PROBE_RETRY),
        });
        probe.start(channel);
        mailbox
    });
    let mut floor_round = None;
    if should_state_sync {
        let floor = probe
            .as_ref()
            .expect("checked above")
            .subscribe()
            .await
            .expect("probe stopped before a floor was discovered");
        floor_round = Some(floor.round());
        plan = plan.set_floor(floor).await;
    }
    let (marshal_actor, marshal_mailbox, floor) =
        MarshalActor::<_, M::Variant, _, _, _, _, _>::init(
            storage("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider: provider.clone(),
                epocher: FixedEpocher::new(EPOCH_LENGTH),
                start: plan.marshal_start(M::stored_genesis(&genesis)),
                partition_prefix: partition_prefix.clone(),
                mailbox_size: MAILBOX_SIZE,
                view_retention: VIEW_RETENTION,
                prunable_items_per_section: SECTION_ITEMS,
                page_cache: page_cache.clone(),
                replay_buffer: IO_BUFFER_SIZE,
                key_write_buffer: IO_BUFFER_SIZE,
                value_write_buffer: IO_BUFFER_SIZE,
                block_codec_config: (),
                max_repair: NZUsize!(10),
                max_pending_acks: MAX_PENDING_ACKS,
                strategy: Sequential,
            },
        )
        .await;
    let startup = Startup {
        requested: state_sync,
        should_sync: should_state_sync,
        resumed,
        sync_height: plan.completed(),
        floor_round: plan.floor().map(|floor| floor.round()).or(floor_round),
        marshal_processed: floor.processed().map(|processed| processed.height()),
    };
    #[cfg(test)]
    let startup = super::backend::plant::started(startup);
    observations.note_startup(startup);

    // Database sync resolver: fetches during state sync and serves peers once
    // the stateful actor publishes database snapshots.
    let snapshot_context = context.child("snapshots");
    let (snapshot_publisher, snapshot_subscriber) = Publisher::new(&snapshot_context);
    let (database_resolver, database_sync) =
        qmdb_resolver::Actor::<_, PublicKey, _, _, mmr::Family, _, _>::new(
            context.child("database_resolver"),
            qmdb_resolver::Config {
                peer_provider: oracle.manager(),
                blocker: oracle.control(identity.clone()),
                operation_codec_config: (),
                mailbox_size: MAILBOX_SIZE,
                me: Some(identity.clone()),
                fetch_timeout: NZDuration!(RESOLVER_TIMEOUT),
                fetch_retry_delay: RESOLVER_RETRY,
                max_serve_ops: MAX_SERVE_OPS,
                priority_requests: false,
                priority_responses: false,
            },
            snapshot_subscriber,
        );

    // Every payload the resolver sends, a request or a response, must fit the
    // limit the sync actor gives for this configuration.
    let max_payload =
        qmdb_resolver::max_payload_size::<mmr::Family, Digest>(MAX_SERVE_OPS, B::Op::SIZE);
    let (database_sender, database_receiver) = channels.database;
    let sender = identity.clone();
    let (database_sender, _) = database_sender.split_with(move |_, intended, payload| {
        let len = payload.as_ref().len();
        #[cfg(test)]
        let len = super::backend::plant::payload_len(len, max_payload);
        assert!(
            len <= max_payload,
            "I12 violated: the database resolver of {sender} sent a payload of {len} bytes, \
             over its limit of {max_payload}",
        );
        Some(intended.clone())
    });
    database_resolver.start((database_sender, database_receiver));

    let (stateful_actor, stateful_mailbox) = StatefulActor::new(
        storage("stateful"),
        StatefulConfig {
            application,
            db_config,
            provider: (),
            marshal: (marshal_mailbox.clone(), floor),
            mailbox_size: MAILBOX_SIZE,
            plan,
            resolvers: database_sync,
            snapshot_publisher,
            sync_config: sync,
            prune_config: prune,
            strategy: Sequential,
        },
    );

    // Consensus sees the stateful mailbox only through the erased application
    // and reporter, so nothing above this point varies with the backend.
    let automaton = M::automaton(
        storage("automaton"),
        ErasedApplication::new(stateful_mailbox.clone()),
        marshal_mailbox.clone(),
        buffer.clone(),
        provider,
    );

    marshal_actor.start(
        ObservingReporter::new(observations, ErasedReporter::<M>::new(stateful_mailbox)),
        buffer,
        resolver,
    );
    // A syncing node consumed its floor above; every node serves floors from
    // here on.
    if let Some(probe) = probe {
        probe.attach(marshal_mailbox.clone());
    }
    stateful_actor.start();

    let engine = simplex::Engine::new(
        storage("engine"),
        simplex::Config {
            scheme,
            elector,
            blocker: oracle.control(identity),
            automaton: automaton.clone(),
            relay: automaton.clone(),
            reporter: automaton,
            strategy: Sequential,
            partition: format!("{partition_prefix}-simplex"),
            mailbox_size: MAILBOX_SIZE,
            epoch: Epoch::zero(),
            floor: simplex::config::Floor::Genesis(M::genesis_payload(&genesis)),
            views_per_section: VIEWS_PER_SECTION,
            replay_buffer: IO_BUFFER_SIZE,
            write_buffer: IO_BUFFER_SIZE,
            page_cache,
            leader_timeout: NonZeroDuration::new_panic(LEADER_TIMEOUT),
            certification_timeout: CERTIFICATION_TIMEOUT,
            timeout_retry: NonZeroDuration::new_panic(TIMEOUT_RETRY),
            view_retention: VIEW_RETENTION,
            skip: SkipPolicy::Enabled {
                timeout: SKIP_TIMEOUT,
                budget: simplex::SkipBudget::Participants,
            },
            fetch_timeout: NZDuration!(FETCH_TIMEOUT),
            fetch_retry_delay: FETCH_TIMEOUT,
            forward: ForwardPolicy::Disabled,
            track_historical_votes: false,
        },
    );
    engine.start(
        channels.vote,
        channels.certificate,
        channels.simplex_resolver,
    );

    // Park so the supervised subtree stays alive until the node is crashed.
    std::future::pending::<()>().await
}

/// Register one identity's seven channels; with the clog feature, each
/// receiver is paced by the clock of `context`.
pub(super) async fn register_channels(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    identity: &PublicKey,
) -> RawChannels {
    // Without the clog feature the receivers are not paced.
    #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
    let _ = context;
    let control = oracle.control(identity.clone());
    let register = async |channel| {
        let (sender, receiver) = control
            .register(channel, TEST_QUOTA)
            .await
            .expect("channel registration failed");
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        let receiver = super::net_faults::wrap(context, identity, receiver);
        (sender, receiver)
    };
    RawChannels {
        vote: register(CHANNEL_VOTE).await,
        certificate: register(CHANNEL_CERTIFICATE).await,
        simplex_resolver: register(CHANNEL_SIMPLEX_RESOLVER).await,
        backfill: register(CHANNEL_BACKFILL).await,
        broadcast: register(CHANNEL_BROADCAST).await,
        database: register(CHANNEL_DATABASE).await,
        probe: register(CHANNEL_PROBE).await,
    }
}

/// One identity's unsplit channel endpoints.
pub(super) struct RawChannels {
    pub(super) vote: Endpoint,
    pub(super) certificate: Endpoint,
    pub(super) simplex_resolver: Endpoint,
    pub(super) backfill: Endpoint,
    pub(super) broadcast: Endpoint,
    pub(super) database: Endpoint,
    pub(super) probe: Endpoint,
}

impl RawChannels {
    /// Hand a correct identity's channels to its single engine unchanged.
    pub(super) fn whole(self) -> WholeChannels {
        EngineChannels {
            vote: self.vote,
            certificate: self.certificate,
            simplex_resolver: self.simplex_resolver,
            backfill: self.backfill,
            broadcast: self.broadcast,
            database: self.database,
            probe: Some(self.probe),
        }
    }
}

/// Assert the receiver trait is in scope for both channel shapes.
const _: fn() = || {
    fn assert_receiver<R: ReceiverTrait<Name = PublicKey>>() {}
    assert_receiver::<ChannelReceiver>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{MAX_TERM_LENGTH, NAMESPACE, NUM_IDENTITIES};
    use commonware_runtime::Runner as _;
    use std::collections::BTreeSet;

    fn tape(seed: u8) -> Vec<u8> {
        (0..64u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn pipeline_config_draws_every_handoff_and_lookahead_value() {
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        assert_ne!(PIPELINE_TAG, crate::stateful::rollback::ROLLBACK_TAG);

        let rotating = TermLength::new(NZU32!(1));
        for seed in 0..=255u8 {
            let bytes = tape(seed);
            let drawn = PipelineConfig::draw(&[], &bytes, rotating);
            assert_eq!(drawn, PipelineConfig::draw(&[], &bytes, rotating));
            assert_eq!(drawn.optimistic_views, ViewDelta::zero());
        }

        let stable = TermLength::new(NZU32!(MAX_TERM_LENGTH));
        let mut handoffs = BTreeSet::new();
        let mut lookaheads = BTreeSet::new();
        let mut branch_keys = BTreeSet::new();
        let mut differs_from_untagged = 0usize;
        for seed in 0..=255u8 {
            let bytes = tape(seed);
            let drawn = PipelineConfig::draw(&[], &bytes, stable);
            assert_eq!(drawn, PipelineConfig::draw(&[], &bytes, stable));
            handoffs.insert(drawn.handoff_label());
            lookaheads.insert(drawn.optimistic_views.get());
            branch_keys.insert(drawn.branch_key);
            let untagged: Vec<u8> = bytes.iter().map(|b| b ^ PIPELINE_TAG).collect();
            if drawn != PipelineConfig::draw(&[], &untagged, stable) {
                differs_from_untagged += 1;
            }
        }
        assert_eq!(
            handoffs,
            BTreeSet::from(["wait", "stage", "vote"]),
            "every handoff decision must be reachable"
        );
        assert_eq!(
            lookaheads,
            (0..=u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG).collect(),
            "every optimistic lookahead up to term_length + LOOKAHEAD_OVERHANG must be reachable"
        );
        assert_eq!(
            branch_keys,
            BTreeSet::from([false, true]),
            "the branch key must be drawn both armed and unarmed"
        );
        assert!(
            differs_from_untagged > 180,
            "PIPELINE_TAG must decorrelate the stream: only {differs_from_untagged}/256 differed"
        );

        // Short inputs whose tape is the fallback `[0]` still reach every
        // handoff decision and lookahead value across real decoded knob tuples.
        use super::super::input::{PruneControls, StatefulRestartsFuzzInput};
        let mut short_handoffs = BTreeSet::new();
        let mut short_lookaheads = BTreeSet::new();
        let prunes = [
            None,
            Some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 0,
                retained_qmdb_blocks: 0,
            }),
            Some(PruneControls {
                maintenance_interval: 2,
                retained_marshal_blocks: 1,
                retained_qmdb_blocks: 1,
            }),
        ];
        for required_heights in 1..=10u8 {
            for restarts in 1..=3u8 {
                for prune in prunes {
                    let drawn = StatefulRestartsFuzzInput {
                        required_heights,
                        term_length: stable,
                        restarts,
                        prune,
                        raw_bytes: vec![0],
                    }
                    .pipeline();
                    short_handoffs.insert(drawn.handoff_label());
                    short_lookaheads.insert(drawn.optimistic_views.get());
                }
            }
        }
        assert_eq!(
            short_handoffs,
            BTreeSet::from(["wait", "stage", "vote"]),
            "short inputs with `[0]` tape must reach every handoff decision"
        );
        assert_eq!(
            short_lookaheads,
            (0..=u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG).collect(),
            "short inputs with `[0]` tape must reach every optimistic lookahead value"
        );

        assert_eq!(
            PipelineConfig {
                handoff: Handoff::Stage(()),
                optimistic_views: ViewDelta::new(3),
                branch_key: true,
            }
            .to_string(),
            "handoff=stage lookahead=3 branch_key=on"
        );
    }

    #[cfg(feature = "stateful-cert-mock-twins-coding")]
    #[test]
    fn coding_shard_records_cover_max_sampled_lookahead() {
        let max_lookahead = u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG;
        let required_records = 2 * (max_lookahead.max(1) + 2);
        assert!(
            required_records <= crate::stateful::marshal::CODING_RECORDS.get() as u64,
            "coding shard records ({}) must cover max sampled lookahead ({max_lookahead}, needs {required_records})",
            crate::stateful::marshal::CODING_RECORDS.get()
        );
    }

    #[test]
    fn round_robin_propagates_optimistic_lookahead() {
        use commonware_utils::{TryCollect as _, ordered::Set};

        deterministic::Runner::default().start(|mut context| async move {
            let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<
                false,
                true,
                true,
                _,
            >(&mut context, NAMESPACE, NUM_IDENTITIES);
            let set: Set<PublicKey> = fixture
                .participants
                .into_iter()
                .try_collect()
                .expect("unique participants");

            let rotating = elector::Config::<Scheme>::build(
                round_robin(TermLength::new(NZU32!(1)), ViewDelta::new(2)),
                &set,
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&rotating).length(),
                TermLength::ONE
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&rotating).optimistic_views(),
                ViewDelta::zero()
            );

            let stable = elector::Config::<Scheme>::build(
                round_robin(TermLength::new(NZU32!(4)), ViewDelta::new(3)),
                &set,
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&stable).length(),
                TermLength::new(NZU32!(4))
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&stable).optimistic_views(),
                ViewDelta::new(3)
            );

            #[cfg(any(
                feature = "stateful-cert-mock-twins",
                feature = "stateful-cert-mock-twins-coding"
            ))]
            {
                use crate::stateful::network::{Scripted, TwinsScript};

                let (_, script) =
                    TwinsScript::select(vec![1, 2, 3, 4], set.len(), Some(2), false, 0)
                        .expect("script selects");
                let scripted = elector::Config::<Scheme>::build(
                    Scripted::new(
                        round_robin(TermLength::new(NZU32!(4)), ViewDelta::new(3)),
                        script,
                    ),
                    &set,
                );
                assert_eq!(
                    elector::Elector::<Scheme>::terms(&scripted).length(),
                    TermLength::new(NZU32!(4))
                );
                assert_eq!(
                    elector::Elector::<Scheme>::terms(&scripted).optimistic_views(),
                    ViewDelta::new(3)
                );
            }
        });
    }
}
