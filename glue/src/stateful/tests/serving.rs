//! Late-joiner state sync with mixed and all-compact database sets.
//!
//! Servers publish snapshots when a barrier starts. Delaying the barrier lets the finalized tip
//! advance beyond the published state. Both layouts use the same delays and acknowledgement
//! windows.

use super::{
    NUM_VALIDATORS,
    common::*,
    delay_first,
    mocks::digested,
    multi_db_app::{self, Block, MultiDatabaseSet, QmdbB},
};
use crate::{
    simulate::{
        engine::{EngineDefinition, InitContext},
        exit::ExitCondition,
        plan::PlanBuilder,
        reporter::MonitorReporter,
        tracker::ProgressTracker,
    },
    stateful::{
        Application, Config as StatefulConfig, ExecutionError, Finality, Input, Proposed,
        PruneConfig, Stateful as StatefulActor, SyncPlan,
        db::{
            Anchor, Barrier, Closed, DatabaseSet, Merkleized as _, Single, StateSyncSet,
            SyncEngineConfig, TipUpdate, Unmerkleized as _, p2p as qmdb_resolver,
        },
        probe::{self, Config as ProbeConfig, Probe},
    },
};
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::FixedSize as _;
use commonware_consensus::{
    Heightable, Reporter,
    simplex::{
        self,
        config::{ForwardPolicy, SkipPolicy},
        elector::RoundRobin,
        marshal::{
            self,
            ancestry::Ancestry,
            core::{Actor as MarshalActor, CommitmentFallback},
            resolver::p2p as marshal_resolver,
            standard::{Deferred, Standard},
        },
        mocks::scheme::{self as scheme_mocks, Scheme as MockScheme},
        types::Context,
    },
    types::{Epoch, FixedEpocher, Height, ViewDelta},
};
use commonware_cryptography::{
    Digestible, Hasher, Sha256,
    certificate::{ConstantProvider, mocks::Fixture},
    ed25519, sha256,
};
use commonware_macros::test_group;
use commonware_p2p::{
    max_message_size,
    utils::mux::{Muxer, prefixed},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Error as RuntimeError, Handle, Quota, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::{
    archive::prunable,
    journal::{
        contiguous::variable::Config as VariableLogConfig, segmented::value_cache::ValueCache,
    },
    mmr::{self, Location},
    qmdb::{
        any::unordered::fixed,
        immutable,
        sync::{Request, Source as QmdbSource, Target, source},
    },
};
use commonware_utils::{
    NZDuration, NZU64, NZUsize, channel::ring, non_empty_range, range::NonEmptyRange, sync::Mutex,
    test_rng,
};
use futures::StreamExt;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

type Ctx = deterministic::Context;

/// Milliseconds of simulated time.
fn now_ms(clock: &impl Clock) -> u64 {
    clock
        .current()
        .duration_since(UNIX_EPOCH)
        .expect("simulated time must be at or after the epoch")
        .as_millis() as u64
}

/// Events recorded across every validator in one run.
#[derive(Default)]
pub(super) struct Events {
    /// Furthest finalized height observed among the servers.
    servers_height: u64,
    /// Answered fetches per member.
    served: [usize; 2],
    /// Anchor height when state sync started.
    sync_start: Option<u64>,
    /// State sync result as (ms, converged height, highest server height).
    synced: Option<(u64, u64, u64)>,
}

/// Shared event log.
#[derive(Clone, Default)]
pub(super) struct Log(Arc<Mutex<Events>>);

/// Marshal announces a tip before durability and the acknowledgement window
/// allow the application to see its block.
#[derive(Clone)]
struct ServerTip<R> {
    inner: R,
    log: Option<Log>,
}

impl<R: Reporter<Activity = marshal::Update<Block>>> Reporter for ServerTip<R> {
    type Activity = marshal::Update<Block>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let (Some(log), marshal::Update::Tip(_, height, _)) = (&self.log, &update) {
            let mut events = log.0.lock();
            events.servers_height = events.servers_height.max(height.get());
        }
        self.inner.report(update)
    }
}

/// Slows every barrier by `delay` and logs state sync.
#[derive(Clone)]
pub(super) struct Slow {
    delay: Duration,
    log: Log,
}

/// The database layout under test.
pub(super) trait Layout: Clone + Send + Sync + 'static {
    type Set: DatabaseSet<Ctx>;

    fn config(prefix: &str, page_cache: CacheRef) -> <Self::Set as DatabaseSet<Ctx>>::Config;

    fn genesis() -> Block;

    fn execute(
        height: Height,
        batches: <Self::Set as DatabaseSet<Ctx>>::Unmerkleized,
    ) -> impl Future<Output = Result<<Self::Set as DatabaseSet<Ctx>>::Merkleized, ExecutionError>> + Send;

    /// The roots and ranges committing to both members of `merkleized`, in member order.
    fn header(merkleized: &<Self::Set as DatabaseSet<Ctx>>::Merkleized) -> Header;

    fn targets(block: &Block) -> <Self::Set as DatabaseSet<Ctx>>::SyncTargets;
}

type Header = (
    sha256::Digest,
    NonEmptyRange<Location>,
    sha256::Digest,
    NonEmptyRange<Location>,
);

/// A full QMDB (DB-A) and a compact QMDB (DB-B).
#[derive(Clone)]
pub(super) struct Mixed;

impl Layout for Mixed {
    type Set = MultiDatabaseSet<Ctx>;

    fn config(prefix: &str, page_cache: CacheRef) -> <Self::Set as DatabaseSet<Ctx>>::Config {
        multi_db_app::qmdb_config(prefix, page_cache)
    }

    fn genesis() -> Block {
        let (a, b) = <Self::Set as DatabaseSet<Ctx>>::initial_sync_targets();
        Block::genesis(
            a.root,
            a.range,
            b.root,
            non_empty_range!(Location::new(0), b.range.end()),
        )
    }

    async fn execute(
        height: Height,
        batches: <Self::Set as DatabaseSet<Ctx>>::Unmerkleized,
    ) -> Result<<Self::Set as DatabaseSet<Ctx>>::Merkleized, ExecutionError> {
        multi_db_app::App::execute::<Ctx>(height, batches).await
    }

    fn header(merkleized: &<Self::Set as DatabaseSet<Ctx>>::Merkleized) -> Header {
        let (a, b) = merkleized;
        let (bounds_a, bounds_b) = (a.bounds(), b.bounds());
        (
            a.root(),
            non_empty_range!(bounds_a.inactivity_floor, bounds_a.tip.size),
            b.root(),
            non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size),
        )
    }

    fn targets(block: &Block) -> <Self::Set as DatabaseSet<Ctx>>::SyncTargets {
        (
            Target {
                root: block.root_a,
                range: block.range_a.clone(),
            },
            compact_target(block.root_b, &block.range_b),
        )
    }
}

/// Two compact QMDBs.
#[derive(Clone)]
pub(super) struct AllCompact;

type CompactPair = (Single<QmdbB<Ctx>>, Single<QmdbB<Ctx>>);

fn compact_config(
    prefix: &str,
    member: &str,
    page_cache: CacheRef,
) -> immutable::fixed::CompactConfig<Sequential> {
    immutable::fixed::CompactConfig {
        strategy: Sequential,
        witness: VariableLogConfig {
            partition: format!("{prefix}-qmdb-{member}-witness"),
            items_per_section: NZU64!(1),
            compression: None,
            codec_config: (),
            page_cache,
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
        },
    }
}

/// A compact member's target covers its root and the last commit in `range`.
fn compact_target(
    root: sha256::Digest,
    range: &NonEmptyRange<Location>,
) -> Target<commonware_storage::mmr::Family, sha256::Digest> {
    Target {
        root,
        range: non_empty_range!(range.end() - 1, range.end()),
    }
}

impl Layout for AllCompact {
    type Set = CompactPair;

    fn config(prefix: &str, page_cache: CacheRef) -> <Self::Set as DatabaseSet<Ctx>>::Config {
        (
            compact_config(prefix, "a", page_cache.clone()),
            compact_config(prefix, "b", page_cache),
        )
    }

    fn genesis() -> Block {
        let (a, b) = <Self::Set as DatabaseSet<Ctx>>::initial_sync_targets();
        Block::genesis(
            a.root,
            non_empty_range!(Location::new(0), a.range.end()),
            b.root,
            non_empty_range!(Location::new(0), b.range.end()),
        )
    }

    async fn execute(
        height: Height,
        batches: <Self::Set as DatabaseSet<Ctx>>::Unmerkleized,
    ) -> Result<<Self::Set as DatabaseSet<Ctx>>::Merkleized, ExecutionError> {
        // The members hold different values, so their roots differ and a response served from
        // the other member's snapshot fails the joiner's proof check.
        let (batch_a, batch_b) = batches;
        let key = Sha256::hash(&[&height.get().to_be_bytes()]);
        let batch_a = batch_a.set(key, u64_to_digest(height.get()));
        let batch_b = batch_b.set(key, u64_to_digest(u64::MAX - height.get()));
        let merkleized_a = batch_a.merkleize().await?;
        let merkleized_b = batch_b.merkleize().await?;
        assert_ne!(
            merkleized_a.root(),
            merkleized_b.root(),
            "compact members must commit to distinct state"
        );
        Ok((merkleized_a, merkleized_b))
    }

    fn header(merkleized: &<Self::Set as DatabaseSet<Ctx>>::Merkleized) -> Header {
        let (a, b) = merkleized;
        let (bounds_a, bounds_b) = (a.bounds(), b.bounds());
        (
            a.root(),
            non_empty_range!(bounds_a.inactivity_floor, bounds_a.tip.size),
            b.root(),
            non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size),
        )
    }

    fn targets(block: &Block) -> <Self::Set as DatabaseSet<Ctx>>::SyncTargets {
        (
            compact_target(block.root_a, &block.range_a),
            compact_target(block.root_b, &block.range_b),
        )
    }
}

/// A layout's set with slowed barriers.
pub(super) struct SlowSet<L: Layout> {
    inner: L::Set,
    clock: Arc<Ctx>,
    slow: Slow,
}

impl<L: Layout> DatabaseSet<Ctx> for SlowSet<L> {
    type Unmerkleized = <L::Set as DatabaseSet<Ctx>>::Unmerkleized;
    type Merkleized = <L::Set as DatabaseSet<Ctx>>::Merkleized;
    type Readers = <L::Set as DatabaseSet<Ctx>>::Readers;
    type Snapshots = <L::Set as DatabaseSet<Ctx>>::Snapshots;
    type Config = (<L::Set as DatabaseSet<Ctx>>::Config, Slow);
    type SyncTargets = <L::Set as DatabaseSet<Ctx>>::SyncTargets;

    async fn init(
        context: Ctx,
        (config, slow): Self::Config,
        expected: Option<Self::SyncTargets>,
    ) -> Self {
        let clock = Arc::new(context.child("slow_set"));
        let inner = L::Set::init(context, config, expected).await;
        Self { inner, clock, slow }
    }

    fn initial_sync_targets() -> Self::SyncTargets {
        L::Set::initial_sync_targets()
    }

    fn new_batches(
        readers: &Self::Readers,
    ) -> impl Future<Output = Result<Self::Unmerkleized, Closed>> + Send {
        L::Set::new_batches(readers)
    }

    fn fork_batches(parent: &Self::Merkleized) -> Self::Unmerkleized {
        L::Set::fork_batches(parent)
    }

    fn matches_sync_targets(batches: &Self::Merkleized, targets: &Self::SyncTargets) -> bool {
        L::Set::matches_sync_targets(batches, targets)
    }

    fn readers(&self) -> Self::Readers {
        self.inner.readers()
    }

    async fn apply(mut self, batches: Self::Merkleized) -> Self {
        self.inner = self.inner.apply(batches).await;
        self
    }

    async fn finalize(mut self) -> (Self, Self::Snapshots, Barrier) {
        let (inner, snapshots, barrier) = self.inner.finalize().await;
        self.inner = inner;
        if self.slow.delay.is_zero() {
            return (self, snapshots, barrier);
        }
        let clock = self.clock.clone();
        let delay = self.slow.delay;
        let slowed = Handle::from_future(async move {
            clock.sleep(delay).await;
            if !barrier.durable().await {
                return Err(RuntimeError::Closed);
            }
            Ok(())
        });
        (self, snapshots, Barrier::from_handles::<Self>([slowed]))
    }

    async fn snapshot(mut self) -> (Self, Self::Snapshots) {
        let (inner, snapshots) = self.inner.snapshot().await;
        self.inner = inner;
        (self, snapshots)
    }

    async fn prune(mut self, targets: &Self::SyncTargets) -> Self {
        self.inner = self.inner.prune(targets).await;
        self
    }

    fn committed_targets(&self) -> impl Future<Output = Self::SyncTargets> + Send {
        self.inner.committed_targets()
    }
}

impl<L, R> StateSyncSet<Ctx, R> for SlowSet<L>
where
    L: Layout,
    L::Set: StateSyncSet<Ctx, R>,
    R: Send,
{
    type Error = <L::Set as StateSyncSet<Ctx, R>>::Error;

    async fn sync<D: commonware_cryptography::Digest>(
        context: Ctx,
        (config, slow): Self::Config,
        sources: R,
        anchor: Anchor<D>,
        targets: Self::SyncTargets,
        tip_updates: ring::Receiver<TipUpdate<D, Self::SyncTargets>>,
        sync_config: SyncEngineConfig,
    ) -> Result<(Self, Anchor<D>), Self::Error> {
        let clock = Arc::new(context.child("slow_set"));
        slow.log.0.lock().sync_start = Some(anchor.height.get());
        let (inner, anchor) = L::Set::sync(
            context,
            config,
            sources,
            anchor,
            targets,
            tip_updates,
            sync_config,
        )
        .await?;
        let finished = now_ms(&*clock);
        let mut events = slow.log.0.lock();
        events.synced = Some((finished, anchor.height.get(), events.servers_height));
        drop(events);
        Ok((Self { inner, clock, slow }, anchor))
    }
}

/// Logs a joiner's fetches for one member.
#[derive(Clone)]
pub(super) struct Recorded<R> {
    inner: R,
    member: usize,
    log: Log,
}

impl<R: QmdbSource> QmdbSource for Recorded<R> {
    type Family = R::Family;
    type Digest = R::Digest;
    type Op = R::Op;
    type Error = R::Error;

    async fn serve(&self, request: Request<Self::Family>) -> source::Result<Self> {
        let result = self.inner.serve(request).await;
        if result.is_ok() {
            self.log.0.lock().served[self.member] += 1;
        }
        result
    }
}

/// Executes the same blocks on each database layout.
#[derive(Clone)]
pub(super) struct ServingApp<L: Layout> {
    genesis: Block,
    _layout: std::marker::PhantomData<L>,
}

impl<L: Layout> Application<Ctx> for ServingApp<L> {
    type Verifier = MockScheme<ed25519::PublicKey>;
    type Context = Context<sha256::Digest, ed25519::PublicKey>;
    type Block = Block;
    type Databases = SlowSet<L>;
    type Captured = ();
    type Provider = ();
    type Input = ();

    async fn genesis(&mut self) -> Self::Block {
        self.genesis.clone()
    }

    async fn propose(
        &mut self,
        context: (Ctx, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<Ctx>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, Ctx>>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await else {
            return Ok(None);
        };
        let height = parent.height().next();
        let merkleized = L::execute(height, batches).await?;
        let (root_a, range_a, root_b, range_b) = L::header(&merkleized);
        let block = Block {
            context: context.1.clone(),
            parent: parent.digest(),
            height,
            root_a,
            range_a,
            root_b,
            range_b,
        };
        Ok(Some(Proposed { block, merkleized }))
    }

    async fn process(
        &mut self,
        _context: (Ctx, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<Ctx>>::Unmerkleized,
        _finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<Ctx>>::Merkleized>, ExecutionError> {
        let Some(block) = ancestry.peek() else {
            return Ok(None);
        };
        let block = block.inner();
        let header = (
            block.root_a,
            block.range_a.clone(),
            block.root_b,
            block.range_b.clone(),
        );
        let merkleized = L::execute(block.height(), batches).await?;
        Ok((L::header(&merkleized) == header).then_some(merkleized))
    }

    async fn capture(
        &mut self,
        _context: (Ctx, Self::Context),
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<Ctx>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<Ctx>>::Readers,
    ) {
    }

    async fn finalized(
        &mut self,
        _context: (Ctx, Self::Context),
        _block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<Ctx>>::Readers,
    ) {
    }

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<Ctx>>::SyncTargets {
        L::targets(block)
    }
}

/// Engine for one layout, barrier delay, and acknowledgement window.
#[derive(Clone)]
pub(super) struct ServingEngine<L: Layout> {
    participants: Vec<ed25519::PublicKey>,
    schemes: Vec<MockScheme<ed25519::PublicKey>>,
    delay: Duration,
    max_pending_acks: usize,
    log: Log,
    _layout: std::marker::PhantomData<L>,
}

impl<L: Layout> ServingEngine<L> {
    pub(super) fn new(delay: Duration, max_pending_acks: usize, log: Log) -> Self {
        let mut rng = test_rng();
        let Fixture {
            participants,
            schemes,
            ..
        } = scheme_mocks::fixture(&mut rng, NAMESPACE, NUM_VALIDATORS);
        Self {
            participants,
            schemes,
            delay,
            max_pending_acks,
            log,
            _layout: std::marker::PhantomData,
        }
    }
}

/// Start a validator with concrete actor types for `$layout`.
macro_rules! serving_engine {
    ($layout:ty) => {
        impl EngineDefinition for ServingEngine<$layout> {
            type Name = ed25519::PublicKey;
            type Engine = Handle<()>;
            type State = ();

            fn participants(&self) -> Vec<Self::Name> {
                self.participants.clone()
            }

            fn channels(&self) -> Vec<(u64, Quota)> {
                (0..7).map(|channel| (channel, TEST_QUOTA)).collect()
            }

            fn max_message_size(&self) -> u32 {
                let participants = u32::try_from(self.schemes.len()).unwrap();

                // Both QMDB sync actors share one muxed channel, so its payload bound is the sync
                // bound for the wider of the two operations plus the subchannel prefix.
                let op = fixed::Operation::<mmr::Family, sha256::Digest, sha256::Digest>::SIZE.max(
                    immutable::fixed::Operation::<mmr::Family, sha256::Digest, sha256::Digest>::SIZE,
                );
                let qmdb = qmdb_resolver::max_payload_size::<mmr::Family, sha256::Digest>(
                    SYNC_BATCH_SIZE,
                    op,
                );
                max_message_size([
                    simplex::max_payload_size::<MockScheme<ed25519::PublicKey>, sha256::Digest>(
                        participants,
                    ),
                    marshal::max_payload_size::<Standard<Block>, MockScheme<ed25519::PublicKey>>(
                        participants,
                        &(),
                    ),
                    probe::max_payload_size::<Standard<Block>, MockScheme<ed25519::PublicKey>>(
                        participants,
                    ),
                    prefixed(qmdb),
                ])
            }

            async fn init(
                &self,
                ctx: InitContext<'_, Self::Name>,
            ) -> (Self::Engine, Self::State) {
                let InitContext {
                    context,
                    index,
                    delayed,
                    name: public_key,
                    oracle,
                    channels,
                    participants: _,
                    monitor,
                } = ctx;
                let scheme = self.schemes[index].clone();
                let partition_prefix = format!("validator-{index}");
                let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
                let slow = Slow {
                    delay: self.delay,
                    log: self.log.clone(),
                };
                let db_config = (
                    <$layout as Layout>::config(&partition_prefix, page_cache.clone()),
                    slow,
                );

                let mut channels = channels.into_iter();
                let vote_network = channels.next().unwrap();
                let certificate_network = channels.next().unwrap();
                let resolver_network = channels.next().unwrap();
                let backfill_network = channels.next().unwrap();
                let broadcast_network = channels.next().unwrap();
                let qmdb_resolver_network = channels.next().unwrap();
                let probe_network = channels.next().unwrap();

                let (mux, mut mux_handle) = Muxer::new(
                    context.child("qmdb_mux"),
                    qmdb_resolver_network.0,
                    qmdb_resolver_network.1,
                );
                mux.start();
                let qmdb_a_network = mux_handle.register(0).await.unwrap();
                let qmdb_b_network = mux_handle.register(1).await.unwrap();

                let resolver = marshal_resolver::init(
                    context.child("marshal_resolver"),
                    marshal_resolver::Config {
                        name: public_key.clone(),
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(public_key.clone()),
                        mailbox_size: NZUsize!(100),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(100),
                        priority_requests: false,
                        priority_responses: false,
                    },
                    backfill_network,
                );
                let (broadcast_engine, buffer) = buffered::Engine::new(
                    context.child("broadcast"),
                    buffered::Config {
                        name: public_key.clone(),
                        mailbox_size: NZUsize!(100),
                        deque_size: 10,
                        priority: false,
                        codec_config: (),
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(public_key.clone()),
                        strategy: Sequential,
                    },
                );
                broadcast_engine.start(broadcast_network);

                let finalizations_by_height = prunable::Archive::init(
                    context.child("finalizations_by_height"),
                    archive_config(&partition_prefix, "finalizations", page_cache.clone(), ()),
                )
                .await
                .expect("finalization archive must open");
                let finalized_blocks = prunable::Archive::init(
                    context.child("finalized_blocks"),
                    archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
                )
                .await
                .expect("block archive must open");

                let genesis_block = <$layout as Layout>::genesis();
                let startup = context.child("stateful_startup");
                let mut plan =
                    SyncPlan::init(startup.child("plan"), partition_prefix.clone(), ()).await;
                let should_state_sync = plan.should_sync(delayed);
                let provider = ConstantProvider::new(scheme.clone());
                let (probe, probe_mailbox) = Probe::new(ProbeConfig {
                    context: context.child("probe"),
                    provider: provider.clone(),
                    strategy: Sequential,
                    mailbox_size: NZUsize!(100),
                    blocker: oracle.control(public_key.clone()),
                    minimum_epoch: Epoch::zero(),
                    retry_timeout: NZDuration!(Duration::from_millis(100)),
                });
                probe.start(probe_network);
                if should_state_sync {
                    let finalization = probe_mailbox.subscribe().await.expect("probe must deliver a finalization");
                    plan = plan.set_floor(finalization).await;
                }

                let (marshal_actor, marshal_mailbox, floor) =
                    MarshalActor::<_, Standard<Block>, _, _, _, _, _>::init(
                        context.child("marshal"),
                        finalizations_by_height,
                        finalized_blocks,
                        marshal::Config {
                            block_cache: Some(ValueCache::new(NZUsize!(64))),
                            notarization_cache: Some(ValueCache::new(NZUsize!(64))),
                            finalization_cache: Some(ValueCache::new(NZUsize!(64))),
                            provider: provider.clone(),
                            epocher: FixedEpocher::new(EPOCH_LENGTH),
                            start: plan.marshal_start(digested(genesis_block.clone())),
                            partition_prefix: partition_prefix.clone(),
                            mailbox_size: NZUsize!(100),
                            view_retention: ViewDelta::new(10),
                            prunable_items_per_section: NZU64!(10),
                            page_cache: page_cache.clone(),
                            replay_buffer: IO_BUFFER_SIZE,
                            key_write_buffer: IO_BUFFER_SIZE,
                            value_write_buffer: IO_BUFFER_SIZE,
                            block_codec_config: (),
                            max_repair: NZUsize!(10),
                            max_pending_acks: NZUsize!(self.max_pending_acks),
                            strategy: Sequential,
                        },
                    )
                    .await;
                let sync_floor = plan.floor().cloned();

                let publication_context = context.child("publication");
                let (snapshot_publisher, snapshot_subscriber) = crate::stateful::db::Publisher::<
                    crate::stateful::db::SnapshotsOf<SlowSet<$layout>, Ctx>,
                >::new(&publication_context);
                let (snapshot_subscriber_a, snapshot_subscriber_b) = snapshot_subscriber.members();

                // One resolver per member, each typed by the snapshot it serves.
                let (qmdb_actor_a, qmdb_mailbox_a) = qmdb_resolver::Actor::new(
                    context.child("qmdb_resolver_a"),
                    qmdb_resolver::Config {
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(public_key.clone()),
                        operation_codec_config: (),
                        mailbox_size: NZUsize!(100),
                        me: Some(public_key.clone()),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(100),
                        max_serve_ops: SYNC_BATCH_SIZE,
                        priority_requests: false,
                        priority_responses: false,
                    },
                    snapshot_subscriber_a,
                );
                qmdb_actor_a.start(qmdb_a_network);
                let (qmdb_actor_b, qmdb_mailbox_b) = qmdb_resolver::Actor::new(
                    context.child("qmdb_resolver_b"),
                    qmdb_resolver::Config {
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(public_key.clone()),
                        operation_codec_config: (),
                        mailbox_size: NZUsize!(100),
                        me: Some(public_key.clone()),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(100),
                        max_serve_ops: SYNC_BATCH_SIZE,
                        priority_requests: false,
                        priority_responses: false,
                    },
                    snapshot_subscriber_b,
                );
                qmdb_actor_b.start(qmdb_b_network);
                let resolvers = (
                    Recorded {
                        inner: qmdb_mailbox_a,
                        member: 0,
                        log: self.log.clone(),
                    },
                    Recorded {
                        inner: qmdb_mailbox_b,
                        member: 1,
                        log: self.log.clone(),
                    },
                );

                let (stateful_actor, stateful_mailbox) = StatefulActor::new(
                    context.child("stateful"),
                    StatefulConfig {
                        application: ServingApp::<$layout> {
                            genesis: genesis_block.clone(),
                            _layout: std::marker::PhantomData,
                        },
                        db_config,
                        provider: (),
                        marshal: (marshal_mailbox.clone(), floor),
                        mailbox_size: NZUsize!(100),
                        plan,
                        resolvers,
                        snapshot_publisher,
                        sync_config: SyncEngineConfig {
                            fetch_batch_size: NZU64!(16),
                            apply_batch_size: NZU64!(64),
                            max_outstanding_requests: NZUsize!(8),
                        },
                        prune_config: Some(PruneConfig {
                            maintenance_interval: NZUsize!(5),
                            retained_marshal_blocks: 10,
                            retained_qmdb_blocks: 0,
                        }),
                        strategy: Sequential,
                    },
                );

                let deferred = Deferred::new(
                    context.child("deferred"),
                    stateful_mailbox.clone(),
                    marshal_mailbox.clone(),
                    FixedEpocher::new(EPOCH_LENGTH),
                );
                let reporter = ServerTip {
                    inner: stateful_mailbox,
                    log: (index != JOINER).then(|| self.log.clone()),
                };
                let reporters = MonitorReporter::new(public_key.clone(), monitor, reporter);
                marshal_actor.start(reporters, buffer, resolver);
                probe_mailbox.attach(marshal_mailbox.clone());

                // Wait for the initial floor block before starting the joiner.
                if should_state_sync {
                    let finalization = sync_floor.expect("joiner must have a sync floor");
                    marshal_mailbox
                        .subscribe_by_commitment(
                            finalization.proposal.payload,
                            CommitmentFallback::Wait,
                        )
                        .await
                        .expect("sync floor block must be available");
                }
                stateful_actor.start();

                let engine = simplex::Engine::new(
                    context,
                    simplex::Config {
                        scheme,
                        elector: RoundRobin::<Sha256>::default(),
                        blocker: oracle.control(public_key.clone()),
                        automaton: deferred.clone(),
                        relay: deferred.clone(),
                        reporter: deferred,
                        strategy: Sequential,
                        partition: format!("{partition_prefix}-simplex"),
                        mailbox_size: NZUsize!(100),
                        epoch: Epoch::zero(),
                        floor: simplex::config::Floor::Genesis(genesis_block.digest()),
                        views_per_section: NZU64!(16),
                        replay_buffer: IO_BUFFER_SIZE,
                        write_buffer: IO_BUFFER_SIZE,
                        page_cache,
                        leader_timeout: NZDuration!(Duration::from_secs(1)),
                        certification_timeout: Duration::from_secs(2),
                        timeout_retry: NZDuration!(Duration::from_millis(500)),
                        view_retention: ViewDelta::new(10),
                        skip: SkipPolicy::Enabled {
                            timeout: Duration::from_secs(5),
                            budget: simplex::SkipBudget::Participants,
                        },
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_secs(2),
                        forward: ForwardPolicy::Disabled,
                        track_historical_votes: false,
                    },
                );
                (engine.start(vote_network, certificate_network, resolver_network), ())
            }

            fn start(engine: Self::Engine) -> Handle<()> {
                engine
            }
        }
    };
}

serving_engine!(Mixed);
serving_engine!(AllCompact);

/// Exits once the joiner has synced and servers moved a few blocks past it, or once servers are
/// `bound` blocks past the joiner's sync start without it converging.
#[derive(Clone)]
struct SyncedOrBound {
    log: Log,
    bound: u64,
}

impl<S: Send + Sync> ExitCondition<ed25519::PublicKey, S> for SyncedOrBound {
    fn name(&self) -> &str {
        "synced_or_bound"
    }

    fn requires_polling(&self) -> bool {
        true
    }

    fn reached<'a>(
        &'a self,
        _tracker: &'a ProgressTracker<ed25519::PublicKey>,
        _states: &'a [&'a S],
        _target_count: usize,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let events = self.log.0.lock();
            let height = events.servers_height;
            Ok(match (events.synced, events.sync_start) {
                (Some((_, synced, _)), _) => height >= synced + 3,
                (None, Some(started)) => height >= started + self.bound,
                (None, None) => false,
            })
        })
    }
}

/// One run's outcome, printed through `Debug`.
#[derive(Debug)]
struct Outcome {
    /// The anchor height the joiner started syncing from.
    sync_start: Option<u64>,
    /// The joiner's state sync result as (ms, converged height, highest server height).
    synced: Option<(u64, u64, u64)>,
    /// Answered fetches per member.
    served: [usize; 2],
}

fn summarize(log: &Log) -> Outcome {
    let events = log.0.lock();
    Outcome {
        sync_start: events.sync_start,
        synced: events.synced,
        served: events.served,
    }
}

/// The validator that joins late and state-syncs.
const JOINER: usize = 0;

/// Runs one late-joiner simulation and summarizes it.
fn run<L>(delay: Duration, max_pending_acks: usize, seed: u64, bound: u64) -> Outcome
where
    L: Layout,
    ServingEngine<L>: EngineDefinition<Name = ed25519::PublicKey, State = ()>,
{
    let log = Log::default();
    let engine = ServingEngine::<L>::new(delay, max_pending_acks, log.clone());
    let delay_round = delay_first(&engine.participants(), 40);
    PlanBuilder::new(engine)
        .seed(seed)
        .crash(delay_round)
        .timeout(Duration::from_secs(120))
        .exit_condition(SyncedOrBound {
            log: log.clone(),
            bound,
        })
        .run()
        .unwrap();
    summarize(&log)
}

/// The joiner must finish before a server announces a tip this far past its starting height.
const BOUND: u64 = 60;

/// A late joiner must get answers for both members and converge within [`BOUND`] blocks in both the
/// mixed and all-compact layouts.
///
/// Longer barriers use a wider acknowledgement window so servers can keep applying blocks while a
/// sync is in flight.
#[test_group("slow")]
#[test]
fn late_joiner_converges() {
    for (delay_ms, max_pending_acks) in [(0, 2), (100, 4), (250, 8)] {
        let delay = Duration::from_millis(delay_ms);
        for seed in [3u64, 4] {
            for (layout, outcome) in [
                (
                    "all-compact",
                    run::<AllCompact>(delay, max_pending_acks, seed, BOUND),
                ),
                ("mixed", run::<Mixed>(delay, max_pending_acks, seed, BOUND)),
            ] {
                let case = format!(
                    "{layout} delay={delay_ms}ms window={max_pending_acks} seed={seed}: {outcome:?}"
                );
                let Some((_, _, servers)) = outcome.synced else {
                    panic!("joiner must converge ({case})");
                };
                let start = outcome
                    .sync_start
                    .expect("joiner must record its sync start");
                assert!(
                    servers < start + BOUND,
                    "joiner must converge within the block limit ({case})"
                );
                assert!(
                    outcome.served.iter().all(|served| *served > 0),
                    "each member must serve a response ({case})"
                );
            }
        }
    }
}
