use super::{common::*, mocks::digested};
use crate::{
    simulate::{
        engine::{EngineDefinition, InitContext},
        reporter::MonitorReporter,
    },
    stateful::{
        Application, Config as StatefulConfig, ExecutionError, Finality, Input, Proposed,
        PruneConfig, Stateful as StatefulActor, SyncPlan,
        db::{
            DatabaseSet, Merkleized as _, Single, SnapshotsOf, SyncEngineConfig, Unmerkleized as _,
            p2p as qmdb_resolver,
        },
        probe::{self, Config as ProbeConfig, Probe},
    },
};
use commonware_broadcast::buffered;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt as _,
    Write,
};
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable,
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
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digest as _, Digestible, Hasher, Sha256, Signer as _,
    certificate::{ConstantProvider, mocks::Fixture},
    ed25519, sha256,
};
use commonware_p2p::{
    max_message_size,
    utils::mux::{Muxer, prefixed},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    BufMut, Handle, Quota, Spawner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{
    Context as StorageContext,
    archive::prunable,
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{
            Contiguous as _, fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig,
        },
        segmented::value_cache::ValueCache,
    },
    mmr::{self, Location},
    qmdb::{any::unordered::fixed, immutable, sync::Target},
    translator::TwoCap,
};
use commonware_utils::{
    NZDuration, NZU64, NZUsize, non_empty_range, range::NonEmptyRange, test_rng,
};
use futures::StreamExt;
use std::{sync::Arc, time::Duration};

/// The full (journaled) QMDB used as DB-A in the multi-db e2e tests.
type QmdbA<E> =
    fixed::Db<mmr::Family, E, sha256::Digest, sha256::Digest, Sha256, TwoCap, Sequential>;

/// The compact (witness-only) QMDB used as DB-B for bounded recovery, pruning, and state sync.
pub(super) type QmdbB<E> =
    immutable::fixed::CompactDb<mmr::Family, E, sha256::Digest, sha256::Digest, Sha256, Sequential>;

/// A single QMDB database behind a lock.
type DbA<E> = Single<QmdbA<E>>;
type DbB<E> = Single<QmdbB<E>>;

/// A full and a compact QMDB as a tuple.
pub(crate) type MultiDatabaseSet<E> = (DbA<E>, DbB<E>);

/// The set's published snapshots.
type MultiSnapshot<E> = SnapshotsOf<MultiDatabaseSet<E>, E>;

/// Builds the full and compact QMDB configurations used by multi-database tests.
pub(super) fn qmdb_config(
    prefix: &str,
    page_cache: CacheRef,
) -> (
    fixed::Config<TwoCap, Sequential>,
    immutable::fixed::CompactConfig<Sequential>,
) {
    let db_a = fixed::Config {
        merkle: MerkleConfig {
            partition: format!("{prefix}-qmdb-a-mmr-metadata"),
            replay_buffer: IO_BUFFER_SIZE,
            strategy: Sequential,
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{prefix}-qmdb-a-log-journal"),
            items_per_blob: LOG_ITEMS_PER_BLOB,
            page_cache: page_cache.clone(),
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
        },
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(2),
    };

    // One witness entry per section so periodic pruning drops entries.
    let db_b = immutable::fixed::CompactConfig {
        strategy: Sequential,
        witness: VariableLogConfig {
            partition: format!("{prefix}-qmdb-b-witness"),
            items_per_section: NZU64!(1),
            compression: None,
            codec_config: (),
            page_cache,
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
        },
    };
    (db_a, db_b)
}

/// A block carrying state from two QMDB databases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(super) context: Context<sha256::Digest, ed25519::PublicKey>,
    pub(super) parent: sha256::Digest,
    pub(super) height: Height,
    pub(super) root_a: sha256::Digest,
    pub(super) range_a: NonEmptyRange<Location>,
    pub(super) root_b: sha256::Digest,
    pub(super) range_b: NonEmptyRange<Location>,
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.root_a.write(buf);
        self.range_a.write(buf);
        self.root_b.write(buf);
        self.range_b.write(buf);
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.root_a.encode_size()
            + self.range_a.encode_size()
            + self.root_b.encode_size()
            + self.range_b.encode_size()
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            context: Context::read(buf)?,
            parent: sha256::Digest::read(buf)?,
            height: Height::read(buf)?,
            root_a: sha256::Digest::read(buf)?,
            range_a: NonEmptyRange::read(buf)?,
            root_b: sha256::Digest::read(buf)?,
            range_b: NonEmptyRange::read(buf)?,
        })
    }
}

impl Digestible for Block {
    type Digest = sha256::Digest;

    fn digest(&self) -> sha256::Digest {
        Sha256::hash(&[&self.encode()])
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        self.height
    }
}

impl ConsensusBlock for Block {
    fn parent(&self) -> sha256::Digest {
        self.parent
    }
}

impl CertifiableBlock for Block {
    type Context = Context<sha256::Digest, ed25519::PublicKey>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl BoundedBlock for Block {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        Context::<sha256::Digest, ed25519::PublicKey>::MAX_ENCODE_SIZE
            + sha256::Digest::SIZE
            + Height::MAX_ENCODE_SIZE
            + sha256::Digest::SIZE
            + NonEmptyRange::<Location>::MAX_ENCODE_SIZE
            + sha256::Digest::SIZE
            + NonEmptyRange::<Location>::MAX_ENCODE_SIZE
    }
}

impl Block {
    pub(super) fn genesis(
        root_a: sha256::Digest,
        range_a: NonEmptyRange<Location>,
        root_b: sha256::Digest,
        range_b: NonEmptyRange<Location>,
    ) -> Self {
        Self {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::zero(), sha256::Digest::EMPTY),
            },
            parent: sha256::Digest::EMPTY,
            height: Height::zero(),
            root_a,
            range_a,
            root_b,
            range_b,
        }
    }
}

/// A stateful application that writes to two QMDB databases.
///
/// DB-A stores a counter incremented each block.
/// DB-B stores height markers (height -> height_val).
#[derive(Clone)]
pub(super) struct App {
    genesis: Block,
    handoff: Handoff,
}

impl App {
    pub(super) fn new(genesis: Block) -> Self {
        Self {
            genesis,
            handoff: Handoff::default(),
        }
    }

    /// Execute a block against two databases.
    pub(super) async fn execute<E: Spawner + StorageContext>(
        height: Height,
        batches: (
            <DbA<E> as DatabaseSet<E>>::Unmerkleized,
            <DbB<E> as DatabaseSet<E>>::Unmerkleized,
        ),
    ) -> Result<
        (
            <DbA<E> as DatabaseSet<E>>::Merkleized,
            <DbB<E> as DatabaseSet<E>>::Merkleized,
        ),
        ExecutionError,
    > {
        Self::execute_with(
            height,
            batches,
            std::future::ready(()),
            std::future::ready(()),
        )
        .await
    }

    /// Like [`Self::execute`], awaiting `before_keyed` after the last batch read and write and
    /// before the keyed database merkleizes, and `before_compact` between that merkleization
    /// and the compact database's.
    pub(super) async fn execute_with<E: Spawner + StorageContext>(
        height: Height,
        batches: (
            <DbA<E> as DatabaseSet<E>>::Unmerkleized,
            <DbB<E> as DatabaseSet<E>>::Unmerkleized,
        ),
        before_keyed: impl Future<Output = ()> + Send,
        before_compact: impl Future<Output = ()> + Send,
    ) -> Result<
        (
            <DbA<E> as DatabaseSet<E>>::Merkleized,
            <DbB<E> as DatabaseSet<E>>::Merkleized,
        ),
        ExecutionError,
    > {
        let (mut batch_a, batch_b) = batches;

        // DB-A: increment counter and write a height marker, mirroring the single-db app's
        // per-block operation count so its state sync spans the same crash windows.
        let counter = Sha256::hash(&[b"counter"]);
        let current: u64 = batch_a
            .get(&counter)
            .await?
            .map_or(0, |v| digest_to_u64(&v));
        batch_a = batch_a.write(counter, Some(u64_to_digest(current + 1)));
        batch_a = batch_a.write(
            Sha256::hash(&[&height.get().to_be_bytes()]),
            Some(u64_to_digest(height.get())),
        );

        // DB-B: write height marker
        let batch_b = batch_b.set(
            Sha256::hash(&[&height.get().to_be_bytes()]),
            u64_to_digest(height.get()),
        );

        before_keyed.await;
        let merkleized_a = batch_a.merkleize().await?;
        before_compact.await;
        let merkleized_b = batch_b.merkleize().await?;
        Ok((merkleized_a, merkleized_b))
    }
}

impl<E: Spawner + StorageContext> Application<E> for App {
    type Verifier = MockScheme<ed25519::PublicKey>;
    type Context = Context<sha256::Digest, ed25519::PublicKey>;
    type Block = Block;
    type Databases = MultiDatabaseSet<E>;
    type Captured = ();
    type Provider = ();
    type Input = ();

    async fn genesis(&mut self) -> Self::Block {
        self.genesis.clone()
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await else {
            return Ok(None);
        };
        let height = Height::new(parent.height().get() + 1);
        let (merkleized_a, merkleized_b) = Self::execute(height, batches).await?;
        let bounds_b = merkleized_b.bounds();
        let block = Block {
            context: context.1.clone(),
            parent: parent.digest(),
            height,
            root_a: merkleized_a.root(),
            range_a: merkleized_a.target().range,
            root_b: merkleized_b.root(),
            range_b: non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size),
        };
        Ok(Some(Proposed {
            block,
            merkleized: (merkleized_a, merkleized_b),
        }))
    }

    async fn process(
        &mut self,
        _context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        _finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError> {
        let Some(block) = ancestry.peek() else {
            return Ok(None);
        };
        let block = block.inner();
        let (height, range_b) = (block.height(), block.range_b.clone());
        let (merkleized_a, merkleized_b) = Self::execute(height, batches).await?;

        // Database B's sync target covers its root and last commit but not its inactivity floor, so
        // the floor is checked here.
        let bounds_b = merkleized_b.bounds();
        if non_empty_range!(bounds_b.inactivity_floor, bounds_b.tip.size) != range_b {
            return Ok(None);
        }
        Ok(Some((merkleized_a, merkleized_b)))
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        self.handoff.finalized(block.height);
    }

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        (
            Target {
                root: block.root_a,
                range: block.range_a.clone(),
            },
            // Database B is compact, so its target covers only the last commit.
            Target {
                root: block.root_b,
                range: non_empty_range!(block.range_b.end() - 1, block.range_b.end()),
            },
        )
    }
}

/// Multi-database engine definition for the simulation harness.
#[derive(Clone)]
pub(crate) struct MultiDbEngine {
    participants: Vec<ed25519::PublicKey>,
    schemes: Vec<MockScheme<ed25519::PublicKey>>,
    enable_state_sync: bool,
    initial_sync_config: SyncEngineConfig,
    retained_marshal_blocks: usize,
    elector: RoundRobin,
}

impl MultiDbEngine {
    pub(crate) fn new(n: u32) -> Self {
        let mut rng = test_rng();
        let Fixture {
            participants,
            schemes,
            ..
        } = scheme_mocks::fixture(&mut rng, NAMESPACE, n);

        Self {
            participants,
            schemes,
            enable_state_sync: false,
            initial_sync_config: SYNC_CONFIG,
            retained_marshal_blocks: 10,
            elector: RoundRobin::default(),
        }
    }

    pub(crate) fn with_state_sync(mut self) -> Self {
        self.enable_state_sync = true;
        self
    }

    pub(crate) fn with_slow_initial_sync(mut self) -> Self {
        self.initial_sync_config = SLOW_INITIAL_SYNC;
        self.retained_marshal_blocks = SLOW_SYNC_MARSHAL_RETENTION;
        self
    }

    /// Retains enough marshal blocks for a validator restarted without state sync to fetch those
    /// it missed while down.
    pub(crate) fn with_restart_retention(mut self) -> Self {
        self.retained_marshal_blocks = RESTART_MARSHAL_RETENTION;
        self
    }

    /// Sets the leader election. The default rotates the leader every view.
    pub(crate) fn with_elector(mut self, elector: RoundRobin) -> Self {
        self.elector = elector;
        self
    }
}

impl EngineDefinition for MultiDbEngine {
    type Name = ed25519::PublicKey;
    type Engine = Handle<()>;
    type State = MockValidatorState<Standard<Block>>;

    fn participants(&self) -> Vec<Self::Name> {
        self.participants.clone()
    }

    fn channels(&self) -> Vec<(u64, Quota)> {
        vec![
            (0, TEST_QUOTA), // votes
            (1, TEST_QUOTA), // certificates
            (2, TEST_QUOTA), // resolver
            (3, TEST_QUOTA), // backfill
            (4, TEST_QUOTA), // broadcast
            (5, TEST_QUOTA), // qmdb sync resolvers (muxed)
            (6, TEST_QUOTA), // probe
        ]
    }

    fn max_message_size(&self) -> u32 {
        let participants = u32::try_from(self.schemes.len()).unwrap();

        // Both QMDB sync actors share one muxed channel, so its payload bound is the sync bound for
        // the wider of the two operations plus the subchannel prefix.
        let op = fixed::Operation::<mmr::Family, sha256::Digest, sha256::Digest>::SIZE
            .max(immutable::fixed::Operation::<mmr::Family, sha256::Digest, sha256::Digest>::SIZE);
        let qmdb =
            qmdb_resolver::max_payload_size::<mmr::Family, sha256::Digest>(SYNC_BATCH_SIZE, op);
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

    async fn init(&self, ctx: InitContext<'_, Self::Name>) -> (Self::Engine, Self::State) {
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

        let db_config = qmdb_config(&partition_prefix, page_cache.clone());

        // Destructure the 7 channels.
        let mut channels = channels.into_iter();
        let vote_network = channels.next().unwrap();
        let certificate_network = channels.next().unwrap();
        let resolver_network = channels.next().unwrap();
        let backfill_network = channels.next().unwrap();
        let broadcast_network = channels.next().unwrap();
        let qmdb_resolver_network = channels.next().unwrap();
        let probe_network = channels.next().unwrap();

        // Mux the QMDB resolver channel into two subchannels (one per database).
        let (mux, mut mux_handle) = Muxer::new(
            context.child("qmdb_mux"),
            qmdb_resolver_network.0,
            qmdb_resolver_network.1,
        );
        mux.start();
        let qmdb_a_resolver_network = mux_handle.register(0).await.unwrap();
        let qmdb_b_resolver_network = mux_handle.register(1).await.unwrap();

        // Marshal resolver
        let resolver_cfg = marshal_resolver::Config {
            name: public_key.clone(),
            peer_provider: oracle.manager(),
            blocker: oracle.control(public_key.clone()),
            mailbox_size: NZUsize!(100),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = marshal_resolver::init(
            context.child("marshal_resolver"),
            resolver_cfg,
            backfill_network,
        );

        // Buffered broadcast engine
        let broadcast_config = buffered::Config {
            name: public_key.clone(),
            mailbox_size: NZUsize!(100),
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: oracle.control(public_key.clone()),
            strategy: Sequential,
        };
        let (broadcast_engine, buffer) =
            buffered::Engine::new(context.child("broadcast"), broadcast_config);
        broadcast_engine.start(broadcast_network);

        // Prunable archives so marshal pruning takes effect.
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(&partition_prefix, "finalizations", page_cache.clone(), ()),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
        )
        .await
        .expect("failed to initialize blocks archive");

        let (initial_a, initial_b) =
            <MultiDatabaseSet<deterministic::Context> as DatabaseSet<_>>::initial_sync_targets();
        let genesis_block = Block::genesis(
            initial_a.root,
            initial_a.range,
            initial_b.root,
            non_empty_range!(Location::new(0), initial_b.range.end()),
        );

        let stateful_startup_context = context.child("stateful_startup");
        let mut plan = SyncPlan::init(
            stateful_startup_context.child("plan"),
            partition_prefix.clone(),
            (),
        )
        .await;
        let requested = self.enable_state_sync && delayed;
        let should_state_sync = plan.should_sync(requested);

        // A floor persisted by an earlier startup means its state sync was interrupted.
        let state_sync_resumed = plan.floor().is_some();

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
        let mut state_sync_height = if should_state_sync {
            let finalization = probe_mailbox.subscribe().await.expect("probe stopped");
            plan = plan.set_floor(finalization).await;
            None
        } else if requested {
            plan.completed().map(|height| height.get())
        } else {
            None
        };

        // Marshal actor
        let max_pending_acks = NZUsize!(1);
        let marshal_config = marshal::Config {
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
            max_pending_acks,
            strategy: Sequential,
        };
        let (marshal_actor, marshal_mailbox, floor) =
            MarshalActor::<_, Standard<Block>, _, _, _, _, _>::init(
                context.child("marshal"),
                finalizations_by_height,
                finalized_blocks,
                marshal_config,
            )
            .await;
        let sync_floor = plan.floor().cloned();

        // Snapshot publication channel and the QMDB state-sync resolvers (one per
        // database), each serving its member of the published snapshots.
        let publication_context = context.child("publication");
        let (snapshot_publisher, snapshot_subscriber) =
            crate::stateful::db::Publisher::<MultiSnapshot<_>>::new(&publication_context);
        let (snapshot_subscriber_a, snapshot_subscriber_b) = snapshot_subscriber.members();
        let (qmdb_resolver_actor_a, qmdb_sync_resolver_a) = qmdb_resolver::Actor::new(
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
            snapshot_subscriber_a.clone(),
        );
        qmdb_resolver_actor_a.start(qmdb_a_resolver_network);

        let (qmdb_resolver_actor_b, qmdb_sync_resolver_b) = qmdb_resolver::Actor::new(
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
        qmdb_resolver_actor_b.start(qmdb_b_resolver_network);

        // Stateful actor
        let application = App::new(genesis_block.clone());
        let handoff = application.handoff.clone();
        let (stateful_actor, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application,
                db_config,
                provider: (),
                marshal: (marshal_mailbox.clone(), floor),
                mailbox_size: NZUsize!(100),
                plan,
                resolvers: (qmdb_sync_resolver_a, qmdb_sync_resolver_b),
                snapshot_publisher,
                sync_config: if state_sync_resumed {
                    SYNC_CONFIG
                } else {
                    self.initial_sync_config
                },
                prune_config: Some(PruneConfig {
                    maintenance_interval: NZUsize!(5),
                    retained_marshal_blocks: self.retained_marshal_blocks,
                    retained_qmdb_blocks: 0,
                }),
                strategy: Sequential,
            },
        );

        if requested {
            handoff.watch(&context, &stateful_mailbox);
        }

        // Observe the first readable operation in the full QMDB.
        // The compact db keeps no operation history to observe.
        let pruning_boundary: PruningBoundary = Arc::new(move || {
            snapshot_subscriber_a
                .latest()
                .map(|snapshot| snapshot.bounds().start)
        });

        // Deferred wrapper
        let deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal_mailbox.clone(),
            FixedEpocher::new(EPOCH_LENGTH),
        );

        // Marshal reporter: stateful mailbox, wrapped by monitor.
        let marshal_reporters = MonitorReporter::new(public_key.clone(), monitor, stateful_mailbox);

        // Start marshal actor with monitored reporters.
        marshal_actor.start(marshal_reporters, buffer, resolver);

        // Attach the marshal to probe, entering service. A syncing node has
        // already consumed its floor above; a source attaches without ever soliciting peers.
        probe_mailbox.attach(marshal_mailbox.clone());

        if should_state_sync {
            let finalization = sync_floor.expect("sync floor missing");
            let block = marshal_mailbox
                .subscribe_by_commitment(finalization.proposal.payload, CommitmentFallback::Wait)
                .await
                .expect("sync floor block must be available");
            state_sync_height = Some(block.height().get());
        }

        // Initialize stateful from marshal's processed frontier.
        stateful_actor.start();

        // Simplex engine
        let simplex_config = simplex::Config {
            scheme,
            elector: self.elector.clone(),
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
        };

        let engine = simplex::Engine::new(context, simplex_config);
        let handle = engine.start(vote_network, certificate_network, resolver_network);

        (
            handle,
            MockValidatorState {
                marshal: marshal_mailbox,
                state_sync_resumed,
                state_sync_height,
                handoff,
                pruning_boundary,
            },
        )
    }

    fn start(engine: Self::Engine) -> Handle<()> {
        engine
    }
}
