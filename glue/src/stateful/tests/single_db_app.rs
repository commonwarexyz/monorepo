use self::epochs::{Boundary, EPOCH_SIZE, Inspect, Node, Observations, Traffic};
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
            DatabaseSet, ManagedDb as _, Merkleized as _, Single, SyncEngineConfig,
            Unmerkleized as _, p2p as qmdb_resolver,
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
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Heightable, Reporters,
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
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digest as _, Digestible, Hasher, Sha256, Signer as _,
    certificate::{ConstantProvider, Provider, ScopeCfg, mocks::Fixture},
    ed25519, sha256,
};
use commonware_p2p::{max_message_size, utils::mux};
use commonware_parallel::Sequential;
use commonware_runtime::{
    BufMut, Handle, Quota, Spawner, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{
    Context as StorageContext,
    archive::{Archive as _, Identifier as ArchiveIdentifier, prunable},
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{Contiguous as _, fixed::Config as FixedLogConfig},
        segmented::value_cache::ValueCache,
    },
    mmr::{self, Location},
    qmdb::{any::unordered::fixed, sync::Target},
    translator::TwoCap,
};
use commonware_utils::{NZDuration, NZU64, NZUsize, range::NonEmptyRange, sync::Mutex, test_rng};
use futures::StreamExt;
use std::{marker::PhantomData, sync::Arc, time::Duration};

mod epochs;

const LEADER_TIMEOUT: Duration = Duration::from_secs(1);

/// The QMDB database type used by the single-db e2e tests.
pub(super) type Qmdb<E> =
    fixed::Db<mmr::Family, E, sha256::Digest, sha256::Digest, Sha256, TwoCap, Sequential>;

pub(crate) type SingleDatabaseSet<E> = Single<Qmdb<E>>;

/// Builds the QMDB configuration used by single-database tests.
pub(super) fn qmdb_config(prefix: &str, page_cache: CacheRef) -> fixed::Config<TwoCap, Sequential> {
    fixed::Config {
        merkle: MerkleConfig {
            partition: format!("{prefix}-qmdb-mmr-metadata"),
            replay_buffer: IO_BUFFER_SIZE,
            strategy: Sequential,
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{prefix}-qmdb-log-journal"),
            items_per_blob: LOG_ITEMS_PER_BLOB,
            page_cache,
            write_buffer: IO_BUFFER_SIZE,
            replay_buffer: IO_BUFFER_SIZE,
        },
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(2),
    }
}

/// A block carrying key-value mutations with embedded consensus context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(super) context: Context<sha256::Digest, ed25519::PublicKey>,
    pub(super) parent: sha256::Digest,
    pub(super) height: Height,
    pub(super) state_root: sha256::Digest,
    pub(super) range: NonEmptyRange<Location>,
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.state_root.write(buf);
        self.range.write(buf);
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.state_root.encode_size()
            + self.range.encode_size()
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            context: Context::read(buf)?,
            parent: sha256::Digest::read(buf)?,
            height: Height::read(buf)?,
            state_root: sha256::Digest::read(buf)?,
            range: NonEmptyRange::read(buf)?,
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
    }
}

impl Block {
    pub(super) fn genesis(state_root: sha256::Digest, range: NonEmptyRange<Location>) -> Self {
        Self {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::zero(), sha256::Digest::EMPTY),
            },
            parent: sha256::Digest::EMPTY,
            height: Height::zero(),
            state_root,
            range,
        }
    }
}

/// A stateful application that increments a counter each block.
#[derive(Clone)]
pub(super) struct App<S = MockScheme<ed25519::PublicKey>> {
    scheme: PhantomData<S>,
    handoff: Handoff,
    observations: Option<Arc<Mutex<Observations>>>,
    genesis: Block,
}

impl<S> App<S> {
    pub(super) fn new(genesis: Block) -> Self {
        Self {
            genesis,
            scheme: PhantomData,
            handoff: Handoff::default(),
            observations: None,
        }
    }
}

impl App {
    /// Execute a block: increment "counter" and write `height -> height_val`.
    pub(super) async fn execute<E: Spawner + StorageContext>(
        height: Height,
        batches: <SingleDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
    ) -> Result<<SingleDatabaseSet<E> as DatabaseSet<E>>::Merkleized, ExecutionError> {
        Self::execute_with(height, batches, std::future::ready(())).await
    }

    /// Like [`Self::execute`], awaiting `before_merkleize` after the last batch read and write and
    /// before the merkleization.
    pub(super) async fn execute_with<E: Spawner + StorageContext>(
        height: Height,
        mut batches: <SingleDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        before_merkleize: impl Future<Output = ()> + Send,
    ) -> Result<<SingleDatabaseSet<E> as DatabaseSet<E>>::Merkleized, ExecutionError> {
        let counter = Sha256::hash(&[b"counter"]);
        let current: u64 = batches
            .get(&counter)
            .await?
            .map_or(0, |v| digest_to_u64(&v));
        batches = batches.write(counter, Some(u64_to_digest(current + 1)));
        batches = batches.write(
            Sha256::hash(&[&height.get().to_be_bytes()]),
            Some(u64_to_digest(height.get())),
        );
        before_merkleize.await;
        Ok(batches.merkleize().await?)
    }
}

impl<E, S> Application<E> for App<S>
where
    E: Spawner + StorageContext,
    S: simplex::scheme::CertificateVerifier<
            sha256::Digest,
            Certificate: Read<Cfg: ScopeCfg<Epoch>>,
        >,
{
    type Verifier = S;
    type Context = Context<sha256::Digest, ed25519::PublicKey>;
    type Block = Block;
    type Databases = SingleDatabaseSet<E>;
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
        let merkleized = App::execute(height, batches).await?;
        let block = Block {
            context: context.1.clone(),
            parent: parent.digest(),
            height,
            state_root: merkleized.root(),
            range: merkleized.target().range,
        };
        Ok(Some(Proposed { block, merkleized }))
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
        let height = block.height();
        Ok(Some(App::execute(height, batches).await?))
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
        readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        self.handoff.finalized(block.height);
        if let Some(observations) = &self.observations {
            let applied = readers.read().await.unwrap().sync_target();
            assert_eq!(applied, <Self as Application<E>>::sync_targets(block));
            observations.lock().applied.insert(block.height);
        }
    }

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        Target {
            root: block.state_root,
            range: block.range.clone(),
        }
    }
}

/// Engine definition implementing `EngineDefinition` for the simulation harness.
#[derive(Clone)]
pub(crate) struct SingleDbEngine<
    P: Provider = ConstantProvider<MockScheme<ed25519::PublicKey>, Epoch>,
> where
    P::Verifier: simplex::scheme::Scheme<sha256::Digest, Name = ed25519::PublicKey>,
{
    participants: Vec<ed25519::PublicKey>,
    providers: Vec<P>,
    epochs: Option<Vec<Node<P::Verifier>>>,
    enable_state_sync: bool,
    initial_sync_config: SyncEngineConfig,
    retained_marshal_blocks: usize,
    elector: RoundRobin,
}

impl SingleDbEngine {
    pub(crate) fn new(n: u32) -> Self {
        let mut rng = test_rng();
        let Fixture {
            participants,
            schemes,
            ..
        } = scheme_mocks::fixture(&mut rng, NAMESPACE, n);

        Self {
            participants,
            providers: schemes.into_iter().map(ConstantProvider::new).collect(),
            epochs: None,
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

impl<P, S> EngineDefinition for SingleDbEngine<P>
where
    P: Provider<Scope = Epoch, Verifier = S>,
    S: simplex::scheme::Scheme<sha256::Digest, Name = ed25519::PublicKey>,
{
    type Name = ed25519::PublicKey;
    type Engine = Handle<()>;
    type State = MockValidatorState<Standard<Block>, S>;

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
            (5, TEST_QUOTA), // qmdb sync resolver
            (6, TEST_QUOTA), // probe
        ]
    }

    fn max_message_size(&self) -> u32 {
        let participants = u32::try_from(self.participants.len()).unwrap();
        let mut consensus = simplex::max_payload_size::<S, sha256::Digest>(participants);
        if self.epochs.is_some() {
            consensus = mux::prefixed(consensus);
        }
        let qmdb = qmdb_resolver::max_payload_size::<mmr::Family, sha256::Digest>(
            SYNC_BATCH_SIZE,
            fixed::Operation::<mmr::Family, sha256::Digest, sha256::Digest>::SIZE,
        );
        max_message_size([
            consensus,
            marshal::max_payload_size::<Standard<Block>, S>(participants, &()),
            probe::max_payload_size::<Standard<Block>, S>(participants),
            qmdb,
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

        let provider = self.providers[index].clone();
        let node = self.epochs.as_ref().map(|nodes| nodes[index].clone());
        let control = oracle.control(public_key.clone());
        let epocher = FixedEpocher::new(if node.is_some() {
            EPOCH_SIZE
        } else {
            EPOCH_LENGTH
        });
        let mut peers = if node.is_some() {
            control.reset_peer_sets();
            control.manager()
        } else {
            oracle.manager()
        };

        let partition_prefix = format!("validator-{index}");
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);

        // QMDB database config (created by Stateful::start)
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

        // Marshal resolver
        let resolver_cfg = marshal_resolver::Config {
            name: public_key.clone(),
            peer_provider: peers.clone(),
            blocker: control.clone(),
            mailbox_size: NZUsize!(100),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = marshal_resolver::init(
            context.child("marshal_resolver"),
            resolver_cfg,
            Inspect::wrap(backfill_network, node.as_ref(), Traffic::Backfill),
        );

        // Buffered broadcast engine
        let broadcast_config = buffered::Config {
            name: public_key.clone(),
            mailbox_size: NZUsize!(100),
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: peers.clone(),
            blocker: control.clone(),
            strategy: Sequential,
        };
        let (broadcast_engine, buffer) =
            buffered::Engine::new(context.child("broadcast"), broadcast_config);
        broadcast_engine.start(broadcast_network);

        // Prunable archives so marshal pruning takes effect.
        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                &partition_prefix,
                "finalizations",
                page_cache.clone(),
                provider.certificate_codec_config_unbounded(),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");

        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
        )
        .await
        .expect("failed to initialize blocks archive");

        let initial_target =
            <SingleDatabaseSet<deterministic::Context> as DatabaseSet<_>>::initial_sync_targets();
        let genesis_block = Block::genesis(initial_target.root, initial_target.range);

        let stateful_startup_context = context.child("stateful_startup");
        let mut plan = SyncPlan::init(
            stateful_startup_context.child("plan"),
            partition_prefix.clone(),
            provider.certificate_codec_config_unbounded(),
        )
        .await;
        let requested = self.enable_state_sync && delayed;
        let should_state_sync = plan.should_sync(requested);

        // A floor persisted by an earlier startup means its state sync was interrupted.
        let state_sync_resumed = plan.floor().is_some();

        let minimum_epoch = plan
            .floor()
            .filter(|_| node.is_some())
            .map_or(Epoch::zero(), |f| f.round().epoch());
        if let Some(node) = &node {
            node.track(&mut peers, 0, &provider.verifier(minimum_epoch).unwrap());
        }
        let (probe, probe_mailbox) = Probe::new(ProbeConfig {
            context: context.child("probe"),
            provider: provider.clone(),
            strategy: Sequential,
            mailbox_size: NZUsize!(100),
            blocker: control.clone(),
            minimum_epoch,
            retry_timeout: NZDuration!(Duration::from_millis(100)),
        });
        probe.start(Inspect::wrap(probe_network, node.as_ref(), Traffic::Probe));
        let mut state_sync_height = if should_state_sync {
            let finalization = probe_mailbox.subscribe().await.expect("probe stopped");
            if let Some(node) = &node {
                node.wait_for_crossing(&context).await;
            }
            let selected = finalization.proposal.payload;
            plan = plan.set_floor(finalization).await;
            if let Some(node) = &node {
                node.observations
                    .lock()
                    .syncs
                    .push((selected, plan.floor().unwrap().proposal.payload));
            }
            None
        } else if requested {
            plan.completed().map(|height| height.get())
        } else {
            None
        };

        // Inspect the reopened archive before marshal or any peer can repair it.
        if let Some(node) = &node {
            let heights: Vec<_> = node.observations.lock().archive.keys().copied().collect();
            for height in heights {
                let present = finalized_blocks
                    .has(ArchiveIdentifier::Index(height))
                    .await
                    .unwrap();
                node.observations.lock().archive.insert(height, present);
            }
        }

        // Marshal actor
        let max_pending_acks = NZUsize!(1);
        let marshal_config = marshal::Config {
            block_cache: Some(ValueCache::new(NZUsize!(64))),
            notarization_cache: Some(ValueCache::new(NZUsize!(64))),
            finalization_cache: Some(ValueCache::new(NZUsize!(64))),
            provider: provider.clone(),
            epocher: epocher.clone(),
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

        // Snapshot publication channel and the QMDB state-sync resolver serving from it.
        let publication_context = context.child("publication");
        let (snapshot_publisher, snapshot_subscriber) =
            crate::stateful::db::Publisher::new(&publication_context);
        let (qmdb_resolver_actor, qmdb_sync_resolver) = qmdb_resolver::Actor::new(
            context.child("qmdb_resolver"),
            qmdb_resolver::Config {
                peer_provider: peers.clone(),
                blocker: control.clone(),
                operation_codec_config: (),
                mailbox_size: NZUsize!(100),
                me: Some(public_key.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                max_serve_ops: SYNC_BATCH_SIZE,
                priority_requests: false,
                priority_responses: false,
            },
            snapshot_subscriber.clone(),
        );
        let _qmdb_resolver_handle = qmdb_resolver_actor.start(Inspect::wrap(
            qmdb_resolver_network,
            node.as_ref(),
            Traffic::Sync,
        ));

        // Stateful actor
        let mut application = App::<S>::new(genesis_block.clone());
        let handoff = application.handoff.clone();
        let mut retention = self.retained_marshal_blocks;
        if let Some(node) = &node {
            application.observations = Some(node.observations.clone());
            let mut seen = node.observations.lock();
            seen.boots
                .push((floor.processed().map(|p| p.height()), plan.completed()));
            if seen.prune {
                retention = 0;
            }
        }
        let (stateful_actor, stateful_mailbox) = StatefulActor::new(
            context.child("stateful"),
            StatefulConfig {
                application,
                db_config,
                provider: (),
                marshal: (marshal_mailbox.clone(), floor),
                mailbox_size: NZUsize!(100),
                plan,
                resolvers: qmdb_sync_resolver,
                snapshot_publisher,
                sync_config: if state_sync_resumed {
                    SYNC_CONFIG
                } else {
                    self.initial_sync_config
                },
                prune_config: Some(PruneConfig {
                    maintenance_interval: NZUsize!(5),
                    retained_marshal_blocks: retention,
                    retained_qmdb_blocks: 0,
                }),
                strategy: Sequential,
            },
        );

        if requested && node.is_none() {
            handoff.watch(&context, &stateful_mailbox);
        }

        // Observe the first readable operation after pruning.
        let pruning_boundary: PruningBoundary = Arc::new(move || {
            snapshot_subscriber
                .latest()
                .map(|snapshot| snapshot.bounds().start)
        });

        // Deferred wrapper
        let deferred = Deferred::new(
            context.child("deferred"),
            stateful_mailbox.clone(),
            marshal_mailbox.clone(),
            epocher.clone(),
        );

        // Marshal reporter: stateful mailbox, wrapped by monitor.
        let (boundary, boundaries) = Boundary::channel(epocher.clone());
        let reporters =
            Reporters::<_, Boundary>::from((stateful_mailbox, node.as_ref().map(|_| boundary)));
        let marshal_reporters = MonitorReporter::new(public_key.clone(), monitor, reporters);

        // Start marshal actor with monitored reporters.
        marshal_actor.start(marshal_reporters, buffer, resolver);

        // Attach the marshal to probe, entering service. A syncing node has
        // already consumed its floor above; a source attaches without ever soliciting peers.
        probe_mailbox.attach(marshal_mailbox.clone());

        if should_state_sync && node.is_none() {
            let finalization = sync_floor.as_ref().expect("sync floor missing");
            let block = marshal_mailbox
                .subscribe_by_commitment(finalization.proposal.payload, CommitmentFallback::Wait)
                .await
                .expect("sync floor block must be available");
            state_sync_height = Some(block.height().get());
        }

        // Initialize stateful from marshal's processed frontier.
        stateful_actor.start();

        // Keep the journal partition stable across reboots of the same epoch.
        let elector = self.elector.clone();
        let make_engine = move |context, epoch: Epoch, floor, scheme: S| {
            let simplex_config = simplex::Config {
                scheme,
                elector: elector.clone(),
                blocker: control.clone(),
                automaton: deferred.clone(),
                relay: deferred.clone(),
                reporter: deferred.clone(),
                strategy: Sequential,
                partition: if epoch == Epoch::zero() {
                    format!("{partition_prefix}-simplex")
                } else {
                    format!("{partition_prefix}-simplex-{epoch}")
                },
                mailbox_size: NZUsize!(3),
                epoch,
                floor,
                views_per_section: NZU64!(16),
                replay_buffer: IO_BUFFER_SIZE,
                write_buffer: IO_BUFFER_SIZE,
                page_cache: page_cache.clone(),
                leader_timeout: NZDuration!(LEADER_TIMEOUT),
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

            simplex::Engine::new(context, simplex_config)
        };

        let handle = if let Some(node) = node {
            let recovered = floor.processed().map_or(Epoch::zero(), |processed| {
                epocher
                    .containing(processed.height().next())
                    .unwrap()
                    .epoch()
            });
            let (epoch, anchor) = node.start(recovered, sync_floor, genesis_block.digest());
            let marshal = marshal_mailbox.clone();
            context.spawn(move |context| async move {
                let mut driver = epochs::Driver::new(
                    &context,
                    boundaries,
                    vote_network,
                    certificate_network,
                    resolver_network,
                );
                let mut epoch = epoch;
                let mut anchor = anchor;
                let mut active: Option<Handle<()>> = None;
                let mut ack = None;
                loop {
                    let scheme = provider.verifier(epoch).expect("missing committee");
                    node.track(&mut peers, epoch.get() + 1, &scheme);
                    let engine = make_engine(
                        context.child("simplex").with_attribute("epoch", epoch),
                        epoch,
                        anchor,
                        scheme.as_ref().clone(),
                    );
                    let (votes, certificates, resolver) = driver.register(epoch).await;
                    let handle = engine.start(votes, certificates, resolver);
                    if let Some(old) = active.replace(handle) {
                        old.abort();
                    }
                    node.entered(epoch, &scheme, ack.take());

                    // Only a delivered boundary can authorize the next engine.
                    let (digest, acknowledgement) =
                        driver.next(epoch, &marshal, active.as_mut().unwrap()).await;
                    epoch = epoch.next();
                    anchor = node.save_boundary(epoch, digest);
                    ack = Some(acknowledgement);
                }
            })
        } else {
            let scheme = provider.verifier(Epoch::zero()).unwrap();
            make_engine(
                context,
                Epoch::zero(),
                simplex::Floor::Genesis(genesis_block.digest()),
                scheme.as_ref().clone(),
            )
            .start(vote_network, certificate_network, resolver_network)
        };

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
