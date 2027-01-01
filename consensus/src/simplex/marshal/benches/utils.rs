//! A marshal actor on prunable archives for the marshal benchmarks.
//!
//! Every sample runs on its own runtime and its own storage directory, which is removed when
//! the sample ends. The directory is created under the system temporary directory, so point
//! `TMPDIR` at the disk to measure.

use commonware_actor::Feedback;
use commonware_bench::Inputs;
use commonware_codec::{EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt as _, Write};
use commonware_consensus::{
    Heightable, Reporter,
    simplex::{
        marshal::{
            Config, Start, Update,
            core::{Actor, Buffer, Mailbox, Processed},
            resolver::handler::{self, Annotation, Handler, Key},
            standard::Standard,
            store::{Blocks, Certificates},
        },
        scheme::ed25519,
        types::{Activity, Finalization, Finalize, Proposal},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible, Hasher, Sha256,
    certificate::{ConstantProvider, mocks::Fixture},
    ed25519::PublicKey,
    sha256::Digest,
};
use commonware_p2p::Recipients;
use commonware_parallel::Sequential;
use commonware_resolver::{Fetch, Resolver, TargetedResolver, p2p::Producer as _};
use commonware_runtime::{
    Handle, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{Config as RuntimeConfig, Context, Runner},
    utils::reschedule,
};
use commonware_storage::{
    archive::prunable, journal::segmented::value_cache::ValueCache, translator::EightCap,
};
use commonware_utils::{
    NZU16, NZU64, NZUsize,
    channel::{mpsc, oneshot},
    non_empty,
    sync::Mutex,
    test_rng,
    vec::NonEmptyVec,
};
use rand::{Rng as _, RngExt as _, SeedableRng as _, rngs::StdRng};
use std::{
    future::Future,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

/// Bytes of payload in every block.
const PAYLOAD: usize = 1024;

/// Worker threads of the runtime, enough for the actor, the reader task and the callers.
const WORKERS: NonZeroUsize = NZUsize!(8);

/// Requests a mailbox holds before it overflows.
const MAILBOX: usize = 1024;

/// Values each archive's value cache holds.
const VALUE_CACHE_SIZE: NonZeroUsize = NZUsize!(1_024);

/// Namespace of the validators' signatures.
const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MARSHAL_BENCH";

/// The certificate scheme of the validators.
type Scheme = ed25519::Scheme<PublicKey>;

/// The marshal variant under test.
pub type Variant = Standard<Block>;

/// A finalization of a [Block].
pub type Finalized = Finalization<Scheme, Digest>;

/// A block with an opaque payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    parent: Digest,
    height: Height,
    payload: Vec<u8>,
}

impl Write for Block {
    fn write(&self, writer: &mut impl bytes::BufMut) {
        self.parent.write(writer);
        self.height.write(writer);
        self.payload.write(writer);
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.parent.encode_size() + self.height.encode_size() + self.payload.encode_size()
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(reader: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let parent = Digest::read(reader)?;
        let height = Height::read(reader)?;
        let payload = Vec::read_cfg(reader, &(RangeCfg::from(..=PAYLOAD), ()))?;
        Ok(Self {
            parent,
            height,
            payload,
        })
    }
}

impl Digestible for Block {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[
            self.parent.as_ref(),
            &self.height.get().to_be_bytes(),
            &self.payload,
        ])
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        self.height
    }
}

impl commonware_consensus::Block for Block {
    fn parent(&self) -> Digest {
        self.parent
    }
}

/// One chain of finalized blocks shared by every sample, extended on demand.
struct Chain {
    schemes: Vec<Scheme>,
    genesis: Digested<Block>,
    /// The block at height `index + 1` and its finalization.
    finalized: Vec<(Digested<Block>, Finalized)>,
}

static CHAIN: LazyLock<Mutex<Chain>> = LazyLock::new(|| {
    let Fixture { schemes, .. } = ed25519::fixture(&mut test_rng(), NAMESPACE, 4);
    let genesis = Block {
        parent: Sha256::hash(&[b"genesis"]),
        height: Height::zero(),
        payload: Vec::new(),
    };
    let digest = genesis.digest();
    Mutex::new(Chain {
        schemes,
        genesis: Digested::precomputed(genesis, digest),
        finalized: Vec::new(),
    })
});

/// Returns the genesis block of the chain.
pub fn genesis() -> Digested<Block> {
    CHAIN.lock().genesis.clone()
}

/// Returns the block at `height`, which is above genesis, and its finalization.
pub fn finalized(height: u64) -> (Digested<Block>, Finalized) {
    let mut chain = CHAIN.lock();
    while (chain.finalized.len() as u64) < height {
        // Extend the chain by one block, finalized in the view equal to its height.
        let parent = chain
            .finalized
            .last()
            .map_or_else(|| chain.genesis.digest(), |(block, _)| block.digest());
        let view = chain.finalized.len() as u64 + 1;
        let mut payload = vec![0; PAYLOAD];
        StdRng::seed_from_u64(view).fill_bytes(&mut payload);
        let block = Block {
            parent,
            height: Height::new(view),
            payload,
        };
        let digest = block.digest();
        let proposal = Proposal::new(
            Round::new(Epoch::zero(), View::new(view)),
            View::new(view - 1),
            digest,
        );
        let finalizes: Vec<_> = chain.schemes[..3]
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("validator must sign"))
            .collect();
        let finalization =
            Finalization::from_finalizes(&chain.schemes[0], non_empty![@&finalizes], &Sequential)
                .expect("a quorum must assemble");
        chain
            .finalized
            .push((Digested::precomputed(block, digest), finalization));
    }
    chain.finalized[height as usize - 1].clone()
}

/// Reports every delivered block's height and acknowledges it at once.
#[derive(Clone)]
struct Application {
    delivered: mpsc::UnboundedSender<Height>,
}

impl Reporter for Application {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            let _ = self.delivered.send(block.height());
            commonware_utils::Acknowledgement::acknowledge(ack);
        }
        Feedback::Ok
    }
}

/// Serves the blocks a benchmark inserts to the actor, as a broadcast buffer serves blocks
/// received from peers.
#[derive(Clone, Default)]
pub struct Buffered {
    block: Arc<Mutex<Option<Digested<Block>>>>,
}

impl Buffer<Variant> for Buffered {
    type Name = PublicKey;

    async fn find_by_digest(&self, digest: Digest) -> Option<Digested<Block>> {
        self.block
            .lock()
            .as_ref()
            .filter(|block| block.digest() == digest)
            .cloned()
    }

    async fn find_by_commitment(&self, commitment: Digest) -> Option<Digested<Block>> {
        self.find_by_digest(commitment).await
    }

    fn subscribe_by_digest(&self, _: Digest) -> Option<oneshot::Receiver<Digested<Block>>> {
        None
    }

    fn subscribe_by_commitment(&self, _: Digest) -> Option<oneshot::Receiver<Digested<Block>>> {
        None
    }

    fn send(&self, _: Round, _: Digested<Block>, _: Recipients<PublicKey>) {}
}

/// A resolver that fetches nothing. The chain has no gaps, so the actor needs no peer.
#[derive(Clone)]
struct Offline;

impl Resolver for Offline {
    type Key = Key<Digest>;
    type Subscriber = Annotation;

    fn fetch<F>(&mut self, _: F) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }

    fn fetch_all<F>(&mut self, _: impl IntoIterator<Item = F>) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }

    fn retain(
        &mut self,
        _: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
    ) -> Feedback {
        Feedback::Ok
    }
}

impl TargetedResolver for Offline {
    type Name = PublicKey;

    fn fetch_targeted(
        &mut self,
        _: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        _: NonEmptyVec<Self::Name>,
    ) -> Feedback {
        Feedback::Ok
    }

    fn fetch_all_targeted<F>(
        &mut self,
        _: impl IntoIterator<Item = (F, NonEmptyVec<Self::Name>)>,
    ) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }
}

/// Finalizes the next block of the chain and waits for its delivery, one block at a time.
pub struct Finalizer {
    mailbox: Mailbox<Scheme, Variant>,
    buffer: Buffered,
    delivered: mpsc::UnboundedReceiver<Height>,
    next: u64,
}

impl Finalizer {
    /// Waits until the application received the block at `height`.
    async fn delivered(&mut self, height: u64) {
        while self.delivered.recv().await.expect("marshal must run") != Height::new(height) {}
    }

    /// Makes the next block available, reports its finalization and returns the time until
    /// the application received the block.
    pub async fn finalize(&mut self) -> Duration {
        // Build the block and its finalization outside the timed region.
        let (block, finalization) = finalized(self.next);
        *self.buffer.block.lock() = Some(block);

        // Time from the report to the delivery.
        let start = Instant::now();
        let _ = self.mailbox.report(Activity::Finalization(finalization));
        self.delivered(self.next).await;
        let elapsed = start.elapsed();

        *self.buffer.block.lock() = None;
        self.next += 1;
        elapsed
    }

    /// Finalizes blocks until aborted, so the actor keeps storing and syncing. [stop] the
    /// returned task before the [Node] is dropped.
    pub fn run(mut self, context: Context) -> Handle<()> {
        context.spawn(move |_| async move {
            loop {
                self.finalize().await;
            }
        })
    }
}

/// A running marshal actor that delivered every stored block.
pub struct Node {
    /// Mailbox of the actor.
    mailbox: Mailbox<Scheme, Variant>,
    /// Hands the actor a peer's request, as the resolver engine does.
    peers: Handler<Digest>,
    /// Number of blocks above genesis stored before the actor started.
    stored: u64,
}

/// Returns the configuration of a prunable archive in the partitions named after `name`, that
/// caches its values in `value_cache`.
fn archive<C, V>(
    name: &str,
    codec_config: C,
    page_cache: CacheRef,
    value_cache: ValueCache<V>,
) -> prunable::Config<EightCap, C, V> {
    prunable::Config {
        value_cache: Some(value_cache),
        translator: EightCap,
        metadata_partition: format!("{name}-metadata"),
        key_partition: format!("{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{name}-value"),
        compression: None,
        codec_config,
        items_per_section: NZU64!(1024),
        key_write_buffer: NZUsize!(1 << 16),
        value_write_buffer: NZUsize!(1 << 20),
        replay_buffer: NZUsize!(1 << 20),
    }
}

/// Opens the two prunable archives the actor stores finalized data in, caching their values in
/// `finalization_cache` and `block_cache`.
async fn archives(
    context: &Context,
    page_cache: CacheRef,
    finalization_cache: &ValueCache<Finalized>,
    block_cache: &ValueCache<Arc<Block>>,
) -> (
    prunable::Archive<EightCap, Context, Digest, Finalized>,
    prunable::Archive<EightCap, Context, Digest, Arc<Block>>,
) {
    let certificates = prunable::Archive::init(
        context.child("finalizations"),
        archive(
            "finalizations",
            Scheme::certificate_codec_config_unbounded(),
            page_cache.clone(),
            finalization_cache.clone(),
        ),
    )
    .await
    .expect("finalization archive must open");
    let blocks = prunable::Archive::init(
        context.child("blocks"),
        archive("blocks", (), page_cache, block_cache.clone()),
    )
    .await
    .expect("block archive must open");
    (certificates, blocks)
}

impl Node {
    /// Stores `stored` finalized blocks, starts marshal on them and waits until the
    /// application received all of them. Also returns the finalizer of the blocks above them.
    pub async fn start(context: &Context, stored: u64) -> (Self, Finalizer) {
        // Store the chain and make it durable, as marshal expects of the stores it is given.
        let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(8192));
        let finalization_cache = ValueCache::new(VALUE_CACHE_SIZE);
        let block_cache = ValueCache::new(VALUE_CACHE_SIZE);
        let (mut certificates, mut blocks) = archives(
            context,
            page_cache.clone(),
            &finalization_cache,
            &block_cache,
        )
        .await;
        for height in 1..=stored {
            let (block, finalization) = finalized(height);
            let digest = block.digest();
            certificates = Certificates::put(certificates, block.height(), digest, &finalization)
                .await
                .expect("finalization must be stored");
            blocks = Blocks::put(blocks, digest, &block.into())
                .await
                .expect("block must be stored");
        }
        let certificates = Certificates::sync(certificates)
            .await
            .expect("finalizations must sync");
        let blocks = Blocks::sync(blocks).await.expect("blocks must sync");

        // Start marshal with an application that acknowledges every block at once.
        let provider = ConstantProvider::<Scheme, Epoch>::new(CHAIN.lock().schemes[0].clone());
        let (actor, mailbox, _) = Actor::<_, Variant, _, _, _, _, _>::init(
            context.child("marshal"),
            certificates,
            blocks,
            Config {
                block_cache: Some(block_cache),
                notarization_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                finalization_cache: Some(finalization_cache),
                provider,
                epocher: FixedEpocher::new(NZU64!(1 << 40)),
                start: Start::Genesis(genesis()),
                partition_prefix: "marshal".into(),
                mailbox_size: NZUsize!(MAILBOX),
                view_retention: ViewDelta::new(16),
                prunable_items_per_section: NZU64!(1024),
                page_cache,
                replay_buffer: NZUsize!(1 << 20),
                key_write_buffer: NZUsize!(1 << 16),
                value_write_buffer: NZUsize!(1 << 20),
                block_codec_config: (),
                max_repair: NZUsize!(64),
                max_pending_acks: NZUsize!(64),
                strategy: Sequential,
            },
        )
        .await;
        let (delivered, deliveries) = mpsc::unbounded_channel();
        let buffer = Buffered::default();
        let (requests, peers) = handler::init(context.child("handler"), NZUsize!(MAILBOX));
        actor.start(
            Application { delivered },
            buffer.clone(),
            (requests, Offline),
        );

        // Wait for the actor to record the last acknowledgement before timing any requests.
        let mut finalizer = Finalizer {
            mailbox: mailbox.clone(),
            buffer,
            delivered: deliveries,
            next: stored + 1,
        };
        finalizer.delivered(stored).await;
        let processed = Some(Processed::Block(Height::new(stored)));
        while mailbox.get_processed().await != processed {
            reschedule().await;
        }
        let node = Self {
            mailbox,
            peers,
            stored,
        };
        (node, finalizer)
    }

    /// Returns a task that looks up `count` stored blocks by height, one after another, at
    /// heights drawn from `seed`. It returns the time of each lookup.
    pub fn lookups(
        &self,
        seed: u64,
        count: u64,
    ) -> impl Future<Output = Vec<Duration>> + Send + 'static {
        let (mailbox, stored) = (self.mailbox.clone(), self.stored);
        async move {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut calls = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let height = Height::new(rng.random_range(1..=stored));
                let start = Instant::now();
                let block = mailbox.get_block(height).await;
                calls.push(start.elapsed());
                assert!(block.is_some(), "a stored block must be found");
            }
            calls
        }
    }

    /// Starts `count` callers that each look up one stored block per iteration. [stop] any
    /// unbounded callers before the node drops.
    pub fn readers(
        &self,
        context: &Context,
        count: u64,
        iterations: impl Iterator<Item = u64> + Clone + Send + 'static,
    ) -> Vec<Handle<()>> {
        (0..count)
            .map(|reader| {
                let (mailbox, stored) = (self.mailbox.clone(), self.stored);
                let iterations = iterations.clone();
                context.child("reader").spawn(move |_| async move {
                    let mut rng = StdRng::seed_from_u64(reader);
                    for _ in iterations {
                        let height = Height::new(rng.random_range(1..=stored));
                        assert!(mailbox.get_block(height).await.is_some());
                    }
                })
            })
            .collect()
    }

    /// Asks for the finalization and block at `height` as a peer does. The resolver engine
    /// makes this call for each request it receives from the network.
    pub fn request(&mut self, height: u64) -> oneshot::Receiver<bytes::Bytes> {
        self.peers.produce(Key::Finalized {
            height: Height::new(height),
        })
    }
}

/// Stop and join the background tasks while the [Node] can still answer their requests.
pub async fn stop(tasks: impl IntoIterator<Item = Handle<()>>) {
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

/// Runs `sample` on a new runtime with a new storage directory, and removes the directory.
pub fn run<F, Fut>(sample: F) -> Duration
where
    F: FnOnce(Context) -> Fut,
    Fut: Future<Output = Duration> + Send + 'static,
{
    let config = RuntimeConfig::default().with_worker_threads(WORKERS);
    let directory = config.storage_directory().clone();
    let elapsed = Runner::new(config).start(sample);
    let _ = std::fs::remove_dir_all(directory);
    elapsed
}

/// Returns the `percent` percentile of `calls` scaled to `iters`, so Criterion reports the
/// percentile as the time of one iteration.
pub fn percentile(calls: &mut [Duration], percent: usize, iters: u64) -> Duration {
    calls.sort_unstable();
    let index = (calls.len() * percent / 100).min(calls.len() - 1);
    calls[index] * u32::try_from(iters).expect("iterations must fit in 32 bits")
}

/// Returns the mean of `calls` scaled to `iters`.
pub fn mean(calls: &[Duration], iters: u64) -> Duration {
    scaled(calls.iter().sum(), calls.len() as u64, iters)
}

/// Each latency sample needs at least `least` calls to estimate its percentile.
/// A smoke run uses only the requested iteration count.
pub fn calls(iters: u64, least: u64) -> u64 {
    match Inputs::current() {
        Inputs::Smoke => iters,
        Inputs::Standard | Inputs::Full => iters.clamp(least, 4 * least),
    }
}

/// Number of timed operations a throughput sample makes for `iters` iterations. Enough of
/// them run that the first, cold ones do not decide the sample.
pub fn operations(iters: u64) -> u64 {
    match Inputs::current() {
        Inputs::Smoke => iters,
        Inputs::Standard | Inputs::Full => iters.max(8192),
    }
}

/// Returns `elapsed`, the time of `operations` operations, scaled to `iters`.
pub fn scaled(elapsed: Duration, operations: u64, iters: u64) -> Duration {
    let nanos = elapsed.as_nanos() * u128::from(iters) / u128::from(operations);
    Duration::from_nanos(u64::try_from(nanos).expect("sample time must fit in nanoseconds"))
}

/// Stored chain lengths to measure.
pub fn stored() -> &'static [u64] {
    match Inputs::current() {
        Inputs::Smoke => &[64],
        Inputs::Standard => &[4096],
        Inputs::Full => &[4096, 65536],
    }
}
