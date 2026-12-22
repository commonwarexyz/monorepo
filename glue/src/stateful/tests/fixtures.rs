//! Shared marshal fixtures for stateful actor tests.

use super::mocks::{TestBlock, TestScheme, TestVariant, digested};
use commonware_actor::Feedback;
use commonware_consensus::{
    Heightable as _, Reporter,
    simplex::{
        marshal::{
            self, Update,
            core::{Actor as MarshalActor, Buffer, Floor, Mailbox as MarshalMailbox},
            resolver::handler,
        },
        types::{Finalization, Finalize, Proposal},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Digestible as _,
    certificate::{ConstantProvider, mocks::Fixture},
    ed25519,
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::Recipients;
use commonware_parallel::Sequential;
use commonware_resolver::{Fetch, Resolver, TargetedResolver};
use commonware_runtime::{
    Clock, Handle, Metrics, Spawner, Storage, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::{
    archive::{Archive as _, immutable, prunable},
    translator::TwoCap,
};
use commonware_utils::{
    NZU8, NZU16, NZU32, NZU64, NZUsize,
    acknowledgement::{Acknowledgement as _, Exact},
    channel::oneshot,
    non_empty,
    sync::Mutex,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{collections::VecDeque, num::NonZeroUsize, sync::Arc};

/// Acknowledges reports immediately or retains their receipts for ordered release.
#[derive(Clone)]
pub(crate) struct FixtureReporter {
    acknowledge: bool,
    pending: Arc<Mutex<VecDeque<(Height, Exact)>>>,
}

impl FixtureReporter {
    pub(crate) fn new(acknowledge: bool) -> Self {
        Self {
            acknowledge,
            pending: Arc::default(),
        }
    }

    pub(crate) fn pending_ack_heights(&self) -> Vec<Height> {
        self.pending
            .lock()
            .iter()
            .map(|(height, _)| *height)
            .collect()
    }

    pub(crate) fn acknowledge_next(&self) -> Option<Height> {
        let (height, ack) = self.pending.lock().pop_front()?;
        ack.acknowledge();
        Some(height)
    }
}

impl Reporter for FixtureReporter {
    type Activity = Update<TestBlock>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            if self.acknowledge {
                ack.acknowledge();
            } else {
                self.pending.lock().push_back((block.height(), ack));
            }
        }
        Feedback::Ok
    }
}

struct Options<'a, R> {
    seed: Option<(&'a TestBlock, Finalization<TestScheme, Sha256Digest>)>,
    block: Option<&'a TestBlock>,
    floor: Option<Finalization<TestScheme, Sha256Digest>>,
    max_pending_acks: NonZeroUsize,
    reporter: Option<R>,
    buffered: Option<Digested<TestBlock>>,
}

/// Answers every lookup by digest with the held block and holds nothing by commitment.
///
/// A coded block can share its digest with a block of another commitment. The standard variant
/// uses the digest as the commitment, so a held block with another digest stands in for one.
#[derive(Clone)]
struct DigestBuffer(Option<Digested<TestBlock>>);

impl Buffer<TestVariant> for DigestBuffer {
    type Name = ed25519::PublicKey;

    async fn find_by_digest(&self, _: Sha256Digest) -> Option<Digested<TestBlock>> {
        self.0.clone()
    }

    async fn find_by_commitment(&self, _: Sha256Digest) -> Option<Digested<TestBlock>> {
        None
    }

    fn subscribe_by_digest(
        &self,
        _: Sha256Digest,
    ) -> Option<oneshot::Receiver<Digested<TestBlock>>> {
        None
    }

    fn subscribe_by_commitment(
        &self,
        _: Sha256Digest,
    ) -> Option<oneshot::Receiver<Digested<TestBlock>>> {
        None
    }

    fn send(&self, _: Round, _: Digested<TestBlock>, _: Recipients<Self::Name>) {}
}

/// Backfill resolver for a started marshal fixture: its archives are pre-seeded, so
/// every fetch is ignored.
#[derive(Clone)]
pub(crate) struct IgnoreResolver;

impl Resolver for IgnoreResolver {
    type Key = handler::Key<Sha256Digest>;
    type Subscriber = handler::Annotation;

    fn fetch<F>(&mut self, _key: F) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }

    fn fetch_all<F>(&mut self, _keys: impl IntoIterator<Item = F>) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }

    fn retain(
        &mut self,
        _predicate: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
    ) -> Feedback {
        Feedback::Ok
    }
}

impl TargetedResolver for IgnoreResolver {
    type Name = ed25519::PublicKey;

    fn fetch_targeted(
        &mut self,
        _fetch: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        _targets: NonEmptyVec<Self::Name>,
    ) -> Feedback {
        Feedback::Ok
    }

    fn fetch_all_targeted<F>(
        &mut self,
        _keys: impl IntoIterator<Item = (F, NonEmptyVec<Self::Name>)>,
    ) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        Feedback::Ok
    }
}

/// Builds a finalization for `view` over `payload`, signed by every scheme in `fixture`.
pub(crate) fn finalization(
    fixture: &Fixture<TestScheme>,
    view: u64,
    payload: Sha256Digest,
) -> Finalization<TestScheme, Sha256Digest> {
    let proposal = Proposal {
        round: Round::new(Epoch::zero(), View::new(view)),
        parent: View::new(view.saturating_sub(1)),
        payload,
    };
    let finalizes = fixture
        .schemes
        .iter()
        .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("sign finalize"))
        .collect::<Vec<_>>();
    Finalization::from_finalizes(
        &fixture.verifier,
        non_empty![@finalizes.iter()],
        &Sequential,
    )
    .expect("recover finalization")
}

fn archive_config(page_cache: CacheRef, partition: &str) -> immutable::Config<()> {
    immutable::Config {
        metadata_partition: format!("{partition}-metadata"),
        freezer_table_partition: format!("{partition}-freezer-table"),
        freezer_table_initial_size: 4,
        freezer_table_resize_frequency: NZU8!(2),
        freezer_table_resize_chunk_size: NZU32!(2),
        freezer_key_partition: format!("{partition}-freezer-key"),
        freezer_key_page_cache: page_cache,
        freezer_value_partition: format!("{partition}-freezer-value"),
        freezer_value_target_size: 128,
        freezer_value_compression: None,
        ordinal_partition: format!("{partition}-ordinal"),
        items_per_section: NZU64!(4),
        codec_config: (),
        replay_buffer: NZUsize!(64),
        freezer_key_write_buffer: NZUsize!(64),
        freezer_value_write_buffer: NZUsize!(64),
        ordinal_write_buffer: NZUsize!(64),
    }
}

fn prunable_archive_config(page_cache: CacheRef, partition: &str) -> prunable::Config<TwoCap, ()> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{partition}-metadata"),
        key_partition: format!("{partition}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{partition}-value"),
        compression: None,
        codec_config: (),
        items_per_section: NZU64!(4),
        key_write_buffer: NZUsize!(64),
        value_write_buffer: NZUsize!(64),
        replay_buffer: NZUsize!(64),
    }
}

/// Requests a fixture's marshal mailbox holds before later ones overflow.
pub(crate) const MARSHAL_MAILBOX_SIZE: NonZeroUsize = NZUsize!(8);

/// A marshal actor fixture over initialized finalization and block archives.
pub(crate) struct MarshalFixture {
    pub(crate) mailbox: MarshalMailbox<TestScheme, TestVariant>,
    pub(crate) floor: Floor,
    /// Keeps the fixture alive: the unstarted actor (its mailbox dead-letters once this
    /// drops) or the started actor's resolver handler and task handle.
    pub(crate) guards: Box<dyn std::any::Any>,
}

impl MarshalFixture {
    /// Aborts and joins the fixture's marshal actor.
    pub(crate) async fn abort(self) {
        let guards = self
            .guards
            .downcast::<(handler::Handler<Sha256Digest>, Handle<()>)>()
            .unwrap_or_else(|_| panic!("marshal fixture was not started"));
        let (_, handle) = *guards;
        handle.abort();
        let _ = handle.await;
    }
}

/// Initializes a marshal actor whose finalization archive is pre-seeded with `seed`.
///
/// When `start` is set, the actor runs with a reporter that acknowledges every dispatched
/// block and a resolver that ignores every fetch, so `get_finalization` serves the seeded
/// finalization without any peer fetching. Otherwise the actor is returned unstarted
/// inside [`MarshalFixture::guards`].
pub(crate) async fn marshal_fixture<E>(
    context: E,
    prefix: &str,
    scheme: TestScheme,
    seed: Option<(&TestBlock, Finalization<TestScheme, Sha256Digest>)>,
    max_pending_acks: NonZeroUsize,
    start: bool,
) -> MarshalFixture
where
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
{
    marshal_fixture_inner(
        context,
        prefix,
        scheme,
        Options {
            seed,
            block: None,
            floor: None,
            max_pending_acks,
            reporter: start.then(|| FixtureReporter::new(true)),
            buffered: None,
        },
    )
    .await
}

/// Initializes a marshal actor whose finalized-block archive is pre-seeded with `block`.
pub(crate) async fn marshal_fixture_with_finalized_block(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    block: &TestBlock,
    max_pending_acks: NonZeroUsize,
    start: bool,
) -> MarshalFixture {
    marshal_fixture_inner(
        context,
        prefix,
        scheme,
        Options {
            seed: None,
            block: Some(block),
            floor: None,
            max_pending_acks,
            reporter: start.then(|| FixtureReporter::new(true)),
            buffered: None,
        },
    )
    .await
}

/// Initializes a started marshal actor whose finalized-block archive is pre-seeded with `block`
/// and whose finalization archive holds only `finalization`, stored under `successor`. Neither
/// archive holds `successor` itself, so marshal delivers `block` under a higher finalization
/// without one of its own.
pub(crate) async fn marshal_fixture_with_covered_block(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    block: &TestBlock,
    (successor, finalization): (&TestBlock, Finalization<TestScheme, Sha256Digest>),
    max_pending_acks: NonZeroUsize,
) -> MarshalFixture {
    marshal_fixture_inner(
        context,
        prefix,
        scheme,
        Options {
            seed: Some((successor, finalization)),
            block: Some(block),
            floor: None,
            max_pending_acks,
            reporter: Some(FixtureReporter::new(true)),
            buffered: None,
        },
    )
    .await
}

/// Initializes a started marshal actor with `block` as its floor anchor and freezes the
/// anchor acknowledgement so the durable processed height remains at its predecessor.
pub(crate) async fn marshal_fixture_with_floor(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    block: &TestBlock,
    finalization: Finalization<TestScheme, Sha256Digest>,
    max_pending_acks: NonZeroUsize,
) -> MarshalFixture {
    marshal_fixture_inner(
        context,
        prefix,
        scheme,
        Options {
            seed: None,
            block: Some(block),
            floor: Some(finalization),
            max_pending_acks,
            reporter: Some(FixtureReporter::new(false)),
            buffered: None,
        },
    )
    .await
}

/// Initializes a started marshal actor that delivers blocks to `reporter`.
pub(crate) async fn marshal_fixture_with_reporter<R>(
    context: impl CryptoRng + Spawner + Metrics + Clock + Storage,
    prefix: &str,
    scheme: TestScheme,
    max_pending_acks: NonZeroUsize,
    reporter: R,
) -> MarshalFixture
where
    R: Reporter<Activity = Update<TestBlock>>,
{
    marshal_fixture_inner(
        context,
        prefix,
        scheme,
        Options {
            seed: None,
            block: None,
            floor: None,
            max_pending_acks,
            reporter: Some(reporter),
            buffered: None,
        },
    )
    .await
}

/// Initializes a started marshal actor over prunable finalized archives.
///
/// When provided, `block` is pre-seeded. Dispatched blocks are held open unless
/// `acknowledge` is set.
pub(crate) async fn prunable_marshal_fixture(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    block: Option<&TestBlock>,
    floor: Option<Finalization<TestScheme, Sha256Digest>>,
    max_pending_acks: NonZeroUsize,
    acknowledge: bool,
) -> MarshalFixture {
    prunable_marshal_fixture_with_reporter(
        context,
        prefix,
        scheme,
        block,
        floor,
        max_pending_acks,
        FixtureReporter::new(acknowledge),
    )
    .await
}

/// Starts a prunable marshal whose acknowledgements the caller can release in order.
pub(crate) async fn prunable_marshal_fixture_with_reporter(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    block: Option<&TestBlock>,
    floor: Option<Finalization<TestScheme, Sha256Digest>>,
    max_pending_acks: NonZeroUsize,
    reporter: FixtureReporter,
) -> MarshalFixture {
    let options = Options {
        seed: None,
        block,
        floor,
        max_pending_acks,
        reporter: Some(reporter),
        buffered: None,
    };
    let storage = context.child("archives");
    prunable_fixture(context, storage, prefix, scheme, options).await
}

/// Starts a prunable marshal at `floor` with dispatched blocks held open. When `buffered` is
/// set, every lookup by digest returns that block.
pub(crate) async fn buffered_marshal_fixture(
    context: deterministic::Context,
    prefix: &str,
    scheme: TestScheme,
    floor: Finalization<TestScheme, Sha256Digest>,
    buffered: Option<&TestBlock>,
) -> MarshalFixture {
    let options = Options {
        seed: None,
        block: None,
        floor: Some(floor),
        max_pending_acks: NZUsize!(1),
        reporter: Some(FixtureReporter::new(false)),
        buffered: buffered.cloned().map(digested),
    };
    let storage = context.child("archives");
    prunable_fixture(context, storage, prefix, scheme, options).await
}

/// Starts a fresh floor with a separate worker for its two finalized stores.
pub(crate) async fn pending_floor_fixture(
    context: deterministic::Context,
    storage: impl commonware_storage::Context,
    prefix: &str,
    scheme: TestScheme,
    floor: Finalization<TestScheme, Sha256Digest>,
) -> MarshalFixture {
    let options = Options {
        seed: None,
        block: None,
        floor: Some(floor),
        max_pending_acks: NZUsize!(1),
        reporter: Some(FixtureReporter::new(false)),
        buffered: None,
    };
    prunable_fixture(context, storage, prefix, scheme, options).await
}

/// Opens both archives on `storage` while marshal keeps its own runtime.
async fn prunable_fixture(
    context: deterministic::Context,
    storage: impl commonware_storage::Context,
    prefix: &str,
    scheme: TestScheme,
    options: Options<'_, FixtureReporter>,
) -> MarshalFixture {
    let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(8));
    let finalizations_by_height = prunable::Archive::init(
        storage.child("finalizations_by_height"),
        prunable_archive_config(page_cache.clone(), &format!("{prefix}-finalizations")),
    )
    .await
    .expect("failed to initialize finalizations archive");
    let mut finalized_blocks = prunable::Archive::init(
        storage.child("finalized_blocks"),
        prunable_archive_config(page_cache.clone(), &format!("{prefix}-blocks")),
    )
    .await
    .expect("failed to initialize blocks archive");
    if let Some(block) = options.block {
        finalized_blocks = finalized_blocks
            .put(
                block.height().get(),
                block.digest(),
                &Arc::new(block.clone()),
            )
            .await
            .expect("failed to seed finalized block")
            .sync()
            .await
            .expect("failed to sync finalized blocks archive");
    }

    start_marshal_fixture(
        context,
        prefix,
        scheme,
        options,
        page_cache,
        finalizations_by_height,
        finalized_blocks,
    )
    .await
}

async fn marshal_fixture_inner<E, R>(
    context: E,
    prefix: &str,
    scheme: TestScheme,
    mut options: Options<'_, R>,
) -> MarshalFixture
where
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
    R: Reporter<Activity = Update<TestBlock>>,
{
    let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(8));
    let mut finalizations_by_height = immutable::Archive::init(
        context.child("finalizations_by_height"),
        archive_config(page_cache.clone(), &format!("{prefix}-finalizations")),
    )
    .await
    .expect("failed to initialize finalizations archive");
    let mut finalized_blocks = immutable::Archive::init(
        context.child("finalized_blocks"),
        archive_config(page_cache.clone(), &format!("{prefix}-blocks")),
    )
    .await
    .expect("failed to initialize blocks archive");
    if let Some(block) = options.block {
        finalized_blocks = finalized_blocks
            .put(
                block.height().get(),
                block.digest(),
                &Arc::new(block.clone()),
            )
            .await
            .expect("failed to seed finalized block")
            .sync()
            .await
            .expect("failed to sync finalized blocks archive");
    }
    if let Some((block, finalization)) = options.seed.take() {
        finalizations_by_height = finalizations_by_height
            .put(block.height().get(), block.digest(), &finalization)
            .await
            .expect("failed to seed finalization")
            .sync()
            .await
            .expect("failed to sync finalizations archive");
    }

    start_marshal_fixture(
        context,
        prefix,
        scheme,
        options,
        page_cache,
        finalizations_by_height,
        finalized_blocks,
    )
    .await
}

async fn start_marshal_fixture<E, FC, FB, R>(
    context: E,
    prefix: &str,
    scheme: TestScheme,
    options: Options<'_, R>,
    page_cache: CacheRef,
    finalizations_by_height: FC,
    finalized_blocks: FB,
) -> MarshalFixture
where
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
    FC: marshal::store::Certificates<
            BlockDigest = Sha256Digest,
            Commitment = Sha256Digest,
            Verifier = TestScheme,
        >,
    FB: marshal::store::Blocks<Block = Arc<TestBlock>>,
    R: Reporter<Activity = Update<TestBlock>>,
{
    let provider = ConstantProvider::new(scheme);
    let (actor, mailbox, floor) = MarshalActor::<_, TestVariant, _, _, _, _, _>::init(
        context.child("marshal_actor"),
        finalizations_by_height,
        finalized_blocks,
        marshal::Config {
            provider,
            epocher: FixedEpocher::new(NZU64!(u64::MAX)),
            start: options.floor.map_or_else(
                || marshal::Start::Genesis(digested(TestBlock::new(0, 0))),
                marshal::Start::Floor,
            ),
            partition_prefix: format!("{prefix}-marshal"),
            mailbox_size: MARSHAL_MAILBOX_SIZE,
            view_retention: ViewDelta::new(1),
            prunable_items_per_section: NZU64!(4),
            page_cache,
            replay_buffer: NZUsize!(64),
            key_write_buffer: NZUsize!(64),
            value_write_buffer: NZUsize!(64),
            block_codec_config: (),
            max_repair: NZUsize!(1),
            max_pending_acks: options.max_pending_acks,
            strategy: Sequential,
        },
    )
    .await;
    let Some(reporter) = options.reporter else {
        return MarshalFixture {
            mailbox,
            floor,
            guards: Box::new(actor),
        };
    };

    let (resolver_receiver, resolver_handler) =
        handler::init(context.child("resolver_handler"), NZUsize!(8));
    let handle = actor.start(
        reporter,
        DigestBuffer(options.buffered),
        (resolver_receiver, IgnoreResolver),
    );
    MarshalFixture {
        mailbox,
        floor,
        guards: Box::new((resolver_handler, handle)),
    }
}
