//! Fuzz driver for marshal with prunable finalized archives.

use crate::{
    marshal::end_to_end::{
        invariants::{backpressure_floor, max_acked},
        node_task,
        twins::{PublicKeyOf, SchemeOf},
    },
    scenarios::recording_resolver::{RecordingResolver, init_injectable},
};
use arbitrary::Arbitrary;
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Heightable, Reporter,
    simplex::{
        marshal::{
            Config, Identifier, Start, Update,
            ancestry::Ancestry as _,
            core::{Actor, CommitmentFallback, DigestFallback, Mailbox},
            mocks::{
                application::Application,
                harness::{
                    B, BLOCKS_PER_EPOCH, D, NAMESPACE, NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE,
                    QUORUM, StandardHarness, TEST_QUOTA, TestHarness,
                    setup_network_with_participants,
                },
            },
            resolver::handler::{Annotation, Finalized, Key},
            standard::Standard,
            store::{BlockReader, Blocks as StoreBlocks, Certificates as StoreCertificates},
        },
        types::{Activity, Finalization, Finalize, Proposal},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    SimplexCertificateMock,
    knobs::reject_override,
    simplex::Simplex as _,
    torn_crash::{self, Phase, TornCrash},
    yielding_sync::{self, YieldingSyncContext},
};
use commonware_cryptography::{Digested, Digestible, certificate::ConstantProvider};
use commonware_macros::select;
use commonware_p2p::{Recipients, simulated::Oracle};
use commonware_parallel::Sequential;
use commonware_resolver::Outcome;
use commonware_runtime::{
    Clock, Handle, Metrics as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    reschedule, telemetry::metrics::histogram::Timed,
};
use commonware_storage::{
    archive::{Identifier as ArchiveIdentifier, Lookup, prunable},
    translator::EightCap,
};
use commonware_utils::{
    Acknowledgement as _, FuzzRng, NZU64, NZUsize, non_empty, sync::Mutex, vec::NonEmptyVec,
};
use futures::StreamExt as _;
use rand::RngExt as _;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// The store fuzzer runs on the cheap certificate mock; `K` is unchanged
/// (ed25519), so only the certificate scheme differs from the harness default.
type CertScheme = SchemeOf<SimplexCertificateMock>;
type K = PublicKeyOf<SimplexCertificateMock>;
type StoreVariant = Standard<B>;
/// The actor's resolver, held by the harness so scripted deliveries can answer
/// the fetches it records.
type StoreResolver = RecordingResolver<SimplexCertificateMock>;

/// The actor's application: the mock, with acknowledgements the driver can hold.
#[derive(Clone)]
struct StoreApplication {
    inner: Application<B>,
    hold: Arc<AtomicBool>,
    /// Blocks at or above this height never reach `inner`; their updates stay
    /// in `withheld`, so their acknowledgements never complete.
    withhold_from: Option<Height>,
    withheld: Arc<Mutex<Vec<Update<B>>>>,
    /// The first block at this height is acknowledged at once and reaches
    /// neither `inner` nor the record of jumps.
    skip: Arc<Mutex<Option<Height>>>,
    /// The window of the backpressure check: the actor's `max_pending_acks`.
    window: NonZeroUsize,
    /// The runtime whose metrics hold the actor's processed-height gauge.
    metrics: Option<Arc<deterministic::Context>>,
    /// The height of the last block handed to `inner`.
    last: Arc<Mutex<Option<Height>>>,
    /// Every block handed to `inner` at a height other than the one after
    /// `last` (a first delivery, a jump or a repeat), with the processed
    /// height the actor reported while handing it.
    jumps: Arc<Mutex<Vec<Jump>>>,
}

/// A block handed at `.0` from the processed height `.1` (none for an
/// application that reads no metrics).
type Jump = (Height, Option<Height>);

impl Default for StoreApplication {
    fn default() -> Self {
        Self {
            inner: Application::manual_ack(),
            hold: Arc::new(AtomicBool::new(false)),
            withhold_from: None,
            withheld: Arc::default(),
            skip: Arc::default(),
            window: PENDING_ACKS[0],
            metrics: None,
            last: Arc::default(),
            jumps: Arc::default(),
        }
    }
}

impl StoreApplication {
    /// Acknowledges every block the application holds, oldest first.
    fn acknowledge_all(&self) {
        while self.inner.acknowledge_next().is_some() {}
    }

    /// The actor's processed height, read from its gauge. The actor hands a
    /// block from inside its own task, so the gauge holds the processed height
    /// it dispatched the block from.
    fn processed_gauge(&self) -> Option<Height> {
        self.metrics.as_deref().map(read_processed_gauge)
    }

    /// Invariant: store_backpressure
    ///
    /// The actor hands a block only while fewer than `max_pending_acks` of
    /// the blocks it handed wait for their acknowledgement, and those hold the
    /// heights just above its processed height, so it never hands a height
    /// more than `max_pending_acks` above that height. A floor that drops the
    /// acknowledgements leaves the processed height where it was or raises
    /// it.
    fn check_backpressure(&self, height: Height) {
        let Some(processed) = self.processed_gauge() else {
            return;
        };
        let window = self.window.get() as u64;
        assert!(
            height.get() <= processed.get().saturating_add(window),
            "Invariant violation: the store actor handed height {} more than {window} above its \
             processed height {}",
            height.get(),
            processed.get(),
        );
    }

    /// Records the processed height a block at `height` was handed from when
    /// it does not follow the last block handed.
    fn note_delivery(&self, height: Height) {
        let mut last = self.last.lock();
        if last.is_none_or(|last| height != last.next()) {
            self.jumps.lock().push((height, self.processed_gauge()));
        }
        *last = Some(height);
    }
}

/// The actor's processed height, read from its gauge in the run's `metrics`.
fn read_processed_gauge(metrics: &deterministic::Context) -> Height {
    let metrics = metrics.encode();
    let mut gauges = metrics.lines().filter_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (!name.starts_with('#') && name.ends_with("_processed_height"))
            .then(|| value.parse::<f64>().ok())
            .flatten()
    });
    let gauge = gauges
        .next()
        .expect("the store actor registers its processed height");
    assert!(
        gauges.next().is_none(),
        "the store run holds one processed-height gauge"
    );
    Height::new(gauge as u64)
}

impl Reporter for StoreApplication {
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, _) = &activity {
            self.check_backpressure(block.height());
        }
        if let Update::Block(block, _) = &activity
            && self
                .withhold_from
                .is_some_and(|from| block.height() >= from)
        {
            self.withheld.lock().push(activity);
            return Feedback::Ok;
        }
        if let Update::Block(block, _) = &activity {
            let mut skip = self.skip.lock();
            if *skip == Some(block.height()) {
                *skip = None;
                drop(skip);
                if let Update::Block(_, ack) = activity {
                    ack.acknowledge();
                }
                return Feedback::Ok;
            }
        }
        let block = match &activity {
            Update::Block(block, _) => {
                self.note_delivery(block.height());
                true
            }
            Update::Tip(..) => false,
        };
        let feedback = self.inner.report(activity);
        if block && !self.hold.load(Ordering::Relaxed) {
            self.acknowledge_all();
        }
        feedback
    }
}

/// A prune an actor started on its finalized-block store: the height it
/// prunes below, and the actor's processed height then (none for a store that
/// reads no metrics).
type PruneCall = (Height, Option<Height>);

/// The prunes started on the finalized-block stores of every actor of a run.
type PruneCalls = Arc<Mutex<Vec<PruneCall>>>;

/// The actor's finalized-block store: the archive, logging each prune the
/// actor starts. A crash may cut a prune short with some lower sections
/// already removed, so a prune counts from its start.
struct PruneLog<T> {
    inner: T,
    /// The runtime whose metrics hold the actor's processed-height gauge.
    metrics: Option<Arc<deterministic::Context>>,
    calls: PruneCalls,
}

impl<T: StoreBlocks> StoreBlocks for PruneLog<T> {
    type Block = T::Block;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    fn prepare_read_by_digest(
        &self,
        digest: <Self::Block as Digestible>::Digest,
    ) -> Lookup<
        impl Future<Output = Result<Option<Self::Block>, <Self::Reader as BlockReader>::Error>>
        + Send
        + 'static,
    > {
        self.inner.prepare_read_by_digest(digest)
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: ArchiveIdentifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        let processed = self.metrics.as_deref().map(read_processed_gauge);
        self.calls.lock().push((min, processed));
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

/// Certificate-mock port of the harness prunable-validator setup: identical
/// wiring, with the BLS scheme replaced by the certificate mock and the
/// resolver built around a handler the harness keeps. The archives and the
/// actor run under `storage`, so aborting the task that owns it stops every
/// sync they started, and the actor's finalized-block store logs its prunes
/// to `prunes`. The actor starts from the start and with the pending
/// acknowledgements of `settings`, and its application takes the hooks of
/// `hooks` (the ones for the first actor only when `first`); the last element
/// is the height it starts from.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
async fn setup_prunable_validator_cert_mock(
    context: deterministic::Context,
    storage: deterministic::Context,
    oracle: &Oracle<K, deterministic::Context>,
    validator: K,
    schemes: &[CertScheme],
    partition_prefix: &str,
    page_cache: CacheRef,
    unbuffered: bool,
    hooks: &StoreHooks,
    first: bool,
    prunes: &PruneCalls,
    settings: StoreSettings,
) -> (
    Mailbox<CertScheme, StoreVariant>,
    buffered::Mailbox<K, B>,
    StoreApplication,
    Handle<()>,
    StoreResolver,
    Option<Height>,
) {
    let control = oracle.control(validator.clone());
    let provider = ConstantProvider::new(schemes[0].clone());
    let config = Config {
        provider,
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start: match settings.anchor {
            None => Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            Some(anchor) => Start::Anchor(make_chain()[anchor.get() as usize - 1].clone()),
        },
        mailbox_size: MAILBOX_SIZE,
        view_retention: VIEW_RETENTION,
        max_repair: NZUsize!(10),
        max_pending_acks: settings.max_pending_acks,
        block_codec_config: (),
        partition_prefix: partition_prefix.to_string(),
        prunable_items_per_section: NZU64!(10),
        replay_buffer: NZUsize!(1024),
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        page_cache: page_cache.clone(),
        strategy: Sequential,
    };

    // Backfill channel 1 and broadcast channel 2, as marshal numbers them.
    let ((receiver, resolver_mailbox), handler) =
        init_injectable::<SimplexCertificateMock>(&context, oracle, validator.clone()).await;
    let resolver = RecordingResolver::injectable(handler, resolver_mailbox);

    let (broadcast_engine, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: validator.clone(),
            mailbox_size: config.mailbox_size,
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            strategy: Sequential,
        },
    );
    let network = control.register(2, TEST_QUOTA).await.unwrap();
    broadcast_engine.start(network);

    let finalizations_by_height = prunable::Archive::init(
        YieldingSyncContext::new(
            storage.child("finalizations_by_height"),
            yielding_sync::turns(),
        ),
        prunable::Config {
            translator: EightCap,
            metadata_partition: format!("{partition_prefix}-finalizations-by-height-metadata"),
            key_partition: format!("{partition_prefix}-finalizations-by-height-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{partition_prefix}-finalizations-by-height-value"),
            compression: None,
            codec_config: CertScheme::certificate_codec_config_unbounded(),
            items_per_section: NZU64!(10),
            key_write_buffer: config.key_write_buffer,
            value_write_buffer: config.value_write_buffer,
            replay_buffer: config.replay_buffer,
        },
    )
    .await
    .expect("failed to initialize finalizations by height archive");

    let finalized_blocks = prunable::Archive::init(
        YieldingSyncContext::new(storage.child("finalized_blocks"), yielding_sync::turns()),
        prunable::Config {
            translator: EightCap,
            metadata_partition: format!("{partition_prefix}-finalized-blocks-metadata"),
            key_partition: format!("{partition_prefix}-finalized-blocks-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{partition_prefix}-finalized-blocks-value"),
            compression: None,
            codec_config: config.block_codec_config,
            items_per_section: NZU64!(10),
            key_write_buffer: config.key_write_buffer,
            value_write_buffer: config.value_write_buffer,
            replay_buffer: config.replay_buffer,
        },
    )
    .await
    .expect("failed to initialize finalized blocks archive");
    let metrics = Arc::new(storage.child("application"));
    let finalized_blocks = PruneLog {
        inner: finalized_blocks,
        metrics: Some(metrics.clone()),
        calls: prunes.clone(),
    };

    let (actor, mailbox, floor) = Actor::init(
        YieldingSyncContext::new(storage.child("actor"), yielding_sync::turns()),
        finalizations_by_height,
        finalized_blocks,
        config,
    )
    .await;
    let application = StoreApplication {
        withhold_from: hooks.withhold_from,
        skip: Arc::new(Mutex::new(hooks.skip_delivery_of.filter(|_| first))),
        window: hooks
            .backpressure_window
            .unwrap_or(settings.max_pending_acks),
        metrics: Some(metrics),
        ..StoreApplication::default()
    };
    let handle = if unbuffered {
        actor.start_unbuffered(application.clone(), (receiver, resolver.clone()))
    } else {
        actor.start(
            application.clone(),
            buffer.clone(),
            (receiver, resolver.clone()),
        )
    };

    let processed = floor.processed().map(|processed| processed.height());
    (mailbox, buffer, application, handle, resolver, processed)
}

/// What the driver knows of the actor's durable state, across restarts.
#[derive(Debug)]
struct RestartLedger {
    /// Every height an application was handed, with its block's digest.
    delivered: BTreeMap<Height, D>,
    /// The highest height an application acknowledged.
    max_acked: Option<Height>,
    /// The parent of the highest floor anchor the driver set: a floor moves the
    /// processed height to just below its anchor with no acknowledgement.
    max_floor: Option<Height>,
    /// Every prune an actor started on its finalized-block store, across
    /// restarts.
    prunes: PruneCalls,
    /// The highest processed height known durable: the actor answered or
    /// recovered it (it answers only a synced height, and never lowers it), or
    /// a stopped incarnation's backpressure implies it.
    durable: Option<Height>,
    /// The processed height the current actor started from.
    start: Option<Height>,
    /// Whether a restart started the current actor.
    restarted: bool,
    /// Anchors of the floors the driver set on the current actor, each with
    /// the number of blocks the actor's application had been handed when the
    /// driver set it.
    floors: Vec<(Height, usize)>,
    /// The actors' `max_pending_acks`.
    max_pending_acks: NonZeroUsize,
}

impl Default for RestartLedger {
    fn default() -> Self {
        Self {
            delivered: BTreeMap::new(),
            max_acked: None,
            max_floor: None,
            prunes: PruneCalls::default(),
            durable: None,
            start: None,
            restarted: false,
            floors: Vec::new(),
            max_pending_acks: PENDING_ACKS[0],
        }
    }
}

impl RestartLedger {
    /// Asks the actor for its processed height and records the answer as
    /// durable.
    async fn processed(&mut self, mailbox: &Mailbox<CertScheme, StoreVariant>) -> Option<Height> {
        let processed = mailbox
            .get_processed()
            .await
            .map(|processed| processed.height());
        self.answered(processed);
        processed
    }

    /// Records a processed height the current actor answered.
    fn answered(&mut self, processed: Option<Height>) {
        self.durable = self.durable.max(processed);
    }

    /// Records a floor the driver set at `anchor` after the application had
    /// been handed `handed` blocks. The driver reads `handed` before it sends
    /// the floor, so no block the floor moves the actor to hand is among them.
    fn floor(&mut self, anchor: Height, handed: usize) {
        let parent = Height::new(anchor.get().saturating_sub(1));
        self.max_floor = self.max_floor.max(Some(parent));
        self.floors.push((anchor, handed));
    }

    /// Records what the application of a stopped actor was handed and
    /// acknowledged, and the processed height its backpressure implies, and
    /// checks the order it was handed them in and the prunes it started.
    ///
    /// Invariant: store_delivered_blocks_survive (redelivery). A height is
    /// finalized once, so a height handed again after a restart carries the
    /// same block.
    fn stopped(&mut self, application: &StoreApplication, hooks: &StoreHooks) {
        let mut delivered = application.inner.delivered();
        if hooks.drop_delivery_after_restart && self.restarted && !delivered.is_empty() {
            delivered.remove(0);
            for (_, handed) in &mut self.floors {
                *handed = handed.saturating_sub(1);
            }
        }
        self.check_order(&delivered, &application.jumps.lock());
        self.check_prunes();
        let pending = application.inner.pending_ack_heights().len();
        self.record(delivered, pending);
        self.floors.clear();
    }

    /// Invariant: store_prunes_at_or_below_processed
    ///
    /// The actor prunes its finalized blocks only below a height it has
    /// processed: it ignores a prune request above its processed height, and
    /// a floor install first moves the processed height to the anchor's
    /// parent.
    fn check_prunes(&self) {
        for &(height, processed) in self.prunes.lock().iter() {
            assert!(
                processed.is_none_or(|processed| height <= processed),
                "Invariant violation: the store actor pruned its finalized blocks below height \
                 {}, above its processed height {:?}",
                height.get(),
                processed.map(Height::get),
            );
        }
    }

    /// The highest height an actor pruned its finalized blocks below, or
    /// started to: an archive keeps that height, and a crash may cut a prune
    /// short with some lower sections already removed.
    fn max_prune(&self) -> Option<Height> {
        self.prunes.lock().iter().map(|&(height, _)| height).max()
    }

    /// The entry of `jumps` for the `seen`-th delivery (counting from 0) of
    /// `height` that did not follow the last height handed: the application
    /// records one entry for each such delivery, in order.
    fn jump_at(height: Height, seen: usize, jumps: &[Jump]) -> Option<usize> {
        jumps
            .iter()
            .enumerate()
            .filter(|(_, (jumped, _))| *jumped == height)
            .nth(seen)
            .map(|(at, _)| at)
    }

    /// Whether a floor was requested on the current actor before its
    /// application was handed delivery `index` (counting from 0), at `anchor`
    /// when given.
    fn requested(&self, anchor: Option<Height>, index: usize) -> bool {
        self.floors.iter().any(|&(requested, handed)| {
            handed <= index && anchor.is_none_or(|anchor| anchor == requested)
        })
    }

    /// Whether the current actor showed the install of the floor at `anchor`
    /// when it handed `anchor` as delivery `index` from the processed height
    /// `processed`: it was asked for that floor before and handed the anchor
    /// from the height just below it (see [`Self::check_order`]).
    fn installed(&self, anchor: Height, index: usize, processed: Option<Height>) -> bool {
        self.requested(Some(anchor), index) && processed.is_some() && processed == anchor.previous()
    }

    /// Whether the current actor resumed at `height`, below the last height it
    /// handed, when it handed `height` as delivery `index` and entry `at` of
    /// `jumps`, after handing heights up to `highest` before (see
    /// [`Self::check_order`]).
    fn resumed(
        &self,
        height: Height,
        index: usize,
        from: Height,
        at: usize,
        jumps: &[Jump],
        highest: Option<Height>,
    ) -> bool {
        let processed = jumps[at].1;
        // The gauge reads 0 before genesis is processed, so genesis comes
        // again from a gauge of 0.
        let below = if height.is_zero() {
            Some(Height::zero())
        } else {
            height.previous()
        };
        let window = self.max_pending_acks.get() as u64;
        self.requested(None, index)
            && highest.is_none_or(|highest| highest.get() < height.get().saturating_add(window))
            && height >= from
            && processed.is_some()
            && processed == below
            && jumps[..at].iter().all(|&(_, earlier)| earlier <= processed)
    }

    /// Invariant: store_delivery_order
    ///
    /// One actor hands heights in order and with no gap: the first one above
    /// the processed height it started from (genesis when it started from
    /// none), then each one above the last, or the last again with the same
    /// block. A floor set on this actor moves the next height up to its anchor
    /// once the actor installs it. `jumps` holds the processed height the
    /// actor reported while handing each block that did not follow the last
    /// one, in order: a floor counts as installed only if the driver set it
    /// before that delivery and the actor handed its anchor, that time, from
    /// the height just below it. The processed height never passes the last
    /// height handed without a floor install, so reaching the height below a
    /// higher anchor without handing the heights between takes one; a
    /// requested floor that is still pending, stale or superseded leaves the
    /// processed height where it was.
    ///
    /// A floor drops the acknowledgements the actor waits for, when it waits
    /// for its anchor block or installs, so with more than one pending
    /// acknowledgement the actor may hand a height below the last one again.
    /// It then hands the height just above its processed height: a height
    /// below the last one is admitted only after a floor was requested on the
    /// actor, at or above the first height, and only if the actor handed it,
    /// that time, from the height just below it (genesis from a gauge of 0,
    /// before genesis is processed) and from no lower processed height than at
    /// any earlier jump (the processed height never falls). The actor hands at
    /// most `max_pending_acks` heights above its processed height (from genesis
    /// before genesis is processed), so every height it handed before resuming
    /// at `height` lies below `height + max_pending_acks`: with one pending
    /// acknowledgement no height below the last one is admitted.
    fn check_order(&self, delivered: &[(Height, D)], jumps: &[Jump]) {
        let from = self.start.map_or(Height::zero(), Height::next);
        let mut previous: Option<(Height, D)> = None;
        // How many times each height was handed so far without following the
        // last one, to pair each such delivery with its entry in `jumps`.
        let mut jumped: BTreeMap<Height, usize> = BTreeMap::new();
        // The highest height handed so far.
        let mut highest: Option<Height> = None;
        for (index, &(height, digest)) in delivered.iter().enumerate() {
            let (mut floor, mut resumed) = (false, false);
            if previous.is_none_or(|(last, _)| height != last.next()) {
                let seen = jumped.entry(height).or_default();
                if let Some(at) = Self::jump_at(height, *seen, jumps) {
                    floor = self.installed(height, index, jumps[at].1);
                    resumed = self.resumed(height, index, from, at, jumps, highest);
                }
                *seen += 1;
            }
            match previous {
                None => assert!(
                    height == from || floor,
                    "Invariant violation: the store actor first delivered height {}, neither \
                     {} (above its starting processed height {:?}) nor an installed floor \
                     anchor (requested (anchor, blocks handed before) {:?}, processed heights \
                     at jumps {jumps:?}); \
                     sequence={delivered:?}",
                    height.get(),
                    from.get(),
                    self.start.map(Height::get),
                    self.floors,
                ),
                Some((last, last_digest)) => assert!(
                    (height == last && digest == last_digest)
                        || height == last.next()
                        || (floor && height > last)
                        || (resumed && height < last),
                    "Invariant violation: the store actor delivered height {} after height {} \
                     (out of order, a gap, or another block); requested floors (anchor, \
                     blocks handed before) {:?}, processed heights at jumps {jumps:?}; \
                     sequence={delivered:?}",
                    height.get(),
                    last.get(),
                    self.floors,
                ),
            }
            previous = Some((height, digest));
            highest = highest.max(Some(height));
        }
    }

    /// [`Self::stopped`] for an application handed `delivered` (in order) that
    /// left the last `pending` of them unacknowledged.
    fn record(&mut self, delivered: Vec<(Height, D)>, pending: usize) {
        self.max_acked = self.max_acked.max(max_acked(&delivered, pending));
        self.durable = self
            .durable
            .max(backpressure_floor(&delivered, self.max_pending_acks));
        for (height, digest) in delivered {
            if let Some(earlier) = self.delivered.insert(height, digest) {
                assert_eq!(
                    earlier,
                    digest,
                    "Invariant violation: the store actor handed another block at height {} \
                     than before",
                    height.get(),
                );
            }
        }
    }

    /// Invariant: store_restart_bracket
    ///
    /// The restarted actor starts from a processed height at or above the
    /// durable one (the highest any earlier actor answered or recovered, or a
    /// stopped incarnation's backpressure implies), and at or below the highest
    /// height an application acknowledged, a floor reached, or that durable
    /// height. Returns the durable height.
    fn check_processed(&mut self, after: Option<Height>) -> Option<Height> {
        let before = self.durable;
        assert!(
            after >= before,
            "Invariant violation: the restarted store actor starts from processed height \
             {:?}, below the durable processed height {:?} before the restart",
            after.map(Height::get),
            before.map(Height::get),
        );
        let highest = before.max(self.max_acked).max(self.max_floor);
        assert!(
            after <= highest,
            "Invariant violation: the restarted store actor starts from processed height \
             {:?}, above every acknowledged delivery ({:?}), floor anchor ({:?}) and the \
             durable processed height before the restart ({:?})",
            after.map(Height::get),
            self.max_acked.map(Height::get),
            self.max_floor.map(Height::get),
            before.map(Height::get),
        );
        self.durable = after;
        self.start = after;
        self.restarted = true;
        before
    }

    /// Invariant: store_delivered_blocks_survive
    ///
    /// A block is handed to the application only after a sync covers it, so
    /// every delivered height above genesis and at or above every prune an
    /// actor started on its finalized blocks is still served by height, with
    /// the same digest, after a restart.
    async fn check_blocks(&self, mailbox: &Mailbox<CertScheme, StoreVariant>) -> Vec<Height> {
        self.check_prunes();
        let max_prune = self.max_prune();
        let lowest = max_prune.unwrap_or_default().max(Height::new(1));
        let mut survived = Vec::new();
        for (&height, &digest) in self.delivered.range(lowest..) {
            let Some(block) = mailbox.get_block(height).await else {
                panic!(
                    "Invariant violation: the restarted store actor lost the block it \
                     delivered at height {} (its prunes reach {:?})",
                    height.get(),
                    max_prune.map(Height::get),
                );
            };
            assert_eq!(
                block.digest(),
                digest,
                "Invariant violation: the restarted store actor serves another block at \
                 delivered height {}",
                height.get(),
            );
            survived.push(height);
        }
        survived
    }
}

/// Prunes the stored finalized blocks of the store actor below `height`.
async fn prune_finalized_blocks(
    context: &deterministic::Context,
    partition_prefix: &str,
    height: Height,
) {
    let blocks = prunable::Archive::<_, _, D, B>::init(
        context.child("planted_prune"),
        prunable::Config {
            translator: EightCap,
            metadata_partition: format!("{partition_prefix}-finalized-blocks-metadata"),
            key_partition: format!("{partition_prefix}-finalized-blocks-key"),
            key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            value_partition: format!("{partition_prefix}-finalized-blocks-value"),
            compression: None,
            codec_config: (),
            items_per_section: NZU64!(10),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
        },
    )
    .await
    .expect("failed to open the finalized blocks archive");
    drop(
        blocks
            .prune(height.get())
            .await
            .expect("failed to prune the finalized blocks archive"),
    );
}

const NUM_BLOCKS: u64 = 16;
const FORCED_OPS: usize = 29;
/// Raised with `FORCED_OPS`, so the byte that draws the extra operations keeps
/// its meaning.
const MAX_OPS: usize = 98;
const EVENT_SETTLE: Duration = Duration::from_millis(20);
/// Blocks the actor may hand the application before it waits for an
/// acknowledgement, one for each value of the window bits of
/// [`StoreSettings`].
const PENDING_ACKS: [NonZeroUsize; 4] = [NZUsize!(1), NZUsize!(2), NZUsize!(4), NZUsize!(4)];
/// Heights of the anchor a run starts from under `Start::Anchor`, one for each
/// value of the anchor-height bits of [`StoreSettings`]: the first block, one
/// inside the first archive section, and the last of that section and the
/// first of the next (ten items each).
const ANCHOR_HEIGHTS: [u64; 4] = [1, 4, 9, 10];
/// Views of verified blocks the actor keeps below an earlier finalization.
const VIEW_RETENTION: ViewDelta = ViewDelta::new(10);
/// How long one ancestry step may wait for the next block.
const ANCESTRY_STEP: Duration = EVENT_SETTLE;
/// Enough steps to walk from the newest block down to genesis and see the end,
/// when every parent is local.
const MAX_ANCESTRY_STEPS: usize = NUM_BLOCKS as usize + 2;
/// Actor mailbox capacity; a burst longer than this spills into the overflow
/// policy that coalesces hints, floors, and prunes.
const MAILBOX_SIZE: NonZeroUsize = NZUsize!(100);
/// Settle periods the driver waits for a block the actor owes the application.
const DISPATCH_STEPS: usize = 5;
/// Turns each sync of the actor's archives waits. Every turn is one executor
/// iteration, and so one millisecond of the runtime's clock: two chained syncs
/// still fit in one `EVENT_SETTLE`, so the driver's timed waits hold.
const STORE_SYNC_TURNS: u32 = 8;

/// The settings of one store run, read from the last byte of its runtime tape
/// (`raw_bytes`) without drawing from the tape. A last byte of 0, which the
/// empty input and every input without tape bytes get, selects the defaults:
/// the whole forced prefix, a start from genesis and one pending
/// acknowledgement.
///
/// - bit 0: a cold start, which keeps only the first operations of the forced
///   prefix (`SeedBlock`, `ReportFinalization` and `GetBlock` of the first
///   block) and skips the others;
/// - bits 1 and 2: how many of those three operations a cold start keeps (0 to
///   3, and at least 1 when the input draws no operation after them);
/// - bit 3: a start from the processed anchor `Start::Anchor` instead of
///   genesis;
/// - bits 4 and 5: the anchor's height, from [`ANCHOR_HEIGHTS`];
/// - bits 6 and 7: the actor's `max_pending_acks`, from [`PENDING_ACKS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoreSettings {
    /// How many operations of the forced prefix the run keeps.
    prefix: usize,
    /// The height of the canonical block the actor starts from as its
    /// processed anchor, or none for a start from genesis.
    anchor: Option<Height>,
    /// The actor's `max_pending_acks`.
    max_pending_acks: NonZeroUsize,
}

impl StoreSettings {
    /// The settings `byte` selects.
    const fn from_byte(byte: u8) -> Self {
        let prefix = if byte & 1 == 0 {
            FORCED_OPS
        } else {
            ((byte >> 1) & 3) as usize
        };
        let anchor = if byte & (1 << 3) == 0 {
            None
        } else {
            Some(Height::new(ANCHOR_HEIGHTS[((byte >> 4) & 3) as usize]))
        };
        Self {
            prefix,
            anchor,
            max_pending_acks: PENDING_ACKS[(byte >> 6) as usize],
        }
    }

    /// The settings of `input`. A cold start of an input that draws no
    /// operation after the forced prefix keeps at least the first forced
    /// operation, so no run has an empty operation list.
    fn of(input: &MarshalActorStoreInput) -> Self {
        let mut settings = Self::from_byte(input.raw_bytes.last().copied().unwrap_or(0));
        if input.ops.len() <= FORCED_OPS {
            settings.prefix = settings.prefix.max(1);
        }
        settings
    }

    /// Whether the run keeps the operation at `index` of the input.
    const fn keeps(&self, index: usize) -> bool {
        index < self.prefix || index >= FORCED_OPS
    }
}

fn block_idx(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<u8> {
    u.int_in_range(0..=((NUM_BLOCKS - 1) as u8))
}

fn block_index(idx: u8) -> usize {
    (idx as u64 % NUM_BLOCKS) as usize
}

/// Canonical finalization round of `height`. Views advance two per height so
/// every block also has a spare view, above its canonical one and below the
/// next height's, for a finalization at a later view.
fn round_for_height(height: Height) -> Round {
    Round::new(Epoch::zero(), View::new(2 * height.get() - 1))
}

/// The spare view of `height`: a re-proposal finalized after a nullification.
/// A floor at this round stays below the next canonical round, so it neither
/// hides later canonical finalizations nor prunes seeded views above the floor.
fn late_round_for_height(height: Height) -> Round {
    Round::new(Epoch::zero(), View::new(2 * height.get()))
}

fn hint_targets(participants: &[K], selector: u8) -> NonEmptyVec<K> {
    let count = usize::from(selector % 3) + 1;
    let peers = participants
        .iter()
        .skip(1)
        .take(count)
        .cloned()
        .collect::<Vec<_>>();
    NonEmptyVec::try_from(peers).expect("fixture has peers")
}

fn parent_view(height: Height) -> View {
    height
        .previous()
        .filter(|parent| parent.get() > 0)
        .map_or(View::zero(), |parent| round_for_height(parent).view())
}

#[derive(Debug, Clone, Copy)]
pub enum StoreOp {
    SeedBlock {
        block_idx: u8,
    },
    ReportFinalization {
        block_idx: u8,
    },
    GetBlock {
        block_idx: u8,
        by_digest: bool,
    },
    GetInfo {
        block_idx: u8,
        latest: bool,
    },
    GetFinalization {
        block_idx: u8,
    },
    /// `clamp` bounds the height by the processed height so the prune takes
    /// effect; otherwise it may land above the floor and be rejected.
    Prune {
        block_idx: u8,
        clamp: bool,
    },
    /// `late_round` finalizes the block at a view above every canonical round,
    /// so the floor passes the round check even when its height is already
    /// processed.
    SetFloor {
        block_idx: u8,
        late_round: bool,
    },
    HintFinalized {
        block_idx: u8,
        targets: u8,
    },
    /// Enqueues more fire-and-forget messages than the mailbox holds without
    /// yielding, so the tail goes through the overflow policy.
    MessageBurst {
        block_idx: u8,
        count: u8,
    },
    Forward {
        block_idx: u8,
    },
    /// Subscribes to a block and drops the subscription if it is not served
    /// within one settle period.
    Subscribe {
        block_idx: u8,
        by_digest: bool,
    },
    /// Answers a block fetch the actor issued with the canonical block, as a
    /// peer response would. No-op when the block was never requested.
    DeliverBlock {
        block_idx: u8,
        annotation: DeliverAnnotation,
    },
    /// Stops the actor and reopens its archives. A graceful restart first lets
    /// the actor drain its mailbox for one settle period; an `abrupt` one stops
    /// it at once, so a sync it started may not finish.
    Restart {
        abrupt: bool,
    },
    ObserveApplication,
    DirectPutBlock {
        block_idx: u8,
    },
    DirectSyncBlocks,
    DirectGetBlock {
        block_idx: u8,
        by_digest: bool,
    },
    DirectPruneBlocks {
        block_idx: u8,
    },
    DirectMissingBlocks {
        block_idx: u8,
        max: u8,
    },
    DirectLastBlock,
    DirectPutCertificate {
        block_idx: u8,
    },
    DirectSyncCertificates,
    DirectGetCertificate {
        block_idx: u8,
        by_digest: bool,
    },
    DirectPruneCertificates {
        block_idx: u8,
    },
    DirectCertificateRanges {
        block_idx: u8,
    },
    DirectLastCertificate,
    /// Walks the ancestry stream from a canonical block. `bounded` asks for a
    /// round-bound fallback; `serve` answers each parent fetch the stream
    /// issues with the canonical parent.
    Ancestry {
        block_idx: u8,
        bounded: bool,
        serve: bool,
    },
    /// Reads the verified block of a canonical block's round.
    GetVerified {
        block_idx: u8,
    },
    /// Holds application acknowledgements, or acknowledges every held block
    /// and stops holding.
    HoldAcks {
        hold: bool,
    },
    /// Acknowledges up to `count` held blocks, oldest first, one settle
    /// period apart.
    AckBlocks {
        count: u8,
    },
    /// Builds a floor that waits for a pruned anchor while the round floor lags
    /// behind the processed height, then (unless `waiting`) reports the
    /// finalization at the processed height.
    LagFloor {
        waiting: bool,
    },
}

/// First floor of [`StoreOp::LagFloor`]. The anchor of its second floor is one
/// block above, the last height of the first archive section, so one clamped
/// prune removes it and keeps the processed block.
const LAG_FLOOR_BLOCK: u8 = 7;

/// The operations [`StoreOp::LagFloor`] stands for.
fn lag_floor_steps(waiting: bool) -> Vec<StoreOp> {
    let floor = LAG_FLOOR_BLOCK;
    let (anchor, processed, next) = (floor + 1, floor + 2, floor + 3);
    // Hold acknowledgements before the first floor to avoid racing the floor's
    // suspended syncs. In a standalone run (no prior held backlog, processed
    // height below `floor`, and no earlier floor at or above `floor`), this
    // holds the first floor's anchor block so three acknowledgements step
    // through `floor`, `anchor`, and `processed`.
    let mut steps = vec![
        StoreOp::SeedBlock { block_idx: floor },
        StoreOp::HoldAcks { hold: true },
        StoreOp::SetFloor {
            block_idx: floor,
            late_round: false,
        },
        StoreOp::SeedBlock {
            block_idx: processed,
        },
        StoreOp::SeedBlock { block_idx: next },
        StoreOp::ReportFinalization { block_idx: next },
        StoreOp::DeliverBlock {
            block_idx: anchor,
            annotation: DeliverAnnotation::Finalized,
        },
        StoreOp::AckBlocks { count: 3 },
        StoreOp::Prune {
            block_idx: processed,
            clamp: true,
        },
        StoreOp::SetFloor {
            block_idx: anchor,
            late_round: false,
        },
        StoreOp::AckBlocks { count: 1 },
    ];
    if !waiting {
        steps.push(StoreOp::ReportFinalization {
            block_idx: processed,
        });
    }
    steps
}

/// Local annotation of a scripted block delivery, mirroring the block-bearing
/// variants of the resolver's [`Annotation`].
#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum DeliverAnnotation {
    Untrusted,
    Certified,
    Finalized,
}

impl DeliverAnnotation {
    /// The annotation the actor itself attaches to a fetch of `height`.
    fn annotation(self, height: Height) -> Annotation {
        match self {
            Self::Untrusted => Annotation::Untrusted {
                height,
                round: None,
            },
            Self::Certified => Annotation::Certified { height },
            Self::Finalized => Annotation::Finalized(Finalized::ByHeight { height }),
        }
    }
}

impl Arbitrary<'_> for StoreOp {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=255)? {
            0..=24 => Self::SeedBlock {
                block_idx: block_idx(u)?,
            },
            25..=49 => Self::ReportFinalization {
                block_idx: block_idx(u)?,
            },
            50..=61 => Self::GetBlock {
                block_idx: block_idx(u)?,
                by_digest: u.arbitrary()?,
            },
            62..=73 => Self::GetInfo {
                block_idx: block_idx(u)?,
                latest: u.arbitrary()?,
            },
            74..=83 => Self::GetFinalization {
                block_idx: block_idx(u)?,
            },
            84..=91 => Self::Prune {
                block_idx: block_idx(u)?,
                clamp: u.arbitrary()?,
            },
            92..=94 => Self::Restart { abrupt: false },
            95..=96 => Self::Restart { abrupt: true },
            97..=101 => Self::ObserveApplication,
            102..=109 => Self::DirectPutBlock {
                block_idx: block_idx(u)?,
            },
            110..=115 => Self::DirectSyncBlocks,
            116..=123 => Self::DirectGetBlock {
                block_idx: block_idx(u)?,
                by_digest: u.arbitrary()?,
            },
            124..=129 => Self::DirectPruneBlocks {
                block_idx: block_idx(u)?,
            },
            130..=137 => Self::DirectMissingBlocks {
                block_idx: block_idx(u)?,
                max: u.arbitrary()?,
            },
            138..=141 => Self::DirectLastBlock,
            142..=147 => Self::DirectPutCertificate {
                block_idx: block_idx(u)?,
            },
            148..=151 => Self::DirectSyncCertificates,
            152..=155 => Self::DirectGetCertificate {
                block_idx: block_idx(u)?,
                by_digest: u.arbitrary()?,
            },
            156 => Self::DirectPruneCertificates {
                block_idx: block_idx(u)?,
            },
            157..=158 => Self::DirectCertificateRanges {
                block_idx: block_idx(u)?,
            },
            159 => Self::DirectLastCertificate,
            160..=167 => Self::SetFloor {
                block_idx: block_idx(u)?,
                late_round: u.arbitrary()?,
            },
            168..=175 => Self::HintFinalized {
                block_idx: block_idx(u)?,
                targets: u.arbitrary()?,
            },
            176..=179 => Self::MessageBurst {
                block_idx: block_idx(u)?,
                count: u.arbitrary()?,
            },
            180..=184 => Self::Forward {
                block_idx: block_idx(u)?,
            },
            190..=199 => Self::DeliverBlock {
                block_idx: block_idx(u)?,
                annotation: u.arbitrary()?,
            },
            200..=229 => Self::Ancestry {
                block_idx: block_idx(u)?,
                bounded: u.arbitrary()?,
                serve: u.arbitrary()?,
            },
            230..=243 => Self::GetVerified {
                block_idx: block_idx(u)?,
            },
            244..=249 => Self::LagFloor {
                waiting: u.arbitrary()?,
            },
            250..=252 => Self::HoldAcks {
                hold: u.arbitrary()?,
            },
            253..=255 => Self::AckBlocks {
                count: u.int_in_range(1..=NUM_BLOCKS as u8)?,
            },
            _ => Self::Subscribe {
                block_idx: block_idx(u)?,
                by_digest: u.arbitrary()?,
            },
        })
    }
}

/// A store input: the operation stream, decoded as the forced prefix
/// (`FORCED_OPS` operations) and up to `MAX_OPS - FORCED_OPS` drawn ones, the
/// actor mode and the runtime tape.
///
/// The last byte of the tape selects the run's settings (`StoreSettings`): a
/// cold start that runs only the first 0 to 3 operations of the forced prefix
/// (at least 1 when the input draws no operation after it), a start from a
/// processed anchor (`Start::Anchor`) at one of four heights, and 1, 2 or 4
/// pending acknowledgements. It selects them without a draw, so the
/// operations, the actor mode and the tape of an input decode as they do
/// without the settings: an input whose last tape byte is 0, the empty input
/// included, runs the defaults (the whole forced prefix, genesis, one pending
/// acknowledgement), and any other input runs the settings its last byte
/// selects.
#[derive(Debug, Clone)]
pub struct MarshalActorStoreInput {
    /// The runtime tape; its last byte also selects the run's settings.
    pub raw_bytes: Vec<u8>,
    pub ops: Vec<StoreOp>,
    /// Start the actor without a broadcast buffer, so blocks come only from
    /// the cache, the archives, and the resolver.
    pub unbuffered: bool,
}

impl Arbitrary<'_> for MarshalActorStoreInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let extra_ops = u.int_in_range(0..=MAX_OPS - FORCED_OPS)?;
        let mut ops = Vec::with_capacity(FORCED_OPS + extra_ops);
        let forced_ops: [StoreOp; FORCED_OPS] = [
            StoreOp::SeedBlock { block_idx: 0 },
            StoreOp::ReportFinalization { block_idx: 0 },
            StoreOp::GetBlock {
                block_idx: 0,
                by_digest: false,
            },
            StoreOp::GetInfo {
                block_idx: 0,
                latest: false,
            },
            StoreOp::GetFinalization { block_idx: 0 },
            StoreOp::ObserveApplication,
            StoreOp::Prune {
                block_idx: 0,
                clamp: true,
            },
            StoreOp::DirectPutBlock { block_idx: 0 },
            StoreOp::DirectPutBlock { block_idx: 2 },
            StoreOp::DirectSyncBlocks,
            StoreOp::DirectGetBlock {
                block_idx: 0,
                by_digest: false,
            },
            StoreOp::DirectGetBlock {
                block_idx: 2,
                by_digest: true,
            },
            StoreOp::DirectMissingBlocks {
                block_idx: 0,
                max: 4,
            },
            StoreOp::DirectLastBlock,
            StoreOp::DirectPruneBlocks { block_idx: 15 },
            StoreOp::DirectPutBlock { block_idx: 0 },
            StoreOp::DirectPutCertificate { block_idx: 0 },
            StoreOp::DirectPutCertificate { block_idx: 2 },
            StoreOp::DirectSyncCertificates,
            StoreOp::DirectGetCertificate {
                block_idx: 0,
                by_digest: false,
            },
            StoreOp::DirectGetCertificate {
                block_idx: 2,
                by_digest: true,
            },
            StoreOp::DirectCertificateRanges { block_idx: 0 },
            StoreOp::DirectLastCertificate,
            StoreOp::DirectPruneCertificates { block_idx: 15 },
            StoreOp::DirectPutCertificate { block_idx: 0 },
            StoreOp::Restart { abrupt: false },
            StoreOp::ObserveApplication,
            StoreOp::GetVerified { block_idx: 0 },
            StoreOp::Ancestry {
                block_idx: 0,
                bounded: false,
                serve: true,
            },
        ];
        ops.extend(forced_ops);
        for _ in 0..extra_ops {
            ops.push(StoreOp::arbitrary(u)?);
        }
        let unbuffered = u.arbitrary()?;

        let remaining = u.len().min(commonware_consensus_fuzz_core::MAX_RAW_BYTES);
        let raw_bytes = if remaining == 0 {
            vec![0]
        } else {
            u.bytes(remaining)?.to_vec()
        };
        Ok(Self {
            raw_bytes,
            ops,
            unbuffered,
        })
    }
}

fn make_chain() -> Vec<Digested<B>> {
    let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
    let mut parent = genesis.digest();
    let mut blocks = Vec::with_capacity(NUM_BLOCKS as usize);
    for h in 1..=NUM_BLOCKS {
        let height = Height::new(h);
        let block =
            StandardHarness::make_test_block(parent, parent, height, h, NUM_VALIDATORS as u16);
        parent = block.digest();
        blocks.push(block);
    }
    blocks
}

fn make_finalization(block: &Digested<B>, schemes: &[CertScheme]) -> Finalization<CertScheme, D> {
    make_finalization_at(block, round_for_height(block.height()), schemes)
}

fn make_finalization_at(
    block: &Digested<B>,
    round: Round,
    schemes: &[CertScheme],
) -> Finalization<CertScheme, D> {
    let proposal = Proposal::new(round, parent_view(block.height()), block.digest());
    let finalizes: Vec<_> = schemes
        .iter()
        .take(QUORUM as usize)
        .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
        .collect();
    Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential).unwrap()
}

fn assert_returned_block(block: &Digested<B>, returned: &B, label: &str) {
    assert_eq!(
        returned.digest(),
        block.digest(),
        "{label} returned wrong digest for height {}",
        block.height().get(),
    );
}

/// The block of `height` in the model: genesis at 0, else the canonical block.
fn model_block<'a>(
    canonical: &'a [Digested<B>],
    genesis: &'a Digested<B>,
    height: Height,
) -> &'a Digested<B> {
    match height.get() {
        0 => genesis,
        h => &canonical[(h - 1) as usize],
    }
}

/// What the harness has handed the actor, for the verified-block and ancestry
/// checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreModel {
    pub(crate) verified_ever: [bool; NUM_BLOCKS as usize],
    pub(crate) verified_since_restart: [bool; NUM_BLOCKS as usize],
    pub(crate) finalization_given: [bool; NUM_BLOCKS as usize],
    pub(crate) max_final_view: Option<View>,
}

impl StoreModel {
    /// A `SeedBlock` whose persistence returned `persisted`: only a persisted
    /// block counts as verified.
    fn seeded(&mut self, idx: usize, persisted: bool, hooks: &StoreHooks) {
        if !persisted {
            return;
        }
        if hooks.suppress_verified_ever != Some(idx) {
            self.verified_ever[idx] = true;
        }
        self.verified_since_restart[idx] = true;
    }

    fn finalization(&mut self, idx: usize, round: Round) {
        self.finalization_given[idx] = true;
        self.max_final_view = Some(
            self.max_final_view
                .map_or(round.view(), |view| view.max(round.view())),
        );
    }

    /// A block verified since the last restart, at a view no finalization the
    /// actor holds can have pruned yet.
    fn verified_is_retained(&self, idx: usize, round: Round) -> bool {
        self.verified_since_restart[idx]
            && self
                .max_final_view
                .is_none_or(|max| round.view() >= max.saturating_sub(VIEW_RETENTION))
    }
}

/// Test-only changes to the model; the fuzz entry uses the default.
#[derive(Clone, Debug, Default)]
pub(crate) struct StoreHooks {
    /// Leaves `verified_ever` unset for this block index after its seed.
    pub(crate) suppress_verified_ever: Option<usize>,
    /// Before each restart's checks, records a delivery of this height with
    /// this digest, as if the application had been handed it.
    pub(crate) forge_delivery: Option<(Height, D)>,
    /// Withholds blocks at or above this height from the application without
    /// acknowledging them, so the actor waits on an acknowledgement the
    /// application does not show: a stall SF-1 must report.
    pub(crate) withhold_from: Option<Height>,
    /// Drops the first delivery of every restarted actor from what the
    /// application shows, as if the actor had skipped it.
    pub(crate) drop_delivery_after_restart: bool,
    /// Prunes the finalized blocks below this height from storage at each
    /// restart, while no actor runs, as if the actor had applied a prune it
    /// must ignore.
    pub(crate) prune_on_restart: Option<Height>,
    /// The first block at this height is acknowledged at once and never
    /// reaches the application of the first actor, which records no delivery
    /// of it, as if that actor had skipped it.
    pub(crate) skip_delivery_of: Option<Height>,
    /// Checks backpressure with this window instead of the actor's
    /// `max_pending_acks`.
    pub(crate) backpressure_window: Option<NonZeroUsize>,
}

/// How an `Ancestry` walk ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AncestryEnd {
    /// `Mailbox::ancestry` gave no stream within a step.
    NoStream,
    /// The stream yielded genesis and then ended.
    Genesis,
    /// The stream ended before genesis.
    Early,
    /// A step timed out and nothing was served.
    Pending,
    /// The step bound was reached.
    StepCap,
}

/// One event of a store run, recorded for the crate's tests.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum StoreEvent {
    TimedRegistered {
        label: &'static str,
    },
    /// The clock an ancestry call gets: one id per distinct `Arc`.
    AncestryClock {
        id: usize,
    },
    Model {
        op: usize,
        model: StoreModel,
    },
    AncestryFallback {
        block_idx: usize,
        fallback: DigestFallback,
    },
    AncestryYield {
        height: Height,
    },
    AncestryDone {
        end: AncestryEnd,
        polls: usize,
    },
    Delivery {
        height: Height,
        verdict: Option<Outcome>,
    },
    VerifiedQuery {
        round: Round,
        returned: Option<D>,
    },
    /// A restart passed its checks: the processed height answered before it
    /// and the one the new actor starts from, and the delivered heights it
    /// found again.
    Restarted {
        abrupt: bool,
        before: Option<Height>,
        after: Option<Height>,
        survived: Vec<Height>,
    },
    /// The actor a restart stops had handed the application these heights,
    /// in order.
    Handed {
        heights: Vec<Height>,
    },
    /// The abrupt restart of step `op` crashed the whole runtime under `plan`,
    /// with `waiting` durability operations waiting out their turns, whose
    /// bytes the crash finds in flight.
    RuntimeCrash {
        op: usize,
        plan: TornCrash,
        waiting: usize,
    },
}

/// The heights `application` was handed, in order.
fn handed(application: &StoreApplication) -> Vec<Height> {
    application
        .inner
        .delivered()
        .into_iter()
        .map(|(height, _)| height)
        .collect()
}

/// Events of a store run. Only test builds record them. The second field
/// keeps every clock an ancestry call got alive until the run ends, so two
/// clocks never share an address.
#[derive(Debug, Default)]
pub(crate) struct StoreTrace(
    #[cfg(test)] pub(crate) Vec<StoreEvent>,
    #[cfg(test)] Vec<Arc<dyn std::any::Any + Send + Sync>>,
);

impl StoreTrace {
    #[cfg_attr(not(test), allow(unused_variables))]
    fn record(&mut self, event: impl FnOnce() -> StoreEvent) {
        #[cfg(test)]
        self.0.push(event());
    }

    /// Records which clock an ancestry call gets.
    #[cfg_attr(not(test), allow(unused_variables))]
    fn record_clock<C: Send + Sync + 'static>(&mut self, clock: &Arc<C>) {
        #[cfg(test)]
        {
            let clock: Arc<dyn std::any::Any + Send + Sync> = clock.clone();
            let id = self
                .1
                .iter()
                .position(|seen| Arc::ptr_eq(seen, &clock))
                .unwrap_or_else(|| {
                    self.1.push(clock);
                    self.1.len() - 1
                });
            self.0.push(StoreEvent::AncestryClock { id });
        }
    }

    /// Drops the clocks kept for `record_clock` before the trace leaves the
    /// runtime.
    fn release_clocks(&mut self) {
        #[cfg(test)]
        self.1.clear();
    }
}

/// Crypto: `SimplexCertificateMock`. Marshal: standard, store driven directly
/// below the wrapper, buffered or unbuffered from fuzz input. Cluster: single
/// validator, prunable archives. Liveness: only SF-1, checked in
/// `ReportFinalization`: when a floor was set since the last restart and every
/// such floor is at or below the reported round, the application holds no
/// block, the reported block is local at or below the processed height and the
/// next block is stored at or below the tip the actor reported to the
/// application, a block above the processed height must reach the application,
/// or the processed height must rise, within `DISPATCH_STEPS` settle periods;
/// otherwise it panics with `SF-1 violated:`. An actor that stores a
/// finalization without reporting its tip is not checked.
/// App: the marshal mock, acknowledging each block on delivery unless the input
/// holds acknowledgements (`HoldAcks`, `AckBlocks`). Settings: the last tape
/// byte selects a cold start, a start from a processed anchor and the actor's
/// pending acknowledgements (see [`MarshalActorStoreInput`]).
pub fn fuzz_marshal_actor_store(input: MarshalActorStoreInput) {
    reject_override("fuzz_marshal_actor_store");
    let _ = run_store(input, &StoreHooks::default());
}

/// What a store run carries across the runtime crash of an abrupt restart.
struct StoreCarry {
    trace: StoreTrace,
    ledger: RestartLedger,
    model: StoreModel,
    participants: Vec<K>,
    schemes: Vec<CertScheme>,
    /// The step whose abrupt restart crashed the runtime.
    crashed_at: usize,
}

/// Runs one store input and returns its trace (empty outside tests).
///
/// One abrupt restart of the input, chosen from the runtime's random stream,
/// crashes the whole runtime instead of aborting the actor: the actor runs on
/// for the crash plan's wait, so the crash can land inside a sync it has
/// suspended, and the storage keeps the unsynced bytes the plan's write fault
/// selects. The next runtime rebuilds the network, the harness archives and
/// the actor from that storage and runs the restart's checks there. Every other
/// restart stays inside the runtime.
pub(crate) fn run_store(input: MarshalActorStoreInput, hooks: &StoreHooks) -> StoreTrace {
    let rng = FuzzRng::new(input.raw_bytes.clone());
    let cfg = deterministic::Config::new().with_rng(rng);
    let executor = deterministic::Runner::new(cfg);
    // Every run suspends its syncs, so a restart or the runtime crash, when
    // the input has one, can land inside a sync.
    let _suspend = yielding_sync::scope(STORE_SYNC_TURNS);
    let (trace, auditor) = torn_crash::run(executor, |context, carry| {
        store_phase(context, input.clone(), hooks.clone(), carry)
    });
    // The last runtime has ended, its task teardown included.
    if let Some(auditor) = auditor {
        commonware_consensus_fuzz_core::run_digest::record(|| auditor.state());
    }
    trace
}

/// One runtime of a store run: the whole run, or the part before or after the
/// runtime crash. While a run digest capture is open
/// (`commonware_consensus_fuzz_core::run_digest`), the last one returns its
/// auditor with the trace, for the digest after the runtime ends.
async fn store_phase(
    mut context: deterministic::Context,
    input: MarshalActorStoreInput,
    hooks: StoreHooks,
    carry: Option<StoreCarry>,
) -> Phase<StoreCarry, (StoreTrace, Option<Arc<deterministic::Auditor>>)> {
    let unbuffered = input.unbuffered;
    let settings = StoreSettings::of(&input);
    {
        let resumed = carry.as_ref().map(|carry| carry.crashed_at);
        let (mut trace, mut ledger, mut model, participants, schemes) = match carry {
            None => {
                let (participants, schemes) =
                    SimplexCertificateMock::setup(&mut context, NAMESPACE, NUM_VALIDATORS);
                (
                    StoreTrace::default(),
                    RestartLedger::default(),
                    StoreModel::default(),
                    participants,
                    schemes,
                )
            }
            Some(carry) => (
                carry.trace,
                carry.ledger,
                carry.model,
                carry.participants,
                carry.schemes,
            ),
        };
        let mut newest_floor: Option<View> = None;
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        let validator = participants[0].clone();
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let partition_prefix = format!("store-fuzz-{validator}");
        let canonical = make_chain();
        let finalizations = canonical
            .iter()
            .map(|block| make_finalization(block, &schemes))
            .collect::<Vec<_>>();

        let mut direct_finalizations = prunable::Archive::init(
            context.child("direct_finalizations"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-direct-finalizations-metadata"),
                key_partition: format!("{partition_prefix}-direct-finalizations-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-direct-finalizations-value"),
                compression: None,
                codec_config: CertScheme::certificate_codec_config_unbounded(),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize direct finalizations archive");
        let mut direct_blocks = prunable::Archive::init(
            context.child("direct_blocks"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-direct-blocks-metadata"),
                key_partition: format!("{partition_prefix}-direct-blocks-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-direct-blocks-value"),
                compression: None,
                codec_config: (),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize direct blocks archive");

        let (mut node, storage) = node_task(&context).await;
        let setup = setup_prunable_validator_cert_mock(
            context.child("validator"),
            storage,
            &oracle,
            validator.clone(),
            &schemes,
            &partition_prefix,
            page_cache.clone(),
            unbuffered,
            &hooks,
            resumed.is_none(),
            &ledger.prunes,
            settings,
        )
        .await;
        let mut application = setup.2;
        let mut mailbox = setup.0;
        let mut actor_handle = setup.3;
        let mut resolver = setup.4;
        if resumed.is_none() {
            // The actor syncs a processed anchor before it starts.
            ledger.answered(setup.5);
            ledger.start = setup.5;
            ledger.max_pending_acks = settings.max_pending_acks;
        }

        let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
        let ancestry_context = context.child("ancestry");
        let timed = Timed::register(
            &ancestry_context,
            "ancestor_fetch_duration",
            "Time to fetch a parent through the ancestry stream",
        );
        if resumed.is_none() {
            trace.record(|| StoreEvent::TimedRegistered { label: "ancestry" });
        }
        let clock = Arc::new(ancestry_context);

        let steps: Vec<(usize, StoreOp)> = input
            .ops
            .into_iter()
            .enumerate()
            .filter(|(index, _)| settings.keeps(*index))
            .flat_map(|(_, op)| match op {
                StoreOp::LagFloor { waiting } => lag_floor_steps(waiting),
                op => vec![op],
            })
            .enumerate()
            .collect();

        // The restart the runtime crash interrupted: its checks run on the
        // rebuilt actor, and the model is recorded after them, as an abrupt
        // restart inside the runtime does.
        if let Some(crashed_at) = resumed {
            let durable = ledger.check_processed(setup.5);
            let survived = ledger.check_blocks(&mailbox).await;
            trace.record(|| StoreEvent::Restarted {
                abrupt: true,
                before: durable,
                after: setup.5,
                survived,
            });
            model.verified_since_restart = [false; NUM_BLOCKS as usize];
            trace.record(|| StoreEvent::Model {
                op: crashed_at,
                model: model.clone(),
            });
        }

        // The first runtime picks one abrupt restart to crash it and arms the
        // crash plan's write fault before any step runs.
        let mut crash = None;
        if resumed.is_none() {
            let abrupt: Vec<usize> = steps
                .iter()
                .filter(|(_, op)| matches!(op, StoreOp::Restart { abrupt: true }))
                .map(|(op_index, _)| *op_index)
                .collect();
            if !abrupt.is_empty() {
                let at = abrupt[context.random_range(0..abrupt.len())];
                let plan = TornCrash::draw(&mut context, STORE_SYNC_TURNS);
                plan.arm(&context);
                crash = Some((at, plan));
            }
        }

        let mut steps = steps
            .into_iter()
            .skip(resumed.map_or(0, |crashed_at| crashed_at + 1))
            .peekable();
        // The rebuilt actor settles after the interrupted restart, as it does
        // after one inside the runtime.
        if resumed.is_some()
            && !matches!(steps.peek(), Some((_, StoreOp::Restart { abrupt: true })))
        {
            context.sleep(EVENT_SETTLE).await;
        }
        while let Some((op_index, op)) = steps.next() {
            match op {
                StoreOp::LagFloor { .. } => unreachable!("expanded into its steps"),
                StoreOp::SeedBlock { block_idx } => {
                    let block = &canonical[block_index(block_idx)];
                    let persisted = mailbox
                        .verified(block.inner().context.round, block.clone())
                        .await;
                    model.seeded(block_index(block_idx), persisted, &hooks);
                    assert!(persisted);
                }
                StoreOp::ReportFinalization { block_idx } => {
                    let block = &canonical[block_index(block_idx)];
                    let finalization = finalizations[block_index(block_idx)].clone();
                    let view = finalization.round().view();
                    // The actor owes the application the next block when a floor was
                    // set since the last restart and every such floor is at or below
                    // this round, the application holds no block, the reported block is
                    // local at or below the processed height, and the next block is
                    // stored at or below the tip the actor reported to the application.
                    // An actor that stores a finalization but never reports the higher
                    // tip stalls unseen here. The actor runs on during the queries, so
                    // the application is read again after them, with no await before
                    // the report.
                    let mut owed = None;
                    if newest_floor.is_some_and(|floor| floor <= view)
                        && application.inner.pending_ack_heights().is_empty()
                    {
                        let processed = ledger
                            .processed(&mailbox)
                            .await
                            .unwrap_or_else(Height::zero);
                        if block.height() <= processed
                            && mailbox.get_block(&block.digest()).await.is_some()
                            && mailbox.get_block(processed.next()).await.is_some()
                            && application
                                .inner
                                .tip()
                                .is_some_and(|(tip, _)| tip >= processed.next())
                            && application.inner.pending_ack_heights().is_empty()
                        {
                            owed = Some((processed, application.inner.delivered().len()));
                        }
                    }
                    model.finalization(block_index(block_idx), finalization.round());
                    let feedback = mailbox.report(Activity::Finalization(finalization));
                    if let Some((processed, delivered)) = owed.filter(|_| feedback == Feedback::Ok)
                    {
                        let mut resumed = false;
                        for _ in 0..DISPATCH_STEPS {
                            context.sleep(EVENT_SETTLE).await;
                            let now = ledger
                                .processed(&mailbox)
                                .await
                                .unwrap_or_else(Height::zero);
                            if now > processed
                                || application
                                    .inner
                                    .delivered()
                                    .iter()
                                    .skip(delivered)
                                    .any(|(height, _)| *height > processed)
                            {
                                resumed = true;
                                break;
                            }
                        }
                        assert!(
                            resumed,
                            "SF-1 violated: no block reached the application after the round \
                             floor passed every floor set, with height {} stored above the \
                             processed height {}",
                            processed.next().get(),
                            processed.get(),
                        );
                    }
                }
                StoreOp::GetBlock {
                    block_idx,
                    by_digest,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let digest = block.digest();
                    // The request names the block the way an archive does, so the answer
                    // also depends on the conversion into a marshal identifier.
                    let identifier: Identifier<_> = if by_digest {
                        ArchiveIdentifier::Key(&digest).into()
                    } else {
                        ArchiveIdentifier::Index(block.height().get()).into()
                    };
                    match &identifier {
                        Identifier::Digest(converted) if by_digest => assert_eq!(
                            *converted, digest,
                            "archive key converted to another digest",
                        ),
                        Identifier::Height(converted) if !by_digest => assert_eq!(
                            *converted,
                            block.height(),
                            "archive index converted to another height",
                        ),
                        _ => panic!("archive identifier converted to another kind of request"),
                    }
                    if let Some(returned) = mailbox.get_block(identifier).await {
                        assert_returned_block(block, returned.inner(), "GetBlock");
                    }
                }
                StoreOp::GetInfo { block_idx, latest } => {
                    let block = &canonical[block_index(block_idx)];
                    let returned = if latest {
                        mailbox.get_info(Identifier::Latest).await
                    } else {
                        mailbox.get_info(block.height()).await
                    };
                    if let Some((height, digest)) = returned
                        && height.get() != 0
                    {
                        let Some(expected) = canonical.get((height.get() - 1) as usize) else {
                            panic!("GetInfo returned unexpected height {}", height.get());
                        };
                        assert_eq!(
                            digest,
                            expected.digest(),
                            "GetInfo returned wrong digest for height {}",
                            height.get(),
                        );
                    }
                }
                StoreOp::GetFinalization { block_idx } => {
                    let block = &canonical[block_index(block_idx)];
                    if let Some(finalization) = mailbox.get_finalization(block.height()).await {
                        assert_eq!(
                            finalization.proposal.payload,
                            block.digest(),
                            "GetFinalization returned wrong payload for height {}",
                            block.height().get(),
                        );
                    }
                }
                StoreOp::Prune { block_idx, clamp } => {
                    let mut height = Height::new(block_index(block_idx) as u64 + 1);
                    if clamp {
                        let processed = ledger
                            .processed(&mailbox)
                            .await
                            .unwrap_or_else(Height::zero);
                        height = height.min(processed);
                    }
                    mailbox.prune(height);
                }
                StoreOp::SetFloor {
                    block_idx,
                    late_round,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let finalization = if late_round {
                        make_finalization_at(block, late_round_for_height(block.height()), &schemes)
                    } else {
                        finalizations[block_index(block_idx)].clone()
                    };
                    model.finalization(block_index(block_idx), finalization.round());
                    newest_floor = newest_floor.max(Some(finalization.round().view()));
                    ledger.floor(block.height(), application.inner.delivered().len());
                    mailbox.set_floor(finalization);
                }
                StoreOp::HintFinalized { block_idx, targets } => {
                    let height = canonical[block_index(block_idx)].height();
                    mailbox.hint_finalized(height, hint_targets(&participants, targets));
                }
                StoreOp::MessageBurst { block_idx, count } => {
                    let start = block_index(block_idx);
                    for i in 0..MAILBOX_SIZE.get() + 1 + usize::from(count) {
                        let idx = (start + i) % NUM_BLOCKS as usize;
                        let height = canonical[idx].height();
                        match i % 8 {
                            5 => mailbox.prune(height),
                            6 => {
                                ledger.floor(height, application.inner.delivered().len());
                                model.finalization(idx, finalizations[idx].round());
                                newest_floor =
                                    newest_floor.max(Some(finalizations[idx].round().view()));
                                mailbox.set_floor(finalizations[idx].clone());
                            }
                            7 => {
                                model.finalization(idx, finalizations[idx].round());
                                let _ = mailbox
                                    .report(Activity::Finalization(finalizations[idx].clone()));
                            }
                            _ => {
                                mailbox.hint_finalized(height, hint_targets(&participants, i as u8))
                            }
                        }
                    }
                }
                StoreOp::Forward { block_idx } => {
                    let block = &canonical[block_index(block_idx)];
                    let _ = mailbox.forward(
                        block.inner().context.round,
                        block.digest(),
                        Recipients::All,
                    );
                }
                StoreOp::Subscribe {
                    block_idx,
                    by_digest,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let receiver = if by_digest {
                        mailbox.subscribe_by_digest(block.digest(), DigestFallback::Wait)
                    } else {
                        mailbox.subscribe_by_commitment(
                            block.digest(),
                            CommitmentFallback::FetchByCommitment {
                                height: block.height(),
                                round: None,
                            },
                        )
                    };
                    select! {
                        returned = receiver => {
                            if let Ok(returned) = returned {
                                assert_returned_block(block, returned.inner(), "Subscribe");
                            }
                        },
                        _ = context.sleep(EVENT_SETTLE) => {},
                    }
                }
                StoreOp::DeliverBlock {
                    block_idx,
                    annotation,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let key = Key::Block(block.digest());
                    let requested = resolver
                        .fetches()
                        .iter()
                        .any(|(fetched, _)| *fetched == key);
                    let processed_before = ledger
                        .processed(&mailbox)
                        .await
                        .unwrap_or_else(Height::zero);
                    let held_before = mailbox.get_block(&block.digest()).await.is_some();
                    let verdict = if requested {
                        let verdict = resolver.deliver(
                            key,
                            annotation.annotation(block.height()),
                            block.encode(),
                        );
                        select! {
                            verdict = verdict => verdict.ok(),
                            _ = context.sleep(EVENT_SETTLE) => None,
                        }
                    } else {
                        None
                    };
                    if let Some(verdict) = verdict {
                        // A delivery below the floor is ignored rather than admitted; only a
                        // rejection blames the canonical block.
                        assert_ne!(
                            verdict,
                            Outcome::Invalid,
                            "canonical block delivery rejected at height {}",
                            block.height().get(),
                        );
                        // An admitted block above the processed height is
                        // served by digest; one at or below the floor is not
                        // admitted.
                        let returned = mailbox.get_block(&block.digest()).await;
                        let processed = ledger
                            .processed(&mailbox)
                            .await
                            .unwrap_or_else(Height::zero);
                        if block.height() > processed {
                            let returned =
                                returned.expect("delivered block above the floor is held");
                            assert_returned_block(block, returned.inner(), "DeliverBlock");
                        } else if !held_before && block.height() <= processed_before {
                            assert!(
                                returned.is_none(),
                                "block at or below the processed floor admitted at height {}",
                                block.height().get(),
                            );
                        }
                    }
                }
                StoreOp::Restart { abrupt: true }
                    if crash.is_some_and(|(at, _)| at == op_index) =>
                {
                    // The actor runs on for the plan's wait, then the whole
                    // runtime crashes with whatever it has in flight.
                    let (_, plan) = crash.expect("the guard matched a crash");
                    plan.wait(&context).await;
                    let waiting = yielding_sync::waiting();
                    ledger.stopped(&application, &hooks);
                    trace.record(|| StoreEvent::Handed {
                        heights: handed(&application),
                    });
                    ledger.delivered.extend(hooks.forge_delivery);
                    trace.record(|| StoreEvent::RuntimeCrash {
                        op: op_index,
                        plan,
                        waiting,
                    });
                    trace.release_clocks();
                    return Phase::Crash(StoreCarry {
                        trace,
                        ledger,
                        model,
                        participants,
                        schemes,
                        crashed_at: op_index,
                    });
                }
                StoreOp::Restart { abrupt } => {
                    // An abrupt restart asks the actor nothing: an answer waits
                    // for the syncs the actor is in, so asking would let them
                    // finish before the abort.
                    if !abrupt {
                        ledger.processed(&mailbox).await;
                    }
                    drop(mailbox);
                    if !abrupt {
                        // Let the actor exit on its closed mailbox before it is
                        // aborted.
                        context.sleep(EVENT_SETTLE).await;
                    }
                    // Stop the actor and every sync its archives started, so the
                    // same partitions reopen with only what was synced.
                    node.abort();
                    actor_handle.abort();
                    let _ = actor_handle.await;
                    let _ = node.await;
                    // The executor drops the node's aborted tasks in one more pass.
                    reschedule().await;
                    ledger.stopped(&application, &hooks);
                    trace.record(|| StoreEvent::Handed {
                        heights: handed(&application),
                    });
                    ledger.delivered.extend(hooks.forge_delivery);
                    drop(application);
                    if let Some(height) = hooks.prune_on_restart {
                        prune_finalized_blocks(&context, &partition_prefix, height).await;
                    }
                    let storage;
                    (node, storage) = node_task(&context).await;
                    let setup = setup_prunable_validator_cert_mock(
                        context.child("validator_restart"),
                        storage,
                        &oracle,
                        validator.clone(),
                        &schemes,
                        &partition_prefix,
                        page_cache.clone(),
                        unbuffered,
                        &hooks,
                        false,
                        &ledger.prunes,
                        settings,
                    )
                    .await;
                    application = setup.2;
                    mailbox = setup.0;
                    actor_handle = setup.3;
                    resolver = setup.4;
                    let durable = ledger.check_processed(setup.5);
                    let survived = ledger.check_blocks(&mailbox).await;
                    trace.record(|| StoreEvent::Restarted {
                        abrupt,
                        before: durable,
                        after: setup.5,
                        survived,
                    });
                    model.verified_since_restart = [false; NUM_BLOCKS as usize];
                    newest_floor = None;
                }
                StoreOp::ObserveApplication => {
                    let _ = application.inner.tip();
                    let _ = application.inner.blocks();
                    ledger.processed(&mailbox).await;
                }
                StoreOp::DirectPutBlock { block_idx } => {
                    let block = canonical[block_index(block_idx)].clone();
                    direct_blocks = StoreBlocks::put(direct_blocks, block.digest(), block.inner())
                        .await
                        .expect("direct block put failed");
                }
                StoreOp::DirectSyncBlocks => {
                    direct_blocks = StoreBlocks::sync(direct_blocks)
                        .await
                        .expect("direct block sync failed");
                }
                StoreOp::DirectGetBlock {
                    block_idx,
                    by_digest,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let returned = if by_digest {
                        let digest = block.digest();
                        StoreBlocks::get(&direct_blocks, ArchiveIdentifier::Key(&digest)).await
                    } else {
                        StoreBlocks::get(
                            &direct_blocks,
                            ArchiveIdentifier::Index(block.height().get()),
                        )
                        .await
                    }
                    .expect("direct block get failed");
                    if let Some(returned) = returned {
                        assert_returned_block(block, &returned, "DirectGetBlock");
                    }
                }
                StoreOp::DirectPruneBlocks { block_idx } => {
                    let height = Height::new(block_index(block_idx) as u64 + 1);
                    direct_blocks = StoreBlocks::prune(direct_blocks, height)
                        .await
                        .expect("direct block prune failed");
                }
                StoreOp::DirectMissingBlocks { block_idx, max } => {
                    let start = Height::new(block_index(block_idx) as u64 + 1);
                    let max = usize::from(max % 8) + 1;
                    let missing = StoreBlocks::missing_items(&direct_blocks, start, max);
                    assert!(missing.len() <= max, "too many missing direct blocks");
                }
                StoreOp::DirectLastBlock => {
                    let _ = StoreBlocks::last_index(&direct_blocks);
                }
                StoreOp::DirectPutCertificate { block_idx } => {
                    let block = &canonical[block_index(block_idx)];
                    direct_finalizations = StoreCertificates::put(
                        direct_finalizations,
                        block.height(),
                        block.digest(),
                        &finalizations[block_index(block_idx)],
                    )
                    .await
                    .expect("direct finalization put failed");
                }
                StoreOp::DirectSyncCertificates => {
                    direct_finalizations = StoreCertificates::sync(direct_finalizations)
                        .await
                        .expect("direct finalization sync failed");
                }
                StoreOp::DirectGetCertificate {
                    block_idx,
                    by_digest,
                } => {
                    let block = &canonical[block_index(block_idx)];
                    let returned = if by_digest {
                        let digest = block.digest();
                        StoreCertificates::get(
                            &direct_finalizations,
                            ArchiveIdentifier::Key(&digest),
                        )
                        .await
                    } else {
                        StoreCertificates::get(
                            &direct_finalizations,
                            ArchiveIdentifier::Index(block.height().get()),
                        )
                        .await
                    }
                    .expect("direct finalization get failed");
                    if let Some(finalization) = returned {
                        assert_eq!(
                            finalization.proposal.payload,
                            block.digest(),
                            "DirectGetCertificate returned wrong payload for height {}",
                            block.height().get(),
                        );
                    }
                }
                StoreOp::DirectPruneCertificates { block_idx } => {
                    let height = Height::new(block_index(block_idx) as u64 + 1);
                    direct_finalizations = StoreCertificates::prune(direct_finalizations, height)
                        .await
                        .expect("direct finalization prune failed");
                }
                StoreOp::DirectCertificateRanges { block_idx } => {
                    let from = Height::new(block_index(block_idx) as u64);
                    let ranges = StoreCertificates::ranges_from(&direct_finalizations, from)
                        .collect::<Vec<_>>();
                    for (start, end) in ranges {
                        assert!(start <= end, "invalid direct finalization range");
                    }
                }
                StoreOp::DirectLastCertificate => {
                    let _ = StoreCertificates::last_index(&direct_finalizations);
                }
                StoreOp::Ancestry {
                    block_idx,
                    bounded,
                    serve,
                } => {
                    let idx = block_index(block_idx);
                    let start = &canonical[idx];
                    let round = start.inner().context.round;
                    // `Wait` passes no bound, so it starts only from a block
                    // whose finalization the actor was given.
                    let fallback = if bounded || !model.finalization_given[idx] {
                        DigestFallback::FetchByRound { round }
                    } else {
                        DigestFallback::Wait
                    };
                    trace.record(|| StoreEvent::AncestryFallback {
                        block_idx: idx,
                        fallback,
                    });
                    let call_clock = clock.clone();
                    trace.record_clock(&call_clock);
                    let stream = select! {
                        stream = mailbox.ancestry(
                            call_clock,
                            (fallback, start.digest()),
                            timed.clone(),
                        ) => stream,
                        _ = context.sleep(ANCESTRY_STEP) => None,
                    };
                    let Some(mut stream) = stream else {
                        trace.record(|| StoreEvent::AncestryDone {
                            end: AncestryEnd::NoStream,
                            polls: 0,
                        });
                        trace.record(|| StoreEvent::Model {
                            op: op_index,
                            model: model.clone(),
                        });
                        context.sleep(EVENT_SETTLE).await;
                        continue;
                    };
                    assert_eq!(
                        stream.peek().map(|peeked| peeked.digest()),
                        Some(start.digest()),
                        "RA-10 violated: peek before the first yield is not the start at height {}",
                        start.height().get(),
                    );

                    // `None` once genesis was yielded: the next step must end the stream.
                    let mut expected = Some(start.height());
                    let mut resolved = false;
                    let mut polls = 0;
                    let mut end = AncestryEnd::StepCap;
                    while polls < MAX_ANCESTRY_STEPS {
                        polls += 1;
                        let step = select! {
                            next = stream.next() => Some(next),
                            _ = context.sleep(ANCESTRY_STEP) => None,
                        };
                        let Some(height) = expected else {
                            assert!(
                                matches!(step, Some(None)),
                                "RA-14 violated: the stream did not end at once after genesis",
                            );
                            end = AncestryEnd::Genesis;
                            break;
                        };
                        match step {
                            Some(Some(block)) => {
                                let want = model_block(&canonical, &genesis, height);
                                assert_eq!(
                                    block.digest(),
                                    want.digest(),
                                    "RA-11 violated: ancestry yielded a block other than the \
                                     canonical one at height {}",
                                    height.get(),
                                );
                                resolved = false;
                                trace.record(|| StoreEvent::AncestryYield { height });
                                expected = height.previous();
                            }
                            Some(None) => {
                                assert!(
                                    !resolved,
                                    "RA-12 violated: the stream ended after its parent at height \
                                     {} was delivered",
                                    height.get(),
                                );
                                end = AncestryEnd::Early;
                                break;
                            }
                            None => {
                                assert!(
                                    !resolved,
                                    "RA-12 violated: the parent at height {} was delivered but \
                                     not yielded",
                                    height.get(),
                                );
                                end = AncestryEnd::Pending;
                                // A delivery needs one more step to check its parent.
                                if !serve || polls == MAX_ANCESTRY_STEPS {
                                    break;
                                }
                                let parent = model_block(&canonical, &genesis, height);
                                let key = Key::Block(parent.digest());
                                let Some((_, annotation)) = resolver
                                    .active_fetches()
                                    .into_iter()
                                    .find(|(fetched, _)| *fetched == key)
                                else {
                                    break;
                                };
                                let verdict = resolver.deliver(key, annotation, parent.encode());
                                let verdict = select! {
                                    verdict = verdict => verdict.ok(),
                                    _ = context.sleep(EVENT_SETTLE) => None,
                                };
                                trace.record(|| StoreEvent::Delivery { height, verdict });
                                assert_ne!(
                                    verdict,
                                    Some(Outcome::Invalid),
                                    "RA-13 violated: canonical parent rejected at height {}",
                                    height.get(),
                                );
                                if !matches!(verdict, Some(Outcome::Resolved(_))) {
                                    break;
                                }
                                resolved = true;
                                end = AncestryEnd::StepCap;
                            }
                        }
                    }
                    drop(stream);
                    trace.record(|| StoreEvent::AncestryDone { end, polls });
                }
                StoreOp::HoldAcks { hold } => {
                    application.hold.store(hold, Ordering::Relaxed);
                    if !hold {
                        application.acknowledge_all();
                    }
                }
                StoreOp::AckBlocks { count } => {
                    for _ in 0..count {
                        if application.inner.acknowledge_next().is_none() {
                            break;
                        }
                        context.sleep(EVENT_SETTLE).await;
                    }
                }
                StoreOp::GetVerified { block_idx } => {
                    let idx = block_index(block_idx);
                    let block = &canonical[idx];
                    let round = block.inner().context.round;
                    let returned = mailbox.get_verified(round).await;
                    trace.record(|| StoreEvent::VerifiedQuery {
                        round,
                        returned: returned.as_ref().map(|returned| returned.digest()),
                    });
                    if let Some(returned) = &returned {
                        assert_eq!(
                            returned.digest(),
                            block.digest(),
                            "RA-15 violated: verified block of round {round} is not the one \
                             verified there",
                        );
                    }
                    if !model.verified_ever[idx] {
                        assert!(
                            returned.is_none(),
                            "RA-16 violated: a block is verified at round {round}, where none \
                             was verified",
                        );
                    }
                    if model.verified_is_retained(idx, round) {
                        assert!(
                            returned.is_some(),
                            "RA-17 violated: the block verified at round {round} is missing \
                             within retention",
                        );
                    }
                }
            }
            trace.record(|| StoreEvent::Model {
                op: op_index,
                model: model.clone(),
            });
            // An abrupt restart lands on whatever the last operation left in
            // flight.
            if !matches!(steps.peek(), Some((_, StoreOp::Restart { abrupt: true }))) {
                context.sleep(EVENT_SETTLE).await;
            }
        }
        ledger.stopped(&application, &hooks);
        trace.release_clocks();
        let auditor =
            commonware_consensus_fuzz_core::run_digest::capturing().then(|| context.auditor());
        Phase::Done((trace, auditor))
    }
}

#[cfg(test)]
#[path = "../../tests/ancestry_acceptance/store.rs"]
mod ancestry_acceptance;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lag_floor_steps_are_the_recipe() {
        let recipe = vec![
            StoreOp::SeedBlock { block_idx: 7 },
            StoreOp::HoldAcks { hold: true },
            StoreOp::SetFloor {
                block_idx: 7,
                late_round: false,
            },
            StoreOp::SeedBlock { block_idx: 9 },
            StoreOp::SeedBlock { block_idx: 10 },
            StoreOp::ReportFinalization { block_idx: 10 },
            StoreOp::DeliverBlock {
                block_idx: 8,
                annotation: DeliverAnnotation::Finalized,
            },
            StoreOp::AckBlocks { count: 3 },
            StoreOp::Prune {
                block_idx: 9,
                clamp: true,
            },
            StoreOp::SetFloor {
                block_idx: 8,
                late_round: false,
            },
            StoreOp::AckBlocks { count: 1 },
            StoreOp::ReportFinalization { block_idx: 9 },
        ];
        assert_eq!(
            format!("{:?}", lag_floor_steps(false)),
            format!("{recipe:?}")
        );
        assert_eq!(
            format!("{:?}", lag_floor_steps(true)),
            format!("{:?}", &recipe[..11])
        );
    }

    #[test]
    fn lag_floor_runs_without_panicking() {
        for waiting in [false, true] {
            let ops = after_forced([StoreOp::LagFloor { waiting }]);
            for unbuffered in [false, true] {
                fuzz_marshal_actor_store(MarshalActorStoreInput {
                    raw_bytes: vec![0],
                    ops: ops.clone(),
                    unbuffered,
                });
            }
        }
    }

    #[test]
    fn lag_floor_selector_band() {
        for selector in 0..=255u8 {
            for waiting in [0u8, 1] {
                let bytes = [selector, waiting];
                let op = StoreOp::arbitrary(&mut arbitrary::Unstructured::new(&bytes)).unwrap();
                let lag = matches!(op, StoreOp::LagFloor { waiting: w } if w == (waiting == 1));
                assert_eq!(
                    lag,
                    (244..=249).contains(&selector),
                    "selector {selector}, byte {waiting}: {op:?}"
                );
            }
        }
    }

    /// One restart of a run: whether it was abrupt, the processed height before
    /// and after it, and the delivered heights whose blocks it found.
    type RestartRow = (bool, Option<u64>, Option<u64>, Vec<u64>);

    /// The restarts of a run and what their checks found.
    fn restarts(events: &[StoreEvent]) -> Vec<RestartRow> {
        events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::Restarted {
                    abrupt,
                    before,
                    after,
                    survived,
                } => Some((
                    *abrupt,
                    before.map(Height::get),
                    after.map(Height::get),
                    survived.iter().map(|height| height.get()).collect(),
                )),
                _ => None,
            })
            .collect()
    }

    /// Finalizes blocks 1..=4, then restarts abruptly one mailbox round trip
    /// after the last report, while its sync is in flight; holds
    /// acknowledgements, finalizes blocks 5..=6 and restarts abruptly the same
    /// way; then a clamped prune and a graceful restart. One of the two abrupt
    /// restarts crashes the runtime.
    fn bracket_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=3);
        ops.extend(finalizations(0..=3));
        ops.push(StoreOp::GetBlock {
            block_idx: 3,
            by_digest: true,
        });
        ops.push(StoreOp::Restart { abrupt: true });
        ops.push(StoreOp::HoldAcks { hold: true });
        ops.extend(seeds(4..=5));
        ops.extend(finalizations(4..=5));
        ops.push(StoreOp::GetBlock {
            block_idx: 5,
            by_digest: true,
        });
        ops.push(StoreOp::Restart { abrupt: true });
        ops.push(StoreOp::Prune {
            block_idx: 1,
            clamp: true,
        });
        ops.push(StoreOp::Restart { abrupt: false });
        ops
    }

    /// Each restart starts at or above its durable processed height (answered,
    /// recovered, or implied by backpressure) and finds delivered blocks again.
    /// The two abrupt restarts and the graceful one all pass their checks, in
    /// both actor modes.
    #[test]
    fn restarts_keep_processed_and_delivered_blocks() {
        for unbuffered in [false, true] {
            let rows = restarts(&run_ops(bracket_ops(), unbuffered));
            let abrupt: Vec<bool> = rows.iter().map(|(abrupt, ..)| *abrupt).collect();
            assert_eq!(abrupt, [true, true, false]);
            for (_, before, after, survived) in &rows {
                assert!(after >= before, "{rows:?}");
                assert!(!survived.is_empty(), "{rows:?}");
            }
        }
    }

    /// The bracket run crashes the runtime at one of its two abrupt restarts
    /// and runs the remaining steps in the next runtime.
    #[test]
    fn bracket_run_crashes_at_one_abrupt_restart() {
        let abrupt: Vec<usize> = bracket_ops()
            .iter()
            .enumerate()
            .filter(|(_, op)| matches!(op, StoreOp::Restart { abrupt: true }))
            .map(|(index, _)| index)
            .collect();
        for unbuffered in [false, true] {
            let before = torn_crash::torn_crashes();
            let events = run_ops(bracket_ops(), unbuffered);
            let crashes: Vec<(usize, TornCrash)> = events
                .iter()
                .filter_map(|event| match event {
                    StoreEvent::RuntimeCrash { op, plan, .. } => Some((*op, *plan)),
                    _ => None,
                })
                .collect();
            let [(op, plan)] = crashes[..] else {
                panic!("one runtime crash: {crashes:?}");
            };
            assert!(abrupt.contains(&op), "{op} is not in {abrupt:?}");
            assert_eq!(torn_crash::torn_crashes(), before + u64::from(plan.torn));
            assert_eq!(
                restarts(&events).len(),
                3,
                "every restart passed its checks"
            );
        }
    }

    /// Holds acknowledgements while blocks 1..=8 are finalized, releases them
    /// and restarts abruptly, so the runtime crashes while the actor works
    /// through a backlog: it acknowledges one block, syncs its processed height
    /// and only then hands out the next (backpressure of one). Over 64 crash
    /// plans, some of them torn, every restart starts at or above the processed
    /// height that backpressure makes durable. Each tape ends in a 0, which
    /// keeps the default settings.
    #[test]
    fn a_crash_during_a_delivery_backlog_keeps_the_durable_processed_height() {
        let mut ops = seeds(0..=7);
        ops.push(StoreOp::HoldAcks { hold: true });
        ops.extend(finalizations(0..=7));
        ops.push(StoreOp::GetBlock {
            block_idx: 7,
            by_digest: true,
        });
        ops.push(StoreOp::HoldAcks { hold: false });
        ops.push(StoreOp::Restart { abrupt: true });
        let before = torn_crash::torn_crashes();
        let mut torn_in_flight = 0;
        for seed in 0u8..64 {
            let raw_bytes = (0..64u8)
                .map(|i| seed.wrapping_mul(31).wrapping_add(i.wrapping_mul(7)))
                .chain([0])
                .collect();
            let events = run_store(
                MarshalActorStoreInput {
                    raw_bytes,
                    ops: ops.clone(),
                    unbuffered: false,
                },
                &StoreHooks::default(),
            )
            .0;
            let crash = events
                .iter()
                .find_map(|event| match event {
                    StoreEvent::RuntimeCrash { plan, waiting, .. } => Some((*plan, *waiting)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("seed {seed}: the abrupt restart crashes the runtime"));
            if crash.0.torn && crash.0.retention > 0 && crash.1 > 0 {
                torn_in_flight += 1;
            }
        }
        assert!(
            torn_crash::torn_crashes() > before,
            "no crash ran with retention armed"
        );
        assert!(
            torn_in_flight > 0,
            "no crash with retention armed found a durability operation in flight"
        );
    }

    /// A restart that crashes the runtime records the model after its checks,
    /// in the next runtime, as an abrupt restart inside the runtime does.
    #[test]
    fn a_runtime_crash_restart_records_the_model_after_its_checks() {
        for unbuffered in [false, true] {
            let events = run_ops(bracket_ops(), unbuffered);
            let at = events
                .iter()
                .position(|event| matches!(event, StoreEvent::RuntimeCrash { .. }))
                .expect("the bracket run crashes the runtime");
            let StoreEvent::RuntimeCrash { op, .. } = events[at] else {
                unreachable!("matched a runtime crash");
            };
            assert!(matches!(
                events[at + 1],
                StoreEvent::Restarted { abrupt: true, .. }
            ));
            assert!(
                matches!(&events[at + 2], StoreEvent::Model { op: model_op, .. } if *model_op == op),
                "the crashed restart's model follows its checks"
            );
        }
    }

    /// Runs `bracket_ops` with a delivery the actor never stored, or stored
    /// as another block, recorded before each restart's checks.
    fn forged_bracket_run(height: u64, digest: D) {
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: bracket_ops(),
                unbuffered: false,
            },
            &StoreHooks {
                forge_delivery: Some((Height::new(height), digest)),
                ..StoreHooks::default()
            },
        );
    }

    #[test]
    #[should_panic(expected = "lost the block it delivered at height 12")]
    fn store_bracket_rejects_a_lost_block() {
        forged_bracket_run(12, make_chain()[11].digest());
    }

    #[test]
    #[should_panic(expected = "serves another block at delivered height 2")]
    fn store_bracket_rejects_another_block() {
        forged_bracket_run(2, make_chain()[5].digest());
    }

    #[test]
    #[should_panic(expected = "below the durable processed height Some(5)")]
    fn store_bracket_rejects_a_rolled_back_processed_height() {
        durable_at(Some(5)).check_processed(Some(Height::new(4)));
    }

    #[test]
    #[should_panic(expected = "starts from processed height None, below")]
    fn store_bracket_rejects_a_lost_processed_height() {
        durable_at(Some(0)).check_processed(None);
    }

    #[test]
    #[should_panic(expected = "above every acknowledged delivery (Some(6))")]
    fn store_bracket_rejects_an_unacknowledged_processed_height() {
        let mut ledger = RestartLedger {
            max_acked: Some(Height::new(6)),
            max_floor: Some(Height::new(4)),
            ..durable_at(Some(5))
        };
        ledger.check_processed(Some(Height::new(7)));
    }

    #[test]
    fn store_bracket_admits_acknowledged_and_floor_heights() {
        for after in [5, 6, 8, 9] {
            let mut ledger = RestartLedger {
                max_acked: Some(Height::new(6)),
                max_floor: Some(Height::new(9)),
                ..durable_at(Some(5))
            };
            assert_eq!(
                ledger.check_processed(Some(Height::new(after))),
                Some(Height::new(5))
            );
            assert_eq!(ledger.durable, Some(Height::new(after)));
        }
        RestartLedger::default().check_processed(None);
    }

    fn durable_at(height: Option<u64>) -> RestartLedger {
        RestartLedger {
            durable: height.map(Height::new),
            ..RestartLedger::default()
        }
    }

    /// The application acknowledges oldest first, so only the blocks it still
    /// holds are unacknowledged; a requested floor raises the floor bound.
    #[test]
    fn store_ledger_counts_acknowledgements_and_floors() {
        let mut ledger = RestartLedger::default();
        ledger.floor(Height::new(7), 0);
        assert_eq!(ledger.max_floor, Some(Height::new(6)));
        let delivered: Vec<(Height, u8)> = [1, 2, 3, 3, 4]
            .into_iter()
            .map(|height| (Height::new(height), 0))
            .collect();
        assert_eq!(max_acked(&delivered, 2), Some(Height::new(3)));
        assert_eq!(max_acked(&delivered, 5), None);
        assert_eq!(max_acked(&delivered, 0), Some(Height::new(4)));
        assert_eq!(
            backpressure_floor(&delivered, NZUsize!(1)),
            Some(Height::new(3))
        );
        assert_eq!(
            backpressure_floor(&delivered, NZUsize!(2)),
            Some(Height::new(2))
        );
        assert_eq!(backpressure_floor(&delivered, NZUsize!(4)), None);
    }

    /// The block check starts at the highest prune any actor started on its
    /// finalized blocks, whatever the driver asked for.
    #[test]
    fn store_ledger_excuses_only_prunes_an_actor_started() {
        let ledger = RestartLedger::default();
        assert_eq!(ledger.max_prune(), None);
        ledger.prunes.lock().extend([
            (Height::new(3), Some(Height::new(5))),
            (Height::new(11), Some(Height::new(11))),
            (Height::new(8), None),
        ]);
        ledger.check_prunes();
        assert_eq!(ledger.max_prune(), Some(Height::new(11)));
    }

    /// Planted fault: a prune above the processed height the actor reported
    /// when it started the prune.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor pruned its finalized blocks below height \
                    8, above its processed height Some(5)"
    )]
    fn store_ledger_rejects_a_prune_above_the_processed_height() {
        let ledger = RestartLedger::default();
        ledger
            .prunes
            .lock()
            .push((Height::new(8), Some(Height::new(5))));
        ledger.check_prunes();
    }

    /// Floors let the actor jump to their anchors; anything else in one
    /// incarnation advances by one or repeats the last block.
    #[test]
    fn store_delivery_order_admits_floors_and_repeats() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let mut ledger = RestartLedger {
            start: Some(Height::new(1)),
            floors: vec![(Height::new(6), 0)],
            ..RestartLedger::default()
        };
        let installed = [(Height::new(6), Some(Height::new(5)))];
        ledger.check_order(&[at(2), at(2), at(3), at(6), at(7)], &installed);
        ledger.check_order(&[at(6), at(7)], &installed);
        ledger.start = None;
        ledger.floors.clear();
        ledger.check_order(&[], &[]);
    }

    /// Planted gap: the actor jumps to the anchor of a floor it was asked for
    /// but never installed (still pending), handing it from the processed
    /// height of the block before.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 6 after height 1"
    )]
    fn store_delivery_order_rejects_a_jump_to_an_uninstalled_floor() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            start: Some(Height::zero()),
            floors: vec![(Height::new(6), 0)],
            ..RestartLedger::default()
        };
        ledger.check_order(&[at(1), at(6)], &[(Height::new(6), Some(Height::new(1)))]);
    }

    /// Planted gap: the actor jumps to the anchor of a stale floor, one at or
    /// below the processed height it hands the anchor from.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 4 after height 2"
    )]
    fn store_delivery_order_rejects_a_jump_to_a_stale_floor() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            start: Some(Height::zero()),
            floors: vec![(Height::new(4), 0)],
            ..RestartLedger::default()
        };
        ledger.check_order(
            &[at(1), at(2), at(4)],
            &[(Height::new(4), Some(Height::new(5)))],
        );
    }

    /// Planted gap: a restarted actor's first delivery is the anchor of a
    /// floor it never installed.
    #[test]
    #[should_panic(expected = "Invariant violation: the store actor first delivered height 6")]
    fn store_delivery_order_rejects_a_first_jump_to_an_uninstalled_floor() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            start: Some(Height::new(2)),
            floors: vec![(Height::new(6), 0)],
            ..RestartLedger::default()
        };
        ledger.check_order(&[at(6)], &[(Height::new(6), Some(Height::new(2)))]);
    }

    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 4 after height 2"
    )]
    fn store_delivery_order_rejects_a_gap() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            start: Some(Height::zero()),
            ..RestartLedger::default()
        };
        ledger.check_order(&[at(1), at(2), at(4)], &[]);
    }

    /// Planted fault: every restarted actor skips its first delivery.
    #[test]
    #[should_panic(expected = "Invariant violation: the store actor first delivered height")]
    fn store_delivery_order_rejects_a_skipped_delivery_after_a_restart() {
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: bracket_ops(),
                unbuffered: false,
            },
            &StoreHooks {
                drop_delivery_after_restart: true,
                ..StoreHooks::default()
            },
        );
    }

    /// Finalizes heights 1 to 12, sends a prune at 16, above the processed
    /// height, and restarts gracefully.
    fn ignored_prune_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=11);
        ops.extend(finalizations(0..=11));
        ops.push(StoreOp::Prune {
            block_idx: 15,
            clamp: false,
        });
        ops.push(StoreOp::Restart { abrupt: false });
        ops
    }

    fn ignored_prune_run(prune_on_restart: Option<Height>) -> Vec<StoreEvent> {
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: ignored_prune_ops(),
                unbuffered: false,
            },
            &StoreHooks {
                prune_on_restart,
                ..StoreHooks::default()
            },
        )
        .0
    }

    /// The actor ignores the prune at 16, so its restart finds every
    /// delivered block again.
    #[test]
    fn store_bracket_checks_blocks_below_an_ignored_prune() {
        ignored_prune_run(None);
    }

    /// Planted fault: the storage loses the blocks below the ignored prune.
    #[test]
    #[should_panic(expected = "Invariant violation: the restarted store actor lost the block")]
    fn store_bracket_rejects_a_block_lost_below_an_ignored_prune() {
        ignored_prune_run(Some(Height::new(16)));
    }

    /// Runs `ops` and a graceful restart, with the storage losing the
    /// finalized blocks below `plant` during the restart.
    fn floor_prune_run(mut ops: Vec<StoreOp>, plant: Option<Height>) -> Vec<StoreEvent> {
        ops.push(StoreOp::Restart { abrupt: false });
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops,
                unbuffered: false,
            },
            &StoreHooks {
                prune_on_restart: plant,
                ..StoreHooks::default()
            },
        )
        .0
    }

    /// Delivers heights 1 to 5, then installs a floor at 12, whose prune
    /// below 11 removes the archive section that holds them.
    fn installed_floor_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=11);
        ops.extend(finalizations(0..=4));
        ops.push(StoreOp::SetFloor {
            block_idx: 11,
            late_round: false,
        });
        ops
    }

    /// The install prunes the blocks the actor delivered below the floor, and
    /// the block check starts at that prune.
    #[test]
    fn store_bracket_excuses_blocks_below_an_installed_floor() {
        floor_prune_run(installed_floor_ops(), None);
    }

    /// Items per section of the actor's archives: a prune below this height
    /// removes the first section and nothing above it.
    const SECTION_ITEMS: u8 = 10;

    /// Finalizes heights 1 to 12 while the application holds every block and
    /// acknowledges them one settle period apart, so the actor has processed
    /// height 12 before a floor at 11 arrives and finds that floor stale. The
    /// floor's parent is at the section boundary.
    fn stale_floor_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=11);
        ops.push(StoreOp::HoldAcks { hold: true });
        ops.extend(finalizations(0..=11));
        ops.push(StoreOp::ObserveApplication);
        ops.push(StoreOp::AckBlocks { count: 16 });
        ops.push(StoreOp::HoldAcks { hold: false });
        ops.push(StoreOp::ObserveApplication);
        ops.push(StoreOp::SetFloor {
            block_idx: SECTION_ITEMS,
            late_round: false,
        });
        ops
    }

    /// The actor prunes nothing for the stale floor, so the restart checks the
    /// delivered blocks below the floor's parent.
    #[test]
    fn store_bracket_checks_blocks_below_a_stale_floor() {
        let events = floor_prune_run(stale_floor_ops(), None);
        let rows = restarts(&events);
        let (_, _, _, survived) = rows.last().expect("the run restarts");
        assert!(
            survived
                .iter()
                .any(|height| *height < u64::from(SECTION_ITEMS)),
            "{rows:?}"
        );
    }

    /// Planted fault: the storage loses the first archive section, the blocks
    /// below the stale floor's parent, which the actor never pruned.
    #[test]
    #[should_panic(expected = "Invariant violation: the restarted store actor lost the block")]
    fn store_bracket_rejects_a_block_lost_below_a_stale_floor() {
        floor_prune_run(
            stale_floor_ops(),
            Some(Height::new(u64::from(SECTION_ITEMS))),
        );
    }

    /// Delivers heights 1 to 5, then sets a floor at 12 whose anchor block
    /// the actor lacks, so the floor stays pending.
    fn pending_floor_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=10);
        ops.extend(finalizations(0..=4));
        ops.push(StoreOp::SetFloor {
            block_idx: 11,
            late_round: false,
        });
        ops
    }

    #[test]
    fn store_bracket_checks_blocks_below_a_pending_floor() {
        floor_prune_run(pending_floor_ops(), None);
    }

    /// Planted fault: the storage loses the blocks below the pending floor's
    /// parent, which the actor never pruned.
    #[test]
    #[should_panic(expected = "Invariant violation: the restarted store actor lost the block")]
    fn store_bracket_rejects_a_block_lost_below_a_pending_floor() {
        floor_prune_run(pending_floor_ops(), Some(Height::new(11)));
    }

    #[test]
    #[should_panic(expected = "handed another block at height 2 than before")]
    fn store_bracket_rejects_another_block_after_a_restart() {
        let chain = make_chain();
        let mut ledger = RestartLedger::default();
        ledger.record(
            vec![
                (Height::new(1), chain[0].digest()),
                (Height::new(2), chain[1].digest()),
            ],
            0,
        );
        ledger.record(vec![(Height::new(2), chain[1].digest())], 0);
        ledger.record(vec![(Height::new(2), chain[2].digest())], 0);
    }

    /// An incarnation handed heights 1 to 3, one at a time, synced 2 before it
    /// handed out 3; an abrupt restart asks nothing, and still must keep 2.
    #[test]
    #[should_panic(
        expected = "starts from processed height Some(1), below the durable processed height \
                    Some(2)"
    )]
    fn store_bracket_rejects_a_height_below_backpressure() {
        let chain = make_chain();
        let delivered = (1..=3)
            .map(|height| (Height::new(height), chain[height as usize - 1].digest()))
            .collect();
        let mut ledger = RestartLedger::default();
        ledger.record(delivered, 0);
        ledger.check_processed(Some(Height::new(1)));
    }

    /// The restart band keeps its bytes: three of its five selectors restart
    /// gracefully, two abruptly.
    #[test]
    fn restart_selector_band() {
        for selector in 92..=96u8 {
            let bytes = [selector, 0xFF];
            let mut u = arbitrary::Unstructured::new(&bytes);
            let op = StoreOp::arbitrary(&mut u).unwrap();
            assert_eq!(u.len(), 1, "selector {selector} consumed another byte");
            assert!(
                matches!(op, StoreOp::Restart { abrupt } if abrupt == (selector >= 95)),
                "selector {selector}: {op:?}",
            );
        }
    }

    /// Runs `ops` in one actor mode and returns the recorded events.
    fn run_ops(ops: Vec<StoreOp>, unbuffered: bool) -> Vec<StoreEvent> {
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops,
                unbuffered,
            },
            &StoreHooks::default(),
        )
        .0
    }

    fn seeds(indices: impl IntoIterator<Item = u8>) -> Vec<StoreOp> {
        indices
            .into_iter()
            .map(|block_idx| StoreOp::SeedBlock { block_idx })
            .collect()
    }

    fn finalizations(indices: impl IntoIterator<Item = u8>) -> Vec<StoreOp> {
        indices
            .into_iter()
            .map(|block_idx| StoreOp::ReportFinalization { block_idx })
            .collect()
    }

    fn yields(events: &[StoreEvent]) -> Vec<u64> {
        events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::AncestryYield { height } => Some(height.get()),
                _ => None,
            })
            .collect()
    }

    fn deliveries(events: &[StoreEvent]) -> Vec<(u64, Option<Outcome>)> {
        events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::Delivery { height, verdict } => Some((height.get(), *verdict)),
                _ => None,
            })
            .collect()
    }

    fn ancestry_ends(events: &[StoreEvent]) -> Vec<AncestryEnd> {
        events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::AncestryDone { end, .. } => Some(*end),
                _ => None,
            })
            .collect()
    }

    /// A seeded block is returned for its round; a block never verified is not.
    #[test]
    fn get_verified_returns_seeded_blocks() {
        let canonical = make_chain();
        let mut ops = seeds(0..=5);
        ops.push(StoreOp::GetVerified { block_idx: 4 });
        ops.push(StoreOp::GetVerified { block_idx: 10 });
        for unbuffered in [false, true] {
            let queries: Vec<_> = run_ops(ops.clone(), unbuffered)
                .into_iter()
                .filter_map(|event| match event {
                    StoreEvent::VerifiedQuery { round, returned } => Some((round, returned)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                queries,
                vec![
                    (
                        canonical[4].inner().context.round,
                        Some(canonical[4].digest())
                    ),
                    (canonical[10].inner().context.round, None),
                ],
            );
        }
    }

    /// A bounded walk over local blocks yields every height down to genesis
    /// and then ends.
    #[test]
    fn ancestry_walks_local_blocks_to_genesis() {
        let mut ops = seeds(0..=5);
        ops.extend(finalizations(0..=2));
        ops.push(StoreOp::Ancestry {
            block_idx: 5,
            bounded: true,
            serve: true,
        });
        for unbuffered in [false, true] {
            let events = run_ops(ops.clone(), unbuffered);
            assert_eq!(yields(&events), vec![6, 5, 4, 3, 2, 1, 0]);
            assert!(deliveries(&events).is_empty());
            assert_eq!(ancestry_ends(&events), vec![AncestryEnd::Genesis]);
        }
    }

    /// The parent at height 5 is never given to the actor, so the walk from
    /// the finalized height 6 fetches it; the delivered parent is yielded
    /// and the walk reaches genesis.
    #[test]
    fn ancestry_yields_a_delivered_parent() {
        let mut ops = seeds([0, 1, 2, 3, 5]);
        ops.extend(finalizations([0, 1, 2, 3, 5]));
        ops.push(StoreOp::Ancestry {
            block_idx: 5,
            bounded: false,
            serve: true,
        });
        for unbuffered in [false, true] {
            let events = run_ops(ops.clone(), unbuffered);
            assert!(events.contains(&StoreEvent::AncestryFallback {
                block_idx: 5,
                fallback: DigestFallback::Wait,
            }));
            let delivered = deliveries(&events);
            assert_eq!(delivered.len(), 1, "one delivery expected: {delivered:?}");
            assert_eq!(delivered[0].0, 5);
            assert!(matches!(delivered[0].1, Some(Outcome::Resolved(_))));
            assert_eq!(yields(&events), vec![6, 5, 4, 3, 2, 1, 0]);
            assert_eq!(ancestry_ends(&events), vec![AncestryEnd::Genesis]);
        }
    }

    /// The same walk without serving stops at the missing parent.
    #[test]
    fn ancestry_waits_on_an_unserved_parent() {
        let mut ops = seeds([0, 1, 2, 3, 5]);
        ops.extend(finalizations([0, 1, 2, 3, 5]));
        ops.push(StoreOp::Ancestry {
            block_idx: 5,
            bounded: false,
            serve: false,
        });
        for unbuffered in [false, true] {
            let events = run_ops(ops.clone(), unbuffered);
            assert!(events.contains(&StoreEvent::AncestryFallback {
                block_idx: 5,
                fallback: DigestFallback::Wait,
            }));
            assert_eq!(yields(&events), vec![6]);
            assert!(deliveries(&events).is_empty());
            assert_eq!(ancestry_ends(&events), vec![AncestryEnd::Pending]);
        }
    }

    #[test]
    fn forced_script_allows_zero_extra_operations() {
        let bytes = [0u8; 64];
        let mut unstructured = arbitrary::Unstructured::new(&bytes);
        let input = MarshalActorStoreInput::arbitrary(&mut unstructured).unwrap();
        assert_eq!(input.ops.len(), FORCED_OPS);
        assert!(!input.unbuffered);
    }

    /// Floors, hints, bursts, and effective prunes on both actor start modes.
    #[test]
    fn scripted_floor_hint_and_prune_ops_run() {
        let ops = vec![
            StoreOp::SeedBlock { block_idx: 0 },
            StoreOp::ReportFinalization { block_idx: 0 },
            StoreOp::SeedBlock { block_idx: 1 },
            StoreOp::ReportFinalization { block_idx: 1 },
            StoreOp::SeedBlock { block_idx: 2 },
            StoreOp::ReportFinalization { block_idx: 2 },
            StoreOp::ObserveApplication,
            StoreOp::Prune {
                block_idx: 1,
                clamp: true,
            },
            StoreOp::Prune {
                block_idx: 10,
                clamp: false,
            },
            StoreOp::HintFinalized {
                block_idx: 0,
                targets: 0,
            },
            StoreOp::HintFinalized {
                block_idx: 9,
                targets: 2,
            },
            // Floor at height 6 waits for its anchor, which a later seed supplies.
            StoreOp::SetFloor {
                block_idx: 5,
                late_round: false,
            },
            StoreOp::SeedBlock { block_idx: 5 },
            StoreOp::GetInfo {
                block_idx: 0,
                latest: true,
            },
            StoreOp::GetBlock {
                block_idx: 5,
                by_digest: false,
            },
            StoreOp::GetFinalization { block_idx: 5 },
            // The floor block finalized again at its spare view: a floor whose
            // anchor is already at the processed height.
            StoreOp::SetFloor {
                block_idx: 5,
                late_round: true,
            },
            StoreOp::SeedBlock { block_idx: 5 },
            StoreOp::MessageBurst {
                block_idx: 3,
                count: 40,
            },
            StoreOp::Forward { block_idx: 5 },
            StoreOp::Subscribe {
                block_idx: 5,
                by_digest: true,
            },
            StoreOp::Subscribe {
                block_idx: 9,
                by_digest: false,
            },
            StoreOp::Subscribe {
                block_idx: 12,
                by_digest: true,
            },
            StoreOp::GetBlock {
                block_idx: 5,
                by_digest: true,
            },
            StoreOp::Restart { abrupt: false },
            StoreOp::ObserveApplication,
            StoreOp::GetInfo {
                block_idx: 0,
                latest: true,
            },
            StoreOp::SeedBlock { block_idx: 6 },
            StoreOp::ReportFinalization { block_idx: 6 },
            StoreOp::ObserveApplication,
        ];
        for unbuffered in [false, true] {
            fuzz_marshal_actor_store(MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: ops.clone(),
                unbuffered,
            });
        }
    }

    /// Scripted backfill answers: untrusted and certified deliveries above the
    /// processed height land in the certified cache, finalized ones in the
    /// archive, and a repeated delivery is a no-op.
    #[test]
    fn scripted_block_deliveries_are_admitted() {
        let ops = vec![
            StoreOp::SeedBlock { block_idx: 0 },
            StoreOp::ReportFinalization { block_idx: 0 },
            StoreOp::Subscribe {
                block_idx: 2,
                by_digest: false,
            },
            StoreOp::DeliverBlock {
                block_idx: 2,
                annotation: DeliverAnnotation::Untrusted,
            },
            StoreOp::GetBlock {
                block_idx: 2,
                by_digest: true,
            },
            StoreOp::Subscribe {
                block_idx: 3,
                by_digest: false,
            },
            StoreOp::DeliverBlock {
                block_idx: 3,
                annotation: DeliverAnnotation::Certified,
            },
            StoreOp::DeliverBlock {
                block_idx: 2,
                annotation: DeliverAnnotation::Certified,
            },
            StoreOp::Subscribe {
                block_idx: 5,
                by_digest: false,
            },
            StoreOp::DeliverBlock {
                block_idx: 5,
                annotation: DeliverAnnotation::Finalized,
            },
            // A finalization for a block the actor never saw fetches it by
            // commitment; the delivery completes the finalized chain.
            StoreOp::ReportFinalization { block_idx: 1 },
            StoreOp::DeliverBlock {
                block_idx: 1,
                annotation: DeliverAnnotation::Finalized,
            },
            StoreOp::ObserveApplication,
            StoreOp::GetInfo {
                block_idx: 0,
                latest: true,
            },
        ];
        for unbuffered in [false, true] {
            fuzz_marshal_actor_store(MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: ops.clone(),
                unbuffered,
            });
        }
    }

    /// The forced script, then `extra`.
    fn after_forced(extra: impl IntoIterator<Item = StoreOp>) -> Vec<StoreOp> {
        let bytes = [0u8; 64];
        let mut unstructured = arbitrary::Unstructured::new(&bytes);
        let mut ops = MarshalActorStoreInput::arbitrary(&mut unstructured)
            .unwrap()
            .ops;
        ops.extend(extra);
        ops
    }

    /// The owed height of `sf1_owed_ops`.
    const SF1_OWED: Height = Height::new(14);

    /// Heights 2 to 13 delivered as finalized, then acknowledged in one cascade;
    /// a prune removes the anchor of a later floor, so that floor waits. The last
    /// report raises the round floor over it: SF-1 arms with height 14 owed, and
    /// the release delivers it.
    fn sf1_owed_ops() -> Vec<StoreOp> {
        let mut extra = vec![
            StoreOp::HoldAcks { hold: true },
            StoreOp::SeedBlock { block_idx: 14 },
            StoreOp::ReportFinalization { block_idx: 14 },
        ];
        for block_idx in 1..=12 {
            extra.push(StoreOp::Subscribe {
                block_idx,
                by_digest: false,
            });
            extra.push(StoreOp::DeliverBlock {
                block_idx,
                annotation: DeliverAnnotation::Finalized,
            });
        }
        extra.extend([
            StoreOp::SeedBlock { block_idx: 13 },
            StoreOp::ObserveApplication,
            StoreOp::HoldAcks { hold: false },
            StoreOp::Prune {
                block_idx: 12,
                clamp: false,
            },
            StoreOp::ReportFinalization { block_idx: 13 },
            StoreOp::SetFloor {
                block_idx: 8,
                late_round: false,
            },
            StoreOp::ReportFinalization { block_idx: 12 },
        ]);
        after_forced(extra)
    }

    /// SF-1 owes nothing above the tip: a block delivered as finalized without
    /// its finalization waits at the next height, and the actor rightly holds
    /// it. The owed script runs too, with nothing withheld.
    #[test]
    fn sf1_owes_no_block_above_the_finalized_tip() {
        let above_tip = after_forced([
            StoreOp::Subscribe {
                block_idx: 1,
                by_digest: false,
            },
            StoreOp::DeliverBlock {
                block_idx: 1,
                annotation: DeliverAnnotation::Finalized,
            },
            StoreOp::SetFloor {
                block_idx: 0,
                late_round: false,
            },
            StoreOp::ReportFinalization { block_idx: 0 },
        ]);
        for ops in [above_tip, sf1_owed_ops()] {
            for unbuffered in [false, true] {
                fuzz_marshal_actor_store(MarshalActorStoreInput {
                    raw_bytes: vec![0],
                    ops: ops.clone(),
                    unbuffered,
                });
            }
        }
    }

    /// Planted stall: the owed script, with the owed block withheld from the
    /// application.
    #[test]
    #[should_panic(expected = "SF-1 violated")]
    fn sf1_reports_a_withheld_block() {
        let _ = run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: sf1_owed_ops(),
                unbuffered: false,
            },
            &StoreHooks {
                withhold_from: Some(SF1_OWED),
                ..StoreHooks::default()
            },
        );
    }

    /// The last tape byte selects the settings of a run; a byte of 0, which
    /// the empty input and every input without tape bytes get, keeps the whole
    /// forced prefix, the start from genesis and one pending acknowledgement.
    #[test]
    fn store_settings_come_from_the_last_tape_byte() {
        let settings = |prefix, anchor: Option<u64>, window| StoreSettings {
            prefix,
            anchor: anchor.map(Height::new),
            max_pending_acks: NonZeroUsize::new(window).unwrap(),
        };
        let baseline = settings(FORCED_OPS, None, 1);
        for bytes in [&b""[..], b"\n", &[0u8; 64], &[3u8, 0]] {
            let input = MarshalActorStoreInput::arbitrary(&mut arbitrary::Unstructured::new(bytes))
                .unwrap();
            assert_eq!(StoreSettings::of(&input), baseline, "{bytes:?}");
        }
        let cases = [
            (0b0000_0000, baseline),
            (0b0000_0001, settings(0, None, 1)),
            (0b0000_0101, settings(2, None, 1)),
            (0b0000_0111, settings(3, None, 1)),
            (0b0000_0110, baseline),
            (0b0000_1000, settings(FORCED_OPS, Some(1), 1)),
            (0b0001_1000, settings(FORCED_OPS, Some(4), 1)),
            (0b0010_1000, settings(FORCED_OPS, Some(9), 1)),
            (0b0011_1000, settings(FORCED_OPS, Some(10), 1)),
            (0b0011_0000, baseline),
            (0b0100_0000, settings(FORCED_OPS, None, 2)),
            (0b1000_0000, settings(FORCED_OPS, None, 4)),
            (0b1100_0000, settings(FORCED_OPS, None, 4)),
            (0b1111_1111, settings(3, Some(10), 4)),
        ];
        for (byte, expected) in cases {
            assert_eq!(StoreSettings::from_byte(byte), expected, "{byte:#010b}");
        }
        let input = MarshalActorStoreInput {
            raw_bytes: vec![0b1111_1111, 0],
            ops: Vec::new(),
            unbuffered: false,
        };
        assert_eq!(
            StoreSettings::of(&input),
            baseline,
            "only the last byte counts"
        );
        let cold = |ops: Vec<StoreOp>| {
            StoreSettings::of(&MarshalActorStoreInput {
                raw_bytes: vec![0b0000_0001],
                ops,
                unbuffered: false,
            })
            .prefix
        };
        assert_eq!(cold(after_forced([])), 1, "a run keeps an operation");
        assert_eq!(cold(after_forced([StoreOp::ObserveApplication])), 0);
    }

    /// Runs `ops` buffered, with `byte` as the whole runtime tape.
    fn run_with_byte(ops: Vec<StoreOp>, byte: u8, hooks: &StoreHooks) -> Vec<StoreEvent> {
        run_store(
            MarshalActorStoreInput {
                raw_bytes: vec![byte],
                ops,
                unbuffered: false,
            },
            hooks,
        )
        .0
    }

    /// The heights each actor a restart stopped had handed, in order.
    fn handed_by_actor(events: &[StoreEvent]) -> Vec<Vec<u64>> {
        events
            .iter()
            .filter_map(|event| match event {
                StoreEvent::Handed { heights } => Some(heights.iter().map(|h| h.get()).collect()),
                _ => None,
            })
            .collect()
    }

    /// A cold start runs only the first operations of the forced prefix it
    /// selects, then the rest of the input: one restart. The same input with
    /// the whole prefix also runs the prefix's restart.
    #[test]
    fn a_cold_start_runs_only_its_part_of_the_forced_prefix() {
        let ops = after_forced([
            StoreOp::Restart { abrupt: false },
            StoreOp::ObserveApplication,
        ]);
        for kept in 0..=3u8 {
            let events = run_with_byte(ops.clone(), 1 | (kept << 1), &StoreHooks::default());
            let steps = events
                .iter()
                .filter(|event| matches!(event, StoreEvent::Model { .. }))
                .count();
            assert_eq!(steps, usize::from(kept) + 2, "kept {kept}");
            assert_eq!(restarts(&events).len(), 1, "kept {kept}");
        }
        let events = run_with_byte(ops, 0, &StoreHooks::default());
        assert_eq!(restarts(&events).len(), 2);
    }

    /// An actor that starts from a processed anchor hands the height above it
    /// first, and its restarts keep at least the anchor: an abrupt restart
    /// (the runtime crash) before anything was asked or handed, then, after
    /// the next block's finalization and three more settle periods for its
    /// delivery, a graceful one from the height that block reached.
    #[test]
    fn an_anchored_actor_starts_above_its_anchor_and_keeps_it() {
        for (bits, anchor) in (0u8..).zip(ANCHOR_HEIGHTS) {
            let byte = (1 << 3) | (bits << 4);
            assert_eq!(
                StoreSettings::from_byte(byte).anchor,
                Some(Height::new(anchor))
            );
            // Block index `anchor` holds the height above the anchor.
            let next = anchor as u8;
            let ops = vec![
                StoreOp::Restart { abrupt: true },
                StoreOp::SeedBlock { block_idx: next },
                StoreOp::ReportFinalization { block_idx: next },
                StoreOp::ObserveApplication,
                StoreOp::ObserveApplication,
                StoreOp::ObserveApplication,
                StoreOp::Restart { abrupt: false },
            ];
            for unbuffered in [false, true] {
                let events = run_store(
                    MarshalActorStoreInput {
                        raw_bytes: vec![byte],
                        ops: ops.clone(),
                        unbuffered,
                    },
                    &StoreHooks::default(),
                )
                .0;
                let starts: Vec<(bool, Option<u64>)> = restarts(&events)
                    .into_iter()
                    .map(|(abrupt, _, after, _)| (abrupt, after))
                    .collect();
                assert_eq!(
                    starts,
                    [(true, Some(anchor)), (false, Some(anchor + 1))],
                    "anchor {anchor}"
                );
                assert_eq!(
                    handed_by_actor(&events),
                    [vec![], vec![anchor + 1]],
                    "anchor {anchor}"
                );
            }
        }
    }

    /// The last tape byte of a run with four pending acknowledgements.
    const FOUR_PENDING_ACKS: u8 = 0b1000_0000;

    /// Holds acknowledgements while heights 1 to 8 are finalized, so blocks
    /// wait on the actor's window; acknowledges one, so the actor hands one
    /// more; then sets a floor at height 3, above the processed height and
    /// below the last height handed, acknowledges everything and restarts.
    fn lagged_floor_ops() -> Vec<StoreOp> {
        let mut ops = seeds(0..=7);
        ops.push(StoreOp::HoldAcks { hold: true });
        ops.extend(finalizations(0..=7));
        ops.extend([
            StoreOp::AckBlocks { count: 1 },
            StoreOp::SetFloor {
                block_idx: 2,
                late_round: false,
            },
            StoreOp::HoldAcks { hold: false },
            StoreOp::Restart { abrupt: false },
        ]);
        ops
    }

    /// With four pending acknowledgements the floor install of
    /// `lagged_floor_ops` drops the acknowledgements the actor waits for, so
    /// it hands a height below the last one again; the delivery order check
    /// admits it, and the restart's checks pass.
    #[test]
    fn four_pending_acks_hand_a_height_again_after_a_floor_install() {
        assert_eq!(
            StoreSettings::from_byte(FOUR_PENDING_ACKS).max_pending_acks,
            NZUsize!(4)
        );
        for unbuffered in [false, true] {
            let events = run_store(
                MarshalActorStoreInput {
                    raw_bytes: vec![FOUR_PENDING_ACKS],
                    ops: lagged_floor_ops(),
                    unbuffered,
                },
                &StoreHooks::default(),
            )
            .0;
            let handed = handed_by_actor(&events);
            assert!(
                handed[0].windows(2).any(|pair| pair[1] < pair[0]),
                "no height handed again below the last one: {handed:?}"
            );
            assert_eq!(restarts(&events).len(), 1);
        }
    }

    /// Planted gap under four pending acknowledgements: the first actor of
    /// `lagged_floor_ops` skips height 2. The check pairs each jump with its
    /// own delivery, so the actor handing height 3 again later, from height 2,
    /// does not excuse the gap.
    #[test]
    #[should_panic(expected = "Invariant violation: the store actor delivered height ")]
    fn four_pending_acks_still_reject_a_skipped_height() {
        run_with_byte(
            lagged_floor_ops(),
            FOUR_PENDING_ACKS,
            &StoreHooks {
                skip_delivery_of: Some(Height::new(2)),
                ..StoreHooks::default()
            },
        );
    }

    /// Planted fault under four pending acknowledgements: before the restart's
    /// checks, the ledger records another block at height 3, which the lagged
    /// floor run hands twice.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the restarted store actor serves another block at \
                    delivered height "
    )]
    fn four_pending_acks_still_reject_another_block() {
        run_with_byte(
            lagged_floor_ops(),
            FOUR_PENDING_ACKS,
            &StoreHooks {
                forge_delivery: Some((Height::new(3), make_chain()[5].digest())),
                ..StoreHooks::default()
            },
        );
    }

    /// The delivery order of `resumed_ledger`: heights 1 to 5, then 3 to 6
    /// again after a floor at 3 dropped the acknowledgements.
    fn resumed_sequence() -> Vec<(Height, D)> {
        chain_sequence(&[1, 2, 3, 4, 5, 3, 4, 5, 6])
    }

    /// An actor with four pending acknowledgements started from processed
    /// height 0, asked for `floors`.
    fn resumed_ledger(floors: &[u64]) -> RestartLedger {
        RestartLedger {
            start: Some(Height::zero()),
            max_pending_acks: NZUsize!(4),
            floors: floors
                .iter()
                .map(|&anchor| (Height::new(anchor), 0))
                .collect(),
            ..RestartLedger::default()
        }
    }

    /// A height below the last one is admitted when the actor handed it from
    /// the height just below it on an actor a floor was asked of, installed or
    /// not (a stale or pending floor drops acknowledgements as well).
    #[test]
    fn store_delivery_order_admits_a_resumption_below_the_last_height() {
        let jumps = [
            (Height::new(1), Some(Height::zero())),
            (Height::new(3), Some(Height::new(2))),
        ];
        resumed_ledger(&[3]).check_order(&resumed_sequence(), &jumps);
        resumed_ledger(&[1]).check_order(&resumed_sequence(), &jumps);
    }

    /// The canonical blocks at `heights`, in that order.
    fn chain_sequence(heights: &[u64]) -> Vec<(Height, D)> {
        let chain = make_chain();
        heights
            .iter()
            .map(|&height| (Height::new(height), chain[height as usize - 1].digest()))
            .collect()
    }

    /// An actor with four pending acknowledgements started from processed
    /// height 0, asked for the floor at `anchor` after its application was
    /// handed `handed` blocks.
    fn floor_ledger(anchor: u64, handed: usize) -> RestartLedger {
        RestartLedger {
            start: Some(Height::zero()),
            max_pending_acks: NZUsize!(4),
            floors: vec![(Height::new(anchor), handed)],
            ..RestartLedger::default()
        }
    }

    /// The jumps of heights 1, 2 and 1 again, handed from processed height 0.
    const RESUMPTION_JUMPS: [Jump; 2] = [
        (Height::new(1), Some(Height::zero())),
        (Height::new(1), Some(Height::zero())),
    ];

    /// The jumps of heights 1, 2 and 6, the last from processed height 5.
    const FLOOR_JUMPS: [Jump; 2] = [
        (Height::new(1), Some(Height::zero())),
        (Height::new(6), Some(Height::new(5))),
    ];

    /// A floor the driver set before a delivery explains it: a resumption
    /// below the last height and a jump up to an installed anchor.
    #[test]
    fn store_delivery_order_admits_deliveries_after_their_floor() {
        floor_ledger(5, 2).check_order(&chain_sequence(&[1, 2, 1]), &RESUMPTION_JUMPS);
        floor_ledger(5, 0).check_order(&chain_sequence(&[1, 2, 1]), &RESUMPTION_JUMPS);
        floor_ledger(6, 2).check_order(&chain_sequence(&[1, 2, 6]), &FLOOR_JUMPS);
    }

    /// Planted fault: the actor hands height 1 again after height 2 with no
    /// floor requested yet; the floor the driver sets after that delivery
    /// cannot explain it.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 1 after height 2"
    )]
    fn store_delivery_order_rejects_a_resumption_before_its_floor() {
        floor_ledger(5, 3).check_order(&chain_sequence(&[1, 2, 1]), &RESUMPTION_JUMPS);
    }

    /// A ledger started from processed height `start` (from genesis when
    /// `None`) with `window` pending acknowledgements, asked for a floor before
    /// any delivery.
    fn window_ledger(start: Option<u64>, window: NonZeroUsize) -> RestartLedger {
        RestartLedger {
            start: start.map(Height::new),
            floors: vec![(Height::new(10), 0)],
            max_pending_acks: window,
            ..RestartLedger::default()
        }
    }

    /// The jumps of the first delivery, at `first` from processed height 0,
    /// and of a resumption at `height` from the height just below it.
    fn window_jumps(first: u64, height: u64) -> [Jump; 2] {
        let below = height.saturating_sub(1);
        [
            (Height::new(first), Some(Height::zero())),
            (Height::new(height), Some(Height::new(below))),
        ]
    }

    /// With four pending acknowledgements the actor may hand heights 1 to 4
    /// from processed height 0, so a floor that drops them resumes at 1; with
    /// two it hands height 3 once height 1 is processed and resumes at 2.
    #[test]
    fn store_delivery_order_admits_a_resumption_within_the_window() {
        window_ledger(Some(0), NZUsize!(4))
            .check_order(&chain_sequence(&[1, 2, 3, 4, 1]), &window_jumps(1, 1));
        window_ledger(Some(0), NZUsize!(2))
            .check_order(&chain_sequence(&[1, 2, 3, 2]), &window_jumps(1, 2));
    }

    /// Planted fault: with one pending acknowledgement the actor has at most
    /// the last height unacknowledged, so after a floor it hands no height
    /// below the last one.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 2 after height 4"
    )]
    fn store_delivery_order_rejects_a_resumption_with_one_pending_ack() {
        window_ledger(Some(0), NZUsize!(1))
            .check_order(&chain_sequence(&[1, 2, 3, 4, 2]), &window_jumps(1, 2));
    }

    /// Planted fault: handing height 5 with four pending acknowledgements
    /// takes processed height 1, so the actor cannot resume at 1 from 0.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 1 after height 5"
    )]
    fn store_delivery_order_rejects_a_resumption_beyond_the_window() {
        window_ledger(Some(0), NZUsize!(4))
            .check_order(&chain_sequence(&[1, 2, 3, 4, 5, 1]), &window_jumps(1, 1));
    }

    /// Planted fault: handing height 8 with four pending acknowledgements
    /// takes processed height 4, so the actor cannot roll back and resume at 2.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 2 after height 8"
    )]
    fn store_delivery_order_rejects_a_rollback_after_sequential_deliveries() {
        window_ledger(Some(0), NZUsize!(4)).check_order(
            &chain_sequence(&[1, 2, 3, 4, 5, 6, 7, 8, 2]),
            &window_jumps(1, 2),
        );
    }

    /// Planted fault: handing height 4 with four pending acknowledgements
    /// takes genesis processed, so the actor cannot hand genesis again.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 0 after height 4"
    )]
    fn store_delivery_order_rejects_genesis_again_beyond_the_window() {
        let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
        let mut delivered = vec![(Height::zero(), genesis)];
        delivered.extend(chain_sequence(&[1, 2, 3, 4]));
        delivered.push((Height::zero(), genesis));
        window_ledger(None, NZUsize!(4)).check_order(&delivered, &window_jumps(0, 0));
    }

    /// Planted fault: the actor jumps from height 2 to height 6 before the
    /// driver sets the floor at 6.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 6 after height 2"
    )]
    fn store_delivery_order_rejects_a_floor_jump_before_its_floor() {
        floor_ledger(6, 3).check_order(&chain_sequence(&[1, 2, 6]), &FLOOR_JUMPS);
    }

    /// Planted fault: the actor hands height 3 again from processed height 1,
    /// not the height just below it.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 3 after height 5"
    )]
    fn store_delivery_order_rejects_a_resumption_from_another_height() {
        let jumps = [
            (Height::new(1), Some(Height::zero())),
            (Height::new(3), Some(Height::new(1))),
        ];
        resumed_ledger(&[3]).check_order(&resumed_sequence(), &jumps);
    }

    /// Planted fault: an actor no floor was asked of hands a height below the
    /// last one.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 3 after height 5"
    )]
    fn store_delivery_order_rejects_a_resumption_without_a_floor() {
        let jumps = [
            (Height::new(1), Some(Height::zero())),
            (Height::new(3), Some(Height::new(2))),
        ];
        resumed_ledger(&[]).check_order(&resumed_sequence(), &jumps);
    }

    /// Planted fault: after installing a floor at 6, the actor hands height 5
    /// from processed height 4, below the one it handed the anchor from.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 5 after height 7"
    )]
    fn store_delivery_order_rejects_a_resumption_from_a_lower_processed_height() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let jumps = [
            (Height::new(1), Some(Height::zero())),
            (Height::new(6), Some(Height::new(5))),
            (Height::new(5), Some(Height::new(4))),
        ];
        resumed_ledger(&[6]).check_order(&[at(1), at(2), at(3), at(6), at(7), at(5)], &jumps);
    }

    /// Planted fault: a restarted actor that started from processed height 4
    /// hands height 4.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 4 after height 7"
    )]
    fn store_delivery_order_rejects_a_resumption_below_the_start() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            start: Some(Height::new(4)),
            floors: vec![(Height::new(8), 0)],
            max_pending_acks: NZUsize!(4),
            ..RestartLedger::default()
        };
        let jumps = [
            (Height::new(5), Some(Height::new(4))),
            (Height::new(4), Some(Height::new(3))),
        ];
        ledger.check_order(&[at(5), at(6), at(7), at(4)], &jumps);
    }

    /// Planted gap: the actor jumps from 1 to the anchor 3 from processed
    /// height 0, and later hands 3 again from height 2. Each jump is checked
    /// with the processed height of its own delivery, so the later one does
    /// not excuse the gap.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 3 after height 1"
    )]
    fn store_delivery_order_pairs_each_jump_with_its_delivery() {
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let jumps = [
            (Height::new(1), Some(Height::zero())),
            (Height::new(3), Some(Height::zero())),
            (Height::new(3), Some(Height::new(2))),
        ];
        resumed_ledger(&[3]).check_order(&[at(1), at(3), at(4), at(5), at(3)], &jumps);
    }

    /// Planted fault: the backpressure check takes a window of one on an
    /// actor with four pending acknowledgements, which hands height 2 before
    /// it has height 1 acknowledged.
    #[test]
    #[should_panic(expected = "Invariant violation: the store actor handed height ")]
    fn store_backpressure_rejects_a_window_wider_than_the_check() {
        run_with_byte(
            lagged_floor_ops(),
            FOUR_PENDING_ACKS,
            &StoreHooks {
                backpressure_window: Some(NZUsize!(1)),
                ..StoreHooks::default()
            },
        );
    }

    /// Before genesis is processed the gauge reads 0, and a floor that drops
    /// the acknowledgements makes the actor hand genesis again from it.
    #[test]
    fn store_delivery_order_admits_genesis_again_before_it_is_processed() {
        let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            floors: vec![(Height::new(5), 0)],
            max_pending_acks: NZUsize!(4),
            ..RestartLedger::default()
        };
        let jumps = [(Height::zero(), Some(Height::zero())); 2];
        ledger.check_order(
            &[
                (Height::zero(), genesis),
                at(1),
                at(2),
                (Height::zero(), genesis),
                at(1),
            ],
            &jumps,
        );
    }

    /// Planted fault: the actor hands genesis again after it processed
    /// height 1.
    #[test]
    #[should_panic(
        expected = "Invariant violation: the store actor delivered height 0 after height 2"
    )]
    fn store_delivery_order_rejects_genesis_again_after_it_is_processed() {
        let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
        let chain = make_chain();
        let at = |height: u64| (Height::new(height), chain[height as usize - 1].digest());
        let ledger = RestartLedger {
            floors: vec![(Height::new(5), 0)],
            max_pending_acks: NZUsize!(4),
            ..RestartLedger::default()
        };
        let jumps = [
            (Height::zero(), Some(Height::zero())),
            (Height::zero(), Some(Height::new(1))),
        ];
        ledger.check_order(
            &[
                (Height::zero(), genesis),
                at(1),
                at(2),
                (Height::zero(), genesis),
            ],
            &jumps,
        );
    }

    /// A height handed again below the last one carries the block it was
    /// handed before.
    #[test]
    #[should_panic(expected = "handed another block at height 3 than before")]
    fn store_bracket_rejects_another_block_handed_again_below_the_last() {
        let chain = make_chain();
        let mut delivered = resumed_sequence();
        delivered[5].1 = chain[5].digest();
        let mut ledger = RestartLedger {
            max_pending_acks: NZUsize!(4),
            ..RestartLedger::default()
        };
        ledger.record(delivered, 0);
    }

    /// Bursts keep the actor busy past the settle period, so `Restart` has to
    /// stop it before reopening its archives. The burst sizes are the ones from
    /// the campaign input that reopened them while the actor was still alive.
    #[test]
    fn restart_stops_a_busy_actor() {
        let ops = after_forced([
            StoreOp::MessageBurst {
                block_idx: 2,
                count: 13,
            },
            StoreOp::MessageBurst {
                block_idx: 2,
                count: 179,
            },
            StoreOp::Restart { abrupt: false },
            StoreOp::SeedBlock { block_idx: 0 },
            StoreOp::ObserveApplication,
        ]);
        for unbuffered in [false, true] {
            fuzz_marshal_actor_store(MarshalActorStoreInput {
                raw_bytes: vec![0],
                ops: ops.clone(),
                unbuffered,
            });
        }
    }
}
