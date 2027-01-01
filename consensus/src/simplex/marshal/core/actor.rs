use super::{
    Buffer, ExpectedCommitment, Variant,
    acks::{PendingAck, PendingAcks},
    cache,
    certified::Certified,
    delivery::PendingVerification,
    durability::{self, DispatchGate, Interrupted, SyncPool, observe, written},
    floor::{Cutoff, Floor, Processed, State as FloorState, closed_epoch, retained_from},
    mailbox::{Mailbox, Message},
    prefetch::Prefetches,
    reader::{self, Reader},
    staged::Staged,
    stream::Stream,
    subscriptions::{Finalized as FinalizedSubscriptions, Subscriptions},
    variant::NoBuffer,
};
use crate::{
    Block, Epochable, Heightable, Reporter,
    simplex::{
        marshal::{
            Config, Identifier as BlockID, Start, Update,
            resolver::handler::{self, Annotation, Key, Request},
            store::{Blocks, Certificates},
        },
        scheme::CertificateVerifier,
        types::{Finalization, Subject, verify_certificates},
    },
    types::{Epoch, Epocher, Height, Round, ViewDelta},
};
use bytes::Bytes;
use commonware_actor::mailbox;
use commonware_codec::{Decode, Encode, Read};
use commonware_cryptography::{
    Digested, Digestible,
    certificate::{Provider, Roster, ScopeCfg, Scoped, Verifier},
};
use commonware_macros::{boxed, select, select_loop};
use commonware_p2p::Recipients;
use commonware_parallel::Strategy;
use commonware_resolver::{Delivery, Outcome, Resolution, Resolver, TargetedResolver};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell,
    telemetry::{
        metrics::{Gauge, GaugeExt, MetricsExt as _},
        traces::TracedExt as _,
    },
};
use commonware_storage::{
    archive::{Identifier as ArchiveID, Lookup},
    metadata,
};
use commonware_utils::{
    Acknowledgement, Array,
    acknowledgement::Exact,
    channel::{fallible::OneshotExt, oneshot},
    futures::{AbortablePool, OptionFuture, try_join_all},
};
use futures::{
    FutureExt as _, StreamExt as _, TryFutureExt as _,
    future::{self, Either, join, pending, ready},
    try_join,
};
use rand::rngs::StdRng;
use rand_core::{CryptoRng, SeedableRng as _};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    iter,
    num::NonZeroUsize,
    task::Poll,
};
use tracing::{Instrument as _, Span, debug, info_span, warn};

// Resolver request keys are expressed in the variant commitment type, which
// may differ from the block digest for coded variants.
type ResolverRequestFor<V> = Key<<V as Variant>::Commitment>;

/// Archives of one epoch's cache that hold unsynced writes of the current pass.
#[derive(Clone, Copy)]
struct Written {
    /// Last round written. It names the epoch, and labels the flush in diagnostics.
    round: Round,
    verified: bool,
    notarized: bool,
}

// The task that serves local height lookups and peer reads.
type ReaderTask<E, V, FC, FB, T> =
    Reader<E, V, <FC as Certificates>::Reader, <FB as Blocks>::Reader, T>;

// A resolver delivery plus the peer-validity response channel. Local
// annotations on the delivery decide how accepted data is used.
struct ResolverDelivery<V: Variant> {
    delivery: Delivery<ResolverRequestFor<V>, Annotation>,
    value: Bytes,
    response: oneshot::Sender<Outcome>,
}

/// The [Actor] is responsible for receiving uncertified blocks from the broadcast mechanism,
/// receiving notarizations and finalizations from consensus, and reconstructing a total order
/// of blocks.
///
/// The actor is designed to be used in a view-based model. Each view corresponds to a potential
/// block in the chain. The actor will only finalize a block (and its ancestors) if it has a
/// corresponding finalization.
///
/// The actor also provides a backfill mechanism for missing blocks. If the actor receives a
/// finalization for a block that is ahead of its current view, it will request the missing blocks
/// from its peers. This lets the actor catch up to the rest of the network if it falls behind.
///
/// `N` names the peers of the buffer and the resolver the actor starts with. It defaults to the
/// participant name of a roster and is stated as on [`Mailbox`].
pub struct Actor<E, V, P, FC, FB, ES, T, A = Exact, N = <<P as Provider>::Verifier as Roster>::Name>
where
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    P: Provider<
            Scope = Epoch,
            Verifier: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
        >,
    FC: Certificates<
            BlockDigest = <V::Block as Digestible>::Digest,
            Commitment = V::Commitment,
            Verifier = P::Verifier,
        >,
    FB: Blocks<Block = V::StoredBlock>,
    ES: Epocher,
    T: Strategy,
    A: Acknowledgement,
    N: Array,
{
    context: ContextCell<E>,

    // Fields drop in declaration order. A woken caller can immediately issue another lookup.
    //
    // close both store views --+--> drop mailbox       --> wake queued callers
    //                          +--> drop subscriptions --> wake subscribers

    // Finalizations stored by height
    finalizations_by_height: FC,
    // Finalized blocks stored by height
    finalized_blocks: FB,

    // Mailbox
    mailbox: mailbox::Receiver<Message<P::Verifier, V, N>>,
    // Messages of the current pass, taken from the mailbox and not yet handled. A final None stands
    // for the step that ends the pass
    pass: VecDeque<Option<Message<P::Verifier, V, N>>>,
    // Whether the finalizations of the current pass are durable in the cache
    cached: bool,
    // Cache archives that hold notarizations of the current pass, by epoch
    notarized: BTreeMap<Epoch, Written>,
    // Requests to the reader task
    reader: mailbox::Sender<reader::Message<P::Verifier, V>>,
    // The reader task until the actor starts it.
    reader_task: Option<ReaderTask<E, V, FC, FB, T>>,

    // Provider of the verifier of each epoch
    provider: P,
    // Epoch configuration
    epocher: ES,
    // Minimum number of views to retain temporary data after the application processes a block
    view_retention: ViewDelta,
    // Bounds speculative body capacity, prefetch dispatches per turn, resolver messages per
    // batch, and finalized heights requested per repair pass
    max_repair: NonZeroUsize,
    // Codec configuration for block type
    block_codec_config: <V::ApplicationBlock as Read>::Cfg,
    // Strategy for parallel operations
    strategy: T,
    // Forks of the strategy that verify the certificates of each epoch. Schemes and committees
    // differ in cost, so epochs learn apart. Pruned with the cache.
    certificate_strategies: BTreeMap<Epoch, T>,

    // Durable floor and floor updates not yet applied
    floor: FloorState<P::Verifier, V::Commitment>,
    // Callers waiting for the pending floor or its replacement to settle
    floor_waiters: Vec<oneshot::Sender<Floor>>,
    // Application delivery cursor
    stream: Stream<E>,
    // Pending application acknowledgements
    pending_acks: PendingAcks<A>,
    // Height of the highest stored finalization, or zero if none
    tip: Height,
    // Outstanding subscriptions for blocks
    block_subscriptions: Subscriptions<V>,
    // Speculative demand from range leases, sharing one bound on active fetches and ready bodies
    prefetch: Prefetches<V>,
    // Local waiters for finalized blocks by height, served independently of application
    // acknowledgements
    finalized_subscriptions: FinalizedSubscriptions<V>,
    // Commitments known certified above the finalized tip
    certified: Certified<V::Commitment>,
    // Defers application dispatch of finalized-archive writes until a sync
    // covering them completes
    dispatch_gate: DispatchGate,
    // Finalized blocks awaiting dispatch, capped at twice the pending-ack
    // capacity to absorb finalization bursts while earlier blocks are processed
    staged: Staged<V::Block>,

    // Prunable cache
    cache: cache::Manager<E, V, P::Verifier>,

    // Height of the highest stored finalization
    finalized_height: Gauge,
    // Latest processed height
    processed_height: Gauge,
}

impl<E, V, P, FC, FB, ES, T, A, N> Actor<E, V, P, FC, FB, ES, T, A, N>
where
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    P: Provider<
            Scope = Epoch,
            Verifier: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
        >,
    FC: Certificates<
            BlockDigest = <V::Block as Digestible>::Digest,
            Commitment = V::Commitment,
            Verifier = P::Verifier,
        >,
    FB: Blocks<Block = V::StoredBlock>,
    ES: Epocher,
    T: Strategy,
    A: Acknowledgement,
    N: Array,
{
    /// Create a new application actor.
    ///
    /// Sync both stores before passing them in. When the actor starts, it trusts what they hold.
    /// It takes the highest finalization in `finalizations_by_height` as the tip and can deliver
    /// blocks up to it without syncing first, so a write that was never synced can be lost after
    /// the application has already processed a block that relied on it.
    ///
    /// ```text
    ///  caller   put finalization 9, no sync --> init
    ///  actor    tip = 9 --> deliver block 9 --> application processes it
    ///  crash    finalization 9 is lost, and block 9 was processed without one on disk
    /// ```
    #[boxed]
    pub async fn init(
        context: E,
        finalizations_by_height: FC,
        mut finalized_blocks: FB,
        config: Config<P, ES, T, V::ApplicationBlock, V::Block, V::Commitment>,
    ) -> (Self, Mailbox<P::Verifier, V, N>, Floor) {
        // Initialize cache
        let prunable_config = cache::Config {
            partition_prefix: format!("{}-cache", config.partition_prefix),
            prunable_items_per_section: config.prunable_items_per_section,
            replay_buffer: config.replay_buffer,
            key_write_buffer: config.key_write_buffer,
            value_write_buffer: config.value_write_buffer,
            key_page_cache: config.page_cache.clone(),
        };
        let mut cache = cache::Manager::init(
            context.child("cache"),
            prunable_config,
            config.block_codec_config.clone(),
            config.provider.certificate_codec_config_unbounded(),
        )
        .await;

        // The application metadata name is retained for legacy support.
        let application_metadata_partition =
            format!("{}-application-metadata", config.partition_prefix);
        let mut stream =
            Stream::new(context.child("stream"), &application_metadata_partition).await;
        cache.restore_view_floor(stream.view_floor());
        let mut last_processed_height = stream.processed_height();

        // Finish or clear any local anchor write interrupted before stream metadata synced.
        // If the anchor block made it to disk, advancing processed height here ensures gap
        // repair never walks back from an uncertified local anchor.
        if let Some(pending) = stream.pending_anchor() {
            if last_processed_height.is_none_or(|existing| existing < pending)
                && finalized_blocks.next_gap(pending).0.is_some()
            {
                stream.acknowledge(pending);
                last_processed_height = Some(pending);
            }
            stream.clear_pending_anchor();
        }

        // Genesis and Anchor are local anchors. A floor finalization is verified and
        // resolved after `run` receives the resolver and buffer.
        let (configured_floor, last_processed_height) = match config.start {
            Start::Genesis(anchor) => {
                assert_eq!(
                    anchor.height(),
                    Height::zero(),
                    "genesis anchor must be at height zero"
                );
                let stale = last_processed_height.filter(|height| anchor.height() < *height);
                (finalized_blocks, stream) = Self::ensure_local_anchor(
                    finalized_blocks,
                    stream,
                    anchor,
                    stale,
                    false,
                    &config.strategy,
                )
                .await;
                (None, last_processed_height)
            }
            Start::Anchor(anchor) => {
                let anchor_height = anchor.height();
                assert!(
                    anchor_height.get() < u64::MAX,
                    "anchor height must have a successor"
                );

                // Store and sync the local anchor block in finalized storage. A startup anchor at
                // the processed height is not stale, so a block a floor left absent there is
                // written before the processed position is classified.
                let advances =
                    last_processed_height.is_none_or(|existing| existing < anchor_height);
                let stale = last_processed_height.filter(|height| anchor_height < *height);
                (finalized_blocks, stream) = Self::ensure_local_anchor(
                    finalized_blocks,
                    stream,
                    anchor,
                    stale,
                    advances,
                    &config.strategy,
                )
                .await;

                // Buffer the advanced processed height and clear the pending marker.
                // The metadata sync below persists both updates together.
                let processed = if advances {
                    stream.acknowledge(anchor_height);
                    stream.clear_pending_anchor();
                    Some(anchor_height)
                } else {
                    last_processed_height
                };
                (None, processed)
            }
            Start::Floor(finalization) => (Some(finalization), last_processed_height),
        };

        // The metadata's round floor can be lower than what the archives and the epocher justify.
        // An earlier marshal may have written no round floor, or one that never records a closed
        // epoch. The application also acknowledges a block only after marshal archives it, and
        // marshal records the block as processed only after that acknowledgement. The round floor
        // covers only processed blocks and installed floor anchors, so a restart in between can
        // find the next block archived with its finalization.
        //
        // That archived block raises the floor to its finalization round and covers the epochs
        // ending at or below it. Init syncs any buffered processed height or higher round floor to
        // the metadata, so a later start reads them even after earlier epochs are retired.
        let (derived, witnessed) = Self::derive_cutoff(
            &finalizations_by_height,
            &finalized_blocks,
            last_processed_height,
            &config.epocher,
            &config.strategy,
        )
        .await;
        if derived > stream.cutoff() {
            stream.set_cutoff(derived);
        }

        // Flush any buffered pending-anchor recovery, anchor advancement, or raised
        // round floor in one sync. No-op when nothing was buffered.
        stream = stream
            .sync()
            .await
            .expect("restored stream metadata must sync");
        let last_processed =
            last_processed_height.map(|height| Self::processed(&finalized_blocks, height));

        // Create metrics
        let finalized_height = context.gauge(
            "finalized_height",
            "Height of the highest stored finalization",
        );
        let processed_height = context.gauge("processed_height", "Processed height of application");
        if let Some(last_processed_height) = last_processed_height {
            let _ = processed_height.try_set(last_processed_height.get());
        }

        // Prepare both store readers before handing out the mailbox.
        let reader_context = context.child("reader");
        let (reader, reader_mailbox) =
            mailbox::new(reader_context.child("mailbox"), config.mailbox_size);
        let reader_task = Reader::new(
            reader_context,
            reader_mailbox,
            finalizations_by_height.reader(),
            finalized_blocks.reader(),
            config.strategy.clone(),
        );

        // Announce Start::Floor before handing out the mailbox. This routes height
        // lookups queued before startup through the actor.
        if configured_floor.is_some() {
            let _ = reader.enqueue(reader::Message::FloorStarted);
        }
        let floor_state = FloorState::new(
            configured_floor,
            Floor::new(last_processed, stream.cutoff()),
            witnessed,
        );
        let floor = floor_state.snapshot();

        // Initialize mailbox
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                pass: VecDeque::new(),
                cached: false,
                notarized: BTreeMap::new(),
                reader: reader.clone(),
                reader_task: Some(reader_task),
                provider: config.provider,
                epocher: config.epocher,
                view_retention: config.view_retention,
                max_repair: config.max_repair,
                block_codec_config: config.block_codec_config,
                strategy: config.strategy,
                certificate_strategies: BTreeMap::new(),
                floor: floor_state,
                floor_waiters: Vec::new(),
                stream,
                pending_acks: PendingAcks::new(config.max_pending_acks.get()),
                tip: Height::zero(),
                block_subscriptions: Subscriptions::new(),
                prefetch: Prefetches::new(config.max_repair.get()),
                finalized_subscriptions: FinalizedSubscriptions::new(),
                certified: Certified::new(),
                dispatch_gate: DispatchGate::default(),
                staged: Staged::new(config.max_pending_acks.get().saturating_mul(2)),
                cache,
                finalizations_by_height,
                finalized_blocks,
                finalized_height,
                processed_height,
            },
            Mailbox::new(sender, reader, config.max_pending_acks, config.max_repair),
            floor,
        )
    }

    /// Stores and syncs `anchor` in finalized storage unless a matching block is already stored.
    ///
    /// A block already stored at the anchor's height must match it and is kept. A missing block is
    /// skipped when `stale` holds the processed height that supersedes it. Otherwise, if
    /// `pending`, the pending anchor marker is synced before the block is written, so a crash
    /// before the caller syncs the advanced processed height finishes advancing on restart without
    /// walking back from an uncertified local anchor.
    async fn ensure_local_anchor(
        mut finalized_blocks: FB,
        mut stream: Stream<E>,
        anchor: V::Block,
        stale: Option<Height>,
        pending: bool,
        strategy: &T,
    ) -> (FB, Stream<E>) {
        let anchor_height = anchor.height();
        let anchor_commitment = V::commitment(&anchor);
        let kind = if anchor_height.is_zero() {
            "genesis"
        } else {
            "anchor"
        };
        match finalized_blocks
            .get(ArchiveID::Index(anchor_height.get()))
            .await
        {
            Ok(Some(stored)) => {
                let stored = V::restore_across(stored, strategy).await;
                assert_eq!(
                    stored.height(),
                    anchor_height,
                    "stored {kind} block height mismatch"
                );
                assert!(
                    V::commitment(&stored) == anchor_commitment,
                    "stored {kind} block does not match configured anchor"
                );
                (finalized_blocks, stream)
            }
            Ok(None) => {
                if let Some(existing) = stale {
                    warn!(
                        height = %anchor_height,
                        %existing,
                        "ignoring stale anchor"
                    );
                    return (finalized_blocks, stream);
                }

                if pending {
                    stream.set_pending_anchor(anchor_height);
                    stream = stream.sync().await.expect("failed to sync pending anchor");
                }
                finalized_blocks = finalized_blocks
                    .put(anchor.digest(), &anchor.into())
                    .await
                    .expect("failed to store local anchor")
                    .sync()
                    .await
                    .expect("failed to sync local anchor");
                debug!(height = %anchor_height, kind, "stored local anchor");
                (finalized_blocks, stream)
            }
            Err(err) => panic!("failed to check local anchor: {err}"),
        }
    }

    /// Start the actor.
    pub fn start<R, Buf>(
        self,
        application: impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        buffer: Buf,
        resolver: (handler::Receiver<V::Commitment>, R),
    ) -> Handle<()>
    where
        R: TargetedResolver<Key = ResolverRequestFor<V>, Subscriber = Annotation, Name = N>,
        Buf: Buffer<V, Name = N>,
    {
        let mut actor = Box::new(self);
        spawn_cell!(
            actor.context,
            actor
                .run(application, buffer, resolver)
                .unwrap_or_else(|Interrupted| ())
        )
    }

    /// Like [`Self::start`], without a broadcast buffer.
    pub fn start_unbuffered<R>(
        self,
        application: impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: (handler::Receiver<V::Commitment>, R),
    ) -> Handle<()>
    where
        R: TargetedResolver<Key = ResolverRequestFor<V>, Subscriber = Annotation, Name = N>,
    {
        self.start(application, NoBuffer::<N>::new(), resolver)
    }

    /// Stop on shutdown, reader exit, an interrupted sync or a dropped acknowledgement.
    async fn run<R, Buf>(
        mut self: Box<Self>,
        mut application: impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        mut buffer: Buf,
        (mut resolver_rx, mut resolver): (handler::Receiver<V::Commitment>, R),
    ) -> Result<(), Interrupted>
    where
        R: TargetedResolver<Key = ResolverRequestFor<V>, Subscriber = Annotation, Name = N>,
        Buf: Buffer<V, Name = N>,
    {
        // Start the reader before recovery can block on storage.
        let mut reader_task = self
            .reader_task
            .take()
            .expect("reader task must start exactly once")
            .start();

        // Create a local pool for waiter futures.
        let mut waiters = AbortablePool::<Result<V::Block, V::Commitment>>::default();

        // Anchor all startup work under a single root span. Tip recovery, floor
        // installation, gap repair, and the initial dispatch all run before any
        // mailbox message arrives, so without this root their work would emit as
        // orphan traces.
        (self, application, buffer, resolver, waiters) = async move {
            // Get tip and send to application
            let tip = self.get_latest().await?;
            if let Some((height, commitment, round)) = tip {
                self.advance_tip(
                    round,
                    height,
                    V::commitment_to_inner(commitment),
                    &mut application,
                );
            }

            // Load persisted cache epochs so find_block can discover blocks
            // written before the last shutdown.
            self.cache = self.cache.load_persisted_epochs().await?;

            // Dispatch stops at the highest stored finalization. Recover a cached finalization
            // for a block stored above it before the first dispatch.
            self = self.restore_finalization(&mut application).await?;

            // A configured floor follows the same path as `SetFloor`: verify it,
            // then apply a local anchor or await it from the buffer or peers.
            if let Some(finalization) = self.floor.take_configured() {
                self = self
                    .install_floor(
                        finalization,
                        1,
                        &mut resolver,
                        &mut buffer,
                        &mut waiters,
                        &mut application,
                    )
                    .await?;
            }

            // Attempt to repair any gaps in the finalized blocks archive, if there are any.
            let repaired;
            (self, repaired) = self
                .try_repair_gaps(&mut buffer, &mut resolver, &mut application)
                .await?;
            if repaired {
                self = self.sync_finalized().await?;
            }

            // Attempt to dispatch the next finalized block to the application, if it is ready.
            self = self.try_dispatch_blocks(&mut application).await?;

            Ok((self, application, buffer, resolver, waiters))
        }
        .instrument(info_span!("marshal.actor.start"))
        .await?;

        let mut syncs = SyncPool::new();
        select_loop! {
            self.context,
            on_start => {
                // Every arm that buffers stream metadata syncs it before yielding, so a raised
                // round floor or acknowledged height is durable before the next event is handled.
                assert!(
                    self.stream.is_synced(),
                    "stream must be synced before the actor handles its next event"
                );

                // Remove callers, prefetch leases, and finalized waiters whose receivers closed,
                // and cancel the requests that only closed callers or leases owned. Removing the
                // last caller for a commitment also aborts its buffer waiter.
                let mut released = self.block_subscriptions.retain_open();
                released.extend(self.prefetch.retain_open());
                Self::cancel_subscription_requests(&mut resolver, released);
                self.finalized_subscriptions.retain_open();
                self.floor_waiters.retain(|waiter| !waiter.is_closed());

                // An empty pool must stay pending until more work arrives.
                let next_sync = OptionFuture::from(
                    (!syncs.is_empty()).then(|| syncs.select_next_some()),
                );

                // Arm the prefetch branch only while queued demand has a free slot.
                let prefetch_ready = if self.prefetch.can_dispatch() {
                    Either::Left(ready(()))
                } else {
                    Either::Right(pending::<()>())
                };
            },
            on_stopped => {
                debug!("context shutdown, stopping marshal");
            },
            // Drive durability syncs: a real sync failure panics inside the
            // pooled future (the fatal policy), aborting the actor. A completed
            // finalized-archive sync additionally releases the dispatch barrier
            // for the batches it covers and resumes application dispatch.
            sync = next_sync => {
                if let Some(seq) = sync? {
                    self = self.release_finalized(seq, &mut application).await?;
                }
            },

            // Finalized peer requests need the reader, which can stop before the runtime does.
            _ = &mut reader_task => {
                debug!("reader stopped, stopping marshal");
                break;
            },

            // Ingest blocks that buffer subscriptions deliver. A closed buffer subscription ends
            // the callers that only wait for its commitment. Callers that fetch it keep waiting
            // for their peer request.
            Ok(completion) = waiters.next_completed() else continue => match completion {
                Ok(block) => {
                    (self, _) = self
                        .ingest(block, &mut buffer, &mut application, &mut resolver)
                        .await?;
                }
                Err(commitment) => {
                    debug!(?commitment, "buffer subscription closed, ending local waits");
                    self.block_subscriptions.close_waiting(&commitment);
                }
            },
            // Handle application acknowledgements (drain all ready acks, sync once)
            result = self.pending_acks.current() => {
                self = self
                    .handle_ack(result, &mut application, &mut buffer, &mut resolver)
                    .await?;
            },
            // Handle consensus inputs before backfill, in passes. A pass takes every message that
            // waits in the mailbox and ends with one step for backfill. The arms above run between
            // any two of its messages and before its last step.
            //
            //   pass: | message | message | ... | last step: up to max_repair deliveries, flush |
            //
            // Its notarizations share one flush per epoch and cache archive, its finalizations one
            // per epoch, and its finalized blocks one per archive. Messages that need their own
            // flush, such as a proposed or verified block or a floor, still start it.
            Some(step) = async {
                match self.pass.pop_front() {
                    Some(step) => Some(step),
                    None => {
                        let first = self.mailbox.recv().await?;
                        self.pass.extend(self.mailbox.drain().into_iter().map(Some));
                        self.pass.push_back(None);
                        self.cached = false;
                        Some(Some(first))
                    }
                }
            } else {
                debug!("mailbox closed, shutting down");
                break;
            } => {
                let Some(message) = step else {
                    self = self.flush_notarizations(&mut syncs).await?;

                    // A batch of deliveries ends with a flush that also covers the pass.
                    if let Ok(message) = resolver_rx.deliveries.try_recv() {
                        self = self
                            .handle_resolver_message(
                                message,
                                &mut resolver_rx.deliveries,
                                &mut resolver,
                                &mut syncs,
                                &mut buffer,
                                &mut application,
                            )
                            .await?;
                    } else {
                        let round = self.floor.witnessed();
                        self = self.flush_deferred(round, &mut syncs).await?;
                    }
                    continue;
                };

                // The first finalization of the pass waits until all of them are durable in the
                // cache. Messages ahead of it do not wait.
                if let Message::Finalization { finalization, .. } = &message
                    && !self.cached
                {
                    self = self
                        .cache_finalizations(finalization, &mut syncs, &mut application)
                        .await?;
                    self.cached = true;
                }
                let span = info_span!(
                    parent: message.span(),
                    "marshal.actor.process",
                    operation = message.name(),
                );
                self = self
                    .handle_mailbox_message(
                        message,
                        &mut resolver,
                        &mut waiters,
                        &mut buffer,
                        &mut application,
                    )
                    .instrument(span)
                    .await?;
            },
            // Handle deliveries before peer requests. A delivery answers a fetch this node has
            // outstanding, so a peer cannot queue one unasked. A batch holds at most max_repair
            // messages, which bounds the work it puts ahead of the mailbox.
            Some(message) = resolver_rx.deliveries.recv() else {
                debug!("handler closed, shutting down");
                break;
            } => {
                self = self
                    .handle_resolver_message(
                        message,
                        &mut resolver_rx.deliveries,
                        &mut resolver,
                        &mut syncs,
                        &mut buffer,
                        &mut application,
                    )
                    .await?;
            },
            // Any peer can send requests, so handle them after deliveries and local work.
            Some(message) = resolver_rx.requests.recv() else {
                debug!("handler closed, shutting down");
                break;
            } => {
                self = self
                    .handle_resolver_message(
                        message,
                        &mut resolver_rx.requests,
                        &mut resolver,
                        &mut syncs,
                        &mut buffer,
                        &mut application,
                    )
                    .await?;
            },
            // Closing a receiver can be the only event left. Wake the next cleanup pass.
            () = future::poll_fn(|cx| {
                if self.block_subscriptions.any_closed(cx) || self.prefetch.any_closed(cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }) => {},
            // Start speculative fetches only after every other ready event.
            () = prefetch_ready => {
                self = self.dispatch_prefetch(&mut buffer, &mut application, &mut resolver).await?;
            },
        }
        Ok(())
    }

    /// An interrupted write consumes the stream, so the actor cannot process another event.
    async fn sync_stream(mut self: Box<Self>) -> Result<Box<Self>, Interrupted> {
        self.stream = match self.stream.sync().await {
            Ok(stream) => stream,
            Err(metadata::Error::Runtime(err)) if err.is_closed_or_aborted() => {
                return Err(Interrupted);
            }
            Err(e) => panic!("failed to sync stream metadata: {e}"),
        };
        Ok(self)
    }

    /// Handles one ready application acknowledgement and drains any queued acks
    /// that are already complete.
    async fn handle_ack<Buf, R>(
        mut self: Box<Self>,
        result: <A::Waiter as Future>::Output,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        buffer: &mut Buf,
        resolver: &mut R,
    ) -> Result<Box<Self>, Interrupted>
    where
        Buf: Buffer<V>,
        R: Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    {
        // Start with the ack that woke this `select_loop!` arm.
        let mut pending = Some(self.pending_acks.complete_current(result));
        loop {
            let (height, result) = pending.take().expect("pending ack must exist");
            match result {
                Ok(()) => {
                    // Apply in-memory progress updates for this acknowledged
                    // block. The metadata sync below makes drained updates durable.
                    // Only archived blocks are dispatched, so the block is stored.
                    self.update_processed(Processed::Block(height), resolver);
                    self = self
                        .cover_processed(height, buffer, application, resolver)
                        .await?;
                }
                Err(e) => {
                    debug!(?e, %height, "application acknowledgement dropped, stopping marshal");
                    return Err(Interrupted);
                }
            }

            // Opportunistically drain any additional already-ready acks so we
            // can persist one metadata sync for the whole batch below.
            match self.pending_acks.pop_ready() {
                Some(next) => pending = Some(next),
                None => break,
            }
        }

        // Persist buffered progress updates once after draining all ready acks.
        self = self.sync_stream().await?;

        // Refill the application dispatch pipeline.
        self.try_dispatch_blocks(application).await
    }

    /// Starts one flush per epoch and archive for the notarizations of the pass.
    ///
    /// The pool waits for the flushes. A certify acknowledgement does not depend on them, because
    /// [`Message::Certified`] starts its own.
    async fn flush_notarizations(
        mut self: Box<Self>,
        syncs: &mut SyncPool,
    ) -> Result<Box<Self>, Interrupted> {
        for writes in std::mem::take(&mut self.notarized).into_values() {
            let round = writes.round;
            let mut started = Vec::with_capacity(3);
            let sync;
            (self.cache, sync) = self.cache.start_sync_notarizations(round).await?;
            started.push((sync, "notarization"));
            if writes.verified {
                let sync;
                (self.cache, sync) = self.cache.start_sync_verified(round).await?;
                started.push((sync, "verified"));
            }
            if writes.notarized {
                let sync;
                (self.cache, sync) = self.cache.start_sync_notarized(round).await?;
                started.push((sync, "notarized"));
            }
            for receipt in started {
                syncs.push(
                    observe(Some(round), receipt, None)
                        .map_ok(|()| None)
                        .boxed(),
                );
            }
        }
        Ok(self)
    }

    /// Makes `first` and the finalizations behind it in the pass durable in the cache with one
    /// flush per epoch.
    ///
    /// No other handler may run before every flush completes, because a buffered certificate is
    /// already readable by repair and lookups.
    async fn cache_finalizations(
        mut self: Box<Self>,
        first: &Finalization<P::Verifier, V::Commitment>,
        syncs: &mut SyncPool,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted> {
        let rest = self.pass.iter().filter_map(|step| match step {
            Some(Message::Finalization { finalization, .. }) => Some(finalization),
            _ => None,
        });
        let mut last = BTreeMap::new();
        for finalization in iter::once(first).chain(rest) {
            let round = finalization.round();
            let digest = V::commitment_to_inner(finalization.proposal.payload);
            self.cache = self
                .cache
                .buffer_finalization(round, digest, finalization)
                .await?;
            last.insert(round.epoch(), round);
        }

        // Start every flush, then wait for all of them together. The first one that fails or is
        // interrupted ends the wait.
        let mut started = Vec::with_capacity(last.len());
        for round in last.into_values() {
            let sync;
            (self.cache, sync) = self.cache.start_sync_finalizations(round).await?;
            started.push(durability::wait(sync, Some(round), "finalization"));
        }
        self.wait_for_finalizations(try_join_all(started), syncs, application)
            .await
    }

    /// Handles a single mailbox message from local consensus/application callers.
    async fn handle_mailbox_message<Buf, R>(
        mut self: Box<Self>,
        message: Message<P::Verifier, V, N>,
        resolver: &mut R,
        waiters: &mut AbortablePool<'_, Result<V::Block, V::Commitment>>,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted>
    where
        Buf: Buffer<V, Name = N>,
        R: TargetedResolver<Key = ResolverRequestFor<V>, Subscriber = Annotation, Name = N>,
    {
        if message.response_closed() {
            return Ok(self);
        }

        // On cancellation, locals drop in reverse order. Bind the actor after the reply so the
        // stores close their views before the caller wakes.
        match message {
            Message::GetInfo {
                identifier,
                response,
                ..
            } => {
                let actor = self;
                let info = match identifier {
                    // TODO: Instead of pulling out the entire block, determine the
                    // height directly from the archive by mapping the digest to
                    // the index, which is the same as the height.
                    BlockID::Digest(digest) => actor
                        .finalized_blocks
                        .get(ArchiveID::Key(&digest))
                        .await
                        .map_err(|err| durability::storage_error("failed to get block", err))?
                        .map(|block| (block.height(), digest)),
                    BlockID::Height(height) => actor.get_info_by_height(height).await?,
                    BlockID::Latest => actor
                        .get_latest()
                        .await?
                        .map(|(h, c, _)| (h, V::commitment_to_inner(c))),
                };
                response.send_lossy(info);
                return Ok(actor);
            }
            Message::GetVerified {
                round, response, ..
            } => {
                let actor = self;
                let block = match actor.cache.get_verified(round).await? {
                    Some(stored) => Some(V::restore_across(stored, &actor.strategy).await),
                    None => None,
                };
                response.send_lossy(block);
                return Ok(actor);
            }
            Message::Forward {
                round,
                commitment,
                recipients,
                ..
            } => {
                if matches!(&recipients, Recipients::Some(peers) if peers.is_empty()) {
                    return Ok(self);
                }
                let Some(block) = self.find_block_by_commitment(buffer, commitment).await? else {
                    debug!(?commitment, "block not found for forwarding");
                    return Ok(self);
                };
                buffer.send(round, block, recipients);
            }
            Message::Proposed {
                round,
                block,
                recipients,
                ack,
                ..
            } => {
                // To lower view latency as much as possible while preserving
                // safety, we broadcast the block before persisting it
                // (durability is not required until certify). A leader that
                // crashes here rebuilds after restart and may broadcast a
                // different block for the same round. This is tolerated: a
                // block that no journaled vote names cannot be notarized, extra
                // block bytes cannot form a conflicting certificate (unlike
                // votes), and block storage holds multiple candidates per
                // round (see [Mailbox::get_verified]).
                buffer.send(round, block.clone(), recipients);
                self = self
                    .persist_verified(round, block, ack, buffer, application, resolver)
                    .await?;
            }
            Message::Prepared {
                round,
                block,
                recipients,
                ..
            } => {
                // A held candidate is only sent. A later [Message::Verified],
                // requested by the lock-in or by certification, stores it, so
                // an abandoned candidate costs no storage write.
                buffer.send(round, block, recipients);
            }
            Message::Verified {
                round, block, ack, ..
            } => {
                self = self
                    .persist_verified(round, block, ack, buffer, application, resolver)
                    .await?;
            }
            Message::Certified {
                round, block, ack, ..
            } => {
                (self, _) = self
                    .ingest(block.clone(), buffer, application, resolver)
                    .await?;

                // Certification needs a durable block even if verification is still syncing it.
                let block_sync;
                (self, (block_sync, _)) = self.persist_notarized(round, &block).await?;

                // Hold the certify barrier until the round's notarization
                // certificate (when one was accepted before this message) is
                // durable alongside the block.
                let notarization_sync;
                (self.cache, notarization_sync) =
                    self.cache.start_sync_notarizations(round).await?;
                let handle = Handle::from_future(async move {
                    let (notarization, block) = join(notarization_sync, block_sync).await;

                    // Report a failed write even if the other storage worker stopped.
                    match &notarization {
                        Err(err) if err.is_closed_or_aborted() => block.and(notarization),
                        _ => notarization.and(block),
                    }
                });
                ack.send_lossy(handle);
                self.release_stored_prefetch(V::commitment(&block)).await?;
            }
            Message::Certification { notarization, .. } => {
                // Certification also authenticates the parent commitment
                let commitment = notarization.proposal.payload;
                let Some(block) = self.find_block_by_commitment(buffer, commitment).await? else {
                    debug!(?commitment, "certified block unavailable locally");
                    return Ok(self);
                };
                let height = block.height();
                self.certified.insert(height, commitment);
                if let Some(parent) = height.previous() {
                    self.certified.insert(parent, V::parent_commitment(&block));
                }
            }
            Message::Notarization {
                notarization,
                verifying,
                ..
            } => {
                let round = notarization.round();
                let commitment = notarization.proposal.payload;
                let digest = V::commitment_to_inner(commitment);

                // The certify barrier includes this write through `start_sync_notarizations`.
                self.cache = self
                    .cache
                    .buffer_notarization(round, digest, &notarization)
                    .await?;
                let writes = self.notarized.entry(round.epoch()).or_insert(Written {
                    round,
                    verified: false,
                    notarized: false,
                });
                writes.round = round;

                // Include the block in this report when it is available locally.
                if let Some(block) = self.find_block_by_commitment(buffer, commitment).await? {
                    (self, _) = self
                        .ingest(block.clone(), buffer, application, resolver)
                        .await?;
                    if self.cache.has_verified(round, commitment).await? {
                        debug!(?round, "notarized block covered by verified write");
                    } else {
                        self.cache = self
                            .cache
                            .buffer_notarized(round, digest, &block, verifying)
                            .await?;
                        if let Some(writes) = self.notarized.get_mut(&round.epoch()) {
                            writes.verified |= verifying;
                            writes.notarized |= !verifying;
                        }
                    }
                    self.release_stored_prefetch(commitment).await?;
                } else {
                    // A notarization alone is insufficient to fetch a missing block.
                    debug!(?round, "notarized block unavailable locally");
                }
            }
            Message::Finalization { finalization, .. } => {
                // The certificate is already durable in the cache. The last step of the pass starts
                // the sync of the archives.
                let round = finalization.round();
                let commitment = finalization.proposal.payload;

                // Search for the finalized block locally, otherwise fetch it remotely.
                if let Some(block) = self.find_block_by_commitment(buffer, commitment).await? {
                    // The anchor path stores the floor block and finalization,
                    // advances floors, prunes below them, and resumes dispatch.
                    let anchored;
                    (self, anchored) = self
                        .ingest(block.clone(), buffer, application, resolver)
                        .await?;
                    if anchored {
                        return Ok(self);
                    }

                    let height = block.height();
                    self = self
                        .witness_round(height, round, buffer, application, resolver)
                        .await?;
                    self = self.sync_stream().await?;
                    let stored;
                    (self, stored) = self
                        .store_finalization(
                            height,
                            &block,
                            Some(finalization),
                            application,
                            resolver,
                        )
                        .await?;
                    if stored {
                        self.staged.insert(height, block);

                        // Later messages of the pass can depend on the repair, such as a floor that
                        // the stored blocks prove stale. Only the flush waits for the last step.
                        (self, _) = self.try_repair_gaps(buffer, resolver, application).await?;

                        // A pending floor pauses repair and dispatch. This finalization
                        // can prove the floor stale without the missing anchor block.
                        if let Some(pending) = self.floor.pending() {
                            let round = pending.round();
                            self = self
                                .try_cover_missing_floor(round, buffer, application, resolver)
                                .await?;
                        }
                        debug!(?round, %height, "finalized block stored");
                    }
                } else {
                    // The finalization carries a round and commitment, but not a
                    // height. Keep the request round-bound until the block is decoded.
                    debug!(?round, ?commitment, "finalized block missing");
                    self.floor.fetch_if_permitted(
                        resolver,
                        Request::finalized_by_round(commitment, round),
                    );
                }
            }
            Message::GetBlock {
                identifier,
                response,
                ..
            } => {
                let actor = self;
                let block = match identifier {
                    BlockID::Digest(digest) => actor.find_block_by_digest(buffer, digest).await?,
                    BlockID::Height(height) => match actor.get_finalized_block(height).await? {
                        Some(stored) => Some(V::restore_across(stored, &actor.strategy).await),
                        None => None,
                    },
                    BlockID::Latest => match actor.get_latest().await? {
                        Some((_, commitment, _)) => {
                            actor.find_block_by_commitment(buffer, commitment).await?
                        }
                        None => None,
                    },
                };
                response.send_lossy(block);
                return Ok(actor);
            }
            Message::GetFinalization {
                height, response, ..
            } => {
                let actor = self;
                let finalization = actor.find_finalization(height).await?;
                response.send_lossy(finalization);
                return Ok(actor);
            }
            Message::GetFloor { wait, response, .. } => {
                if wait && self.floor.blocks_progress() {
                    self.floor_waiters.push(response);
                } else {
                    response.send_lossy(self.floor.snapshot());
                }
            }
            Message::GetAnchor {
                successor,
                response,
                ..
            } => {
                let actor = self;
                let anchor = match actor.floor.processed() {
                    Some(processed) => {
                        let stored = actor
                            .get_finalized_block(processed.anchor())
                            .await?
                            .expect("processed position must be backed by a stored block");
                        let block = V::restore_across(stored, &actor.strategy).await;

                        // The floor block already backs an absent position.
                        let successor = match processed {
                            Processed::Block(height) if successor => {
                                match actor.get_finalized_block(height.next()).await? {
                                    Some(stored) => {
                                        Some(V::restore_across(stored, &actor.strategy).await)
                                    }
                                    None => None,
                                }
                            }
                            Processed::Block(_) | Processed::Absent(_) => None,
                        };
                        Some((processed, block, successor))
                    }
                    None => None,
                };
                response.send_lossy(anchor);
                return Ok(actor);
            }
            Message::AwaitFinalized {
                span,
                height,
                response,
            } => {
                let mut actor = self;

                // A stored finalized block answers at once. A missing height above the processed
                // height waits for finalization. A missing height at or below it is not awaited,
                // so its response closes.
                if let Some(stored) = actor.get_finalized_block(height).await? {
                    response.send_lossy(V::restore_across(stored, &actor.strategy).await);
                } else if height > actor.floor.processed_height() {
                    actor.finalized_subscriptions.insert(span, height, response);
                }
                return Ok(actor);
            }
            Message::Prefetch {
                commitments,
                range,
                lease,
                ..
            } => {
                // Lease the selected commitments, except any that a fetching caller already owns.
                let subscriptions = &self.block_subscriptions;
                self.prefetch
                    .lease(commitments, range, lease, |commitment| {
                        subscriptions.fetching(commitment)
                    });
            }
            Message::HintFinalized {
                height, targets, ..
            } => {
                // Skip if the finalizations archive already holds this height.
                if self.has_finalization_by_height(height) {
                    return Ok(self);
                }
                self.floor.fetch_targeted_if_permitted(
                    resolver,
                    Request::finalized(height),
                    targets,
                );
            }
            Message::Acquire {
                span,
                commitment,
                fetch,
                response,
            } => {
                let mut actor = self;
                let block = actor.find_block_by_commitment(buffer, commitment).await?;

                // A local lookup can find the anchor before the buffer notifies us. Reply
                // immediately, then install the floor before answering the next anchor query.
                let anchor = block
                    .as_ref()
                    .filter(|_| {
                        actor
                            .floor
                            .pending()
                            .is_some_and(|floor| floor.proposal.payload == commitment)
                    })
                    .cloned();
                actor.handle_acquire(
                    span, commitment, fetch, block, response, resolver, waiters, buffer,
                );
                if let Some(block) = anchor {
                    (actor, _) = actor
                        .apply_pending_floor(block, buffer, application, resolver)
                        .await?;
                }
                return Ok(actor);
            }
            Message::SetFloor {
                finalization,
                request_count,
                ..
            } => {
                self = self
                    .install_floor(
                        finalization,
                        request_count,
                        resolver,
                        buffer,
                        waiters,
                        application,
                    )
                    .await?;
            }
            Message::Prune { height, .. } => {
                // Only allow pruning at or below the current floor.
                if height > self.floor.processed_height() {
                    warn!(%height, floor = %self.floor.processed_height(), "prune height above floor, ignoring");
                    return Ok(self);
                }

                self = self.prune_finalized_archives(height).await?;
            }
        }
        Ok(self)
    }

    /// Handles a batch of resolver messages from one `queue`, starting one pooled
    /// finalized-archive sync if any accepted delivery buffered a write.
    async fn handle_resolver_message<Buf, R>(
        mut self: Box<Self>,
        message: handler::Message<V::Commitment>,
        queue: &mut mailbox::Receiver<handler::Message<V::Commitment>>,
        resolver: &mut R,
        syncs: &mut SyncPool,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted>
    where
        Buf: Buffer<V, Name = N>,
        R: Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    {
        let mut handled = false;
        let mut produces = Vec::new();
        let mut delivers = Vec::new();

        // Drain up to max_repair messages from the queue, which holds one kind. Block
        // deliveries are handled immediately, certificate-bearing deliveries are batched
        // for verification, and produce responses wait until repair has had a chance to
        // fill gaps.
        for msg in std::iter::once(message)
            .chain(std::iter::from_fn(|| queue.try_recv().ok()))
            .take(self.max_repair.get())
        {
            if msg.response_closed() {
                continue;
            }
            handled = true;

            match msg {
                handler::Message::Produce { key, response } => {
                    produces.push((key, response));
                }
                handler::Message::Deliver {
                    delivery,
                    value,
                    response,
                } => {
                    let span = info_span!(
                        parent: &delivery.subscribers.first().1,
                        "marshal.resolver.deliver",
                        key = %delivery.key
                    );
                    for (_, subscriber_span) in delivery.subscribers.iter().skip(1) {
                        span.follows_from(subscriber_span.id());
                    }
                    self = self
                        .handle_deliver(
                            ResolverDelivery {
                                delivery,
                                value,
                                response,
                            },
                            &mut delivers,
                            syncs,
                            buffer,
                            application,
                            resolver,
                        )
                        .instrument(span)
                        .await?;
                }
            }
        }
        if !handled && !self.dispatch_gate.has_unsynced() {
            return Ok(self);
        }

        // Batch verify and process all certificate-bearing deliveries.
        self = self
            .verify_delivered(delivers, buffer, application, resolver)
            .await?;

        // Flush repairs before serving requests. A batch has no single round, so label
        // its sync with the newest witnessed round.
        let round = self.floor.witnessed();
        self = self
            .start_finalized_sync(round, syncs, buffer, application, resolver)
            .await?;

        // Handle produce requests in parallel.
        try_join_all(
            produces
                .into_iter()
                .filter(|(_, response)| !response.is_closed())
                .map(|(key, response)| self.handle_produce(key, response, buffer)),
        )
        .await?;

        Ok(self)
    }

    /// Handle a produce request from a remote peer.
    #[tracing::instrument(name = "marshal.resolver.produce", level = "debug", skip_all, fields(key = %key))]
    async fn handle_produce<Buf: Buffer<V>>(
        &self,
        key: ResolverRequestFor<V>,
        response: oneshot::Sender<Bytes>,
        buffer: &Buf,
    ) -> Result<(), Interrupted> {
        // A notarization names the block by commitment. If the cache can already
        // identify both records, the reader can fetch their values together.
        let (commitment, proof) = match key {
            Key::Finalized { height } => {
                let _ = self.reader.enqueue(reader::Message::Serve {
                    span: Span::current(),
                    height,
                    response,
                });
                return Ok(());
            }
            Key::Block(commitment) => (commitment, None),
            Key::Notarized { round } => {
                if let Some(read) = self
                    .cache
                    .prepare_notarized_read(round, buffer, &self.finalized_blocks)
                    .await
                {
                    self.forward_read(response, async move {
                        Ok(read.await?.map(|pair| pair.encode()))
                    });
                    return Ok(());
                }

                // A cold index or competing proposals require the proof first.
                let Some(proof) = self.cache.get_notarization(round).await? else {
                    debug!(?round, "notarization missing on request");
                    return Ok(());
                };
                (proof.proposal.payload, Some(proof))
            }
        };

        // A buffer hit needs no archive read.
        let encode = move |block: V::Block| match proof {
            Some(proof) => (proof, block).encode(),
            None => block.encode(),
        };
        if let Some(block) = buffer.find_by_commitment(commitment).await {
            response.send_lossy(encode(block));
            return Ok(());
        }

        // A lookup that cannot leave the actor uses the same search as subscriptions.
        match self.prepare_block_read(commitment) {
            Lookup::Missing => debug!(?commitment, "block missing on request"),
            Lookup::Read(read) => {
                self.forward_read(response, async move { Ok(read.await?.map(encode)) })
            }
            Lookup::Fallback => {
                if let Some(block) = self.find_block_in_storage_by_commitment(commitment).await? {
                    response.send_lossy(encode(block));
                }
            }
        }
        Ok(())
    }

    /// Forward an owned read without waiting for the peer's reply.
    fn forward_read(
        &self,
        response: oneshot::Sender<Bytes>,
        read: impl Future<Output = Result<Option<Bytes>, Interrupted>> + Send + 'static,
    ) {
        let _ = self.reader.enqueue(reader::Message::ServePrepared {
            span: Span::current(),
            read: read.boxed(),
            response,
        });
    }

    /// Select at most one candidate in each store. A cache prefix match need not be
    /// the full key, so the finalized archive can still supply the answer.
    fn prepare_block_read(
        &self,
        commitment: V::Commitment,
    ) -> Lookup<impl Future<Output = Result<Option<V::Block>, Interrupted>> + Send + 'static> {
        // If the store needs a live lookup, skip the cache scan here. The live lookup
        // searches the cache first.
        let digest = V::commitment_to_inner(commitment);
        let finalized = self.finalized_blocks.prepare_read_by_digest(digest);
        if matches!(finalized, Lookup::Fallback) {
            return Lookup::Fallback;
        }
        let cached = self.cache.prepare_block_read(digest);
        match (&cached, &finalized) {
            (Lookup::Missing, Lookup::Missing) => return Lookup::Missing,
            (Lookup::Fallback, _) => return Lookup::Fallback,
            _ => {}
        }

        // A peer can request the right digest with a different coding commitment.
        Lookup::Read(async move {
            let restore = |stored| {
                let block = V::restore(stored, digest);
                (V::commitment(&block) == commitment).then_some(block)
            };
            if let Lookup::Read(read) = cached
                && let Some(block) = reader::prepared(read.await)?.and_then(restore)
            {
                return Ok(Some(block));
            }
            if let Lookup::Read(read) = finalized {
                return Ok(reader::prepared(read.await)?.and_then(restore));
            }
            Ok(None)
        })
    }

    /// Cancels the [`Annotation::Subscription`] requests for `commitments` once their owners
    /// are answered or gone.
    ///
    /// Fetching callers and speculative demand never own the same commitment, because an acquire
    /// takes over speculative demand and a prefetch lease skips commitments a caller is fetching.
    /// Canceling one owner's request therefore never strands the other.
    fn cancel_subscription_requests(
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
        mut commitments: Vec<V::Commitment>,
    ) {
        if commitments.is_empty() {
            return;
        }
        commitments.sort_unstable();
        resolver.retain(move |key, retention| {
            *retention != Annotation::Subscription
                || !matches!(key, Key::Block(commitment) if commitments.binary_search(commitment).is_ok())
        });
    }

    /// A stored digest or the last owner leaving makes a speculative fetch unnecessary.
    /// A different encoding can suppress speculation. Direct reads still match the full
    /// commitment.
    async fn skip_prefetch(&self, commitment: V::Commitment) -> Result<bool, Interrupted> {
        let digest = V::commitment_to_inner(commitment);
        Ok(self.cache.has_block(digest).await?
            || !self.prefetch.wanted(&commitment)
            || self
                .finalized_blocks
                .has(&digest)
                .await
                .map_err(|err| durability::storage_error("failed to check finalized block", err))?
            || !self.prefetch.wanted(&commitment))
    }

    /// Starts speculative fetches for queued demand while capacity allows.
    async fn dispatch_prefetch<Buf: Buffer<V>>(
        mut self: Box<Self>,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        // Bound the dispatches of one turn, so queued demand cannot starve other events.
        for _ in 0..self.max_repair.get() {
            let Some(commitment) = self.prefetch.next() else {
                break;
            };

            // A buffer hit serves local callers but keeps its slot, because
            // the buffer can evict the body before the range consumes it.
            if self.skip_prefetch(commitment).await? {
                self.prefetch.retire(commitment);
            } else if let Some(block) = buffer.find_by_commitment(commitment).await {
                self.satisfy_demand(&block, false);
                (self, _) = self
                    .apply_pending_floor(block, buffer, application, resolver)
                    .await?;
            } else if self.prefetch.wanted(&commitment) {
                resolver.fetch(Request::subscription(commitment));
            } else {
                // The last lease closed during the lookups. Reap closed leases
                // before starting work for the rest of this batch.
                self.prefetch.retire(commitment);
                break;
            }
        }
        Ok(self)
    }

    /// Answers a local caller with the block for `commitment` or registers it until delivery.
    ///
    /// A caller with `fetch` set owns the peer request for the commitment.
    #[allow(clippy::too_many_arguments)]
    fn handle_acquire<Buf: Buffer<V>>(
        &mut self,
        span: Span,
        commitment: V::Commitment,
        fetch: bool,
        block: Option<V::Block>,
        response: oneshot::Sender<V::Block>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
        waiters: &mut AbortablePool<'_, Result<V::Block, V::Commitment>>,
        buffer: &mut Buf,
    ) {
        // A locally available block answers at once. A certified block's digest binds its parent
        // commitment, so certification extends to the parent. The block also answers earlier
        // callers. A fetching caller retires the speculative demand, and any other caller leaves
        // the body in the slot that demand reserved. A subscription request still outstanding
        // for the block is canceled.
        if let Some(block) = block {
            if self.certified.contains(block.height(), &commitment)
                && let Some(parent) = block.height().previous()
            {
                self.certified.insert(parent, V::parent_commitment(&block));
            }
            if self.satisfy_demand(&block, fetch) {
                Self::cancel_subscription_requests(resolver, vec![commitment]);
            }
            response.send_lossy(block);
            return;
        }

        // The caller can leave while storage or the buffer is answering.
        if response.is_closed() {
            return;
        }

        // A fetching caller retires speculative demand and takes over the request that an active
        // speculative fetch already issued. A caller that waits without fetching leaves
        // speculative demand and any existing request to their owners.
        if fetch {
            let active = self.prefetch.retire(commitment);
            if !active && !self.block_subscriptions.fetching(&commitment) {
                resolver.fetch(Request::subscription(commitment));
            }
        }
        self.block_subscriptions
            .insert(span, commitment, fetch, response, waiters, buffer);
    }

    /// Release height lookups and report the durable floor when no request remains.
    fn finish_floors(&mut self, request_count: u64) {
        let _ = self
            .reader
            .enqueue(reader::Message::FloorsFinished { request_count });

        // Discarding an older request leaves the newer anchor unresolved.
        if !self.floor.blocks_progress() {
            for waiter in self.floor_waiters.drain(..) {
                waiter.send_lossy(self.floor.snapshot());
            }
        }
    }

    /// Install a verified floor or discard one that durable progress supersedes. A floor whose
    /// position is still unknown keeps its request count until resolved or superseded.
    async fn install_floor<Buf, R>(
        mut self: Box<Self>,
        finalization: Finalization<P::Verifier, V::Commitment>,
        request_count: u64,
        resolver: &mut R,
        buffer: &mut Buf,
        waiters: &mut AbortablePool<'_, Result<V::Block, V::Commitment>>,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted>
    where
        Buf: Buffer<V, Name = N>,
        R: Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    {
        let round = finalization.round();
        if self.floor.cutoff().covers(round) {
            warn!(
                %round,
                floor = %self.floor.cutoff(),
                "floor not updated, covered by existing round floor"
            );
            self.finish_floors(request_count);
            return Ok(self);
        }

        let Some(scoped) = self.provider.scoped(finalization.epoch()) else {
            panic!("floor finalization epoch unavailable");
        };
        assert!(
            finalization.verify(self.context.as_mut(), &scoped, &self.strategy),
            "floor finalization must verify"
        );

        // Keep the floor unchanged until its finalization is durable.
        let commitment = finalization.proposal.payload;
        let digest = V::commitment_to_inner(commitment);
        let sync;
        (self.cache, sync) = self
            .cache
            .start_finalization(round, digest, &finalization)
            .await?;
        observe(Some(round), (sync, "finalization"), None).await?;

        // Discard this request. The pending floor still routes height lookups to the actor.
        if let Some(pending) = self.floor.pending()
            && pending.round() >= round
        {
            self.finish_floors(request_count);
            return Ok(self);
        }

        // A local anchor replaces any older pending floor and installs through ingest.
        if let Some(block) = self.find_block_by_commitment(buffer, commitment).await? {
            self.floor.set_pending(finalization, request_count, None);
            let anchored;
            (self, anchored) = self.ingest(block, buffer, application, resolver).await?;
            assert!(anchored, "failed to ingest pending floor anchor");
            return Ok(self);
        }

        // A missing block may already be processed. Keep outstanding acks in that case.
        self = self
            .try_cover_missing_floor(round, buffer, application, resolver)
            .await?;
        if self.floor.cutoff().covers(round) {
            self.finish_floors(request_count);
            return Ok(self);
        }

        // The pending floor owns the next application sync point. Drop any
        // in-flight acks before they can advance the processed height past it.
        self.pending_acks.clear();

        // The pending floor holds the waiter, which is released when the floor is
        // replaced, applied, or superseded. Reporting a closed subscription would end
        // the callers that only wait for the anchor, so the waiter stays pending
        // instead. The fetch below is issued either way.
        let aborter = buffer
            .subscribe_by_commitment(commitment)
            .map(|rx| waiters.push(rx.or_else(|_| future::pending())));
        self.floor.set_pending(finalization, request_count, aborter);

        debug!(?round, ?commitment, "starting fetch for floor block");
        self.floor
            .fetch_if_permitted(resolver, Request::finalized_by_round(commitment, round));
        Ok(self)
    }

    /// Covers a verified floor whose commitment is absent from the finalized blocks.
    ///
    /// An earlier round cannot name a higher block. If every block from the next
    /// delivery through a later finalization is stored, the missing floor must be
    /// at or below the processed height. A gap could hide a future anchor.
    ///
    /// ```text
    ///   processed | stored blocks
    ///      10     | 11   12   13
    ///                         ^ later finalization
    /// ```
    async fn try_cover_missing_floor<Buf: Buffer<V>>(
        self: Box<Self>,
        round: Round,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        let Some(height) = self.contiguous_finalization() else {
            return Ok(self);
        };
        let proof = self
            .get_finalization_by_height(height)
            .await?
            .expect("stored range must contain the finalization");
        if round >= proof.round() {
            return Ok(self);
        }

        // Only the requested round is covered. The stored blocks still need delivery.
        let processed = self.floor.processed_height();
        self.witness_round(processed, round, buffer, application, resolver)
            .await?
            .sync_stream()
            .await
    }

    /// Return the sync covering this block and the name of its archive.
    async fn persist_notarized(
        mut self: Box<Self>,
        round: Round,
        block: &V::Block,
    ) -> Result<(Box<Self>, (Handle<()>, &'static str)), Interrupted> {
        // A view can have competing candidates. A matching digest at an earlier view
        // can also be pruned while this round still needs the block.
        let digest = block.digest();
        let sync;
        if self.cache.has_verified(round, V::commitment(block)).await? {
            debug!(?round, "notarized block covered by verified write");
            (self.cache, sync) = self.cache.start_sync_verified(round).await?;
            return Ok((self, (sync, "verified")));
        }

        // Only one payload can be notarized at a round. A duplicate put covers the
        // original write, and a round below the retention floor needs no write.
        (self.cache, sync) = self.cache.put_notarized(round, digest, block).await?;
        Ok((self, (sync, "notarized")))
    }

    /// Ingests `block` and persists it as a verify-stage candidate for `round`,
    /// delivering the write's durable-sync handle through `ack`.
    ///
    /// If the round has already been pruned by tip advancement, `put_verified`
    /// is a no-op because the round is below the retention floor (and no longer
    /// is required by consensus to make progress). A duplicate delivery is also
    /// a no-op, with the handle still covering the original write's durability.
    async fn persist_verified<Buf: Buffer<V>>(
        mut self: Box<Self>,
        round: Round,
        block: V::Block,
        ack: oneshot::Sender<Handle<()>>,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        (self, _) = self
            .ingest(block.clone(), buffer, application, resolver)
            .await?;
        let digest = block.digest();
        let handle;
        (self.cache, handle) = self.cache.put_verified(round, digest, &block).await?;
        ack.send_lossy(handle);
        self.release_stored_prefetch(V::commitment(&block)).await?;
        Ok(self)
    }

    /// Releases a completed speculative body only when storage can serve its full commitment.
    async fn release_stored_prefetch(
        &mut self,
        commitment: V::Commitment,
    ) -> Result<(), Interrupted> {
        // The write can outlive every lease. The actor reaps closed leases
        // before its next batch, so a vacated slot needs no storage lookup.
        if self.prefetch.get_ready(&commitment).is_none() || !self.prefetch.wanted(&commitment) {
            return Ok(());
        }

        // The index proves exact availability only when the digest is the
        // commitment. A coded body can have several encodings before a verdict.
        let release = if V::DIGEST_IS_COMMITMENT {
            self.skip_prefetch(commitment).await?
        } else {
            self.find_block_in_storage_by_commitment(commitment)
                .await?
                .is_some()
        };
        if release {
            self.prefetch.retire(commitment);
        }
        Ok(())
    }

    /// Hands a validated block to its direct callers and speculative demand.
    ///
    /// With `retire` set, the speculative demand ends, because storage serves the block or a
    /// fetching caller takes it. Otherwise the body fills the slot that speculative demand
    /// reserved, and demand without a slot ends.
    ///
    /// Returns true when a resolver request for the block may still be outstanding, because a
    /// fetching caller was waiting or speculative demand was still fetching it. Queued and
    /// completed speculative demand own no request.
    fn satisfy_demand(&mut self, block: &V::Block, retire: bool) -> bool {
        let commitment = V::commitment(block);
        let fetching = self.block_subscriptions.fetching(&commitment);
        self.block_subscriptions.notify(block);
        let active = if retire {
            self.prefetch.retire(commitment)
        } else {
            self.prefetch.complete(block)
        };
        fetching || active
    }

    /// Notifies subscribers of a validated block and applies any pending floor transition.
    ///
    /// Cancels the block's [`Annotation::Subscription`] requests when a fetching caller or an
    /// active speculative fetch was waiting for it.
    ///
    /// Subscribers can receive a block before it is durable. [`Self::try_dispatch_blocks`] delivers
    /// blocks in height order after their finalized writes are durable.
    ///
    /// The flag indicates whether the block matched the pending floor.
    async fn ingest<Buf: Buffer<V>>(
        mut self: Box<Self>,
        block: V::Block,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<(Box<Self>, bool), Interrupted> {
        if self.satisfy_demand(&block, false) {
            Self::cancel_subscription_requests(resolver, vec![V::commitment(&block)]);
        }
        self.apply_pending_floor(block, buffer, application, resolver)
            .await
    }

    /// A local lookup can find the anchor without a buffer notification or peer delivery.
    async fn apply_pending_floor<Buf: Buffer<V>>(
        mut self: Box<Self>,
        block: V::Block,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<(Box<Self>, bool), Interrupted> {
        let Some((finalization, request_count)) = self.floor.take_matching(V::commitment(&block))
        else {
            return Ok((self, false));
        };

        // Keep height lookups on the actor through the floor transition, including any pruning.
        self = self
            .apply_floor(finalization, block, buffer, application, resolver)
            .await?;
        self.finish_floors(request_count);
        Ok((self, true))
    }

    /// Applies the floor transition that `finalization` announces using its anchor block.
    async fn apply_floor<Buf: Buffer<V>>(
        mut self: Box<Self>,
        finalization: Finalization<P::Verifier, V::Commitment>,
        block: V::Block,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        // Floor anchors can bypass the local proposal-verification path. Check
        // the parent relationship before using a non-genesis anchor for walkback.
        let height = block.height();
        if height > Height::zero() {
            let parent_commitment = V::parent_commitment(&block);
            assert!(
                block.parent() == V::commitment_to_inner(parent_commitment),
                "floor block parent commitment mismatch"
            );
        }

        // This anchor cannot move the application sync point, but its finalization round can still
        // prune round-bound resolver work. Keep pending acks intact because processed_height is
        // unchanged. The raised round floor is synced so a restart with the same configured floor
        // treats it as superseded, even after its anchor block is pruned and its epoch retired
        // from the provider.
        if height <= self.floor.processed_height() {
            warn!(
                %height,
                existing = %self.floor.processed_height(),
                "floor not updated, at or below existing"
            );
            self = self
                .witness_round(height, finalization.round(), buffer, application, resolver)
                .await?;
            self = self.sync_stream().await?;
            let repaired;
            (self, repaired) = self.try_repair_gaps(buffer, resolver, application).await?;
            if repaired {
                self = self.sync_finalized().await?;
            }
            return self.try_dispatch_blocks(application).await;
        }

        let digest = block.digest();
        let round = finalization.round();
        let stored: V::StoredBlock = block.clone().into();
        (self.finalized_blocks, self.finalizations_by_height) = try_join!(
            self.finalized_blocks
                .put(digest, &stored)
                .map(|result| written(result, "floor block")),
            self.finalizations_by_height
                .put(height, digest, &finalization)
                .map(|result| written(result, "floor finalization")),
        )?;
        self = self.sync_finalized().await?;
        // The durable anchor retires its speculative demand and answers waiters at its height.
        self.prefetch.retire(V::commitment(&block));
        self.finalized_subscriptions.notify(&block);
        self.advance_tip(round, height, digest, application);

        // The anchor is durable, but the application still needs to process it.
        // Record the previous height so dispatch resumes at the anchor itself.
        let dispatch_floor = height
            .previous()
            .expect("floor anchor above processed height must have predecessor");
        let processed = Self::processed(&self.finalized_blocks, dispatch_floor);
        self.update_processed(processed, resolver);

        // Release staged blocks skipped by the floor transition
        self.staged.retain(height);

        // Raise the round floor through the anchor's round and every epoch that ends at or below
        // the anchor, and persist it with the dispatch floor before pruning finalized data.
        self = self
            .witness_round(dispatch_floor, round, buffer, application, resolver)
            .await?
            .cover_closed_epoch(height, buffer, application, resolver)
            .await?;
        self = self.sync_stream().await?;

        // Drop all pending acknowledgement waiters so any in-flight application
        // acks for blocks below the new floor cannot rewrite the processed floor.
        self.pending_acks.clear();

        // Keep the processed block so the application can restart from it.
        self = self.prune_after_floor(dispatch_floor).await?;

        // Heights below the anchor are skipped and may never be stored, so their waiters are
        // dropped.
        self.finalized_subscriptions.prune(height);

        // Resume gap repair and dispatch above the new floor.
        let repaired;
        (self, repaired) = self.try_repair_gaps(buffer, resolver, application).await?;
        if repaired {
            self = self.sync_finalized().await?;
        }
        self.try_dispatch_blocks(application).await
    }

    /// Admits a resolver delivery.
    ///
    /// A finalized-height response is checked against the request and queued for batch
    /// certificate verification. An exact body is decoded and handed to its waiters, and it is
    /// stored only when local evidence backs its commitment.
    async fn handle_deliver<Buf: Buffer<V>>(
        mut self: Box<Self>,
        message: ResolverDelivery<V>,
        delivers: &mut Vec<PendingVerification<P::Verifier, V>>,
        syncs: &mut SyncPool,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        let ResolverDelivery {
            delivery,
            mut value,
            response,
        } = message;
        match delivery.key {
            Key::Block(commitment) => {
                // Finality evidence (a cached finalization or a request issued from finality
                // evidence) or certification evidence for the commitment lets decoding trust it.
                // Without such evidence, decoding recomputes the commitment.
                let digest = V::commitment_to_inner(commitment);
                let finalization = self
                    .cache
                    .get_finalization_for(digest)
                    .await?
                    .filter(|certificate| certificate.proposal.payload == commitment);
                let finalized = delivery
                    .subscribers
                    .iter()
                    .any(|(annotation, _)| annotation.finalized());
                let certified = self.certified.contains_commitment(&commitment);
                let expected = if finalization.is_some() || finalized || certified {
                    ExpectedCommitment::Trusted(commitment)
                } else {
                    ExpectedCommitment::Untrusted(commitment)
                };
                let Ok(block) =
                    V::decode_block(value, &self.block_codec_config, expected, &self.strategy)
                        .await
                else {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                };

                // A certified block's digest binds its parent commitment, so certification extends
                // to the parent.
                let height = block.height();
                if certified && let Some(parent) = height.previous() {
                    self.certified.insert(parent, V::parent_commitment(&block));
                }

                // Send the verdict before the handoff. The handoff cancels the block's subscription
                // request when a fetching caller or an active speculative fetch was waiting for it,
                // and the resolver keeps the source feedback of a canceled delivery only if its
                // verdict was already sent. A block that anchors the pending floor transition is
                // consumed by that transition and is not stored as an ordinary delivery.
                response.send_lossy(Outcome::Resolved(Resolution::Complete));
                let anchored;
                (self, anchored) = self
                    .ingest(block.clone(), buffer, application, resolver)
                    .await?;
                if anchored {
                    return Ok(self);
                }

                // Witness the round and sync the round floor before archiving the block.
                if let Some(certificate) = &finalization {
                    self = self
                        .witness_round(height, certificate.round(), buffer, application, resolver)
                        .await?;
                    self = self.sync_stream().await?;
                }

                // Store the block under the strongest local evidence for its commitment: finality
                // (a cached finalization, a request issued from finality evidence, or the
                // finalized archives), certification above the processed height, or a held
                // notarization that names it. Otherwise it is not stored.
                if finalization.is_some()
                    || finalized
                    || self.finalized_commitment(height).await? == Some(commitment)
                {
                    (self, _) = self
                        .store_finalization(height, &block, finalization, application, resolver)
                        .await?;
                } else if certified
                    && height > self.floor.processed_height()
                    && let Some(bounds) = self.epocher.containing(height)
                {
                    let sync;
                    (self.cache, sync) = self
                        .cache
                        .put_certified(bounds.epoch(), height, digest, &block)
                        .await?;
                    if let Some(sync) = sync {
                        // Certified data is pruned only up to the processed height.
                        // A fresh write above it stores this exact encoding.
                        observe(None, (sync, "certified block"), None).await?;
                        self.prefetch.retire(commitment);
                    } else {
                        // A skipped write can mean a closed epoch or another encoding.
                        self.release_stored_prefetch(commitment).await?;
                    }
                } else if let Some(notarization) = self
                    .cache
                    .get_notarization_for(digest)
                    .await?
                    .filter(|notarization| notarization.proposal.payload == commitment)
                {
                    // The sync covers a matching verified write or the new notarized write.
                    let round = notarization.round();
                    let receipt;
                    (self, receipt) = self.persist_notarized(round, &block).await?;
                    syncs.push(
                        observe(Some(round), receipt, None)
                            .map_ok(|()| None)
                            .boxed(),
                    );
                    self.release_stored_prefetch(commitment).await?;
                }
            }
            Key::Finalized { height } => {
                // Without an epoch for the height or a scope for that epoch, the response cannot
                // be validated, so the key is retired without crediting or blaming its source.
                let Some((epoch, scoped)) = self.scoped_for_height(height) else {
                    debug!(
                        %height,
                        floor = %self.floor.processed_height(),
                        "ignoring stale delivery"
                    );
                    response.send_lossy(Outcome::Ignored);
                    return Ok(self);
                };
                let certificate_codec_config = scoped.certificate_codec_config();

                let Ok(finalization) =
                    Finalization::read_cfg(&mut value, &certificate_codec_config)
                else {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                };

                // We decoded the certificate with the codec config for the height's epoch, so the
                // finalization must claim that same epoch. A mismatch means the bytes were bounded
                // against the wrong participant set, so reject before verification.
                if finalization.epoch() != epoch {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                }

                // Decode the block carried with the finalization. Below, it is checked against
                // the requested height and the finalization payload.
                let Ok(block) =
                    V::ApplicationBlock::decode_cfg(&mut value, &self.block_codec_config)
                else {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                };

                // Once the certificate verifies, the finalization authenticates the application
                // block, so only the height and digest are checked here. The working block is then
                // rebuilt from the finalized commitment.
                let commitment = finalization.proposal.payload;
                if block.height() != height {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                }
                let block = Digested::compute(block, &self.strategy).await;
                if block.digest() != V::commitment_to_inner(commitment) {
                    response.send_lossy(Outcome::Invalid);
                    return Ok(self);
                }
                delivers.push(PendingVerification {
                    scoped,
                    finalization,
                    block,
                    response,
                });
            }
            Key::Notarized { .. } => {
                // Marshal requests only finalized heights and exact bodies, so it needs nothing
                // from this response and does not judge its source.
                response.send_lossy(Outcome::Ignored);
            }
        }
        Ok(self)
    }

    /// Batch verify pending certificates and process valid items.
    #[tracing::instrument(name = "marshal.actor.verify_delivered", level = "info", skip_all, fields(count = delivers.len().traced()))]
    async fn verify_delivered<Buf: Buffer<V>>(
        mut self: Box<Self>,
        mut delivers: Vec<PendingVerification<P::Verifier, V>>,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        delivers.retain(|item| !item.response.is_closed());
        if delivers.is_empty() {
            return Ok(self);
        }

        // Group indices by epoch.
        let mut by_epoch: BTreeMap<Epoch, Vec<usize>> = BTreeMap::new();
        for (i, item) in delivers.iter().enumerate() {
            by_epoch
                .entry(item.finalization.epoch())
                .or_default()
                .push(i);
        }

        // Verify each epoch group under the scope captured at admission, so a
        // provider that has since retired the epoch cannot fail the delivery.
        // The job owns the deliveries and hands them back with the results.
        let mut verified = vec![false; delivers.len()];
        for (epoch, indices) in by_epoch {
            let strategy = self
                .certificate_strategies
                .entry(epoch)
                .or_insert_with(|| self.strategy.fork());
            let mut rng = StdRng::from_rng(self.context.as_mut());
            let outcome = strategy
                .try_spawn(indices.len(), move |strategy| {
                    let group: Vec<_> = indices
                        .iter()
                        .map(|&i| {
                            let proof = &delivers[i].finalization;
                            (
                                Subject::Finalize {
                                    proposal: &proof.proposal,
                                },
                                &proof.certificate,
                            )
                        })
                        .collect();
                    let scoped = &delivers[indices[0]].scoped;
                    let results = verify_certificates(&mut rng, scoped, &group, &strategy);
                    let valid = results.iter().all(|valid| *valid);
                    for (index, result) in indices.into_iter().zip(results) {
                        verified[index] = result;
                    }
                    if valid {
                        Ok((delivers, verified))
                    } else {
                        Err((delivers, verified))
                    }
                })
                .await;
            (delivers, verified) = outcome.unwrap_or_else(|failed| failed);
        }

        // Process each verified item, rejecting unverified ones.
        for (index, item) in delivers.into_iter().enumerate() {
            let PendingVerification {
                finalization,
                block,
                response,
                ..
            } = item;
            if !verified[index] {
                response.send_lossy(Outcome::Invalid);
                continue;
            }
            response.send_lossy(Outcome::Resolved(Resolution::Complete));
            let block = V::from_application_block(block, finalization.proposal.payload);
            let round = finalization.round();
            let height = block.height();
            debug!(?round, %height, "received finalization");

            // If this block anchors the pending floor, `ingest` handles it, so skip ordinary
            // processing.
            let anchored;
            (self, anchored) = self
                .ingest(block.clone(), buffer, application, resolver)
                .await?;
            if anchored {
                continue;
            }

            // Witness the round and sync the round floor before archiving the block.
            self = self
                .witness_round(height, round, buffer, application, resolver)
                .await?;
            self = self.sync_stream().await?;
            (self, _) = self
                .store_finalization(height, &block, Some(finalization), application, resolver)
                .await?;
        }
        Ok(self)
    }

    /// Returns the epoch containing `height` and the scope that verifies its certificates.
    fn scoped_for_height(&self, height: Height) -> Option<(Epoch, Scoped<P::Verifier>)> {
        let epoch = self.epocher.containing(height)?.epoch();
        let scoped = self.provider.scoped(epoch)?;
        Some((epoch, scoped))
    }

    /// Returns the commitment finalized at `height` from its finalization or the parent link of the
    /// stored block above it.
    async fn finalized_commitment(
        &self,
        height: Height,
    ) -> Result<Option<V::Commitment>, Interrupted> {
        if let Some(finalization) = self.get_finalization_by_height(height).await? {
            return Ok(Some(finalization.proposal.payload));
        }
        let Some(next) = height.get().checked_add(1).map(Height::new) else {
            return Ok(None);
        };
        Ok(self
            .get_finalized_block(next)
            .await?
            .map(|stored| V::stored_parent_commitment(&stored)))
    }

    /// Attempt to dispatch the next finalized block to the application if ready.
    ///
    /// Dispatch finalized blocks to the application until the pipeline is full
    /// or no more blocks are available.
    ///
    /// This does NOT advance the processed floor height or sync metadata. It only
    /// sends blocks to the application and enqueues pending acks. Metadata is
    /// updated later, in a subsequent `select_loop!` iteration, when the ack
    /// handler updates the processed height.
    ///
    /// Blocks are dispatched only once durable. Every buffered
    /// finalized-archive write freezes dispatch at or above its height until
    /// a sync covering it completes (see [`DispatchGate`]). Dispatch is
    /// re-attempted by the pool-completion arm for pooled syncs and by the
    /// caller itself after a blocking sync. Callers that buffer writes must
    /// still start a sync that covers them, so the freeze is released. The
    /// last step of a mailbox pass starts it for the writes of the pass. Every
    /// other handler starts it before yielding to the `select_loop!`.
    ///
    /// Dispatch also waits until a finalization at the block's height or
    /// above is durable. Dispatch stops at the highest stored finalization,
    /// and when [`Self::store_finalization`] stores a higher one, it freezes
    /// dispatch above the previous one until a sync covers the write. At
    /// startup, [`Self::restore_finalization`] can store a cached
    /// finalization for a block left above every stored finalization.
    ///
    /// ```text
    ///                         H-1     H     H+1    H+2
    ///                       +------+------+------+------+
    ///  store::Blocks        |  B   |  B   |  B   |  w   |  w buffered write, not yet durable
    ///                       +------+------+------+------+
    ///  store::Certificates  |  f   |      |      |  w   |
    ///                       +------+------+------+------+
    ///                          ^                    ^
    ///                         tip                new tip
    ///  held                        |<------------------>|  until a sync covers both writes
    /// ```
    ///
    /// Acks are processed in FIFO order so the processed floor height always
    /// advances sequentially.
    ///
    /// # Crash safety
    ///
    /// A block is dispatched only after every finalized-archive write already
    /// made for it is durable, and the ack handler advances the processed floor
    /// height only after dispatch. With a blocking sync:
    ///
    /// ```text
    /// Iteration N (caller):
    ///   store_finalization   ->  Archive::put (buffered)
    ///   sync_finalized       ->  archive durable
    ///   try_dispatch_blocks  ->  sends durable blocks to app, enqueues pending acks
    ///
    /// Iteration M (ack handler, M > N):
    ///   ack handler       ->  update_processed         ->  metadata buffered
    ///   stream.sync       ->  metadata durable
    /// ```
    ///
    /// If marshal writes a finalization after dispatching its block, that write
    /// may still be in flight when the ack handler advances the processed floor
    /// height.
    async fn try_dispatch_blocks(
        mut self: Box<Self>,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted> {
        // Dispatch resumes after the floor anchor is durably stored.
        if self.floor.blocks_progress() {
            return Ok(self);
        }

        // Durability barrier: buffered writes are readable from the archives
        // before they are durable. Never dispatch at or above the lowest
        // write not yet covered by a completed sync.
        let barrier = self.dispatch_gate.barrier();
        while self.pending_acks.has_capacity() {
            let next_height = self
                .pending_acks
                .next_dispatch_height(self.stream.next_height());
            if barrier.is_some_and(|lowest| next_height >= lowest) {
                return Ok(self);
            }

            // Finalization barrier: never dispatch above the highest stored
            // finalization, so the processed height cannot pass it.
            if next_height > self.tip {
                return Ok(self);
            }

            // Prefer the staged block and fall back to the archive
            let block = match self.staged.remove(next_height) {
                Some(block) => block,
                None => match self.get_finalized_block(next_height).await? {
                    Some(stored) => V::restore_across(stored, &self.strategy).await,
                    None => return Ok(self),
                },
            };
            let height = block.height();
            assert_eq!(height, next_height, "finalized block height mismatch");

            let (ack, ack_waiter) = A::handle();
            application.report(Update::Block(V::into_shared(block), ack));
            self.pending_acks.enqueue(PendingAck {
                height,
                receiver: ack_waiter,
            });
            self.staged.retain(height.next());
        }
        Ok(self)
    }

    /// Release only the batches covered by this pair of archive receipts.
    async fn release_finalized(
        mut self: Box<Self>,
        seq: u64,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted> {
        self.dispatch_gate.release(seq);
        self.try_dispatch_blocks(application).await
    }

    /// Drive earlier receipts without admitting another message or advancing the tip.
    ///
    /// ```text
    /// archives 1   [----- sync -----] -> deliver 1
    /// cache 2           [----------- sync -----------] -> store 2
    /// ```
    async fn wait_for_finalizations(
        mut self: Box<Self>,
        mut cached: impl Future<Output = Result<Vec<()>, Interrupted>> + Send + Unpin,
        syncs: &mut SyncPool,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted> {
        loop {
            select! {
                Some(result) = syncs.next() => {
                    if let Some(seq) = result? {
                        self = self.release_finalized(seq, application).await?;
                    }
                },
                result = &mut cached => return result.map(|_| self),
            }
        }
    }

    /// Wait for both archives before advancing the processed floor or releasing delivery.
    ///
    /// This covers every write buffered so far, including those of earlier messages in the mailbox
    /// pass. Use [`Self::start_finalized_sync`] when the handler can continue before durability.
    /// Reads already admitted by the reader task can finish during either sync.
    #[tracing::instrument(name = "marshal.actor.sync_finalized", level = "info", skip_all)]
    async fn sync_finalized(self: Box<Self>) -> Result<Box<Self>, Interrupted> {
        // A worker can close its completion channel while the actor is still
        // running. No caller can advance the floor or dispatch in that case.
        let (mut actor, completion) = self.flush_finalized(None).await?;
        completion.await?;

        // Both archives cover every write accepted before this sync.
        actor.dispatch_gate.clear();
        Ok(actor)
    }

    /// Repair gaps, start a pooled sync of both archives and check whether the
    /// writes settle a pending floor. An empty batch needs no sync or floor check.
    ///
    /// The pooled entry returns its sequence number once every write
    /// accepted before this call is durable. The sync adopts every deferred
    /// write (see [`DispatchGate::adopt`]), and until the pool-completion arm
    /// observes the completion, [`Self::try_dispatch_blocks`] will not
    /// dispatch at or above the lowest height a pending batch wrote. This
    /// preserves the durability barrier described there without blocking the
    /// mailbox on a sync like [`Self::sync_finalized`].
    ///
    /// Call this before yielding back to the `select_loop!` after a write. Only the
    /// writes of a mailbox pass may wait, until its last step. `round` only labels
    /// the sync in diagnostics.
    #[tracing::instrument(name = "marshal.actor.start_finalized_sync", level = "info", skip_all)]
    async fn start_finalized_sync<Buf: Buffer<V>>(
        mut self: Box<Self>,
        round: Round,
        syncs: &mut SyncPool,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        // Include any repairs in this batch. A pending floor prevents repair.
        (self, _) = self.try_repair_gaps(buffer, resolver, application).await?;
        if !self.dispatch_gate.has_unsynced() {
            return Ok(self);
        }
        let actor = self.flush_deferred(round, syncs).await?;

        // Every incoming block went through ingest, so a pending commitment is
        // still absent. A new block or certificate can complete the proof without
        // supplying the anchor. The dispatch gate still protects these writes.
        let Some(pending) = actor.floor.pending() else {
            return Ok(actor);
        };
        let round = pending.round();
        actor
            .try_cover_missing_floor(round, buffer, application, resolver)
            .await
    }

    /// Starts a pooled sync of both archives for the writes no sync covers yet, if there are any.
    /// Repairs nothing, for writes whose handlers already did.
    async fn flush_deferred(
        mut self: Box<Self>,
        round: Round,
        syncs: &mut SyncPool,
    ) -> Result<Box<Self>, Interrupted> {
        let Some(seq) = self.dispatch_gate.adopt() else {
            return Ok(self);
        };

        // Release this sequence only when both stores cover its writes.
        let (actor, completion) = self.flush_finalized(Some(round)).await?;
        syncs.push(completion.map_ok(move |()| Some(seq)).boxed());
        Ok(actor)
    }

    /// Submit both syncs and return one completion for the writes they cover.
    async fn flush_finalized(
        mut self: Box<Self>,
        round: Option<Round>,
    ) -> Result<(Box<Self>, impl Future<Output = Result<(), Interrupted>>), Interrupted> {
        // A store can sync inline and report shutdown before returning a handle.
        let (blocks, finalizations);
        (
            (self.finalized_blocks, blocks),
            (self.finalizations_by_height, finalizations),
        ) = try_join!(
            self.finalized_blocks
                .start_sync()
                .map(|result| written(result, "finalized block sync")),
            self.finalizations_by_height
                .start_sync()
                .map(|result| written(result, "finalization sync")),
        )?;

        // Neither store alone proves the block is ready for delivery.
        let completion = observe(
            round,
            (blocks, "finalized blocks"),
            Some((finalizations, "finalizations")),
        );
        Ok((self, completion))
    }

    /// Store a certificate for a block that is already durable. A certificate-only
    /// flush cannot release the dispatch gate for outstanding block writes.
    async fn persist_finalization(
        mut self: Box<Self>,
        height: Height,
        digest: <V::Block as Digestible>::Digest,
        finalization: &Finalization<P::Verifier, V::Commitment>,
    ) -> Result<Box<Self>, Interrupted> {
        let result = self
            .finalizations_by_height
            .put(height, digest, finalization)
            .await;
        let sync;
        let archive = written(result, "finalization")?;
        (self.finalizations_by_height, sync) =
            written(archive.start_sync().await, "finalization sync")?;
        observe(Some(finalization.round()), (sync, "finalization"), None).await?;
        Ok(self)
    }

    /// Get a finalized block from the immutable archive in its stored form.
    async fn get_finalized_block(
        &self,
        height: Height,
    ) -> Result<Option<V::StoredBlock>, Interrupted> {
        self.finalized_blocks
            .get(ArchiveID::Index(height.get()))
            .await
            .map_err(|err| durability::storage_error("failed to get block", err))
    }

    /// Check whether a finalized block exists in the archive at `height` without
    /// fetching it.
    fn has_finalized_block(&self, height: Height) -> bool {
        self.finalized_blocks.next_gap(height).0.is_some()
    }

    /// Check whether a finalization exists in the archive at `height` without
    /// fetching it. Stored ranges answer this from memory.
    fn has_finalization_by_height(&self, height: Height) -> bool {
        self.finalizations_by_height
            .ranges_from(height)
            .next()
            .is_some_and(|(start, _)| start <= height)
    }

    /// Get a finalization from the archive by height.
    async fn get_finalization_by_height(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<P::Verifier, V::Commitment>>, Interrupted> {
        self.finalizations_by_height
            .get(ArchiveID::Index(height.get()))
            .await
            .map_err(|err| durability::storage_error("failed to get finalization", err))
    }

    /// Finds the finalization for `height` in the height archive or the digest cache.
    async fn find_finalization(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<P::Verifier, V::Commitment>>, Interrupted> {
        if let Some(proof) = self.get_finalization_by_height(height).await? {
            return Ok(Some(proof));
        }

        // A crash can leave the block archived by height and its proof only in the digest cache.
        let Some(stored) = self.get_finalized_block(height).await? else {
            return Ok(None);
        };
        let block = V::restore_across(stored, &self.strategy).await;
        Ok(self
            .cache
            .get_finalization_for(block.digest())
            .await?
            .filter(|proof| proof.proposal.payload == V::commitment(&block)))
    }

    /// Returns the height and digest of the finalized block at `height`, from its finalization
    /// or its stored block.
    async fn get_info_by_height(
        &self,
        height: Height,
    ) -> Result<Option<(Height, <V::Block as Digestible>::Digest)>, Interrupted> {
        if let Some(finalization) = self.get_finalization_by_height(height).await? {
            return Ok(Some((
                height,
                V::commitment_to_inner(finalization.proposal.payload),
            )));
        }

        if let Some(stored) = self.get_finalized_block(height).await? {
            let block = V::restore_across(stored, &self.strategy).await;
            return Ok(Some((block.height(), block.digest())));
        }

        Ok(None)
    }

    /// Add a finalized block, and optionally a finalization, to the archive.
    ///
    /// After persisting the block, the caller must sync finalized archives
    /// before dispatching the next contiguous block to the application. The
    /// buffered archive writes from this method are not a sufficient durability
    /// guarantee for downstream application state transitions on their own.
    ///
    /// Writes for a block above the processed height are buffered and not synced. A sync must cover
    /// them, so that the dispatch gate is released once they are durable. In a mailbox pass the
    /// last step starts it. Any other caller must call [sync_finalized](Self::sync_finalized)
    /// (blocking) or [start_finalized_sync](Self::start_finalized_sync) (pooled) before yielding to
    /// the `select_loop!`. See [`Self::try_dispatch_blocks`] for the crash safety invariant.
    ///
    /// A block at or below the processed height is not stored or dispatched. When a finalization
    /// is supplied and the block archive holds that block without one, the finalization is stored
    /// and synced if the certificate archive still accepts writes at that height. A finalization
    /// for a block the block archive lacks is dropped, because that block was pruned or sits
    /// below a state-sync floor.
    ///
    /// Walkback repair stores a block without its finalization when the cache lacks one, and an
    /// unclean shutdown during the concurrent sync of both archives can leave a block durable
    /// without its finalization. The application can process such a block once a finalization
    /// above it is durable, before its own finalization is reported.
    ///
    /// Returns whether the block is above the processed height.
    async fn store_finalization(
        mut self: Box<Self>,
        height: Height,
        block: &V::Block,
        finalization: Option<Finalization<P::Verifier, V::Commitment>>,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<(Box<Self>, bool), Interrupted> {
        let digest = block.digest();
        if height <= self.floor.processed_height() {
            // Both existence checks read archive indices rather than stored values, so a
            // finalization replayed after restart or reported again adds no archive read here.
            let kept = if let Some(finalization) = finalization
                && self.has_finalized_block(height)
                && !self.has_finalization_by_height(height)
            {
                Some(finalization)
            } else {
                None
            };
            let Some(finalization) = kept else {
                debug!(
                    %height,
                    floor = %self.floor.processed_height(),
                    ?digest,
                    "dropping finalization at or below processed height floor"
                );
                return Ok((self, false));
            };

            // Every finalization at or below the processed height must be durable, because
            // [`Self::prune_finalized_archives`] keeps the newest one as the round-floor evidence
            // that restart reads. Syncing only the certificate archive leaves earlier deferred
            // writes in the dispatch gate, so the caller's sync still covers them and their
            // dispatch resumes when it completes.
            let round = finalization.round();
            self = self
                .persist_finalization(height, digest, &finalization)
                .await?;
            self.advance_tip(round, height, digest, application);
            debug!(%height, ?digest, "stored finalization for processed block");
            return Ok((self, false));
        }

        // Convert block to storage format
        let stored: V::StoredBlock = block.clone().into();
        let round = finalization.as_ref().map(|f| f.round());

        // In parallel, update the finalized blocks and finalizations archives
        let finalizations_by_height = self.finalizations_by_height;
        (self.finalized_blocks, self.finalizations_by_height) = try_join!(
            // Update the finalized blocks archive
            self.finalized_blocks
                .put(digest, &stored)
                .map(|result| written(result, "finalized block")),
            // Update the finalizations archive (if provided)
            async {
                let Some(finalization) = finalization else {
                    return Ok(finalizations_by_height);
                };
                let result = finalizations_by_height
                    .put(height, digest, &finalization)
                    .await;
                written(result, "finalization")
            }
        )?;

        // An archived block answers the callers waiting for its commitment and the waiters at
        // its height, and retires its speculative demand. Any request a fetching caller or an
        // active speculative fetch still holds for it is canceled.
        if self.satisfy_demand(block, true) {
            Self::cancel_subscription_requests(resolver, vec![V::commitment(block)]);
        }
        self.finalized_subscriptions.notify(block);

        // The writes above are buffered and readable before they are durable, so hold dispatch at
        // or above the block until a sync covers them. A finalization that raises the tip also
        // makes the stored blocks between the previous tip and its height eligible, so the hold
        // starts just above the previous tip.
        let lowest = match round {
            Some(_) if height > self.tip => self.tip.next(),
            _ => height,
        };
        self.dispatch_gate.defer(lowest);

        // The tip is the newest stored finalization, so a block repaired without its finalization
        // leaves it unchanged.
        if let Some(round) = round {
            self.advance_tip(round, height, digest, application);
        }
        Ok((self, true))
    }

    /// Records `height` as the finalized tip and reports it to the application when it is above
    /// the current tip.
    fn advance_tip(
        &mut self,
        round: Round,
        height: Height,
        digest: <V::Block as Digestible>::Digest,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) {
        if height <= self.tip {
            return;
        }
        application.report(Update::Tip(round, height, digest));
        self.tip = height;
        self.certified.retain(height.next());
        let _ = self.finalized_height.try_set(height.get());
    }

    /// Returns the height, commitment, and round of the highest finalization in
    /// `finalizations_by_height`.
    ///
    /// The `finalized_blocks` archive may lack the block this finalization names and may hold
    /// blocks above its height. The Durability section of the [module docs](crate::simplex::marshal)
    /// describes both states.
    async fn get_latest(&self) -> Result<Option<(Height, V::Commitment, Round)>, Interrupted> {
        let Some(height) = self.finalizations_by_height.last_index() else {
            return Ok(None);
        };
        let finalization = self
            .get_finalization_by_height(height)
            .await?
            .expect("finalization missing");
        Ok(Some((
            height,
            finalization.proposal.payload,
            finalization.round(),
        )))
    }

    /// Match the full commitment when a digest alone cannot identify the requested encoding.
    async fn find_block_in_storage(
        &self,
        digest: <V::Block as Digestible>::Digest,
        matches: impl Fn(&V::Block) -> bool,
    ) -> Result<Option<V::Block>, Interrupted> {
        if let Some(block) = self.cache.find_block_matching(digest, &matches).await? {
            return Ok(Some(block));
        }
        Ok(self
            .finalized_blocks
            .get(ArchiveID::Key(&digest))
            .await
            .map_err(|err| durability::storage_error("failed to get block", err))?
            .map(|stored| V::restore(stored, digest))
            .filter(matches))
    }

    async fn find_block_in_storage_by_commitment(
        &self,
        commitment: V::Commitment,
    ) -> Result<Option<V::Block>, Interrupted> {
        self.find_block_in_storage(V::commitment_to_inner(commitment), |block| {
            V::commitment(block) == commitment
        })
        .await
    }

    /// Looks for a block anywhere in local storage using only the digest.
    ///
    /// Prefetched bodies are keyed by commitment and are not searched.
    async fn find_block_by_digest<Buf: Buffer<V>>(
        &self,
        buffer: &Buf,
        digest: <V::Block as Digestible>::Digest,
    ) -> Result<Option<V::Block>, Interrupted> {
        if let Some(block) = buffer.find_by_digest(digest).await {
            return Ok(Some(block));
        }
        self.find_block_in_storage(digest, |_| true).await
    }

    /// Looks for the block with exactly `commitment` among prefetched bodies, the buffer, and
    /// storage.
    async fn find_block_by_commitment<Buf: Buffer<V>>(
        &self,
        buffer: &Buf,
        commitment: V::Commitment,
    ) -> Result<Option<V::Block>, Interrupted> {
        if let Some(block) = self.prefetch.get_ready(&commitment) {
            return Ok(Some(block.clone()));
        }
        if let Some(block) = buffer.find_by_commitment(commitment).await {
            return Ok(Some(block));
        }
        self.find_block_in_storage_by_commitment(commitment).await
    }

    /// Attempt to repair any identified gaps in the finalized blocks archive. Gaps are walked back
    /// from their ends, lowest first, through locally available blocks; the first block a walk
    /// cannot find is requested by commitment, which ends the walk for this pass. Up to
    /// `self.max_repair` of the lowest missing heights, possibly spanning several gaps, are
    /// requested by finalization.
    ///
    /// This also handles the "trailing" case where finalizations exist beyond
    /// the last stored block (the block data was lost before a crash). The
    /// trailing block is anchored first so that backward gap repair can fill
    /// inward from it.
    ///
    /// Writes are buffered. Returns `true` if this call wrote repaired blocks and
    /// needs a subsequent [`sync_finalized`](Self::sync_finalized).
    #[tracing::instrument(name = "marshal.actor.try_repair_gaps", level = "info", skip_all)]
    async fn try_repair_gaps<Buf: Buffer<V>>(
        mut self: Box<Self>,
        buffer: &mut Buf,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<(Box<Self>, bool), Interrupted> {
        // Gap repair needs a known processed floor. A floor transition may
        // jump the lower bound once its anchor block arrives.
        if self.floor.blocks_progress() {
            return Ok((self, false));
        }

        let mut wrote = false;
        let start = self.floor.processed_height().next();

        // If finalizations extend beyond the last stored block, anchor the
        // trailing block so the gap repair loop below can walk backward from it.
        if let Some(last_finalized) = self.finalizations_by_height.last_index() {
            let have_block = self
                .finalized_blocks
                .last_index()
                .is_some_and(|last| last >= last_finalized);
            if last_finalized > self.floor.processed_height() && !have_block {
                // Get the finalization for the last finalized block.
                let finalization = self
                    .get_finalization_by_height(last_finalized)
                    .await?
                    .expect("finalization missing");
                let commitment = finalization.proposal.payload;
                if let Some(block) = self.find_block_by_commitment(buffer, commitment).await? {
                    // If found, persist the block.
                    let stored;
                    (self, stored) = self
                        .store_finalization(
                            last_finalized,
                            &block,
                            Some(finalization),
                            application,
                            resolver,
                        )
                        .await?;
                    wrote |= stored;
                } else {
                    // Request the missing block.
                    self.floor.fetch_if_permitted(
                        resolver,
                        Request::finalized_by_height(commitment, last_finalized),
                    );
                }
            }
        }

        // Fill internal gaps by walking backward from each gap's end block.
        'cache_repair: loop {
            let (gap_start, Some(gap_end)) = self.finalized_blocks.next_gap(start) else {
                // No gaps detected
                return Ok((self, wrote));
            };

            // Attempt to repair the gap backwards from the end of the gap, using
            // blocks from our local storage. The walkback only needs each
            // block's height and parent linkage.
            let Some(cursor) = self.get_finalized_block(gap_end).await? else {
                panic!("gapped block missing that should exist: {gap_end}");
            };
            let (mut height, mut parent_digest, mut parent_commitment) = (
                cursor.height(),
                cursor.parent(),
                V::stored_parent_commitment(&cursor),
            );

            // Compute the lower bound of the recursive repair. `gap_start` is `Some`
            // if `start` is not in a gap. We add one to it to ensure we don't
            // re-persist it to the database in the repair loop below.
            let gap_start = gap_start.map(Height::next).unwrap_or(start);

            // Iterate backwards, repairing blocks as we go.
            while height > gap_start {
                if let Some(block) = self
                    .find_block_by_commitment(buffer, parent_commitment)
                    .await?
                {
                    let finalization = self.cache.get_finalization_for(parent_digest).await?;
                    let next = (block.height(), block.parent(), V::parent_commitment(&block));
                    let stored;
                    (self, stored) = self
                        .store_finalization(next.0, &block, finalization, application, resolver)
                        .await?;
                    wrote |= stored;
                    debug!(height = %next.0, "repaired block");
                    (height, parent_digest, parent_commitment) = next;
                } else {
                    // Request the next missing commitment.
                    //
                    // SAFETY: Finalized blocks are archived only after the
                    // parent relationship needed for walkback has been
                    // validated by marshal.
                    let parent_height = height
                        .previous()
                        .expect("cursor above gap start has a parent");
                    self.floor.fetch_if_permitted(
                        resolver,
                        Request::finalized_by_height(parent_commitment, parent_height),
                    );
                    break 'cache_repair;
                }
            }
        }

        // Request any finalizations for missing items in the archive, up to
        // the `max_repair` quota. This may help shrink the size of the gap
        // closest to the application's processed height if finalizations
        // for the requests' heights exist. If not, we rely on the recursive
        // digest fetches above.
        let missing = self
            .finalized_blocks
            .missing_items(start, self.max_repair.get());
        resolver.fetch_all(missing.into_iter().map(Request::finalized));
        Ok((self, wrote))
    }

    /// Walks down from the highest stored block above both the processed height and every stored
    /// finalization, and stores the cached finalization of the first block that has one.
    ///
    /// ```text
    ///                         H-1     H     H+1    H+2    H+3
    ///                       +------+------+------+------+------+
    ///  store::Blocks        |  B   |  B   |  B   |  B   |  B   |  H-1 is already processed
    ///                       +------+------+------+------+------+
    ///  cache                |      |      |  f   |  f   |      |  H+1 and H+2 were reported
    ///                       +------+------+------+--v---+------+  v copied at startup
    ///  store::Certificates  |  f   |      |      |  f   |      |
    ///                       +------+------+------+------+------+
    ///                          ^                    ^
    ///                         tip              restored tip
    ///  delivered                   |<------------------>|
    ///  held                                             |<---->|  until a finalization at or
    ///                                                             above H+3 is durable
    /// ```
    ///
    /// The block and finalization archives sync concurrently, so a process that stops between
    /// the two syncs can leave blocks durable without a finalization at or above them, and
    /// dispatch stops below those blocks. A finalization reported by consensus is durable in the
    /// cache before its block is written. Storing it again covers its block and every stored
    /// block below it.
    ///
    /// A finalization delivered by the resolver is not cached. Marshal does not request one for
    /// such a block, so the block waits until its height is hinted again with
    /// [`Mailbox::hint_finalized`] or a finalization at or above its height is stored.
    async fn restore_finalization(
        mut self: Box<Self>,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
    ) -> Result<Box<Self>, Interrupted> {
        // Only blocks above both the tip and the processed height are candidates. The block store
        // reports ranges in ascending order, so collect them before walking down.
        let covered = self.tip.max(self.floor.processed_height());
        let mut ranges = Vec::new();
        let mut cursor = Some(covered.next());
        while let Some(start) = cursor {
            let (end, next) = self.finalized_blocks.next_gap(start);
            if let Some(end) = end {
                ranges.push((start, end));
            }
            cursor = next;
        }

        // Descend through the stored heights without visiting the gaps between ranges, and stop at
        // the first block whose finalization is cached.
        let heights = ranges
            .into_iter()
            .rev()
            .flat_map(|(start, end)| (start.get()..=end.get()).rev().map(Height::new));
        for height in heights {
            // Load the stored block and its cached finalization. The cache is keyed by block digest
            // and a digest does not determine the commitment, so the finalization must name the
            // commitment of this block.
            let Some(stored) = self.get_finalized_block(height).await? else {
                continue;
            };
            let block = V::restore_across(stored, &self.strategy).await;
            let digest = block.digest();
            let Some(finalization) = self
                .cache
                .get_finalization_for(digest)
                .await?
                .filter(|finalization| finalization.proposal.payload == V::commitment(&block))
            else {
                continue;
            };

            // The block is already durable, so only the finalization archive needs a sync.
            self = self
                .persist_finalization(height, digest, &finalization)
                .await?;
            self.advance_tip(finalization.round(), height, digest, application);
            debug!(%height, ?digest, "restored finalization for stored block");
            break;
        }
        Ok(self)
    }

    /// Buffers a processed height update in memory and metrics. Does NOT sync
    /// to durable storage. Sync metadata after buffered updates to make them durable.
    fn update_processed(
        &mut self,
        processed: Processed,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) {
        let height = processed.height();
        self.stream.acknowledge(height);
        self.floor.set_processed(processed);
        let _ = self
            .processed_height
            .try_set(self.floor.processed_height().get());

        // Resolver request retention is independent of caller-owned block subscriptions.
        resolver.retain(handler::above_height_floor::<V::Commitment>(height));
    }

    /// Classifies a processed height by whether its block is stored.
    ///
    /// A floor installed above a missing predecessor records that predecessor as processed. The
    /// floor block is stored before the processed height is recorded.
    fn processed(finalized_blocks: &FB, height: Height) -> Processed {
        if finalized_blocks.next_gap(height).0.is_some() {
            Processed::Block(height)
        } else {
            Processed::Absent(height)
        }
    }

    /// Returns the height of the newest stored finalization at or below `height`.
    fn latest_finalization_height(finalizations_by_height: &FC, height: Height) -> Option<Height> {
        finalizations_by_height
            .ranges_from(Height::zero())
            .filter_map(|(start, end)| (start <= height).then_some(end.min(height)))
            .max()
    }

    /// Finds a certificate above the processed height with every intervening block stored.
    fn contiguous_finalization(&self) -> Option<Height> {
        let processed = self.floor.processed()?.height();
        if processed >= self.tip {
            return None;
        }
        let next = processed.next();
        let end = self.finalized_blocks.next_gap(next).0?;
        self.finalizations_by_height
            .ranges_from(next)
            .map(|(start, _)| start.max(next))
            .find(|&height| height <= end)
    }

    /// Returns the round floor that the archives and `epocher` justify, and the newest archived
    /// finalization round of a processed block or its durable successor.
    ///
    /// The floor covers that round and every epoch that ends at or below the processed height, or
    /// at or below the successor when the successor block and its finalization are both archived.
    /// A certificate-only successor is not durable progress, so it neither raises the floor nor
    /// closes an epoch, and recovery never suppresses the fetch of its block.
    async fn derive_cutoff(
        finalizations_by_height: &FC,
        finalized_blocks: &FB,
        processed_height: Option<Height>,
        epocher: &ES,
        strategy: &T,
    ) -> (Cutoff, Round) {
        // The processed round is the round of the newest archived finalization at or below the
        // processed height, or zero when there is none.
        let processed_round = match processed_height
            .and_then(|height| Self::latest_finalization_height(finalizations_by_height, height))
        {
            Some(finalization_height) => match finalizations_by_height
                .get(ArchiveID::Index(finalization_height.get()))
                .await
            {
                Ok(Some(finalization)) => finalization.round(),
                Ok(None) => panic!("processed finalization missing from stored range"),
                Err(err) => panic!("failed to get processed finalization: {err}"),
            },
            None => Round::zero(),
        };

        // A durable successor raises the witnessed round to at least its finalization round and
        // becomes the anchor that closes epochs. Without one, the processed height is the anchor.
        let (witnessed, anchor) = match Self::durable_successor(
            finalizations_by_height,
            finalized_blocks,
            processed_height,
            strategy,
        )
        .await
        {
            Some((successor, round)) => (processed_round.max(round), Some(successor)),
            None => (processed_round, processed_height),
        };

        // The cutoff covers the witnessed round and every epoch that ends at or below the anchor.
        let cutoff = Cutoff::Round(witnessed);
        let cutoff = anchor
            .and_then(|anchor| closed_epoch(epocher, anchor))
            .map_or(cutoff, |epoch| cutoff.max(Cutoff::Epoch(epoch)));
        (cutoff, witnessed)
    }

    /// Returns the height and finalization round of the block just above `processed_height`, or of
    /// height zero when nothing is processed, if that block and a matching finalization are both
    /// archived.
    async fn durable_successor(
        finalizations_by_height: &FC,
        finalized_blocks: &FB,
        processed_height: Option<Height>,
        strategy: &T,
    ) -> Option<(Height, Round)> {
        let successor = match processed_height {
            None => Height::zero(),
            Some(height) if height.get() < u64::MAX => height.next(),
            Some(_) => return None,
        };
        let (block, finalization) = join(
            finalized_blocks.get(ArchiveID::Index(successor.get())),
            finalizations_by_height.get(ArchiveID::Index(successor.get())),
        )
        .await;
        let block = block.unwrap_or_else(|err| panic!("failed to get successor block: {err}"));
        let finalization = finalization
            .unwrap_or_else(|err| panic!("failed to get successor finalization: {err}"));
        let (Some(block), Some(finalization)) = (block, finalization) else {
            return None;
        };
        let block = V::restore_across(block, strategy).await;
        assert!(
            V::commitment(&block) == finalization.proposal.payload,
            "successor block does not match stored finalization"
        );
        Some((successor, finalization.round()))
    }

    /// Raises the round floor for an acknowledged block to cover its archived finalization, if
    /// any, and every epoch that ends at or below it. The new floor is buffered like
    /// [`Self::raise_cutoff`].
    async fn cover_processed<Buf: Buffer<V>>(
        mut self: Box<Self>,
        height: Height,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        if let Some(finalization) = self.get_finalization_by_height(height).await? {
            self = self
                .witness_round(height, finalization.round(), buffer, application, resolver)
                .await?;
        }
        self.cover_closed_epoch(height, buffer, application, resolver)
            .await
    }

    /// Raises the round floor to cover every epoch that ends at or below `anchor`.
    ///
    /// The block at `anchor` must be processed or stored just above the processed height. The new
    /// floor is buffered like [`Self::raise_cutoff`].
    async fn cover_closed_epoch<Buf: Buffer<V>>(
        self: Box<Self>,
        anchor: Height,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        let Some(epoch) = closed_epoch(&self.epocher, anchor) else {
            return Ok(self);
        };
        self.raise_cutoff(Cutoff::Epoch(epoch), buffer, application, resolver)
            .await
    }

    /// Witnesses `round` and raises the processed round floor through it, provided `height` is at
    /// or below the processed height. A newer round replaces the witnessed finalization round.
    ///
    /// The new floor is buffered in the stream metadata. The caller must sync the stream before
    /// yielding to the `select_loop!`, so a raised floor is durable before the actor handles its
    /// next event.
    async fn witness_round<Buf: Buffer<V>>(
        mut self: Box<Self>,
        height: Height,
        round: Round,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        if height > self.floor.processed_height() {
            return Ok(self);
        }

        // Keep cached data from the last `view_retention` views before the previously witnessed
        // finalization round. Since views restart each epoch, any views we still need from earlier
        // epochs are counted as one per block height.
        if let Some(previous) = self.floor.witness(round) {
            let retained = retained_from(&self.epocher, previous, self.view_retention);
            self.cache = self.cache.prune_by_view(retained).await?;
            self.certificate_strategies = self.certificate_strategies.split_off(&retained.epoch());

            // The caller syncs the stream for the round floor, which also covers this.
            self.stream.set_view_floor(self.cache.view_floor());
        }

        // The round floor covers the witnessed round, which retires round-bound requests at or
        // below it.
        self.raise_cutoff(Cutoff::Round(round), buffer, application, resolver)
            .await
    }

    /// Raises the processed round floor to `cutoff`, buffers it in the stream metadata, and prunes
    /// round-bound requests it covers.
    ///
    /// A pending floor anchor whose round `cutoff` covers is released, and repair and dispatch
    /// resume without it.
    async fn raise_cutoff<Buf: Buffer<V>>(
        mut self: Box<Self>,
        cutoff: Cutoff,
        buffer: &mut Buf,
        application: &mut impl Reporter<Activity = Update<V::ApplicationBlock, A>>,
        resolver: &mut impl Resolver<Key = ResolverRequestFor<V>, Subscriber = Annotation>,
    ) -> Result<Box<Self>, Interrupted> {
        if cutoff <= self.floor.cutoff() {
            return Ok(self);
        }

        self.floor.set_cutoff(cutoff);
        self.stream.set_cutoff(cutoff);

        // Resolver request retention is independent of caller-owned block subscriptions.
        resolver.retain(handler::above_round_floor::<V::Commitment>(cutoff));

        // Finalized rounds and heights increase together along the finalized chain, so a pending
        // anchor at a round the cutoff covers sits at or below the processed height. The floor it
        // announced is already active, so drop it and resume repair and dispatch.
        let Some(request_count) = self.floor.take_covered(cutoff) else {
            return Ok(self);
        };
        self = self.sync_stream().await?;
        self.finish_floors(request_count);
        let repaired;
        (self, repaired) = self.try_repair_gaps(buffer, resolver, application).await?;
        if repaired {
            self = self.sync_finalized().await?;
        }
        self.try_dispatch_blocks(application).await
    }

    /// Prunes below `height` while keeping the evidence needed to recognize stale floors.
    async fn prune_finalized_archives(
        mut self: Box<Self>,
        height: Height,
    ) -> Result<Box<Self>, Interrupted> {
        // The newest finalization at or below the processed height stays queryable by height after
        // its block is pruned. Restart reads its round through [`Self::derive_cutoff`] to seed the
        // witnessed round and to raise the persisted round floor when it is missing or lower.
        // Blocks repaired by walking back from a later finalization may be stored without
        // certificates, so the retained finalization can sit far below the processed height.
        let latest = Self::latest_finalization_height(
            &self.finalizations_by_height,
            self.floor.processed_height(),
        );
        let certificate_height = latest.map_or(height, |retained| retained.min(height));

        // A gap can hide a future floor. Until a durable run of blocks reaches a finalization,
        // keep walkback blocks whose rounds the processed cutoff might not cover.
        let closed = match self.floor.cutoff() {
            Cutoff::Epoch(epoch) => self.epocher.last(epoch),
            Cutoff::Round(round) => self.epocher.first(round.epoch()).and_then(Height::previous),
        };
        let covered = latest.max(closed).unwrap_or(Height::zero());
        let block_height = if covered >= height
            || self.contiguous_finalization().is_some_and(|proof| {
                self.dispatch_gate
                    .barrier()
                    .is_none_or(|barrier| proof < barrier)
            }) {
            height
        } else {
            covered.next()
        };

        // Prune the finalized block and finalization certificate archives in parallel.
        (self.finalized_blocks, self.finalizations_by_height) = try_join!(
            self.finalized_blocks
                .prune(block_height)
                .map_err(|err| durability::storage_error(
                    "failed to prune finalized archives",
                    err
                )),
            self.finalizations_by_height
                .prune(certificate_height)
                .map_err(|err| durability::storage_error(
                    "failed to prune finalized archives",
                    err
                )),
        )?;
        Ok(self)
    }

    /// Prunes finalized archives and height-indexed certified cache data below the durable floor.
    ///
    /// The floor block and its finalization sit at `height + 1`, so restart restores the floor's
    /// round from them as the processed height's successor until acknowledgements move the
    /// processed height onto the floor block, after which that finalization is the newest one
    /// at or below the processed height (see [`Self::prune_finalized_archives`]).
    async fn prune_after_floor(
        mut self: Box<Self>,
        height: Height,
    ) -> Result<Box<Self>, Interrupted> {
        (
            self.cache,
            self.finalized_blocks,
            self.finalizations_by_height,
        ) = try_join!(
            self.cache.prune_by_height(height),
            self.finalized_blocks
                .prune(height)
                .map_err(|err| durability::storage_error("failed to prune data below floor", err)),
            self.finalizations_by_height
                .prune(height)
                .map_err(|err| durability::storage_error("failed to prune data below floor", err)),
        )?;
        Ok(self)
    }
}
