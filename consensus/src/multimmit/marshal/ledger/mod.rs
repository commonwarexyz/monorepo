//! The owner of marshal's state.
//!
//! One task owns every store and machine, and every transition is synchronous: storage, reads,
//! certificate verification and serving run as jobs on other tasks and come back as [`Event`]s.
//!
//! The owner works in turns. Each turn starts with a bounded batch of peer responses and peer
//! requests, so peers waiting on blocks are served ahead of local work, and drives its machines.
//! It then waits for any input (job completions, acknowledgements, the public mailbox, the
//! consensus feed, peer responses, peer requests, or a periodic tick) and takes every other input
//! that is ready, kind by kind, at most [`TURN`] of each.
//!
//! Driving costs the same however many inputs a turn took, so batching spreads one drive over
//! more inputs as load grows. The bound on each kind keeps inputs that are always ready under
//! load from starving the others.
//!
//! - [`order`]: the proven positions and the exact block of each.
//! - [`feed`]: proofs from consensus and peers, the order's target, and record walks.
//! - [`deliver`]: fetching, dispatch, acknowledgements and the progress record.
//! - [`custody`]: staged and subscribed blocks, lookups and certificates.
//! - [`floor`]: floors and pruning.
//! - [`serve`]: answering peers.

mod custody;
mod deliver;
mod ends;
mod feed;
mod floor;
mod hot;
pub(super) mod order;
mod requests;
mod serve;
mod waiters;
mod window;

use super::{
    config::{APPEND_BYTES, Limits},
    input::{Delivered, Feed, LANE_PROOFS, Message, Request},
    metrics::Metrics,
    store::{
        Error as StoreError,
        blocks::{self, Block, Blocks, Stream},
        log::{self, Loaded, Opened},
        meta::{self, Meta},
        proofs::{self, CutEntry, LEADER_LQCS, Part, Proofs, Stored},
    },
    types::{Error, LqcVerifier, Update},
    wire::Key,
};
use crate::{
    Reporter,
    multimmit::{
        order::{Lanes, SweepFact},
        scheme::Scheme,
        types::{
            BlockRef, Body, CertificateId, CodecConfig, Lqc, LqcProof, TipRecord, TransactionBlock,
        },
    },
    types::Height,
};
use commonware_broadcast::buffered;
use commonware_cryptography::Hasher;
use commonware_macros::select;
use commonware_resolver::{Outcome, Resolver};
use commonware_runtime::{Error as RuntimeError, Spawner};
use commonware_storage::{Context, Error as _};
use commonware_utils::{
    Array,
    channel::{mpsc, oneshot},
    futures::Pool,
};
use futures::FutureExt as _;
use order::{Boundary, Order, Target};
use requests::Owner;
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime},
};
use waiters::Waiters;
use window::DeliveryWindow;

/// Most inputs of each kind the owner takes in one turn before driving its machines.
const TURN: usize = 256;

/// Peer responses and peer requests each turn takes ahead of driving the machines.
const PEER_TURN: usize = 8;

/// How often the owner wakes without other input, to retry fetches and walks.
const TICK: Duration = Duration::from_millis(250);

/// How long marshal waits for consensus to report a proof before asking peers, and before it makes
/// durable what would share the proof's cut.
const QUIET: Duration = Duration::from_secs(2);

/// Appends to one log after which a cut starts even while more appends are queued, so a steady
/// stream of appends cannot postpone durability indefinitely.
const MAX_UNCUT_APPENDS: u32 = 4;

/// Most stored parts being read, or L-QCs being read for the finality they prove, at once.
const PART_READS: usize = 16;

/// Most whole L-QCs the owner holds: reported ones in the feed and on their way to storage, ones
/// being read, and one each for a peer's proof, a floor install and a floor query. Those it
/// verifies for callers are extra.
pub(super) const HELD_LQCS: usize = 2 * LANE_PROOFS + PART_READS + 3;

/// Most durable history records and finality facts the owner holds, each about one record's size,
/// when leaders have no more L-QCs than the store keeps of one.
pub(super) const HELD_RECORDS: usize =
    (feed::KEEP_AHEAD as usize + 1) * (1 + LEADER_LQCS) + feed::KEEP_UNPROVEN + PART_READS + 1;

/// Why the ledger stops while its mailbox is open.
///
/// The ledger owns its stores, so its task panics with every reason but [`Self::Closed`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fatal {
    /// The application is gone, or the runtime interrupted a storage operation or a task.
    #[error("a dependency stopped")]
    Closed,
    /// A storage operation failed, and the store is not used again.
    #[error("storage failed: {0}")]
    Storage(#[source] StoreError),
    /// Authenticated proofs or stored state contradict each other.
    #[error("marshal's state is contradictory: {0}")]
    Safety(&'static str),
    /// The history records waiting for durability exceeded their byte bound.
    #[error("the backlog of history records exceeded its bound")]
    Backlog,
    /// A task marshal spawned crashed.
    #[error("a marshal task failed: {0}")]
    Task(#[source] RuntimeError),
}

impl From<StoreError> for Fatal {
    fn from(error: StoreError) -> Self {
        if error.is_closed_or_aborted() {
            Self::Closed
        } else {
            Self::Storage(error)
        }
    }
}

impl From<RuntimeError> for Fatal {
    fn from(error: RuntimeError) -> Self {
        if error.is_closed_or_aborted() {
            Self::Closed
        } else {
            Self::Task(error)
        }
    }
}

/// A stored part to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum PartKey<D: commonware_cryptography::Digest> {
    Record(D),
    Lqc(CertificateId<D>),
    Cut(CertificateId<D>),
}

/// Why a peer L-QC was verified.
pub(super) enum Verify<D: commonware_cryptography::Digest> {
    /// A proof answering a `Proofs` request, with its leader's history record and the verdict
    /// on the peer's response.
    Proof {
        after: Option<(D, u64)>,
        record: Arc<TipRecord<D>>,
        verdict: oneshot::Sender<Outcome>,
    },
    /// An L-QC fetched by identifier, with the verdict on the peer's response.
    Fetched(CertificateId<D>, oneshot::Sender<Outcome>),
    /// The anchor of a floor being installed.
    Floor,
}

/// A verified L-QC with the finality it proves.
pub(super) type Proven<S, D> = (LqcProof<S, D>, Arc<SweepFact<D>>);

/// Where the order an L-QC proves ends: the certificate, its leader history, and the emitted
/// height of every chain.
pub(super) type End<D> = (CertificateId<D>, D, Vec<Height>);

type CertificateWaiters<S, D> = Waiters<CertificateId<D>, Option<Arc<Lqc<S, D>>>>;

/// The range a broadcast lookup should fetch on a miss, and for whom.
#[derive(Clone, Copy)]
pub(super) struct Probe {
    low: Height,
    owner: Owner,
}

/// A completed job.
pub(super) enum Event<E: Context, H: Hasher, S: Scheme, B: Body<H>> {
    Blocks(Stream, Result<blocks::Done<E, H, B>, StoreError>),
    BlocksDurable(Stream, Result<u64, StoreError>),
    Proofs(Result<proofs::Done<E, S, H::Digest>, StoreError>),
    ProofsDurable(Result<u64, StoreError>),
    Meta(Result<meta::Written<E, H::Digest>, StoreError>),
    Body(
        BlockRef<H::Digest>,
        Stream,
        Result<Loaded<E, Block<H, B>>, StoreError>,
    ),
    Part(
        PartKey<H::Digest>,
        Result<Loaded<E, Part<S, H::Digest>>, StoreError>,
    ),
    Fact(CertificateId<H::Digest>, Option<Arc<SweepFact<H::Digest>>>),
    Verified(Verify<H::Digest>, Result<Proven<S, H::Digest>, Outcome>),
    /// A broadcast lookup for a wanted block finished.
    Probed(BlockRef<H::Digest>, Option<Block<H, B>>),
    /// A broadcast subscription for a subscribed block finished.
    Buffered(BlockRef<H::Digest>, Option<Block<H, B>>),
    OpenedBlocks(Stream, Result<Opened<E, Block<H, B>>, StoreError>),
    OpenedProofs(Result<Opened<E, Part<S, H::Digest>>, StoreError>),
    Canceled,
    BufferClosed,
    Served(Result<(), Fatal>),
    Task(RuntimeError),
}

/// One input the owner handles.
enum Input<E: Context, H: Hasher, S: Scheme, B: Body<H>> {
    Event(Event<E, H, S, B>),
    Ack(Result<(), Fatal>),
    Message(Option<Message<H, S, B>>),
    Feed,
    Delivered(Option<Delivered<H, S, B>>),
    Request(Option<Request<H::Digest>>),
    Publish(Option<H::Digest>),
    Tick,
}

/// The stores marshal opened.
pub(crate) struct Stores<E: Context, H: Hasher, S: Scheme, B: Body<H>> {
    pub(crate) blocks: Blocks<E, H, B>,
    pub(crate) proofs: Proofs<E, S, H::Digest>,
    pub(crate) meta: Meta<E, H::Digest>,
}

/// Where the owner's inputs come from.
pub(crate) struct Inputs<H: Hasher, S: Scheme, B: Body<H>> {
    pub(crate) mailbox: mpsc::Receiver<Message<H, S, B>>,
    pub(crate) feed: Feed<S, H::Digest>,
    pub(crate) deliveries: mpsc::Receiver<Delivered<H, S, B>>,
    pub(crate) requests: mpsc::Receiver<Request<H::Digest>>,
    /// Digests of the blocks consensus publishes, with a sender that keeps the queue open.
    pub(crate) publications: (mpsc::Sender<H::Digest>, mpsc::Receiver<H::Digest>),
}

/// The services the owner drives.
pub(crate) struct Services<P: Array, H: Hasher, B: Body<H>, R, V, A> {
    pub(crate) resolver: R,
    pub(crate) verifier: V,
    pub(crate) application: A,
    pub(crate) buffer: buffered::Mailbox<P, TransactionBlock<H, B>>,
}

/// The owner of marshal's state.
pub(crate) struct Ledger<E, H, S, B, P, R, V, A>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
{
    context: E,
    codec: CodecConfig,
    base: super::service::Base<H::Digest>,
    limits: Limits,
    metrics: Metrics,

    blocks: Blocks<E, H, B>,
    proofs: Proofs<E, S, H::Digest>,
    meta: Meta<E, H::Digest>,

    mailbox: mpsc::Receiver<Message<H, S, B>>,
    feed: Feed<S, H::Digest>,
    /// What each batch taken from the feed holds until the proof store makes it durable.
    storing: VecDeque<feed::Batch>,
    /// How many L-QCs those batches hold.
    storing_proofs: usize,
    /// Whether the feed kept L-QCs back for lack of room.
    feed_waiting: bool,
    deliveries: mpsc::Receiver<Delivered<H, S, B>>,
    requests: mpsc::Receiver<Request<H::Digest>>,
    publications: (mpsc::Sender<H::Digest>, mpsc::Receiver<H::Digest>),
    jobs: Pool<'static, Event<E, H, S, B>>,

    resolver: R,
    verifier: V,
    application: A,
    buffer: buffered::Mailbox<P, TransactionBlock<H, B>>,

    /// Appends to each block stream since its last cut started.
    uncut: [u32; 2],
    /// Appends to the proofs log since its last cut started.
    proofs_uncut: u32,
    /// Whether the next output waits only for its blocks to become durable.
    durability_wanted: bool,
    /// Stored parts being read.
    reading: HashSet<PartKey<H::Digest>>,
    /// Stored bodies being read.
    reading_bodies: HashMap<BlockRef<H::Digest>, hot::Reading>,
    /// Bodies held in memory.
    hot: hot::Hot<H, B>,

    /// Records held in memory, by commitment. [`Self::evict`] decides how long each of these four
    /// maps keeps a part.
    records: HashMap<H::Digest, Arc<TipRecord<H::Digest>>>,
    /// L-QCs held in memory, by identifier.
    lqcs: HashMap<CertificateId<H::Digest>, LqcProof<S, H::Digest>>,
    /// Cut entries held in memory, by L-QC.
    cuts: HashMap<CertificateId<H::Digest>, Arc<CutEntry<H::Digest>>>,
    /// The finality L-QCs prove, held in memory.
    facts: HashMap<CertificateId<H::Digest>, Arc<SweepFact<H::Digest>>>,
    /// The newest records stored, oldest first.
    unproven: VecDeque<H::Digest>,
    /// The floor whose parts a request is collecting: its L-QC and history.
    collecting: Option<(CertificateId<H::Digest>, H::Digest)>,
    /// L-QCs whose facts are being derived.
    extracting: HashSet<CertificateId<H::Digest>>,
    /// The proven positions from the delivered cut.
    order: Order<H::Digest>,
    /// The L-QC the order is fed up to.
    target: Option<Target<H::Digest>>,
    /// The newest connected ordinal and how many of its durable L-QCs have already been scored
    /// against `target`.
    scored_tip: Option<(u64, usize)>,
    /// Where the order each L-QC proves ends, and the floors delivery closes there.
    ends: ends::Ends<H::Digest>,

    delivery: DeliveryWindow<H::Digest>,
    /// The acknowledged history at the last [`Self::trim`].
    trimmed: H::Digest,

    /// Custody tokens waiting for their blocks to become durable.
    custody: Waiters<BlockRef<H::Digest>, ()>,
    /// Subscriptions waiting for their blocks to become durable.
    subscribers: Waiters<BlockRef<H::Digest>, Block<H, B>>,
    /// Lookups and fetches waiting for their blocks.
    waiting: Waiters<BlockRef<H::Digest>, Option<Block<H, B>>>,
    /// Exact lookups being checked. A replacement caller joins the same verification.
    verifying_lqcs: HashSet<CertificateId<H::Digest>>,
    /// Proof-log ends of fetched L-QCs still awaiting durability.
    fetched_storing: VecDeque<u64>,
    /// Wanted blocks being looked up in the broadcast buffer, each with one block of fetch budget
    /// set aside.
    buffering: HashMap<BlockRef<H::Digest>, Probe>,
    /// Broadcast-buffer subscriptions. Dropping one cancels it, once its last subscriber leaves
    /// or the block is held.
    subscribing: HashMap<BlockRef<H::Digest>, custody::Subscription>,
    /// Whether the broadcast buffer has closed.
    buffer_closed: bool,

    /// Peer requests being answered.
    serving: usize,
    /// Peer requests waiting for their data to become readable.
    parked: Vec<Request<H::Digest>>,
    /// Segments being opened for peer requests.
    opening: usize,
    /// Requests to peers in flight or waiting for the fetch budget.
    asked: requests::Requests<H::Digest>,
    /// The newest placement run of each chain not yet fetched.
    hints: Vec<Option<(BlockRef<H::Digest>, Height)>>,

    /// Records each walk request names.
    max_walk: NonZeroU16,
    /// The record walk in progress.
    walk: Option<feed::Walk<H::Digest>>,
    /// History and output index of the one quiet-period request. Kept until the verifier returns.
    proof_after: Option<(H::Digest, u64)>,
    /// Whether a peer proof is being verified. One is verified at a time.
    verifying_proof: bool,
    /// The verdict on an answer to the query that did not help, held until the next attempt is due.
    unhelpful: Option<oneshot::Sender<Outcome>>,
    /// The proof store's end after the last history or proof a peer supplied. The next is asked for
    /// once this one is durable.
    supplied: u64,
    /// When consensus last reported a proof.
    last_proof: SystemTime,
    /// When marshal last asked peers for a proof.
    last_ask: Option<SystemTime>,

    /// The newest height each chain released, from durable certificate records.
    released: Vec<Option<Height>>,
    /// The owner of the progress-record write in flight, if any.
    writing: Option<floor::Writer>,
    /// The floor install in progress.
    install: Option<floor::Install<S, H::Digest>>,
    /// Floor and prune requests waiting for answers.
    floor_waiters: Vec<floor::Waiter<S, H::Digest>>,
    /// Bootstrap requests for any durable closing L-QC. They share one key, since any such L-QC
    /// answers every one of them.
    closing_waiters: Waiters<(), CertificateId<H::Digest>>,
    /// Retained closing L-QCs whose callers wait for them to become durable.
    closing_sync: Waiters<CertificateId<H::Digest>, ()>,
    /// Held blocks to broadcast once their bodies are read.
    publishing: BTreeSet<BlockRef<H::Digest>>,
    /// Certificate requests waiting for answers.
    certificate_waiters: CertificateWaiters<S, H::Digest>,
    /// Progress subscriptions waiting for progress to differ from theirs.
    progress_waiters: Vec<custody::ProgressWaiter<H::Digest>>,
}

impl<E, H, S, B, P, R, V, A> Ledger<E, H, S, B, P, R, V, A>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
    V: LqcVerifier<H, S> + Clone,
    A: Reporter<Activity = Update<TransactionBlock<H, B>>>,
{
    /// Creates the owner of `stores`, ordering with the payment chains of `lanes`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        context: E,
        codec: CodecConfig,
        base: super::service::Base<H::Digest>,
        lanes: Lanes,
        limits: Limits,
        stores: Stores<E, H, S, B>,
        inputs: Inputs<H, S, B>,
        services: Services<P, H, B, R, V, A>,
    ) -> Result<Self, Fatal> {
        let Stores {
            blocks,
            proofs,
            meta,
        } = stores;
        let state = meta.durable().clone();
        let cut = state
            .ack
            .cut()
            .ok_or_else(|| Fatal::Safety("the acknowledged cut is malformed"))?;
        let ordinal = proofs
            .index()
            .ordinal(&state.ack.history)
            .ok_or_else(|| Fatal::Safety("the acknowledged history is not stored"))?;
        let mut order = Order::new(cut, ordinal, order::window(codec), lanes);
        if !state.ack.closed {
            // The acknowledged position completed its record's opening, and the application has
            // not acknowledged the boundary that follows it.
            let through = state
                .ack
                .ordered
                .iter()
                .map(|tip| tip.height().get())
                .sum::<u64>();
            if through != state.ack.index() {
                return Err(Fatal::Safety(
                    "an open boundary does not close at the acknowledged position",
                ));
            }
            order.push_start_boundary(Boundary {
                record: state.ack.history,
                tips: state.ack.ordered.clone().into(),
                through,
            });
        }
        let metrics = Metrics::new(&context);
        metrics.delivered.set(state.ack.index() as i64);
        metrics.acknowledged.set(state.ack.index() as i64);
        let now = context.current();
        Ok(Self {
            metrics,
            codec,
            base,
            blocks,
            proofs,
            mailbox: inputs.mailbox,
            feed: inputs.feed,
            storing: VecDeque::new(),
            storing_proofs: 0,
            feed_waiting: false,
            deliveries: inputs.deliveries,
            requests: inputs.requests,
            publications: inputs.publications,
            jobs: Pool::default(),
            resolver: services.resolver,
            verifier: services.verifier,
            application: services.application,
            buffer: services.buffer,
            uncut: [0; 2],
            proofs_uncut: 0,
            durability_wanted: false,
            reading: HashSet::new(),
            reading_bodies: HashMap::new(),
            hot: hot::Hot::new(limits.max_hot_bytes.get(), limits.max_block_bytes.get()),
            records: HashMap::new(),
            lqcs: HashMap::new(),
            cuts: HashMap::new(),
            facts: HashMap::new(),
            unproven: VecDeque::new(),
            collecting: None,
            extracting: HashSet::new(),
            order,
            target: None,
            scored_tip: None,
            ends: ends::Ends::new(ordinal),
            trimmed: state.ack.history,
            delivery: DeliveryWindow::new(state.ack),
            custody: Waiters::new(limits.mailbox_size.get()),
            subscribers: Waiters::new(limits.mailbox_size.get()),
            waiting: Waiters::new(limits.mailbox_size.get()),
            verifying_lqcs: HashSet::new(),
            fetched_storing: VecDeque::new(),
            buffering: HashMap::new(),
            subscribing: HashMap::new(),
            buffer_closed: false,
            serving: 0,
            parked: Vec::new(),
            opening: 0,
            asked: requests::Requests::new(),
            hints: vec![None; codec.chains()],
            max_walk: limits.max_walk::<H::Digest>(codec),
            walk: None,
            proof_after: None,
            verifying_proof: false,
            unhelpful: None,
            supplied: 0,
            last_proof: now,
            last_ask: None,
            released: vec![None; codec.chains()],
            writing: None,
            install: None,
            floor_waiters: Vec::new(),
            closing_waiters: Waiters::new(limits.mailbox_size.get()),
            closing_sync: Waiters::new(limits.mailbox_size.get()),
            publishing: BTreeSet::new(),
            certificate_waiters: Waiters::new(limits.mailbox_size.get()),
            progress_waiters: Vec::new(),
            limits,
            meta,
            context,
        })
    }

    fn global_index(&self, local: u64) -> Result<super::OutputIndex, Fatal> {
        local
            .checked_add(self.base.offset)
            .map(super::OutputIndex::new)
            .ok_or_else(|| Fatal::Safety("cumulative output index overflow"))
    }

    /// Runs until the public mailbox or the resolver closes, or marshal cannot continue.
    pub(crate) async fn run(mut self) -> Result<(), Fatal> {
        loop {
            let peers = self.take_peers(PEER_TURN);
            self.drive()?;
            let fenced = self.fenced();
            let can_serve = self.serving < self.limits.max_serving.get();
            let input = select! {
                event = self.jobs.next_completed() => Input::Event(event),
                result = self.delivery.acknowledge(fenced) => Input::Ack(result),
                message = self.mailbox.recv() => Input::Message(message),
                _ = self.feed.signal.recv() => Input::Feed,
                delivered = self.deliveries.recv() => Input::Delivered(delivered),
                request = next_request(&mut self.requests, can_serve) => Input::Request(request),
                digest = self.publications.1.recv() => Input::Publish(digest),
                _ = self.context.sleep(TICK) => Input::Tick,
            };
            let mut taken = 1;
            match input {
                Input::Event(event) => self.on_event(event)?,
                Input::Ack(result) => result?,
                Input::Message(Some(message)) => self.on_message(message)?,
                Input::Message(None) => return Ok(()),
                Input::Feed => self.on_feed()?,
                Input::Delivered(Some(delivered)) => self.on_delivered(delivered),
                Input::Request(Some(request)) => self.on_request(request),
                Input::Publish(Some(digest)) => self.publish(digest),

                // The resolver is gone, so nothing can bring what is missing.
                Input::Delivered(None) | Input::Request(None) => return Ok(()),
                Input::Publish(None) | Input::Tick => taken = 0,
            }
            let Some(ready) = self.take_ready()? else {
                return Ok(());
            };
            self.metrics.turns.inc();
            self.metrics.inputs.inc_by((peers + taken + ready) as u64);
        }
    }

    /// Takes the inputs that are ready without waiting, kind by kind and at most [`TURN`] of
    /// each, and returns how many it took, or `None` once the public mailbox has closed.
    fn take_ready(&mut self) -> Result<Option<usize>, Fatal> {
        let mut taken = 0;
        for _ in 0..TURN {
            let Some(event) = self.jobs.next_completed().now_or_never() else {
                break;
            };
            self.on_event(event)?;
            taken += 1;
        }
        for _ in 0..TURN {
            let fenced = self.fenced();
            let Some(result) = self.delivery.acknowledge(fenced).now_or_never() else {
                break;
            };
            result?;
            taken += 1;
        }
        for _ in 0..TURN {
            match self.mailbox.try_recv() {
                Ok(message) => self.on_message(message)?,
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(None),
            }
            taken += 1;
        }

        while let Ok(digest) = self.publications.1.try_recv() {
            self.publish(digest);
            taken += 1;
        }

        // The feed coalesces its signals, so one look takes every report made so far.
        if self.feed.signal.try_recv().is_ok() {
            self.on_feed()?;
            taken += 1;
        }
        taken += self.take_peers(TURN);
        Ok(Some(taken))
    }

    /// Takes the ready peer responses, then the ready peer requests, at most `limit` of each,
    /// and returns how many it took.
    fn take_peers(&mut self, limit: usize) -> usize {
        let mut taken = 0;
        for _ in 0..limit {
            let Ok(delivered) = self.deliveries.try_recv() else {
                break;
            };
            self.on_delivered(delivered);
            taken += 1;
        }
        for _ in 0..limit {
            if self.serving >= self.limits.max_serving.get() {
                break;
            }
            let Ok(request) = self.requests.try_recv() else {
                break;
            };
            self.on_request(request);
            taken += 1;
        }
        taken
    }

    /// Advances every machine as far as its inputs allow.
    fn drive(&mut self) -> Result<(), Fatal> {
        // What the application acknowledged needs no memory, even while a progress write stalls.
        let acknowledged = self.delivery.acknowledged().history;
        if self.trimmed != acknowledged {
            self.trimmed = acknowledged;
            self.trim();
        }

        // An install goes first, so budget that one of its blocks returns pays for the next one.
        self.drive_floors()?;
        self.drive_feed();
        self.drive_order()?;
        self.drive_dispatch()?;
        self.drive_acquire();
        self.drive_walk();
        self.reassert();
        self.drive_custody();
        self.evict();
        self.drive_storage()?;
        self.drive_meta();
        self.drive_progress();
        self.record_usage();
        Ok(())
    }

    /// Samples the owner's usage once per turn, after it has moved work between queues.
    fn record_usage(&self) {
        let metrics = &self.metrics;
        let limits = &self.limits;
        metrics
            .fetch_bytes
            .observe(self.fetch_bytes() as usize, limits.max_fetch_bytes.get());
        metrics
            .bulk_pending_bytes
            .observe(self.blocks.pending_bytes(Stream::Bulk) as usize);
        metrics.staged_bytes.observe(
            self.blocks.pending_bytes(Stream::Custody) as usize,
            limits.max_staged_bytes.get(),
        );
        metrics
            .hot_bytes
            .observe(self.hot.bytes, limits.max_hot_bytes.get());
        metrics
            .serving
            .observe(self.serving, limits.max_serving.get());
        metrics
            .parked_requests
            .observe(self.parked.len(), limits.max_serving.get());
        metrics
            .pending_acks
            .observe(self.delivery.outstanding(), limits.max_pending_acks.get());
        metrics
            .queued_boundaries
            .observe(self.order.boundaries(), self.order.capacity());
        metrics.held_records.observe(self.records.len());
        metrics.held_lqcs.observe(self.lqcs.len());
        metrics.held_facts.observe(self.facts.len());
        metrics
            .held_cuts
            .observe(self.order.held_cuts() + self.proofs.pending_cuts());
        metrics.inflight_requests.observe(self.asked.len());
        let classes = [
            self.custody.counts(),
            self.waiting.counts(),
            self.subscribers.counts(),
            self.certificate_waiters.counts(),
            self.closing_waiters.counts(),
            self.closing_sync.counts(),
        ];
        let capacity = limits.mailbox_size.get().saturating_mul(classes.len());
        let keys = classes.iter().map(|(keys, _)| keys).sum::<usize>();
        let replies = classes.iter().map(|(_, replies)| replies).sum::<usize>();
        metrics.waiter_keys.observe(keys, capacity);
        metrics.duplicate_replies.observe(replies - keys, capacity);
        metrics
            .progress_waiters
            .observe(self.progress_waiters.len(), limits.mailbox_size.get());
        metrics
            .floor_waiters
            .observe(self.floor_queries(), limits.mailbox_size.get());
        metrics
            .certificate_verifications
            .observe(self.verifying_lqcs.len(), limits.max_serving.get());
        metrics.waiter_replies.observe(
            replies
                + self.progress_waiters.len()
                + self.floor_waiters.len()
                + usize::from(self.install.is_some()),
        );
    }

    /// Spawns `job`, turning its result into an event.
    fn spawn<T: Send + 'static>(
        &mut self,
        label: &'static str,
        job: impl std::future::Future<Output = T> + Send + 'static,
        event: impl FnOnce(T) -> Event<E, H, S, B> + Send + 'static,
    ) {
        let handle = self.context.child(label).spawn(move |_| job);
        self.jobs.push(async move {
            match handle.await {
                Ok(result) => event(result),
                Err(error) => Event::Task(error),
            }
        });
    }

    /// Starts every storage job whose log is idle.
    ///
    /// Appends batch while more are queued. A log cuts once its queue drains, after
    /// [`MAX_UNCUT_APPENDS`] appends, or, for a block stream, when the next output waits only for
    /// durability. The proof log cuts only once something waits for what it appended, or when no
    /// L-QC came for a while. Cuts return before their sync completes, so appends continue
    /// meanwhile.
    fn drive_storage(&mut self) -> Result<(), Fatal> {
        for stream in Stream::ALL {
            if !self.blocks.idle(stream) {
                continue;
            }
            let dirty = self.blocks.dirty(stream);
            let cut_first = dirty
                && (self.uncut[stream.index()] >= MAX_UNCUT_APPENDS || self.durability_wanted);
            let job = if cut_first {
                self.blocks.start_cut(stream).map_err(Fatal::from)?
            } else {
                match self.blocks.start_append(stream, APPEND_BYTES as u64) {
                    Some(job) => Some(job),
                    None if dirty => self.blocks.start_cut(stream).map_err(Fatal::from)?,
                    None => self.blocks.start_reclaim(stream),
                }
            };
            if let Some(job) = job {
                match job {
                    blocks::Job::Append(_) => self.uncut[stream.index()] += 1,
                    blocks::Job::Cut(_) => {
                        self.uncut[stream.index()] = 0;
                        if stream == Stream::Custody {
                            self.metrics.custody_cuts.inc();
                        }
                    }
                    blocks::Job::Reclaim(_) => {}
                }
                self.spawn("blocks", job.run(), move |done| Event::Blocks(stream, done));
            }
        }
        if self.proofs.idle() {
            let dirty = self.proofs.dirty();
            let wanted = self.proofs.wanted()
                || self.quiet()
                || self.install.as_ref().is_some_and(floor::Install::storing);
            let job = if dirty && self.proofs_uncut >= MAX_UNCUT_APPENDS {
                self.proofs.start_cut().map_err(Fatal::from)?
            } else {
                match self.proofs.start_append() {
                    Some(job) => Some(job),
                    None if dirty && wanted => self.proofs.start_cut().map_err(Fatal::from)?,
                    None => self.proofs.start_reclaim(),
                }
            };
            if let Some(job) = job {
                match job {
                    log::Job::Append(_) => self.proofs_uncut += 1,
                    log::Job::Cut(_) => self.proofs_uncut = 0,
                    log::Job::Reclaim(_) => {}
                }
                self.spawn("proofs", job.run(), Event::Proofs);
            }
        }
        Ok(())
    }

    fn on_event(&mut self, event: Event<E, H, S, B>) -> Result<(), Fatal> {
        match event {
            Event::Blocks(stream, done) => {
                let done = done.map_err(Fatal::from)?;
                match self.blocks.finish(stream, done) {
                    // Appended fetched blocks free fetch budget.
                    blocks::Finished::Appended => {}
                    blocks::Finished::Cut(durability) => {
                        self.jobs
                            .push(async move { Event::BlocksDurable(stream, durability.await) });
                    }
                    blocks::Finished::Reclaimed => {}
                }
            }
            Event::BlocksDurable(stream, end) => {
                let end = end.map_err(Fatal::from)?;
                self.blocks.mark_durable(stream, end);
                self.retry_parked();
            }
            Event::Proofs(done) => {
                let done = done.map_err(Fatal::from)?;
                match self.proofs.finish(done) {
                    proofs::Finished::Appended => {}
                    proofs::Finished::Cut(durability) => {
                        self.jobs
                            .push(async move { Event::ProofsDurable(durability.await) });
                    }
                    proofs::Finished::Reclaimed => {}
                }
            }
            Event::ProofsDurable(end) => {
                let end = end.map_err(Fatal::from)?;
                let lqcs = self.proofs.mark_durable(end).map_err(Fatal::from)?;
                self.on_indexed(&lqcs);
                self.evict();
                self.settle_feed();
                if self.feed_waiting {
                    self.on_feed()?;
                }
                self.retry_parked();
            }
            Event::Meta(written) => {
                let written = written.map_err(Fatal::from)?;
                self.meta.finish(written);
                let writer = self
                    .writing
                    .take()
                    .ok_or_else(|| Fatal::Safety("a progress record no write owns"))?;
                self.on_meta_durable(writer)?;
            }
            Event::Body(reference, stream, read) => {
                let reading = self
                    .reading_bodies
                    .remove(&reference)
                    .expect("a finished read must be recorded");
                self.hot.finish_read(reading);
                let Loaded { value, opened } = read.map_err(Fatal::from)?;
                if let Some(opened) = opened {
                    self.blocks.finish_open(stream, opened);
                    self.retry_parked();
                }
                if value.reference() != reference {
                    return Err(Fatal::Safety("a stored block does not match its index"));
                }
                if self.blocks.index().admits(reference) {
                    self.on_block(value);
                }
            }
            Event::Part(key, read) => {
                self.reading.remove(&key);
                let Loaded { value, opened } = read.map_err(Fatal::from)?;
                if let Some(opened) = opened {
                    self.proofs.finish_open(opened);
                    self.retry_parked();
                }
                self.on_part(key, value)?;
                self.evict();
            }
            Event::Fact(id, fact) => {
                self.extracting.remove(&id);
                match fact {
                    Some(fact) => {
                        // Its end is projected on the next drive.
                        if self.proofs.known_lqc(&id) {
                            self.facts.insert(id, fact);
                        }
                    }
                    None => {
                        return Err(Fatal::Safety("a stored L-QC does not prove a sweep"));
                    }
                }
            }
            Event::Verified(verify, verified) => self.on_verified(verify, verified),
            Event::Probed(reference, block) => self.on_probed(reference, block),
            Event::Buffered(reference, block) => self.on_buffered(reference, block),
            Event::OpenedBlocks(stream, opened) => {
                self.opening -= 1;
                self.blocks
                    .finish_open(stream, opened.map_err(Fatal::from)?);
                self.retry_parked();
            }
            Event::OpenedProofs(opened) => {
                self.opening -= 1;
                self.proofs.finish_open(opened.map_err(Fatal::from)?);
                self.retry_parked();
            }
            Event::BufferClosed => {
                // Local staging and proven delivery can still satisfy subscribers.
                self.buffer_closed = true;
                self.subscribing.clear();
            }
            Event::Canceled => {}
            Event::Served(result) => {
                result?;
                self.serving -= 1;
                self.metrics.served.inc();
                self.retry_parked();
            }
            Event::Task(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Reads the body of a held block, unless it is being read or the hot budget has no room for
    /// it. Whoever wants it asks again on the next turn.
    fn read_body(&mut self, reference: BlockRef<H::Digest>, reader: hot::Reader) {
        if self.reading_bodies.contains_key(&reference) {
            return;
        }
        let Some(held) = self.blocks.index().get(reference) else {
            return;
        };
        let (stream, location) = (held.stream, held.location());
        let (position, bytes) = (held.position, held.encoded_len() as usize);
        let Some(reading) = self.hot.start_read(bytes, reader) else {
            return;
        };
        let Some(job) = self.blocks.start_read(stream, position) else {
            self.hot.finish_read(reading);
            return;
        };
        self.reading_bodies.insert(reference, reading);
        self.spawn("read_body", job.run(location), move |read| {
            Event::Body(reference, stream, read)
        });
    }

    /// Reads a stored part, unless it is being read or as many as allowed are. Whoever wants it
    /// asks again on the next turn.
    fn read_part(&mut self, key: PartKey<H::Digest>, stored: Stored) {
        if self.reading.contains(&key) || self.reading.len() + self.extracting.len() >= PART_READS {
            return;
        }
        let Some(job) = self.proofs.start_read(stored) else {
            return;
        };
        self.reading.insert(key);
        self.spawn("read_part", job.run(stored.location), move |read| {
            Event::Part(key, read)
        });
    }

    /// Takes a read part into memory and answers the callers waiting for it, since [`Self::evict`]
    /// keeps nothing for them.
    fn on_part(&mut self, key: PartKey<H::Digest>, part: Part<S, H::Digest>) -> Result<(), Fatal> {
        match (key, part) {
            // A part dropped while it was read is not cached again.
            (PartKey::Record(commitment), Part::Record(record)) => {
                if self.proofs.known_record(&commitment) {
                    self.records.insert(commitment, record);
                }
            }
            (PartKey::Lqc(id), part @ Part::Lqc(_)) => {
                let proof = part
                    .into_proof(id)
                    .ok_or_else(|| Fatal::Safety("a stored L-QC part is not an L-QC"))?;
                if self.proofs.known_lqc(&id) {
                    if self.certificate_waiters.contains_key(&id) {
                        self.answer_certificate(id, Arc::new(proof.lqc().clone()));
                    }
                    self.lqcs.insert(id, proof);
                }
            }
            (PartKey::Cut(id), Part::Cut(cut)) => {
                if self.proofs.index().cut_of(&id).is_some() {
                    self.cuts.insert(id, cut);
                }
            }
            _ => return Err(Fatal::Safety("a stored part has the wrong kind")),
        }
        Ok(())
    }

    /// Takes a block into memory and answers whoever waits for it.
    ///
    /// Pinned bodies can leave the cache no room for this one, so no answer may depend on finding
    /// it there later. A subscription still waits for the cut that makes its block durable.
    fn on_block(&mut self, block: Block<H, B>) {
        let reference = block.reference();
        for key in self.asked.ranges(reference) {
            self.cancel_request(key);
        }
        for waiter in self.waiting.remove(&reference) {
            let _ = waiter.send(Ok(Some(Arc::clone(&block))));
        }
        if self.publishing.remove(&reference) {
            self.broadcast(Arc::clone(&block));
        }
        if self.blocks.durable(reference) {
            for subscriber in self.subscribers.remove(&reference) {
                let _ = subscriber.send(Ok(Arc::clone(&block)));
            }
        }
        self.hot.insert(block);
    }

    /// Queues a block for `stream` and holds its body in memory.
    fn insert_block(&mut self, stream: Stream, block: Block<H, B>) {
        if self.blocks.insert(stream, Arc::clone(&block)) == blocks::Inserted::Refused {
            return;
        }
        self.on_block(block);
    }
}

impl<E, H, S, B, P, R, V, A> Drop for Ledger<E, H, S, B, P, R, V, A>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
    R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
{
    fn drop(&mut self) {
        // This owner is the only consumer of the resolver, so cancel every request it holds.
        let _ = self.resolver.retain(|_, _| false);
    }
}

/// Receives the next peer request once a serving slot is free.
///
/// Leaving excess requests in the bounded peer queue while every serving slot is occupied
/// prevents a same-turn burst from dropping requests that can be served as soon as an in-flight
/// read finishes. Per-peer rate isolation remains the resolver's responsibility, and
/// closed-segment parking still drops once the parking bound is full.
async fn next_request<T>(requests: &mut mpsc::Receiver<T>, can_serve: bool) -> Option<T> {
    if can_serve {
        requests.recv().await
    } else {
        core::future::pending().await
    }
}
